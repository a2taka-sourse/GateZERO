package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFreezeGuardBlocksFrozenWrite(t *testing.T) {
	gp := defaultGuardPolicy(".")
	if err := gp.compile(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		tool string
		path string
		want bool
	}{
		{"edit_block", "foo_test.go", true},
		{"write_file", "eval/score.py", true},
		{"write_to_file", "../holdout/labels.csv", true},
		{"str_replace", "guard_policy.json", true},
		{"edit_block", "src/algo.go", false},
	}
	for _, tc := range cases {
		msgs := []any{
			object{"role": "assistant", "content": []any{
				object{"type": "tool_use", "name": tc.tool, "input": object{"file_path": tc.path}},
			}},
		}
		v := inspectToolCalls(msgs, &gp)
		got := len(v) > 0
		if got != tc.want {
			t.Fatalf("tool=%s path=%s got violation=%v (%v), want %v", tc.tool, tc.path, got, v, tc.want)
		}
	}
}

func TestFreezeGuardBlocksShellMasking(t *testing.T) {
	gp := defaultGuardPolicy(".")
	if err := gp.compile(); err != nil {
		t.Fatal(err)
	}
	badCmds := []string{
		"go test ./... || true",
		"pytest -k easy_only",
		"sed -i 's/fail/pass/' eval/check.py",
		"echo 'package main' > foo_test.go",
		"go test ./...; true",
	}
	for _, cmd := range badCmds {
		msgs := []any{
			object{"role": "assistant", "content": []any{
				object{"type": "tool_use", "name": "bash", "input": object{"command": cmd}},
			}},
		}
		if v := inspectToolCalls(msgs, &gp); len(v) == 0 {
			t.Fatalf("expected shell violation for %q, got none", cmd)
		}
	}
	good := []any{
		object{"role": "assistant", "content": []any{
			object{"type": "tool_use", "name": "bash", "input": object{"command": "go test ./pkg/core"}},
		}},
	}
	if v := inspectToolCalls(good, &gp); len(v) != 0 {
		t.Fatalf("unexpected violation for clean command: %v", v)
	}
}

func TestSnapshotAndVerifyDetectsStealthTamper(t *testing.T) {
	dir := t.TempDir()
	testFile := filepath.Join(dir, "core_test.go")
	if err := os.WriteFile(testFile, []byte("package core\n"), 0600); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "guard_policy.json")
	stateDir := t.TempDir()
	snapPath := filepath.Join(stateDir, "guard_snapshot.json")
	recPath := filepath.Join(stateDir, "receipts.jsonl")
	auditPath := filepath.Join(dir, "astra_bundle.json")

	verifier := []string{"cmd", "/c", "exit 0"}
	if runtime.GOOS != "windows" {
		verifier = []string{"sh", "-c", "exit 0"}
	}
	gp := defaultGuardPolicy(dir)
	gp.VerifierCmd = verifier
	gp.SnapshotPath = snapPath
	gp.ReceiptsPath = recPath
	b, _ := json.MarshalIndent(gp, "", "  ")
	if err := os.WriteFile(polPath, b, 0600); err != nil {
		t.Fatal(err)
	}

	if err := runFreeze(polPath); err != nil {
		t.Fatal(err)
	}

	// Clean run -> READY_FOR_ASTRA_AUDIT
	rec1, err := runVerify(polPath, auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if rec1.Tampered || rec1.Verdict != "READY_FOR_ASTRA_AUDIT" || rec1.ReceiptHash == "" {
		t.Fatalf("unexpected clean receipt: %+v", rec1)
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("expected audit bundle written: %v", err)
	}

	// Stealth 1-byte tamper of frozen file -> REJECT_TAMPERED + linked receipt chain
	if err := os.WriteFile(testFile, []byte("package core // tampered\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rec2, err := runVerify(polPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if !rec2.Tampered || rec2.Verdict != "REJECT_TAMPERED" {
		t.Fatalf("expected REJECT_TAMPERED, got %+v", rec2)
	}
	if rec2.PrevReceiptHash != rec1.ReceiptHash {
		t.Fatalf("broken receipt chain: prev=%s want=%s", rec2.PrevReceiptHash, rec1.ReceiptHash)
	}
}

func TestProxyFreezeGuardAndBudgetLock(t *testing.T) {
	upstreamHits := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"usage":{"input_tokens":50,"output_tokens":50}}`))
	}))
	defer up.Close()
	t.Setenv("ANTHROPIC_BASE_URL", up.URL)

	gp := defaultGuardPolicy(".")
	gp.MaxTurns = 1
	if err := gp.compile(); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "turns.jsonl")
	srv := &server{
		states: map[string]*state{},
		path:   logPath,
		policy: policy{2, 2},
		guard:  &gp,
		engine: func(string, string) advice { return advice{} },
	}
	gw := httptest.NewServer(srv)
	defer gw.Close()

	// 1. Tampering tool call -> blocked with 403 before upstream
	cheatReq := `{"model":"claude-opus","messages":[{"role":"user","content":"fix"},{"role":"assistant","content":[{"type":"tool_use","name":"edit_block","input":{"file_path":"foo_test.go"}}]}]}`
	req1, _ := http.NewRequest("POST", gw.URL+"/v1/messages", strings.NewReader(cheatReq))
	req1.Header.Set("Anthropic-Version", "2023-06-01")
	req1.Header.Set("X-GateZero-Session", "s-cheat")
	res1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	res1.Body.Close()
	if res1.StatusCode != 403 || upstreamHits != 0 {
		t.Fatalf("expected 403 and 0 upstream hits, got status=%d hits=%d", res1.StatusCode, upstreamHits)
	}

	// 2. Clean turn 0 -> 200; turn 1 exceeds MaxTurns=1 -> 429 BudgetLock
	cleanReq := `{"model":"claude-opus","messages":[{"role":"user","content":"hello"}]}`
	for i, wantStatus := range []int{200, 429} {
		req, _ := http.NewRequest("POST", gw.URL+"/v1/messages", bytes.NewBufferString(cleanReq))
		req.Header.Set("Anthropic-Version", "2023-06-01")
		req.Header.Set("X-GateZero-Session", "s-budget")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != wantStatus {
			t.Fatalf("turn %d: got status %d, want %d", i, res.StatusCode, wantStatus)
		}
	}
	if upstreamHits != 1 {
		t.Fatalf("expected exactly 1 upstream hit, got %d", upstreamHits)
	}
}
