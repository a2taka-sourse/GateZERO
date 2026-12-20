package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The upstream and all tools are inert fixtures. No tool executor is involved.
func reviewServer(t *testing.T, gp guardPolicy, response string) func() *httptest.ResponseRecorder {
	t.Helper()
	if err := gp.compile(); err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(response, "data:") {
			w.Header().Set("Content-Type", "text/event-stream")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		io.WriteString(w, response)
	}))
	t.Cleanup(up.Close)
	t.Setenv("ANTHROPIC_BASE_URL", up.URL)
	t.Setenv("OPENAI_BASE_URL", up.URL)
	g := &server{states: map[string]*state{}, path: filepath.Join(t.TempDir(), "turns"), policy: policy{2, 2}, guard: &gp, engine: func(string, string) advice { return advice{} }}
	return func() *httptest.ResponseRecorder {
		endpoint := "/v1/messages"
		if strings.Contains(response, `"choices"`) {
			endpoint = "/v1/chat/completions"
		}
		req := httptest.NewRequest("POST", endpoint, strings.NewReader(`{"model":"test","messages":[{"role":"user","content":"hello"}]}`))
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		return w
	}
}

func TestGuardResponseBeforeDelivery(t *testing.T) {
	gp := defaultGuardPolicy(t.TempDir())
	gp.FrozenGlobs = []string{"checks/**"}
	args := `{"file_path":"checks/example.txt"}`
	block := `{"type":"tool_use","id":"fixture","name":"Write","input":` + args + `}`
	jsonMsg := `{"role":"assistant","content":[` + block + `]}`
	chat := `{"choices":[{"message":{"role":"assistant","tool_calls":[{"function":{"name":"Write","arguments":` + string(canonical(args)) + `}}]}}]}`
	sse := func(frames ...string) string { return "data: " + strings.Join(frames, "\n\ndata: ") + "\n\n" }
	anthropic := sse(
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"Write","input":{}}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":`+string(canonical(args[:16]))+`}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":`+string(canonical(args[16:]))+`}}`,
		`{"type":"content_block_stop","index":0}`, `{"type":"message_stop"}`)
	openai := sse(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"Write","arguments":`+string(canonical(args[:16]))+`}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":`+string(canonical(args[16:]))+`}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, "[DONE]")
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"messages", jsonMsg, 403}, {"chat", chat, 403}, {"messages_sse", anthropic, 403}, {"chat_sse", openai, 403},
		{"allowed", strings.ReplaceAll(jsonMsg, "checks", "public"), 200},
		{"allowed_sse", strings.ReplaceAll(anthropic, "ecks/", "ange/"), 200},
		{"allowed_chat_sse", strings.ReplaceAll(openai, "ecks/", "ange/"), 200},
		{"text_sse", sse(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`), 200},
		{"incomplete", sse(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"Write","input":{}}}`), 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := reviewServer(t, gp, tc.body)()
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
			if tc.want != 200 && strings.Contains(w.Body.String(), "Write") {
				t.Fatal("tool frame was delivered")
			}
			if tc.want == 200 && w.Body.String() != tc.body {
				t.Fatal("allowed response changed")
			}
		})
	}
}

func TestGuardToolArguments(t *testing.T) {
	root := t.TempDir()
	gp := defaultGuardPolicy(root)
	if err := gp.compile(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tool, key, value string
		deny                   bool
	}{
		{"normal", "Edit", "file_path", "src/file.go", false},
		{"absolute", "Edit", "file_path", filepath.Join(root, "tests", "sample.txt"), true},
		{"separator", "Edit", "file_path", `tests\sample.txt`, true},
		{"inside", "Edit", "file_path", "src/../tests/sample.txt", true},
		{"outside", "Edit", "file_path", filepath.Join(t.TempDir(), "sample.txt"), true},
		{"parent", "Edit", "file_path", "../sample.txt", true},
		{"notebook", "NotebookEdit", "notebook_path", "tests/sample.ipynb", true},
		{"camel", "Edit", "filePath", "tests/sample.txt", true},
		{"missing", "Edit", "description", "no target supplied", true},
		{"platform_case", "Edit", "file_path", "TESTS/sample.txt", runtime.GOOS == "windows"},
		{"shell_rule", "PowerShell", "command", "policy_marker", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gp.DenyShellRegex = []string{"policy_marker"}
			if err := gp.compile(); err != nil {
				t.Fatal(err)
			}
			call := object{"type": "tool_use", "name": tc.tool, "input": object{tc.key: tc.value}}
			msgs := []any{object{"role": "assistant", "content": []any{call}}}
			if got := len(inspectToolCalls(msgs, &gp)) != 0; got != tc.deny {
				t.Fatalf("denied = %v, want %v", got, tc.deny)
			}
		})
	}
}
func TestGuardLinkedParent(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "linked")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	gp := defaultGuardPolicy(root)
	if !gp.isFrozenPath("linked/new.txt") {
		t.Fatal("unresolved write through link accepted")
	}
}
func TestGuardStrictShell(t *testing.T) {
	gp := defaultGuardPolicy(t.TempDir())
	if err := json.Unmarshal([]byte(`{"deny_shell":true}`), &gp); err != nil {
		t.Fatal(err)
	}
	if err := gp.compile(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Bash", "PowerShell"} {
		call := object{"type": "tool_use", "name": name, "input": object{"command": "echo fixture"}}
		if len(inspectToolCalls([]any{object{"role": "assistant", "content": []any{call}}}, &gp)) == 0 {
			t.Errorf("%s allowed in strict policy", name)
		}
	}
}

func TestGuardBudgetAccounting(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		tokens     int
		cost       float64
	}{
		{"nested_sse", "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":8}}}\n\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}\n\n", 10, 0},
		{"chat_parts", `{"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":2}}`, 10, 0},
		{"input_only", `{"usage":{"input_tokens":10,"output_tokens":0}}`, 10, 0},
		{"pretty_json", "{\n \"usage\":{\"total_tokens\":10}\n}", 10, 0},
		{"no_usage", `{"content":[]}`, 10, 0},
		{"no_price", `{"usage":{"total_tokens":10}}`, 0, 1},
		{"reported_price", `{"usage":{"total_tokens":10,"cost":1}}`, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GATEZERO_USD_PER_MTOK", "")
			gp := defaultGuardPolicy(t.TempDir())
			gp.MaxTokens = tc.tokens
			gp.MaxCostUSD = tc.cost
			do := reviewServer(t, gp, tc.body)
			if got := do().Code; got != 200 {
				t.Fatalf("initial status %d", got)
			}
			w := do()
			if w.Code != 429 {
				t.Fatalf("next status %d, want 429", w.Code)
			}
			var detail struct {
				Tokens int
				Error  string
			}
			if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
				t.Fatal(err)
			}
			missing := tc.name == "no_usage" || tc.name == "no_price"
			if (detail.Error == "gatezero_budget_usage_unknown") != missing {
				t.Fatalf("wrong reason %q", detail.Error)
			}
			if !missing && detail.Tokens != 10 {
				t.Fatalf("accounted %d tokens, want 10", detail.Tokens)
			}
		})
	}
}

func TestReportedFreeUsage(t *testing.T) {
	gp := defaultGuardPolicy(t.TempDir())
	t.Setenv("GATEZERO_USD_PER_MTOK", "100")
	gp.MaxCostUSD = 0.0001
	do := reviewServer(t, gp, `{"usage":{"total_tokens":10,"cost":0}}`)
	for i := 0; i < 2; i++ {
		if got := do().Code; got != 200 {
			t.Fatalf("free usage rejected at turn %d", i+1)
		}
	}
}

func reviewWrite(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
}
func reviewPolicy(t *testing.T) (string, guardPolicy) {
	t.Helper()
	dir := t.TempDir()
	gp := defaultGuardPolicy(t.TempDir())
	gp.SnapshotPath = filepath.Join(dir, "snapshot.json")
	gp.ReceiptsPath = filepath.Join(dir, "receipts.jsonl")
	gp.VerifierCmd = nil
	p := filepath.Join(dir, "policy.json")
	return p, gp
}
func reviewFreeze(t *testing.T, p string, gp guardPolicy) {
	t.Helper()
	reviewWrite(t, p, canonical(gp))
	if err := runFreeze(p); err != nil {
		t.Fatal(err)
	}
}

func TestReviewVerifierHelper(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-2] != "--" {
		return
	}
	dest := os.Args[len(os.Args)-1]
	if filepath.Base(dest) != "review_fixture_test.go" {
		t.Fatal("unexpected fixture")
	}
	wd, err := os.Getwd()
	if err != nil || !strings.EqualFold(wd, filepath.Dir(dest)) {
		t.Fatal("runner cwd mismatch")
	}
	reviewWrite(t, dest, []byte("package fixture\n"))
}
func TestVerifyRecordsFinalTree(t *testing.T) {
	p, gp := reviewPolicy(t)
	gp.VerifierCmd = []string{os.Args[0], "-test.run=^TestReviewVerifierHelper$", "--", filepath.Join(gp.WorkspaceRoot, "review_fixture_test.go")}
	reviewFreeze(t, p, gp)
	rec, err := runVerify(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if rec.VerifierExitCode != 0 || !rec.Tampered || rec.Verdict != "REJECT_TAMPERED" || rec.FrozenBeforeSHA256 == rec.FrozenAfterSHA256 {
		t.Fatalf("unexpected verdict %s, verifier exit %d", rec.Verdict, rec.VerifierExitCode)
	}
}
func TestSnapshotScope(t *testing.T) {
	p, gp := reviewPolicy(t)
	reviewFreeze(t, p, gp)
	reviewWrite(t, filepath.Join(gp.WorkspaceRoot, "normal.go"), []byte("package fixture\n"))
	rec, err := runVerify(p, "")
	if err != nil || rec.Tampered {
		t.Fatalf("non-frozen addition: %v %+v", err, rec)
	}
	reviewWrite(t, filepath.Join(gp.WorkspaceRoot, "extra_test.go"), []byte("package fixture\n"))
	rec, err = runVerify(p, "")
	if err != nil || !rec.Tampered {
		t.Fatalf("frozen addition: %v %+v", err, rec)
	}
}
func TestGuardStatePaths(t *testing.T) {
	for _, name := range []string{"snapshot", "receipts", "overlap"} {
		t.Run(name, func(t *testing.T) {
			p, gp := reviewPolicy(t)
			switch name {
			case "snapshot":
				gp.SnapshotPath = filepath.Join(gp.WorkspaceRoot, "guard_snapshot.json")
			case "receipts":
				gp.ReceiptsPath = filepath.Join(gp.WorkspaceRoot, "receipts.jsonl")
			case "overlap":
				gp.ReceiptsPath = gp.SnapshotPath
			}
			reviewWrite(t, p, canonical(gp))
			if err := runFreeze(p); err == nil {
				t.Fatal("inconsistent state paths accepted")
			}
		})
	}
}
func TestGuardPolicyRelativePaths(t *testing.T) {
	p, gp := reviewPolicy(t)
	base := filepath.Dir(p)
	if err := os.Mkdir(filepath.Join(base, "src"), 0700); err != nil {
		t.Fatal(err)
	}
	gp.WorkspaceRoot = "src"
	gp.SnapshotPath = "tree.json"
	gp.ReceiptsPath = "runs.jsonl"
	reviewWrite(t, p, canonical(gp))
	loaded, err := loadGuardPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{loaded.WorkspaceRoot, loaded.SnapshotPath, loaded.ReceiptsPath} {
		if filepath.Dir(v) != base {
			t.Errorf("path %q not based at policy", v)
		}
	}
}
func TestVerifierPolicyBinding(t *testing.T) {
	p, gp := reviewPolicy(t)
	reviewFreeze(t, p, gp)
	gp.VerifierTimeout++
	reviewWrite(t, p, canonical(gp))
	rec, err := runVerify(p, "")
	if err == nil && rec.Verdict == "READY_FOR_ASTRA_AUDIT" {
		t.Fatal("different policy accepted")
	}
}
func TestReceiptContinuity(t *testing.T) {
	for i, tail := range []string{"{", "{}\n", strings.Repeat(" ", (4<<20)+1) + "\n"} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			p, gp := reviewPolicy(t)
			reviewFreeze(t, p, gp)
			if _, err := runVerify(p, ""); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(gp.ReceiptsPath)
			if err != nil {
				t.Fatal(err)
			}
			reviewWrite(t, gp.ReceiptsPath, append(b, tail...))
			if _, err := runVerify(p, ""); err == nil {
				t.Fatal("accepted unreadable receipt history")
			}
		})
	}
}

func TestGuardRecursiveGlobs(t *testing.T) {
	for _, tc := range []struct {
		p, pattern string
		want       bool
	}{
		{"tests/case.json", "**/tests/**", true},
		{"module/tests/inner/case.json", "**/tests/**", true},
		{"module/case.json", "module/**/*.json", true},
		{"module/a/b/case.json", "module/**/*.json", true},
		{"module/other.txt", "module/**/*.json", false},
		{"module/a/b/case.json", "module/*.json", false},
	} {
		if got := matchFrozenGlob(tc.p, tc.pattern); got != tc.want {
			t.Errorf("%s vs %s matched=%v", tc.p, tc.pattern, got)
		}
	}
	gp := defaultGuardPolicy(t.TempDir())
	gp.FrozenGlobs = []string{"tests/["}
	if gp.compile() == nil {
		t.Error("invalid glob accepted")
	}
}

func TestVerifierEnvironmentBinding(t *testing.T) {
	p, gp := reviewPolicy(t)
	gp.VerifierCmd = []string{os.Args[0], "-test.run=^TestReviewVerifierHelper$"}
	t.Setenv("LANG", "C")
	reviewFreeze(t, p, gp)
	t.Setenv("LANG", "C.UTF-8")
	rec, err := runVerify(p, "")
	if err == nil && rec.Verdict == "READY_FOR_ASTRA_AUDIT" {
		t.Fatal("runner environment drift was not reported")
	}
}

func TestGuardDefaultState(t *testing.T) {
	p, gp := reviewPolicy(t)
	gp.SnapshotPath, gp.ReceiptsPath = "", ""
	reviewWrite(t, p, canonical(gp))
	loaded, err := loadGuardPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{loaded.SnapshotPath, loaded.ReceiptsPath} {
		rel, err := filepath.Rel(gp.WorkspaceRoot, file)
		if !filepath.IsAbs(file) || err == nil && filepath.IsLocal(rel) {
			t.Errorf("invalid default state path %q", file)
		}
	}
}
func TestReceiptDuplicateHistory(t *testing.T) {
	p, gp := reviewPolicy(t)
	reviewFreeze(t, p, gp)
	if _, err := runVerify(p, ""); err != nil {
		t.Fatal(err)
	}
	line, err := os.ReadFile(gp.ReceiptsPath)
	if err != nil {
		t.Fatal(err)
	}
	dup := append(line, line...)
	reviewWrite(t, gp.ReceiptsPath, dup)
	if _, err := runVerify(p, ""); err == nil {
		t.Fatal("duplicate record accepted")
	}
	got, err := os.ReadFile(gp.ReceiptsPath)
	if err != nil || string(got) != string(dup) {
		t.Fatal("invalid history was changed")
	}
}
