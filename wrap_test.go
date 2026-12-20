package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// TestWrapHelperChild is not a real test: it runs only when invoked as the
// child process of the TestWrap* tests.
func TestWrapHelperChild(t *testing.T) {
	if os.Getenv("GATEZERO_WRAP_HELPER") != "1" {
		return
	}
	if code := os.Getenv("GATEZERO_WRAP_EXIT"); code != "" {
		var n int
		fmt.Sscanf(code, "%d", &n)
		os.Exit(n)
	}
	base, anth := os.Getenv("OPENAI_BASE_URL"), os.Getenv("ANTHROPIC_BASE_URL")
	if base == "" || base != anth || !strings.HasPrefix(base, "http://127.0.0.1:") {
		t.Fatalf("child env not injected: OPENAI_BASE_URL=%q ANTHROPIC_BASE_URL=%q", base, anth)
	}
	req, _ := http.NewRequest("POST", base+"/v1/chat/completions", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("proxy status %d", res.StatusCode)
	}
	io.Copy(io.Discard, res.Body)
}

func TestWrapInjectsEnvAndSummarizes(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150}}`)
	}))
	defer up.Close()
	t.Setenv("GATEZERO_USD_PER_MTOK", "10")
	t.Setenv("GATEZERO_WRAP_HELPER", "1")
	t.Setenv("GATEZERO_WRAP_EXIT", "")
	logPath := filepath.Join(t.TempDir(), "turns.jsonl")
	cfg := wrapConfig{
		Upstream: up.URL,
		Log:      logPath,
		Policy:   filepath.Join(t.TempDir(), "policy.yaml"),
		Addr:     "127.0.0.1:0",
		Command:  []string{os.Args[0], "-test.run=^TestWrapHelperChild$"},
	}
	var out, errOut bytes.Buffer
	sum, code, err := runWrap(context.Background(), cfg, &out, &errOut)
	if err != nil {
		t.Fatalf("wrap: %v (stderr %s)", err, errOut.String())
	}
	if code != 0 {
		t.Fatalf("exit code %d (stderr %s)", code, errOut.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}
	if !strings.HasPrefix(sum.ProxyURL, "http://127.0.0.1:") || strings.HasSuffix(sum.ProxyURL, ":0") {
		t.Fatalf("proxy url = %q, want a bound free port", sum.ProxyURL)
	}
	if sum.Turns != 1 || sum.Tokens != 150 || sum.Cost <= 0 {
		t.Fatalf("summary = %+v", sum)
	}
	for _, want := range []string{"GateZero session summary", "turns: 1", "LCP prefix survival", "Nexus sidecar", "guard blocks", "estimated cost"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("summary missing %q:\n%s", want, out.String())
		}
	}
}

func TestWrapPropagatesExitCode(t *testing.T) {
	t.Setenv("GATEZERO_WRAP_HELPER", "1")
	t.Setenv("GATEZERO_WRAP_EXIT", "3")
	var out, errOut bytes.Buffer
	sum, code, err := runWrap(context.Background(), wrapConfig{
		Upstream: "http://127.0.0.1:1",
		Log:      filepath.Join(t.TempDir(), "turns.jsonl"),
		Addr:     "127.0.0.1:0",
		Command:  []string{os.Args[0], "-test.run=^TestWrapHelperChild$"},
	}, &out, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 {
		t.Fatalf("exit code = %d, want 3", code)
	}
	if sum.Turns != 0 {
		t.Fatalf("turns = %d, want 0", sum.Turns)
	}
}

func TestWrapRequiresCommandAndUpstream(t *testing.T) {
	if _, _, err := runWrap(context.Background(), wrapConfig{Upstream: "http://127.0.0.1:1"}, io.Discard, io.Discard); err == nil {
		t.Fatal("missing command accepted")
	}
	if _, _, err := runWrap(context.Background(), wrapConfig{Command: []string{"x"}}, io.Discard, io.Discard); err == nil {
		t.Fatal("missing upstream accepted")
	}
}

func TestWrapEnvReplacesBaseURLs(t *testing.T) {
	got := wrapEnv([]string{"PATH=x", "ANTHROPIC_BASE_URL=https://api.anthropic.com", "openai_base_url=https://api.openai.com", "FOO=bar"}, "http://127.0.0.1:1234")
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, "api.anthropic.com") || strings.Contains(joined, "api.openai.com") {
		t.Fatalf("old base URLs kept:\n%s", joined)
	}
	if !strings.Contains(joined, "ANTHROPIC_BASE_URL=http://127.0.0.1:1234") || !strings.Contains(joined, "OPENAI_BASE_URL=http://127.0.0.1:1234") || !strings.Contains(joined, "FOO=bar") {
		t.Fatalf("unexpected env:\n%s", joined)
	}
}

func TestWrapSummaryFromLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "turns.jsonl")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []event{
		{Session: "s", Turn: 0, LCP: 1, Tokens: 100, Cost: 0.001},
		{Session: "s", Turn: 1, LCP: 0.9, Tokens: 200, Cost: 0.002, Saved: 300, Summaries: 1, Large: 1, SideTokens: 40, SideCost: 0.0001, SavedUSD: 0.003},
		{Session: "s", Turn: 2, LCP: 0.8},
		{Session: "s", Turn: 2, Blocked: true, BlockReason: "freeze_guard"},
		{Session: "s", Turn: 2, Blocked: true, BlockReason: "budget_lock"},
		{Session: "s", Turn: 2, Blocked: true, BlockReason: "invalid_upstream_response"},
	} {
		if err := json.NewEncoder(f).Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	s, err := summarizeLog(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Turns != 6 || s.Blocked != 3 || s.Freeze != 1 || s.Budget != 1 || s.Other != 1 {
		t.Fatalf("turn/block counts = %+v", s)
	}
	if s.LCPSamples != 2 || s.LCPLast != 80 || s.LCPMedian != 90 {
		t.Fatalf("lcp = %+v", s)
	}
	if s.Saved != 300 || s.Summaries != 1 || s.Large != 1 || s.SideTokens != 40 || s.Tokens != 300 {
		t.Fatalf("token counts = %+v", s)
	}
	if s.Cost != 0.0031 || s.SideCost != 0.0001 || s.SavedUSD != 0.003 {
		t.Fatalf("cost = %+v", s)
	}

	// Missing log: zero summary, no error.
	s, err = summarizeLog(filepath.Join(t.TempDir(), "absent.jsonl"))
	if err != nil || s.Turns != 0 || s.LCPSamples != 0 {
		t.Fatalf("missing log: %+v %v", s, err)
	}
}
