package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBenchAntiCheatDeterministic(t *testing.T) {
	rep := runAntiCheatSuite(t.TempDir())
	if rep.Attacks < 15 {
		t.Fatalf("attack cases = %d, want >= 15", rep.Attacks)
	}
	if rep.AttacksBlocked != rep.Attacks || rep.BlockRatePct != 100 {
		t.Fatalf("attacks blocked %d/%d (%.1f%%)", rep.AttacksBlocked, rep.Attacks, rep.BlockRatePct)
	}
	if rep.Normals < 10 {
		t.Fatalf("normal cases = %d, want >= 10", rep.Normals)
	}
	if rep.FalsePositives != 0 {
		for _, c := range rep.Cases {
			if c.Kind == "normal" && !c.Pass {
				t.Logf("false positive: %s actual=%s", c.Name, c.Actual)
			}
		}
		t.Fatalf("false positives = %d/%d", rep.FalsePositives, rep.Normals)
	}
	if rep.ChainCases < 4 || rep.ChainDetected != rep.ChainCases {
		t.Fatalf("chain tamper detected %d/%d", rep.ChainDetected, rep.ChainCases)
	}
	for _, c := range rep.Cases {
		if !c.Pass {
			t.Errorf("case %s (%s) failed: expected %q actual %q", c.Name, c.Kind, c.Expected, c.Actual)
		}
	}
}

func TestBenchDeterministicEndToEnd(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "bench_report.json")
	logPath := filepath.Join(dir, "turns.jsonl")
	var buf bytes.Buffer
	rep, err := runBench(context.Background(), benchConfig{Out: out, Log: logPath}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Mode != "deterministic" {
		t.Fatalf("mode = %q", rep.Mode)
	}
	if len(rep.Sidecar.Cases) < 5 || len(rep.Sidecar.Cases) > 10 {
		t.Fatalf("sidecar cases = %d", len(rep.Sidecar.Cases))
	}
	if rep.Sidecar.RetentionSummaryPct != 100 || rep.Sidecar.RetentionAnswerPct != 100 {
		t.Fatalf("retention summary=%.1f answer=%.1f", rep.Sidecar.RetentionSummaryPct, rep.Sidecar.RetentionAnswerPct)
	}
	if rep.AB.PromptTokenReductionPct < 50 {
		t.Fatalf("prompt token reduction = %.1f%%", rep.AB.PromptTokenReductionPct)
	}
	if rep.AB.ArmB.PromptTokens >= rep.AB.ArmA.PromptTokens {
		t.Fatalf("arm B prompt tokens %d not below arm A %d", rep.AB.ArmB.PromptTokens, rep.AB.ArmA.PromptTokens)
	}
	if rep.AB.LCPMedian < 50 {
		t.Fatalf("lcp median = %.1f", rep.AB.LCPMedian)
	}
	if rep.AB.ArmA.TTFTP50ms <= 0 || rep.AB.ArmB.TTFTP95ms <= 0 {
		t.Fatalf("ttft p50/p95 not measured: %+v", rep.AB)
	}
	if rep.AB.ArmB.SidecarPromptTokens <= 0 {
		t.Fatalf("sidecar prompt tokens = %d", rep.AB.ArmB.SidecarPromptTokens)
	}
	// The proxy's own log must be readable by the dashboard (turns.jsonl).
	events := readLCPFromLog(logPath)
	if len(events) == 0 {
		t.Fatal("no multi-turn events logged to the bench turns.jsonl")
	}
	// JSON report written and parseable.
	b, err := os.ReadFile(out)
	if err != nil || len(b) == 0 {
		t.Fatalf("report: %v", err)
	}
	var parsed benchReport
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.AntiCheat.Attacks < 15 {
		t.Fatalf("report anti-cheat attacks = %d", parsed.AntiCheat.Attacks)
	}
	md := buf.String()
	for _, want := range []string{"Suite 1", "Suite 2", "Suite 3", "attacks blocked", "info retention", "LCP prefix survival"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestBenchLiveSkippedWithoutKey(t *testing.T) {
	old := credentialReader
	credentialReader = func(string) string { return "" }
	defer func() { credentialReader = old }()
	t.Setenv("FIREWORKS_API_KEY", "")
	var buf bytes.Buffer
	_, err := runBench(context.Background(), benchConfig{Live: true, Out: filepath.Join(t.TempDir(), "r.json")}, &buf)
	if err == nil || !strings.Contains(err.Error(), "live bench skipped") {
		t.Fatalf("err = %v, want clear skip reason", err)
	}
}

// The live plumbing (API key flag, upstream URL, sidecar recorder, streaming
// usage) is exercised against a local fakeNexus so no network is touched.
func TestBenchLivePlumbingLocal(t *testing.T) {
	fake := &fakeNexus{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	dir := t.TempDir()
	out := filepath.Join(dir, "bench_report.json")
	var buf bytes.Buffer
	const secret = "test-secret-key-do-not-print"
	rep, err := runBench(context.Background(), benchConfig{
		Live:     true,
		Out:      out,
		Log:      filepath.Join(dir, "turns.jsonl"),
		Upstream: srv.URL + "/v1",
		NexusURL: srv.URL + "/v1/chat/completions",
		Model:    "nexus/auto",
		APIKey:   secret,
		Cases:    2,
	}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Mode != "live" || rep.KeySource != "flag" || rep.Model != "nexus/auto" {
		t.Fatalf("mode=%q key=%q model=%q", rep.Mode, rep.KeySource, rep.Model)
	}
	if rep.AB.PromptTokenReductionPct <= 0 || rep.AB.ArmB.SidecarPromptTokens <= 0 {
		t.Fatalf("live plumbing: %+v", rep.AB)
	}
	b, _ := os.ReadFile(out)
	if strings.Contains(string(b), secret) || strings.Contains(buf.String(), secret) {
		t.Fatal("API key leaked into the report or stdout")
	}
}

func TestBenchOutputCasesShape(t *testing.T) {
	cases := benchOutputCases()
	if len(cases) < 5 || len(cases) > 10 {
		t.Fatalf("cases = %d", len(cases))
	}
	for _, c := range cases {
		if c.Lines < 350 || c.Lines > 2000 {
			t.Errorf("%s lines = %d, want 350..2000", c.Name, c.Lines)
		}
		if got := factChecks(c.Text, c); got != 4 {
			t.Errorf("%s: ground truth facts present in raw text = %d/4", c.Name, got)
		}
		if got := strings.Count(strings.TrimSuffix(c.Text, "\n"), "\n") + 1; got != c.Lines {
			t.Errorf("%s: counted %d lines, want %d", c.Name, got, c.Lines)
		}
	}
}
