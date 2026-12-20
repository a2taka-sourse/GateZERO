package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Guarded SSE must deliver text before the upstream finishes, and a frozen
// write that follows the text must never reach the client.
func TestGuardStreamsTextThenBlocksTool(t *testing.T) {
	gp := defaultGuardPolicy(t.TempDir())
	gp.FrozenGlobs = []string{"checks/**"}
	if err := gp.compile(); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	text := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"cache_read_input_tokens\":5}}}\n\n"+text)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-time.After(3 * time.Second):
		}
		io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Write\",\"input\":{}}}\n\n")
		io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"file_path\\\":\\\"checks/x.txt\\\"}\"}}\n\n")
		io.WriteString(w, "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n")
	}))
	defer up.Close()
	t.Setenv("ANTHROPIC_BASE_URL", up.URL)
	g := &server{states: map[string]*state{}, path: filepath.Join(t.TempDir(), "turns"), policy: policy{2, 2}, guard: &gp, engine: func(string, string) advice { return advice{} }}
	proxy := httptest.NewServer(g)
	defer proxy.Close()
	res, err := http.Post(proxy.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	br := bufio.NewReader(res.Body)
	var got strings.Builder
	for !strings.Contains(got.String(), text) {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("text held back: %v %q", err, got.String())
		}
		got.WriteString(line)
	}
	close(release)
	rest, _ := io.ReadAll(br)
	if strings.Contains(string(rest), "Write") || strings.Contains(string(rest), "checks/") || !strings.Contains(string(rest), "gatezero_freeze_guard") {
		t.Fatalf("tail %q", rest)
	}
	f, _ := os.ReadFile(g.path)
	var e event
	if json.Unmarshal(f, &e) != nil || !e.Blocked || e.TTFT <= 0 || e.Cached != 5 || e.Tokens != 8 {
		t.Fatalf("%s", f)
	}
}

// An allowed tool call after text is released intact once it is complete.
func TestGuardStreamReleasesAllowedTool(t *testing.T) {
	gp := defaultGuardPolicy(t.TempDir())
	gp.FrozenGlobs = []string{"checks/**"}
	body := "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n" +
		"data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Write\",\"input\":{}}}\n\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"file_path\\\":\\\"src/x.txt\\\"}\"}}\n\n" +
		"data: {\"type\":\"content_block_stop\",\"index\":1}\n\ndata: {\"type\":\"message_stop\"}"
	w := reviewServer(t, gp, body)()
	if w.Code != 200 || w.Body.String() != body {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
}

func TestGuardRejectsResponsesAPI(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer up.Close()
	t.Setenv("OPENAI_BASE_URL", up.URL)
	gp := defaultGuardPolicy(t.TempDir())
	gp.compile()
	g := &server{states: map[string]*state{}, path: filepath.Join(t.TempDir(), "turns"), policy: policy{2, 2}, guard: &gp, engine: func(string, string) advice { return advice{} }}
	for _, p := range []string{"/v1/responses", "/v1/chat/completions"} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("POST", p, strings.NewReader(`{"model":"m","input":"hi"}`)))
		if w.Code != 400 || !strings.Contains(w.Body.String(), "gatezero_unsupported_api") {
			t.Fatal(p, w.Code, w.Body.String())
		}
	}
	if hits.Load() != 0 {
		t.Fatal("upstream called")
	}
}

// A summarized tool output must stay summarized, byte for byte, in later
// turns, so the prefix the provider cached is reused.
func TestNexusSummaryStableAcrossTurns(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, `{"choices":[{"message":{"content":"short"}}],"usage":{"prompt_tokens":900,"completion_tokens":20,"total_tokens":920}}`)
	}))
	defer up.Close()
	t.Setenv("NEXUS_URL", up.URL)
	t.Setenv("NEXUS_MODEL", "test")
	t.Setenv("NEXUS_USD_PER_MTOK", "")
	big := strings.Repeat("line\n", 400)
	memo := map[[32]byte]digest{}
	turn := func(extra bool) ([]any, event) {
		msgs := []any{
			object{"role": "user", "content": "task"},
			object{"role": "assistant", "tool_calls": []any{object{"id": "1", "function": object{"name": "read"}}}},
			object{"role": "tool", "tool_call_id": "1", "content": big},
		}
		if extra {
			msgs = append(msgs, object{"role": "assistant", "content": "ok"}, object{"role": "user", "content": "next"})
		}
		var e event
		_, _, _, outputs := inspect(msgs)
		bufferCached(context.Background(), outputs, toolOutputs(msgs), memo, &e)
		return msgs, e
	}
	m1, e1 := turn(false)
	m2, e2 := turn(true)
	if calls.Load() != 1 || string(canonical(m1[2])) != string(canonical(m2[2])) {
		t.Fatalf("calls=%d", calls.Load())
	}
	if e1.SideTokens != 920 || !e1.SideUnpriced || e1.Saved != 880 || e2.Saved != 880 || e2.SideTokens != 0 {
		t.Fatalf("%+v %+v", e1, e2)
	}
}
