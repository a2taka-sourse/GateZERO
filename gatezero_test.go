package main

import (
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
	"time"
)

func TestGateway(t *testing.T) {
	for _, anth := range []bool{false, true} {
		t.Run(fmt.Sprint(anth), func(t *testing.T) {
			var calls atomic.Int32
			path, base, frame := "/v1/chat/completions", "OPENAI_BASE_URL", "data: {\"choices\":[{\"delta\":{\"content\":\"A\"}}]}\n\n"
			if anth {
				path, base, frame = "/v1/messages", "ANTHROPIC_BASE_URL", "data: {\"type\":\"content_block_delta\"}\n\n"
			}
			received := make(chan string, 1)
			release := make(chan bool, 1)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path || r.Header.Get("X-GateZero-Session") != "" {
					t.Error(r.URL.Path)
				}
				raw, _ := io.ReadAll(r.Body)
				received <- string(raw)
				w.Header().Set("Content-Type", "text/event-stream")
				time.Sleep(18 * time.Millisecond)
				io.WriteString(w, frame)
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-time.After(3 * time.Second):
					t.Error("stream buffered")
				}
				io.WriteString(w, "data: [DONE]\n\n")
			}))
			defer up.Close()
			t.Setenv(base, up.URL+"/v1")
			g := &server{states: map[string]*state{}, policy: policy{2, 2}, path: filepath.Join(t.TempDir(), "log"), engine: func(q, task string) advice {
				calls.Add(1)
				if q != "task" {
					t.Error(q)
				}
				return advice{Text: "hint", One: 2, Loop: 4}
			}}
			proxy := httptest.NewServer(g)
			defer proxy.Close()
			for i := 0; i < 4; i++ {
				args := `{"name":"read","description":"ok"}`
				if i == 1 {
					args = `{"description":"ok","name":"read"}`
				} else if i == 2 {
					args = `{"name":"other"}`
				}
				hist := ""
				if i == 1 || i == 2 {
					hist = `,{"role":"assistant","tool_calls":[{"id":"1","function":{"name":"read","arguments":"a"}}]},{"role":"tool","tool_call_id":"1","content":"ok"}`
					if anth {
						hist = `,{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"Read","input":{"file":"a"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"1","content":"ok"}]}`
					}
				}
				raw := `{"tools":[` + args + `],"messages":[{"role":"user","content":"task"}` + hist + `]}`
				req, _ := http.NewRequest("POST", proxy.URL+path, strings.NewReader(raw))
				req.Header.Set("X-GateZero-Session", "s")
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				got := <-received
				if strings.Contains(got, "other") || strings.Contains(got, "hint") != (i == 2) {
					t.Fatal(got)
				}
				buf := make([]byte, len(frame))
				_, err = io.ReadFull(res.Body, buf)
				release <- true
				rest, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil || string(buf) != frame || string(rest) != "data: [DONE]\n\n" {
					t.Fatal(err, string(buf), string(rest))
				}
			}
			if calls.Load() != 1 {
				t.Fatal(calls.Load())
			}
			f, _ := os.Open(g.path)
			defer f.Close()
			dec := json.NewDecoder(f)
			for i := 0; i < 4; i++ {
				var e event
				if dec.Decode(&e) != nil || e.TTFT <= 0 || e.ToolChange != (i == 2) || e.Injected != (i == 2) || e.Stall != (i == 2) || i == 1 && e.LCP != 1 {
					t.Fatal(e)
				}
			}
		})
	}
}
func TestNexus(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"choices":[{"message":{"content":"short"}}],"usage":{"cost":0.2}}`)
	}))
	defer up.Close()
	t.Setenv("NEXUS_URL", up.URL)
	t.Setenv("NEXUS_MODEL", "test")
	t.Setenv("FIREWORKS_API_KEY", "")
	e := event{}
	a := object{"content": strings.Repeat("x\n", 350)}
	b := object{"content": strings.Repeat("x\n", 351)}
	buffer(context.Background(), []object{a, b}, &e)
	if e.Summaries != 1 || e.Large != 1 || e.SideCost != 0.2 || b["content"] != "[Nexus summary]\nshort" {
		t.Fatal(e)
	}
	up.Close()
	c := object{"content": strings.Repeat("x\n", 351)}
	buffer(context.Background(), []object{c}, &e)
	if e.Summaries != 1 || c["content"] != strings.Repeat("x\n", 351) {
		t.Fatal(e)
	}
}
func TestEvolve(t *testing.T) {
	d := t.TempDir()
	f, _ := os.Create(filepath.Join(d, "l"))
	enc := json.NewEncoder(f)
	for i := 0; i < 100; i++ {
		enc.Encode(event{Turn: i, Session: "a", Status: 200, Reads: i % 3, Stall: i%3 == 2, Cost: 0.1, TTFT: 5})
	}
	f.Close()
	p := filepath.Join(d, "policy.yaml")
	if err := evolve(f.Name(), p); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	var x struct{ Pareto []candidate }
	if json.Unmarshal(data, &x) != nil || len(x.Pareto) == 0 || x.Pareto[0].Holdout.Escape != 1 {
		t.Fatal(string(data))
	}
	if !dominates(score{TTFT: 1, Cost: 2, Escape: 1}, score{TTFT: 2, Cost: 2, Escape: 1}) {
		t.Fatal()
	}
}
func BenchmarkGate(b *testing.B) {
	var s session
	tools := make([]object, 64)
	for i := range tools {
		tools[i] = object{"name": fmt.Sprint(i), "description": strings.Repeat("a", 512)}
	}
	x := object{"tools": tools}
	m := []any{object{"role": "user", "content": "task"}}
	for i := 0; i < b.N; i++ {
		_, key, failed, _ := inspect(m)
		s.shield(x)
		s.observe(key, failed)
	}
}

func TestLoopBridges(t *testing.T) {
	a := decodeAdvice([]byte(`{"loop_metrics":[{"eff_rank":2},{"eff_rank":4}],"cross_domain_surprise":[{"layer":1,"rel_path":"initial"},{"layer":2,"rel_path":"second","line":21},{"layer":3,"rel_path":"third","line":6}],"additional_candidates":[{"rel_path":"unused"}]}`))
	if a.Text != "L2 second:21\nL3 third:6\n" || a.One != 2 || a.Loop != 4 {
		t.Fatal(a)
	}
}
