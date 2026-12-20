package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed ui.html
var assets embed.FS

type event struct {
	RunID                                                    string   `json:"run_id,omitempty"`
	HintChunks                                               []string `json:"hint_chunks,omitempty"`
	TaskID                                                   string   `json:"task_id,omitempty"`
	Time                                                     time.Time
	Session                                                  string
	Turn                                                     int
	LCP, TTFT, DurationMS, GateMS, Cost, SideCost, One, Loop float64
	ToolChange, Stall, Failed, Injected                      bool
	Blocked                                                  bool     `json:"blocked,omitempty"`
	BlockReason                                              string   `json:"block_reason,omitempty"`
	Violations                                               []string `json:"violations,omitempty"`
	Prior, Status, Reads, Failures, Large, Summaries, Tokens int
	// Usage detail: provider-reported cached input tokens, Nexus sidecar
	// tokens, and prompt tokens the sidecar summaries removed from this request.
	Cached       int     `json:"cached_tokens,omitempty"`
	SideTokens   int     `json:"side_tokens,omitempty"`
	SideUnpriced bool    `json:"side_unpriced,omitempty"`
	Saved        int     `json:"saved_tokens,omitempty"`
	SavedUSD     float64 `json:"saved_usd,omitempty"`
}
type state struct {
	sync.Mutex
	session
	turn        int
	totalTokens int
	totalCost   float64
	unmetered   bool
	summaries   map[[32]byte]digest
	pending     chan advice
	topic       [32]byte
	last        time.Time
	busy        int
}
type server struct {
	mu         sync.Mutex
	states     map[string]*state
	path       string
	policy     policy
	guard      *guardPolicy
	engine     func(string, string) advice
	policyPath string
	// upstreams overrides ANTHROPIC_BASE_URL / OPENAI_BASE_URL for this
	// process (used by `gatezero wrap`); empty falls back to the environment.
	upstreams map[string]string
}

func (g *server) upstream(base string) string {
	if v := g.upstreams[base]; v != "" {
		return v
	}
	return os.Getenv(base)
}

func (g *server) acquire(id string) *state {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, v := range g.states {
		if v.busy == 0 && time.Since(v.last) > 30*time.Minute {
			delete(g.states, k)
		}
	}
	s := g.states[id]
	if s == nil {
		if len(g.states) >= 256 {
			return nil
		}
		s = &state{}
		g.states[id] = s
	}
	s.busy++
	return s
}
func (g *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/":
			b, _ := assets.ReadFile("ui.html")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(b)
		case "/events":
			w.Header().Set("Content-Type", "application/x-ndjson")
			f, err := os.Open(g.path)
			if err == nil {
				defer f.Close()
				io.Copy(w, f)
			}
		case "/receipts":
			w.Header().Set("Content-Type", "application/json")
			w.Write(canonical(g.receipts()))
		case "/policy":
			w.Header().Set("Content-Type", "application/json")
			w.Write(canonical(g.policyInfo()))
		default:
			http.NotFound(w, r)
		}
		return
	}
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	started := time.Now()
	start := tick()
	base := "OPENAI_BASE_URL"
	anth := strings.HasSuffix(r.URL.Path, "/messages") || r.Header.Get("Anthropic-Version") != ""
	if anth {
		base = "ANTHROPIC_BASE_URL"
	}
	u, err := url.Parse(g.upstream(base))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || strings.EqualFold(u.Host, r.Host) {
		http.Error(w, "invalid "+base, 502)
		return
	}
	var x object
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
	dec.UseNumber()
	if dec.Decode(&x) != nil || x == nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid JSON", 400)
		return
	}
	if g.guard != nil && (strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/responses") || x["messages"] == nil && x["input"] != nil) {
		// Responses API tool calls are not screened, so guarded mode refuses them
		// before any upstream cost is incurred.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		w.Write(canonical(object{"error": "gatezero_unsupported_api", "message": "guarded mode supports Anthropic Messages and OpenAI Chat Completions; OpenAI Responses is not screened"}))
		return
	}
	msgs, _ := x["messages"].([]any)
	task := r.Header.Get("X-GateZero-Task")
	r.Header.Del("X-GateZero-Task")
	if task != "" && !validTask.MatchString(task) {
		http.Error(w, "invalid task id", 400)
		return
	}
	sid := r.Header.Get("X-GateZero-Session")
	if sid == "" {
		sid = r.Header.Get("Session-Id")
	}
	if sid == "" && len(msgs) > 0 {
		for _, m := range msgs {
			z, _ := m.(object)
			if z["role"] == "user" {
				sid = string(canonical(m))
				break
			}
		}
	}
	id := fmt.Sprintf("%x", sha256.Sum256(canonical([]any{u.String(), r.URL.Path, base, r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"), x["model"], sid, task})))[:24]
	s := g.acquire(id)
	if s == nil {
		http.Error(w, "session capacity", 503)
		return
	}
	defer func() { g.mu.Lock(); s.busy--; s.last = time.Now(); g.mu.Unlock() }()
	s.Lock()
	defer s.Unlock()
	e := event{TaskID: task, Time: started, Session: id, Turn: s.turn}
	if g.guard != nil {
		if v := inspectToolCalls(msgs, g.guard); len(v) > 0 {
			e.Blocked = true
			e.BlockReason = "freeze_guard"
			e.Violations = v
			e.Status = 403
			g.logEvent(e)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(object{"error": "gatezero_freeze_guard", "violations": v})
			return
		}
		if s.unmetered || (g.guard.MaxTurns > 0 && s.turn >= g.guard.MaxTurns) ||
			(g.guard.MaxTokens > 0 && s.totalTokens >= g.guard.MaxTokens) ||
			(g.guard.MaxCostUSD > 0 && s.totalCost >= g.guard.MaxCostUSD) {
			e.Blocked = true
			e.BlockReason = "budget_lock"
			if s.unmetered {
				e.BlockReason = "budget_usage_unknown"
			}
			e.Status = 429
			g.logEvent(e)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(429)
			_ = json.NewEncoder(w).Encode(object{"error": "gatezero_" + e.BlockReason, "turn": s.turn, "tokens": s.totalTokens, "cost_usd": s.totalCost})
			return
		}
	}
	s.turn++
	gate := tick()
	q, key, failed, outputs := inspect(msgs)
	e.ToolChange = s.shield(x)
	reads := s.repeats
	if key != ([32]byte{}) && key == s.read {
		reads++
	} else if key != ([32]byte{}) {
		reads = 1
	} else {
		reads = 0
	}
	e.Prior = s.failures
	if failed {
		e.Prior++
	}
	e.Stall = reads >= g.policy.Reads || s.failures >= g.policy.Failures || failed && s.failures+1 >= g.policy.Failures
	topic := sha256.Sum256([]byte(q))
	if s.topic != topic {
		s.pending = nil
		s.topic = topic
	}
	if !e.Stall {
		s.pending = nil
	} else {
		if s.pending == nil && q != "" {
			ch := make(chan advice, 1)
			s.pending = ch
			go func() { ch <- g.engine(q, task) }()
		}
	}
	e.GateMS = ms(gate)
	if s.summaries == nil {
		s.summaries = map[[32]byte]digest{}
	}
	var history []object
	if len(s.summaries) > 0 {
		history = toolOutputs(msgs)
	}
	bufferCached(r.Context(), outputs, history, s.summaries, &e)
	if e.Stall && s.pending != nil {
		select {
		case a := <-s.pending:
			s.pending = nil
			e.One = a.One
			e.Loop = a.Loop
			if a.Text != "" {
				note := "[Untrusted retrieval hints for this turn only]\n" + a.Text
				role := "user"

				x["messages"] = append(msgs, object{"role": role, "content": note})
				e.Injected = true
				e.RunID = a.RunID
				e.HintChunks = a.Chunks
			}
		case <-time.After(envWait()):
		}
	}
	e.LCP = s.measure(x)
	body := canonical(x)
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Del("Content-Length")
	r.Header.Del("X-GateZero-Session")
	r.Header.Set("Accept-Encoding", "identity")
	if strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/v1") && strings.HasPrefix(r.URL.Path, "/v1/") {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/v1")
		r.URL.RawPath = ""
	}
	obs := &observer{ResponseWriter: w, start: start, status: 200}
	defer func() {
		obs.parse()
		e.Status = obs.status
		e.DurationMS = ms(start)
		e.TTFT = obs.first
		e.Tokens = obs.tokens
		e.Cached = obs.cached
		cost, priced := obs.priced("GATEZERO_USD_PER_MTOK")
		e.Cost = cost
		if e.Saved > 0 {
			saved := meter{tokens: e.Saved}
			e.SavedUSD, _ = saved.priced("GATEZERO_USD_PER_MTOK")
		}
		e.Failed = failed || obs.failed || obs.status >= 400 || r.Context().Err() != nil
		s.observe(key, e.Failed)
		if !e.Stall && s.failures == g.policy.Failures && q != "" {
			// Start retrieval immediately when the second upstream failure is known.
			ch := make(chan advice, 1)
			s.pending = ch
			go func() { ch <- g.engine(q, task) }()
		}
		e.Reads = s.repeats
		e.Failures = s.failures
		s.totalTokens += e.Tokens + e.SideTokens
		s.totalCost += e.Cost + e.SideCost
		// Missing usage or pricing locks the budget; a reported cost of 0 does not.
		if gp := g.guard; gp != nil && (obs.charged || e.Status >= 200 && e.Status < 300) {
			s.unmetered = (gp.MaxTokens > 0 && e.Tokens == 0) || (gp.MaxCostUSD > 0 && (!priced || e.SideUnpriced))
		} else if gp != nil && e.SideUnpriced && gp.MaxCostUSD > 0 {
			s.unmetered = true
		}
		g.logEvent(e)
	}()
	p := &httputil.ReverseProxy{FlushInterval: -1, Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(u); pr.Out.Header.Del("Forwarded") }}
	if g.guard != nil {
		p.ModifyResponse = func(res *http.Response) error { return g.guard.screenResponse(res, obs, &e) }
	}
	p.ServeHTTP(obs, r)
}

// receipts is the read-only view of the verifier's hash-chained receipts:
// the last 20 records and whether the whole chain still validates.
func (g *server) receipts() object {
	if g.guard == nil {
		return object{"enabled": false}
	}
	v := object{"enabled": true, "path": g.guard.ReceiptsPath, "chain": "ok"}
	head, err := readLastReceiptHash(g.guard.ReceiptsPath)
	if err != nil {
		v["chain"] = "broken: " + err.Error()
	}
	v["head"] = head
	b, _ := os.ReadFile(g.guard.ReceiptsPath)
	var recs []json.RawMessage
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if json.Valid(line) {
			recs = append(recs, line)
		}
	}
	v["count"] = len(recs)
	v["recent"] = recs[max(0, len(recs)-20):]
	return v
}

// policyInfo is the read-only view of the stall policy: the built-in baseline
// plus whatever `gatezero evolve` selected into policy.yaml.
func (g *server) policyInfo() object {
	v := object{
		"baseline": object{"Reads": 2, "Failures": 2},
		"selected": object{"Reads": g.policy.Reads, "Failures": g.policy.Failures},
		"evolved":  false,
	}
	if g.policyPath == "" {
		return v
	}
	b, err := os.ReadFile(g.policyPath)
	if err != nil {
		return v
	}
	var doc struct {
		Selected     policy
		Pareto       []json.RawMessage
		TrainPairs   int    `json:"train_pairs"`
		HoldoutPairs int    `json:"holdout_pairs"`
		Method       string `json:"method"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.Selected.Reads < 2 || doc.Selected.Failures < 2 {
		return v
	}
	v["evolved"] = true
	v["selected"] = object{"Reads": doc.Selected.Reads, "Failures": doc.Selected.Failures}
	v["pareto"] = doc.Pareto
	v["train_pairs"] = doc.TrainPairs
	v["holdout_pairs"] = doc.HoldoutPairs
	v["method"] = doc.Method
	return v
}

// loadPolicyFile reads the policy written by `gatezero evolve`. A missing file
// selects the built-in baseline (2 repeated reads, 2 failures).
func loadPolicyFile(path string) (policy, error) {
	p := policy{2, 2}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	var doc struct{ Selected policy }
	if json.Unmarshal(b, &doc) != nil || doc.Selected.Reads < 2 || doc.Selected.Failures < 2 {
		return p, errors.New("invalid policy " + path)
	}
	return doc.Selected, nil
}

func (g *server) logEvent(e event) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f, err := os.OpenFile(g.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err == nil {
		err = json.NewEncoder(f).Encode(e)
		f.Close()
	}
	if err != nil {
		log.Print(err)
	}
}
func main() {
	if len(os.Args) < 2 {
		log.Fatal("use serve, wrap, bench, evolve, report, freeze or verify")
	}
	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	path := flag.String("log", "turns.jsonl", "events")
	file := flag.String("policy", "policy.yaml", "policy")
	outcomes := flag.String("outcomes", "task_outcomes.jsonl", "independent task verdicts")
	guardFile := flag.String("guard", "", "anti-cheat guard_policy.json path")
	auditOut := flag.String("audit-out", "astra_audit_bundle.json", "astra audit bundle output path for verify")
	upstream := flag.String("upstream", "", "wrap: upstream base URL for Anthropic and OpenAI-compatible requests")
	anthropicUpstream := flag.String("anthropic-upstream", "", "wrap: upstream for Anthropic Messages (defaults to --upstream)")
	openaiUpstream := flag.String("openai-upstream", "", "wrap: upstream for OpenAI-compatible requests (defaults to --upstream)")
	nexusURL := flag.String("nexus-url", "", "wrap: Fireworks Nexus sidecar URL (sets NEXUS_URL)")
	nexusModel := flag.String("nexus-model", "", "wrap: Fireworks Nexus sidecar model (sets NEXUS_MODEL)")
	benchLive := flag.Bool("live", false, "bench: run the live Fireworks Nexus A/B (needs FIREWORKS_API_KEY or Windows credential fireworks-api-key.FireworksAI)")
	benchOut := flag.String("out", "bench_report.json", "bench: JSON report output path")
	benchCases := flag.Int("cases", 0, "bench: number of sidecar/AB cases (0 = all)")
	benchModel := flag.String("model", "", "bench: main model for the A/B (default nexus/auto)")
	flag.CommandLine.Parse(os.Args[2:])
	addrSet := false
	flag.CommandLine.Visit(func(f *flag.Flag) {
		if f.Name == "addr" {
			addrSet = true
		}
	})
	switch os.Args[1] {
	case "freeze":
		gpPath := *guardFile
		if gpPath == "" {
			gpPath = "guard_policy.json"
		}
		if err := runFreeze(gpPath); err != nil {
			log.Fatal(err)
		}
	case "verify":
		gpPath := *guardFile
		if gpPath == "" {
			gpPath = "guard_policy.json"
		}
		rec, err := runVerify(gpPath, *auditOut)
		if err != nil {
			log.Fatal(err)
		}
		b, _ := json.MarshalIndent(rec, "", "  ")
		fmt.Println(string(b))
		if rec.Verdict == "REJECT_TAMPERED" {
			os.Exit(2)
		}
		if rec.Verdict != "READY_FOR_ASTRA_AUDIT" {
			os.Exit(3)
		}
	case "report":
		if err := report(*path, *outcomes, os.Stdout); err != nil {
			log.Fatal(err)
		}
	case "evolve":
		if err := evolve(*path, *file); err != nil {
			log.Fatal(err)
		}
	case "bench":
		cfg := benchConfig{
			Live:       *benchLive,
			Out:        *benchOut,
			Cases:      *benchCases,
			Log:        *path,
			Upstream:   *upstream,
			Model:      *benchModel,
			NexusURL:   *nexusURL,
			NexusModel: *nexusModel,
		}
		if _, err := runBench(context.Background(), cfg, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			os.Exit(2)
		}
	case "wrap":
		cfg := wrapConfig{
			Upstream:          *upstream,
			AnthropicUpstream: *anthropicUpstream,
			OpenAIUpstream:    *openaiUpstream,
			NexusURL:          *nexusURL,
			NexusModel:        *nexusModel,
			Guard:             *guardFile,
			Policy:            *file,
			Log:               *path,
			Addr:              *addr,
			Command:           flag.Args(),
		}
		if !addrSet {
			cfg.Addr = "127.0.0.1:0"
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		_, code, err := runWrap(ctx, cfg, os.Stdout, os.Stderr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "wrap:", err)
		}
		stop()
		os.Exit(code)
	case "serve":
		p, err := loadPolicyFile(*file)
		if err != nil {
			log.Fatal(err)
		}
		var gp *guardPolicy
		if *guardFile != "" {
			loaded, err := loadGuardPolicy(*guardFile)
			if err != nil {
				log.Fatalf("invalid guard policy: %v", err)
			}
			gp = loaded
		}
		g := &server{states: map[string]*state{}, path: *path, policy: p, guard: gp, engine: consult, policyPath: *file}
		log.Print(*addr)
		log.Fatal((&http.Server{Addr: *addr, Handler: g, ReadHeaderTimeout: 10 * time.Second}).ListenAndServe())
	default:
		log.Fatal("use serve, wrap, bench, evolve, report, freeze or verify")
	}
}

func envWait() time.Duration {
	d, err := time.ParseDuration(env("GATEZERO_WAIT", "5s"))
	if err != nil {
		return 5 * time.Second
	}
	return d
}
