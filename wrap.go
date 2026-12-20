package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// wrapConfig is the configuration for `gatezero wrap`.
type wrapConfig struct {
	Upstream          string
	AnthropicUpstream string
	OpenAIUpstream    string
	NexusURL          string
	NexusModel        string
	Guard             string
	Policy            string
	Log               string
	Addr              string
	Command           []string
}

// wrapSummary is the one-block session summary printed after the wrapped
// command exits. Every number is read back from the proxy's own turns log.
type wrapSummary struct {
	ProxyURL   string
	LogPath    string
	Turns      int
	Blocked    int
	Freeze     int
	Budget     int
	Other      int
	LCPSamples int
	LCPMedian  float64
	LCPLast    float64
	Saved      int
	Summaries  int
	Large      int
	SideTokens int
	Tokens     int
	Cost       float64
	SideCost   float64
	SavedUSD   float64
}

// runWrap starts an in-process GateZero proxy on a free port (or cfg.Addr),
// runs cfg.Command with ANTHROPIC_BASE_URL / OPENAI_BASE_URL pointing at it,
// shuts the proxy down when the child exits, and prints a session summary.
// The child's exit code is returned so callers can propagate it.
func runWrap(ctx context.Context, cfg wrapConfig, stdout, stderr io.Writer) (wrapSummary, int, error) {
	if len(cfg.Command) == 0 {
		return wrapSummary{}, 2, errors.New("no command given (use: gatezero wrap --upstream <URL> -- <command> [args...])")
	}
	anthropicUpstream := cfg.AnthropicUpstream
	if anthropicUpstream == "" {
		anthropicUpstream = cfg.Upstream
	}
	openaiUpstream := cfg.OpenAIUpstream
	if openaiUpstream == "" {
		openaiUpstream = cfg.Upstream
	}
	if anthropicUpstream == "" || openaiUpstream == "" {
		return wrapSummary{}, 2, errors.New("--upstream <URL> is required (or both --anthropic-upstream and --openai-upstream)")
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	if cfg.Log == "" {
		cfg.Log = "turns.jsonl"
	}
	if cfg.Policy == "" {
		cfg.Policy = "policy.yaml"
	}
	p, err := loadPolicyFile(cfg.Policy)
	if err != nil {
		return wrapSummary{}, 2, err
	}
	var gp *guardPolicy
	if cfg.Guard != "" {
		loaded, err := loadGuardPolicy(cfg.Guard)
		if err != nil {
			return wrapSummary{}, 2, fmt.Errorf("invalid guard policy: %w", err)
		}
		gp = loaded
	}
	if cfg.NexusURL != "" {
		_ = os.Setenv("NEXUS_URL", cfg.NexusURL)
	}
	if cfg.NexusModel != "" {
		_ = os.Setenv("NEXUS_MODEL", cfg.NexusModel)
	}
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return wrapSummary{}, 2, err
	}
	proxyURL := "http://" + ln.Addr().String()
	g := &server{
		states:     map[string]*state{},
		path:       cfg.Log,
		policy:     p,
		guard:      gp,
		engine:     consult,
		policyPath: cfg.Policy,
		upstreams: map[string]string{
			"ANTHROPIC_BASE_URL": anthropicUpstream,
			"OPENAI_BASE_URL":    openaiUpstream,
		},
	}
	srv := &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ln)
	}()

	cmd := wrapCommand(ctx, cfg.Command)
	cmd.Env = wrapEnv(os.Environ(), proxyURL)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	runErr := cmd.Run()
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = 1
			fmt.Fprintln(stderr, "wrap:", runErr)
		}
	}
	// Shutdown waits for in-flight handlers, so the last turn's event is on
	// disk before the summary is computed.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(shutdownCtx)
	cancel()
	_ = ln.Close()
	<-served

	sum, err := summarizeLog(cfg.Log)
	sum.ProxyURL = proxyURL
	writeSummary(stdout, sum)
	return sum, code, err
}

// wrapCommand builds the child process command. On Windows, .bat/.cmd shims
// (npm-style launchers) cannot be started directly, so they go through cmd.exe.
func wrapCommand(ctx context.Context, argv []string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		if exe, err := exec.LookPath(argv[0]); err == nil {
			switch strings.ToLower(filepath.Ext(exe)) {
			case ".bat", ".cmd":
				shell := os.Getenv("COMSPEC")
				if shell == "" {
					shell = "cmd.exe"
				}
				return exec.CommandContext(ctx, shell, append([]string{"/c", exe}, argv[1:]...)...)
			}
		}
	}
	return exec.CommandContext(ctx, argv[0], argv[1:]...)
}

// wrapEnv replaces the base URL variables in the child environment so the
// wrapped CLI talks to the local proxy instead of the real upstream.
func wrapEnv(base []string, proxyURL string) []string {
	out := make([]string, 0, len(base)+3)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL":
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"ANTHROPIC_BASE_URL="+proxyURL,
		"OPENAI_BASE_URL="+proxyURL,
		"GATEZERO_PROXY_URL="+proxyURL,
	)
}

// summarizeLog reads the turns log written by the proxy and aggregates the
// numbers shown in the wrap summary. A missing log (the child never called
// the proxy) is not an error.
func summarizeLog(path string) (wrapSummary, error) {
	s := wrapSummary{LogPath: path}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	var lcp []float64
	var lastLCP float64
	for {
		var e event
		err := dec.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil {
			return s, err
		}
		s.Turns++
		if e.Blocked {
			s.Blocked++
			switch e.BlockReason {
			case "freeze_guard":
				s.Freeze++
			case "budget_lock", "budget_usage_unknown":
				s.Budget++
			default:
				s.Other++
			}
		}
		// Blocked turns never reach the LCP measurement (LCP stays 0), so
		// only completed multi-turn requests are prefix-survival samples.
		if !e.Blocked && e.Turn > 0 {
			lastLCP = e.LCP * 100
			lcp = append(lcp, lastLCP)
		}
		s.Saved += e.Saved
		s.Summaries += e.Summaries
		s.Large += e.Large
		s.SideTokens += e.SideTokens
		s.Tokens += e.Tokens
		s.Cost += e.Cost + e.SideCost
		s.SideCost += e.SideCost
		s.SavedUSD += e.SavedUSD
	}
	if len(lcp) > 0 {
		sort.Float64s(lcp)
		s.LCPSamples = len(lcp)
		s.LCPMedian = lcp[len(lcp)/2]
		s.LCPLast = lastLCP
	}
	return s, nil
}

func writeSummary(w io.Writer, s wrapSummary) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, "── GateZero session summary ──")
	if s.ProxyURL != "" {
		fmt.Fprintf(w, "proxy: %s\n", s.ProxyURL)
	}
	fmt.Fprintf(w, "turns: %d (blocked: %d)\n", s.Turns, s.Blocked)
	if s.LCPSamples > 0 {
		fmt.Fprintf(w, "LCP prefix survival: median %.1f%% · last %.1f%% (%d multi-turn samples)\n", s.LCPMedian, s.LCPLast, s.LCPSamples)
	} else {
		fmt.Fprintln(w, "LCP prefix survival: n/a (no multi-turn samples)")
	}
	fmt.Fprintf(w, "Nexus sidecar: %d tokens saved · %d summaries of %d large outputs · %d sidecar tokens\n", s.Saved, s.Summaries, s.Large, s.SideTokens)
	fmt.Fprintf(w, "guard blocks: %d (freeze_guard %d · budget_lock %d · other %d)\n", s.Blocked, s.Freeze, s.Budget, s.Other)
	fmt.Fprintf(w, "estimated cost: $%.4f (sidecar $%.4f · saved $%.4f)\n", s.Cost, s.SideCost, s.SavedUSD)
	fmt.Fprintf(w, "log: %s\n", s.LogPath)
}
