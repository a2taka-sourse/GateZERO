package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
)

// usageFields covers Anthropic, OpenAI Chat and Fireworks usage objects.
// Anthropic input_tokens excludes cache reads and writes; OpenAI-compatible
// prompt_tokens includes cached tokens. Both are normalized to all input.
type usageFields struct {
	Total      int `json:"total_tokens"`
	Cost       *float64
	Input      int `json:"input_tokens"`
	CacheRead  int `json:"cache_read_input_tokens"`
	CacheWrite int `json:"cache_creation_input_tokens"`
	Prompt     int `json:"prompt_tokens"`
	Completion int `json:"completion_tokens"`
	Output     int `json:"output_tokens"`
	Details    struct {
		Cached int `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

// meter holds the usage of one upstream call. costKnown separates a reported
// cost of 0 (free) from a missing cost.
type meter struct {
	input, tokens, cached int
	cost                  float64
	costKnown             bool
}

// add folds one usage object in. Streaming providers repeat running totals,
// so the maximum is kept rather than a sum.
func (m *meter) add(u usageFields) {
	m.input = max(m.input, u.Input+u.CacheRead+u.CacheWrite, u.Prompt)
	m.tokens = max(m.tokens, u.Total, m.input+max(u.Output, u.Completion))
	m.cached = max(m.cached, u.CacheRead, u.Details.Cached)
	if u.Cost != nil && *u.Cost >= 0 {
		m.costKnown = true
		m.cost = max(m.cost, *u.Cost)
	}
}

// priced returns the cost, falling back to a per-million-token rate from the
// environment. ok is false when neither a reported cost nor a rate exists.
func (m *meter) priced(rateEnv string) (cost float64, ok bool) {
	if m.costKnown {
		return m.cost, true
	}
	if m.tokens == 0 {
		return 0, false
	}
	rate, err := strconv.ParseFloat(os.Getenv(rateEnv), 64)
	if err != nil || rate <= 0 || rate >= 1e9 {
		return 0, false
	}
	return float64(m.tokens) * rate / 1e6, true
}

type observer struct {
	http.ResponseWriter
	start      int64
	first      float64
	status     int
	line       []byte
	failed     bool
	prechecked bool
	charged    bool
	meter
}

func (w *observer) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *observer) WriteHeader(code int)        { w.status = code; w.ResponseWriter.WriteHeader(code) }
func (w *observer) parse() {
	b := bytes.TrimSpace(bytes.TrimPrefix(w.line, []byte("data:")))
	w.line = nil
	if w.scan(b) && w.first == 0 {
		w.first = ms(w.start)
	}
}

// scan records usage and errors from one frame and reports whether the frame
// carries content, which marks the first token.
func (w *observer) scan(b []byte) bool {
	if len(b) == 0 || b[0] != '{' {
		return false
	}
	var x struct {
		Type    string
		Error   any
		Choices []struct {
			Delta struct {
				Content   string
				ToolCalls []any `json:"tool_calls"`
			}
		}
		Usage    usageFields
		Message  struct{ Usage usageFields }
		Response struct{ Usage usageFields }
	}
	if json.Unmarshal(b, &x) != nil {
		return false
	}
	if x.Error != nil || x.Type == "error" {
		w.failed = true
	}
	for _, u := range []usageFields{x.Message.Usage, x.Response.Usage, x.Usage} {
		w.add(u)
	}
	return x.Type == "content_block_delta" || x.Type == "response.output_text.delta" || len(x.Choices) > 0 && (x.Choices[0].Delta.Content != "" || len(x.Choices[0].Delta.ToolCalls) > 0)
}
func (w *observer) Write(p []byte) (int, error) {
	if w.prechecked {
		return w.ResponseWriter.Write(p)
	}
	for _, b := range p {
		if b == '\n' {
			w.parse()
		} else if len(w.line) < 1<<20 {
			w.line = append(w.line, b)
		}
	}
	return w.ResponseWriter.Write(p)
}
