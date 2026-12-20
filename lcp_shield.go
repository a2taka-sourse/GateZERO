package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
)

type object = map[string]any
type session struct {
	initialized       bool
	tools, prefix     []byte
	read              [32]byte
	repeats, failures int
}

func canonical(v any) []byte { b, _ := json.Marshal(v); return b }
func (s *session) shield(req object) (changed bool) {
	tools, has := req["tools"]
	var incoming []byte
	if has {
		incoming = canonical(tools)
	}
	if !s.initialized {
		s.initialized = true
		s.tools = incoming
	} else if !bytes.Equal(s.tools, incoming) {
		changed = true
		if s.tools == nil {
			delete(req, "tools")
			delete(req, "tool_choice")
		} else {
			req["tools"] = json.RawMessage(s.tools)
			delete(req, "tool_choice")
		}
	}
	return
}
func (s *session) measure(req object) (lcp float64) {
	var b bytes.Buffer
	for _, k := range []string{"model", "tools", "system", "instructions"} {
		b.Write(canonical(req[k]))
		b.WriteByte('\n')
	}
	msgs, _ := req["messages"].([]any)
	for _, m := range msgs {
		b.Write(canonical(m))
		b.WriteByte('\n')
	}
	cur := b.Bytes()
	n := 0
	for n < len(cur) && n < len(s.prefix) && cur[n] == s.prefix[n] {
		n++
	}
	if len(s.prefix) > 0 {
		lcp = float64(n) / float64(len(s.prefix))
	}
	s.prefix = cur
	return
}
func readKey(name string, args any) [32]byte {
	switch strings.ToLower(name) {
	case "read", "read_file", "readfile", "cat", "view_file":
		return sha256.Sum256(canonical([]any{name, args}))
	}
	return [32]byte{}
}
func (s *session) observe(key [32]byte, failed bool) {
	if key == ([32]byte{}) {
		s.repeats = 0
	} else if key == s.read {
		s.repeats++
	} else {
		s.repeats = 1
	}
	s.read = key
	if failed {
		s.failures++
	} else {
		s.failures = 0
	}
}
