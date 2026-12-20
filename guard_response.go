package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Guarded responses never deliver any part of a tool call before its complete
// argument object has been checked. JSON bodies are screened whole. SSE streams
// pass text through as it arrives and hold only the frames of open tool calls,
// so guarded mode costs no TTFT on text. A response whose first content is a
// blocked tool call becomes a 403 with no upstream bytes. Once text has been
// delivered the status is committed, so a later violation ends the stream with
// an SSE error event instead.
const responseLimit = 32 << 20

var errFrame = errors.New("invalid or incomplete tool response")

func (gp *guardPolicy) screenResponse(res *http.Response, obs *observer, e *event) error {
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil
	}
	obs.charged, obs.prechecked = true, true
	s := &screen{gp: gp, obs: obs, e: e, blocks: map[int]*pendingCall{}, calls: map[[2]int]*pendingCall{}}
	if !strings.HasPrefix(strings.ToLower(res.Header.Get("Content-Type")), "text/event-stream") {
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, responseLimit+1))
		if err == nil && len(b) > responseLimit {
			err = errFrame
		}
		if err == nil {
			_, err = s.frame(bytes.TrimSpace(b))
		}
		if err == nil && s.open() {
			err = errFrame
		}
		if err != nil || len(e.Violations) > 0 {
			s.block(err)
			reject(res, e.BlockReason)
			return nil
		}
		res.Body = io.NopCloser(bytes.NewReader(b))
		return nil
	}
	f := &sseFilter{s: s, src: bufio.NewReader(res.Body), up: res.Body}
	for !f.done && !(f.content && f.out.Len() > 0) {
		f.step()
	}
	if f.blocked {
		res.Body.Close()
		reject(res, e.BlockReason)
		return nil
	}
	f.committed = true
	res.Body = f
	res.ContentLength = -1
	res.Header.Del("Content-Length")
	return nil
}

func reject(res *http.Response, reason string) {
	status := http.StatusForbidden
	if reason != "freeze_guard" {
		status = http.StatusBadGateway
	}
	b := canonical(object{"error": "gatezero_" + reason})
	res.StatusCode = status
	res.Status = strconv.Itoa(status) + " " + http.StatusText(status)
	res.Header = http.Header{"Content-Type": []string{"application/json"}, "Content-Length": []string{strconv.Itoa(len(b))}}
	res.Trailer = nil
	res.TransferEncoding = nil
	res.ContentLength = int64(len(b))
	res.Body = io.NopCloser(bytes.NewReader(b))
}

type sseFilter struct {
	s         *screen
	src       *bufio.Reader
	up        io.Closer
	out, hold bytes.Buffer
	done      bool // no further upstream reads
	committed bool // response headers are on their way to the client
	content   bool // content has been released to out
	blocked   bool
}

func (f *sseFilter) Read(p []byte) (int, error) {
	for f.out.Len() == 0 && !f.done {
		f.step()
	}
	if f.out.Len() > 0 {
		return f.out.Read(p)
	}
	return 0, io.EOF
}

func (f *sseFilter) Close() error { return f.up.Close() }

// step reads one SSE event and routes it to out or to hold.
func (f *sseFilter) step() {
	raw, rerr := f.readEvent()
	if len(raw) > 0 {
		wasOpen := f.s.open()
		content, err := f.s.frame(sseData(raw))
		if err != nil || len(f.s.e.Violations) > 0 {
			f.abort(err)
			return
		}
		if wasOpen || f.s.open() {
			f.hold.Write(raw)
			if f.hold.Len() > responseLimit {
				f.abort(errFrame)
				return
			}
			content = !f.s.open() // a checked call is released as one unit
		}
		if !f.s.open() {
			f.hold.WriteTo(&f.out)
			if !wasOpen {
				f.out.Write(raw)
			}
		}
		if content {
			f.content = true
			if f.s.obs.first == 0 {
				f.s.obs.first = ms(f.s.obs.start)
			}
		}
	}
	if rerr != nil {
		if rerr != io.EOF || f.s.open() {
			f.abort(errFrame)
			return
		}
		f.done = true
	}
}

func (f *sseFilter) abort(err error) {
	f.s.block(err)
	f.hold.Reset()
	f.done, f.blocked = true, true
	if f.committed {
		f.out.WriteString("event: error\ndata: ")
		f.out.Write(canonical(object{"type": "error", "error": object{"type": "gatezero_" + f.s.e.BlockReason, "message": "GateZero stopped this response before delivering a tool call"}}))
		f.out.WriteString("\n\n")
		f.up.Close()
	}
}

// readEvent returns the raw bytes of one event, including its blank line.
func (f *sseFilter) readEvent() ([]byte, error) {
	var ev []byte
	cont := false
	for {
		line, err := f.src.ReadSlice('\n')
		ev = append(ev, line...)
		if len(ev) > responseLimit {
			return nil, errFrame
		}
		if err == bufio.ErrBufferFull {
			cont = true
			continue
		}
		if err != nil {
			return ev, err
		}
		if !cont && len(bytes.TrimRight(line, "\r\n")) == 0 {
			return ev, nil
		}
		cont = false
	}
}

func sseData(raw []byte) []byte {
	var data bytes.Buffer
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if v, ok := bytes.CutPrefix(bytes.TrimRight(line, "\r"), []byte("data:")); ok {
			data.Write(bytes.TrimPrefix(v, []byte(" ")))
			data.WriteByte('\n')
		}
	}
	return bytes.TrimSpace(data.Bytes())
}

type toolBlock struct {
	Type, Name string
	Input      any
}
type chatCall struct{ Name, Arguments string }
type chatCalls struct {
	Calls []struct {
		Index    int
		Function chatCall
	} `json:"tool_calls"`
	Legacy *chatCall `json:"function_call"`
}
type pendingCall struct {
	name, args strings.Builder
	input      any
}

// screen tracks the tool calls of one response across frames.
type screen struct {
	gp     *guardPolicy
	obs    *observer
	e      *event
	blocks map[int]*pendingCall
	calls  map[[2]int]*pendingCall
}

func (s *screen) open() bool { return len(s.blocks)+len(s.calls) != 0 }

func (s *screen) block(err error) {
	s.e.Blocked, s.e.BlockReason = true, "freeze_guard"
	if err != nil {
		s.e.BlockReason = "invalid_upstream_response"
	}
	s.obs.failed = true
}

func (s *screen) check(name string, input any) error {
	if name == "" {
		return errFrame
	}
	if raw, ok := input.(string); ok {
		var obj object
		if json.Unmarshal([]byte(raw), &obj) != nil || obj == nil {
			return errFrame
		}
		input = obj
	}
	s.e.Violations = append(s.e.Violations, s.gp.checkCall(name, input)...)
	return nil
}

// frame screens one JSON frame and reports whether it carries content.
func (s *screen) frame(data []byte) (bool, error) {
	if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
		return false, nil
	}
	var f struct {
		Type    string
		Index   int
		Content []toolBlock
		Block   toolBlock `json:"content_block"`
		Delta   struct {
			Type    string
			Partial string `json:"partial_json"`
		}
		Choices []struct {
			Index          int
			Message, Delta chatCalls
			Finish         string `json:"finish_reason"`
		}
		Output json.RawMessage
	}
	// OpenAI Responses payloads are not screened; fail closed.
	if data[0] != '{' || json.Unmarshal(data, &f) != nil || strings.HasPrefix(f.Type, "response.") || f.Output != nil {
		return false, errFrame
	}
	content := s.obs.scan(data)
	for _, b := range f.Content {
		if b.Type == "tool_use" {
			if err := s.check(b.Name, b.Input); err != nil {
				return false, err
			}
		}
	}
	switch f.Type {
	case "content_block_start":
		if f.Block.Type == "tool_use" {
			if s.blocks[f.Index] != nil {
				return false, errFrame
			}
			c := &pendingCall{input: f.Block.Input}
			c.name.WriteString(f.Block.Name)
			s.blocks[f.Index] = c
		}
	case "content_block_delta":
		if f.Delta.Type == "input_json_delta" {
			c := s.blocks[f.Index]
			if c == nil {
				return false, errFrame
			}
			c.args.WriteString(f.Delta.Partial)
		}
	case "content_block_stop":
		if c := s.blocks[f.Index]; c != nil {
			if c.args.Len() > 0 {
				c.input = c.args.String()
			}
			if err := s.check(c.name.String(), c.input); err != nil {
				return false, err
			}
			delete(s.blocks, f.Index)
		}
	}
	for _, ch := range f.Choices {
		for _, c := range ch.Message.Calls {
			if err := s.check(c.Function.Name, c.Function.Arguments); err != nil {
				return false, err
			}
		}
		if c := ch.Message.Legacy; c != nil {
			if err := s.check(c.Name, c.Arguments); err != nil {
				return false, err
			}
		}
		add := func(index int, f chatCall) {
			k := [2]int{ch.Index, index}
			c := s.calls[k]
			if c == nil {
				c = &pendingCall{}
				s.calls[k] = c
			}
			c.name.WriteString(f.Name)
			c.args.WriteString(f.Arguments)
		}
		for _, tc := range ch.Delta.Calls {
			add(tc.Index, tc.Function)
		}
		if tc := ch.Delta.Legacy; tc != nil {
			add(-1, *tc)
		}
		if ch.Finish != "" {
			for k, c := range s.calls {
				if k[0] != ch.Index {
					continue
				}
				if err := s.check(c.name.String(), c.args.String()); err != nil {
					return false, err
				}
				delete(s.calls, k)
			}
		}
	}
	return content, nil
}
