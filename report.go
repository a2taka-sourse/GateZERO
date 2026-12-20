package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
)

var validTask = regexp.MustCompile("^[A-Za-z0-9_.-]{1,96}$")

type verdict struct {
	Task    string `json:"task_id"`
	Verdict string `json:"verdict"`
	Version string `json:"validator_version"`
	Target  *bool  `json:"target_ok"`
	Tests   *bool  `json:"tests_ok"`
}
type taskState struct {
	stall, injected bool
	outcome         string
}

func readLog[T any](path string, accept func(T) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	for {
		var v T
		if err := dec.Decode(&v); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if err := accept(v); err != nil {
			return err
		}
	}
}
func ratio(a, b int) *float64 {
	if b == 0 {
		return nil
	}
	v := float64(a) / float64(b)
	return &v
}
func report(turns, outcomes string, w io.Writer) error {
	tasks := map[string]*taskState{}
	unlinked, orphan := 0, 0
	err := readLog(turns, func(e event) error {
		if e.TaskID == "" {
			unlinked++
			return nil
		}
		s := tasks[e.TaskID]
		if s == nil {
			s = &taskState{}
			tasks[e.TaskID] = s
		}
		s.stall = s.stall || e.Stall
		s.injected = s.injected || e.Injected
		return nil
	})
	if err != nil {
		return err
	}
	err = readLog(outcomes, func(v verdict) error {
		if !validTask.MatchString(v.Task) || v.Version == "" {
			return fmt.Errorf("missing task or validator")
		}
		s := tasks[v.Task]
		if s == nil {
			orphan++
			return nil
		}
		if s.outcome != "" {
			return fmt.Errorf("duplicate outcome for %s", v.Task)
		}
		switch v.Verdict {
		case "pass":
			if v.Target == nil || !*v.Target || v.Tests == nil || !*v.Tests {
				return fmt.Errorf("unverified pass for %s", v.Task)
			}
		case "fail", "unknown":
		default:
			return fmt.Errorf("invalid verdict")
		}
		s.outcome = v.Verdict
		return nil
	})
	if err != nil {
		return err
	}
	var pass, fail, silent, nonstall, inj int
	for _, s := range tasks {
		if s.injected {
			inj++
		}
		switch s.outcome {
		case "pass":
			pass++
		case "fail":
			fail++
			if !s.stall {
				silent++
			}
		default:
			continue
		}
		if !s.stall {
			nonstall++
		}
	}
	return json.NewEncoder(w).Encode(object{"tasks": len(tasks), "unlinked_turns": unlinked, "orphan_outcomes": orphan, "unknown": len(tasks) - pass - fail, "injected": inj, "verified": pass + fail, "nonstall_verified": nonstall, "silent_wrong": silent, "silent_wrong_rate": ratio(silent, nonstall), "success_rate_verified": ratio(pass, pass+fail), "coverage": ratio(pass+fail, len(tasks))})
}
