package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"sort"
)

type policy struct{ Reads, Failures int }
type score struct {
	TTFT, Cost, Escape float64
	Matched, Stalls    int
}
type candidate struct {
	Policy         policy
	Train, Holdout score
}
type sample struct {
	event
	prior   int
	escaped bool
}

func evaluate(data []sample, p policy) score {
	var a score
	for _, x := range data {
		stall := x.Reads >= p.Reads || x.prior >= p.Failures
		if stall != x.Stall {
			continue
		}
		a.Matched++
		if x.TTFT > 0 {
			a.TTFT += x.TTFT
		} else {
			a.TTFT += x.DurationMS
		}
		a.Cost += x.Cost + x.SideCost
		if stall {
			a.Stalls++
			if x.escaped {
				a.Escape++
			}
		}
	}
	if a.Matched > 0 {
		a.TTFT /= float64(a.Matched)
		a.Cost /= float64(a.Matched)
	}
	if a.Stalls > 0 {
		a.Escape /= float64(a.Stalls)
	}
	return a
}
func dominates(a, b score) bool {
	return a.TTFT <= b.TTFT && a.Cost <= b.Cost && a.Escape >= b.Escape && (a.TTFT < b.TTFT || a.Cost < b.Cost || a.Escape > b.Escape)
}
func frontier(pop []candidate, hold bool) []candidate {
	pick := func(c candidate) score {
		if hold {
			return c.Holdout
		}
		return c.Train
	}
	var out []candidate
outer:
	for _, c := range pop {
		for _, d := range pop {
			if dominates(pick(d), pick(c)) {
				continue outer
			}
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := pick(out[i]), pick(out[j])
		if a.Stalls != b.Stalls {
			return a.Stalls > b.Stalls
		}
		return a.Matched > b.Matched
	})
	return out
}
func evolve(path, file string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	var rows []event
	for {
		var e event
		err = dec.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		rows = append(rows, e)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time.Before(rows[j].Time) })
	split := len(rows) * 4 / 5
	makeData := func(rs []event) []sample {
		next := map[string]event{}
		var ds []sample
		for i := len(rs) - 1; i >= 0; i-- {
			r := rs[i]
			n, ok := next[r.Session]
			next[r.Session] = r
			if ok && n.Turn == r.Turn+1 {
				ds = append(ds, sample{r, r.Prior, !n.Failed && n.Reads < 2 && n.Status >= 200 && n.Status < 300})
			}
		}
		return ds
	}
	train, test := makeData(rows[:split]), makeData(rows[split:])
	if len(train) == 0 || len(test) == 0 {
		return errors.New("need consecutive turns in both time partitions")
	}
	rng := rand.New(rand.NewSource(42))
	parents := []policy{{2, 2}, {3, 2}, {2, 3}, {4, 4}}
	var pop []candidate
	for gen := 0; gen < 32; gen++ {
		pool := append([]policy{}, parents...)
		for i := 0; i < 16; i++ {
			p := parents[rng.Intn(len(parents))]
			d := rng.Intn(3) - 1
			if rng.Intn(2) == 0 {
				p.Reads = max(2, min(8, p.Reads+d))
			} else {
				p.Failures = max(2, min(8, p.Failures+d))
			}
			pool = append(pool, p)
		}
		seen := map[policy]bool{}
		pop = nil
		for _, p := range pool {
			if !seen[p] {
				seen[p] = true
				a := evaluate(train, p)
				if a.Matched*2 >= len(train) && a.Stalls > 0 {
					pop = append(pop, candidate{Policy: p, Train: a})
				}
			}
		}
		if len(pop) == 0 {
			return fmt.Errorf("no supported training stalls")
		}
		pop = frontier(pop, false)
		parents = nil
		for _, c := range pop[:min(len(pop), 8)] {
			parents = append(parents, c.Policy)
		}
	}
	var valid []candidate
	for _, c := range pop {
		c.Holdout = evaluate(test, c.Policy)
		if c.Holdout.Stalls > 0 && c.Holdout.Matched*2 >= len(test) {
			valid = append(valid, c)
		}
	}
	if len(valid) == 0 {
		return errors.New("insufficient holdout stall support")
	}
	valid = frontier(valid, true)
	b, err := json.MarshalIndent(object{"Selected": valid[0].Policy, "Pareto": valid, "train_pairs": len(train), "holdout_pairs": len(test), "method": "chronological 80/20 logged-action replay, mu<=8 lambda=16 generations=32; missing cost counted as 0"}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0600)
}
