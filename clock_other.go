//go:build !windows

package main

import "time"

var origin = time.Now()

func tick() int64            { return time.Since(origin).Nanoseconds() }
func ms(start int64) float64 { return float64(tick()-start) / 1e6 }
