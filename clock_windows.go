package main

import (
	"syscall"
	"unsafe"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var counter = kernel.NewProc("QueryPerformanceCounter")
var frequency = func() float64 {
	var n int64
	kernel.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&n)))
	return float64(n)
}()

func tick() int64            { var n int64; counter.Call(uintptr(unsafe.Pointer(&n))); return n }
func ms(start int64) float64 { return float64(tick()-start) * 1000 / frequency }
