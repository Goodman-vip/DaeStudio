//go:build !linux

package prober

import "syscall"

// dae's Linux eBPF hooks are absent on desktop development hosts.
func markControl(int) func(string, string, syscall.RawConn) error { return nil }
