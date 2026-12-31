// Package gopackages holds the runnable example for GO-PACKAGES.md:
// the 14-core registry summary and a recommend-only benchmark result.
// Stdlib only; no server test.
package gopackages

import "fmt"

// Entry is one core in the registry summary.
type Entry struct {
	Core        string
	MethodCount int
	CanEnable   bool
}

// Entries lists all 14 cores in roadmap order.
var Entries = []Entry{
	{"ctunnel", 49, true},
	{"frp", 16, false},
	{"backhaul", 8, false},
	{"rathole", 6, false},
	{"chisel", 1, false},
	{"wstunnel", 2, false},
	{"gost", 37, false},
	{"xray", 17, false},
	{"sing-box", 16, false},
	{"hysteria", 2, false},
	{"naive", 1, false},
	{"waterwall", 18, false},
	{"easytier", 1, false},
	{"udp2raw", 4, false},
}

// Summary returns the registry summary line.
func Summary() string {
	total := 0
	for _, entry := range Entries {
		total += entry.MethodCount
	}
	return fmt.Sprintf("%d cores, %d methods", len(Entries), total)
}

// Enabled returns the cores with can_enable true.
func Enabled() []string {
	var enabled []string
	for _, entry := range Entries {
		if entry.CanEnable {
			enabled = append(enabled, entry.Core)
		}
	}
	return enabled
}
