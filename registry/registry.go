// Package registry is the unified driver registry for all 14 cores:
// one entry per core with method count, driver package path, and
// can_enable (only ctunnel until its roadmap turn). Stdlib only.
package registry

import "fmt"

// Entry is one core's driver registry record.
type Entry struct {
	Core        string
	MethodCount int
	DriverPath  string
	CanEnable   bool
	BlockReason string
}

// Entries lists all 14 cores in roadmap order, 178 methods total.
var Entries = []Entry{
	{Core: "ctunnel", MethodCount: 49, DriverPath: "ctunnel/driver", CanEnable: true},
	{Core: "frp", MethodCount: 16, DriverPath: "frp/driver", BlockReason: "roadmap turn pending"},
	{Core: "backhaul", MethodCount: 8, DriverPath: "backhaul/driver", BlockReason: "roadmap turn pending"},
	{Core: "rathole", MethodCount: 6, DriverPath: "rathole/driver", BlockReason: "roadmap turn pending"},
	{Core: "chisel", MethodCount: 1, DriverPath: "chisel/driver", BlockReason: "roadmap turn pending"},
	{Core: "wstunnel", MethodCount: 2, DriverPath: "wstunnel/driver", BlockReason: "roadmap turn pending"},
	{Core: "gost", MethodCount: 37, DriverPath: "gost/driver", BlockReason: "roadmap turn pending"},
	{Core: "xray", MethodCount: 17, DriverPath: "xray/driver", BlockReason: "roadmap turn pending"},
	{Core: "sing-box", MethodCount: 16, DriverPath: "sing-box/driver", BlockReason: "roadmap turn pending"},
	{Core: "hysteria", MethodCount: 2, DriverPath: "hysteria/driver", BlockReason: "roadmap turn pending"},
	{Core: "naive", MethodCount: 1, DriverPath: "naive/driver", BlockReason: "roadmap turn pending"},
	{Core: "waterwall", MethodCount: 18, DriverPath: "waterwall/driver", BlockReason: "roadmap turn pending"},
	{Core: "easytier", MethodCount: 1, DriverPath: "easytier/driver", BlockReason: "roadmap turn pending"},
	{Core: "udp2raw", MethodCount: 4, DriverPath: "udp2raw/driver", BlockReason: "roadmap turn pending"},
}

// Validate checks coverage: exactly 14 cores, 178 methods, unique
// names and driver paths, only ctunnel can_enable, block_reason
// required when can_enable is false.
func Validate(entries []Entry) []string {
	var errors []string
	if len(entries) != 14 {
		errors = append(errors, "exactly 14 cores required")
	}
	total := 0
	seenCore := map[string]bool{}
	seenPath := map[string]bool{}
	for _, entry := range entries {
		total += entry.MethodCount
		if seenCore[entry.Core] {
			errors = append(errors, fmt.Sprintf("duplicate core: %s", entry.Core))
		}
		seenCore[entry.Core] = true
		if seenPath[entry.DriverPath] {
			errors = append(errors, fmt.Sprintf("duplicate driver path: %s", entry.DriverPath))
		}
		seenPath[entry.DriverPath] = true
		if entry.Core != "ctunnel" && entry.CanEnable {
			errors = append(errors, fmt.Sprintf(
				"%s: can_enable must be false until roadmap turn", entry.Core))
		}
		if !entry.CanEnable && entry.BlockReason == "" {
			errors = append(errors, fmt.Sprintf(
				"%s: block_reason required when can_enable false", entry.Core))
		}
	}
	if total != 178 {
		errors = append(errors, fmt.Sprintf("total methods = %d, want 178", total))
	}
	return errors
}

// Lookup returns one core's entry.
func Lookup(core string) (Entry, bool) {
	for _, entry := range Entries {
		if entry.Core == core {
			return entry, true
		}
	}
	return Entry{}, false
}
