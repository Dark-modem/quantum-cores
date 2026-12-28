package registry

import "testing"

func TestCoverage14Cores178Methods(t *testing.T) {
	if errors := Validate(Entries); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
	if len(Entries) != 14 {
		t.Fatalf("cores = %d, want 14", len(Entries))
	}
	total := 0
	for _, entry := range Entries {
		total += entry.MethodCount
	}
	if total != 178 {
		t.Fatalf("methods = %d, want 178", total)
	}
}

func TestOnlyCtunnelEnabled(t *testing.T) {
	var enabled []string
	for _, entry := range Entries {
		if entry.CanEnable {
			enabled = append(enabled, entry.Core)
		}
	}
	if len(enabled) != 1 || enabled[0] != "ctunnel" {
		t.Fatalf("enabled = %v, want [ctunnel]", enabled)
	}
}

func TestMissingCoreRejected(t *testing.T) {
	if len(Validate(Entries[:13])) == 0 {
		t.Fatal("expected error")
	}
}

func TestDuplicateRejected(t *testing.T) {
	entries := append([]Entry{}, Entries...)
	entries[1].Core = entries[0].Core
	if len(Validate(entries)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLookup(t *testing.T) {
	entry, ok := Lookup("udp2raw")
	if !ok || entry.MethodCount != 4 {
		t.Fatalf("lookup udp2raw = %+v, %v", entry, ok)
	}
	if _, ok := Lookup("unknown-core"); ok {
		t.Fatal("expected not found")
	}
}
