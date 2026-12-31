package hardening

import "testing"

// Method 1 (6to4) has needs_port=false in the manifest, so Port is 0.
func validConfig() Config {
	return Config{MethodID: 1, Method: "6to4",
		EndpointLabel: "dc-ir-1", Port: 0,
		SecretRef: "secret://ctunnel/key", Arch: "linux-amd64"}
}

func TestValidConfig(t *testing.T) {
	if errors := Validate(validConfig()); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestMethodIDBounds(t *testing.T) {
	cfg := validConfig()
	cfg.MethodID = 49 + 1
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
	cfg.MethodID = 0
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMethodNameBoundToID(t *testing.T) {
	cfg := validConfig()
	cfg.Method = "gre"
	if len(Validate(cfg)) == 0 {
		t.Fatal("mismatched method name accepted")
	}
	cfg.Method = ""
	if len(Validate(cfg)) == 0 {
		t.Fatal("empty method name accepted")
	}
}

func TestPortOnlyForNeedsPortMethods(t *testing.T) {
	cfg := validConfig()
	cfg.Port = 8080
	if len(Validate(cfg)) == 0 {
		t.Fatal("port accepted for no-port method")
	}
	// Method 9 (wireguard) needs a port.
	cfg = validConfig()
	cfg.MethodID = 9
	cfg.Method = "wireguard"
	for _, port := range []int{0, 1023, 65536} {
		cfg.Port = port
		if len(Validate(cfg)) == 0 {
			t.Fatalf("port %d accepted for needs_port method", port)
		}
	}
	cfg.Port = 51820
	if errors := Validate(cfg); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestEndpointLabelRejectsIP(t *testing.T) {
	for _, label := range []string{"192.0.2.1", "2001:db8::1", "[2001:db8::1]"} {
		cfg := validConfig()
		cfg.EndpointLabel = label
		if len(Validate(cfg)) == 0 {
			t.Fatalf("IP label %q accepted", label)
		}
	}
}

func TestEmbeddedSecretRejected(t *testing.T) {
	for _, ref := range []string{"plaintext", "secret://", "secret://a b", "secret://a\tb"} {
		cfg := validConfig()
		cfg.SecretRef = ref
		if len(Validate(cfg)) == 0 {
			t.Fatalf("secret ref %q accepted", ref)
		}
	}
}

func TestArchRequiredAndAllowlisted(t *testing.T) {
	for _, arch := range []string{"", "windows-amd64"} {
		cfg := validConfig()
		cfg.Arch = arch
		if len(Validate(cfg)) == 0 {
			t.Fatalf("arch %q accepted", arch)
		}
	}
}

func TestCatalogComplete(t *testing.T) {
	if len(methods) != 49 {
		t.Fatalf("expected 49 methods, got %d", len(methods))
	}
	noPort := 0
	for id := 1; id <= 49; id++ {
		info, ok := methods[id]
		if !ok || info.name == "" {
			t.Fatalf("method %d missing", id)
		}
		if !info.needsPort {
			noPort++
		}
	}
	if noPort != 18 {
		t.Fatalf("expected 18 no-port methods, got %d", noPort)
	}
}

func TestChecklistCtunnelSpecific(t *testing.T) {
	if len(Checklist()) < 8 {
		t.Fatalf("checklist too short: %d", len(Checklist()))
	}
}

// TW-CORE-12 QA follow-up: IP-with-port/prefix and malformed labels.
func TestEndpointLabelRejectsIPForms(t *testing.T) {
	for _, label := range []string{"192.0.2.1:443", "192.0.2.1/32",
		" dc-ir-1", "dc ir 1", "-dc", "dc-", "dc..ir", "[dc-ir-1]"} {
		cfg := validConfig()
		cfg.EndpointLabel = label
		if len(Validate(cfg)) == 0 {
			t.Fatalf("label %q accepted", label)
		}
	}
}

// TW-CORE-12 QA follow-up: traversal / absolute secret references.
func TestSecretRefRejectsTraversal(t *testing.T) {
	for _, ref := range []string{"secret://../x", "secret:///x",
		"secret://a//b", "secret://a/./b", "secret://a/", `secret://a\b`,
		"secret://a?b", "secret://a#b"} {
		cfg := validConfig()
		cfg.SecretRef = ref
		if len(Validate(cfg)) == 0 {
			t.Fatalf("secret ref %q accepted", ref)
		}
	}
}

// TW-CORE-12 QA follow-up: mutating the returned checklist must not
// mutate the contract.
func TestChecklistReturnsCopy(t *testing.T) {
	got := Checklist()
	got[0] = "mutated"
	if Checklist()[0] == "mutated" {
		t.Fatal("checklist is mutable by callers")
	}
}

// TW-CORE-14 finalisation: all-numeric and non-ASCII labels, and
// dot-edged secret segments, are rejected.
func TestEndpointLabelRejectsNumericAndNonASCII(t *testing.T) {
	for _, label := range []string{"2130706433", "999.999.999.999",
		"123.456", "dc-ır-1", "dc.-ir", "dc.ir-", "_dc", "dc_"} {
		cfg := validConfig()
		cfg.EndpointLabel = label
		if len(Validate(cfg)) == 0 {
			t.Fatalf("label %q accepted", label)
		}
	}
	cfg := validConfig()
	cfg.EndpointLabel = "dc-ir-1.example"
	if errors := Validate(cfg); len(errors) != 0 {
		t.Fatalf("plain dotted label rejected: %v", errors)
	}
}

func TestSecretRefRejectsDotEdgedSegments(t *testing.T) {
	for _, ref := range []string{"secret://.hidden", "secret://a./b",
		"secret://a../b", "secret://.../x", "secret://-a/b",
		"secret://a-/b"} {
		cfg := validConfig()
		cfg.SecretRef = ref
		if len(Validate(cfg)) == 0 {
			t.Fatalf("secret ref %q accepted", ref)
		}
	}
	cfg := validConfig()
	cfg.SecretRef = "secret://ctunnel/key.v1"
	if errors := Validate(cfg); len(errors) != 0 {
		t.Fatalf("plain dotted secret ref rejected: %v", errors)
	}
}
