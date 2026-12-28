package hardening

import "testing"

func validConfig() Config {
	return Config{MethodID: 1, Method: "vless+tcp+reality",
		EndpointLabel: "dc-ir-1", Port: 8080,
		SecretRef: "secret://xray/key", Arch: "linux-amd64"}
}

func TestValidConfig(t *testing.T) {
	if errors := Validate(validConfig()); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestMethodIDBounds(t *testing.T) {
	cfg := validConfig()
	cfg.MethodID = 17 + 1
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
	cfg.MethodID = 0
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
}

func TestEmbeddedSecretRejected(t *testing.T) {
	cfg := validConfig()
	cfg.SecretRef = "plaintext"
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
}

func TestPortBounds(t *testing.T) {
	for _, port := range []int{0, 1023, 65536} {
		cfg := validConfig()
		cfg.Port = port
		if len(Validate(cfg)) == 0 {
			t.Fatalf("port %d accepted", port)
		}
	}
}

func TestArchAllowlist(t *testing.T) {
	cfg := validConfig()
	cfg.Arch = "windows-amd64"
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
}
