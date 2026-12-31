package hardening

import "testing"

func validChisel() Config {
	return Config{Core: "chisel", Method: "reverse-tcp",
		EndpointLabel: "dc-ir-1", CarrierPort: 8080, RemotePort: 22022,
		TLS: true, SNI: "carrier.example", SecretRef: "secret://chisel/key"}
}

func validWstunnelUDP() Config {
	return Config{Core: "wstunnel", Method: "reverse-udp",
		EndpointLabel: "dc-eu-1", CarrierPort: 8443, RemotePort: 5353,
		TLS: true, SNI: "carrier.example", SecretRef: "secret://wstunnel/key",
		UDPIdleSecs: 120}
}

func TestValidConfigs(t *testing.T) {
	if errors := Validate(validChisel()); len(errors) != 0 {
		t.Fatalf("chisel: %v", errors)
	}
	if errors := Validate(validWstunnelUDP()); len(errors) != 0 {
		t.Fatalf("wstunnel: %v", errors)
	}
}

func TestChiselUDPRejected(t *testing.T) {
	cfg := validChisel()
	cfg.Method = "reverse-udp"
	cfg.UDPIdleSecs = 120
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
}

func TestPortCollision(t *testing.T) {
	a, b := validChisel(), validChisel()
	if !PortCollision(a, b) {
		t.Fatal("expected collision")
	}
	b.RemotePort = 22023
	if PortCollision(a, b) {
		t.Fatal("unexpected collision")
	}
	cfg := validChisel()
	cfg.RemotePort = cfg.CarrierPort
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error for same carrier/remote port")
	}
}

func TestTLSRequiresSNI(t *testing.T) {
	cfg := validChisel()
	cfg.SNI = ""
	if len(Validate(cfg)) == 0 {
		t.Fatal("expected error")
	}
}

func TestUDPIdleTimeoutBounds(t *testing.T) {
	for _, secs := range []int{0, 9, 3601} {
		cfg := validWstunnelUDP()
		cfg.UDPIdleSecs = secs
		if len(Validate(cfg)) == 0 {
			t.Fatalf("idle %ds accepted", secs)
		}
	}
}

func TestUpgradeContract(t *testing.T) {
	if !UpgradeOK("websocket", true, "carrier.example", "carrier.example") {
		t.Fatal("expected upgrade ok")
	}
	if UpgradeOK("h2c", false, "", "") {
		t.Fatal("expected upgrade rejected")
	}
	if UpgradeOK("websocket", true, "other.example", "carrier.example") {
		t.Fatal("expected SNI mismatch rejected")
	}
}
