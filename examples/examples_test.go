package examples

import "testing"

func TestChiselHealthExample(t *testing.T) {
	example := HealthExample{Core: "chisel", TunnelStatus: "up",
		ObservedAt: "2026-12-28T12:00:00Z", Source: "agent"}
	if errors := ValidateHealth(example); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestWstunnelHealthExample(t *testing.T) {
	example := HealthExample{Core: "wstunnel", TunnelStatus: "degraded",
		ObservedAt: "2026-12-28T12:00:00Z", Source: "panel_probe"}
	if errors := ValidateHealth(example); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestNoncanonicalHealthRejected(t *testing.T) {
	example := HealthExample{Core: "chisel", TunnelStatus: "online",
		ObservedAt: "2026-12-28T12:00:00Z", Source: "agent"}
	if len(ValidateHealth(example)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLogExamples(t *testing.T) {
	lines := []string{
		`{"ts":"2026-12-28T12:00:00Z","level":"info","core":"chisel","event":"tunnel.up","instance_id":"tun-1","endpoint_label":"dc-ir-1"}`,
		`{"ts":"2026-12-28T12:00:00Z","level":"warn","core":"wstunnel","event":"tunnel.degraded","instance_id":"tun-2","endpoint_label":"dc-eu-1"}`,
	}
	for _, line := range lines {
		if errors := ValidateLogLine(line); len(errors) != 0 {
			t.Fatalf("expected valid, got %v", errors)
		}
	}
}

func TestLogSecretRejected(t *testing.T) {
	line := `{"ts":"2026-12-28T12:00:00Z","level":"info","core":"chisel","event":"tunnel.up","instance_id":"tun-1","token":"abc"}`
	if len(ValidateLogLine(line)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMetricsExamples(t *testing.T) {
	rtt := 42.5
	example := MetricsExample{Core: "wstunnel", TunnelStatus: "up",
		Metrics: map[string]Metric{
			"rtt_ms":     {Value: &rtt},
			"loss_ratio": {Value: nil, NullReason: "not_measured"},
		}}
	if errors := ValidateMetrics(example); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestMetricsWhileDownRejected(t *testing.T) {
	rtt := 42.5
	example := MetricsExample{Core: "chisel", TunnelStatus: "down",
		Metrics: map[string]Metric{"rtt_ms": {Value: &rtt}}}
	if len(ValidateMetrics(example)) == 0 {
		t.Fatal("expected error")
	}
}
