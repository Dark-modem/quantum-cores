package examples

import "testing"

func TestHealthExample(t *testing.T) {
	example := HealthExample{Core: "waterwall", TunnelStatus: "up",
		ObservedAt: "2026-12-28T12:00:00Z", Source: "agent"}
	if errors := ValidateHealth(example); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestNoncanonicalHealthRejected(t *testing.T) {
	example := HealthExample{Core: "waterwall", TunnelStatus: "online",
		ObservedAt: "2026-12-28T12:00:00Z", Source: "agent"}
	if len(ValidateHealth(example)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLogExample(t *testing.T) {
	line := `{"ts":"2026-12-28T12:00:00Z","level":"info","core":"waterwall","event":"tunnel.up","instance_id":"tun-1","endpoint_label":"dc-ir-1"}`
	if errors := ValidateLogLine(line); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestLogSecretRejected(t *testing.T) {
	line := `{"ts":"2026-12-28T12:00:00Z","level":"info","core":"waterwall","event":"tunnel.up","instance_id":"tun-1","token":"abc"}`
	if len(ValidateLogLine(line)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMetricsExample(t *testing.T) {
	rtt := 42.5
	example := MetricsExample{Core: "waterwall", TunnelStatus: "up",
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
	example := MetricsExample{Core: "waterwall", TunnelStatus: "down",
		Metrics: map[string]Metric{"rtt_ms": {Value: &rtt}}}
	if len(ValidateMetrics(example)) == 0 {
		t.Fatal("expected error")
	}
}
