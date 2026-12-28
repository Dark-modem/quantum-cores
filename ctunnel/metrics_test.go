package ctunnel

import "testing"

func metricsBase() map[string]interface{} {
	return map[string]interface{}{
		"contract_version": float64(1), "core": "ctunnel", "tunnel_status": "up",
		"observed_at": "2026-12-28T02:07:00Z", "source": "agent",
		"metrics": map[string]interface{}{
			"wire_bytes_rx": float64(1024), "rtt_ms": float64(42),
			"loss_pct": 0.5,
			"jitter_ms": map[string]interface{}{
				"value": nil, "null_reason": "not_measured"},
		},
	}
}

func TestMetricsValid(t *testing.T) {
	if errors := ValidateMetrics(metricsBase()); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestMetricsBareNullRejected(t *testing.T) {
	p := metricsBase()
	p["metrics"] = map[string]interface{}{"rtt_ms": nil}
	if len(ValidateMetrics(p)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMetricsSentinelRejected(t *testing.T) {
	p := metricsBase()
	p["metrics"] = map[string]interface{}{"rtt_ms": float64(-1)}
	if len(ValidateMetrics(p)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMetricsUnknownRejected(t *testing.T) {
	p := metricsBase()
	p["metrics"] = map[string]interface{}{"cpu_pct": float64(10)}
	if len(ValidateMetrics(p)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMetricsLossOver100Rejected(t *testing.T) {
	p := metricsBase()
	p["metrics"] = map[string]interface{}{"loss_pct": float64(101)}
	if len(ValidateMetrics(p)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMetricsHiddenWhenDown(t *testing.T) {
	p := metricsBase()
	p["tunnel_status"] = "down"
	if len(ValidateMetrics(p)) == 0 {
		t.Fatal("expected error")
	}
}
