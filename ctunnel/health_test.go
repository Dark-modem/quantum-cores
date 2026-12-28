package ctunnel

import "testing"

func end() map[string]interface{} {
	return map[string]interface{}{
		"process_alive": true, "interface_up": true, "data_plane_ok": true,
	}
}

func healthBase() map[string]interface{} {
	return map[string]interface{}{
		"contract_version": float64(1), "core": "ctunnel", "tunnel_status": "up",
		"ends":        map[string]interface{}{"iran": end(), "foreign": end()},
		"observed_at": "2026-12-28T02:05:00Z", "source": "agent",
		"metrics": map[string]interface{}{"rtt_ms": float64(42)},
	}
}

func TestHealthValidUp(t *testing.T) {
	if errors := ValidateHealth(healthBase()); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestHealthUpWithoutDataPlaneRejected(t *testing.T) {
	p := healthBase()
	p["ends"].(map[string]interface{})["foreign"].(map[string]interface{})["data_plane_ok"] = false
	if len(ValidateHealth(p)) == 0 {
		t.Fatal("expected error")
	}
}

func TestHealthDownRequiresCause(t *testing.T) {
	p := healthBase()
	p["tunnel_status"] = "down"
	p["metrics"] = nil
	if len(ValidateHealth(p)) == 0 {
		t.Fatal("expected error")
	}
}

func TestHealthPermissionDeniedExtension(t *testing.T) {
	p := healthBase()
	p["tunnel_status"] = "down"
	p["metrics"] = nil
	p["failure_cause"] = "permission_denied"
	if errors := ValidateHealth(p); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestHealthUnknownStatusRejected(t *testing.T) {
	p := healthBase()
	p["tunnel_status"] = "healthy"
	if len(ValidateHealth(p)) == 0 {
		t.Fatal("expected error")
	}
}

func TestHealthMetricsRejectedWhenDown(t *testing.T) {
	p := healthBase()
	p["tunnel_status"] = "down"
	p["failure_cause"] = "link_down"
	if len(ValidateHealth(p)) == 0 {
		t.Fatal("expected error")
	}
}
