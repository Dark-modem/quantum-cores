package cores

import "testing"

func end() map[string]interface{} {
	return map[string]interface{}{
		"process_alive": true, "interface_up": true, "data_plane_ok": true,
	}
}

func TestSharedHealthEveryCore(t *testing.T) {
	for _, core := range Cores {
		payload := map[string]interface{}{
			"contract_version": float64(1), "core": core, "tunnel_status": "up",
			"ends":        map[string]interface{}{"iran": end(), "foreign": end()},
			"observed_at": "2026-12-28T04:20:00Z", "source": "agent",
			"metrics": map[string]interface{}{"rtt_ms": float64(42)},
		}
		if errors := ValidateHealth(core, payload); len(errors) != 0 {
			t.Fatalf("%s: expected valid, got %v", core, errors)
		}
		payload["ends"].(map[string]interface{})["foreign"].(map[string]interface{})["data_plane_ok"] = false
		if len(ValidateHealth(core, payload)) == 0 {
			t.Fatalf("%s: up without data plane must fail", core)
		}
	}
}

func TestSharedLogEveryCore(t *testing.T) {
	for _, core := range Cores {
		line := map[string]interface{}{
			"ts": "2026-12-28T04:20:00Z", "level": "info", "core": core,
			"event": "tunnel.up", "instance_id": "tun-1",
			"method_id": float64(1), "tunnel_status": "up",
		}
		if errors := ValidateLogLine(core, line); len(errors) != 0 {
			t.Fatalf("%s: expected valid, got %v", core, errors)
		}
		line["message"] = "peer 203.0.113.7 down"
		if len(ValidateLogLine(core, line)) == 0 {
			t.Fatalf("%s: raw IP leak must fail", core)
		}
	}
}

func TestSharedMetricsEveryCore(t *testing.T) {
	for _, core := range Cores {
		payload := map[string]interface{}{
			"contract_version": float64(1), "core": core, "tunnel_status": "up",
			"observed_at": "2026-12-28T04:20:00Z", "source": "agent",
			"metrics": map[string]interface{}{
				"rtt_ms": float64(42),
				"jitter_ms": map[string]interface{}{
					"value": nil, "null_reason": "not_measured"},
			},
		}
		if errors := ValidateMetrics(core, payload); len(errors) != 0 {
			t.Fatalf("%s: expected valid, got %v", core, errors)
		}
		payload["metrics"] = map[string]interface{}{"rtt_ms": nil}
		if len(ValidateMetrics(core, payload)) == 0 {
			t.Fatalf("%s: bare null must fail", core)
		}
	}
}

func TestSharedLifecycle(t *testing.T) {
	step := func(op, from, to string) map[string]interface{} {
		return map[string]interface{}{"op": op, "from": from, "to": to}
	}
	happy := map[string]interface{}{"transitions": []interface{}{
		step("Validate", "available", "available"),
		step("EnsureBinary", "available", "installed"),
		step("Start", "installed", "running"),
		step("Reload", "running", "running"),
		step("Stop", "running", "installed"),
		step("Uninstall", "installed", "uninstalled"),
	}}
	if errors := ValidateLifecycle(happy); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
	bad := map[string]interface{}{"transitions": []interface{}{
		step("Start", "available", "running"),
	}}
	if len(ValidateLifecycle(bad)) == 0 {
		t.Fatal("start before install must fail")
	}
}

func TestSharedWrongCoreRejected(t *testing.T) {
	payload := map[string]interface{}{
		"contract_version": float64(1), "core": "frp", "tunnel_status": "up",
		"ends":        map[string]interface{}{"iran": end(), "foreign": end()},
		"observed_at": "2026-12-28T04:20:00Z", "source": "agent",
	}
	if len(ValidateHealth("gost", payload)) == 0 {
		t.Fatal("wrong core must fail")
	}
}
