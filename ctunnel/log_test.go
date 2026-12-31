package ctunnel

import "testing"

func logBase() map[string]interface{} {
	return map[string]interface{}{
		"ts": "2026-12-28T02:06:00Z", "level": "info", "core": "ctunnel",
		"event": "tunnel.up", "instance_id": "tun-1", "method_id": float64(9),
		"method": "wireguard", "end": "iran", "tunnel_status": "up",
	}
}

func TestLogValidLine(t *testing.T) {
	if errors := ValidateLogLine(logBase()); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestLogForbiddenSecretField(t *testing.T) {
	line := logBase()
	line["private_key"] = "x"
	if len(ValidateLogLine(line)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLogRawIPv4Leak(t *testing.T) {
	line := logBase()
	line["message"] = "peer 203.0.113.7 down"
	if len(ValidateLogLine(line)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLogRawIPv6Leak(t *testing.T) {
	line := logBase()
	line["message"] = "peer 2001:db8::1 down"
	if len(ValidateLogLine(line)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLogSecretAssignmentInMessage(t *testing.T) {
	line := logBase()
	line["message"] = "password=<redacted>"
	if len(ValidateLogLine(line)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLogDownRequiresCause(t *testing.T) {
	line := logBase()
	line["level"] = "error"
	line["event"] = "tunnel.down"
	line["tunnel_status"] = "down"
	if len(ValidateLogLine(line)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLogPermissionEventMapping(t *testing.T) {
	line := logBase()
	line["level"] = "error"
	line["event"] = "permission.denied"
	line["failure_cause"] = "permission_denied"
	if errors := ValidateLogLine(line); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}
