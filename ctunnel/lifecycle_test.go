package ctunnel

import "testing"

func step(op, from, to string) map[string]interface{} {
	return map[string]interface{}{"op": op, "from": from, "to": to}
}

func seq(steps ...map[string]interface{}) map[string]interface{} {
	list := make([]interface{}, len(steps))
	for i, s := range steps {
		list[i] = s
	}
	return map[string]interface{}{"transitions": list}
}

func TestLifecycleHappyPath(t *testing.T) {
	happy := seq(
		step("Validate", "available", "available"),
		step("EnsureBinary", "available", "installed"),
		step("Start", "installed", "running"),
		step("Reload", "running", "running"),
		step("Stop", "running", "installed"),
		step("Uninstall", "installed", "uninstalled"),
	)
	if errors := ValidateLifecycle(happy); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestLifecycleStartBeforeInstallForbidden(t *testing.T) {
	if len(ValidateLifecycle(seq(step("Start", "available", "running")))) == 0 {
		t.Fatal("expected error")
	}
}

func TestLifecycleUninstallWhileRunningForbidden(t *testing.T) {
	s := seq(
		step("EnsureBinary", "available", "installed"),
		step("Start", "installed", "running"),
		step("Uninstall", "running", "uninstalled"),
	)
	if len(ValidateLifecycle(s)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLifecycleErrorRecovery(t *testing.T) {
	s := seq(
		step("EnsureBinary", "available", "error"),
		step("EnsureBinary", "error", "installed"),
	)
	if errors := ValidateLifecycle(s); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestLifecycleDiscontinuousRejected(t *testing.T) {
	s := seq(
		step("EnsureBinary", "available", "installed"),
		step("Stop", "running", "installed"),
	)
	if len(ValidateLifecycle(s)) == 0 {
		t.Fatal("expected error")
	}
}

func TestLifecycleUnknownOperationRejected(t *testing.T) {
	if len(ValidateLifecycle(seq(step("Explode", "installed", "error")))) == 0 {
		t.Fatal("expected error")
	}
}
