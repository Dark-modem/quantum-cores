package driver

import (
	"errors"
	"testing"
	"time"
)

type fakeRunner struct{ failStart bool }

func (f *fakeRunner) EnsureBinary() error { return nil }
func (f *fakeRunner) Start(Config) error {
	if f.failStart {
		return errors.New("boom")
	}
	return nil
}
func (f *fakeRunner) Stop() error { return nil }

func validConfig() Config {
	return Config{MethodID: 1, Method: "easytier-mesh", EndpointLabel: "dc-ir-1",
		Port: 11010, SecretRef: "secret://easytier/key"}
}

func TestLifecycleHappyPath(t *testing.T) {
	d := New(&fakeRunner{})
	if err := d.EnsureBinary(); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(validConfig()); err != nil {
		t.Fatal(err)
	}
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := d.Uninstall(); err != nil {
		t.Fatal(err)
	}
}

func TestStartBeforeEnsureForbidden(t *testing.T) {
	if err := New(&fakeRunner{}).Start(validConfig()); err == nil {
		t.Fatal("expected error")
	}
}

func TestUninstallWhileRunningForbidden(t *testing.T) {
	d := New(&fakeRunner{})
	_ = d.EnsureBinary()
	_ = d.Start(validConfig())
	if err := d.Uninstall(); err == nil {
		t.Fatal("expected error")
	}
}

func TestHealthBothEnds(t *testing.T) {
	d := New(&fakeRunner{})
	_ = d.EnsureBinary()
	_ = d.Start(validConfig())
	now := time.Now()
	if got := d.Health(true, true, now, now, 30*time.Second); got != "up" {
		t.Fatalf("health = %s, want up", got)
	}
	if got := d.Health(true, false, now, now, 30*time.Second); got != "degraded" {
		t.Fatalf("health = %s, want degraded", got)
	}
}

func TestHealthStaleIsUnknown(t *testing.T) {
	d := New(&fakeRunner{})
	_ = d.EnsureBinary()
	_ = d.Start(validConfig())
	now := time.Now()
	got := d.Health(true, true, now.Add(-time.Minute), now, 30*time.Second)
	if got != "unknown" {
		t.Fatalf("health = %s, want unknown", got)
	}
}
