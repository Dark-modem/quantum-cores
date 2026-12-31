package driver

import (
	"errors"
	"testing"
	"time"
)

type fakeRunner struct{ alive, failStart bool }

func (f *fakeRunner) EnsureBinary() error { return nil }
func (f *fakeRunner) Start(Config) error {
	if f.failStart {
		return errors.New("boom")
	}
	f.alive = true
	return nil
}
func (f *fakeRunner) Stop() error  { f.alive = false; return nil }
func (f *fakeRunner) Alive() bool  { return f.alive }

func validConfig() Config {
	return Config{MethodID: 1, Method: "6to4", EndpointLabel: "dc-ir-1",
		Port: 51820, InnerMTU: 1400, SecretRef: "secret://ctunnel/key"}
}

func TestLifecycleHappyPath(t *testing.T) {
	d := New(&fakeRunner{})
	if err := d.EnsureBinary(); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(validConfig()); err != nil {
		t.Fatal(err)
	}
	if d.State() != Running {
		t.Fatalf("state = %s", d.State())
	}
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := d.Uninstall(); err != nil {
		t.Fatal(err)
	}
}

func TestStartBeforeEnsureForbidden(t *testing.T) {
	d := New(&fakeRunner{})
	if err := d.Start(validConfig()); err == nil {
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

func TestReloadInvalidLeavesRunning(t *testing.T) {
	d := New(&fakeRunner{})
	_ = d.EnsureBinary()
	_ = d.Start(validConfig())
	bad := validConfig()
	bad.SecretRef = "plaintext"
	if err := d.Reload(bad); err == nil {
		t.Fatal("expected error")
	}
	if d.State() != Running {
		t.Fatalf("state = %s, want running", d.State())
	}
}

func TestValidateRejectsEmbeddedSecretRef(t *testing.T) {
	cfg := validConfig()
	cfg.SecretRef = "hunter2"
	if err := Validate(cfg); err == nil {
		t.Fatal("expected error")
	}
}

func TestHealthUpRequiresBothEnds(t *testing.T) {
	now := time.Now()
	ends := []EndHealth{
		{End: "iran", DataPlaneOK: true, ObservedAt: now},
		{End: "foreign", DataPlaneOK: true, ObservedAt: now},
	}
	if got := Health(ends, true, now, 30*time.Second); got != "up" {
		t.Fatalf("health = %s, want up", got)
	}
	ends[1].DataPlaneOK = false
	if got := Health(ends, true, now, 30*time.Second); got != "degraded" {
		t.Fatalf("health = %s, want degraded", got)
	}
	ends[0].DataPlaneOK = false
	if got := Health(ends, true, now, 30*time.Second); got != "down" {
		t.Fatalf("health = %s, want down", got)
	}
}

func TestHealthStaleIsUnknown(t *testing.T) {
	now := time.Now()
	ends := []EndHealth{
		{End: "iran", DataPlaneOK: true, ObservedAt: now.Add(-time.Minute)},
		{End: "foreign", DataPlaneOK: true, ObservedAt: now},
	}
	if got := Health(ends, true, now, 30*time.Second); got != "unknown" {
		t.Fatalf("health = %s, want unknown", got)
	}
}
