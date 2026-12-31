package driver

import (
	"errors"
	"testing"
	"time"
)

type fakeRunner struct{ controlUp, failStart bool }

func (f *fakeRunner) EnsureBinary() error { return nil }
func (f *fakeRunner) Start(Config) error {
	if f.failStart {
		return errors.New("boom")
	}
	f.controlUp = true
	return nil
}
func (f *fakeRunner) Stop() error            { f.controlUp = false; return nil }
func (f *fakeRunner) ControlChannelUp() bool { return f.controlUp }

func validConfig() Config {
	return Config{MethodID: 1, Method: "proxy-tcp", EndpointLabel: "dc-ir-1",
		Port: 7000, SecretRef: "secret://frp/token"}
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

func TestPortRequired(t *testing.T) {
	cfg := validConfig()
	cfg.Port = 0
	if err := Validate(cfg); err == nil {
		t.Fatal("expected error")
	}
}

func TestHealthRequiresControlAndDataPlane(t *testing.T) {
	runner := &fakeRunner{}
	d := New(runner)
	_ = d.EnsureBinary()
	_ = d.Start(validConfig())
	now := time.Now()
	if got := d.Health(true, true, now, now, 30*time.Second); got != "up" {
		t.Fatalf("health = %s, want up", got)
	}
	runner.controlUp = false
	if got := d.Health(true, true, now, now, 30*time.Second); got != "down" {
		t.Fatalf("health = %s, want down", got)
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
