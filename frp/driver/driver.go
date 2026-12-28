// Package driver is the frp driver skeleton: lifecycle and health
// contracts with an injectable runner, no server test. frp up requires
// the control channel plus data-plane observation; auth token and
// stcp/sudp secretKey are referenced, never embedded. Stdlib only.
package driver

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// State is a lifecycle state.
type State string

const (
	Available   State = "available"
	Installing  State = "installing"
	Installed   State = "installed"
	Running     State = "running"
	ErrorState  State = "error"
	Unavailable State = "unavailable"
	Uninstalled State = "uninstalled"
)

// Config is the validated frp instance configuration.
type Config struct {
	MethodID      int
	Method        string
	EndpointLabel string
	Port          int
	SecretRef     string
}

// Validate is pure.
func Validate(cfg Config) error {
	if cfg.MethodID < 1 || cfg.MethodID > 16 {
		return errors.New("config_invalid: method_id out of range")
	}
	if cfg.Method == "" {
		return errors.New("config_invalid: method required")
	}
	if cfg.EndpointLabel == "" || len(cfg.EndpointLabel) > 128 {
		return errors.New("config_invalid: endpoint_label required")
	}
	if cfg.Port < 1024 || cfg.Port > 65535 {
		return errors.New("config_invalid: port required 1024-65535")
	}
	if cfg.SecretRef != "" && !strings.HasPrefix(cfg.SecretRef, "secret://") {
		return errors.New("config_invalid: secret_ref must be secret://")
	}
	return nil
}

// Runner abstracts process control for tests.
type Runner interface {
	EnsureBinary() error
	Start(cfg Config) error
	Stop() error
	ControlChannelUp() bool
}

// Driver holds one frp instance lifecycle.
type Driver struct {
	runner Runner
	state  State
	cfg    Config
}

// New returns a driver in the available state.
func New(runner Runner) *Driver { return &Driver{runner: runner, state: Available} }

// State returns the current lifecycle state.
func (d *Driver) State() State { return d.state }

// EnsureBinary is idempotent once installed or running.
func (d *Driver) EnsureBinary() error {
	if d.state == Installed || d.state == Running {
		return nil
	}
	if d.state != Available && d.state != ErrorState {
		return fmt.Errorf("config_invalid: EnsureBinary from %s", d.state)
	}
	d.state = Installing
	if err := d.runner.EnsureBinary(); err != nil {
		d.state = ErrorState
		return err
	}
	d.state = Installed
	return nil
}

// Start requires EnsureBinary first.
func (d *Driver) Start(cfg Config) error {
	if err := Validate(cfg); err != nil {
		return err
	}
	if d.state == Running {
		return nil
	}
	if d.state != Installed {
		return errors.New("config_invalid: Start before EnsureBinary")
	}
	if err := d.runner.Start(cfg); err != nil {
		d.state = ErrorState
		return err
	}
	d.cfg, d.state = cfg, Running
	return nil
}

// Stop is idempotent.
func (d *Driver) Stop() error {
	if d.state != Running {
		return nil
	}
	if err := d.runner.Stop(); err != nil {
		d.state = ErrorState
		return err
	}
	d.state = Installed
	return nil
}

// Reload validates first; invalid config leaves the instance untouched.
func (d *Driver) Reload(cfg Config) error {
	if err := Validate(cfg); err != nil {
		return err
	}
	if d.state != Running {
		return errors.New("config_invalid: Reload while not running")
	}
	if err := d.runner.Stop(); err != nil {
		d.state = ErrorState
		return err
	}
	if err := d.runner.Start(cfg); err != nil {
		d.state = ErrorState
		return err
	}
	d.cfg = cfg
	return nil
}

// Uninstall is forbidden while running.
func (d *Driver) Uninstall() error {
	if d.state == Running {
		return errors.New("config_invalid: Uninstall while running")
	}
	d.state = Uninstalled
	return nil
}

// Health derives canonical status: up requires control channel plus
// data-plane observation on both ends; stale falls back to unknown.
func (d *Driver) Health(iranOK, foreignOK bool, observedAt, now time.Time, staleAfter time.Duration) string {
	if now.Sub(observedAt) > staleAfter {
		return "unknown"
	}
	if d.state != Running {
		return "down"
	}
	if !d.runner.ControlChannelUp() {
		return "down"
	}
	switch {
	case iranOK && foreignOK:
		return "up"
	case iranOK || foreignOK:
		return "degraded"
	default:
		return "down"
	}
}
