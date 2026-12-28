// Package driver is the ctunnel driver skeleton: it executes the
// lifecycle and health contracts (quantum-cores PRs #4 and #7) with an
// injectable process runner, so no server test is needed. Stdlib only.
package driver

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// State is a lifecycle state (contract: available, installing,
// installed, running, error, unavailable, uninstalled).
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

// Cause is a failure cause from the shared taxonomy.
type Cause string

const (
	ProcessDied       Cause = "process_died"
	ConfigInvalid     Cause = "config_invalid"
	PermissionDenied  Cause = "permission_denied"
	MethodUnsupported Cause = "method_unsupported"
	UnknownCause      Cause = "unknown"
)

// Config is the validated ctunnel instance configuration. Secrets are
// referenced, never embedded.
type Config struct {
	MethodID      int
	Method        string
	EndpointLabel string
	Port          int
	InnerMTU      int
	SecretRef     string
}

// Validate is pure: it never touches the process or the network.
func Validate(cfg Config) error {
	if cfg.MethodID < 1 || cfg.MethodID > 49 {
		return fmt.Errorf("%s: method_id out of range", ConfigInvalid)
	}
	if cfg.Method == "" {
		return fmt.Errorf("%s: method required", ConfigInvalid)
	}
	if cfg.EndpointLabel == "" || len(cfg.EndpointLabel) > 128 {
		return fmt.Errorf("%s: endpoint_label required", ConfigInvalid)
	}
	if cfg.Port != 0 && (cfg.Port < 1024 || cfg.Port > 65535) {
		return fmt.Errorf("%s: port out of range", ConfigInvalid)
	}
	if cfg.InnerMTU != 0 && (cfg.InnerMTU < 576 || cfg.InnerMTU > 9000) {
		return fmt.Errorf("%s: inner_mtu out of range", ConfigInvalid)
	}
	if cfg.SecretRef != "" && !strings.HasPrefix(cfg.SecretRef, "secret://") {
		return fmt.Errorf("%s: secret_ref must be secret://", ConfigInvalid)
	}
	return nil
}

// Runner abstracts process control for tests; production wiring is a
// later lab-phase step and is never exercised against a server here.
type Runner interface {
	EnsureBinary() error
	Start(cfg Config) error
	Stop() error
	Alive() bool
}

// Driver holds one ctunnel instance lifecycle.
type Driver struct {
	runner Runner
	state  State
	cfg    Config
	cause  Cause
}

// New returns a driver in the available state.
func New(runner Runner) *Driver {
	return &Driver{runner: runner, state: Available}
}

// State returns the current lifecycle state.
func (d *Driver) State() State { return d.state }

// Cause returns the last failure cause, if any.
func (d *Driver) Cause() Cause { return d.cause }

// EnsureBinary verifies the artifact (SHA-256 and signature,
// fail-closed in the production runner) before any start.
func (d *Driver) EnsureBinary() error {
	if d.state == Installed || d.state == Running {
		return nil // idempotent
	}
	if d.state != Available && d.state != ErrorState {
		return fmt.Errorf("%s: EnsureBinary from %s", ConfigInvalid, d.state)
	}
	d.state = Installing
	if err := d.runner.EnsureBinary(); err != nil {
		d.state, d.cause = ErrorState, UnknownCause
		return err
	}
	d.state = Installed
	return nil
}

// Start requires EnsureBinary first; starting before it is forbidden.
func (d *Driver) Start(cfg Config) error {
	if err := Validate(cfg); err != nil {
		return err
	}
	if d.state == Running {
		return nil // idempotent
	}
	if d.state != Installed {
		return fmt.Errorf("%s: Start before EnsureBinary", ConfigInvalid)
	}
	if err := d.runner.Start(cfg); err != nil {
		d.state, d.cause = ErrorState, ProcessDied
		return err
	}
	d.cfg, d.state = cfg, Running
	return nil
}

// Stop is idempotent and cleans kernel/iptables state in the runner.
func (d *Driver) Stop() error {
	if d.state != Running {
		return nil
	}
	if err := d.runner.Stop(); err != nil {
		d.state, d.cause = ErrorState, UnknownCause
		return err
	}
	d.state = Installed
	return nil
}

// Reload validates first; an invalid config leaves the running
// instance untouched.
func (d *Driver) Reload(cfg Config) error {
	if err := Validate(cfg); err != nil {
		return err
	}
	if d.state != Running {
		return errors.New(string(ConfigInvalid) + ": Reload while not running")
	}
	if err := d.runner.Stop(); err != nil {
		d.state, d.cause = ErrorState, UnknownCause
		return err
	}
	if err := d.runner.Start(cfg); err != nil {
		d.state, d.cause = ErrorState, ProcessDied
		return err
	}
	d.cfg = cfg
	return nil
}

// Uninstall is forbidden while running and never removes shared secrets.
func (d *Driver) Uninstall() error {
	if d.state == Running {
		return errors.New(string(ConfigInvalid) + ": Uninstall while running")
	}
	d.state = Uninstalled
	return nil
}

// EndHealth is one tunnel end's health observation.
type EndHealth struct {
	End         string // "iran" or "foreign"
	DataPlaneOK bool
	ObservedAt  time.Time
}

// Health derives the canonical tunnel status: observed over lifecycle
// over desired; up requires data-plane observation on both ends; a
// stale observation falls back to unknown.
func Health(ends []EndHealth, desiredOn bool, now time.Time, staleAfter time.Duration) string {
	if len(ends) != 2 {
		return "unknown"
	}
	seen := map[string]bool{}
	for _, end := range ends {
		if end.End != "iran" && end.End != "foreign" {
			return "unknown"
		}
		seen[end.End] = true
		if now.Sub(end.ObservedAt) > staleAfter {
			return "unknown"
		}
	}
	if !seen["iran"] || !seen["foreign"] {
		return "unknown"
	}
	if !desiredOn {
		return "disabled"
	}
	ok := 0
	for _, end := range ends {
		if end.DataPlaneOK {
			ok++
		}
	}
	switch ok {
	case 2:
		return "up"
	case 1:
		return "degraded"
	default:
		return "down"
	}
}
