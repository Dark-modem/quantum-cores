// Package hardening holds the easytier hardening contract. Mesh is not point-to-point; public shared nodes and external discovery default off; a relayed path is degraded or failover, never plain up.
// Validated without any server execution. Stdlib only.
package hardening

import "strings"

// Config is one easytier instance configuration. Secrets are
// referenced, never embedded.
type Config struct {
	MethodID      int
	Method        string
	EndpointLabel string
	Port          int
	SecretRef     string
	Arch          string
}

// Validate applies the easytier hardening rules.
func Validate(cfg Config) []string {
	var errors []string
	if cfg.MethodID < 1 || cfg.MethodID > 1 {
		errors = append(errors, "method_id out of range")
	}
	if cfg.Method == "" {
		errors = append(errors, "method required")
	}
	if cfg.EndpointLabel == "" || len(cfg.EndpointLabel) > 128 {
		errors = append(errors, "endpoint_label required, max 128")
	}
	if cfg.Port < 1024 || cfg.Port > 65535 {
		errors = append(errors, "port required 1024-65535")
	}
	if cfg.SecretRef != "" && !strings.HasPrefix(cfg.SecretRef, "secret://") {
		errors = append(errors, "secret_ref must be secret://")
	}
	if cfg.Arch != "" && cfg.Arch != "linux-amd64" && cfg.Arch != "linux-arm64" {
		errors = append(errors, "arch_unsupported")
	}
	if cfg.Method != "easytier-mesh" {
		errors = append(errors, "method must be easytier-mesh")
	}
	return errors
}
