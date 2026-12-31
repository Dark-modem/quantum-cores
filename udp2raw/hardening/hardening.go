// Package hardening holds the udp2raw hardening contract. Carrier companion wrapping another core UDP; linux-amd64 only, arm64 is method_unsupported; faketcp iptables RST-drop cleanup on stop.
// Validated without any server execution. Stdlib only.
package hardening

import "strings"

// Config is one udp2raw instance configuration. Secrets are
// referenced, never embedded.
type Config struct {
	MethodID      int
	Method        string
	EndpointLabel string
	Port          int
	SecretRef     string
	Arch          string
}

// Validate applies the udp2raw hardening rules.
func Validate(cfg Config) []string {
	var errors []string
	if cfg.MethodID < 1 || cfg.MethodID > 4 {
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
	if cfg.Arch == "linux-arm64" {
		errors = append(errors, "method_unsupported: udp2raw is linux-amd64 only")
	}
	return errors
}
