// Package hardening holds the chisel/wstunnel hardening contract:
// carrier plus remote ports, port-collision handling, HTTP/WS upgrade
// and TLS/SNI verification, and wstunnel UDP idle-timeout behavior.
// Validated without any server execution. Stdlib only.
package hardening

import "strings"

// Config is one chisel or wstunnel instance configuration. Secrets
// are referenced, never embedded.
type Config struct {
	Core          string // chisel or wstunnel
	Method        string // reverse-tcp or reverse-udp (wstunnel only)
	EndpointLabel string
	CarrierPort   int
	RemotePort    int
	TLS           bool
	SNI           string
	SecretRef     string
	UDPIdleSecs   int
}

// Validate applies the hardening rules and returns violations.
func Validate(cfg Config) []string {
	var errors []string
	if cfg.Core != "chisel" && cfg.Core != "wstunnel" {
		errors = append(errors, "core must be chisel or wstunnel")
	}
	if cfg.Method != "reverse-tcp" && cfg.Method != "reverse-udp" {
		errors = append(errors, "method must be reverse-tcp or reverse-udp")
	}
	if cfg.Core == "chisel" && cfg.Method == "reverse-udp" {
		errors = append(errors, "chisel supports reverse-tcp only")
	}
	if cfg.EndpointLabel == "" || len(cfg.EndpointLabel) > 128 {
		errors = append(errors, "endpoint_label required, max 128")
	}
	for name, port := range map[string]int{
		"carrier_port": cfg.CarrierPort, "remote_port": cfg.RemotePort,
	} {
		if port < 1024 || port > 65535 {
			errors = append(errors, name+" required 1024-65535")
		}
	}
	if cfg.CarrierPort == cfg.RemotePort && cfg.CarrierPort != 0 {
		errors = append(errors, "carrier and remote ports must differ")
	}
	if cfg.TLS && cfg.SNI == "" {
		errors = append(errors, "sni required when tls is on; no silent skip-verify")
	}
	if cfg.SecretRef != "" && !strings.HasPrefix(cfg.SecretRef, "secret://") {
		errors = append(errors, "secret_ref must be secret://")
	}
	if cfg.Method == "reverse-udp" {
		if cfg.UDPIdleSecs < 10 || cfg.UDPIdleSecs > 3600 {
			errors = append(errors, "udp idle timeout required 10-3600s")
		}
	}
	return errors
}

// PortCollision reports whether two instances claim the same remote
// port on the same endpoint label.
func PortCollision(a, b Config) bool {
	return a.EndpointLabel == b.EndpointLabel &&
		a.RemotePort == b.RemotePort && a.RemotePort != 0
}

// UpgradeOK checks the HTTP/WS upgrade contract: a websocket upgrade
// requires the upgrade header and, over TLS, a matching SNI.
func UpgradeOK(upgradeHeader string, tls bool, sni, host string) bool {
	if !strings.EqualFold(upgradeHeader, "websocket") {
		return false
	}
	if tls && (sni == "" || sni != host) {
		return false
	}
	return true
}
