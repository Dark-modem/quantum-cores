// Package validatorfuzz holds property checks for the generic core
// config validator rules (quantum-cores PR #24): method_id range,
// secret_ref form, port range, endpoint label bounds, and rejection
// of embedded secrets. Stdlib only; no server test.
package validatorfuzz

import "strings"

// Config mirrors the generic validator input.
type Config struct {
	Core          string
	MethodID      int
	Method        string
	EndpointLabel string
	Port          int
	SecretRef     string
	Embedded      map[string]string
}

// MethodCounts is the per-core method denominator, 178 total.
var MethodCounts = map[string]int{
	"ctunnel": 49, "frp": 16, "backhaul": 8, "rathole": 6,
	"chisel": 1, "wstunnel": 2, "gost": 37, "xray": 17,
	"sing-box": 16, "hysteria": 2, "naive": 1, "waterwall": 18,
	"easytier": 1, "udp2raw": 4,
}

var embeddedSecretFields = map[string]bool{
	"secret": true, "token": true, "password": true,
	"private_key": true, "psk": true,
}

// Validate applies the generic validator rules and returns errors.
func Validate(cfg Config) []string {
	var errors []string
	count, known := MethodCounts[cfg.Core]
	if !known {
		errors = append(errors, "unknown core")
		return errors
	}
	if cfg.MethodID < 1 || cfg.MethodID > count {
		errors = append(errors, "method_id out of range")
	}
	if cfg.Method == "" {
		errors = append(errors, "method required")
	}
	if cfg.EndpointLabel == "" || len(cfg.EndpointLabel) > 128 {
		errors = append(errors, "endpoint_label required, max 128")
	}
	if cfg.Port != 0 && (cfg.Port < 1024 || cfg.Port > 65535) {
		errors = append(errors, "port out of range")
	}
	if cfg.SecretRef != "" && !strings.HasPrefix(cfg.SecretRef, "secret://") {
		errors = append(errors, "secret_ref must be secret://")
	}
	for field := range cfg.Embedded {
		if embeddedSecretFields[field] {
			errors = append(errors, "embedded secret field: "+field)
		}
	}
	return errors
}
