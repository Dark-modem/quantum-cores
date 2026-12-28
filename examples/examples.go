// Package examples holds health/log/metrics example payloads for
// chisel and wstunnel, validated against the shared contract rules
// (quantum-cores PR #19): canonical statuses, structured logs without
// secrets or raw IPs, metrics only in up/degraded/failover with
// null-not-zero. Stdlib only; no server test.
package examples

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var canonicalTunnel = map[string]bool{
	"unknown": true, "provisioning": true, "up": true, "degraded": true,
	"failover": true, "down": true, "recovering": true, "disabled": true,
}

var logLevels = map[string]bool{
	"debug": true, "info": true, "warn": true, "error": true,
}

var forbiddenLogFields = map[string]bool{
	"secret": true, "password": true, "private_key": true, "token": true,
	"psk": true, "authorization": true, "cookie": true,
	"endpoint_ip": true, "peer_ip": true, "client_ip": true,
	"config": true, "env": true,
}

var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// HealthExample is one core health payload.
type HealthExample struct {
	Core         string `json:"core"`
	TunnelStatus string `json:"tunnel_status"`
	ObservedAt   string `json:"observed_at"`
	Source       string `json:"source"`
}

// ValidateHealth checks one health example.
func ValidateHealth(example HealthExample) []string {
	var errors []string
	if example.Core != "chisel" && example.Core != "wstunnel" {
		errors = append(errors, "core must be chisel or wstunnel")
	}
	if !canonicalTunnel[example.TunnelStatus] {
		errors = append(errors, "tunnel_status must be canonical (PR #40)")
	}
	if example.ObservedAt == "" || example.Source == "" {
		errors = append(errors, "observed_at and source required")
	}
	return errors
}

// ValidateLogLine checks one structured JSON log line.
func ValidateLogLine(line string) []string {
	var errors []string
	var fields map[string]interface{}
	if err := json.Unmarshal([]byte(line), &fields); err != nil {
		return []string{"log line must be JSON"}
	}
	for _, required := range []string{"ts", "level", "core", "event", "instance_id"} {
		if _, ok := fields[required]; !ok {
			errors = append(errors, fmt.Sprintf("missing field: %s", required))
		}
	}
	if level, _ := fields["level"].(string); !logLevels[level] {
		errors = append(errors, "level must be debug/info/warn/error")
	}
	for key, value := range fields {
		if forbiddenLogFields[key] {
			errors = append(errors, fmt.Sprintf("forbidden field: %s", key))
		}
		if text, ok := value.(string); ok {
			if ipv4Re.MatchString(text) {
				errors = append(errors, "raw IP in log line")
			}
			if strings.HasPrefix(text, "secret://") {
				errors = append(errors, "secret_ref target in log line")
			}
		}
	}
	return errors
}

// Metric is one metrics value; unmeasured is null with a reason.
type Metric struct {
	Value      *float64 `json:"value"`
	NullReason string   `json:"null_reason,omitempty"`
}

// MetricsExample is one metrics payload.
type MetricsExample struct {
	Core         string            `json:"core"`
	TunnelStatus string            `json:"tunnel_status"`
	Metrics      map[string]Metric `json:"metrics"`
}

// ValidateMetrics checks metrics-only states and null-not-zero.
func ValidateMetrics(example MetricsExample) []string {
	var errors []string
	if example.TunnelStatus != "up" && example.TunnelStatus != "degraded" &&
		example.TunnelStatus != "failover" {
		if len(example.Metrics) != 0 {
			errors = append(errors, "metrics only in up/degraded/failover")
		}
	}
	for name, metric := range example.Metrics {
		if metric.Value == nil && metric.NullReason == "" {
			errors = append(errors, fmt.Sprintf("%s: null needs null_reason", name))
		}
		if metric.Value != nil && *metric.Value == -1 {
			errors = append(errors, fmt.Sprintf("%s: sentinel -1 forbidden", name))
		}
	}
	return errors
}
