package cores

import (
	"fmt"
	"sort"
)

// Shared metrics validator for all 14 cores, based on the shared core
// contract (PR #19) and the ctunnel template (PR #6/#22).
type metricSpec struct {
	unit string
	max  float64
}

var metricSpecs = map[string]metricSpec{
	"wire_bytes_rx":    {unit: "bytes"},
	"wire_bytes_tx":    {unit: "bytes"},
	"payload_bytes_rx": {unit: "bytes"},
	"payload_bytes_tx": {unit: "bytes"},
	"packets_rx":       {unit: "packets"},
	"packets_tx":       {unit: "packets"},
	"reconnects":       {unit: "count"},
	"uptime_s":         {unit: "seconds"},
	"rtt_ms":           {unit: "milliseconds"},
	"jitter_ms":        {unit: "milliseconds"},
	"loss_pct":         {unit: "percent", max: 100},
	"throughput_bps":   {unit: "bits_per_second"},
}

var nullReasons = map[string]bool{
	"not_measured": true, "method_unsupported": true,
	"probe_failed": true, "stale": true,
}

// ValidateMetrics checks a metrics payload; empty result means valid.
func ValidateMetrics(core string, payload map[string]interface{}) []string {
	var errors []string
	if payload == nil {
		return []string{"payload must be a JSON object"}
	}
	if v, ok := asInt(payload["contract_version"]); !ok || v != 1 {
		errors = append(errors, "contract_version must be 1")
	}
	if payload["core"] != core {
		errors = append(errors, fmt.Sprintf("core must be '%s'", core))
	}
	status, _ := payload["tunnel_status"].(string)
	if !tunnelStatuses[status] {
		errors = append(errors, "tunnel_status must be a canonical PR #40 value")
	}
	if observed, _ := payload["observed_at"].(string); observed == "" {
		errors = append(errors, "observed_at (RFC 3339 UTC) required")
	}
	if source, _ := payload["source"].(string); !healthSources[source] {
		errors = append(errors, "source must be agent/panel_probe/benchmark/lab")
	}
	metrics, ok := payload["metrics"].(map[string]interface{})
	if !ok {
		return append(errors, "metrics must be an object")
	}
	if len(metrics) > 0 &&
		status != "up" && status != "degraded" && status != "failover" {
		errors = append(errors, "metrics display only in up/degraded/failover")
	}
	names := make([]string, 0, len(metrics))
	for name := range metrics {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := metrics[name]
		spec, known := metricSpecs[name]
		if !known {
			errors = append(errors, fmt.Sprintf("unknown metric: %s", name))
			continue
		}
		if obj, isObj := value.(map[string]interface{}); isObj {
			if obj["value"] != nil {
				errors = append(errors, fmt.Sprintf(
					"%s: object form must carry value null", name))
			}
			if reason, _ := obj["null_reason"].(string); !nullReasons[reason] {
				errors = append(errors, fmt.Sprintf(
					"%s: null_reason must be a declared reason", name))
			}
			continue
		}
		if value == nil {
			errors = append(errors, fmt.Sprintf(
				"%s: bare null not allowed, use null_reason form", name))
			continue
		}
		number, isNumber := value.(float64)
		if !isNumber {
			errors = append(errors, fmt.Sprintf("%s: must be a number", name))
			continue
		}
		if number < 0 {
			errors = append(errors, fmt.Sprintf(
				"%s: below min 0 %s", name, spec.unit))
		}
		if spec.max > 0 && number > spec.max {
			errors = append(errors, fmt.Sprintf(
				"%s: above max %v %s", name, spec.max, spec.unit))
		}
		if number == -1 {
			errors = append(errors, fmt.Sprintf(
				"%s: sentinel -1 forbidden, use null form", name))
		}
	}
	return errors
}
