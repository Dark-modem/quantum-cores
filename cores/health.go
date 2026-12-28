package cores

import (
	"fmt"
	"sort"
)

// Shared health validator for all 14 cores, based on the shared core
// contract (PR #19) and the ctunnel template (PR #4/#22).
var tunnelStatuses = map[string]bool{
	"unknown": true, "provisioning": true, "up": true, "degraded": true,
	"failover": true, "down": true, "recovering": true, "disabled": true,
}

var failureCauses = map[string]bool{
	"link_down": true, "peer_unreachable": true, "process_died": true,
	"panel_unreachable": true, "agent_unreachable": true, "auth_failed": true,
	"config_invalid": true, "method_unsupported": true,
	"packet_loss_breach": true, "jitter_breach": true, "rtt_breach": true,
	"resource_exhausted": true, "timeout": true, "unknown": true,
	"permission_denied": true, // extension, maps to config_invalid
}

var healthSources = map[string]bool{
	"agent": true, "panel_probe": true, "benchmark": true, "lab": true,
}

var healthAllowed = map[string]bool{
	"contract_version": true, "core": true, "tunnel_status": true,
	"failure_cause": true, "failure_detail": true, "ends": true,
	"observed_at": true, "source": true, "metrics": true,
}

// ValidateHealth checks a health payload; empty result means valid.
func ValidateHealth(core string, payload map[string]interface{}) []string {
	var errors []string
	if payload == nil {
		return []string{"payload must be a JSON object"}
	}
	keys := make([]string, 0, len(payload))
	for k := range payload {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !healthAllowed[k] {
			errors = append(errors, fmt.Sprintf("unknown field: %s", k))
		}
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
	cause, hasCause := payload["failure_cause"].(string)
	if payload["failure_cause"] != nil && (!hasCause || !failureCauses[cause]) {
		errors = append(errors, "failure_cause must be canonical or a declared extension")
	}
	if (status == "down" || status == "degraded" || status == "failover") &&
		payload["failure_cause"] == nil {
		errors = append(errors, fmt.Sprintf(
			"failure_cause required when tunnel_status is %s", status))
	}
	ends, endsOK := payload["ends"].(map[string]interface{})
	if !endsOK || len(ends) != 2 || ends["iran"] == nil || ends["foreign"] == nil {
		errors = append(errors, "ends must contain exactly iran and foreign")
	} else {
		names := []string{"foreign", "iran"}
		for _, name := range names {
			end, ok := ends[name].(map[string]interface{})
			if !ok {
				errors = append(errors, fmt.Sprintf("ends.%s must be an object", name))
				continue
			}
			for _, field := range []string{"process_alive", "interface_up", "data_plane_ok"} {
				if _, ok := end[field].(bool); !ok {
					errors = append(errors, fmt.Sprintf(
						"ends.%s.%s must be a boolean", name, field))
				}
			}
		}
	}
	if status == "up" {
		ok := endsOK && len(ends) > 0
		for _, raw := range ends {
			end, isObj := raw.(map[string]interface{})
			if !isObj || end["data_plane_ok"] != true {
				ok = false
			}
		}
		if !ok {
			errors = append(errors, "up requires data_plane_ok on both ends")
		}
	}
	if source, _ := payload["source"].(string); !healthSources[source] {
		errors = append(errors, "source must be agent/panel_probe/benchmark/lab")
	}
	if observed, _ := payload["observed_at"].(string); observed == "" {
		errors = append(errors, "observed_at (RFC 3339 UTC) required")
	}
	if payload["metrics"] != nil &&
		status != "up" && status != "degraded" && status != "failover" {
		errors = append(errors, "metrics only allowed in up/degraded/failover")
	}
	return errors
}
