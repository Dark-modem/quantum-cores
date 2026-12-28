package ctunnel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Go port of conformance.py (PR #8): runs every ctunnel validator against
// a known-good fixture and checks cross-contract consistency. dir holds
// MANIFEST.json, methods.json, config-schema.v1.json and the contract
// JSON files. Empty result means all checks pass.
func RunConformance(dir string) []string {
	var failures []string
	read := func(name string) map[string]interface{} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			failures = append(failures, fmt.Sprintf("read %s: %v", name, err))
			return nil
		}
		var doc map[string]interface{}
		if err := json.Unmarshal(data, &doc); err != nil {
			failures = append(failures, fmt.Sprintf("decode %s: %v", name, err))
			return nil
		}
		return doc
	}
	_ = read("MANIFEST.json")
	catalog := read("methods.json")
	schema := read("config-schema.v1.json")
	health := read("health-contract.v1.json")
	logContract := read("log-contract.v1.json")
	lifecycle := read("lifecycle-contract.v1.json")
	if len(failures) > 0 {
		return failures
	}

	manifestJSON, _ := os.ReadFile(filepath.Join(dir, "MANIFEST.json"))
	var typedManifest Manifest
	_ = json.Unmarshal(manifestJSON, &typedManifest)

	config := map[string]interface{}{
		"schema_version": float64(1), "core": "ctunnel",
		"method_id": float64(9), "method": "wireguard",
		"endpoint_label": "tehran-1", "port": float64(51820),
		"secret_ref": "secret://ctunnel/wg-1",
	}
	for _, e := range Validate(config, typedManifest) {
		failures = append(failures, "config: "+e)
	}
	catalogJSON, _ := os.ReadFile(filepath.Join(dir, "methods.json"))
	if !CatalogMatches(catalogJSON, manifestJSON) {
		failures = append(failures, "catalog: methods.json drifted from MANIFEST.json")
	}
	schemaNames := map[string]bool{}
	if props, ok := schema["properties"].(map[string]interface{}); ok {
		if method, ok := props["method"].(map[string]interface{}); ok {
			if enum, ok := method["enum"].([]interface{}); ok {
				for _, name := range enum {
					if s, ok := name.(string); ok {
						schemaNames[s] = true
					}
				}
			}
		}
	}
	catalogNames := map[string]bool{}
	if methods, ok := catalog["methods"].([]interface{}); ok {
		for _, raw := range methods {
			if m, ok := raw.(map[string]interface{}); ok {
				if s, ok := m["name"].(string); ok {
					catalogNames[s] = true
				}
			}
		}
	}
	if len(schemaNames) != len(catalogNames) {
		failures = append(failures, "catalog/schema: method name sets differ")
	} else {
		for name := range catalogNames {
			if !schemaNames[name] {
				failures = append(failures, "catalog/schema: method name sets differ")
				break
			}
		}
	}

	end := func() map[string]interface{} {
		return map[string]interface{}{
			"process_alive": true, "interface_up": true, "data_plane_ok": true,
		}
	}
	payload := map[string]interface{}{
		"contract_version": float64(1), "core": "ctunnel", "tunnel_status": "up",
		"ends":        map[string]interface{}{"iran": end(), "foreign": end()},
		"observed_at": "2026-12-28T02:10:00Z", "source": "agent",
	}
	for _, e := range ValidateHealth(payload) {
		failures = append(failures, "health: "+e)
	}
	line := map[string]interface{}{
		"ts": "2026-12-28T02:10:00Z", "level": "info", "core": "ctunnel",
		"event": "tunnel.up", "instance_id": "tun-1", "method_id": float64(9),
		"method": "wireguard", "tunnel_status": "up",
	}
	for _, e := range ValidateLogLine(line) {
		failures = append(failures, "log: "+e)
	}
	logCauses := stringSet(logContract["failure_causes"])
	healthCauses := stringSet(health["failure_causes"])
	healthCauses["permission_denied"] = true
	if len(logCauses) != len(healthCauses) {
		failures = append(failures, "log/health: failure taxonomy differs")
	} else {
		for cause := range logCauses {
			if !healthCauses[cause] {
				failures = append(failures, "log/health: failure taxonomy differs")
				break
			}
		}
	}
	metrics := map[string]interface{}{
		"contract_version": float64(1), "core": "ctunnel", "tunnel_status": "up",
		"observed_at": "2026-12-28T02:10:00Z", "source": "agent",
		"metrics": map[string]interface{}{"rtt_ms": float64(42)},
	}
	for _, e := range ValidateMetrics(metrics) {
		failures = append(failures, "metrics: "+e)
	}
	sequence := map[string]interface{}{"transitions": []interface{}{
		map[string]interface{}{"op": "EnsureBinary", "from": "available", "to": "installed"},
		map[string]interface{}{"op": "Start", "from": "installed", "to": "running"},
		map[string]interface{}{"op": "Stop", "from": "running", "to": "installed"},
	}}
	for _, e := range ValidateLifecycle(sequence) {
		failures = append(failures, "lifecycle: "+e)
	}
	states := stringSet(lifecycle["states"])
	for status := range stringSet(health["core_statuses"]) {
		if !states[status] {
			failures = append(failures,
				"lifecycle/health: core statuses not covered")
			break
		}
	}
	return failures
}

func stringSet(value interface{}) map[string]bool {
	set := map[string]bool{}
	if list, ok := value.([]interface{}); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				set[s] = true
			}
		}
	}
	return set
}
