// Package ctunnel validates ctunnel configs against config-schema.v1.json.
//
// Go port of validate_ctunnel_config.py (PR #2), same behavior: versioned
// contract, method_id/name pairing against MANIFEST.json, port requirement
// per method, secret references (never embedded secrets), unknown fields.
// Standard library only, no external dependencies.
package ctunnel

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
)

var secretRef = regexp.MustCompile(`^secret://[A-Za-z0-9._/-]+$`)

var allowed = map[string]bool{
	"schema_version": true, "core": true, "method_id": true, "method": true,
	"endpoint_label": true, "port": true, "inner_mtu": true,
	"secret_ref": true, "enabled": true,
}

var forbidden = map[string]bool{
	"secret": true, "password": true, "private_key": true, "token": true, "psk": true,
}

// Method is one entry of MANIFEST.json methods.
type Method struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	NeedsPort bool   `json:"needs_port"`
}

// Manifest is the subset of ctunnel/MANIFEST.json the validator needs.
type Manifest struct {
	Methods []Method `json:"methods"`
}

func asInt(v interface{}) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0, false
	}
	return int(f), true
}

// Validate checks config (decoded JSON object) against the manifest and
// returns one error string per violation; empty means valid.
func Validate(config map[string]interface{}, manifest Manifest) []string {
	var errors []string
	if config == nil {
		return []string{"config must be a JSON object"}
	}
	keys := make([]string, 0, len(config))
	for k := range config {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if forbidden[k] {
			errors = append(errors, fmt.Sprintf("embedded secret field not allowed: %s", k))
		}
	}
	for _, k := range keys {
		if !allowed[k] {
			errors = append(errors, fmt.Sprintf("unknown field: %s", k))
		}
	}
	if v, ok := asInt(config["schema_version"]); !ok || v != 1 {
		errors = append(errors, "schema_version must be 1")
	}
	if config["core"] != "ctunnel" {
		errors = append(errors, "core must be 'ctunnel'")
	}
	methods := map[int]Method{}
	for _, m := range manifest.Methods {
		methods[m.ID] = m
	}
	methodID, idOK := asInt(config["method_id"])
	method, found := methods[methodID]
	if !idOK || !found {
		errors = append(errors, "method_id must be an integer in 1..49")
	} else {
		if config["method"] != method.Name {
			errors = append(errors, fmt.Sprintf(
				"method must be '%s' for method_id %d", method.Name, method.ID))
		}
		_, hasPort := config["port"]
		if method.NeedsPort && !hasPort {
			errors = append(errors, fmt.Sprintf("method %s requires port", method.Name))
		}
		if !method.NeedsPort && hasPort {
			errors = append(errors, fmt.Sprintf("method %s must not set port", method.Name))
		}
	}
	label, labelOK := config["endpoint_label"].(string)
	if !labelOK || len(label) < 1 || len(label) > 128 {
		errors = append(errors, "endpoint_label must be a string of 1..128 chars")
	}
	if raw, present := config["port"]; present {
		if port, ok := asInt(raw); !ok || port < 1024 || port > 65535 {
			errors = append(errors, "port must be an integer in 1024..65535")
		}
	}
	if raw, present := config["inner_mtu"]; present {
		if mtu, ok := asInt(raw); !ok || mtu < 576 || mtu > 9000 {
			errors = append(errors, "inner_mtu must be an integer in 576..9000")
		}
	}
	if raw, present := config["secret_ref"]; present {
		ref, ok := raw.(string)
		if !ok || !secretRef.MatchString(ref) {
			errors = append(errors, "secret_ref must match secret://<name>")
		}
	}
	if raw, present := config["enabled"]; present {
		if _, ok := raw.(bool); !ok {
			errors = append(errors, "enabled must be a boolean")
		}
	}
	return errors
}

// ValidateJSON decodes configJSON and manifestJSON and validates.
func ValidateJSON(configJSON, manifestJSON []byte) []string {
	var config map[string]interface{}
	if err := json.Unmarshal(configJSON, &config); err != nil {
		return []string{"config must be a JSON object"}
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestJSON, &manifest); err != nil {
		return []string{"manifest must be a JSON object"}
	}
	return Validate(config, manifest)
}
