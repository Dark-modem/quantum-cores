// Package cores is the generic Go config validator for all 14 cores.
//
// One implementation driven by each core's MANIFEST.json and
// config-schema.v1.json, replacing the per-core Python validators
// (quantum-cores PRs #9-#17) without duplicating code per core.
// Standard library only, no external dependencies.
package cores

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// Cores lists the 14 roadmap cores in order.
var Cores = []string{
	"ctunnel", "frp", "backhaul", "rathole", "chisel", "wstunnel",
	"gost", "xray", "sing-box", "hysteria", "naive", "waterwall",
	"easytier", "udp2raw",
}

var secretRef = regexp.MustCompile(`^secret://[A-Za-z0-9._/-]+$`)

var allowed = map[string]bool{
	"schema_version": true, "core": true, "method_id": true, "method": true,
	"endpoint_label": true, "port": true, "inner_mtu": true,
	"secret_ref": true, "enabled": true,
}

var forbidden = map[string]bool{
	"secret": true, "password": true, "private_key": true, "token": true,
	"psk": true, "secret_key": true,
}

// Method is one MANIFEST.json method entry.
type Method struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	NeedsPort bool   `json:"needs_port"`
}

// Core holds one core's manifest methods and schema method enum.
type Core struct {
	Name        string
	Methods     map[int]Method
	SchemaNames map[string]bool
	MethodCount int
}

func asInt(v interface{}) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0, false
	}
	return int(f), true
}

// LoadCore reads <root>/<core>/MANIFEST.json and config-schema.v1.json.
func LoadCore(root, name string) (Core, error) {
	manifestData, err := os.ReadFile(filepath.Join(root, name, "MANIFEST.json"))
	if err != nil {
		return Core{}, err
	}
	var manifest struct {
		Methods []Method `json:"methods"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return Core{}, err
	}
	schemaData, err := os.ReadFile(
		filepath.Join(root, name, "config-schema.v1.json"))
	if err != nil {
		return Core{}, err
	}
	var schema struct {
		Properties struct {
			Method struct {
				Enum []string `json:"enum"`
			} `json:"method"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schemaData, &schema); err != nil {
		return Core{}, err
	}
	core := Core{
		Name:        name,
		Methods:     map[int]Method{},
		SchemaNames: map[string]bool{},
		MethodCount: len(manifest.Methods),
	}
	for _, m := range manifest.Methods {
		core.Methods[m.ID] = m
	}
	for _, n := range schema.Properties.Method.Enum {
		core.SchemaNames[n] = true
	}
	return core, nil
}

// LoadAll loads every roadmap core from root.
func LoadAll(root string) (map[string]Core, error) {
	cores := map[string]Core{}
	for _, name := range Cores {
		core, err := LoadCore(root, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		cores[name] = core
	}
	return cores, nil
}

// Validate checks one config against its core; empty result means valid.
func (c Core) Validate(config map[string]interface{}) []string {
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
			errors = append(errors, fmt.Sprintf(
				"embedded secret field not allowed: %s", k))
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
	if config["core"] != c.Name {
		errors = append(errors, fmt.Sprintf("core must be '%s'", c.Name))
	}
	methodID, idOK := asInt(config["method_id"])
	method, found := c.Methods[methodID]
	if !idOK || !found {
		errors = append(errors, fmt.Sprintf(
			"method_id must be an integer in 1..%d", c.MethodCount))
	} else {
		if config["method"] != method.Name {
			errors = append(errors, fmt.Sprintf(
				"method must be '%s' for method_id %d", method.Name, method.ID))
		}
		_, hasPort := config["port"]
		if method.NeedsPort && !hasPort {
			errors = append(errors, fmt.Sprintf(
				"method %s requires port", method.Name))
		}
		if !method.NeedsPort && hasPort {
			errors = append(errors, fmt.Sprintf(
				"method %s must not set port", method.Name))
		}
	}
	if name, _ := config["method"].(string); name != "" && !c.SchemaNames[name] {
		errors = append(errors, fmt.Sprintf(
			"method %s not in schema enum", name))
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
