// Package threatmodel validates threat-model.v1.json: the machine-
// readable threat model and security review checklist for all 14
// cores. No server test is claimed or run. Stdlib only.
package threatmodel

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// CoreThreat is one core's threats and checklist.
type CoreThreat struct {
	Core        string   `json:"core"`
	MethodCount int      `json:"method_count"`
	Threats     []string `json:"threats"`
	Checklist   []string `json:"checklist"`
}

// Document is the threat model document.
type Document struct {
	Version       int          `json:"threat_model_version"`
	Author        string       `json:"author"`
	ServerTestRun bool         `json:"server_test_run"`
	CoreCount     int          `json:"core_count"`
	TotalMethods  int          `json:"total_methods"`
	Cores         []CoreThreat `json:"cores"`
}

var expectedOrder = []string{
	"ctunnel", "frp", "backhaul", "rathole", "chisel", "wstunnel",
	"gost", "xray", "sing-box", "hysteria", "naive", "waterwall",
	"easytier", "udp2raw",
}

// Validate checks coverage and checklist completeness.
func Validate(doc Document) []string {
	var errors []string
	if doc.Version != 1 {
		errors = append(errors, "threat_model_version must be 1")
	}
	if doc.ServerTestRun {
		errors = append(errors, "server_test_run must be false; no server test claimed")
	}
	if len(doc.Cores) != 14 || doc.CoreCount != 14 {
		errors = append(errors, "exactly 14 cores required")
	}
	total := 0
	for i, core := range doc.Cores {
		total += core.MethodCount
		if i < len(expectedOrder) && core.Core != expectedOrder[i] {
			errors = append(errors, fmt.Sprintf(
				"core order mismatch at %d: %s", i, core.Core))
		}
		if len(core.Threats) == 0 {
			errors = append(errors, core.Core+": threats required")
		}
		if len(core.Checklist) < 8 {
			errors = append(errors, core.Core+": full checklist required")
		}
		joined := strings.Join(core.Checklist, " ")
		for _, required := range []string{
			"SHA-256", "secret://", "labels only", "approval_id",
		} {
			if !strings.Contains(joined, required) {
				errors = append(errors, fmt.Sprintf(
					"%s: checklist missing %s", core.Core, required))
			}
		}
	}
	if total != 178 || doc.TotalMethods != 178 {
		errors = append(errors, "total methods must be 178")
	}
	return errors
}

// ValidateFile reads and validates a threat model file.
func ValidateFile(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{err.Error()}
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return []string{err.Error()}
	}
	return Validate(doc)
}
