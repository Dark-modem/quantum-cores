package cores

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Go port of conformance_all.py (PR #18): for every core, catalog count
// and id/name pairs match MANIFEST, schema enum matches method names,
// and the generic validator accepts a valid config per core.
// root holds <core>/MANIFEST.json, methods.json, config-schema.v1.json
// and cores-index.v1.json. Empty result means all checks pass.
func RunConformanceAll(root string) []string {
	var failures []string
	indexData, err := os.ReadFile(filepath.Join(root, "cores-index.v1.json"))
	if err != nil {
		return []string{fmt.Sprintf("read cores-index.v1.json: %v", err)}
	}
	var index struct {
		CoreCount    int `json:"core_count"`
		TotalMethods int `json:"total_methods"`
		Cores        []struct {
			Core        string `json:"core"`
			MethodCount int    `json:"method_count"`
			Schema      string `json:"schema"`
			Catalog     string `json:"catalog"`
		} `json:"cores"`
	}
	if err := json.Unmarshal(indexData, &index); err != nil {
		return []string{fmt.Sprintf("decode cores-index.v1.json: %v", err)}
	}
	cores, err := LoadAll(root)
	if err != nil {
		return []string{err.Error()}
	}
	total := 0
	for _, entry := range index.Cores {
		core, known := cores[entry.Core]
		if !known {
			failures = append(failures, fmt.Sprintf("%s: unknown core", entry.Core))
			continue
		}
		catalogData, err := os.ReadFile(filepath.Join(root, entry.Catalog))
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", entry.Core, err))
			continue
		}
		var catalog struct {
			MethodCount int `json:"method_count"`
			Methods     []struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			} `json:"methods"`
		}
		if err := json.Unmarshal(catalogData, &catalog); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", entry.Core, err))
			continue
		}
		total += catalog.MethodCount
		if catalog.MethodCount != entry.MethodCount {
			failures = append(failures, fmt.Sprintf(
				"%s: index count != catalog count", entry.Core))
		}
		if catalog.MethodCount != core.MethodCount {
			failures = append(failures, fmt.Sprintf(
				"%s: catalog count != MANIFEST count", entry.Core))
		}
		if len(catalog.Methods) != core.MethodCount {
			failures = append(failures, fmt.Sprintf(
				"%s: catalog methods != MANIFEST count", entry.Core))
		}
		for _, m := range catalog.Methods {
			if method, ok := core.Methods[m.ID]; !ok || method.Name != m.Name {
				failures = append(failures, fmt.Sprintf(
					"%s: catalog id/name pairs != MANIFEST", entry.Core))
				break
			}
			if !core.SchemaNames[m.Name] {
				failures = append(failures, fmt.Sprintf(
					"%s: schema method enum != MANIFEST names", entry.Core))
				break
			}
		}
		var first Method
		for _, m := range core.Methods {
			if first.ID == 0 || m.ID < first.ID {
				first = m
			}
		}
		config := map[string]interface{}{
			"schema_version": float64(1), "core": core.Name,
			"method_id": float64(first.ID), "method": first.Name,
			"endpoint_label": "tehran-1",
		}
		if first.NeedsPort {
			config["port"] = float64(7000)
		}
		for _, e := range core.Validate(config) {
			failures = append(failures, fmt.Sprintf("%s: %s", entry.Core, e))
		}
	}
	if total != index.TotalMethods {
		failures = append(failures, fmt.Sprintf(
			"total methods %d != index %d", total, index.TotalMethods))
	}
	if len(index.Cores) != index.CoreCount {
		failures = append(failures, "core_count mismatch")
	}
	return failures
}
