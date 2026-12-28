package ctunnel

import (
	"encoding/json"
	"os"
	"testing"
)

func readJSON(t *testing.T, name string) map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return doc
}

func TestCatalogCount49(t *testing.T) {
	catalog := readJSON(t, "methods.json")
	if catalog["method_count"] != float64(49) {
		t.Fatalf("method_count = %v, want 49", catalog["method_count"])
	}
	if len(catalog["methods"].([]interface{})) != 49 {
		t.Fatal("methods length must be 49")
	}
}

func TestCatalogUniqueIDsAndNames(t *testing.T) {
	catalog := readJSON(t, "methods.json")
	ids := map[int]bool{}
	names := map[string]bool{}
	for i, raw := range catalog["methods"].([]interface{}) {
		m := raw.(map[string]interface{})
		id, _ := asInt(m["id"])
		if id != i+1 {
			t.Fatalf("ids must be 1..49 in order, got %d at %d", id, i)
		}
		ids[id] = true
		names[m["name"].(string)] = true
	}
	if len(ids) != 49 || len(names) != 49 {
		t.Fatal("ids and names must be unique")
	}
}

func TestCatalogMatchesManifest(t *testing.T) {
	catalogJSON, err := os.ReadFile("methods.json")
	if err != nil {
		t.Fatal(err)
	}
	manifestJSON, err := os.ReadFile("MANIFEST.json")
	if err != nil {
		t.Fatal(err)
	}
	if !CatalogMatches(catalogJSON, manifestJSON) {
		t.Fatal("methods.json drifted from MANIFEST.json")
	}
}

func TestCatalogMatchesConfigSchema(t *testing.T) {
	catalog := readJSON(t, "methods.json")
	schema := readJSON(t, "config-schema.v1.json")
	props := schema["properties"].(map[string]interface{})
	enum := props["method"].(map[string]interface{})["enum"].([]interface{})
	schemaNames := map[string]bool{}
	for _, name := range enum {
		schemaNames[name.(string)] = true
	}
	for _, raw := range catalog["methods"].([]interface{}) {
		name := raw.(map[string]interface{})["name"].(string)
		if !schemaNames[name] {
			t.Fatalf("catalog name %s missing from schema enum", name)
		}
	}
	if len(schemaNames) != 49 {
		t.Fatal("schema enum must have 49 names")
	}
	maximum := props["method_id"].(map[string]interface{})["maximum"]
	if maximum != float64(49) {
		t.Fatalf("method_id maximum = %v, want 49", maximum)
	}
}
