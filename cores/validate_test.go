package cores

import (
	"os"
	"path/filepath"
	"testing"
)

// root is the quantum-cores repo root: this package lives in cores/,
// each core in <root>/<core>/. Locally, CORES_ROOT may point at a tree.
func root(t *testing.T) string {
	t.Helper()
	if dir := os.Getenv("CORES_ROOT"); dir != "" {
		return dir
	}
	return filepath.Join("..")
}

func loadAll(t *testing.T) map[string]Core {
	t.Helper()
	cores, err := LoadAll(root(t))
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	return cores
}

func TestCovers14Cores178Methods(t *testing.T) {
	cores := loadAll(t)
	if len(cores) != 14 {
		t.Fatalf("cores = %d, want 14", len(cores))
	}
	total := 0
	for _, core := range cores {
		total += core.MethodCount
		if len(core.SchemaNames) != core.MethodCount {
			t.Fatalf("%s: schema enum %d != methods %d",
				core.Name, len(core.SchemaNames), core.MethodCount)
		}
	}
	if total != 178 {
		t.Fatalf("total methods = %d, want 178", total)
	}
}

func TestValidConfigEveryCore(t *testing.T) {
	for _, core := range loadAll(t) {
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
			"secret_ref":     "secret://" + core.Name + "/token-1",
			"enabled":        true,
		}
		if first.NeedsPort {
			config["port"] = float64(7000)
		}
		if errors := core.Validate(config); len(errors) != 0 {
			t.Fatalf("%s: expected valid, got %v", core.Name, errors)
		}
	}
}

func TestMethodMismatchEveryCore(t *testing.T) {
	for _, core := range loadAll(t) {
		config := map[string]interface{}{
			"schema_version": float64(1), "core": core.Name,
			"method_id": float64(1), "method": "nope",
			"endpoint_label": "tehran-1", "port": float64(7000),
		}
		if len(core.Validate(config)) == 0 {
			t.Fatalf("%s: expected error", core.Name)
		}
	}
}

func TestEmbeddedSecretRejected(t *testing.T) {
	core := loadAll(t)["frp"]
	config := map[string]interface{}{
		"schema_version": float64(1), "core": "frp",
		"method_id": float64(1), "method": "proxy-tcp",
		"endpoint_label": "tehran-1", "port": float64(7000),
		"token": "x",
	}
	if len(core.Validate(config)) == 0 {
		t.Fatal("expected error")
	}
}

func TestWrongCoreRejected(t *testing.T) {
	core := loadAll(t)["gost"]
	config := map[string]interface{}{
		"schema_version": float64(1), "core": "frp",
		"method_id": float64(1), "method": "relay+tcp",
		"endpoint_label": "tehran-1", "port": float64(7000),
	}
	if len(core.Validate(config)) == 0 {
		t.Fatal("expected error")
	}
}
