package ctunnel

import (
	"encoding/json"
	"os"
	"testing"
)

func base() map[string]interface{} {
	return map[string]interface{}{
		"schema_version": float64(1), "core": "ctunnel",
		"method_id": float64(9), "method": "wireguard",
		"endpoint_label": "tehran-1", "port": float64(51820),
		"secret_ref": "secret://ctunnel/wg-1", "enabled": true,
	}
}

func manifest(t *testing.T) Manifest {
	t.Helper()
	data, err := os.ReadFile("MANIFEST.json")
	if err != nil {
		t.Fatalf("read MANIFEST.json: %v", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	return m
}

func TestValidConfig(t *testing.T) {
	if errors := Validate(base(), manifest(t)); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestWrongSchemaVersion(t *testing.T) {
	cfg := base()
	cfg["schema_version"] = float64(2)
	if len(Validate(cfg, manifest(t))) == 0 {
		t.Fatal("expected error")
	}
}

func TestMethodIDNameMismatch(t *testing.T) {
	cfg := base()
	cfg["method"] = "gre"
	if len(Validate(cfg, manifest(t))) == 0 {
		t.Fatal("expected error")
	}
}

func TestMissingRequiredPort(t *testing.T) {
	cfg := base()
	delete(cfg, "port")
	if len(Validate(cfg, manifest(t))) == 0 {
		t.Fatal("expected error")
	}
}

func TestEmbeddedSecretRejected(t *testing.T) {
	cfg := base()
	cfg["private_key"] = "x"
	if len(Validate(cfg, manifest(t))) == 0 {
		t.Fatal("expected error")
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	cfg := base()
	cfg["surprise"] = float64(1)
	if len(Validate(cfg, manifest(t))) == 0 {
		t.Fatal("expected error")
	}
}
