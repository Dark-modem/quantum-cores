package ctunnel

import (
	"encoding/json"
	"reflect"
	"sort"
)

// Go port of generate_methods_catalog.py (PR #3): MANIFEST.json stays the
// curated source; methods.json is generated and never hand-edited.

// CatalogMethod is one generated catalog entry.
type CatalogMethod struct {
	ID        int         `json:"id"`
	Name      string      `json:"name"`
	Family    string      `json:"family"`
	Layer     string      `json:"layer"`
	Transport string      `json:"transport"`
	IPVer     string      `json:"ipver"`
	NeedsPort bool        `json:"needs_port"`
	Userspace bool        `json:"userspace"`
	Overhead  interface{} `json:"overhead"`
}

// Catalog is the generated methods.json document.
type Catalog struct {
	Core           string          `json:"core"`
	CatalogVersion int             `json:"catalog_version"`
	Source         string          `json:"source"`
	MethodCount    int             `json:"method_count"`
	Methods        []CatalogMethod `json:"methods"`
}

// BuildCatalog generates the catalog from a decoded MANIFEST.json.
func BuildCatalog(manifest map[string]interface{}) Catalog {
	raw, _ := manifest["methods"].([]interface{})
	methods := make([]CatalogMethod, 0, len(raw))
	for _, item := range raw {
		m, _ := item.(map[string]interface{})
		id, _ := asInt(m["id"])
		methods = append(methods, CatalogMethod{
			ID:        id,
			Name:      stringValue(m["name"]),
			Family:    stringValue(m["family"]),
			Layer:     stringValue(m["layer"]),
			Transport: stringValue(m["transport"]),
			IPVer:     stringValue(m["ipver"]),
			NeedsPort: m["needs_port"] == true,
			Userspace: m["userspace"] == true,
			Overhead:  m["overhead"],
		})
	}
	sort.Slice(methods, func(i, j int) bool { return methods[i].ID < methods[j].ID })
	return Catalog{
		Core:           "ctunnel",
		CatalogVersion: 1,
		Source:         "ctunnel/MANIFEST.json",
		MethodCount:    len(methods),
		Methods:        methods,
	}
}

func stringValue(v interface{}) string {
	s, _ := v.(string)
	return s
}

// CatalogMatches reports whether catalogJSON equals the generated catalog,
// the Go equivalent of generate_methods_catalog.py --check.
func CatalogMatches(catalogJSON, manifestJSON []byte) bool {
	var manifest map[string]interface{}
	if err := json.Unmarshal(manifestJSON, &manifest); err != nil {
		return false
	}
	var committed Catalog
	if err := json.Unmarshal(catalogJSON, &committed); err != nil {
		return false
	}
	return reflect.DeepEqual(committed, BuildCatalog(manifest))
}
