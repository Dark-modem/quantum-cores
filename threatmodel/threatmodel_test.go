package threatmodel

import (
	"encoding/json"
	"os"
	"testing"
)

func load(t *testing.T) Document {
	t.Helper()
	path := os.Getenv("THREAT_MODEL")
	if path == "" {
		path = "../threat-model.v1.json"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read threat model: %v", err)
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return doc
}

func TestValidThreatModel(t *testing.T) {
	if errors := Validate(load(t)); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestCoverage(t *testing.T) {
	doc := load(t)
	if len(doc.Cores) != 14 || doc.TotalMethods != 178 {
		t.Fatalf("cores=%d methods=%d", len(doc.Cores), doc.TotalMethods)
	}
	if doc.ServerTestRun {
		t.Fatal("server test must not be claimed")
	}
}

func TestMissingCoreRejected(t *testing.T) {
	doc := load(t)
	doc.Cores = doc.Cores[:13]
	if len(Validate(doc)) == 0 {
		t.Fatal("expected error")
	}
}

func TestMissingChecklistRejected(t *testing.T) {
	doc := load(t)
	doc.Cores[0].Checklist = doc.Cores[0].Checklist[:3]
	if len(Validate(doc)) == 0 {
		t.Fatal("expected error")
	}
}

func TestServerTestClaimRejected(t *testing.T) {
	doc := load(t)
	doc.ServerTestRun = true
	if len(Validate(doc)) == 0 {
		t.Fatal("expected error")
	}
}
