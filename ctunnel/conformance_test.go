package ctunnel

import "testing"

func TestConformanceAllContracts(t *testing.T) {
	if failures := RunConformance("."); len(failures) != 0 {
		t.Fatalf("conformance failures: %v", failures)
	}
}
