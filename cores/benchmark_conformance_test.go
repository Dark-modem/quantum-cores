package cores

import "testing"

func benchmarkBase() map[string]interface{} {
	return map[string]interface{}{
		"benchmark_status": "completed",
		"observed_at":      "2026-12-28T04:20:00Z",
		"source":           "benchmark",
		"results": []interface{}{
			map[string]interface{}{
				"core": "ctunnel", "method_id": float64(1), "method": "6to4",
				"status":  "completed",
				"metrics": map[string]interface{}{"rtt_ms": map[string]interface{}{"value": float64(42)}},
			},
			map[string]interface{}{
				"core": "udp2raw", "method_id": float64(1), "method": "faketcp",
				"status": "not_executed",
				"metrics": map[string]interface{}{"rtt_ms": map[string]interface{}{
					"value": nil, "null_reason": "method_unsupported"}},
			},
		},
		"recommendation": map[string]interface{}{
			"core": "ctunnel", "method_id": float64(1), "method": "6to4",
			"reason": "lowest rtt with zero loss",
		},
	}
}

func TestBenchmarkValid(t *testing.T) {
	if errors := ValidateBenchmark(benchmarkBase()); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestBenchmarkAutoApplyForbidden(t *testing.T) {
	payload := benchmarkBase()
	payload["auto_apply"] = true
	if len(ValidateBenchmark(payload)) == 0 {
		t.Fatal("expected error")
	}
}

func TestBenchmarkRecommendationMustBeCompleted(t *testing.T) {
	payload := benchmarkBase()
	payload["recommendation"] = map[string]interface{}{
		"core": "udp2raw", "method_id": float64(1), "method": "faketcp",
		"reason": "x",
	}
	if len(ValidateBenchmark(payload)) == 0 {
		t.Fatal("expected error")
	}
}

func TestBenchmarkNotExecutedNullNotZero(t *testing.T) {
	payload := benchmarkBase()
	results := payload["results"].([]interface{})
	results[1].(map[string]interface{})["metrics"] =
		map[string]interface{}{"rtt_ms": map[string]interface{}{"value": float64(0)}}
	if len(ValidateBenchmark(payload)) == 0 {
		t.Fatal("expected error")
	}
}

func TestConformanceAll14Cores178Methods(t *testing.T) {
	if failures := RunConformanceAll(root(t)); len(failures) != 0 {
		t.Fatalf("conformance failures: %v", failures)
	}
}
