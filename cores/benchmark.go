package cores

import "fmt"

// Go port of validate_benchmark.py (PR #20): recommend only, never apply.
var benchmarkForbidden = map[string]bool{
	"apply": true, "applied": true, "auto_apply": true, "endpoint_ip": true,
	"secret": true, "token": true, "password": true, "private_key": true,
}

var benchmarkStatuses = map[string]bool{
	"queued": true, "running": true, "completed": true,
	"partial": true, "failed": true, "not_executed": true,
}

var resultStatuses = map[string]bool{
	"completed": true, "partial": true, "failed": true, "not_executed": true,
}

func scanForbidden(obj interface{}, errors *[]string, path string) {
	switch v := obj.(type) {
	case map[string]interface{}:
		for key, value := range v {
			if benchmarkForbidden[key] {
				*errors = append(*errors, fmt.Sprintf("forbidden field: %s%s", path, key))
			}
			scanForbidden(value, errors, path+key+".")
		}
	case []interface{}:
		for _, item := range v {
			scanForbidden(item, errors, path)
		}
	}
}

// ValidateBenchmark checks a benchmark recommendation payload.
func ValidateBenchmark(payload map[string]interface{}) []string {
	var errors []string
	if payload == nil {
		return []string{"payload must be a JSON object"}
	}
	scanForbidden(payload, &errors, "")
	if status, _ := payload["benchmark_status"].(string); !benchmarkStatuses[status] {
		errors = append(errors, "benchmark_status must be a canonical benchmark status")
	}
	for _, field := range []string{"observed_at", "source", "results", "recommendation"} {
		if _, ok := payload[field]; !ok {
			errors = append(errors, fmt.Sprintf("missing field: %s", field))
		}
	}
	if source, _ := payload["source"].(string); !healthSources[source] {
		errors = append(errors, "source must be benchmark/lab/agent/panel_probe")
	}
	var completed []map[string]interface{}
	if results, ok := payload["results"].([]interface{}); ok {
		for _, raw := range results {
			result, _ := raw.(map[string]interface{})
			status, _ := result["status"].(string)
			if !resultStatuses[status] {
				errors = append(errors, fmt.Sprintf("bad result status: %s", status))
			}
			if status == "completed" {
				completed = append(completed, result)
			}
			if status == "not_executed" {
				if metrics, ok := result["metrics"].(map[string]interface{}); ok {
					for name, rawMetric := range metrics {
						metric, isObj := rawMetric.(map[string]interface{})
						if !isObj || metric["value"] != nil {
							errors = append(errors, fmt.Sprintf(
								"not_executed metric %s must be null-valued", name))
						}
					}
				}
			}
		}
	}
	recommendation, hasRecommendation := payload["recommendation"].(map[string]interface{})
	if payload["recommendation"] != nil && hasRecommendation {
		matched := false
		for _, result := range completed {
			if result["core"] == recommendation["core"] &&
				result["method_id"] == recommendation["method_id"] {
				matched = true
			}
		}
		if !matched {
			errors = append(errors, "recommendation must name a completed candidate")
		}
		if reason, _ := recommendation["reason"].(string); reason == "" {
			errors = append(errors, "recommendation requires a reason")
		}
	} else if len(completed) > 0 {
		errors = append(errors,
			"recommendation may be null only when nothing completed")
	}
	return errors
}
