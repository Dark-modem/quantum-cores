package cores

import "fmt"

// Shared lifecycle validator for all 14 cores, based on the shared core
// contract (PR #19) and the ctunnel template (PR #7/#22).
var lifecycleStates = map[string]bool{
	"available": true, "installing": true, "installed": true,
	"running": true, "error": true, "unavailable": true, "uninstalled": true,
}

type lifecycleOp struct {
	from map[string]bool
	to   string // "unchanged" means landing state equals from
}

var lifecycleOps = map[string]lifecycleOp{
	"Validate":     {from: map[string]bool{"available": true, "installed": true, "running": true, "error": true}, to: "unchanged"},
	"EnsureBinary": {from: map[string]bool{"available": true, "installed": true, "error": true}, to: "installed"},
	"Start":        {from: map[string]bool{"installed": true, "error": true}, to: "running"},
	"Stop":         {from: map[string]bool{"running": true, "error": true}, to: "installed"},
	"Reload":       {from: map[string]bool{"running": true}, to: "running"},
	"Uninstall":    {from: map[string]bool{"installed": true, "error": true, "available": true}, to: "uninstalled"},
}

var forbiddenTransitions = map[[2]string]bool{
	{"available", "running"}:   true,
	{"unavailable", "running"}: true,
	{"running", "uninstalled"}: true,
	{"uninstalled", "running"}: true,
	{"installing", "running"}:  true,
}

// ValidateLifecycle checks a {"transitions": [...]} sequence.
func ValidateLifecycle(sequence map[string]interface{}) []string {
	raw, ok := sequence["transitions"].([]interface{})
	if sequence == nil || !ok {
		return []string{"input must be an object with a transitions list"}
	}
	var errors []string
	previousTo := ""
	for index, item := range raw {
		where := fmt.Sprintf("transition %d", index)
		step, isObj := item.(map[string]interface{})
		if !isObj {
			errors = append(errors, fmt.Sprintf("%s: must be an object", where))
			continue
		}
		opName, _ := step["op"].(string)
		op, known := lifecycleOps[opName]
		if !known {
			errors = append(errors, fmt.Sprintf(
				"%s: unknown operation %q", where, opName))
			continue
		}
		from, _ := step["from"].(string)
		to, _ := step["to"].(string)
		if !lifecycleStates[from] || !lifecycleStates[to] {
			errors = append(errors, fmt.Sprintf(
				"%s: from/to must be contract states", where))
			continue
		}
		if previousTo != "" && from != previousTo {
			errors = append(errors, fmt.Sprintf(
				"%s: from %s does not continue %s", where, from, previousTo))
		}
		if forbiddenTransitions[[2]string{from, to}] {
			errors = append(errors, fmt.Sprintf(
				"%s: forbidden transition %s -> %s", where, from, to))
		}
		if !op.from[from] {
			errors = append(errors, fmt.Sprintf(
				"%s: %s not allowed from %s", where, opName, from))
		}
		expected := op.to
		if expected == "unchanged" {
			expected = from
		}
		if to != expected && to != "error" {
			errors = append(errors, fmt.Sprintf(
				"%s: %s must land in %s or error", where, opName, expected))
		}
		previousTo = to
	}
	return errors
}
