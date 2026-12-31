package cores

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

// Shared structured-log validator for all 14 cores, based on the shared
// core contract (PR #19) and the ctunnel template (PR #5/#22).
var logLevels = map[string]bool{
	"debug": true, "info": true, "warn": true, "error": true,
}

var logRequired = []string{"ts", "level", "core", "event", "instance_id"}

var logAllowed = map[string]bool{
	"ts": true, "level": true, "core": true, "event": true,
	"instance_id": true, "method_id": true, "method": true, "end": true,
	"tunnel_status": true, "failure_cause": true, "message": true,
	"duration_ms": true, "bytes": true,
}

var logForbidden = map[string]bool{
	"secret": true, "password": true, "private_key": true, "token": true,
	"psk": true, "authorization": true, "cookie": true, "endpoint_ip": true,
	"peer_ip": true, "client_ip": true, "config": true, "env": true,
}

type logEvent struct {
	causeRequired bool
	fixedCause    string
}

var logEvents = map[string]logEvent{
	"core.start":          {},
	"core.stop":           {},
	"core.restart":        {},
	"tunnel.up":           {},
	"tunnel.degraded":     {causeRequired: true},
	"tunnel.down":         {causeRequired: true},
	"tunnel.recovering":   {},
	"health.check_failed": {causeRequired: true},
	"config.invalid":      {fixedCause: "config_invalid"},
	"permission.denied":   {fixedCause: "permission_denied"},
}

var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
var secretAssignRe = regexp.MustCompile(
	`(?i)\b(password|secret|token|private_key|psk)\s*[:=]`)

func logStrings(value interface{}, out *[]string) {
	switch v := value.(type) {
	case string:
		*out = append(*out, v)
	case map[string]interface{}:
		for _, item := range v {
			logStrings(item, out)
		}
	case []interface{}:
		for _, item := range v {
			logStrings(item, out)
		}
	}
}

func hasIP(text string) bool {
	for _, match := range ipv4Re.FindAllString(text, -1) {
		if ip := net.ParseIP(match); ip != nil && ip.To4() != nil {
			return true
		}
	}
	for _, token := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '"' || r == '\''
	}) {
		if ip := net.ParseIP(token); ip != nil && ip.To4() == nil {
			return true
		}
	}
	return false
}

// ValidateLogLine checks one structured log record; empty means valid.
func ValidateLogLine(core string, record map[string]interface{}) []string {
	var errors []string
	if record == nil {
		return []string{"log line must be a JSON object"}
	}
	for _, field := range logRequired {
		if _, ok := record[field]; !ok {
			errors = append(errors, fmt.Sprintf("missing required field: %s", field))
		}
	}
	keys := make([]string, 0, len(record))
	for k := range record {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if logForbidden[k] {
			errors = append(errors, fmt.Sprintf("forbidden field: %s", k))
		}
	}
	for _, k := range keys {
		if !logAllowed[k] {
			errors = append(errors, fmt.Sprintf("field not allowed: %s", k))
		}
	}
	if level, _ := record["level"].(string); !logLevels[level] {
		errors = append(errors, "level must be debug/info/warn/error")
	}
	if record["core"] != core {
		errors = append(errors, fmt.Sprintf("core must be '%s'", core))
	}
	eventName, _ := record["event"].(string)
	event, known := logEvents[eventName]
	if !known {
		errors = append(errors, "event must be a declared contract event")
	} else {
		cause, _ := record["failure_cause"].(string)
		if event.causeRequired && cause == "" {
			errors = append(errors, fmt.Sprintf(
				"failure_cause required for %s", eventName))
		}
		if event.fixedCause != "" && record["failure_cause"] != nil &&
			cause != event.fixedCause {
			errors = append(errors, fmt.Sprintf(
				"failure_cause must be %s for %s", event.fixedCause, eventName))
		}
	}
	if record["failure_cause"] != nil {
		if cause, _ := record["failure_cause"].(string); !failureCauses[cause] {
			errors = append(errors, "failure_cause must be in the taxonomy")
		}
	}
	var texts []string
	logStrings(record, &texts)
	for _, text := range texts {
		if hasIP(text) {
			errors = append(errors, "raw IP address in log line")
			break
		}
	}
	if message, _ := record["message"].(string); secretAssignRe.MatchString(message) {
		errors = append(errors, "secret-looking assignment in message")
	}
	return errors
}
