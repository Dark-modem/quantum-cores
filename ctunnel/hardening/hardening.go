// Package hardening holds the ctunnel hardening contract. Kernel methods need privilege and kernel support to verify; up requires data-plane observation on both ends; inner_mtu follows path_mtu minus overhead.
// Validated without any server execution. Stdlib only.
//
// TW-CORE-10 (Core Developer) closes the open TW-CORE-08 findings on this
// branch: method name bound to method_id, port required only for methods
// that need one, endpoint labels reject IP literals, secret references
// must have a non-empty well-formed body, arch is required, and the
// checklist below is ctunnel-specific instead of generic.
package hardening

import (
	"net"
	"strings"
)

// Config is one ctunnel instance configuration. Secrets are
// referenced, never embedded.
type Config struct {
	MethodID      int
	Method        string
	EndpointLabel string
	Port          int
	SecretRef     string
	Arch          string
}

type methodInfo struct {
	name      string
	needsPort bool
}

// methods mirrors ctunnel/MANIFEST.json on dev (49 methods, ids 1-49;
// 18 with needs_port=false). Keep in sync with the manifest catalog;
// ctunnel/test_hardening_review.py checks this table against it.
var methods = map[int]methodInfo{
	1:  {name: "6to4", needsPort: false},
	2:  {name: "6to4-gre", needsPort: false},
	3:  {name: "sit", needsPort: false},
	4:  {name: "ipip", needsPort: false},
	5:  {name: "gre", needsPort: false},
	6:  {name: "ip6gre", needsPort: false},
	7:  {name: "ipip6", needsPort: false},
	8:  {name: "ip6ip6", needsPort: false},
	9:  {name: "wireguard", needsPort: true},
	10: {name: "xfrm-ipsec", needsPort: false},
	11: {name: "fou-gre", needsPort: true},
	12: {name: "gue-ipip", needsPort: true},
	13: {name: "ecmp-lanes", needsPort: false},
	14: {name: "eoip", needsPort: false},
	15: {name: "gretap", needsPort: false},
	16: {name: "ip6gretap", needsPort: false},
	17: {name: "vxlan", needsPort: true},
	18: {name: "geneve", needsPort: true},
	19: {name: "l2tpv3", needsPort: false},
	20: {name: "etherip", needsPort: false},
	21: {name: "dtls-1.3", needsPort: true},
	22: {name: "quic-v1", needsPort: true},
	23: {name: "srtp-direct", needsPort: true},
	24: {name: "wg-stealth", needsPort: true},
	25: {name: "rudp-fec", needsPort: true},
	26: {name: "dnscrypt-udp", needsPort: true},
	27: {name: "ntp-direct", needsPort: true},
	28: {name: "openvpn-dco", needsPort: true},
	29: {name: "tcp", needsPort: true},
	30: {name: "tcpmux", needsPort: true},
	31: {name: "pck", needsPort: true},
	32: {name: "ws", needsPort: true},
	33: {name: "wsmux", needsPort: true},
	34: {name: "wss", needsPort: true},
	35: {name: "wssmux", needsPort: true},
	36: {name: "stun-turn", needsPort: true},
	37: {name: "faketcp", needsPort: true},
	38: {name: "icmp", needsPort: false},
	39: {name: "gtp-u", needsPort: true},
	40: {name: "esp-udp", needsPort: true},
	41: {name: "bareudp", needsPort: true},
	42: {name: "udp", needsPort: true},
	43: {name: "udpmux", needsPort: true},
	44: {name: "xgre", needsPort: false},
	45: {name: "xgre-ip", needsPort: false},
	46: {name: "game-udp", needsPort: true},
	47: {name: "game-fec", needsPort: true},
	48: {name: "game-dup", needsPort: true},
	49: {name: "game-kcp", needsPort: true},
}

// checklist is the ctunnel-specific hardening checklist. It replaces the
// generic 8-item list shared by all cores (TW-CORE-08 checklist-generic).
// TW-CORE-12: unexported so callers cannot mutate the contract; use
// Checklist(), which returns a copy.
var checklist = []string{
	"kernel methods (userspace=false) run with the least privilege that can create the interface; no blanket root shell",
	"raw IP protocol methods (proto 4/41/47 and friends) are allowlisted per endpoint; unexpected protocols are dropped",
	"L2 methods (gretap, vxlan, geneve, etherip, eoip) have broadcast/loop protection and a pinned MTU before up",
	"method name is bound to method_id from the manifest catalog; a renamed or renumbered method fails validation",
	"port is set only for needs_port methods and stays in 1024-65535; no-port methods carry port 0",
	"endpoint is referenced by label only; raw IP literals never appear in config, logs or metrics",
	"secrets are referenced as secret://<name> only; embedded or whitespace-bearing references are rejected",
	"arch is pinned to a published asset (linux-amd64 or linux-arm64) and its sha256 is verified before exec",
	"up requires data-plane observation on both ends; a local interface alone is not health",
	"inner_mtu follows path_mtu minus the method overhead from the manifest; oversize inner packets are not fragmented silently",
}

// Checklist returns a copy of the ctunnel-specific hardening checklist.
func Checklist() []string {
	out := make([]string, len(checklist))
	copy(out, checklist)
	return out
}

// Validate applies the ctunnel hardening rules.
func Validate(cfg Config) []string {
	var errors []string
	info, known := methods[cfg.MethodID]
	if !known {
		errors = append(errors, "method_id out of range")
	} else if cfg.Method != info.name {
		errors = append(errors, "method does not match method_id")
	}
	if cfg.EndpointLabel == "" || len(cfg.EndpointLabel) > 128 {
		errors = append(errors, "endpoint_label required, max 128")
	} else if !validEndpointLabel(cfg.EndpointLabel) {
		errors = append(errors, "endpoint_label must be a label, not an IP")
	}
	if known && info.needsPort {
		if cfg.Port < 1024 || cfg.Port > 65535 {
			errors = append(errors, "port required 1024-65535")
		}
	} else if known && cfg.Port != 0 {
		errors = append(errors, "port must be 0 for no-port method")
	}
	if cfg.SecretRef != "" && !validSecretRef(cfg.SecretRef) {
		errors = append(errors, "secret_ref must be secret://<name>")
	}
	if cfg.Arch != "linux-amd64" && cfg.Arch != "linux-arm64" {
		errors = append(errors, "arch_unsupported")
	}

	return errors
}

// validEndpointLabel accepts only a plain ASCII label: letters, digits,
// dot, underscore and hyphen, every dot segment starting and ending
// alphanumeric. This rejects IP literals and IP-with-port/prefix forms
// such as "192.0.2.1:443" or "192.0.2.1/32" that net.ParseIP alone
// misses (TW-CORE-12 QA follow-up), all-numeric labels that parsers may
// read as an address ("2130706433", "999.999.999.999") and non-ASCII
// look-alikes (TW-CORE-14 finalisation).
func validEndpointLabel(label string) bool {
	if net.ParseIP(label) != nil {
		return false
	}
	hasLetter := false
	for _, seg := range strings.Split(label, ".") {
		if !validPlainSegment(seg, false) {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if isASCIILetter(seg[i]) {
				hasLetter = true
			}
		}
	}
	return hasLetter
}

// validPlainSegment reports whether seg is a plain ASCII segment:
// letters, digits, underscore and hyphen (plus dot when allowDot),
// starting and ending alphanumeric, with no ".." inside.
func validPlainSegment(seg string, allowDot bool) bool {
	if seg == "" || strings.Contains(seg, "..") {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		alnum := isASCIILetter(c) || (c >= '0' && c <= '9')
		if !alnum && c != '_' && c != '-' && !(allowDot && c == '.') {
			return false
		}
		if (i == 0 || i == len(seg)-1) && !alnum {
			return false
		}
	}
	return true
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// validSecretRef requires a non-empty body after the secret:// prefix
// made of plain ASCII path segments (letters, digits, dot, underscore,
// hyphen), each starting and ending alphanumeric with no ".." inside.
// Empty, "." and ".." segments are rejected, so traversal or absolute
// forms such as "secret://../x" or "secret:///x" fail (TW-CORE-12 QA
// follow-up); dot-edged segments such as "secret://.hidden" or
// "secret://a../b" fail too (TW-CORE-14 finalisation).
func validSecretRef(ref string) bool {
	body, ok := strings.CutPrefix(ref, "secret://")
	if !ok || body == "" {
		return false
	}
	for _, seg := range strings.Split(body, "/") {
		if !validPlainSegment(seg, true) {
			return false
		}
	}
	return true
}
