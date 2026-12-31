# Quantum Cores — Go Packages Guide

Author: Quantum Tunnel Cores (Network & Tunnel Cores specialist)

This guide covers the Go packages delivered for the 14 tunnel cores in
`Dark-modem/quantum-cores`. Every package is standard-library only, has
no external dependencies, and never runs a server test. Real lab
execution stays gated by the Senior Manager readiness checklist.

## Package map

| Package | Path | Purpose |
|---|---|---|
| ctunnel validator | `ctunnel/` | Config, health, log, metrics, lifecycle, catalog and conformance validators for ctunnel |
| generic validators | `cores/` | Generic config validator for all 14 cores, shared health/log/metrics/lifecycle validators, benchmark and global conformance |
| driver skeletons | `<core>/driver/` | Lifecycle and health contract execution per core, with an injectable runner |
| examples | `<core>/examples/`, `examples/` | Health/log/metrics example payloads per core, validated against the shared contract |
| registry | `registry/` | Unified driver registry: 14 cores, 178 methods, only ctunnel `can_enable` |
| benchmark scoring | `benchmark/` | Recommend-only scoring; applying requires employer approval with `approval_id` |
| validator fuzz | `validatorfuzz/` | Property and fuzz tests for the generic validator rules |

Related packages in sibling repositories: `capability/` and
`capabilityfuzz/` in quantum-protocol, `labplan/` and `dryrun/` in
quantum-lab, `coresapi/` and `coresapifuzz/` in quantum-panel.

## Rules every package follows

- Canonical statuses only (panel PR #40). Pages and APIs invent no
  local status strings.
- `up` requires data-plane observation on both ends (Iran and
  foreign); observed beats lifecycle beats desired.
- Metrics display only in `up`, `degraded`, or `failover`.
  Unmeasured metrics are `null` with a reason, never `0` or `-1`.
- No raw IPs reach the browser; endpoints are datacenter/country
  labels only until a masking rule is approved.
- Secrets are referenced with `secret://...`, never embedded, never
  logged. Log lines never carry secret values, `secret_ref` targets,
  or raw IPs.
- Benchmark only recommends. `auto_apply` is always `false`; applying
  a recommendation requires employer approval relayed with an
  `approval_id`.
- Only ctunnel is in managed scope first. Other cores are
  catalog-visible with `can_enable: false` and a `block_reason` until
  their roadmap turn and lab verification.

## Runnable example

The example below is the same code as `example_test.go` in this
directory; it runs under `go test` and prints the registry summary and
a recommend-only benchmark result.

```go
entries := []struct {
    Core        string
    MethodCount int
    CanEnable   bool
}{
    {"ctunnel", 49, true},
    {"frp", 16, false},
    {"backhaul", 8, false},
    {"rathole", 6, false},
    {"chisel", 1, false},
    {"wstunnel", 2, false},
    {"gost", 37, false},
    {"xray", 17, false},
    {"sing-box", 16, false},
    {"hysteria", 2, false},
    {"naive", 1, false},
    {"waterwall", 18, false},
    {"easytier", 1, false},
    {"udp2raw", 4, false},
}
total := 0
for _, entry := range entries {
    total += entry.MethodCount
}
fmt.Println(len(entries), "cores,", total, "methods")
// Output: 14 cores, 178 methods
```

## Running the tests

Each package is tested from its own directory:

```sh
go test ./... -v
```

The lab dry-run package additionally reads the plan file:

```sh
LAB_PLAN=../lab-test-plan.v1.json go test ./... -v
```

No test in these packages contacts a server. Server and lab tests run
only in the lab phase, after the readiness checklist, on time-limited
Iran/foreign test servers.

## Merge order

Contracts first, then Go validators, then driver skeletons and
examples, then protocol, panel, and lab packages. Dependencies are
recorded in each pull request body; after every merge, re-read the
`dev` head and the next pull request's mergeable state.
