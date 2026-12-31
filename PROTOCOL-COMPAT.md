# quantum-cores <-> quantum-protocol compatibility (TW-CORE-45)

Core Developer check of quantum-cores `dev` against the merged
quantum-protocol `dev` (PR #5, `EstablishedTCP` on `ResourceReport`,
merged 2026-12-30, on top of the shared `PickArtifactVersion`).

## What the protocol requires of this repo

- `EngineInfo.id` / `EngineSpec.id` / `TunnelSpec.engine` are opaque
  engine-id strings and `EngineInfo.version` is a plain string: each
  manifest's `core` id and `latest` version are exactly that surface.
- `PickArtifactVersion` (`artifact.go`) picks the highest artifact
  version per engine+arch by **plain string comparison, not semver**.
  The lexicographic pick over a manifest's `versions` must therefore
  equal its declared `latest`, or panel/agent stamp and install a
  different version than the manifest declares.
- `EstablishedTCP` is additive: nil means unknown and stays visible as
  `null`, old JSON decodes as nil, and the agent leaves `side` empty
  for the panel to fill. It counts tunnel **service ports from the
  tunnel spec**, so no per-core manifest field is needed and none was
  added. ctunnel in particular needs no change for it.

## Result

- ctunnel: compatible. Single published version `2.0.0`
  (`ctunnel-v2.0.0`, linux-amd64 + linux-arm64, 49 methods); the
  protocol pick equals `latest` on both arches.
- 13 of 14 cores: protocol pick equals `latest` on every shipped arch
  (udp2raw ships amd64 only; its arm64 gap is already documented).
- **xray: known divergence.** `latest` is `26.11.9`, but the
  lexicographic pick over `{26.11.9, 26.3.27, 24.12.31}` is `26.3.27`.
  The protocol pins this quirk in `artifact_test.go` and forbids fixing
  it without a cross-repo change; deleting the older xray rows here
  would break manifest<->release parity and legacy-agent availability.
  This needs a protocol/panel decision (semver-aware pick), not a
  manifest edit.

## Guard

`scripts/protocol_compat.py` re-checks every manifest against the
points above, warns on the documented xray divergence, and fails on
any new one. Run it from the repo root:

```sh
python3 scripts/protocol_compat.py .
python3 scripts/test_protocol_compat.py
```
