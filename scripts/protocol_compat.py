#!/usr/bin/env python3
"""Check quantum-cores manifests against the merged quantum-protocol contract.

TW-CORE-45 (Core Developer). Read-only.

Contract points checked, from quantum-protocol dev (merged PR #5,
EstablishedTCP on ResourceReport, plus the earlier shared artifact pick):
  * EngineInfo/EngineSpec/TunnelSpec carry the engine id as an opaque
    string and EngineInfo.version as a plain string: the manifest `core`
    id and `latest` version must be non-empty strings, and `latest` must
    be one of the manifest `versions` rows.
  * PickArtifactVersion (artifact.go) picks the highest version by PLAIN
    STRING comparison, not semver, per engine+arch. For every core/arch
    the lexicographic pick over manifest versions must equal `latest`,
    otherwise panel/agent would stamp/install a different version than
    the manifest declares latest.
  * Tag shape <core>-v<version> and asset names <core>-linux-<arch>.tar.gz
    with arch in {amd64, arm64} (the store/Go arch enums).
  * EstablishedTCP is additive on ResourceReport (nil = unknown, visible
    as null; old JSON decodes nil). It needs no per-core manifest field:
    service ports come from the tunnel spec, not the core manifest.

Known divergence (documented, not silently passed): xray declares
latest=26.11.9 but the lexicographic pick over {26.11.9, 26.3.27,
24.12.31} is 26.3.27. The protocol pins this quirk in artifact_test.go
and says it must not be "fixed" without a cross-repo change; removing
the older xray rows here would break manifest<->release parity
(conformance check (d)) and legacy-agent availability. So this checker
reports it as a KNOWN DIVERGENCE warning and fails on any *new* one.
"""
import json
import os
import re
import sys

KNOWN_DIVERGENCES = {
    # core -> (declared latest, lexicographic pick)
    "xray": ("26.11.9", "26.3.27"),
}
ARCHES = ("amd64", "arm64")
TAG_RE = re.compile(r"^([a-z][a-z0-9_-]*)-v(\d+\.\d+(\.\d+)?|\d+\.\d+\.\d+\.\d+-\d+)$")


def pick_artifact_version(rows, engine, arch):
    """Mirror of quantum-protocol PickArtifactVersion: plain string max."""
    best = ""
    for row_engine, row_arch, version in rows:
        if row_engine != engine or row_arch != arch or not version:
            continue
        if not best or version > best:
            best = version
    return best


def check_manifest(core, mf):
    """Return (errors, warnings) for one parsed MANIFEST.json dict."""
    errors, warnings = [], []
    if mf.get("core") != core:
        errors.append("%s: core field %r != folder %r" % (core, mf.get("core"), core))
    latest = mf.get("latest")
    if not isinstance(latest, str) or not latest:
        errors.append("%s: latest must be a non-empty string" % core)
        latest = ""
    rows, versions = [], []
    for vrow in mf.get("versions") or []:
        tag = vrow.get("tag", "")
        m = TAG_RE.match(tag)
        if not m or m.group(1) != core:
            errors.append("%s: version tag %r is not <%s>-v<version>" % (core, tag, core))
            continue
        version = m.group(2)
        versions.append(version)
        for osarch, asset in sorted((vrow.get("assets") or {}).items()):
            if osarch not in ("linux-amd64", "linux-arm64"):
                errors.append("%s %s: osarch %r outside store enums" % (core, tag, osarch))
                continue
            want = "%s-%s.tar.gz" % (core, osarch)
            if asset.get("name") != want:
                errors.append("%s %s: asset name %r != %r" % (core, tag, asset.get("name"), want))
            rows.append((core, osarch.split("-", 1)[1], version))
    if latest and latest not in versions:
        errors.append("%s: latest %r has no versions row" % (core, latest))
    for arch in ARCHES:
        pick = pick_artifact_version(rows, core, arch)
        if not pick:
            continue  # arch not shipped (e.g. udp2raw arm64 gap, documented)
        if pick != latest:
            if KNOWN_DIVERGENCES.get(core) == (latest, pick):
                warnings.append(
                    "%s/%s: KNOWN DIVERGENCE latest=%s but protocol "
                    "PickArtifactVersion (lexicographic) picks %s; "
                    "cross-repo protocol/panel decision required"
                    % (core, arch, latest, pick))
            else:
                errors.append(
                    "%s/%s: latest=%s but protocol PickArtifactVersion "
                    "(lexicographic) picks %s" % (core, arch, latest, pick))
    return errors, warnings


def main(argv):
    root = argv[1] if len(argv) > 1 else os.getcwd()
    errors, warnings, checked = [], [], 0
    for entry in sorted(os.listdir(root)):
        path = os.path.join(root, entry, "MANIFEST.json")
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            mf = json.load(f)
        e, w = check_manifest(entry, mf)
        errors += e
        warnings += w
        checked += 1
    for w in warnings:
        print("PROTOCOL-COMPAT WARNING: " + w)
    for e in errors:
        print("PROTOCOL-COMPAT FAIL: " + e)
    if errors:
        return 1
    print("PROTOCOL-COMPAT: %d manifest(s) checked, %d known-divergence "
          "warning(s), no new incompatibility" % (checked, len(warnings)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
