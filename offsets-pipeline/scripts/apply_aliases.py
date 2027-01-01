#!/usr/bin/env python3
"""Materialize same-kernel build aliases as per-build records.

Aliases are used only when a build has no public IPSW/kernelcache and the
source build is the same device/kernel family (see data/aliases.json for the
evidence and caveats). The alias record copies the source build's extracted
offsets/kexts/slide_pin/ane_template, overrides device/build/version, clears
the unknown kernel UUID (the signed-profile verifier treats empty as wildcard),
and records alias provenance in the JSON record.
"""
from __future__ import annotations

import argparse
import copy
import datetime
import json
from pathlib import Path


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_source_record(builds_dir: Path, device: str, build: str) -> Path:
    ddir = builds_dir / device.replace(",", "_")
    matches = sorted(ddir.glob(f"*_{build}.json"))
    if len(matches) != 1:
        raise SystemExit(f"FAIL-CLOSED: expected 1 source record for {device}/{build} under {ddir}, got {matches}")
    return matches[0]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--builds-dir", default="data/builds")
    ap.add_argument("--aliases", default="data/aliases.json")
    args = ap.parse_args(argv)

    builds_dir = Path(args.builds_dir)
    aliases = json.loads(Path(args.aliases).read_text())
    if not isinstance(aliases, list):
        raise SystemExit("FAIL-CLOSED: aliases file must be a JSON list")
    written = []
    seen = set()
    for a in aliases:
        dev = a["device"]
        bld = a["build"]
        src_dev = a["source_device"]
        src_bld = a["source_build"]
        key = (dev, bld)
        if key in seen:
            raise SystemExit(f"FAIL-CLOSED: duplicate alias target {dev}/{bld}")
        seen.add(key)
        src_path = find_source_record(builds_dir, src_dev, src_bld)
        rec = copy.deepcopy(json.loads(src_path.read_text()))
        version = rec.get("version") or a.get("version") or "unknown"
        rec["device"] = dev
        rec["build"] = bld
        rec["version"] = version
        rec["generated_at"] = now_iso()
        rec["alias_of"] = {
            "device": src_dev,
            "build": src_bld,
            "source_version": version,
            "source_record": str(src_path),
        }
        rec["alias_reason"] = a.get("reason", "")
        rec["alias_evidence"] = a.get("evidence", "")
        rec["alias_caveat"] = a.get("caveat", "")
        # The real kernel UUID is unknown for the unpublished alias build; the
        # lara verifier accepts an empty kernel_uuid as a wildcard.
        kern = dict(rec.get("kernel") or {})
        kern["uuid"] = ""
        rec["kernel"] = kern
        src = dict(rec.get("source") or {})
        src["alias_of"] = f"{src_dev}/{src_bld}"
        src["alias_source_ipsw_url"] = src.get("ipsw_url")
        rec["source"] = src
        out = builds_dir / dev.replace(",", "_") / f"{version}_{bld}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(rec, indent=2) + "\n")
        written.append({"device": dev, "build": bld, "version": version,
                        "source": f"{src_dev}/{src_bld}", "record": str(out)})
    print(json.dumps({"aliases": len(written), "written": written}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
