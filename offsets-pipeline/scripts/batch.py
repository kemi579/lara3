#!/usr/bin/env python3
"""Batch planner for the offsets CI pipeline.

Resolves (device, build) targets to IPSW URLs from public sources (AppleDB via
`ipsw dl appledb --api`, fallback ipsw.me API), filters out builds already in
data/offsets.db unless --force, and chunks targets into matrix legs of
--batch-size targets each.

Examples:
  python3 scripts/batch.py plan --devices "iPhone17,5" --builds "24A435" --batch-size 1 --out /tmp/plan.json
  python3 scripts/batch.py plan --devices "iPhone17,5" --version-range "27.0-27.3" --batch-size 2 --out /tmp/plan.json
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import urllib.request
from pathlib import Path

DEVICE_RE = re.compile(r"^[A-Za-z0-9,]+$")
BUILD_RE = re.compile(r"^[0-9A-Za-z]+$")
IPSW_URL_RE = re.compile(r"https?://[^\s'\"]+\.ipsw(?:\?[^\s'\"]*)?")
URL_VER_RE = re.compile(r"_[0-9.]*_?(\d+(?:\.\d+)*)_([0-9A-Za-z]+)_Restore\.ipsw")
URL_VER_RE2 = re.compile(r"_(\d+(?:\.\d+)*)_([0-9A-Za-z]+)_Restore\.ipsw")


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


def parse_version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v))


def version_in_range(v: str, rng: str) -> bool:
    if not rng:
        return True
    vv = parse_version(v)
    for part in rng.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = [x.strip() for x in part.split("-", 1)]
            if parse_version(lo) <= vv <= parse_version(hi):
                return True
        elif vv == parse_version(part):
            return True
    return False


def http_json(url: str, timeout: int = 30):
    req = urllib.request.Request(url, headers={"User-Agent": "ios-offsets-db-ci/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def ipswme_firmwares(device: str, retries: int = 3) -> list[dict]:
    last = None
    for attempt in range(retries):
        try:
            data = http_json(f"https://api.ipsw.me/v4/device/{device}?type=ipsw", timeout=30)
            return data.get("firmwares", [])
        except Exception as exc:
            last = exc
            log(f"warning: ipsw.me lookup {device} attempt {attempt + 1} failed: {exc}")
    raise RuntimeError(f"ipsw.me lookup failed for {device}: {last}")


def appledb_url(device: str, build: str, ipsw_bin: str = "ipsw", retries: int = 3) -> str | None:
    """Resolve via AppleDB. Prefer a local checkout (no rate limit); fall back to --api."""
    has_local = (Path.home() / ".config/ipsw/appledb/.git").is_dir()
    modes = ["--no-update", "--api"] if has_local else ["--api", "--no-update"]
    oses = ("iPadOS", "iOS") if device.startswith("iPad") else ("iOS",)
    for attempt in range(retries):
        for os_name in oses:
            for mode in modes:
                try:
                    proc = subprocess.run(
                        [ipsw_bin, "dl", "appledb", "--os", os_name, "--device", device,
                         "--build", build, "--urls", mode, "--no-color"],
                        capture_output=True, text=True, timeout=90,
                    )
                    if proc.returncode == 0:
                        urls = IPSW_URL_RE.findall(proc.stdout + "\n" + proc.stderr)
                        if urls:
                            return urls[0]
                        if "rate limit" in (proc.stdout + proc.stderr).lower():
                            log(f"warning: appledb {os_name} {mode} rate limited for {device}/{build}")
                except Exception as exc:
                    log(f"warning: appledb {os_name} lookup {device}/{build} {mode} attempt {attempt + 1} failed: {exc}")
    return None


def resolve_target(device: str, build: str, ipsw_bin: str, explicit_version: str = "") -> dict:
    version = explicit_version
    url = None
    # Prefer AppleDB: it has RC/beta builds that ipsw.me omits.
    url = appledb_url(device, build, ipsw_bin)
    if not url:
        try:
            for fw in ipswme_firmwares(device):
                if fw.get("buildid") == build:
                    url = fw.get("url")
                    version = version or fw.get("version", "")
                    break
        except Exception as exc:
            log(f"warning: ipsw.me fallback failed for {device}/{build}: {exc}")
    if url and not version:
        m = URL_VER_RE2.search(url) or URL_VER_RE.search(url)
        if m:
            version = m.group(1)
    if not url:
        raise RuntimeError(f"could not resolve public IPSW URL for {device} {build}")
    return {"device": device, "build": build, "version": version, "url": url}


def existing_builds(db_path: Path) -> set[tuple[str, str]]:
    import db_io
    try:
        with db_io.open_sqlite(db_path) as dbp:
            if not dbp.is_file():
                return set()
            conn = sqlite3.connect(str(dbp))
            rows = conn.execute("SELECT device, build FROM builds").fetchall()
            conn.close()
            return {(r[0], r[1]) for r in rows}
    except Exception:
        return set()


def validate_device(dev: str) -> None:
    if not DEVICE_RE.match(dev):
        raise ValueError(f"invalid device identifier '{dev}'")


def validate_build(b: str) -> None:
    if not BUILD_RE.match(b):
        raise ValueError(f"invalid build identifier '{b}'")


def plan_targets(args) -> list[dict]:
    ipsw_bin = args.ipsw_bin
    targets: list[dict] = []
    seen: set[tuple[str, str]] = set()
    have = existing_builds(Path(args.db)) if (args.skip_existing and not args.force) else set()

    def skip_existing(dev: str, bld: str) -> bool:
        if (dev, bld) in have:
            log(f"skip existing {dev} {bld} (in {args.db}; use --force to re-extract)")
            return True
        return False

    if args.matrix_file:
        raw = json.loads(Path(args.matrix_file).read_text())
        items = raw.get("targets") if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            raise ValueError("matrix file must be a list or {targets:[...]}")
        for item in items:
            dev = str(item["device"]).strip()
            bld = str(item["build"]).strip()
            validate_device(dev); validate_build(bld)
            if (dev, bld) in seen or skip_existing(dev, bld):
                continue
            seen.add((dev, bld))
            ver = str(item.get("version", ""))
            url = item.get("url")
            if not url:
                t = resolve_target(dev, bld, ipsw_bin, ver)
            else:
                t = {"device": dev, "build": bld, "version": ver or "", "url": url}
                if not t["version"]:
                    m = URL_VER_RE2.search(url) or URL_VER_RE.search(url)
                    if m:
                        t["version"] = m.group(1)
            targets.append(t)
    else:
        # Device identifiers contain commas (iPhone17,5): split on whitespace only.
        devices = [d for d in (args.devices or "").split() if d]
        if not devices:
            raise ValueError("no devices supplied")
        for d in devices:
            validate_device(d)
        build_tokens = [b for b in (args.builds or "").split() if b]
        if build_tokens:
            for tok in build_tokens:
                if ":" in tok:
                    dev_part, bld = tok.split(":", 1)
                    if dev_part not in devices:
                        raise ValueError(f"build token device '{dev_part}' not in --devices")
                    pairs = [(dev_part, bld)]
                else:
                    pairs = [(d, tok) for d in devices]
                for dev, bld in pairs:
                    validate_build(bld)
                    if (dev, bld) in seen or skip_existing(dev, bld):
                        continue
                    seen.add((dev, bld))
                    targets.append(resolve_target(dev, bld, ipsw_bin))
        else:
            # Resolve build list from ipsw.me, filtered by --version-range/--latest.
            for dev in devices:
                fws = ipswme_firmwares(dev)
                rows = []
                for fw in fws:
                    ver = str(fw.get("version", ""))
                    bld = str(fw.get("buildid", ""))
                    if not bld or not fw.get("url"):
                        continue
                    if not version_in_range(ver, args.version_range):
                        continue
                    rows.append({"device": dev, "build": bld, "version": ver, "url": fw["url"]})
                rows.sort(key=lambda x: (parse_version(x["version"]), x["build"]))
                if args.latest and args.latest > 0:
                    rows = rows[-args.latest:]
                for t in rows:
                    if (t["device"], t["build"]) in seen or skip_existing(t["device"], t["build"]):
                        continue
                    seen.add((t["device"], t["build"]))
                    targets.append(t)
    return targets


def make_batches(targets: list[dict], batch_size: int) -> list[dict]:
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    batches = []
    for i in range(0, len(targets), batch_size):
        chunk = targets[i:i + batch_size]
        batches.append({
            "batch_id": f"b{i // batch_size + 1:03d}",
            "index": i // batch_size + 1,
            "size": len(chunk),
            "targets": chunk,
        })
    return batches


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--devices", default="iPhone17,5")
    p.add_argument("--builds", default="")
    p.add_argument("--version-range", default="")
    p.add_argument("--latest", type=int, default=0)
    p.add_argument("--batch-size", type=int, default=2)
    p.add_argument("--matrix-file", default="")
    p.add_argument("--db", default="data/offsets.db")
    p.add_argument("--force", action="store_true")
    p.add_argument("--no-skip-existing", dest="skip_existing", action="store_false")
    p.add_argument("--ipsw-bin", default="ipsw")
    p.add_argument("--out", default="")
    p.add_argument("--flat-out", default="")
    p.add_argument("--github-output", default="")
    args = ap.parse_args(argv)

    try:
        targets = plan_targets(args)
        batches = make_batches(targets, args.batch_size)
    except Exception as exc:
        print(f"::error::{exc}" if args.github_output else f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    plan = {
        "schema_version": 1,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "batch_size": args.batch_size,
        "target_count": len(targets),
        "batch_count": len(batches),
        "targets": targets,
        "batches": batches,
        "matrix": {"include": [
            {"batch_id": b["batch_id"], "batch_index": b["index"], "batch_size": b["size"],
             "cache_key": hashlib.sha256(json.dumps(b["targets"], sort_keys=True).encode()).hexdigest()[:16],
             "targets": json.dumps(b["targets"], separators=(",", ":"))}
            for b in batches
        ]},
    }
    text = json.dumps(plan, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n")
    if args.flat_out:
        Path(args.flat_out).write_text(json.dumps({"targets": targets, "batches": batches}, indent=2) + "\n")
    if args.github_output:
        with open(args.github_output, "a") as f:
            f.write(f"matrix={json.dumps(plan['matrix'], separators=(',', ':'))}\n")
            f.write(f"target_count={len(targets)}\n")
            f.write(f"batch_count={len(batches)}\n")
            f.write(f"has_targets={'true' if targets else 'false'}\n")
    if not args.out and not args.github_output:
        print(text)
    log(f"plan: {len(targets)} target(s) in {len(batches)} batch(es)")
    if not targets:
        log("warning: no targets selected")


if __name__ == "__main__":
    main()
