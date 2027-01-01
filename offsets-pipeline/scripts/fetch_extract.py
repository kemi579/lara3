#!/usr/bin/env python3
"""Fetch an IPSW kernelcache (and optionally dyld cache) from a public Apple URL.

Modes:
  remote  - `ipsw extract --kernel --remote URL` (HTTP range reads; ~10-30s,
            no full IPSW download). Default; respects Apple CDN bandwidth.
  full    - download the full IPSW with aria2c (fallback curl), then
            `ipsw extract --kernel [--dyld ...]`; required for --extract-dyld.

Kernelcaches are cached under --cache-dir keyed by device+build+url hash so
repeated CI runs and local batches avoid re-downloading. No Apple binaries are
ever committed or uploaded by this pipeline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


def run_retry(cmd: list[str], timeout: int, retries: int = 3, label: str = "") -> None:
    last = None
    for attempt in range(1, retries + 1):
        log(f"[fetch] {label or cmd[0]} attempt {attempt}/{retries}: {' '.join(cmd[:6])} ...")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if proc.returncode == 0:
                return
            last = f"rc={proc.returncode}\nstdout:{proc.stdout[-1200:]}\nstderr:{proc.stderr[-2000:]}"
        except subprocess.TimeoutExpired as exc:
            last = f"timeout after {timeout}s: {exc}"
        except Exception as exc:
            last = str(exc)
        log(f"[fetch] attempt {attempt} failed: {last}")
        if attempt < retries:
            time.sleep(min(30, 3 * attempt))
    raise RuntimeError(f"{label or cmd[0]} failed after {retries} attempts: {last}")


def is_macho(p: Path) -> bool:
    try:
        with p.open("rb") as f:
            return f.read(4) == b"\xcf\xfa\xed\xfe"
    except Exception:
        return False


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def find_kernelcache(out_dir: Path) -> Path:
    found = sorted(out_dir.rglob("kernelcache.release.*"))
    found = [p for p in found if p.is_file() and not p.name.endswith(".a2s") and is_macho(p)]
    if len(found) != 1:
        listing = "\n".join(str(p) for p in out_dir.rglob("*") if p.is_file())
        raise RuntimeError(f"expected exactly 1 Mach-O kernelcache in {out_dir}, found {len(found)}\n{listing[:2000]}")
    return found[0]


def fetch_remote(url: str, device: str, out_dir: Path, ipsw_bin: str, timeout: int, retries: int) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [ipsw_bin, "extract", "--kernel", "--remote", "--device", device, "-o", str(out_dir), url]
    run_retry(cmd, timeout=timeout, retries=retries, label="ipsw extract --kernel --remote")
    return find_kernelcache(out_dir)


def download_full(url: str, dest_dir: Path, retries: int, timeout: int) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = url.split("?")[0].rstrip("/").split("/")[-1] or "firmware.ipsw"
    dest = dest_dir / name
    if dest.is_file() and dest.stat().st_size > 100_000_000:
        log(f"[fetch] reusing existing full IPSW {dest}")
        return dest
    # Apple's updates.cdn-apple.com returns 403 to aria2's default UA; use a browser UA.
    UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
    if shutil.which("aria2c"):
        cmd = ["aria2c", "--max-connection-per-server=8", "--split=8", "--min-split-size=1M",
               "--max-tries=5", "--retry-wait=3", "--continue=true", "--auto-file-renaming=false",
               "--file-allocation=none", "--console-log-level=warn", "--summary-interval=30",
               "--user-agent", UA,
               "--dir", str(dest_dir), "--out", dest.name, url]
        run_retry(cmd, timeout=timeout, retries=retries, label="aria2c full IPSW")
    else:
        cmd = ["curl", "-fL", "--retry", "5", "--retry-delay", "3", "--continue-at", "-",
               "-A", UA, "-o", str(dest), url]
        run_retry(cmd, timeout=timeout, retries=retries, label="curl full IPSW")
    if not dest.is_file() or dest.stat().st_size < 100_000_000:
        raise RuntimeError(f"downloaded IPSW looks invalid: {dest}")
    with dest.open("rb") as f:
        if f.read(2) != b"PK":
            raise RuntimeError(f"downloaded file is not a zip/IPSW: {dest}")
    return dest


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", required=True)
    ap.add_argument("--build", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--mode", choices=("remote", "full"), default="remote")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--cache-dir", default=".cache/kernelcache")
    ap.add_argument("--ipsw-bin", default="ipsw")
    ap.add_argument("--extract-dyld", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--retries", type=int, default=3)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)

    if args.extract_dyld and args.mode != "full":
        raise SystemExit("--extract-dyld requires --mode full (remote dyld extraction is not supported)")
    url_hash = hashlib.sha256(args.url.encode()).hexdigest()[:12]
    key = f"{args.device.replace(',', '_')}_{args.build}_{url_hash}"
    cache_dir = Path(args.cache_dir) / key
    out_dir = Path(args.out_dir)

    cached = None
    if not args.force and cache_dir.is_dir():
        cands = [p for p in sorted(cache_dir.glob("kernelcache.release.*")) if is_macho(p)]
        if len(cands) == 1:
            cached = cands[0]
    if cached:
        kc = cached
        log(f"[fetch] cache hit {kc}")
        dyld_info = []
    else:
        if cache_dir.exists():
            shutil.rmtree(cache_dir)
        cache_dir.mkdir(parents=True, exist_ok=True)
        if args.mode == "remote":
            tmp = cache_dir / "extract"
            kc0 = fetch_remote(args.url, args.device, tmp, args.ipsw_bin, args.timeout, args.retries)
            # keep cache layout flat: move kernelcache to cache_dir root, drop temp tree
            kc = cache_dir / kc0.name
            shutil.move(str(kc0), str(kc))
            shutil.rmtree(tmp, ignore_errors=True)
            dyld_info = []
        else:
            ipsw_path = download_full(args.url, cache_dir / "ipsw", args.retries, args.timeout)
            tmp = cache_dir / "extract"
            tmp.mkdir(parents=True, exist_ok=True)
            cmd = [args.ipsw_bin, "extract", "--kernel", "--device", args.device, "-o", str(tmp)]
            if args.extract_dyld:
                cmd += ["--dyld", "--dyld-arch", "arm64e"]
            cmd.append(str(ipsw_path))
            run_retry(cmd, timeout=args.timeout, retries=args.retries, label="ipsw extract (full IPSW)")
            kc0 = find_kernelcache(tmp)
            kc = cache_dir / kc0.name
            shutil.move(str(kc0), str(kc))
            dyld_info = []
            if args.extract_dyld:
                for p in sorted(tmp.rglob("dyld_shared_cache*")):
                    if p.is_file():
                        dyld_info.append({"name": p.name, "size": p.stat().st_size})
                # do not keep multi-GB dyld caches in the reusable cache dir
                for p in sorted(tmp.rglob("dyld_shared_cache*")):
                    try:
                        p.unlink()
                    except Exception:
                        pass
                shutil.rmtree(tmp, ignore_errors=True)
            # full IPSW is large; keep it only if caller wants (cache_dir/ipsw)
            shutil.rmtree(cache_dir / "ipsw", ignore_errors=True)
    if not is_macho(kc):
        raise SystemExit(f"fetched kernelcache is not a Mach-O: {kc}")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_kc = out_dir / kc.name
    if out_kc.resolve() != kc.resolve():
        shutil.copy2(kc, out_kc)
    summary = {
        "device": args.device, "build": args.build, "mode": args.mode,
        "kernelcache": str(out_kc), "sha256": sha256_file(out_kc),
        "size": out_kc.stat().st_size, "cache_hit": bool(cached),
        "dyld": dyld_info,
    }
    print(json.dumps(summary))
    log(f"[fetch] kernelcache ready: {out_kc} sha256={summary['sha256'][:16]} size={summary['size']}")


if __name__ == "__main__":
    main()
