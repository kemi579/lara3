#!/usr/bin/env python3
"""End-to-end per-build extractor: kernelcache -> per-build JSON record.

Runs:
  1. `ipsw kernel kexts --json` (kext metadata)
  2. `ipsw kernel symbolicate` against a symbolicator signatures checkout
  3. OffsetFinder2 terminus_profile.py (Terminus/ANE profile fields)
  4. offsets_extract.py (kernel symbols + struct/vm/ipc/thread probes)
Then merges, validates fail-closed, and writes a per-build JSON record.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offsets_extract as oe
import of2_parse
import device_hwx

CATEGORY_PREFIX = [
    ("allproc", "symbol"), ("kernproc", "symbol"), ("rootvnode", "symbol"),
    ("vm_map_", "vm"), ("vm_object_", "vm"), ("vm_named_", "vm"),
    ("ipc_", "ipc"), ("sizeof_ipc_", "ipc"),
    ("thread_", "thread"), ("arm_kernel_saved_state_", "thread"),
    ("task_", "task"),
    ("proc_", "proc"), ("ucred_", "proc"), ("label_", "proc"),
    ("filedesc_", "proc"), ("fileproc_", "proc"), ("fileglob_", "proc"), ("fd_ofiles", "proc"),
    ("vnode_", "vnode"), ("namecache_", "namecache"),
    ("socket_", "carrier"), ("sockbuf_", "carrier"), ("mbuf_", "carrier"),
    ("pmap_", "pmap"), ("ptov_", "carrier"), ("cpu_", "thread"),
]


def category_for(name: str) -> str:
    for prefix, cat in CATEGORY_PREFIX:
        if name.startswith(prefix):
            return cat
    return "kernel"


def run_cmd(cmd: list[str], timeout: int, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed rc={proc.returncode}: {' '.join(cmd[:4])} ...\n"
            f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-3000:]}"
        )
    return proc


def symbolicate(kernelcache: Path, sig_dir: Path, ipsw_bin: str, timeout: int = 600) -> tuple[dict[str, int], Path]:
    if not sig_dir.is_dir():
        raise FileNotFoundError(f"symbolicator signatures directory missing: {sig_dir}")
    outdir = Path(tempfile.mkdtemp(prefix="sym_"))
    cmd = [ipsw_bin, "kernel", "symbolicate", "--signatures", str(sig_dir), "--json", "-o", str(outdir), str(kernelcache)]
    proc = run_cmd(cmd, timeout=timeout)
    maps = sorted(outdir.glob("*.symbols.json"))
    if not maps:
        raise RuntimeError(f"ipsw kernel symbolicate produced no symbols JSON\n{proc.stdout[-1000:]}\n{proc.stderr[-1000:]}")
    raw = json.load(open(maps[0]))
    by_name: dict[str, int] = {}
    for addr, name in raw.items():
        if isinstance(addr, str) and addr.isdigit() and isinstance(name, str):
            by_name.setdefault(name, int(addr))
    # ipsw prints one STATS line per Mach-O (xnu + each kext); keep the largest
    # (the kernel) for the summary.
    stats = {}
    all_stats = []
    for m in re.finditer(r"matched=(\d+) missed=(\d+) percent=([0-9.]+)% total=(\d+)", proc.stdout + proc.stderr):
        all_stats.append({"matched": int(m.group(1)), "missed": int(m.group(2)),
                          "percent": float(m.group(3)), "total": int(m.group(4))})
    if all_stats:
        stats = max(all_stats, key=lambda x: x["total"])
        stats["targets"] = len(all_stats)
    return by_name, maps[0], stats


def get_kext_meta(kernelcache: Path, ipsw_bin: str, timeout: int = 120) -> list[dict]:
    proc = run_cmd([ipsw_bin, "kernel", "kexts", "--json", str(kernelcache)], timeout=timeout, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
        return data if isinstance(data, list) else []
    except Exception:
        return []


# Canonical kernel virtual-address windows. iOS 27.0.1 on newer devices uses the
# wider 0xfffffe00... VA space; older builds use the classic 0xfffffff0... space.
KERNEL_VA_RANGES = (
    (0xFFFFFE0000000000, 0xFFFFFE8000000000),
    (0xFFFFFFF000000000, 0xFFFFFFFF00000000),
)


def is_kernel_va(v: object) -> bool:
    if not isinstance(v, int) or isinstance(v, bool):
        return False
    return any(lo <= v <= hi for lo, hi in KERNEL_VA_RANGES)


def validate_record(rec: dict, min_struct_offsets: int = 20) -> list[str]:
    errs = []
    offs = {(o["category"], o["name"]): o["value"] for o in rec["offsets"]}
    have_names = {o["name"] for o in rec["offsets"]}
    required = [
        ("kernel", "static_kernel_base"), ("kernel", "image_size"),
        ("kernel", "text_exec_base"), ("kernel", "host_vm_info64_control_base"),
        ("kernel", "host_vm_info64_data_base"),
        ("ane", "read_post_object_link_offset"), ("ane", "read_sink_low_plane"),
        ("ane", "write_low_plane"),
        ("symbol", "allproc"), ("symbol", "kernproc"), ("symbol", "rootvnode"),
    ]
    for key in required:
        if key not in offs:
            errs.append(f"missing required offset {key[0]}.{key[1]}")
    # PR #29 runtime profile + lara fields; fail the target at extract time
    # (partial-failure-safe) rather than poisoning a later global profile export.
    required_pr29_names = [
        "static_kernel_base", "image_size", "text_exec_base", "text_exec_probe_size",
        "trace_ring_base", "trace_ring_counter", "scratch_base", "scratch_size",
        "host_vm_info64_control_base", "host_vm_info64_data_base", "host_vm_info64_size",
        "bulk_read_control_base", "bulk_read_data_base", "bulk_read_flavor", "bulk_read_count",
        "bulk_read_ack_control_base", "bulk_read_ack_data_base",
        "bulk_read_ack_flavor", "bulk_read_ack_count",
        "read_post_object_link_offset", "read_sink_low_plane", "read_sink_high_plane",
        "write_low_plane", "write_high_plane", "hwx_cpusubtype", "capabilities",
        "exact_bind_vector_offset", "zero_map_count",
        "read_template", "read_template_size", "read_template_sha256",
        "write_template", "write_template_size", "write_template_sha256",
        "exact_write_template", "exact_write_template_size", "exact_write_template_sha256",
        "zero_template", "zero_template_size", "zero_template_sha256",
        "host_stats_umull_site", "proc_task_alloc", "thread_ro_tro_exc_actions",
        "allproc", "kernproc", "rootvnode",
        "ane_helper", "ane_consumer", "ane_immediate_caller", "ane_frame_size",
        "vm_map_pmap", "task_proc_ro", "task_size",
        "thread_machine_CpuDatap", "thread_id", "thread_jop_flags",
        "thread_cthread_self", "thread_mach_exc_info_subcode",
    ]
    for name in required_pr29_names:
        if name not in have_names:
            errs.append(f"missing PR29/lara field {name}")
    # sanity checks
    for key in (("kernel", "static_kernel_base"), ("kernel", "text_exec_base"),
                ("kernel", "host_vm_info64_control_base"), ("kernel", "host_vm_info64_data_base"),
                ("symbol", "allproc"), ("symbol", "kernproc"), ("symbol", "rootvnode")):
        v = offs.get(key)
        if isinstance(v, int) and not is_kernel_va(v):
            errs.append(f"{key[0]}.{key[1]} not a kernel VA: {hex(v)}")
    # Structural ANE geometry guard: legacy geometry (link=0, write=91/92)
    # requires the legacy read planes (235/236). A forced --read-sink 237,238
    # must not leak into 27.2 builds whose kext derives legacy geometry.
    if (offs.get(("ane", "read_post_object_link_offset")) == 0 and
            offs.get(("ane", "write_low_plane")) == 91):
        if offs.get(("ane", "read_sink_low_plane")) != 235:
            errs.append(
                "legacy ANE geometry (link=0, write=91/92) requires "
                f"read_sink_low_plane=235, got {offs.get(('ane', 'read_sink_low_plane'))!r}")
    struct_count = sum(1 for o in rec["offsets"] if o["category"] in ("thread", "task", "proc", "ipc", "vm", "kernel", "ane") and o["value_type"] in ("hex", "int") and isinstance(o["value"], int) and o["value"] < 0x10000)
    if struct_count < min_struct_offsets:
        errs.append(f"too few small numeric offsets ({struct_count} < {min_struct_offsets})")
    if not rec.get("kernel", {}).get("sha256"):
        errs.append("missing kernel sha256")
    return errs


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", required=True)
    ap.add_argument("--build", required=True)
    ap.add_argument("--version", default="")
    ap.add_argument("--url", default="")
    ap.add_argument("--kernelcache", required=True)
    ap.add_argument("--of2-dir", required=True)
    ap.add_argument("--sig-dir", required=True)
    ap.add_argument("--ipsw-bin", default="ipsw")
    ap.add_argument("--out", required=True)
    ap.add_argument("--kexts-dir", default="", help="extract all kexts here (ipsw kernel extract --all); hashed, never uploaded")
    ap.add_argument("--of2-args", default="", help="extra arguments passed to OffsetFinder2 terminus_profile.py (e.g. '--read-sink 237,238')")
    ap.add_argument("--allow-partial", action="store_true")
    args = ap.parse_args(argv)

    kc = Path(args.kernelcache)
    if not kc.is_file():
        raise SystemExit(f"kernelcache not found: {kc}")
    blob = kc.read_bytes()
    if blob[:4] != b"\xcf\xfa\xed\xfe":
        raise SystemExit(f"kernelcache is not a little-endian 64-bit Mach-O: {kc}")

    symbols, sym_path, sym_stats = symbolicate(kc, Path(args.sig_dir), args.ipsw_bin)
    kext_meta = get_kext_meta(kc, args.ipsw_bin)
    expected_hwx = device_hwx.ane_hwx_cpu_subtype(args.device)
    of2_args = args.of2_args
    if expected_hwx is not None and "--soc" not in of2_args.split():
        # OF2's MACHINE_CHIPS table omits some older iPads (e.g. iPad8,9-12);
        # feed the validated device-table subtype explicitly.
        of2_args = (of2_args + f" --soc {expected_hwx}").strip()
    of2 = of2_parse.run_of2(Path(args.of2_dir), kc, args.device, args.build, extra_args=of2_args)
    ext = oe.extract(blob, symbols, kext_meta)

    # Extract all kexts from the fileset with ipsw (fast, ~0.5s) so kext hashes
    # are canonical `ipsw kernel extract` file hashes (matching slopius/STATE.md
    # e.g. AppleH16ANEInterface b951012f...). Kext files stay in the ephemeral
    # work dir and are never committed or uploaded.
    if args.kexts_dir:
        kdir = Path(args.kexts_dir)
        kdir.mkdir(parents=True, exist_ok=True)
        try:
            run_cmd([args.ipsw_bin, "kernel", "extract", "--all", str(kc), "-o", str(kdir)], timeout=300)
            for k in ext["kexts"]:
                fp = kdir / k["bundle_id"]
                if fp.is_file():
                    kb = fp.read_bytes()
                    k["sha256"] = hashlib.sha256(kb).hexdigest()
                    k["size"] = len(kb)
                    k["hash_method"] = "sha256(ipsw kernel extract file)"
            ext["notes"].append(f"kexts extracted with ipsw kernel extract --all to {kdir} ({len(list(kdir.iterdir()))} entries; not uploaded)")
        except Exception as exc:
            ext["notes"].append(f"ipsw kernel extract --all failed ({exc}); kext hashes use segment-concat fallback")

    offsets_by_key: dict[tuple[str, str], dict] = {}
    # OF2 offsets first
    for name, o in of2["offsets"].items():
        rec = dict(o)
        rec.setdefault("category", "kernel")
        rec.setdefault("value_type", "hex" if isinstance(rec.get("value"), int) else "string")
        rec.setdefault("confidence", "static")
        offsets_by_key[(rec["category"], rec["name"])] = rec
    # own offsets
    for name, info in ext["offsets"].items():
        val = info["value"]
        rec = {
            "category": category_for(name),
            "name": name,
            "value": val,
            "value_type": "hex" if isinstance(val, int) else "string",
            "provenance": info.get("probe", "pattern"),
            "confidence": "static",
        }
        if info.get("evidence"):
            rec["evidence"] = info["evidence"]
        key = (rec["category"], rec["name"])
        if key in offsets_by_key and offsets_by_key[key]["value"] != val:
            raise RuntimeError(f"conflicting offset {key}: OF2={offsets_by_key[key]['value']} own={val}")
        offsets_by_key[key] = rec

    if expected_hwx is not None:
        hwx_key = ("ane", "hwx_cpusubtype")
        cur_hwx = offsets_by_key.get(hwx_key)
        if cur_hwx is None:
            offsets_by_key[hwx_key] = {
                "category": "ane", "name": "hwx_cpusubtype", "value": expected_hwx,
                "value_type": "hex", "provenance": "device_hwx:model_table",
                "confidence": "static",
            }
        elif cur_hwx.get("value") != expected_hwx:
            raise RuntimeError(
                f"hwx_cpusubtype mismatch for {args.device}: extracted {cur_hwx.get('value')} != device table {expected_hwx}"
            )
    offsets = sorted(offsets_by_key.values(), key=lambda x: (x["category"], x["name"]))
    record = {
        "schema_version": 1,
        "device": args.device,
        "build": args.build,
        "version": args.version,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": {"ipsw_url": args.url, "kernelcache_name": kc.name},
        "kernel": ext["kernel"],
        "anchor_symbols": ext["anchor_symbols"],
        "symbolicator": {**sym_stats, "symbols_total": len(symbols)},
        "of2": {"fields": of2["fields"], "notes": of2["notes"], "extra_args": args.of2_args},
        "offsets": offsets,
        "kexts": ext["kexts"],
        "warnings": ext["notes"],
    }
    if ext.get("slide_pin"):
        record["slide_pin"] = ext["slide_pin"]
    try:
        ane_vals = {
            name: v["value"]
            for (_cat, name), v in offsets_by_key.items()
            if isinstance(v.get("value"), int)
        }
        ane_template = oe.probe_ane_template(oe.Kernel(blob), ane_vals)
    except Exception as exc:
        ane_template = None
        record["warnings"].append(f"ane_template probe failed: {exc}")
    if ane_template:
        record["ane_template"] = ane_template
    errs = validate_record(record)
    if errs and not args.allow_partial:
        record["validation_errors"] = errs
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(record, indent=2) + "\n")
        raise SystemExit("validation failed: " + "; ".join(errs))
    record["validation_errors"] = errs
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(record, indent=2) + "\n")
    tmp.replace(out)
    summary = {
        "device": args.device, "build": args.build, "version": args.version,
        "kernel_sha256": ext["kernel"]["sha256"], "offsets": len(offsets),
        "kexts": len(ext["kexts"]), "symbols": sym_stats, "warnings": len(ext["notes"]),
        "validation_errors": errs, "out": str(out),
    }
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
