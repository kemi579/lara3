#!/usr/bin/env python3
"""Fail-closed validation of offsets.db plus optional 24A435 cross-check."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

import db_io

REQUIRED_OFFSETS = [
    ("symbol", "allproc"), ("symbol", "kernproc"), ("symbol", "rootvnode"),
    ("kernel", "static_kernel_base"), ("kernel", "image_size"),
    ("kernel", "text_exec_base"), ("kernel", "host_vm_info64_control_base"),
    ("kernel", "host_vm_info64_data_base"),
    ("ane", "read_post_object_link_offset"), ("ane", "read_sink_low_plane"),
    ("ane", "write_low_plane"),
    # RemoteCall / socket-carrier / lara-completeness critical fields
    ("vm", "vm_map_entry_size"), ("vm", "vm_map_entry_start"), ("vm", "vm_map_entry_end"),
    ("vm", "vm_map_entry_object_or_delta"), ("vm", "vm_map_entry_alias"),
    ("vm", "vm_map_entry_flags"), ("vm", "vm_map_entry_bitfields"),
    ("vm", "vm_map_header_nentries"), ("vm", "vm_map_hdr"),
    ("vm", "vm_object_vo_un1_vou_size"), ("vm", "vm_object_ref_count"),
    ("proc", "proc_p_name"), ("proc", "proc_p_fd"), ("proc", "filedesc_fd_ofiles"),
    ("proc", "fileproc_fp_glob"), ("proc", "fileglob_fg_data"),
    ("proc", "ucred_cr_label"), ("proc", "proc_ro_p_ucred"),
    ("thread", "thread_machine_upcb"), ("thread", "thread_machine_contextdata"),
    ("vnode", "vnode_v_parent"), ("vnode", "vnode_v_data"),
    ("carrier", "socket_so_rcv"), ("carrier", "socket_sb_mbtail"),
    ("carrier", "socket_sb_flags"), ("carrier", "mbuf_m_len"),
    ("carrier", "mbuf_m_ext_refflags"),
]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="data/offsets.db")
    ap.add_argument("--baseline", default="baseline/known_24A435.json")
    ap.add_argument("--min-offsets", type=int, default=40)
    ap.add_argument("--no-crosscheck", action="store_true")
    args = ap.parse_args(argv)

    errs: list[str] = []
    checks: list[str] = []
    resolved_db = db_io.resolve_readable(args.db)
    if not resolved_db.is_file():
        raise SystemExit(f"missing database {args.db} (and {args.db}.gz)")
    with db_io.open_sqlite(args.db) as dbp:
        conn = sqlite3.connect(str(dbp))
        conn.row_factory = sqlite3.Row
        try:
            # schema / integrity
            ok = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if ok != "ok":
                errs.append(f"sqlite integrity_check={ok}")
            for tbl in ("builds", "offsets", "kexts", "meta"):
                if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)).fetchone():
                    errs.append(f"missing table {tbl}")
            builds = conn.execute("SELECT * FROM builds ORDER BY device, build").fetchall()
            if not builds:
                errs.append("no builds in database")
            for b in builds:
                dev, bld = b["device"], b["build"]
                offs = conn.execute("SELECT category,name,value_text,value_int,value_type FROM offsets WHERE device=? AND build=?", (dev, bld)).fetchall()
                if len(offs) < args.min_offsets:
                    errs.append(f"{dev} {bld}: only {len(offs)} offsets (< {args.min_offsets})")
                have = {(o["category"], o["name"]) for o in offs}
                for key in REQUIRED_OFFSETS:
                    if key not in have:
                        errs.append(f"{dev} {bld}: missing required {key[0]}.{key[1]}")
                if not b["kernel_sha256"]:
                    errs.append(f"{dev} {bld}: missing kernel_sha256")
                if not b["kext_count"]:
                    errs.append(f"{dev} {bld}: no kexts")
                dup = conn.execute("SELECT category,name,COUNT(*) c FROM offsets WHERE device=? AND build=? GROUP BY category,name HAVING c>1", (dev, bld)).fetchall()
                if dup:
                    errs.append(f"{dev} {bld}: duplicate offset keys {[dict(x) for x in dup]}")
                checks.append(f"build {dev} {bld}: offsets={len(offs)} kexts={b['kext_count']} sha={b['kernel_sha256'][:12]}")
        finally:
            conn.close()

    if not args.no_crosscheck and Path(args.baseline).is_file():
        base = json.loads(Path(args.baseline).read_text())
        dev, bld = base["device"], base["build"]
        with db_io.open_sqlite(args.db) as dbp:
            conn = sqlite3.connect(str(dbp))
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute("SELECT * FROM builds WHERE device=? AND build=?", (dev, bld)).fetchone()
                if row is None:
                    checks.append(f"cross-check skipped: baseline build {dev} {bld} not in database")
                else:
                    mism = []
                    for key, exp in base["strict"].items():
                        cat, name = key.split(".", 1)
                        r = conn.execute("SELECT value_text,value_int,value_type FROM offsets WHERE device=? AND build=? AND category=? AND name=?", (dev, bld, cat, name)).fetchone()
                        if r is None:
                            mism.append(f"{key}: missing (expected {exp})")
                            continue
                        got = r["value_text"]
                        # numeric compare to tolerate 0x0 vs 0 formatting
                        try:
                            if int(got, 0) == int(exp, 0):
                                continue
                        except Exception:
                            pass
                        if got != exp:
                            mism.append(f"{key}: got {got}, expected {exp}")
                    for col, exp in base.get("kernel_meta_strict", {}).items():
                        got = row[col]
                        if isinstance(exp, int):
                            ok = got == exp
                        else:
                            try:
                                ok = int(str(got), 0) == int(str(exp), 0)
                            except Exception:
                                ok = str(got) == str(exp)
                        if not ok:
                            mism.append(f"builds.{col}: got {got}, expected {exp}")
                    if mism:
                        errs.extend("cross-check " + m for m in mism)
                    else:
                        checks.append(f"cross-check {dev} {bld}: {len(base['strict'])} strict offsets + kernel meta PASS")
            finally:
                conn.close()

    for c in checks:
        print("CHECK", c)
    if errs:
        for e in errs:
            print("FAIL", e, file=sys.stderr)
        print(f"RESULT: FAIL ({len(errs)} errors)", file=sys.stderr)
        sys.exit(1)
    print("RESULT: PASS")


if __name__ == "__main__":
    main()
