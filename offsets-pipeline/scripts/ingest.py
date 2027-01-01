#!/usr/bin/env python3
"""Rebuild/upsert the offsets SQLite database and exports from per-build JSON records.

Convenient database:
  data/offsets.db          SQLite (builds, offsets, kexts, meta)
  data/offsets.csv         flat offsets table
  data/kexts.csv           flat kexts table
  data/index.json          build summary index
  data/README.md           human-readable dashboard
  data/builds/<dev>/<ver>_<build>.json   per-build records (source of truth)

Upsert semantics: each record replaces that (device, build)'s offsets/kexts
inside one transaction; other builds are untouched. Unique keys make repeated
runs idempotent.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

import db_io

SCHEMA = Path(__file__).resolve().parent / "schema.sql"
U64_MAX = (1 << 63) - 1


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_value(o: dict) -> tuple[int | None, str]:
    v = o.get("value")
    if isinstance(v, bool):
        return int(v), str(int(v))
    if isinstance(v, int):
        text = hex(v) if o.get("value_type") == "hex" or v >= 16 else str(v)
        if o.get("value_type") == "hex" or v >= 16:
            text = f"0x{v:x}"
        vi = v if v <= U64_MAX else None
        return vi, text
    return None, "" if v is None else str(v)


def record_path(record: dict, builds_dir: Path) -> Path:
    dev = record["device"].replace(",", "_")
    ver = record.get("version") or "unknown"
    return builds_dir / dev / f"{ver}_{record['build']}.json"


def load_records(builds_dir: Path) -> list[dict]:
    recs = []
    for p in sorted(builds_dir.rglob("*.json")):
        try:
            r = json.loads(p.read_text())
        except Exception as exc:
            raise SystemExit(f"invalid record {p}: {exc}")
        if isinstance(r, dict) and r.get("device") and r.get("build") and isinstance(r.get("offsets"), list):
            r["_path"] = str(p)
            recs.append(r)
    return recs


def apply_reference_offsets(recs: list[dict], baseline_path: Path) -> int:
    """Merge curated baseline reference offsets into matching records.

    Only offsets missing from the extracted record are added, with
    provenance `baseline:<device>-<build>` and confidence `static-reference`.
    The enriched record is written back to its per-build JSON so DB and JSON
    stay in sync. Returns number of offsets added.
    """
    if not baseline_path.is_file():
        return 0
    base = json.loads(baseline_path.read_text())
    refs = base.get("reference_offsets", {})
    if not refs:
        return 0
    dev, bld = base.get("device"), base.get("build")
    added = 0
    for rec in recs:
        if rec.get("device") != dev or rec.get("build") != bld:
            continue
        have = {(o.get("category"), o.get("name")) for o in rec.get("offsets", [])}
        new_offsets = list(rec.get("offsets", []))
        for name, info in sorted(refs.items()):
            cat = info.get("category", "kernel")
            if (cat, name) in have:
                continue
            val = info["value"]
            v = int(val, 0) if isinstance(val, str) else val
            new_offsets.append({
                "category": cat, "name": name, "value": v,
                "value_type": "hex" if isinstance(v, int) else "string",
                "provenance": f"baseline:{dev}-{bld}",
                "confidence": "static-reference",
                "evidence": info.get("source", str(baseline_path)),
            })
            added += 1
        if added and "_path" in rec:
            rec["offsets"] = sorted(new_offsets, key=lambda x: (x.get("category", ""), x.get("name", "")))
            rec["reference_offsets_applied"] = sum(
                1 for o in rec["offsets"] if str(o.get("provenance", "")).startswith("baseline:")
            )
            path = Path(rec["_path"])
            path.write_text(json.dumps({k: v for k, v in rec.items() if k != "_path"}, indent=2) + "\n")
    return added


def upsert_record(conn: sqlite3.Connection, rec: dict, ingested_at: str) -> None:
    device, build = rec["device"], rec["build"]
    version = rec.get("version") or ""
    kernel = rec.get("kernel", {})
    source = rec.get("source", {})
    sym = rec.get("symbolicator", {})
    conn.execute("DELETE FROM offsets WHERE device=? AND build=?", (device, build))
    conn.execute("DELETE FROM kexts WHERE device=? AND build=?", (device, build))
    conn.execute("DELETE FROM slide_pin WHERE device=? AND build=?", (device, build))
    conn.execute("DELETE FROM ane_template WHERE device=? AND build=?", (device, build))
    conn.execute(
        """INSERT INTO builds(device,build,version,kernel_sha256,kernel_size,kernel_uuid,
               darwin_version,xnu_version,fileset_text_base,kernel_text_base,image_size,kext_count,
               ipsw_url,symbolicator_matched,symbolicator_total,generated_at,ingested_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(device,build) DO UPDATE SET
             version=excluded.version, kernel_sha256=excluded.kernel_sha256,
             kernel_size=excluded.kernel_size, kernel_uuid=excluded.kernel_uuid,
             darwin_version=excluded.darwin_version, xnu_version=excluded.xnu_version,
             fileset_text_base=excluded.fileset_text_base, kernel_text_base=excluded.kernel_text_base,
             image_size=excluded.image_size, kext_count=excluded.kext_count,
             ipsw_url=excluded.ipsw_url, symbolicator_matched=excluded.symbolicator_matched,
             symbolicator_total=excluded.symbolicator_total, generated_at=excluded.generated_at,
             ingested_at=excluded.ingested_at""",
        (
            device, build, version, kernel.get("sha256"), kernel.get("size"), kernel.get("uuid"),
            kernel.get("darwin_version"), kernel.get("xnu_version"), kernel.get("fileset_text_base"),
            kernel.get("kernel_text_base"), kernel.get("image_size"), kernel.get("kext_count"),
            source.get("ipsw_url"), sym.get("matched"), sym.get("total"),
            rec.get("generated_at"), ingested_at,
        ),
    )
    rows = []
    for o in rec.get("offsets", []):
        vi, vt = canonical_value(o)
        rows.append((
            device, build, version, o.get("category"), o.get("name"), vi, vt,
            o.get("value_type"), o.get("provenance"), o.get("confidence"), o.get("evidence"),
            kernel.get("sha256"), rec.get("generated_at"),
        ))
    conn.executemany(
        """INSERT INTO offsets(device,build,version,category,name,value_int,value_text,value_type,
               provenance,confidence,evidence,kernel_sha256,updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(device,build,category,name) DO UPDATE SET
             version=excluded.version, value_int=excluded.value_int, value_text=excluded.value_text,
             value_type=excluded.value_type, provenance=excluded.provenance,
             confidence=excluded.confidence, evidence=excluded.evidence,
             kernel_sha256=excluded.kernel_sha256, updated_at=excluded.updated_at""",
        rows,
    )
    krows = []
    for k in rec.get("kexts", []):
        krows.append((
            device, build, k.get("bundle_id"), k.get("version"), k.get("short_version"),
            k.get("vmaddr") if isinstance(k.get("vmaddr"), str) else (hex(k["vmaddr"]) if isinstance(k.get("vmaddr"), int) else None),
            k.get("size"), k.get("sha256"), 1 if k.get("is_ane") else 0, k.get("hash_method"),
        ))
    conn.executemany(
        """INSERT INTO kexts(device,build,bundle_id,version,short_version,vmaddr,size,sha256,is_ane,hash_method)
           VALUES(?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(device,build,bundle_id) DO UPDATE SET
             version=excluded.version, short_version=excluded.short_version, vmaddr=excluded.vmaddr,
             size=excluded.size, sha256=excluded.sha256, is_ane=excluded.is_ane, hash_method=excluded.hash_method""",
        krows,
    )
    sp = rec.get("slide_pin")
    if isinstance(sp, dict) and sp:
        conn.execute(
            "INSERT INTO slide_pin(device,build,data) VALUES(?,?,?)",
            (device, build, json.dumps(sp, sort_keys=True, separators=(",", ":"))),
        )
    at = rec.get("ane_template")
    if isinstance(at, dict) and at:
        conn.execute(
            "INSERT INTO ane_template(device,build,data) VALUES(?,?,?)",
            (device, build, json.dumps(at, sort_keys=True, separators=(",", ":"))),
        )


def export_csv(conn: sqlite3.Connection, out: Path) -> None:
    cur = conn.execute("SELECT device,build,version,category,name,value_text,value_int,value_type,provenance,confidence,evidence,kernel_sha256,updated_at FROM offsets ORDER BY device,build,category,name")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["device", "build", "version", "category", "name", "value", "value_int", "value_type", "provenance", "confidence", "evidence", "kernel_sha256", "updated_at"])
        for row in cur:
            w.writerow(["" if x is None else x for x in row])


def export_kexts_csv(conn: sqlite3.Connection, out: Path) -> None:
    cur = conn.execute("SELECT device,build,bundle_id,version,short_version,vmaddr,size,sha256,is_ane,hash_method FROM kexts ORDER BY device,build,bundle_id")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["device", "build", "bundle_id", "version", "short_version", "vmaddr", "size", "sha256", "is_ane", "hash_method"])
        for row in cur:
            w.writerow(["" if x is None else x for x in row])


def export_index(conn: sqlite3.Connection, out: Path) -> None:
    cur = conn.execute("SELECT device,build,version,kernel_sha256,kernel_size,darwin_version,xnu_version,fileset_text_base,kernel_text_base,image_size,kext_count,ipsw_url,symbolicator_matched,symbolicator_total,generated_at,ingested_at FROM builds ORDER BY device,build")
    cols = [d[0] for d in cur.description]
    builds = []
    for row in cur.fetchall():
        b = dict(zip(cols, row))
        c = conn.execute("SELECT COUNT(*) FROM offsets WHERE device=? AND build=?", (b["device"], b["build"])).fetchone()[0]
        b["offset_count"] = c
        builds.append(b)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"schema_version": 1, "updated_at": now_iso(), "builds": builds}, indent=2) + "\n")


def export_readme(conn: sqlite3.Connection, out: Path) -> None:
    cur = conn.execute("SELECT device,build,version,kernel_sha256,darwin_version,xnu_version,offset_count FROM (SELECT b.device,b.build,b.version,b.kernel_sha256,b.darwin_version,b.xnu_version,(SELECT COUNT(*) FROM offsets o WHERE o.device=b.device AND o.build=b.build) AS offset_count FROM builds b) ORDER BY device,build")
    lines = [
        "# Offsets database",
        "",
        "Generated by `scripts/ingest.py`. Do not edit by hand.",
        "",
        "| Device | Build | Version | Darwin | XNU | Offsets | Kernel SHA-256 |",
        "| :--- | :--- | :--- | :--- | :--- | ---: | :--- |",
    ]
    for dev, build, ver, sha, darwin, xnu, cnt in cur.fetchall():
        lines.append(f"| `{dev}` | `{build}` | {ver or ''} | {darwin or ''} | `{xnu or ''}` | {cnt} | `{(sha or '')[:16]}` |")
    lines += [
        "",
        "Query examples:",
        "",
        "```sql",
        "-- all thread/task/vm/ipc struct offsets for iPhone17,5 24A435",
        "SELECT category, name, value_text, provenance FROM offsets",
        " WHERE device='iPhone17,5' AND build='24A435' ORDER BY category, name;",
        "",
        "-- compare allproc across builds",
        "SELECT device, build, value_text FROM offsets",
        " WHERE category='symbol' AND name='allproc' ORDER BY build;",
        "```",
        "",
    ]
    out.write_text("\n".join(lines))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--builds-dir", default="data/builds")
    ap.add_argument("--db", default="data/offsets.db")
    ap.add_argument("--csv", default="data/offsets.csv")
    ap.add_argument("--kexts-csv", default="data/kexts.csv")
    ap.add_argument("--index", default="data/index.json")
    ap.add_argument("--readme", default="data/README.md")
    ap.add_argument("--record", action="append", default=[], help="optional extra record file(s) to copy into builds-dir first")
    ap.add_argument("--baseline", default="baseline/known_24A435.json", help="baseline JSON with reference_offsets to merge (empty to disable)")
    args = ap.parse_args(argv)

    builds_dir = Path(args.builds_dir)
    builds_dir.mkdir(parents=True, exist_ok=True)
    for rp in args.record:
        rec = json.loads(Path(rp).read_text())
        dest = record_path(rec, builds_dir)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(rec, indent=2) + "\n")
    recs = load_records(builds_dir)
    if not recs:
        raise SystemExit(f"no build records found under {builds_dir}")
    ref_added = apply_reference_offsets(recs, Path(args.baseline)) if args.baseline else 0
    if ref_added:
        print(f"applied {ref_added} baseline reference offset(s) to matching build record(s)")
    for r in recs:
        r.pop("_path", None)

    out_path, out_is_gz = db_io.resolve_output(args.db)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = None
    if out_is_gz:
        fd, tmp_name = tempfile.mkstemp(prefix="offsets_ingest_", suffix=".db")
        os.close(fd)
        tmp_db = Path(tmp_name)
        if out_path.is_file():
            db_io.decompress_db(out_path, tmp_db)
        work_db = tmp_db
    else:
        work_db = out_path
    conn = sqlite3.connect(str(work_db))
    try:
        conn.executescript(SCHEMA.read_text())
        ingested_at = now_iso()
        with conn:
            for rec in recs:
                upsert_record(conn, rec, ingested_at)
            conn.execute("INSERT INTO meta(key,value) VALUES('updated_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (ingested_at,))
            conn.execute("INSERT INTO meta(key,value) VALUES('record_count',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(len(recs)),))
        export_csv(conn, Path(args.csv))
        export_kexts_csv(conn, Path(args.kexts_csv))
        export_index(conn, Path(args.index))
        export_readme(conn, Path(args.readme))
        # Reclaim delete/update free pages from upserted records so the
        # committed SQLite file stays compact before gzip.
        conn.execute("VACUUM")
    finally:
        conn.close()
    if out_is_gz:
        try:
            db_io.compress_db(tmp_db, out_path)
        finally:
            try:
                tmp_db.unlink()
            except FileNotFoundError:
                pass
    print(json.dumps({"records": len(recs), "db": str(out_path), "compressed": out_is_gz, "csv": args.csv, "index": args.index}))


if __name__ == "__main__":
    main()
