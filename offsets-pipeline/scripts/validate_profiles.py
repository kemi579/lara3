#!/usr/bin/env python3
"""Validate generated Terminus + lara profiles against the DB and baseline."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import export_profiles as ep
import signing
import device_hwx

SLIDE_PIN_SCHEMA = 1
SLIDE_PIN_KIND = "kaslr_leak_lr_vote"
SLIDE_PIN_MIN = 0x00000000
SLIDE_PIN_MAX = 0xFFFFC000
SLIDE_PIN_STEP = 0x4000
SLIDE_PIN_LOW_BITS = 36
SLIDE_PIN_LOW_MASK = (1 << SLIDE_PIN_LOW_BITS) - 1


def validate_va_layout(ident: str, vl: dict, lman: dict, errs: list[str]) -> None:
    if not isinstance(vl, dict):
        errs.append(f"{ident}: va_layout is not an object")
        return
    ex = lman.get("extra_db_offsets", {})
    base = ex.get("static_kernel_base") if isinstance(ex, dict) else None
    try:
        exp = ep.va_layout_for_base(base)
    except Exception as exc:
        errs.append(f"{ident}: va_layout base invalid: {exc}")
        return
    if vl != exp:
        errs.append(f"{ident}: va_layout does not match static_kernel_base-derived layout")
    if vl.get("schema") != 1 or vl.get("kind") != "kernel_va_layout":
        errs.append(f"{ident}: va_layout schema/kind invalid")
    bits = vl.get("bits")
    if bits not in (39, 42):
        errs.append(f"{ident}: va_layout bits invalid: {bits!r}")
    if isinstance(bits, int) and vl.get("va_mask") != (1 << bits) - 1:
        errs.append(f"{ident}: va_layout va_mask mismatch")
    if isinstance(bits, int) and vl.get("sign_extend_mask") != (~((1 << bits) - 1)) & ((1 << 64) - 1):
        errs.append(f"{ident}: va_layout sign_extend_mask mismatch")
    if vl.get("top_byte_tag") != (bits == 42):
        errs.append(f"{ident}: va_layout top_byte_tag mismatch for bits={bits}")
    if vl.get("preserve_tag") != vl.get("top_byte_tag"):
        errs.append(f"{ident}: va_layout preserve_tag != top_byte_tag")
    if vl.get("tag_bits") != 8 or vl.get("tag_mask") != 0xFF00000000000000 or vl.get("tag_shift") != 56:
        errs.append(f"{ident}: va_layout tag metadata invalid")
    if vl.get("canonical_top_byte") != 0xFF:
        errs.append(f"{ident}: va_layout canonical_top_byte != 0xff")


def validate_slide_leak(ident: str, sl: dict, lman: dict, errs: list[str]) -> None:
    if not isinstance(sl, dict):
        errs.append(f"{ident}: slide_leak is not an object")
        return
    if sl.get("schema") != 1 or sl.get("kind") != "kaslr_decmpfs_leak":
        errs.append(f"{ident}: slide_leak schema/kind invalid")
    version = sl.get("os_version")
    exp = ep.slide_leak_for_version(version if isinstance(version, str) else "")
    if sl != exp:
        errs.append(f"{ident}: slide_leak does not match OS version rule for {version!r}")
    tr = sl.get("triggers")
    if not isinstance(tr, dict):
        errs.append(f"{ident}: slide_leak triggers missing")
        return
    for name in ("resourcefork", "lzfse_bvxn"):
        t = tr.get(name)
        if not isinstance(t, dict) or not isinstance(t.get("available"), bool) or not isinstance(t.get("params"), dict):
            errs.append(f"{ident}: slide_leak trigger {name} invalid")
    preferred = sl.get("preferred")
    if preferred not in ("lzfse_bvxn", "resourcefork", "none"):
        errs.append(f"{ident}: slide_leak preferred invalid: {preferred!r}")
    else:
        if preferred == "none":
            if any(isinstance(tr.get(n), dict) and tr[n].get("available") for n in ("resourcefork", "lzfse_bvxn")):
                errs.append(f"{ident}: slide_leak preferred none but a trigger is available")
        elif not (isinstance(tr.get(preferred), dict) and tr[preferred].get("available")):
            errs.append(f"{ident}: slide_leak preferred {preferred} is not available")


def validate_slide_pin(ident: str, sp: dict, lman: dict, errs: list[str]) -> None:
    if not isinstance(sp, dict):
        errs.append(f"{ident}: slide_pin is not an object")
        return
    if sp.get("schema") != SLIDE_PIN_SCHEMA:
        errs.append(f"{ident}: slide_pin schema {sp.get('schema')} != {SLIDE_PIN_SCHEMA}")
    if sp.get("kind") != SLIDE_PIN_KIND:
        errs.append(f"{ident}: slide_pin kind {sp.get('kind')!r} != {SLIDE_PIN_KIND!r}")
    src = sp.get("source")
    if not isinstance(src, dict) or not isinstance(src.get("bundle_id"), str) or not src["bundle_id"].endswith("ANEInterface"):
        errs.append(f"{ident}: slide_pin source bundle_id invalid")
        src = {}
    if src.get("segment") != "__TEXT_EXEC":
        errs.append(f"{ident}: slide_pin source segment must be __TEXT_EXEC")
    te_va, te_size = src.get("vmaddr"), src.get("vmsize")
    if not isinstance(te_va, int) or not isinstance(te_size, int) or te_va <= 0 or te_size <= 0:
        errs.append(f"{ident}: slide_pin source vmaddr/vmsize invalid")
        te_va, te_size = 0, 0
    slide = sp.get("slide")
    exp_slide = {"min": SLIDE_PIN_MIN, "max": SLIDE_PIN_MAX, "step": SLIDE_PIN_STEP,
                 "low_bits": SLIDE_PIN_LOW_BITS, "low_mask": SLIDE_PIN_LOW_MASK}
    if slide != exp_slide:
        errs.append(f"{ident}: slide_pin slide range metadata mismatch")
    cands = sp.get("candidates")
    if not isinstance(cands, list) or not cands:
        errs.append(f"{ident}: slide_pin candidates empty/missing")
        cands = []
    vote = sp.get("vote")
    if not isinstance(vote, dict):
        errs.append(f"{ident}: slide_pin vote metadata missing")
    else:
        for k in ("min_hits", "min_distinct", "min_ratio"):
            if not isinstance(vote.get(k), int) or vote[k] < 1:
                errs.append(f"{ident}: slide_pin vote.{k} invalid")
        if isinstance(vote.get("min_distinct"), int) and vote["min_distinct"] > len(cands):
            errs.append(f"{ident}: slide_pin vote.min_distinct exceeds candidate count")
        if not isinstance(vote.get("require_all"), bool):
            errs.append(f"{ident}: slide_pin vote.require_all must be bool")
    ex = lman.get("extra_db_offsets", {})
    base, size = ex.get("static_kernel_base"), ex.get("image_size")
    band = (lman.get("va_layout") or {}).get("active_band") if isinstance(lman.get("va_layout"), dict) else None
    seen_va, seen_name = set(), set()
    for c in cands:
        if not isinstance(c, dict):
            errs.append(f"{ident}: slide_pin candidate not an object")
            continue
        va, low36, off = c.get("va"), c.get("low36"), c.get("offset")
        name = c.get("name")
        if not isinstance(name, str) or not name:
            errs.append(f"{ident}: slide_pin candidate missing name")
        elif name in seen_name:
            errs.append(f"{ident}: duplicate slide_pin candidate name {name}")
        else:
            seen_name.add(name)
        if band == "wide":
            va_ok = isinstance(va, int) and 0xFFFFFE0000000000 <= va < 0xFFFFFE8000000000
        elif band == "classic":
            va_ok = isinstance(va, int) and 0xFFFFFFF000000000 <= va < 0xFFFFFFFF00000000
        else:
            va_ok = isinstance(va, int) and (0xFFFFFE0000000000 <= va < 0xFFFFFE8000000000 or 0xFFFFFFF000000000 <= va < 0xFFFFFFFF00000000)
        if not va_ok:
            errs.append(f"{ident}: slide_pin candidate {name} VA out of range for {band or 'kernel'} band: {va!r}")
            continue
        if va in seen_va:
            errs.append(f"{ident}: duplicate slide_pin candidate VA {hex(va)}")
        seen_va.add(va)
        if low36 != (va & SLIDE_PIN_LOW_MASK):
            errs.append(f"{ident}: slide_pin candidate {name} low36 mismatch")
        if not isinstance(off, int) or off != va - te_va or not (0 <= off < te_size):
            errs.append(f"{ident}: slide_pin candidate {name} offset outside {src.get('bundle_id')} __TEXT_EXEC")
        if isinstance(base, int) and isinstance(size, int) and not (base <= va < base + size):
            errs.append(f"{ident}: slide_pin candidate {name} outside kernel image")
        if not isinstance(c.get("pattern"), str) or not c["pattern"]:
            errs.append(f"{ident}: slide_pin candidate {name} missing pattern provenance")


def validate_ane_template(ident: str, at: dict, lman: dict, errs: list[str]) -> None:
    if not isinstance(at, dict):
        errs.append(f"{ident}: ane_template is not an object")
        return
    if at.get("schema") != 1:
        errs.append(f"{ident}: ane_template schema {at.get('schema')} != 1")
    if at.get("kind") != "ane_f2_slot_map":
        errs.append(f"{ident}: ane_template kind {at.get('kind')!r} != 'ane_f2_slot_map'")
    src = at.get("source")
    if not isinstance(src, dict) or not isinstance(src.get("bundle_id"), str) or not src["bundle_id"].endswith("ANEInterface"):
        errs.append(f"{ident}: ane_template source bundle_id invalid")
    ex = lman.get("extra_db_offsets", {})
    base, size = ex.get("static_kernel_base"), ex.get("image_size")
    for key in ("do_program_create", "complete_program_create", "program_load"):
        va = (src or {}).get(key)
        if not isinstance(va, int) or (isinstance(base, int) and isinstance(size, int) and not (base <= va < base + size)):
            errs.append(f"{ident}: ane_template source.{key} invalid/outside image")
    store = at.get("store")
    if not isinstance(store, dict):
        errs.append(f"{ident}: ane_template store missing")
        store = {}
    off = store.get("offset")
    if not isinstance(off, int) or not (0 < off <= 0x10000) or off % 8:
        errs.append(f"{ident}: ane_template store.offset invalid: {off!r}")
        off = 0
    for key in ("pc1", "pc2"):
        va = store.get(key)
        if not isinstance(va, int) or (isinstance(base, int) and isinstance(size, int) and not (base <= va < base + size)):
            errs.append(f"{ident}: ane_template store.{key} invalid/outside image")
    slots = at.get("slots")
    if not isinstance(slots, dict):
        errs.append(f"{ident}: ane_template slots missing")
        slots = {}
    slot_keys = ("x20_lo", "x20_hi", "x21_lo", "x21_hi", "x28_lo", "x28_hi", "x20_add", "x28_add")
    for key in slot_keys:
        v = slots.get(key)
        if not isinstance(v, int) or not (0 < v < 0x20000000):
            errs.append(f"{ident}: ane_template slots.{key} invalid: {v!r}")
    if all(isinstance(slots.get(k), int) for k in slot_keys):
        for lo, hi, add in (("x20_lo", "x20_hi", "x20_add"), ("x21_lo", "x21_hi", None), ("x28_lo", "x28_hi", "x28_add")):
            if slots[hi] != slots[lo] + 1:
                errs.append(f"{ident}: ane_template slots.{hi} != {lo}+1")
            if add and slots[add] != slots[lo] + 4:
                errs.append(f"{ident}: ane_template slots.{add} != {lo}+4")
    regs = at.get("regs")
    if regs is not None:
        if not isinstance(regs, dict):
            errs.append(f"{ident}: ane_template regs invalid")
        else:
            vals = [regs.get(k) for k in ("value", "base1", "base2")]
            if any(not isinstance(v, str) or not re.fullmatch(r"x(19|2[0-8])", v) for v in vals):
                errs.append(f"{ident}: ane_template regs fields invalid: {vals!r}")
            elif len(set(vals)) != 3:
                errs.append(f"{ident}: ane_template regs not distinct: {vals!r}")
    read = at.get("read")
    if not isinstance(read, dict):
        errs.append(f"{ident}: ane_template read missing")
        read = {}
    for key in ("resource_offset", "pointer_offset", "final_offset", "v_sub", "delta20", "delta28"):
        if not isinstance(read.get(key), int) or read[key] < 0:
            errs.append(f"{ident}: ane_template read.{key} invalid: {read.get(key)!r}")
    if "out_offset" in read and (not isinstance(read["out_offset"], int) or not (0 < read["out_offset"] < 0x1000)):
        errs.append(f"{ident}: ane_template read.out_offset invalid: {read['out_offset']!r}")
    if isinstance(read.get("resource_offset"), int) and isinstance(read.get("pointer_offset"), int):
        if read.get("v_sub") != read["pointer_offset"]:
            errs.append(f"{ident}: ane_template read.v_sub != read.pointer_offset")
        if read.get("delta28") != ((read["resource_offset"] - off) & 0xFFFFFFFF):
            errs.append(f"{ident}: ane_template read.delta28 != (resource_offset - store.offset) mod 2^32")
        if isinstance(read.get("final_offset"), int) and read["final_offset"] != off + 8:
            errs.append(f"{ident}: ane_template read.final_offset != store.offset+8")
    benign = at.get("benign")
    if not isinstance(benign, dict) or any(not isinstance(benign.get(k), int) for k in ("v64_low", "v64_high", "delta20", "delta28")):
        errs.append(f"{ident}: ane_template benign fields invalid")
    write = at.get("write")
    if not isinstance(write, dict) or any(not isinstance(write.get(k), int) for k in ("delta28", "delta20")):
        errs.append(f"{ident}: ane_template write fields invalid")
    po = at.get("patch_offsets")
    if not isinstance(po, dict) or not isinstance(po.get("read"), dict) or not isinstance(po.get("write"), dict):
        errs.append(f"{ident}: ane_template patch_offsets missing/invalid")
    else:
        for sect in ("read", "write"):
            for k, v in po[sect].items():
                if not isinstance(v, int) or v <= 0:
                    errs.append(f"{ident}: ane_template patch_offsets.{sect}.{k} invalid")


def validate_pr29_runtime(ident: str, lman: dict, errs: list[str],
                          template_seen: dict[str, tuple[int, str]]) -> None:
    """Fail-closed check for every extra_db_offsets field read by PR #29."""
    ex = lman.get("extra_db_offsets")
    if not isinstance(ex, dict):
        errs.append(f"{ident}: extra_db_offsets missing/not an object")
        return
    required = []
    for _, dbname, _ in ep.TERMINUS_FIELDS:
        required.append(dbname)
    required.extend(ep.TERMINUS_ADDRESS_KEYS)
    required.extend(ep.PR29_RUNTIME_EXTRA_FIELDS)
    required.extend([
        "read_post_object_link_offset", "read_sink_low_plane",
        "read_sink_high_plane", "write_low_plane", "write_high_plane",
        "hwx_cpusubtype", "capabilities", "zero_map_count",
        "host_stats_umull_site", "proc_task_alloc", "thread_ro_tro_exc_actions",
        "thread_machine_flags", "thread_options", "task_exc_guard",
        "task_itk_space", "cpu_pending_ast",
    ])
    string_fields = {
        "read_template", "read_template_sha256",
        "write_template", "write_template_sha256",
        "exact_write_template", "exact_write_template_sha256",
        "zero_template", "zero_template_sha256",
    }
    for key in sorted(set(required)):
        if key not in ex:
            errs.append(f"{ident}: extra_db_offsets missing PR29 field {key}")
            continue
        v = ex[key]
        if key in string_fields:
            if not isinstance(v, str) or not v:
                errs.append(f"{ident}: extra_db_offsets.{key} must be a non-empty string")
            elif key.endswith("_sha256") and not re.fullmatch(r"[0-9a-f]{64}", v):
                errs.append(f"{ident}: extra_db_offsets.{key} is not a 64-char lowercase sha256")
            continue
        if not isinstance(v, int) or isinstance(v, bool):
            errs.append(f"{ident}: extra_db_offsets.{key} must be an integer")
            continue
        if key == "read_post_object_link_offset":
            if v < 0 or (v != 0 and (v & 7)):
                errs.append(f"{ident}: extra_db_offsets.read_post_object_link_offset invalid: {v}")
        elif v == 0:
            errs.append(f"{ident}: extra_db_offsets.{key} must be non-zero")
    if not isinstance(ex.get("read_sink_low_plane"), int) or not isinstance(ex.get("read_sink_high_plane"), int) or ex["read_sink_high_plane"] != ex["read_sink_low_plane"] + 1:
        errs.append(f"{ident}: read sink plane pair invalid")
    if not isinstance(ex.get("write_low_plane"), int) or not isinstance(ex.get("write_high_plane"), int) or ex["write_high_plane"] != ex["write_low_plane"] + 1:
        errs.append(f"{ident}: write sink plane pair invalid")
    if ex.get("hwx_cpusubtype") != lman.get("ane_hwx_cpu_subtype"):
        errs.append(f"{ident}: extra_db_offsets.hwx_cpusubtype != ane_hwx_cpu_subtype")
    cap = ex.get("capabilities")
    if isinstance(cap, int) and not isinstance(cap, bool):
        names = ex.get("capabilities_names")
        if isinstance(names, str):
            mask = 0
            for n in names.split("|"):
                if n in ep.CAPABILITY_NAMES:
                    mask |= 1 << ep.CAPABILITY_NAMES.index(n)
            if cap != mask:
                errs.append(f"{ident}: capabilities mask {hex(cap)} != names mask {hex(mask)}")
    if "host_stats_variant" in ex and ex["host_stats_variant"] not in ("umull", "maddpt", "umaddl"):
        errs.append(f"{ident}: extra_db_offsets.host_stats_variant invalid: {ex['host_stats_variant']!r}")
    for slot in ("read", "write", "exact_write", "zero"):
        name = ex.get(f"{slot}_template")
        size = ex.get(f"{slot}_template_size")
        sha = ex.get(f"{slot}_template_sha256")
        if not isinstance(name, str) or not name or not isinstance(size, int) or size <= 0 or not isinstance(sha, str):
            continue
        prev = template_seen.get(name)
        if prev is None:
            template_seen[name] = (size, sha)
        elif prev != (size, sha):
            errs.append(f"{ident}: template {name} identity conflicts with earlier profile: {prev} != {(size, sha)}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--profiles", default="profiles")
    ap.add_argument("--db", default="data/offsets.db")
    ap.add_argument("--baseline", default="baseline/known_24A435.json")
    ap.add_argument("--public-key", default=signing.PUBLIC_KEY_DEFAULT)
    args = ap.parse_args(argv)

    errs: list[str] = []
    checks: list[str] = []
    pdir = Path(args.profiles)
    builds = ep.load_db(Path(args.db))
    manifest = json.loads((pdir / "index.json").read_text())
    by_key = {(b["build"]["device"], b["build"]["build"]): b for b in builds}
    pubkey = Path(args.public_key)
    if not pubkey.is_file():
        errs.append(f"public key missing: {pubkey}")
    else:
        checks.append(f"public key {pubkey} sha256={hashlib.sha256(pubkey.read_bytes()).hexdigest()[:16]}")
    ok_idx, msg_idx = signing.verify_index_envelope(manifest, pubkey) if pubkey.is_file() else (False, "no pubkey")
    if not ok_idx:
        errs.append(f"index signature verification failed: {msg_idx}")
    else:
        checks.append("index.json Ed25519 signature PASS")
    if len(manifest.get("builds", [])) != len(builds):
        errs.append(f"profile manifest builds={len(manifest.get('builds', []))} db builds={len(builds)}")
    manifest_by_key = {(e.get("device"), e.get("build")): e for e in manifest.get("builds", [])}
    template_seen: dict[str, tuple[int, str]] = {}

    for b in builds:
        dev, bld = b["build"]["device"], b["build"]["build"]
        ident = ep.sanitize_id(dev, bld)
        tpath = pdir / "terminus" / "device_profiles" / f"{ident}.json"
        if not tpath.is_file():
            errs.append(f"missing {tpath}")
            continue
        tprof = json.loads(tpath.read_text())
        # Terminus schema keys
        for key in ("schema", "status", "machine", "build", "kernel_sha256", "ane_interface", "addresses", "evidence", "templates_validated"):
            if key not in tprof:
                errs.append(f"{ident}: Terminus JSON missing key {key}")
        if tprof.get("schema") != 1 or tprof.get("machine") != dev or tprof.get("build") != bld:
            errs.append(f"{ident}: Terminus identity mismatch")
        if tprof.get("kernel_sha256") != b["build"]["kernel_sha256"]:
            errs.append(f"{ident}: kernel_sha256 mismatch")
        for key in ep.TERMINUS_ADDRESS_KEYS:
            if key not in tprof.get("addresses", {}):
                errs.append(f"{ident}: Terminus addresses missing {key}")
        # Compare generated values to DB for every struct field
        expected_prof, expected_entry, _ = ep.build_terminus(b)
        for k in ("addresses", "evidence", "templates", "ane_interface",
                  "template_catalog", "template_catalog_sha256"):
            if tprof.get(k) != expected_prof.get(k):
                errs.append(f"{ident}: Terminus JSON {k} differs from DB-derived expectation")
        entry_path = pdir / "terminus" / "entries" / f"{ident}.c"
        if not entry_path.is_file() or expected_entry not in entry_path.read_text():
            errs.append(f"{ident}: Terminus C entry mismatch")
        # Check every expected struct field appears in entry
        for field, _, _ in ep.TERMINUS_FIELDS:
            if f".{field} =" not in expected_entry:
                errs.append(f"{ident}: Terminus entry missing field {field}")
        for field in ("identifier", "machine", "build", "capabilities"):
            if f".{field} =" not in expected_entry:
                errs.append(f"{ident}: Terminus entry missing field {field}")

        # lara signed profile envelope
        lpath = pdir / "lara" / f"{ident}.json"
        if not lpath.is_file():
            errs.append(f"missing {lpath}")
            continue
        envelope = json.loads(lpath.read_text())
        ok_sig, msg_sig = signing.verify_profile_envelope(envelope, pubkey) if pubkey.is_file() else (False, "no pubkey")
        if not ok_sig:
            errs.append(f"{ident}: signed profile verification failed: {msg_sig}")
        if envelope.get("machine") != dev or envelope.get("build") != bld:
            errs.append(f"{ident}: signed envelope identity mismatch")
        if envelope.get("kernel_uuid") != (b["build"].get("kernel_uuid") or ""):
            errs.append(f"{ident}: signed envelope kernel_uuid mismatch")
        lman = envelope.get("profile", {})
        exp_lman, exp_block, fn = ep.build_lara(b)
        for k in ("lara_offsets", "missing", "completeness", "carrier_offsets", "kernel_sha256",
                  "va_layout", "slide_leak", "slide_pin", "ane_template",
                  "ane_hwx_cpu_subtype", "ane_hwx_cpu_subtype_source",
                  "templates", "carrier", "read_relay", "bulk_read", "remote_call",
                  "terminus_port"):
            if lman.get(k) != exp_lman.get(k):
                errs.append(f"{ident}: lara profile {k} differs from DB-derived expectation")
        for inv in ep.structural_invariant_errors(dev, bld, lman, b.get("kexts") or []):
            errs.append(inv)
        for inv in ep.terminus_port_errors(dev, bld, lman, b.get("kexts") or []):
            errs.append(inv)
        tpl = lman.get("templates")
        if not isinstance(tpl, dict) or tpl.get("families") != ep.TEMPLATE_CATALOG:
            errs.append(f"{ident}: template catalog missing/mismatch")
        elif tpl.get("catalog_sha256") != ep.TEMPLATE_CATALOG_SHA256:
            errs.append(f"{ident}: template catalog sha256 mismatch")
        if isinstance(lman.get("extra_db_offsets"), dict):
            for slot in ("read", "write", "exact_write", "zero"):
                ent = tpl.get(slot) if isinstance(tpl, dict) else None
                if not isinstance(ent, dict):
                    continue
                ex = lman["extra_db_offsets"]
                if (ex.get(f"{slot}_template"), ex.get(f"{slot}_template_size"),
                        ex.get(f"{slot}_template_sha256")) != (
                            ent.get("name"), ent.get("size"), ent.get("sha256")):
                    errs.append(f"{ident}: templates.{slot} not bound in extra_db_offsets")
        if lman.get("va_layout") is not None:
            validate_va_layout(ident, lman["va_layout"], lman, errs)
        if lman.get("slide_leak") is not None:
            validate_slide_leak(ident, lman["slide_leak"], lman, errs)
        if lman.get("slide_pin") is not None:
            validate_slide_pin(ident, lman["slide_pin"], lman, errs)
        if lman.get("ane_template") is not None:
            validate_ane_template(ident, lman["ane_template"], lman, errs)
        hwx = lman.get("ane_hwx_cpu_subtype")
        if not isinstance(hwx, int) or isinstance(hwx, bool) or not (1 <= hwx <= 0xFFFF):
            errs.append(f"{ident}: invalid/missing ane_hwx_cpu_subtype {hwx!r}")
        else:
            table_hwx = device_hwx.ane_hwx_cpu_subtype(dev)
            if table_hwx is not None and hwx != table_hwx:
                errs.append(f"{ident}: ane_hwx_cpu_subtype {hwx} != device table {table_hwx}")
            ex = lman.get("extra_db_offsets", {})
            if isinstance(ex.get("hwx_cpusubtype"), int) and ex["hwx_cpusubtype"] != hwx:
                errs.append(f"{ident}: extra_db_offsets.hwx_cpusubtype {ex['hwx_cpusubtype']} != ane_hwx_cpu_subtype {hwx}")
            if ex.get("ane_hwx_cpu_subtype") != hwx:
                errs.append(f"{ident}: extra_db_offsets.ane_hwx_cpu_subtype mismatch")
        validate_pr29_runtime(ident, lman, errs, template_seen)
        cpath = pdir / "lara" / f"offsets_{ident.replace(',', '_')}.m"
        if not cpath.is_file() or exp_block not in cpath.read_text():
            errs.append(f"{ident}: lara C block mismatch")
        if lman.get("missing"):
            errs.append(f"{ident}: lara profile incomplete, missing {lman['missing']}")
        if fn:
            if f"apply_offsets_{ep.c_ident(dev, bld)}" not in (pdir / "lara" / "offsets_generated.m").read_text():
                errs.append(f"{ident}: lara dispatch missing complete build")
        else:
            errs.append(f"{ident}: lara profile incomplete (no dispatch function)")
        # index entry must reference the same signed profile sha/signature
        ent = manifest_by_key.get((dev, bld))
        if not ent:
            errs.append(f"{ident}: missing from index.json builds")
        else:
            if ent.get("sha256") != envelope.get("sha256") or ent.get("signature_ed25519") != envelope.get("signature_ed25519"):
                errs.append(f"{ident}: index.json sha256/signature mismatch with signed profile")
            if ent.get("profile") != f"lara/{ident}.json":
                errs.append(f"{ident}: index.json profile path mismatch")
            if ent.get("slide_pin") != ep.slide_pin_summary(lman.get("slide_pin")):
                errs.append(f"{ident}: index.json slide_pin summary mismatch")
            if ent.get("va_layout") != ep.va_layout_summary(lman.get("va_layout")):
                errs.append(f"{ident}: index.json va_layout summary mismatch")
            if ent.get("slide_leak") != ep.slide_leak_summary(lman.get("slide_leak")):
                errs.append(f"{ident}: index.json slide_leak summary mismatch")
            if ent.get("ane_hwx_cpu_subtype") != hwx:
                errs.append(f"{ident}: index.json ane_hwx_cpu_subtype mismatch")
            if ent.get("ane_template") != ep.ane_template_summary(lman.get("ane_template")):
                errs.append(f"{ident}: index.json ane_template summary mismatch")
            if ent.get("templates") != ep.templates_summary(lman.get("templates")):
                errs.append(f"{ident}: index.json templates summary mismatch")
        sp_n = len(lman["slide_pin"]["candidates"]) if isinstance(lman.get("slide_pin"), dict) and isinstance(lman["slide_pin"].get("candidates"), list) else 0
        at_off = (lman.get("ane_template") or {}).get("store", {}).get("offset") if isinstance(lman.get("ane_template"), dict) else None
        vl_bits = (lman.get("va_layout") or {}).get("bits") if isinstance(lman.get("va_layout"), dict) else None
        leak_pref = (lman.get("slide_leak") or {}).get("preferred") if isinstance(lman.get("slide_leak"), dict) else None
        checks.append(f"{ident}: terminus fields={len(ep.TERMINUS_FIELDS)} lara={lman['completeness']['covered']}/{lman['completeness']['total']} missing={len(lman['missing'])} hwx_subtype={hwx} va_bits={vl_bits} leak={leak_pref} slide_pin={sp_n} ane_store={hex(at_off) if isinstance(at_off,int) else 'none'} signed={'PASS' if ok_sig else 'FAIL'} sha256={envelope.get('sha256','')[:12]}")
    for req in ("lara/offsets_generated.m", "lara/offsets_generated.h", "lara/offsets_all.json"):
        if not (pdir / req).is_file():
            errs.append(f"missing generated lara file {req}")

    # Baseline cross-check for 24A435 lara profile
    base_path = Path(args.baseline)
    if base_path.is_file():
        base = json.loads(base_path.read_text())
        dev, bld = base["device"], base["build"]
        if (dev, bld) in by_key:
            ident = ep.sanitize_id(dev, bld)
            lman = json.loads((pdir / "lara" / f"{ident}.json").read_text()).get("profile", {})
            ref = base.get("lara_offsets_27_0_reference", {})
            for var, exp in ref.items():
                got = lman["lara_offsets"].get(var)
                if got is None or int(got) != int(exp, 0):
                    errs.append(f"lara baseline {ident}: {var} got {got}, expected {exp}")
            if lman["missing"]:
                errs.append(f"lara baseline {ident}: missing {lman['missing']}")
            else:
                checks.append(f"lara baseline {ident}: {len(ref)}/{len(ref)} lara offsets PASS")
            # Terminus baseline strict addresses/fields where present
            tprof = json.loads((pdir / "terminus" / "device_profiles" / f"{ident}.json").read_text())
            strict = base.get("strict", {})
            for key, exp in strict.items():
                cat, name = key.split(".", 1)
                if cat == "kernel" and name in tprof["addresses"]:
                    if int(tprof["addresses"][name], 0) != int(exp, 0):
                        errs.append(f"Terminus baseline {ident}: addresses.{name} got {tprof['addresses'][name]}, expected {exp}")
                if cat == "ane" and name in tprof["evidence"]:
                    ev = tprof["evidence"][name]
                    vals = ev if isinstance(ev, list) else [ev]
                    if all(isinstance(x, int) for x in vals) and int(exp, 0) not in vals:
                        errs.append(f"Terminus baseline {ident}: evidence.{name} got {ev}, expected {exp}")
            checks.append(f"Terminus baseline {ident}: checked")

    for c in checks:
        print("CHECK", c)
    if errs:
        for e in errs:
            print("FAIL", e, file=sys.stderr)
        print(f"RESULT: FAIL ({len(errs)} errors)", file=sys.stderr)
        sys.exit(1)
    print(f"RESULT: PASS ({len(builds)} build profile(s))")


if __name__ == "__main__":
    main()
