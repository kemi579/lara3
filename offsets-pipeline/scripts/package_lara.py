#!/usr/bin/env python3
"""Build a compile-checked lara drop-in package for a target device/build.

- Fails closed if the target is unknown or its lara profile is incomplete.
- Reuses export_profiles.py to generate the drop-in offsets_generated.m/.h,
  per-target JSON/C, offsets_all.json.
- Compiles the generated C against a stub offsets.h with the host C compiler and
  runs a dispatch test (target applies expected values; unknown build returns -1).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import export_profiles as ep
import signing


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="data/offsets.db")
    ap.add_argument("--out-dir", default="dist/lara")
    ap.add_argument("--device", default="iPhone17,5")
    ap.add_argument("--build", default="24A435")
    ap.add_argument("--cc", default="cc")
    ap.add_argument("--skip-compile", action="store_true")
    ap.add_argument("--profiles-dir", default="", help="reuse existing profiles dir (signed) instead of regenerating")
    ap.add_argument("--signing-key", default=os.environ.get("OFFSETS_SIGNING_KEY", ""))
    ap.add_argument("--public-key", default=signing.PUBLIC_KEY_DEFAULT)
    args = ap.parse_args(argv)

    builds = ep.load_db(Path(args.db))
    target = next((b for b in builds if b["build"]["device"] == args.device and b["build"]["build"] == args.build), None)
    if target is None:
        raise SystemExit(f"FAIL-CLOSED: unknown target {args.device} {args.build} not in {args.db}")
    tman, tblock, tfn = ep.build_lara(target)
    if tman["missing"] or tfn is None:
        raise SystemExit(f"FAIL-CLOSED: lara profile incomplete for {args.device} {args.build}: missing {tman['missing']}")

    out_dir = Path(args.out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="lara_prof_") as td:
        if args.profiles_dir:
            prof_dir = Path(args.profiles_dir)
        else:
            if not args.signing_key or not Path(args.signing_key).is_file():
                raise SystemExit("FAIL-CLOSED: --signing-key (or OFFSETS_SIGNING_KEY) required to generate signed profiles")
            prof_dir = Path(td) / "profiles"
            subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parent / "export_profiles.py"),
                 "--db", args.db, "--out-dir", str(prof_dir),
                 "--signing-key", args.signing_key, "--public-key", args.public_key],
                check=True, capture_output=True, text=True,
            )
        ident = ep.sanitize_id(args.device, args.build)
        lara_src = prof_dir / "lara"
        envelope = json.loads((lara_src / f"{ident}.json").read_text())
        pub = Path(args.public_key)
        if not pub.is_file():
            raise SystemExit(f"FAIL-CLOSED: public key not found: {pub}")
        ok_sig, msg_sig = signing.verify_profile_envelope(envelope, pub)
        if not ok_sig:
            raise SystemExit(f"FAIL-CLOSED: signed lara profile verification failed: {msg_sig}")
        if envelope.get("machine") != args.device or envelope.get("build") != args.build:
            raise SystemExit("FAIL-CLOSED: signed envelope identity mismatch")
        tman = envelope["profile"]
        files = {
            "offsets_generated.m": lara_src / "offsets_generated.m",
            "offsets_generated.h": lara_src / "offsets_generated.h",
            "offsets_all.json": lara_src / "offsets_all.json",
            f"offsets_{ident.replace(',', '_')}.m": lara_src / f"offsets_{ident.replace(',', '_')}.m",
            f"lara_offsets_{ident}.json": lara_src / f"{ident}.json",
        }
        for name, src in files.items():
            shutil.copy2(src, out_dir / name)

    (out_dir / "README.md").write_text(
        f"# lara drop-in offsets for {args.device} {args.build}\n\n"
        f"- Generated from `{args.db}` (kernel sha256 `{target['build']['kernel_sha256']}`).\n"
        f"- Signed profile: `lara_offsets_{ep.sanitize_id(args.device, args.build)}.json` "
        f"(Ed25519, sha256 `{envelope['sha256']}`); verify with `scripts/signing.py verify-profile`.\n"
        "- `offsets_generated.m` / `offsets_generated.h`: include/compile in lara; "
        "call `lara_apply_generated_offsets(machine, build)` and fail closed on non-zero return.\n"
        f"- Profile completeness: {tman['completeness']['covered']}/{tman['completeness']['total']} lara vars, 0 missing.\n"
        "- `offsets_all.json`: all complete builds in the DB.\n"
    )

    check_log = []
    if not args.skip_compile:
        # Build a stub offsets.h with all lara variables for syntax/compile check.
        var_names = list(ep.LARA_VAR_TO_DB.keys())
        stub_lines = ["#ifndef OFFSETS_H", "#define OFFSETS_H", "#include <stdint.h>"]
        for v in var_names:
            stub_lines.append(f"extern uint32_t {v};")
        stub_lines += ["#endif", ""]
        (out_dir / "offsets.h").write_text("\n".join(stub_lines))
        defs = "\n".join(f"uint32_t {v} = 0;" for v in var_names)
        expect = tman["lara_offsets"]
        test_c = f"""#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "offsets.h"
{defs}
int lara_apply_generated_offsets(const char *machine, const char *build);
int main(int argc, char **argv) {{
    if (argc != 3) return 1;
    if (lara_apply_generated_offsets(argv[1], argv[2]) != 0) return 2;
    if (off_thread_options != 0x{expect['off_thread_options']:x}) return 4;
    if (off_proc_p_pid != 0x{expect['off_proc_p_pid']:x}) return 5;
    if (sizeof_ipc_entry != 0x{expect['sizeof_ipc_entry']:x}) return 6;
    if (lara_apply_generated_offsets("bogus-device", "0000000") == 0) return 3;
    printf("lara drop-in dispatch PASS: %s %s\\n", argv[1], argv[2]);
    return 0;
}}
"""
        (out_dir / "test_dispatch.c").write_text(test_c)
        exe = out_dir / "test_dispatch"
        cmd = [args.cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(out_dir),
               "-x", "c", str(out_dir / "offsets_generated.m"), str(out_dir / "test_dispatch.c"), "-o", str(exe)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        check_log.append("$ " + " ".join(cmd))
        check_log.append(p.stdout + p.stderr)
        if p.returncode != 0:
            (out_dir / "build_check.log").write_text("\n".join(check_log))
            raise SystemExit(f"FAIL-CLOSED: generated lara drop-in failed to compile\n{p.stderr}")
        p2 = subprocess.run([str(exe), args.device, args.build], capture_output=True, text=True)
        check_log.append(f"$ {exe} {args.device} {args.build} -> rc={p2.returncode} {p2.stdout.strip()}")
        if p2.returncode != 0:
            (out_dir / "build_check.log").write_text("\n".join(check_log))
            raise SystemExit(f"FAIL-CLOSED: generated lara drop-in dispatch test failed rc={p2.returncode}\n{p2.stdout}\n{p2.stderr}")
        # keep artifact clean: remove compiled binary; keep stub/test/log as evidence
        try:
            exe.unlink()
        except Exception:
            pass
        (out_dir / "build_check.log").write_text("\n".join(check_log) + "\n")

    summary = {
        "target": {"device": args.device, "build": args.build},
        "kernel_sha256": target["build"]["kernel_sha256"],
        "lara_completeness": tman["completeness"],
        "files": sorted(p.name for p in out_dir.iterdir()),
        "compile_check": "PASS" if not args.skip_compile else "SKIPPED",
        "out_dir": str(out_dir),
    }
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
