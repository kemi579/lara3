#!/usr/bin/env python3
"""Ed25519 signing/verification helpers for signed offset profiles.

Canonical bytes: UTF-8 JSON with sorted keys and separators (",", ":"), no
whitespace. Profile envelope signs the canonical `profile` object; index
envelope signs the canonical index payload (all top-level keys except
`sha256`, `signature_ed25519`, `signature_encoding`).

Uses the system `openssl` CLI (`pkeyutl -rawin`) so no Python crypto dependency
is required in CI/local runs.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

PUBLIC_KEY_DEFAULT = "signing/public_key.pem"


def canonical_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _openssl(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl"] + args, input=stdin, capture_output=True)


def sign_bytes(data: bytes, private_key_path: str | Path) -> bytes:
    key = Path(private_key_path)
    if not key.is_file():
        raise FileNotFoundError(f"signing private key not found: {key}")
    with tempfile.TemporaryDirectory(prefix="ed25519_sign_") as td:
        msg = Path(td) / "msg.bin"
        sig = Path(td) / "sig.bin"
        msg.write_bytes(data)
        p = _openssl(["pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(msg), "-out", str(sig)])
        if p.returncode != 0 or not sig.is_file():
            raise RuntimeError(f"openssl ed25519 sign failed rc={p.returncode}: {p.stderr.decode(errors='replace')}")
        return sig.read_bytes()


def verify_bytes(data: bytes, signature: bytes, public_key_path: str | Path) -> bool:
    key = Path(public_key_path)
    if not key.is_file():
        raise FileNotFoundError(f"public key not found: {key}")
    with tempfile.TemporaryDirectory(prefix="ed25519_verify_") as td:
        msg = Path(td) / "msg.bin"
        sig = Path(td) / "sig.bin"
        msg.write_bytes(data)
        sig.write_bytes(signature)
        p = _openssl(["pkeyutl", "-verify", "-pubin", "-inkey", str(key), "-rawin",
                      "-in", str(msg), "-sigfile", str(sig)])
        return p.returncode == 0


def sign_profile(profile: dict, machine: str, build: str, kernel_uuid: str,
                 private_key_path: str | Path) -> dict:
    canon = canonical_bytes(profile)
    sig = sign_bytes(canon, private_key_path)
    return {
        "schema": 1,
        "machine": machine,
        "build": build,
        "kernel_uuid": kernel_uuid or "",
        "sha256": sha256_hex(canon),
        "signature_ed25519": sig.hex(),
        "signature_encoding": "hex",
        "signed_payload": "canonical-json(profile)",
        "profile": profile,
    }


def verify_profile_envelope(envelope: dict, public_key_path: str | Path) -> tuple[bool, str]:
    if not isinstance(envelope, dict) or "profile" not in envelope:
        return False, "missing profile"
    for key in ("schema", "machine", "build", "kernel_uuid", "sha256", "signature_ed25519"):
        if key not in envelope:
            return False, f"missing envelope key {key}"
    if envelope.get("schema") != 1:
        return False, f"unexpected schema {envelope.get('schema')}"
    prof = envelope["profile"]
    if prof.get("machine") != envelope.get("machine") or prof.get("build") != envelope.get("build"):
        return False, "profile identity does not match envelope"
    canon = canonical_bytes(prof)
    if sha256_hex(canon) != envelope.get("sha256"):
        return False, "sha256 mismatch"
    try:
        sig = bytes.fromhex(envelope["signature_ed25519"])
    except Exception:
        return False, "signature is not hex"
    if not verify_bytes(canon, sig, public_key_path):
        return False, "ed25519 signature invalid"
    return True, "ok"


def index_payload(index: dict) -> dict:
    return {k: v for k, v in index.items()
            if k not in ("sha256", "signature_ed25519", "signature_encoding", "signed_payload")}


def sign_index(index: dict, private_key_path: str | Path) -> dict:
    payload = index_payload(index)
    canon = canonical_bytes(payload)
    sig = sign_bytes(canon, private_key_path)
    out = dict(payload)
    out["sha256"] = sha256_hex(canon)
    out["signature_ed25519"] = sig.hex()
    out["signature_encoding"] = "hex"
    out["signed_payload"] = "canonical-json(index without sha256/signature fields)"
    return out


def verify_index_envelope(index: dict, public_key_path: str | Path) -> tuple[bool, str]:
    for key in ("sha256", "signature_ed25519"):
        if key not in index:
            return False, f"missing index key {key}"
    payload = index_payload(index)
    canon = canonical_bytes(payload)
    if sha256_hex(canon) != index.get("sha256"):
        return False, "index sha256 mismatch"
    try:
        sig = bytes.fromhex(index["signature_ed25519"])
    except Exception:
        return False, "index signature is not hex"
    if not verify_bytes(canon, sig, public_key_path):
        return False, "index ed25519 signature invalid"
    return True, "ok"


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    vp = sub.add_parser("verify-profile")
    vp.add_argument("envelope")
    vp.add_argument("--public-key", default=PUBLIC_KEY_DEFAULT)
    vi = sub.add_parser("verify-index")
    vi.add_argument("index")
    vi.add_argument("--public-key", default=PUBLIC_KEY_DEFAULT)
    args = ap.parse_args()
    if args.cmd == "verify-profile":
        ok, msg = verify_profile_envelope(json.load(open(args.envelope)), args.public_key)
    else:
        ok, msg = verify_index_envelope(json.load(open(args.index)), args.public_key)
    print(json.dumps({"ok": ok, "message": msg}))
    raise SystemExit(0 if ok else 1)
