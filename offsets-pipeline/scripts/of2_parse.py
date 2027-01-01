#!/usr/bin/env python3
"""Run OffsetFinder2's terminus_profile.py and normalise its C initializer.

OffsetFinder2 is GPL-3.0 software by c22dev (Revealer-team/Terminus). It is
fetched at runtime by the CI workflow at a pinned commit; this script only
invokes it and parses stdout/stderr.
"""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

CAPABILITY_NAMES = [
    "BootKCRead", "BootKCWrite", "UnalignedBufferIO", "ExactRelayRestore",
    "TransientZeroWrite", "ArbitraryMappedRead", "ArbitraryMappedWrite",
    "CrossQwordIO", "CrossPageIO", "NeighborPreserving", "NoTargetZero",
    "PersistentLifecycle",
]

ANE_FIELDS = {
    "readPostObjectLinkOffset", "readSinkLowPlane", "readSinkHighPlane",
    "writeLowPlane", "writeHighPlane", "exactBindVectorOffset", "hwxCPUSubtype",
    "capabilities", "zeroMapCount",
    "readTemplate", "readTemplateSize", "readTemplateSHA256",
    "writeTemplate", "writeTemplateSize", "writeTemplateSHA256",
    "exactWriteTemplate", "exactWriteTemplateSize", "exactWriteTemplateSHA256",
    "zeroTemplate", "zeroTemplateSize", "zeroTemplateSHA256",
}

SNAKE = {
    "staticKernelBase": "static_kernel_base",
    "imageSize": "image_size",
    "traceRingBase": "trace_ring_base",
    "traceRingCounter": "trace_ring_counter",
    "scratchBase": "scratch_base",
    "scratchSize": "scratch_size",
    "textExecBase": "text_exec_base",
    "textExecProbeSize": "text_exec_probe_size",
    "hostVMInfo64ControlBase": "host_vm_info64_control_base",
    "hostVMInfo64DataBase": "host_vm_info64_data_base",
    "hostVMInfo64Size": "host_vm_info64_size",
    "bulkReadControlBase": "bulk_read_control_base",
    "bulkReadDataBase": "bulk_read_data_base",
    "bulkReadFlavor": "bulk_read_flavor",
    "bulkReadCount": "bulk_read_count",
    "bulkReadAckControlBase": "bulk_read_ack_control_base",
    "bulkReadAckDataBase": "bulk_read_ack_data_base",
    "bulkReadAckFlavor": "bulk_read_ack_flavor",
    "bulkReadAckCount": "bulk_read_ack_count",
    "readPostObjectLinkOffset": "read_post_object_link_offset",
    "readSinkLowPlane": "read_sink_low_plane",
    "readSinkHighPlane": "read_sink_high_plane",
    "writeLowPlane": "write_low_plane",
    "writeHighPlane": "write_high_plane",
    "exactBindVectorOffset": "exact_bind_vector_offset",
    "hwxCPUSubtype": "hwx_cpusubtype",
    "capabilities": "capabilities",
    "zeroMapCount": "zero_map_count",
    "readTemplate": "read_template",
    "readTemplateSize": "read_template_size",
    "readTemplateSHA256": "read_template_sha256",
    "writeTemplate": "write_template",
    "writeTemplateSize": "write_template_size",
    "writeTemplateSHA256": "write_template_sha256",
    "exactWriteTemplate": "exact_write_template",
    "exactWriteTemplateSize": "exact_write_template_size",
    "exactWriteTemplateSHA256": "exact_write_template_sha256",
    "zeroTemplate": "zero_template",
    "zeroTemplateSize": "zero_template_size",
    "zeroTemplateSHA256": "zero_template_sha256",
}


def run_of2(of2_dir: Path, kernelcache: Path, machine: str, build: str, timeout: int = 300, extra_args: str = "") -> dict:
    script = of2_dir / "terminus_profile.py"
    templates = of2_dir / "terminus" / "resources"
    if not script.is_file():
        raise FileNotFoundError(f"OffsetFinder2 terminus_profile.py not found under {of2_dir}")
    cmd = [
        sys.executable, str(script),
        "--kernelcache", str(kernelcache),
        "--machine", machine,
        "--build", build,
        "--templates", str(templates),
    ]
    if extra_args:
        cmd.extend(shlex.split(extra_args))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"OffsetFinder2 failed rc={proc.returncode}\nstdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    parsed = parse_of2_output(proc.stdout, proc.stderr)
    parsed["command"] = " ".join(cmd)
    return parsed


def parse_of2_output(stdout: str, stderr: str) -> dict:
    text = re.sub(r"/\*.*?\*/", "", stdout, flags=re.S)
    text = re.sub(r"//.*", "", text)
    fields: dict[str, str] = {}
    for m in re.finditer(r"\.(\w+)\s*=\s*(.*?),(?=\s*(?:\n\s*\.|\n\s*\}))", text, flags=re.S):
        fields[m.group(1)] = " ".join(m.group(2).split())
    notes = [ln[6:].strip() if ln.startswith("note: ") else ln.strip()
             for ln in stderr.splitlines() if ln.strip()]
    offsets: dict[str, dict] = {}
    for raw_name, raw_val in fields.items():
        if raw_name in ("identifier", "machine", "build"):
            continue
        name = SNAKE.get(raw_name, raw_name)
        category = "ane" if raw_name in ANE_FIELDS else "kernel"
        if raw_val.startswith('"') and raw_val.endswith('"'):
            value = raw_val[1:-1]
            vtype = "string"
        elif "KRWCapability" in raw_val:
            names = re.findall(r"KRWCapability(\w+)", raw_val)
            mask = 0
            for n in names:
                if n not in CAPABILITY_NAMES:
                    raise ValueError(f"unknown capability {n}")
                mask |= 1 << CAPABILITY_NAMES.index(n)
            value = mask
            vtype = "hex"
            offsets["capabilities_names"] = {
                "category": "ane", "name": "capabilities_names",
                "value": "|".join(names), "value_type": "string",
                "provenance": "offsetfinder2:capabilities", "confidence": "static",
            }
        else:
            m = re.search(r"0x([0-9a-fA-F]+)", raw_val)
            if m:
                value = int(m.group(1), 16)
            elif re.fullmatch(r"-?\d+", raw_val):
                value = int(raw_val, 10)
            else:
                value = raw_val
            vtype = "hex" if isinstance(value, int) else "string"
        offsets[name] = {
            "category": category, "name": name, "value": value, "value_type": vtype,
            "provenance": f"offsetfinder2:terminus_profile.{raw_name}",
            "confidence": "static",
        }
    # ANE kext anchors parsed from notes
    note_text = "\n".join(notes)
    m = re.search(r"ANE kext: helper (0x[0-9a-f]+), immediate caller (0x[0-9a-f]+) \(frame (0x[0-9a-f]+)\), consumer (0x[0-9a-f]+)", note_text)
    if m:
        for key, val in zip(("ane_helper", "ane_immediate_caller", "ane_frame_size", "ane_consumer"), m.groups()):
            offsets[key] = {
                "category": "ane", "name": key, "value": int(val, 16), "value_type": "hex",
                "provenance": "offsetfinder2:ane_kext note", "confidence": "static",
            }
    m = re.search(r"host_stats: (umull|maddpt|umaddl) signature (0x[0-9a-f]+)", note_text)
    if m:
        offsets["host_stats_umull_site"] = {
            "category": "kernel", "name": "host_stats_umull_site", "value": int(m.group(2), 16),
            "value_type": "hex", "provenance": "offsetfinder2:host_stats note", "confidence": "static",
        }
        offsets["host_stats_variant"] = {
            "category": "kernel", "name": "host_stats_variant", "value": m.group(1),
            "value_type": "string", "provenance": "offsetfinder2:host_stats note", "confidence": "static",
        }
    return {"fields": fields, "notes": notes, "offsets": offsets}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--of2-dir", required=True)
    ap.add_argument("--kernelcache", required=True)
    ap.add_argument("--machine", required=True)
    ap.add_argument("--build", required=True)
    ap.add_argument("--of2-args", default="")
    ap.add_argument("--out")
    args = ap.parse_args()
    res = run_of2(Path(args.of2_dir), Path(args.kernelcache), args.machine, args.build, extra_args=args.of2_args)
    out = json.dumps(res, indent=2)
    if args.out:
        open(args.out, "w").write(out + "\n")
    else:
        print(out)
