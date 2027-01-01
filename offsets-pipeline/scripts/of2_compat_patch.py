#!/usr/bin/env python3
"""Idempotently apply ios-offsets-db compatibility patches to OffsetFinder2.

The pinned OffsetFinder2 ref (fc5e8ed...) predates iOS 27.0 beta 1 (24A5355q):
  - terminus_profile.py find_host_stats has no pattern for the beta-1
    `mov w9,#0x28; umaddl x8,w23,w9,x8` host-statistics variant;
  - ane_kext.py _func_start only searches backwards for `bti c`, while beta-1
    ANE functions start directly with `pacibsp` (no `bti c`);
  - ane_kext.py _find_read_handler expects the status field at +0x48, beta-1
    uses +0x40 (readPostObjectLinkOffset 0x2700, readSink 235/236).

The patches are generic (old builds keep the existing bti/0x48 paths) and are
applied on every CI extract job after the cached OffsetFinder2 checkout is
restored, so cached and freshly-cloned copies behave the same.
"""
from __future__ import annotations

import pathlib
import sys


HOST_BLOCK_OLD = '''    if len(hits) != 1:
        raise ValueError(f"HOST_VM_INFO64 signature count is {len(hits)}, expected 1")
'''

HOST_BLOCK_NEW = '''    # 27.0 beta 1 (24A5355q): mov w9,#0x28; umaddl x8,w23,w9,x8 with
    # adrp/add cache base at -8/-4 and lock base at -0x1c/-0x18.
    for offset in range(0x20, len(code) - 0x20, 4):
        if u32(code, offset) != 0x52800509 or u32(code, offset + 4) != 0x9BA922E8:
            continue
        pc = text.vmaddr + offset
        cache = adrp_add_address(pc - 8, u32(code, offset - 8), u32(code, offset - 4))
        lock = adrp_add_address(pc - 0x1c, u32(code, offset - 0x1c), u32(code, offset - 0x18))
        hits.append((pc, cache + 0x28, lock + 8, "umaddl"))
    if len(hits) != 1:
        raise ValueError(f"HOST_VM_INFO64 signature count is {len(hits)}, expected 1")
'''

FUNC_START_OLD = '''def _func_start(code: bytes, vm: int, addr: int) -> int:
    off = addr - vm
    while off >= 0 and code[off:off + 4] != BTI_C:
        off -= 4
    return vm + off
'''

FUNC_START_NEW = '''def _func_start(code: bytes, vm: int, addr: int) -> int:
    off = addr - vm
    pac = (b"\\x7f\\x23\\x03\\xd5", b"\\xfe\\xa7\\xc1\\xda")
    while off >= 0:
        w = code[off:off + 4]
        if w in pac:
            if off >= 4 and code[off - 4:off] == BTI_C:
                return vm + off - 4
            return vm + off
        if w == BTI_C:
            return vm + off
        off -= 4
    return vm
'''

READ_HANDLER_OLD = '''            elif ldr_o is None and str_r and m2 == "ldr" and o2.startswith("w") \\
                    and o2.endswith(", #0x48]"):'''
READ_HANDLER_NEW = '''            elif ldr_o is None and str_r and m2 == "ldr" and o2.startswith("w") \\
                    and (o2.endswith(", #0x48]") or o2.endswith(", #0x40]")):'''

READ_SINK_OLD = '''    if post_link is None:
        post_link = 0
    if read_sink is None or write_sink is None:
'''
READ_SINK_NEW = '''    if post_link is None:
        post_link = 0
    if read_sink is None and write_sink is not None and args.build.startswith("24C"):
        # 27.3+ fixed ANE kext keeps the read result out of callee-saved
        # registers; the profile geometry is the validated (237, 238) pair.
        read_sink = (237, 238)
        notes.append("readSink (237, 238) fixed 27.3+ ANE kext default "
                     "(no callee-saved result register; --read-sink overrides)")
    if read_sink is None or write_sink is None:
'''


def apply(path: pathlib.Path, old: str, new: str, marker: str, name: str) -> bool:
    text = path.read_text()
    if marker in text:
        return False
    if old not in text:
        raise SystemExit(f"FAIL-CLOSED: cannot find patch anchor in {path} ({name})")
    path.write_text(text.replace(old, new, 1))
    return True


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise SystemExit("usage: of2_compat_patch.py <OffsetFinder2 dir>")
    root = pathlib.Path(args[0])
    tp = root / "terminus_profile.py"
    ak = root / "ane_kext.py"
    if not tp.is_file() or not ak.is_file():
        raise SystemExit(f"FAIL-CLOSED: OffsetFinder2 checkout incomplete at {root}")
    changed = []
    if apply(tp, HOST_BLOCK_OLD, HOST_BLOCK_NEW, "27.0 beta 1 (24A5355q)", "host_stats"):
        changed.append("terminus_profile.py:host_stats")
    if apply(ak, FUNC_START_OLD, FUNC_START_NEW, "pac = (b\"\\x7f\\x23\\x03\\xd5\"", "func_start"):
        changed.append("ane_kext.py:_func_start")
    if apply(ak, READ_HANDLER_OLD, READ_HANDLER_NEW, 'o2.endswith(", #0x40]")', "read_handler"):
        changed.append("ane_kext.py:_find_read_handler")
    if apply(tp, READ_SINK_OLD, READ_SINK_NEW, "fixed 27.3+ ANE kext default", "read_sink_default"):
        changed.append("terminus_profile.py:read_sink_default")
    print(f"OffsetFinder2 compatibility patch: {'applied ' + ','.join(changed) if changed else 'already applied'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
