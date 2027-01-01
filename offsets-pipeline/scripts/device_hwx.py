#!/usr/bin/env python3
"""Device-model -> ANE hwx Mach-O cpu_subtype mapping.

The hwx header word at offset 8 (cputype 0x80) must match the device ANE
architecture; Terminus patches it from its per-profile hwxCPUSubtype field
(sources/krw/krw.m: templateNamed:length:sha:error:).

Evidence:
  - Revealer-team/Terminus sources/krw/target_profile.m: iPhone12,1/3/8 = 3,
    iPad16,1 = 7, iPhone19,2/19,4 = 11.
  - slopius/19_mac_entry.md: h17 = subtype 9, h13g = subtype 4.
  - OffsetFinder2 hwxCPUSubtype extracted for every build in this DB (all 142
    rows agree with this table).
"""
from __future__ import annotations

HWX_CPU_SUBTYPE_BY_DEVICE = {
    # A12X / A12Z (iPad Pro 3rd/4th gen): subtype 1 (H11)
    "iPad8,9": 1,
    "iPad8,10": 1,
    "iPad8,11": 1,
    "iPad8,12": 1,
    # A13 (AppleH11ANEInterface; H12 sidecars): subtype 3
    "iPhone12,1": 3,
    "iPhone12,3": 3,
    "iPhone12,5": 3,
    "iPhone12,8": 3,
    # iPad 9th generation (A13, AppleH11ANEInterface): subtype 3
    "iPad12,1": 3,
    "iPad12,2": 3,
    # A14 / M1: subtype 4
    "iPhone13,1": 4,
    "iPhone13,2": 4,
    "iPhone13,3": 4,
    "iPhone13,4": 4,
    "iPad13,1": 4,
    "iPad13,2": 4,
    "iPad13,4": 4,
    "iPad13,5": 4,
    "iPad13,6": 4,
    "iPad13,7": 4,
    "iPad13,8": 4,
    "iPad13,9": 4,
    "iPad13,10": 4,
    "iPad13,11": 4,
    "iPad13,16": 4,
    "iPad13,17": 4,
    "iPad13,18": 4,
    "iPad13,19": 4,
    # A15 / M2: subtype 5
    "iPhone14,2": 5,
    "iPhone14,3": 5,
    "iPhone14,4": 5,
    "iPhone14,5": 5,
    "iPhone14,6": 5,
    "iPhone14,7": 5,
    "iPhone14,8": 5,
    "iPad14,1": 5,
    "iPad14,2": 5,
    "iPad14,3": 5,
    "iPad14,4": 5,
    "iPad14,5": 5,
    "iPad14,6": 5,
    "iPad14,8": 5,
    "iPad14,9": 5,
    "iPad14,10": 5,
    "iPad14,11": 5,
    # A16 / M3: subtype 6
    "iPhone15,2": 6,
    "iPhone15,3": 6,
    "iPhone15,4": 6,
    "iPhone15,5": 6,
    "iPad15,3": 6,
    "iPad15,4": 6,
    "iPad15,5": 6,
    "iPad15,6": 6,
    "iPad15,7": 6,
    "iPad15,8": 6,
    # A17 Pro / M4 (AppleH16ANEInterface): subtype 7 (Terminus iPad16,1 = 7)
    "iPhone16,1": 7,
    "iPhone16,2": 7,
    "iPad16,1": 7,
    "iPad16,2": 7,
    "iPad16,3": 7,
    "iPad16,4": 7,
    "iPad16,5": 7,
    "iPad16,6": 7,
    "iPad16,8": 7,
    "iPad16,9": 7,
    "iPad16,10": 7,
    "iPad16,11": 7,
    # A18 Pro / h17 / M5: subtype 9 (slopius/19_mac_entry.md; 24A435 = 9)
    "iPhone17,1": 9,
    "iPhone17,2": 9,
    "iPhone17,3": 9,
    "iPhone17,4": 9,
    "iPhone17,5": 9,
    "iPad17,1": 9,
    "iPad17,2": 9,
    "iPad17,3": 9,
    "iPad17,4": 9,
    # A19 / h18: subtype 10
    "iPhone18,1": 10,
    "iPhone18,2": 10,
    "iPhone18,3": 10,
    "iPhone18,4": 10,
    "iPhone18,5": 10,
    # A19 Pro / h18: subtype 11 (Terminus iPhone19,2/19,4 = 11)
    "iPhone19,2": 11,
    "iPhone19,3": 11,
    "iPhone19,4": 11,
    "iPhone19,7": 11,
    "iPad19,1": 11,
    "iPad19,2": 11,
}


def ane_hwx_cpu_subtype(device: str) -> int | None:
    return HWX_CPU_SUBTYPE_BY_DEVICE.get(device)
