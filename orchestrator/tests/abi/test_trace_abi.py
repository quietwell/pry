"""proc_trace M1: static ABI guards for the TRACE_* IOCTLs (0x8D0-0x8D6).

Pure file reads, like test_abi_handshake.py: no driver, agent or lab contact.
They pin the function codes from docs/plans/2026-12-01-proc-trace-contracts.md
§1, reject any collision with a code defined elsewhere under comm/abi/, and
check that the record and payload layouts are C_ASSERTed in the header that
both the driver and the usermode comm library include.
"""
from __future__ import annotations

import re
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ABI_DIR = _REPO_ROOT / "comm" / "abi"

_TRACE_CODES = {
    "PRY_FUNC_TRACE_START": 0x8D0,
    "PRY_FUNC_TRACE_STOP": 0x8D1,
    "PRY_FUNC_TRACE_HEARTBEAT": 0x8D2,
    "PRY_FUNC_TRACE_READ": 0x8D3,
    "PRY_FUNC_TRACE_STATS": 0x8D4,
    "PRY_FUNC_TRACE_ADD_PID": 0x8D5,
    "PRY_FUNC_TRACE_TRACKED": 0x8D6,
}

_DEFINE = re.compile(r"^#define\s+(PRY_FUNC_\w+)\s+(0x[0-9A-Fa-f]+)\b", re.MULTILINE)


def _function_code_defs() -> dict[str, list[tuple[int, str]]]:
    """name -> [(value, header file name)] for every PRY_FUNC_* define in comm/abi."""
    defs: dict[str, list[tuple[int, str]]] = {}
    for path in sorted(_ABI_DIR.glob("*.h")):
        text = path.read_text(encoding="utf-8")
        for name, value in _DEFINE.findall(text):
            defs.setdefault(name, []).append((int(value, 16), path.name))
    return defs


def test_trace_function_codes_defined_exactly_once_in_trace_header():
    defs = _function_code_defs()
    for name, value in _TRACE_CODES.items():
        assert defs.get(name) == [(value, "trace.h")], (
            f"{name} must be defined once, as {value:#x}, in comm/abi/trace.h; "
            f"found {defs.get(name)}")


def test_no_function_code_is_shared_by_two_names():
    """A code value used by two different PRY_FUNC_* names is an IOCTL collision."""
    by_value: dict[int, set[str]] = {}
    for name, entries in _function_code_defs().items():
        for value, _header in entries:
            by_value.setdefault(value, set()).add(name)
    clashes = {hex(v): sorted(names) for v, names in by_value.items() if len(names) > 1}
    assert not clashes, f"function code collisions under comm/abi: {clashes}"


def test_trace_header_is_included_from_pry_abi():
    text = (_REPO_ROOT / "comm" / "pry_abi.h").read_text(encoding="utf-8")
    assert '#include "abi/trace.h"' in text


def test_trace_layout_asserts_present():
    """Sizes the agent and the driver both depend on are compile-time pinned."""
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    required = [
        r"C_ASSERT\(sizeof\(PRY_TRACE_REC\) == 56\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_READ_HDR\) == 56\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_START_IN\) == ",
        r"C_ASSERT\(sizeof\(PRY_TRACE_STATS_OUT\) == 312\);",   # M7 grew it from 256 (see test_m7_*)
        r"UINT64 IrqlSkips;",
        r"C_ASSERT\(sizeof\(PRY_TRACE_TRACKED_ENTRY\) == 24\);",
    ]
    for pattern in required:
        assert re.search(pattern, text), f"missing layout assert: {pattern}"


def _stats_out_body() -> str:
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    match = re.search(r"typedef struct _PRY_TRACE_STATS_OUT \{(.*?)\} PRY_TRACE_STATS_OUT", text, re.S)
    assert match, "PRY_TRACE_STATS_OUT struct not found"
    return match.group(1)


def test_stats_out_appends_fields_after_irql_skips_in_order():
    """The capability tail (LockedFallbacks, SupportedClassMask, ActiveInformerMask) is appended
    after IrqlSkips, then InformerDropped[4] (offset 224). M7 appends the syscall summary after
    InformerDropped (offsets 256..311); the pre-M7 tail keeps its offsets (208 / 216 / 220 / 224)."""
    body = _stats_out_body()
    fields = re.findall(r"^\s*(UINT\d+|INT\d+)\s+(\w+)(?:\[\d+\])?;", body, re.M)
    names = [name for _, name in fields]
    i = names.index("InformerDropped")
    assert names[i - 3:i + 1] == ["LockedFallbacks", "SupportedClassMask", "ActiveInformerMask",
                                  "InformerDropped"], names
    assert names[-8:] == ["SyscallState", "SyscallReason", "SyscallStored", "SyscallCounted",
                          "SyscallKmodeExcluded", "SyscallRingDropped", "SyscallToctou",
                          "SyscallEmitted"], names
    types = {name: typ for typ, name in fields}
    assert types["LockedFallbacks"] == "UINT64"
    assert types["SupportedClassMask"] == "UINT32"
    assert types["ActiveInformerMask"] == "UINT32"
    assert types["InformerDropped"] == "UINT64"
    assert types["InformerPartialMask"] == "UINT32"


def test_stats_out_tail_offsets_are_pinned():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    for pattern in [
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, InformerPartialMask\) == 180\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, LockedFallbacks\) == 208\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, SupportedClassMask\) == 216\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, ActiveInformerMask\) == 220\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, InformerDropped\) == 224\);",
    ]:
        assert re.search(pattern, text), f"missing offset assert: {pattern}"


def test_informer_op_code_ranges_are_reserved_in_the_header():
    """FILE 1..63, REG 1..63, HANDLE 1..31, OBJECT 1..31 are reserved as comments only."""
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    for pattern in [
        r"FILE\s+\(PRY_TRC_FILE,\s+4\): ops 1\.\.63",
        r"REG\s+\(PRY_TRC_REG,\s+5\): ops 1\.\.63",
        r"HANDLE \(PRY_TRC_HANDLE, 6\): ops 1\.\.31",
        r"OBJECT \(PRY_TRC_OBJECT, 7\): ops 1\.\.31",
    ]:
        assert re.search(pattern, text), f"missing reserved op range: {pattern}"


def test_trace_codes_are_in_the_reserved_band():
    assert min(_TRACE_CODES.values()) == 0x8D0
    assert max(_TRACE_CODES.values()) == 0x8D6


# ---- proc_trace M4: REG (class 5) payload layout -----------------------------

_REG_OPS = {
    "PRY_TRACE_OP_REG_KEY_OPEN": 1,
    "PRY_TRACE_OP_REG_KEY_CREATE": 2,
    "PRY_TRACE_OP_REG_VALUE_SET": 3,
    "PRY_TRACE_OP_REG_VALUE_DELETE": 4,
    "PRY_TRACE_OP_REG_KEY_DELETE": 5,
    "PRY_TRACE_OP_REG_VALUE_QUERY": 6,
    "PRY_TRACE_OP_REG_KEY_ENUM": 7,
    "PRY_TRACE_OP_REG_VALUE_ENUM": 8,
    "PRY_TRACE_OP_REG_KEY_RENAME": 9,
    "PRY_TRACE_OP_REG_KEY_QUERY": 10,
    "PRY_TRACE_OP_REG_KEY_LOAD": 11,
    "PRY_TRACE_OP_REG_KEY_SAVE": 12,
    "PRY_TRACE_OP_REG_KEY_FLUSH": 13,
}


def _reg_section() -> str:
    """Text of the REG block: from its section heading to its marker line (inclusive)."""
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    start = text.index("// ----- proc_trace M4: REG (class 5) -----")
    end = text.index("// @@TRACE_ABI_REG_END (class REG=5, M4)") + len("// @@TRACE_ABI_REG_END (class REG=5, M4)")
    assert start < end, "REG block must precede its marker"
    return text[start:end]


def test_reg_op_codes_are_defined_once_with_the_contract_values():
    """Ops 1..13 are the contract's REG op codes (class 5, range 1..63)."""
    section = _reg_section()
    for name, value in _REG_OPS.items():
        matches = re.findall(rf"^#define\s+{name}\s+(\d+)\b", section, re.MULTILINE)
        assert matches == [str(value)], f"{name} must be defined once as {value}; found {matches}"
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    for name in _REG_OPS:
        assert len(re.findall(rf"^#define\s+{name}\b", text, re.MULTILINE)) == 1, name


def test_reg_block_sits_above_its_marker_and_below_the_header_comment():
    """The REG section is inserted above @@TRACE_ABI_REG_END, not after it."""
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    op_at = text.index("#define PRY_TRACE_OP_REG_KEY_OPEN")
    marker_at = text.index("// @@TRACE_ABI_REG_END (class REG=5, M4)")
    assert op_at < marker_at
    assert text.count("// @@TRACE_ABI_REG_END (class REG=5, M4)") == 1


def test_reg_fixed_part_is_32_bytes_with_pinned_offsets():
    section = _reg_section()
    assert re.search(r"C_ASSERT\(sizeof\(PRY_TRACE_REG_FIXED\) == 32\);", section)
    offsets = {"DataSize": 4, "PreviewBytes": 8, "Flags": 12, "Index": 16, "DesiredAccess": 20, "Options": 24}
    for field, offset in offsets.items():
        assert re.search(
            rf"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_REG_FIXED, {field}\) == {offset}\);", section
        ), f"missing offset assert for {field}"


def test_reg_fixed_part_field_order_matches_contract():
    """DataType, DataSize, PreviewBytes, Flags, Index, DesiredAccess, Options, Reserved."""
    section = _reg_section()
    body = re.search(r"typedef struct _PRY_TRACE_REG_FIXED \{(.*?)\} PRY_TRACE_REG_FIXED", section, re.S)
    assert body, "PRY_TRACE_REG_FIXED struct not found"
    names = re.findall(r"^\s*UINT32\s+(\w+);", body.group(1), re.M)
    assert names == ["DataType", "DataSize", "PreviewBytes", "Flags", "Index", "DesiredAccess", "Options",
                     "Reserved"], names


def test_reg_string_caps_and_preview_cap_are_pinned():
    section = _reg_section()
    for pattern in [
        r"#define\s+PRY_TRACE_REG_KEY_CCH\s+520\b",
        r"#define\s+PRY_TRACE_REG_VALUE_CCH\s+260\b",
        r"#define\s+PRY_TRACE_REG_NEWNAME_CCH\s+520\b",
        r"#define\s+PRY_TRACE_REG_PREVIEW\s+256\b",
        r"#define\s+PRY_TRACE_REG_F_DATA_TRUNCATED\s+0x1\b",
        r"#define\s+PRY_TRACE_REG_F_DATA_UNREADABLE\s+0x2\b",
    ]:
        assert re.search(pattern, section, re.M), f"missing constant: {pattern}"


def test_reg_max_payload_fits_the_record_bound():
    """Fixed part + three full strings + full preview = 2894 bytes, inside the record bound."""
    section = _reg_section()
    assert re.search(r"C_ASSERT\(PRY_TRACE_REG_MAX_PAYLOAD == 2894\);", section)
    assert re.search(
        r"C_ASSERT\(PRY_TRACE_REG_MAX_PAYLOAD \+ sizeof\(PRY_TRACE_REC\) <= PRY_TRACE_REC_MAX_BYTES\);",
        section,
    )


# ---- proc_trace M6: HANDLE (class 6) and OBJECT (class 7) layouts -------------------

_INT_DEFINE = re.compile(r"^#define\s+(PRY_TRACE_\w+)\s+(0x[0-9A-Fa-f]+|\d+)", re.MULTILINE)


def _m6_int_defines() -> dict[str, int]:
    """PRY_TRACE_* integer #defines in comm/abi/trace.h (macro expressions are not included)."""
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    return {name: int(value, 0) for name, value in _INT_DEFINE.findall(text)}


def test_m6_handle_and_object_op_codes_are_pinned():
    defs = _m6_int_defines()
    assert defs["PRY_TRACE_OP_HANDLE_PROCESS"] == 1
    assert defs["PRY_TRACE_OP_HANDLE_THREAD"] == 2
    objects = {
        "PRY_TRACE_OP_OBJECT_MUTANT": 1,
        "PRY_TRACE_OP_OBJECT_SECTION": 2,
        "PRY_TRACE_OP_OBJECT_NAMED_PIPE": 3,
        "PRY_TRACE_OP_OBJECT_ALPC_PORT": 4,
        "PRY_TRACE_OP_OBJECT_TOKEN": 5,
        "PRY_TRACE_OP_OBJECT_JOB": 6,
    }
    for name, value in objects.items():
        assert defs[name] == value, name


def test_m6_informer_ops_stay_inside_their_reserved_ranges():
    """HANDLE and OBJECT ops are 1..31 (comm/abi/trace.h); op 0 is never used."""
    defs = _m6_int_defines()
    for name, value in defs.items():
        if name.startswith(("PRY_TRACE_OP_HANDLE_", "PRY_TRACE_OP_OBJECT_")):
            assert 1 <= value <= 31, f"{name} = {value} outside 1..31"


def test_m6_handle_fixed_part_layout_is_asserted():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    for pattern in [
        r"C_ASSERT\(sizeof\(PRY_TRACE_HANDLE_FIXED\) == 56\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_HANDLE_FIXED, OriginalDesiredAccess\) == 20\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_HANDLE_FIXED, SourceCreateTime\) == 32\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_HANDLE_FIXED, DupSourcePid\) == 48\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_OBJECT_FIXED\) == 16\);",
    ]:
        assert re.search(pattern, text), f"missing M6 layout assert: {pattern}"


def test_m6_handle_fields_follow_the_documented_order():
    """The fixed part is read by offset in dec_handle.cpp: the field order is part of the ABI."""
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    match = re.search(r"typedef struct _PRY_TRACE_HANDLE_FIXED \{(.*?)\} PRY_TRACE_HANDLE_FIXED", text, re.S)
    assert match, "PRY_TRACE_HANDLE_FIXED struct not found"
    fields = re.findall(r"^\s*(UINT32|UINT64)\s+(\w+);", match.group(1), re.M)
    assert [name for _, name in fields] == [
        "SourcePid", "SourceTid", "TargetPid", "TargetTid", "DesiredAccess",
        "OriginalDesiredAccess", "Operation", "Flags", "SourceCreateTime",
        "TargetCreateTime", "DupSourcePid", "DupTargetPid",
    ]
    assert [typ for typ, _ in fields[8:10]] == ["UINT64", "UINT64"]


def test_m6_handle_flag_bits_are_distinct_single_bits():
    defs = _m6_int_defines()
    flags = [
        "PRY_TRACE_HANDLE_F_KERNEL",
        "PRY_TRACE_HANDLE_F_SOURCE_IS_TARGET",
        "PRY_TRACE_HANDLE_F_TARGET_TRACKED",
        "PRY_TRACE_HANDLE_F_SOURCE_TRACKED",
        "PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS",
    ]
    values = [defs[name] for name in flags]
    assert values == [1, 2, 4, 8, 16]


def test_m6_suspicious_access_masks_pin_the_injection_bits():
    defs = _m6_int_defines()
    proc = (defs["PRY_TRACE_PROC_VM_OPERATION"] | defs["PRY_TRACE_PROC_CREATE_THREAD"]
            | defs["PRY_TRACE_PROC_VM_WRITE"] | defs["PRY_TRACE_PROC_DUP_HANDLE"]
            | defs["PRY_TRACE_PROC_SET_INFORMATION"])
    thread = defs["PRY_TRACE_THREAD_SUSPEND_RESUME"] | defs["PRY_TRACE_THREAD_SET_CONTEXT"]
    assert proc == 0x26A
    assert thread == 0x12
    assert defs["PRY_TRACE_PROC_ALL_ACCESS"] == 0x001FFFFF
    assert defs["PRY_TRACE_THREAD_ALL_ACCESS"] == 0x001FFFFF


def test_m6_handle_payload_fits_the_record_bound():
    """Fixed part + two 260-character images (length prefix included) fits PRY_TRACE_REC_MAX_BYTES."""
    defs = _m6_int_defines()
    assert defs["PRY_TRACE_HANDLE_IMAGE_CCH"] == 260
    worst = 56 + 2 + 2 * 260 + 2 + 2 * 260
    assert worst == 1100
    assert worst <= defs["PRY_TRACE_REC_MAX_BYTES"] - 56


def test_m6_driver_handle_callback_is_read_only_and_uses_its_own_altitude():
    """Static guards on driver/src/ObInformer.c: the pre-op never writes DesiredAccess, and its
    altitude span (389110..389119) stays clear of SelfProt.c's (389100..389109)."""
    text = (_REPO_ROOT / "driver" / "src" / "ObInformer.c").read_text(encoding="utf-8")
    assert re.search(r"(CreateHandleInformation|DuplicateHandleInformation)\.DesiredAccess\s*=(?!=)", text) is None, (
        "the HANDLE callback must never write DesiredAccess")
    base = re.search(r"#define\s+PRY_OBI_ALTITUDE_BASE\s+(\d+)", text)
    span = re.search(r"#define\s+PRY_OBI_ALTITUDE_SPAN\s+(\d+)", text)
    assert base and span
    low, high = int(base.group(1)), int(base.group(1)) + int(span.group(1)) - 1
    assert (low, high) == (389110, 389119)
    selfprot = (_REPO_ROOT / "driver" / "src" / "SelfProt.c").read_text(encoding="utf-8")
    assert "PRY_SELFPROT_ALTITUDE_BASE 389100u" in selfprot
    assert not (389100 <= low <= 389109)


def test_m6_trace_c_routes_the_handle_slot_to_objinformer():
    text = (_REPO_ROOT / "driver" / "src" / "Trace.c").read_text(encoding="utf-8")
    assert "PryObHandleInformerDescriptor" in text
    assert "PryTrcHandleInformer = {" not in text  # the placeholder descriptor is gone


# ---------------------------------------------------------------------------
# proc_trace M5: FILE class, payload ring and capture config (0x8D7-0x8D8).
# New functions only: the M1 table above keeps its meaning.

_PAYLOAD_CODES = {
    "PRY_FUNC_TRACE_PAYLOAD_READ": 0x8D7,
    "PRY_FUNC_TRACE_PAYLOAD_CONFIG": 0x8D8,
}

_FILE_OP_DEF = re.compile(r"^#define\s+PRY_TRACE_OP_FILE_(\w+)\s+(\d+)\b", re.MULTILINE)


def test_m5_payload_function_codes_defined_once_in_trace_header():
    defs = _function_code_defs()
    for name, value in _PAYLOAD_CODES.items():
        assert defs.get(name) == [(value, "trace.h")], (
            f"{name} must be defined once, as {value:#x}, in comm/abi/trace.h; found {defs.get(name)}")


def test_m5_payload_codes_do_not_collide_with_any_other_code():
    defs = _function_code_defs()
    values = [v for name, entries in defs.items() if name not in _PAYLOAD_CODES for v, _ in entries]
    for name, value in _PAYLOAD_CODES.items():
        assert value not in values, f"{name} = {value:#x} collides with another PRY_FUNC_* code"


def test_m5_file_op_codes_match_the_contract():
    """FILE ops 1..11, as the driver emits them (FsInformer.c) and the agent names them."""
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    got = {name: int(value) for name, value in _FILE_OP_DEF.findall(text)}
    assert got == {
        "CREATE": 1, "READ": 2, "WRITE": 3, "SET_INFORMATION": 4, "CLEANUP": 5, "CLOSE": 6,
        "QUERY_INFORMATION": 7, "DIR_CONTROL": 8, "FSCTL": 9, "SECURITY": 10, "FLUSH": 11,
    }, got


def test_m5_file_op_names_match_the_agent_seed_table():
    text = (_REPO_ROOT / "agent" / "src" / "trace" / "trace_ops.cpp").read_text(encoding="utf-8")
    for name in ["create", "read", "write", "set_information", "cleanup", "close",
                 "query_information", "dir_control", "fsctl", "security", "flush"]:
        assert f'"{name}"' in text, f"FILE op name {name!r} missing from trace_ops.cpp"


def test_m5_file_and_payload_layout_asserts_present():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    required = [
        r"C_ASSERT\(sizeof\(PRY_TRACE_FILE_FIXED\) == 80\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_FILE_FIXED, PayloadId\) == 64\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_FILE_FIXED, PreviewBytes\) == 76\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_PAYLOAD_REC\) == 32\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_PAYLOAD_READ_HDR\) == 56\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_PAYLOAD_CONFIG_IN\) == 8\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_PAYLOAD_CONFIG_OUT\) == 16\);",
    ]
    for pattern in required:
        assert re.search(pattern, text), f"missing layout assert: {pattern}"


def test_m5_payload_constants_are_pinned():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    assert re.search(r"#define\s+PRY_TRACE_FILE_PAYLOAD_MAX\s+\(4u \* 1024u \* 1024u\)", text)
    assert re.search(r"#define\s+PRY_TRACE_FILE_PATH_CCH\s+520\b", text)
    assert re.search(r"#define\s+PRY_TRACE_FILE_PREVIEW_MAX\s+256\b", text)
    assert re.search(r"#define\s+PRY_TRACE_PAYLOAD_F_FILLER\s+0x80000000u", text)


def test_m5_driver_loads_fltmgr_at_run_time_and_lists_the_payload_source():
    """The FILE informer resolves the Flt* entry points at run time, so the image has no FLTMGR import."""
    cmake = (_REPO_ROOT / "driver" / "CMakeLists.txt").read_text(encoding="utf-8")
    assert "src/FsPayload.c" in cmake
    assert "fltmgr" not in cmake.lower()
    fs_informer = (_REPO_ROOT / "driver" / "src" / "FsInformer.c").read_text(encoding="utf-8")
    assert "#pragma comment" not in fs_informer.lower()
    assert "PsLoadedModuleList" in fs_informer and "FltRegisterFilter" in fs_informer


# ---------------------------------------------------------------------------
# proc_trace M7: syscall source (hal_etw). Codes 0x8D9-0x8DE; 0x8DF reserved.

_SYSCALL_CODES = {
    "PRY_FUNC_TRACE_SYSCALL_ARM": 0x8D9,
    "PRY_FUNC_TRACE_SYSCALL_DISARM": 0x8DA,
    "PRY_FUNC_TRACE_SYSCALL_STATS": 0x8DB,
    "PRY_FUNC_TRACE_SYSCALL_COUNTERS": 0x8DC,
    "PRY_FUNC_TRACE_SYSCALL_CONFIG": 0x8DD,
    "PRY_FUNC_TRACE_SYSCALL_SSNMAP": 0x8DE,
}


def test_m7_syscall_codes_defined_once_in_trace_header():
    defs = _function_code_defs()
    for name, value in _SYSCALL_CODES.items():
        assert defs.get(name) == [(value, "trace.h")], (name, defs.get(name))
    values = [v for name, entries in defs.items() if name not in _SYSCALL_CODES for v, _ in entries]
    for name, value in _SYSCALL_CODES.items():
        assert value not in values, f"{name} collides with another PRY_FUNC_* code"


def test_m7_section_sits_above_its_marker_and_below_the_obj_marker():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    obj = "// @@TRACE_ABI_OBJ_END (classes HANDLE=6 and OBJECT=7, M6)"
    marker = "// @@TRACE_ABI_SYSCALL_END (classes SYSCALL=8, OBJECT ops for the syscall source, M7)"
    assert text.count(marker) == 1
    assert text.index(obj) < text.index("PRY_FUNC_TRACE_SYSCALL_ARM") < text.index(marker)


def test_m7_layout_asserts_present():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    for pattern in [
        r"C_ASSERT\(sizeof\(PRY_SYS_ARM_IN\) == 1440\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_ARM_OUT\) == 88\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_DISARM_OUT\) == 32\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_STATS_OUT\) == 168\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_COUNTER_PAIR\) == 16\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_CONFIG_ENTRY\) == 8\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_CONFIG_IN\) == 8 \+ PRY_SYS_CFG_MAX \* 8\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_SSNMAP_OUT\) == 80 \+ PRY_SYS_SSNMAP_MAX\);",
        r"C_ASSERT\(sizeof\(PRY_SYS_EVT_FIXED\) == 32\);",
        r"C_ASSERT\(sizeof\(PRY_TRACE_STATS_OUT\) == 312\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, SyscallState\) == 256\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, SyscallStored\) == 264\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_TRACE_STATS_OUT, SyscallEmitted\) == 304\);",
    ]:
        assert re.search(pattern, text), f"missing M7 layout assert: {pattern}"


def test_m7_reason_codes_are_pinned():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    got = {name: int(value) for name, value in re.findall(r"^#define\s+PRY_SYS_R_(\w+)\s+(\d+)\b", text, re.M)}
    assert got["VBS_HVCI_ON"] == 1 and got["KERNEL_DEBUGGER"] == 2
    assert got["BUILD_NOT_ALLOWLISTED"] == 3 and got["CALIBRATION_FAILED"] == 4
    assert got["LOGGER_OR_PMC_BUSY"] == 5 and got["COST_NOT_ACCEPTED"] == 6
    assert got["HAL_ETW_DISABLED"] == 7 and got["NOT_ARMED"] == 8
    assert len(set(got.values())) == len(got), "reason values must be distinct"


def test_m7_driver_lists_the_syscall_sources():
    cmake = (_REPO_ROOT / "driver" / "CMakeLists.txt").read_text(encoding="utf-8")
    assert "src/SysSrcHal.c" in cmake and "src/SysDecode.c" in cmake
    assert "fltmgr" not in cmake.lower()


# ---------------------------------------------------------------------------
# proc_trace M7 review round 2: flag, reason, TLV and constant pins.

def test_m7_round2_arm_flag_and_reason_are_pinned():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    assert re.search(r"#define\s+PRY_SYS_ARMF_VBS_RUNNING\s+0x00000008\b", text)
    assert re.search(r"#define\s+PRY_SYS_R_STUCK\s+18\b", text)
    assert re.search(r"#define\s+PRY_SYS_EF_ARGS_CAPPED\s+0x00000080\b", text)


def test_m7_round2_toctou_tlv_is_pinned_and_sized():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    assert re.search(r"#define\s+PRY_SYS_TLV_TOCTOU\s+13\b", text)
    assert re.search(r"C_ASSERT\(sizeof\(PRY_SYS_TOCTOU_TLV\) == 16\);", text)
    assert re.search(r"#define\s+PRY_SYS_DECODE_LATENCY_US\s+50\b", text)
    assert re.search(r"#define\s+PRY_SYS_ARGS_VERIFIED\s+11\b", text)
    for name, value in [("PRY_SYS_TR_LATENCY", 1), ("PRY_SYS_TR_UNVERIFIABLE_HANDLE", 2), ("PRY_SYS_TR_USER_MEMORY", 4)]:
        assert re.search(r"#define\s+%s\s+0x%08x\b" % (name, value), text), name


def test_m7_round2_arm_in_size_unchanged():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    assert re.search(r"C_ASSERT\(sizeof\(PRY_SYS_ARM_IN\) == 1440\);", text)
    assert re.search(r"C_ASSERT\(sizeof\(PRY_SYS_STATS_OUT\) == 168\);", text)


# ---------------------------------------------------------------------------
# proc_trace M7 review round 3: calibration unit facts and the partial-name bit.

def test_m7_round3_arg_unit_fields_and_offsets_are_pinned():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    assert re.search(r"#define\s+PRY_SYS_ARG_UNIT\s+4\b", text)
    assert re.search(r"C_ASSERT\(FIELD_OFFSET\(PRY_SYS_ARM_OUT, ArgUnit\) == 84\);", text)
    assert re.search(r"C_ASSERT\(FIELD_OFFSET\(PRY_SYS_SSNMAP_OUT, ArgUnit\) == 76\);", text)
    assert re.search(r"C_ASSERT\(FIELD_OFFSET\(PRY_SYS_STATS_OUT, ArgUnit\) == 152\);", text)
    assert re.search(r"C_ASSERT\(FIELD_OFFSET\(PRY_SYS_STATS_OUT, CalibMatched\) == 160\);", text)
    assert re.search(r"C_ASSERT\(sizeof\(PRY_SYS_STATS_OUT\) == 168\);", text)


# ---------------------------------------------------------------------------
# proc_trace M7 review round 4: COMMIT failure sub-codes packed into ARM_OUT.Stage (size unchanged),
# and the calibration counters that took the reserved words of PRY_SYS_STATS_OUT (offsets 156..167).

def test_m7_round4_arm_out_size_is_unchanged_and_stage_carries_the_sub_code():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    assert re.search(r"C_ASSERT\(sizeof\(PRY_SYS_ARM_OUT\) == 88\);", text)
    assert re.search(r"#define\s+PRY_SYS_STAGE_MASK\s+0x0000FFFFu\b", text)
    assert re.search(r"#define\s+PRY_SYS_SUB_SHIFT\s+16\b", text)


def test_m7_round4_sub_codes_are_pinned_and_distinct():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    got = {name: int(value) for name, value in re.findall(r"^#define\s+PRY_SYS_SUB_(\w+)\s+(\d+)\b", text, re.M)}
    got.pop("SHIFT", None)   # PRY_SYS_SUB_SHIFT is the bit position of the sub-code, not a code
    assert got == {
        "NONE": 0, "NO_EVENTS": 1, "RA_VOTE": 2, "NO_QIP": 3, "TOO_FEW_MATCHED": 4, "ARG_NOT_FOUND": 5,
        "TOO_MANY_OUTLIERS": 6, "NO_CTE": 7, "CTE_NOT_CONTIG": 8, "TRAP_NOT_FOUND": 9, "RAX_NOT_FOUND": 10,
        "MAGIC_NOT_UNIQUE": 11,
    }


def test_m7_round4_stats_calibration_fields_are_pinned():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    for pattern in [
        r"C_ASSERT\(FIELD_OFFSET\(PRY_SYS_STATS_OUT, CalibFailSub\) == 156\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_SYS_STATS_OUT, CalibMatched\) == 160\);",
        r"C_ASSERT\(FIELD_OFFSET\(PRY_SYS_STATS_OUT, CalibOutliers\) == 164\);",
    ]:
        assert re.search(pattern, text), pattern


def test_m7_round3_partial_name_bit_is_pinned():
    text = (_ABI_DIR / "trace.h").read_text(encoding="utf-8")
    assert re.search(r"#define\s+PRY_SYS_TR_PARTIAL_NAME\s+0x00000008\b", text)
    assert re.search(r"#define\s+PRY_SYS_TF_FILE\s+0x00000010\b", text)
