// agent/src/trace/dec/dec_handle.cpp — HANDLE (class 6) and OBJECT (class 7) decoders (M6).
// Layouts: comm/abi/trace.h, section "proc_trace M6".
//
// HANDLE ops: 1 process_handle, 2 thread_handle. Header Pid = actor (the process that
// created or duplicated the handle). path = target image leaf + "(target pid)";
// path2 = source (actor) image leaf + "(actor pid)". Names are leaf names from the driver,
// so an empty leaf renders as "(pid)".
//
// OBJECT ops (schema only, nothing emits them in M6): 1 mutant, 2 section, 3 named_pipe,
// 4 alpc_port, 5 token, 6 job. path = Name. Access is reported raw, with the standard
// rights named; type-specific bits show as hex because the decoder does not know them.
//
// The decoder does not recompute access_suspicious from the mask: the driver's
// PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS bit is reported as-is (suspicious field), and the
// access names let a reader check it.

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_ops.hpp"

#include <cstddef>
#include <string>

namespace pry::trace {

namespace {

constexpr size_t kHandleFixedBytes = sizeof(PRY_TRACE_HANDLE_FIXED);   // 56
constexpr size_t kObjectFixedBytes = sizeof(PRY_TRACE_OBJECT_FIXED);   // 16

struct AccessName {
    uint32_t bit;
    const char* name;
};

// Process access rights (PROCESS_*, winnt.h values). Ascending bit order.
constexpr AccessName kProcessAccess[] = {
    {0x00000001, "PROCESS_TERMINATE"},
    {0x00000002, "PROCESS_CREATE_THREAD"},
    {0x00000004, "PROCESS_SET_SESSIONID"},
    {0x00000008, "PROCESS_VM_OPERATION"},
    {0x00000010, "PROCESS_VM_READ"},
    {0x00000020, "PROCESS_VM_WRITE"},
    {0x00000040, "PROCESS_DUP_HANDLE"},
    {0x00000080, "PROCESS_CREATE_PROCESS"},
    {0x00000100, "PROCESS_SET_QUOTA"},
    {0x00000200, "PROCESS_SET_INFORMATION"},
    {0x00000400, "PROCESS_QUERY_INFORMATION"},
    {0x00000800, "PROCESS_SUSPEND_RESUME"},
    {0x00001000, "PROCESS_QUERY_LIMITED_INFORMATION"},
};

// Thread access rights (THREAD_*). Bits 0x2 and 0x10 mean different things here than for
// processes, so the table is per object type.
constexpr AccessName kThreadAccess[] = {
    {0x00000001, "THREAD_TERMINATE"},
    {0x00000002, "THREAD_SUSPEND_RESUME"},
    {0x00000004, "THREAD_ALERT"},
    {0x00000008, "THREAD_GET_CONTEXT"},
    {0x00000010, "THREAD_SET_CONTEXT"},
    {0x00000020, "THREAD_SET_INFORMATION"},
    {0x00000040, "THREAD_QUERY_INFORMATION"},
    {0x00000080, "THREAD_SET_THREAD_TOKEN"},
    {0x00000100, "THREAD_IMPERSONATE"},
    {0x00000200, "THREAD_DIRECT_IMPERSONATION"},
    {0x00000400, "THREAD_SET_LIMITED_INFORMATION"},
    {0x00000800, "THREAD_QUERY_LIMITED_INFORMATION"},
};

// Standard rights, shared by every object type.
constexpr AccessName kStandardAccess[] = {
    {0x00010000, "DELETE"},
    {0x00020000, "READ_CONTROL"},
    {0x00040000, "WRITE_DAC"},
    {0x00080000, "WRITE_OWNER"},
    {0x00100000, "SYNCHRONIZE"},
};

struct FlagName {
    uint32_t bit;
    const char* name;
};

constexpr FlagName kHandleFlagNames[] = {
    {PRY_TRACE_HANDLE_F_KERNEL, "kernel_handle"},
    {PRY_TRACE_HANDLE_F_SOURCE_IS_TARGET, "source_is_target"},
    {PRY_TRACE_HANDLE_F_TARGET_TRACKED, "target_tracked"},
    {PRY_TRACE_HANDLE_F_SOURCE_TRACKED, "source_tracked"},
    {PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS, "access_suspicious"},
};

// JSON array of the access names set in `access`, then any bits no table names (as hex).
// `typed` is the table for the object type (process or thread); standard rights always apply.
std::string AccessNamesJson(uint32_t access, const AccessName* typed, size_t typed_count)
{
    std::string out = "[";
    bool first = true;
    uint32_t left = access;
    const auto add = [&](const char* name) {
        if (!first) out += ",";
        first = false;
        out += JsonQuote(name);
    };
    for (size_t i = 0; i < typed_count; ++i) {
        if (access & typed[i].bit) {
            add(typed[i].name);
            left &= ~typed[i].bit;
        }
    }
    for (const AccessName& s : kStandardAccess) {
        if (access & s.bit) {
            add(s.name);
            left &= ~s.bit;
        }
    }
    if (left != 0) add(HexU64(left).c_str());
    out += "]";
    return out;
}

std::string FlagNamesJson(uint32_t flags)
{
    std::string out = "[";
    bool first = true;
    for (const FlagName& f : kHandleFlagNames) {
        if (flags & f.bit) {
            if (!first) out += ",";
            first = false;
            out += JsonQuote(f.name);
        }
    }
    out += "]";
    return out;
}

// "<leaf>(<pid>)" as UTF-8, and as wide when `w` is given. An empty leaf renders as "(<pid>)".
void PidPath(const std::wstring& leaf, uint32_t pid, std::string* u8, std::wstring* w)
{
    if (w) {
        *w = leaf + L"(" + std::to_wstring(pid) + L")";
    }
    *u8 = Utf8FromWide(leaf) + "(" + std::to_string(pid) + ")";
}

DecodeStatus DecodeHandle(const RecordView& rec, DecodedEvent* out)
{
    if (rec.op != PRY_TRACE_OP_HANDLE_PROCESS && rec.op != PRY_TRACE_OP_HANDLE_THREAD) {
        return DecodeStatus::kUnknownOp;
    }
    if (rec.payload_len < kHandleFixedBytes) {
        return DecodeStatus::kMalformed;
    }
    const uint8_t* p = rec.payload;
    const uint32_t source_pid = dec::RdU32(p + 0);
    const uint32_t source_tid = dec::RdU32(p + 4);
    const uint32_t target_pid = dec::RdU32(p + 8);
    const uint32_t target_tid = dec::RdU32(p + 12);
    const uint32_t desired = dec::RdU32(p + 16);
    const uint32_t original = dec::RdU32(p + 20);
    const uint32_t operation = dec::RdU32(p + 24);
    const uint32_t flags = dec::RdU32(p + 28);
    const uint64_t source_create = dec::RdU64(p + 32);
    const uint64_t target_create = dec::RdU64(p + 40);
    const uint32_t dup_source_pid = dec::RdU32(p + 48);
    const uint32_t dup_target_pid = dec::RdU32(p + 52);

    size_t cur = kHandleFixedBytes;
    bool cut = false;
    const std::wstring source_image = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    const std::wstring target_image = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    if (cut) out->flags |= kRecTruncated;

    const bool thread = rec.op == PRY_TRACE_OP_HANDLE_THREAD;
    const bool suspicious = (flags & PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS) != 0;
    const bool remote = (out->flags & kRecRemote) != 0;
    if (suspicious) out->flags |= kRecAccessSuspicious;

    PidPath(target_image, target_pid, &out->path, &out->path_w);
    PidPath(source_image, source_pid, &out->path2, nullptr);

    const char* op_name = operation == PRY_TRACE_HANDLE_OPERATION_CREATE      ? "create"
                          : operation == PRY_TRACE_HANDLE_OPERATION_DUPLICATE ? "duplicate"
                                                                              : "unknown";
    const std::string access_names =
        thread ? AccessNamesJson(original, kThreadAccess, sizeof(kThreadAccess) / sizeof(kThreadAccess[0]))
               : AccessNamesJson(original, kProcessAccess, sizeof(kProcessAccess) / sizeof(kProcessAccess[0]));

    out->detail_json =
        "{\"object\":\"" + std::string(thread ? "thread" : "process") + "\",\"operation\":\"" + op_name +
        "\",\"operation_code\":" + std::to_string(operation) +
        ",\"source_pid\":" + std::to_string(source_pid) + ",\"source_tid\":" + std::to_string(source_tid) +
        ",\"target_pid\":" + std::to_string(target_pid) + ",\"target_tid\":" + std::to_string(target_tid) +
        ",\"desired_access\":" + std::to_string(desired) + ",\"original_access\":" + std::to_string(original) +
        ",\"access_names\":" + access_names +
        ",\"flags\":" + std::to_string(flags) + ",\"flag_names\":" + FlagNamesJson(flags) +
        ",\"suspicious\":" + (suspicious ? "true" : "false") +
        ",\"remote\":" + (remote ? "true" : "false") +
        ",\"source_create_time\":" + std::to_string(source_create) +
        ",\"target_create_time\":" + std::to_string(target_create) +
        ",\"dup_source_pid\":" + std::to_string(dup_source_pid) +
        ",\"dup_target_pid\":" + std::to_string(dup_target_pid) +
        ",\"source_image\":" + JsonQuote(Utf8FromWide(source_image)) +
        ",\"target_image\":" + JsonQuote(Utf8FromWide(target_image)) + "}";
    return DecodeStatus::kOk;
}

DecodeStatus DecodeObject(const RecordView& rec, DecodedEvent* out)
{
    if (rec.op < PRY_TRACE_OP_OBJECT_MUTANT || rec.op > PRY_TRACE_OP_OBJECT_JOB) {
        return DecodeStatus::kUnknownOp;
    }
    if (rec.payload_len < kObjectFixedBytes) {
        return DecodeStatus::kMalformed;
    }
    const uint8_t* p = rec.payload;
    const uint32_t operation = dec::RdU32(p + 0);
    const uint32_t desired = dec::RdU32(p + 4);
    const uint32_t flags = dec::RdU32(p + 8);
    const uint32_t reserved = dec::RdU32(p + 12);

    size_t cur = kObjectFixedBytes;
    bool cut = false;
    const std::wstring name = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    if (cut) out->flags |= kRecTruncated;

    out->path = Utf8FromWide(name);
    out->path_w = name;
    // The driver's TOCTOU TLV follows the name (M7): a flagged OBJECT record is marked like a SYSCALL one.
    const dec::ToctouTlv toctou = dec::ReadToctouTlv(p, rec.payload_len, cur);
    out->flags |= dec::ToctouRecordFlags(toctou);

    const char* type_name = "unknown";
    switch (rec.op) {
    case PRY_TRACE_OP_OBJECT_MUTANT: type_name = "mutant"; break;
    case PRY_TRACE_OP_OBJECT_SECTION: type_name = "section"; break;
    case PRY_TRACE_OP_OBJECT_NAMED_PIPE: type_name = "named_pipe"; break;
    case PRY_TRACE_OP_OBJECT_ALPC_PORT: type_name = "alpc_port"; break;
    case PRY_TRACE_OP_OBJECT_TOKEN: type_name = "token"; break;
    case PRY_TRACE_OP_OBJECT_JOB: type_name = "job"; break;
    default: break;
    }
    const char* op_name = operation == PRY_TRACE_OBJECT_OP_CREATE ? "create"
                          : operation == PRY_TRACE_OBJECT_OP_OPEN ? "open"
                                                                  : "unknown";
    out->detail_json =
        "{\"type\":\"" + std::string(type_name) + "\",\"operation\":\"" + op_name +
        "\",\"operation_code\":" + std::to_string(operation) +
        ",\"desired_access\":" + std::to_string(desired) +
        ",\"access_names\":" + AccessNamesJson(desired, nullptr, 0) +
        ",\"flags\":" + std::to_string(flags) + ",\"reserved\":" + std::to_string(reserved) +
        ",\"name\":" + JsonQuote(out->path) + dec::ToctouJsonMember(toctou) + "}";
    return DecodeStatus::kOk;
}

// Names for the ops of both classes. RegisterOpNames replaces the provisional names in
// trace_ops.cpp (HANDLE create/duplicate/close, OBJECT create/open).
[[maybe_unused]] const bool kClassOpNamesRegistered = [] {
    const bool handle_ok = RegisterOpNames(
        PRY_TRC_HANDLE,
        {{PRY_TRACE_OP_HANDLE_PROCESS, "process_handle"}, {PRY_TRACE_OP_HANDLE_THREAD, "thread_handle"}});
    const bool object_ok = RegisterOpNames(PRY_TRC_OBJECT,
                                           {{PRY_TRACE_OP_OBJECT_MUTANT, "mutant"},
                                            {PRY_TRACE_OP_OBJECT_SECTION, "section"},
                                            {PRY_TRACE_OP_OBJECT_NAMED_PIPE, "named_pipe"},
                                            {PRY_TRACE_OP_OBJECT_ALPC_PORT, "alpc_port"},
                                            {PRY_TRACE_OP_OBJECT_TOKEN, "token"},
                                            {PRY_TRACE_OP_OBJECT_JOB, "job"}});
    return handle_ok && object_ok;
}();

} // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_HANDLE, DecodeHandle);
PRY_TRACE_REGISTER_DECODER(PRY_TRC_OBJECT, DecodeObject);

} // namespace pry::trace
