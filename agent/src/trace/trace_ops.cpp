// agent/src/trace/trace_ops.cpp — proc_trace class/op/NTSTATUS name tables (M2a).

#include "src/trace/trace_ops.hpp"

#include "src/trace/trace_match.hpp"

#include <cstdio>

namespace pry::trace {

namespace {

struct ClassDef {
    uint16_t cls;
    std::string_view name;
};

constexpr ClassDef kClasses[] = {
    {1, "proc"},  {2, "thread"}, {3, "image"},  {4, "file"}, {5, "reg"},
    {6, "handle"}, {7, "object"}, {8, "syscall"}, {9, "meta"},
};

// The op-name registry. Seeded with the ABI names of every class (comm/abi/trace.h);
// RegisterOpNames() replaces entries. Function-local so that registrations from static
// initialisers in other translation units are safe.
std::vector<OpDef>& BuildOpDefs()
{
    static std::vector<OpDef> defs = {
        // PROC / THREAD / IMAGE / META: frozen by comm/abi/trace.h
        {1, ops::kProcCreate, "create"},
        {1, ops::kProcExit, "exit"},
        {2, ops::kThreadCreate, "create"},
        {2, ops::kThreadExit, "exit"},
        {3, ops::kImageLoad, "load"},
        {9, ops::kMetaGap, "gap"},
        {9, ops::kMetaSessionStart, "session_start"},
        {9, ops::kMetaSessionStop, "session_stop"},
        {9, ops::kMetaLeaseExpired, "lease_expired"},
        {9, ops::kMetaAdopted, "adopted"},
        // FILE (M5, comm/abi/trace.h)
        {4, ops::kFileCreate, "create"},
        {4, ops::kFileRead, "read"},
        {4, ops::kFileWrite, "write"},
        {4, ops::kFileSetInfo, "set_information"},
        {4, ops::kFileCleanup, "cleanup"},
        {4, ops::kFileClose, "close"},
        {4, ops::kFileQueryInfo, "query_information"},
        {4, ops::kFileDirControl, "dir_control"},
        {4, ops::kFileFsctl, "fsctl"},
        {4, ops::kFileSecurity, "security"},
        {4, ops::kFileFlush, "flush"},
        // REG (M4)
        {5, ops::kRegOpenKey, "open_key"},
        {5, ops::kRegCreateKey, "create_key"},
        {5, ops::kRegSetValue, "set_value"},
        {5, ops::kRegDeleteValue, "delete_value"},
        {5, ops::kRegDeleteKey, "delete_key"},
        {5, ops::kRegQueryValue, "query_value"},
        {5, ops::kRegEnumKey, "enum_key"},
        {5, ops::kRegEnumValue, "enum_value"},
        {5, ops::kRegRenameKey, "rename_key"},
        {5, ops::kRegQueryKey, "query_key"},
        {5, ops::kRegLoadKey, "load_key"},
        {5, ops::kRegSaveKey, "save_key"},
        {5, ops::kRegFlushKey, "flush_key"},
        // HANDLE (M6)
        {6, ops::kHandleProcess, "process_handle"},
        {6, ops::kHandleThread, "thread_handle"},
        // OBJECT (M6, schema only)
        {7, ops::kObjectMutant, "mutant"},
        {7, ops::kObjectSection, "section"},
        {7, ops::kObjectNamedPipe, "named_pipe"},
        {7, ops::kObjectAlpcPort, "alpc_port"},
        {7, ops::kObjectToken, "token"},
        {7, ops::kObjectJob, "job"},
        // SYSCALL (no decoder yet)
        {8, ops::kSyscallCall, "call"},
    };
    return defs;
}

struct StatusDef {
    int32_t value;
    std::string_view name;
};

constexpr StatusDef kStatuses[] = {
    {0x00000000, "SUCCESS"},
    {0x00000102, "TIMEOUT"},
    {0x00000103, "PENDING"},
    {0x00000104, "REPARSE"},
    {0x00000105, "MORE_ENTRIES"},
    {0x40000000, "OBJECT_NAME_EXISTS"},
    {static_cast<int32_t>(0x80000005u), "BUFFER_OVERFLOW"},
    {static_cast<int32_t>(0x80000006u), "NO_MORE_FILES"},
    {static_cast<int32_t>(0x8000001Au), "NO_MORE_ENTRIES"},
    {static_cast<int32_t>(0xC0000001u), "UNSUCCESSFUL"},
    {static_cast<int32_t>(0xC0000002u), "NOT_IMPLEMENTED"},
    {static_cast<int32_t>(0xC0000003u), "INVALID_INFO_CLASS"},
    {static_cast<int32_t>(0xC0000004u), "INFO_LENGTH_MISMATCH"},
    {static_cast<int32_t>(0xC0000005u), "ACCESS_VIOLATION"},
    {static_cast<int32_t>(0xC0000008u), "INVALID_HANDLE"},
    {static_cast<int32_t>(0xC000000Du), "INVALID_PARAMETER"},
    {static_cast<int32_t>(0xC000000Eu), "NO_SUCH_DEVICE"},
    {static_cast<int32_t>(0xC000000Fu), "NO_SUCH_FILE"},
    {static_cast<int32_t>(0xC0000010u), "INVALID_DEVICE_REQUEST"},
    {static_cast<int32_t>(0xC0000011u), "END_OF_FILE"},
    {static_cast<int32_t>(0xC0000017u), "NO_MEMORY"},
    {static_cast<int32_t>(0xC0000022u), "ACCESS_DENIED"},
    {static_cast<int32_t>(0xC0000023u), "BUFFER_TOO_SMALL"},
    {static_cast<int32_t>(0xC0000033u), "OBJECT_NAME_INVALID"},
    {static_cast<int32_t>(0xC0000034u), "OBJECT_NAME_NOT_FOUND"},
    {static_cast<int32_t>(0xC0000035u), "OBJECT_NAME_COLLISION"},
    {static_cast<int32_t>(0xC0000039u), "OBJECT_PATH_INVALID"},
    {static_cast<int32_t>(0xC000003Au), "OBJECT_PATH_NOT_FOUND"},
    {static_cast<int32_t>(0xC000003Bu), "OBJECT_PATH_SYNTAX_BAD"},
    {static_cast<int32_t>(0xC0000043u), "SHARING_VIOLATION"},
    {static_cast<int32_t>(0xC0000054u), "FILE_LOCK_CONFLICT"},
    {static_cast<int32_t>(0xC0000055u), "LOCK_NOT_GRANTED"},
    {static_cast<int32_t>(0xC0000056u), "DELETE_PENDING"},
    {static_cast<int32_t>(0xC0000061u), "PRIVILEGE_NOT_HELD"},
    {static_cast<int32_t>(0xC0000064u), "NO_SUCH_USER"},
    {static_cast<int32_t>(0xC000006Du), "LOGON_FAILURE"},
    {static_cast<int32_t>(0xC000007Bu), "INVALID_IMAGE_FORMAT"},
    {static_cast<int32_t>(0xC000007Fu), "DISK_FULL"},
    {static_cast<int32_t>(0xC000009Au), "INSUFFICIENT_RESOURCES"},
    {static_cast<int32_t>(0xC00000A2u), "MEDIA_WRITE_PROTECTED"},
    {static_cast<int32_t>(0xC00000BAu), "FILE_IS_A_DIRECTORY"},
    {static_cast<int32_t>(0xC00000CAu), "NETWORK_ACCESS_DENIED"},
    {static_cast<int32_t>(0xC00000CBu), "BAD_NETWORK_PATH"},
    {static_cast<int32_t>(0xC00000CCu), "BAD_NETWORK_NAME"},
    {static_cast<int32_t>(0xC00000D4u), "NOT_SAME_DEVICE"},
    {static_cast<int32_t>(0xC00000E8u), "INVALID_USER_BUFFER"},
    {static_cast<int32_t>(0xC0000101u), "DIRECTORY_NOT_EMPTY"},
    {static_cast<int32_t>(0xC0000103u), "NOT_A_DIRECTORY"},
    {static_cast<int32_t>(0xC0000106u), "NAME_TOO_LONG"},
    {static_cast<int32_t>(0xC0000120u), "CANCELLED"},
    {static_cast<int32_t>(0xC0000121u), "CANNOT_DELETE"},
    {static_cast<int32_t>(0xC0000128u), "FILE_CLOSED"},
    {static_cast<int32_t>(0xC0000135u), "DLL_NOT_FOUND"},
    {static_cast<int32_t>(0xC0000139u), "ENTRYPOINT_NOT_FOUND"},
    {static_cast<int32_t>(0xC0000142u), "DLL_INIT_FAILED"},
    {static_cast<int32_t>(0xC000010Au), "PROCESS_IS_TERMINATING"},
    {static_cast<int32_t>(0xC0000194u), "POSSIBLE_DEADLOCK"},
    {static_cast<int32_t>(0xC0000225u), "NOT_FOUND"},
    {static_cast<int32_t>(0xC0000234u), "ACCOUNT_LOCKED_OUT"},
    {static_cast<int32_t>(0xC0000409u), "STACK_BUFFER_OVERRUN"},
};

}  // namespace

std::string_view ClassName(uint16_t cls)
{
    for (const auto& c : kClasses) {
        if (c.cls == cls) return c.name;
    }
    return {};
}

std::optional<uint16_t> ClassFromName(std::string_view name)
{
    for (const auto& c : kClasses) {
        if (EqualsCI(c.name, name)) return c.cls;
    }
    return std::nullopt;
}

bool OpIsKnown(uint16_t cls, uint16_t op)
{
    for (const auto& d : BuildOpDefs()) {
        if (d.cls == cls && d.op == op) return true;
    }
    return false;
}

uint32_t ClassBit(uint16_t cls)
{
    return (cls >= 1 && cls <= 31) ? (1u << cls) : 0u;
}

std::string OpName(uint16_t cls, uint16_t op)
{
    for (const auto& d : BuildOpDefs()) {
        if (d.cls == cls && d.op == op) return d.name;
    }
    char buf[24];
    std::snprintf(buf, sizeof(buf), "op%u", static_cast<unsigned>(op));
    return buf;
}

std::optional<uint16_t> OpFromName(uint16_t cls, std::string_view name)
{
    for (const auto& d : BuildOpDefs()) {
        if (d.cls == cls && EqualsCI(d.name, name)) return d.op;
    }
    return std::nullopt;
}

bool RegisterOpNames(uint16_t cls, std::initializer_list<OpNameDef> defs)
{
    std::vector<OpDef>& reg = BuildOpDefs();
    // Validate the whole batch first so a refused registration changes nothing.
    for (const auto& def : defs) {
        if (!def.name || !*def.name) return false;
        const std::string_view name(def.name);
        for (const auto& d : reg) {
            if (d.cls == cls && d.op != def.op && EqualsCI(d.name, name)) return false;
        }
    }
    for (const auto& def : defs) {
        bool replaced = false;
        for (auto& d : reg) {
            if (d.cls == cls && d.op == def.op) {
                d.name = def.name;
                replaced = true;
                break;
            }
        }
        if (!replaced) reg.push_back(OpDef{cls, def.op, def.name});
    }
    return true;
}

const std::vector<OpDef>& AllOpDefs()
{
    return BuildOpDefs();
}

std::string StatusName(int32_t status)
{
    for (const auto& s : kStatuses) {
        if (s.value == status) return std::string(s.name);
    }
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08X", static_cast<unsigned>(static_cast<uint32_t>(status)));
    return buf;
}

std::optional<int32_t> StatusFromName(std::string_view token)
{
    if (token.size() > 2 && token[0] == '0' && (token[1] == 'x' || token[1] == 'X')) {
        uint64_t v = 0;
        std::string_view hex = token.substr(2);
        if (hex.empty() || hex.size() > 8) return std::nullopt;
        for (char c : hex) {
            uint32_t d;
            if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(c - 'A' + 10);
            else return std::nullopt;
            v = v * 16 + d;
        }
        return static_cast<int32_t>(static_cast<uint32_t>(v));
    }
    constexpr std::string_view kPrefix = "STATUS_";
    if (token.size() > kPrefix.size() && EqualsCI(token.substr(0, kPrefix.size()), kPrefix)) {
        token.remove_prefix(kPrefix.size());
    }
    for (const auto& s : kStatuses) {
        if (EqualsCI(s.name, token)) return s.value;
    }
    return std::nullopt;
}

}  // namespace pry::trace
