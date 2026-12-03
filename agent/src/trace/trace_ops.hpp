// agent/src/trace/trace_ops.hpp — proc_trace class/op/NTSTATUS name tables (M2a, M2c).
//
// ONE table maps proto class names (proc, thread, image, file, reg, handle,
// object, syscall, meta) onto the driver class codes (PRY_TRC_*, ClassMask bit
// = 1 << code). Op names live in a registry that the class decoder files fill
// through RegisterOpNames(): a decoder file for a class names its own ops, so
// trace_ops.cpp does not change when a class lands. Query filters and row output
// resolve names through the same registry.
//
// Op codes are the per-class numbers in comm/abi/trace.h (PRY_TRACE_OP_*). The
// names seeded in trace_ops.cpp are the final ABI names for every class; the class
// decoder files re-register them and stay the owners. Unknown op codes render as
// "op<N>" so new driver ops never break a query.

#pragma once

#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pry::trace {

// Op codes (per class). Every constant here mirrors one PRY_TRACE_OP_* value in
// comm/abi/trace.h; agent/tests/trace_store_tests.cpp (TestOpsMatchAbiHeader) parses that
// header and fails when a constant drifts from it. SYSCALL has no ABI macro yet.
namespace ops {
// PROC / THREAD / IMAGE / META (M1, frozen by comm/abi/trace.h)
constexpr uint16_t kProcCreate = 1;
constexpr uint16_t kProcExit = 2;
constexpr uint16_t kThreadCreate = 1;
constexpr uint16_t kThreadExit = 2;
constexpr uint16_t kImageLoad = 1;
constexpr uint16_t kMetaGap = 1;
constexpr uint16_t kMetaSessionStart = 2;
constexpr uint16_t kMetaSessionStop = 3;
constexpr uint16_t kMetaLeaseExpired = 4;
constexpr uint16_t kMetaAdopted = 5;
// FILE (M5): PRY_TRACE_OP_FILE_*. Delete and rename are set_information rows; the
// decoder marks them in the flags (kRecFileDispose / kRecFileRename, trace_types.hpp).
constexpr uint16_t kFileCreate = 1;
constexpr uint16_t kFileRead = 2;
constexpr uint16_t kFileWrite = 3;
constexpr uint16_t kFileSetInfo = 4;
constexpr uint16_t kFileCleanup = 5;
constexpr uint16_t kFileClose = 6;
constexpr uint16_t kFileQueryInfo = 7;
constexpr uint16_t kFileDirControl = 8;
constexpr uint16_t kFileFsctl = 9;
constexpr uint16_t kFileSecurity = 10;
constexpr uint16_t kFileFlush = 11;
// REG (M4): PRY_TRACE_OP_REG_KEY_* / PRY_TRACE_OP_REG_VALUE_*.
constexpr uint16_t kRegOpenKey = 1;      // KEY_OPEN
constexpr uint16_t kRegCreateKey = 2;    // KEY_CREATE
constexpr uint16_t kRegSetValue = 3;     // VALUE_SET
constexpr uint16_t kRegDeleteValue = 4;  // VALUE_DELETE
constexpr uint16_t kRegDeleteKey = 5;    // KEY_DELETE
constexpr uint16_t kRegQueryValue = 6;   // VALUE_QUERY
constexpr uint16_t kRegEnumKey = 7;      // KEY_ENUM
constexpr uint16_t kRegEnumValue = 8;    // VALUE_ENUM
constexpr uint16_t kRegRenameKey = 9;    // KEY_RENAME
constexpr uint16_t kRegQueryKey = 10;    // KEY_QUERY
constexpr uint16_t kRegLoadKey = 11;     // KEY_LOAD
constexpr uint16_t kRegSaveKey = 12;     // KEY_SAVE
constexpr uint16_t kRegFlushKey = 13;    // KEY_FLUSH
// HANDLE (M6): PRY_TRACE_OP_HANDLE_*.
constexpr uint16_t kHandleProcess = 1;   // HANDLE_PROCESS
constexpr uint16_t kHandleThread = 2;    // HANDLE_THREAD
// OBJECT (M6, schema only): PRY_TRACE_OP_OBJECT_*.
constexpr uint16_t kObjectMutant = 1;
constexpr uint16_t kObjectSection = 2;
constexpr uint16_t kObjectNamedPipe = 3;
constexpr uint16_t kObjectAlpcPort = 4;
constexpr uint16_t kObjectToken = 5;
constexpr uint16_t kObjectJob = 6;
// SYSCALL (class 8): no decoder and no ABI macro yet. Kept so the name table stays whole.
constexpr uint16_t kSyscallCall = 1;
}  // namespace ops

// Class names: proc, thread, image, file, reg, handle, object, syscall, meta.
// ClassName returns "" for unknown codes; ClassFromName is case-insensitive.
std::string_view ClassName(uint16_t cls);
std::optional<uint16_t> ClassFromName(std::string_view name);
// ClassMask bit for a class code (1 << cls); 0 for codes outside the driver's 1..31 range.
uint32_t ClassBit(uint16_t cls);

// Op names within a class. OpName returns "op<N>" for unknown (cls, op).
// OpFromName is case-insensitive and returns nullopt for names not valid in `cls`.
std::string OpName(uint16_t cls, uint16_t op);
std::optional<uint16_t> OpFromName(uint16_t cls, std::string_view name);
bool OpIsKnown(uint16_t cls, uint16_t op);

struct OpNameDef {
    uint16_t op;
    const char* name;
};

// Registers (or replaces) the names of `cls`. Called by the class decoder files
// (static initialisation or before the first query). Refused (false) when a name
// is empty or already names a different op of the same class.
bool RegisterOpNames(uint16_t cls, std::initializer_list<OpNameDef> defs);

// Every known (class, op, name) triple, for validation and documentation.
struct OpDef {
    uint16_t cls;
    uint16_t op;
    std::string name;
};
const std::vector<OpDef>& AllOpDefs();

// NTSTATUS symbolic names for the ~50 statuses that dominate real traces.
// StatusName returns "SUCCESS", "ACCESS_DENIED", ... or "0xC0000022" when unnamed.
std::string StatusName(int32_t status);
// Accepts "ACCESS_DENIED", "STATUS_ACCESS_DENIED" (case-insensitive) or "0xC0000022".
std::optional<int32_t> StatusFromName(std::string_view token);

}  // namespace pry::trace
