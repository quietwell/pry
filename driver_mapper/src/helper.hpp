#pragma once

// Kernel R/W + kernel-function-call primitive for driver_mapper.
//
// The primitive is obtained from a signed vulnerable helper driver with the
// Intel NAL ("iqvw64e"-class) IOCTL surface: a service-loaded .sys exposing
// \\.\Nal, one control code (0x80862007) and case-numbered request structs.
// The mapper only ever uses four capabilities: physical-aliased memory
// copy, physical address translation, IO-space map/unmap (for the one
// read-only code patch the call thunk needs), and calls through that thunk.
//
// AUDIT NOTE - deliberately NOT implemented, by policy:
//   * no PiDDBCacheTable / MmUnloadedDrivers / KernelHashBucketList scrubbing
//   * no WdFilter (Defender) runtime-list tampering
//   * no file shredding on cleanup (plain DeleteFile, honest errors)
//   * no randomized helper names for concealment (deterministic names only)
// Everything Load() creates, Unload() removes - on every code path.

#include <windows.h>

#include <cstdint>
#include <string>

namespace prymap {

// The kernel primitive MapDriver consumes. An interface so the mapping
// pipeline (and its cleanup policy) is unit-testable without a helper
// driver or a target.
class KernelPrimitive {
public:
    virtual ~KernelPrimitive() = default;

    virtual void SetNtBase(uint64_t base) = 0;

    virtual bool WriteKernel(uint64_t addr, const void* src, size_t len,
                             std::string* err) = 0;

    // Resolve moduleName!funcName from the module's in-kernel export table.
    // NAMED forwarded exports ("MODULE.FUNCTION", e.g. the HAL-style
    // KeQueryPerformanceCounter forward) are followed strictly per
    // forwarder.hpp: the exact target is resolved against already-loaded
    // kernel modules, case-sensitively per function. Ordinal forwarders,
    // malformed/unterminated forwarder strings, missing targets, cycles
    // and over-deep chains are refused loudly (never silently misresolved
    // and never rebound to some other module).
    virtual bool GetKernelModuleExport(uint64_t modBase, const char* funcName,
                                       uint64_t* out, std::string* err) = 0;

    // Call fn in kernel at PASSIVE_LEVEL in the calling thread's context
    // (a tiny trampoline replaces ntoskrnl!NtAddAtom for the duration of
    // the call). 0..4 arguments; *ret captures rax.
    //
    // INVOCATION CONTRACT: *invoked is set false at entry and true
    // immediately before the target is called through the trampoline. A
    // false return with *invoked == false guarantees the target never ran
    // (callers may undo side effects). A false return with *invoked ==
    // true means the target may have run and its outcome is UNKNOWN
    // (exception in the call, or the syscall bytes could not be restored):
    // callers must NOT assume the call had no effect.
    virtual bool CallKernelFunction(uint64_t fn, const uint64_t* args, int argc,
                                    uint64_t* ret, bool* invoked,
                                    std::string* err) = 0;
};

// Deterministic helper identity: the service name and the temp copy name
// are FIXED so leftovers are findable, and any cleanup path can verify it
// is removing what this tool created.
constexpr wchar_t kHelperServiceName[] = L"PryMapHelper";
constexpr wchar_t kHelperTempFileName[] = L"pry_driver_mapper_helper.sys";

// The temp path Load() stages the helper at (GetTempPath + fixed name).
std::wstring HelperTempPath();

// Pure identity check: does the SCM ImagePath of a candidate service point
// at our deterministic temp copy? Handles surrounding quotes, the native
// "\??\" / "\\?\" prefixes and case. Used both by NalHelper::Load (before
// adopting a pre-existing service) and by CleanupStaleHelper.
bool HelperImagePathMatches(const wchar_t* serviceImagePath,
                            const wchar_t* expectedPath);

// Standalone cleanup of a stale helper left behind by a killed/crashed
// mapper run: stops+deletes the PryMapHelper service ONLY when its
// ImagePath verifies against our deterministic temp copy (an unrecognized
// service is refused and left alone), and removes the temp file. Safe to
// run at any time, with or without a live NalHelper. Cleanup problems are
// reported, never hidden.
bool CleanupStaleHelper(std::string* err);

class NalHelper : public KernelPrimitive {
public:
    NalHelper() = default;
    ~NalHelper() override;
    NalHelper(const NalHelper&) = delete;
    NalHelper& operator=(const NalHelper&) = delete;

    // Copies sourceSysPath to the deterministic temp location (with a
    // size identity check), registers and starts the PryMapHelper service
    // and opens \\.\Nal. A pre-existing service is adopted ONLY after its
    // ImagePath verifies against our temp copy; a mismatch is refused
    // cleanly. On failure every partial step is rolled back before
    // returning false.
    bool Load(const std::wstring& sourceSysPath, std::string* err);
    // Stops/deletes the service (only one we created or verified) and
    // removes the temp copy. Idempotent; collects and reports cleanup
    // problems instead of hiding them.
    bool Unload(std::string* err);
    bool IsLoaded() const { return device_ != INVALID_HANDLE_VALUE; }

    bool ReadKernel(uint64_t addr, void* dst, size_t len, std::string* err);
    bool WriteKernel(uint64_t addr, const void* src, size_t len, std::string* err) override;
    // Write through a physical alias (used only to patch the call thunk).
    bool WriteToReadOnlyMemory(uint64_t addr, const void* src, size_t len, std::string* err);

    void SetNtBase(uint64_t base) override { ntBase_ = base; }

    bool CallKernelFunction(uint64_t fn, const uint64_t* args, int argc,
                            uint64_t* ret, bool* invoked,
                            std::string* err) override;

    bool GetKernelModuleExport(uint64_t modBase, const char* funcName,
                               uint64_t* out, std::string* err) override;

private:
    bool Ioctl(DWORD code, void* in, size_t inLen, std::string* err, const char* what);
    bool RestoreThunk(uint64_t hookedFn, const uint8_t* original, std::string* err);

    HANDLE device_ = INVALID_HANDLE_VALUE;
    SC_HANDLE scm_ = nullptr;
    SC_HANDLE service_ = nullptr;
    std::wstring tempPath_;
    bool serviceRunning_ = false;
    // Service provenance: we may only stop/delete a service this tool
    // created, or a stale one whose ImagePath verified against our copy.
    bool serviceCreated_ = false;
    bool serviceVerified_ = false;
    uint64_t ntBase_ = 0;
};

} // namespace prymap
