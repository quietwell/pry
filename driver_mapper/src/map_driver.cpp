#include "map_driver.hpp"

#include <algorithm>
#include <cstdio>
#include <vector>

#include "nt_util.hpp"
#include "pe_image.hpp"

namespace prymap {
namespace {

constexpr uint64_t kNonPagedPool = 0; // POOL_TYPE NonPagedPool
constexpr size_t kWriteChunk = 0x10000;

bool Fail(std::string* err, const std::string& what)
{
    if (err) {
        *err = what;
    }
    return false;
}

std::string Hex(uint64_t v)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)v);
    return buf;
}

// Free the image allocation: ExFreePoolWithTag(PVOID, ULONG Tag) - the tag
// must match the one used at allocation. Used on failure paths only; a
// successful (or outcome-unknown) image stays mapped. A free failure is
// reported, never swallowed.
bool FreeImage(KernelPrimitive& helper, uint64_t freeFn, uint64_t base, std::string* err)
{
    uint64_t callArgs[2] = {base, kImagePoolTag};
    uint64_t ignored = 0;
    bool invoked = false;
    std::string callErr;
    if (!helper.CallKernelFunction(freeFn, callArgs, 2, &ignored, &invoked, &callErr)) {
        return Fail(err, "failed to free the kernel allocation at " + Hex(base) +
                             (invoked ? " (free outcome unknown)" : "") + ": " + callErr +
                             " (leaked until reboot)");
    }
    return true;
}

// Outcome of calling one of the void function-table routines through the
// primitive (see map_driver.hpp "Call/result policy"): no return register
// is interpreted - a completed call is a known outcome, anything else is
// judged by the primitive's *invoked flag alone.
enum class FnTableCall { kCompleted, kNotInvoked, kUnknown };

// Register the image's exception/function table:
// nt!RtlInsertInvertedFunctionTable(ImageBase, SizeOfImage) at
// nt.base + insertRva. The routine discovers .pdata from the mapped PE
// itself - the mapper never touches any kernel table directly. On failure
// *err carries the call error; the caller appends the lifecycle context.
FnTableCall RegisterFunctionTable(KernelPrimitive& helper, uint64_t insertFn,
                                  uint64_t base, uint32_t sizeOfImage,
                                  std::string* err)
{
    uint64_t callArgs[2] = {base, sizeOfImage};
    uint64_t ignored = 0;
    bool invoked = false;
    std::string callErr;
    if (helper.CallKernelFunction(insertFn, callArgs, 2, &ignored, &invoked, &callErr)) {
        return FnTableCall::kCompleted;
    }
    if (err) {
        *err = "function-table registration failed: " + callErr;
    }
    return invoked ? FnTableCall::kUnknown : FnTableCall::kNotInvoked;
}

// Remove a registered function table:
// nt!RtlRemoveInvertedFunctionTable(ImageBase) at nt.base + removeRva. On
// failure *err says precisely whether the table is still registered (not
// invoked) or of unknown state (invoked, outcome unknown).
FnTableCall RemoveFunctionTable(KernelPrimitive& helper, uint64_t removeFn,
                                uint64_t base, std::string* err)
{
    uint64_t callArgs[1] = {base};
    uint64_t ignored = 0;
    bool invoked = false;
    std::string callErr;
    if (helper.CallKernelFunction(removeFn, callArgs, 1, &ignored, &invoked, &callErr)) {
        return FnTableCall::kCompleted;
    }
    if (err) {
        *err = std::string(invoked
                               ? "function-table removal outcome unknown: the table MAY "
                                 "still be registered"
                               : "function-table removal never ran: the table is STILL "
                                 "registered") +
               " (" + callErr + ")";
    }
    return invoked ? FnTableCall::kUnknown : FnTableCall::kNotInvoked;
}

// Roll the registered function table back after an entry failure, then
// free the image ONLY when the removal completed with a known outcome
// (a residual table must never point into freed pages). Appends the
// outcome to *err, which already carries the entry failure. Always
// returns false - every caller is on a failure path.
bool RollbackRegisteredTable(KernelPrimitive& helper, uint64_t removeFn,
                             uint64_t freeFn, uint64_t base, MapResult* result,
                             std::string* err)
{
    std::string removeErr;
    FnTableCall rc = RemoveFunctionTable(helper, removeFn, base, &removeErr);
    if (rc == FnTableCall::kCompleted) {
        result->fnTableState = FunctionTableState::kRemoved;
        std::string freeErr;
        if (!FreeImage(helper, freeFn, base, &freeErr)) {
            *err += "; function table removed; " + freeErr;
            return false;
        }
        *err += "; function table removed; allocation freed";
        return false;
    }
    result->fnTableState = rc == FnTableCall::kNotInvoked
                               ? FunctionTableState::kRemoveFailed
                               : FunctionTableState::kRemoveUnknown;
    *err += "; " + removeErr + "; the image is left resident at " + Hex(base) +
            " until reboot and is NOT freed";
    return false;
}

} // namespace

const char* FunctionTableStateName(FunctionTableState state)
{
    switch (state) {
    case FunctionTableState::kRegistered:
        return "registered";
    case FunctionTableState::kRegisterUnknown:
        return "register-unknown";
    case FunctionTableState::kRemoved:
        return "removed";
    case FunctionTableState::kRemoveFailed:
        return "remove-failed";
    case FunctionTableState::kRemoveUnknown:
        return "remove-unknown";
    default:
        return "not-registered";
    }
}

bool FunctionTableStateResidual(FunctionTableState state)
{
    return state == FunctionTableState::kRegisterUnknown ||
           state == FunctionTableState::kRemoveFailed ||
           state == FunctionTableState::kRemoveUnknown;
}

bool MapDriver(KernelPrimitive& helper, const uint8_t* file, size_t fileSize,
               const NtFunctionTableRvas& fnTable, MapResult* result,
               std::string* err)
{
    if (!result) {
        return Fail(err, "bad argument");
    }
    // The image's exception table MUST be registrable: mapping without
    // registration is exactly the crash KB 0bbfa8c40bf8 failure mode. The
    // RVAs come from the PDB matching the nt image (nt_symbols.hpp) -
    // never hardcoded here; the caller resolves them and confirms the
    // running kernel matches their image identity first.
    if (fnTable.insertRva == 0 || fnTable.removeRva == 0) {
        return Fail(err, "function-table symbol RVAs not resolved (insert/remove): "
                         "refusing to map an image whose exception table cannot be "
                         "registered");
    }
    PePeek peek{};
    if (!PeekImage(file, fileSize, &peek, err)) {
        return false;
    }

    KernelModule nt{};
    if (!FindKernelModule("ntoskrnl.exe", &nt, err)) {
        return false;
    }
    helper.SetNtBase(nt.base);
    if (fnTable.insertRva >= nt.size || fnTable.removeRva >= nt.size) {
        return Fail(err, "function-table symbol RVA outside the ntoskrnl image");
    }

    uint64_t allocFn = 0, freeFn = 0;
    if (!helper.GetKernelModuleExport(nt.base, "ExAllocatePoolWithTag", &allocFn, err) ||
        !helper.GetKernelModuleExport(nt.base, "ExFreePoolWithTag", &freeFn, err)) {
        return false;
    }

    // 1) kernel allocation for the whole staged image. NonPagedPool is
    // executable when HVCI is off (the mapper refuses to run otherwise).
    uint64_t base = 0;
    {
        uint64_t callArgs[3] = {kNonPagedPool, peek.sizeOfImage, kImagePoolTag};
        bool invoked = false;
        if (!helper.CallKernelFunction(allocFn, callArgs, 3, &base, &invoked, err)) {
            return false;
        }
    }
    if (base == 0) {
        return Fail(err, "kernel allocation failed (ExAllocatePoolWithTag returned 0)");
    }

    // 2) stage: parse, relocate, resolve imports, fix the security cookie.
    // Imports resolve strictly - an unknown module or export is a failure,
    // never a silent ntoskrnl fallback. Staging refuses a malformed or
    // missing exception table before anything reaches the kernel.
    StagedImage staged;
    auto resolveExport = [&](const char* mod, const char* fn, uint64_t* outAddr,
                             std::string* e) -> bool {
        KernelModule km;
        if (!FindKernelModule(mod, &km, e)) {
            return false;
        }
        return helper.GetKernelModuleExport(km.base, fn, outAddr, e);
    };
    if (!StageImage(file, fileSize, base, resolveExport, &staged, err)) {
        std::string freeErr;
        if (!FreeImage(helper, freeFn, base, &freeErr)) {
            *err += "; " + freeErr;
        }
        return false;
    }
    result->fnTableRva = staged.exceptionRva;
    result->fnTableSize = staged.exceptionSize;
    result->fnTableEntries = staged.exceptionEntries;

    // 3) write the staged image.
    for (size_t off = 0; off < staged.bytes.size(); off += kWriteChunk) {
        size_t n = (std::min)(kWriteChunk, staged.bytes.size() - off);
        if (!helper.WriteKernel(base + off, staged.bytes.data() + off, n, err)) {
            std::string freeErr;
            if (!FreeImage(helper, freeFn, base, &freeErr)) {
                *err += "; " + freeErr;
            }
            return false;
        }
    }
    result->kernelBase = base;
    result->entryVa = base + staged.entryRva;

    // 4) register the image's exception/function table BEFORE the entry
    // runs - exceptions and stack walks through the image must work from
    // the first instruction of the entry (crash KB 0bbfa8c40bf8). Exactly
    // (ImageBase, SizeOfImage); the routine finds .pdata in the mapped PE
    // itself.
    {
        std::string callErr;
        FnTableCall rc = RegisterFunctionTable(helper, nt.base + fnTable.insertRva,
                                               base, staged.sizeOfImage, &callErr);
        if (rc == FnTableCall::kCompleted) {
            result->fnTableState = FunctionTableState::kRegistered;
        } else if (rc == FnTableCall::kUnknown) {
            // MAY be registered: a table may already point into the image,
            // so the pages are NEVER freed.
            result->fnTableState = FunctionTableState::kRegisterUnknown;
            return Fail(err, callErr +
                                 "; FUNCTION-TABLE REGISTRATION OUTCOME UNKNOWN - a "
                                 "registered table may reference the image at " +
                                 Hex(base) +
                                 "; the image is left resident until reboot and must "
                                 "never be freed");
        } else {
            // Guaranteed never invoked: nothing is registered, the image
            // is unreferenced - the ordinary pre-entry free applies.
            result->fnTableState = FunctionTableState::kNotRegistered;
            std::string freeErr;
            if (!FreeImage(helper, freeFn, base, &freeErr)) {
                *err += "; " + freeErr;
            }
            return false;
        }
    }

    // 5) call the entry point as DriverEntry(NULL, NULL).
    {
        uint64_t callArgs[2] = {0, 0};
        uint64_t raw = 0;
        bool invoked = false;
        if (!helper.CallKernelFunction(result->entryVa, callArgs, 2, &raw, &invoked, err)) {
            result->entered = invoked;
            if (invoked) {
                // The entry MAY have run (call exception / restore
                // failure): the image may be live and partially
                // initialized. NEVER free it - freeing live driver code
                // is a bugcheck, a leak until reboot is not. The
                // registered table stays registered and points at the
                // resident image. Say so, loudly.
                *err += "; ENTRY INVOCATION OUTCOME UNKNOWN - the image and its "
                        "registered function table are left resident at " +
                        Hex(base) + " until reboot (do not assume the map failed "
                                    "harmlessly)";
                return false;
            }
            // Guaranteed never invoked: the allocation is unreferenced,
            // but its function table is registered and must be removed
            // before the pages can be freed.
            return RollbackRegisteredTable(helper, nt.base + fnTable.removeRva,
                                           freeFn, base, result, err);
        }
        result->entered = true;
        result->entryStatus = (int64_t)(int32_t)(uint32_t)raw;
    }

    if (result->entryStatus < 0) {
        // The entry ran and reported a known failure. The image's entry
        // contract is to fully unwind before returning failure (driver/
        // src/DriverEntry.c: "a half-initialized driver must never look
        // like STATUS_SUCCESS"), so the pages are unreferenced once the
        // function table is off them. A successful image is never freed;
        // a failed one is never left resident while its table is gone.
        *err = "entry returned failure NTSTATUS " +
               Hex((uint64_t)(uint32_t)result->entryStatus);
        return RollbackRegisteredTable(helper, nt.base + fnTable.removeRva,
                                       freeFn, base, result, err);
    }

    // Success: the image and its registered function table are resident
    // until reboot. Nothing is freed, nothing is unregistered.
    return true;
}

} // namespace prymap
