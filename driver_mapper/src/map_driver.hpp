#pragma once

// The mapping pipeline: kernel allocation, PE staging, kernel write,
// function-table registration, entry invocation and the cleanup policy
// around them.

#include <cstdint>
#include <string>

#include "helper.hpp"
#include "nt_symbols.hpp"

namespace prymap {

// "pryM" pool tag for the image allocation (visible in pool dumps). The
// same tag is passed to ExAllocatePoolWithTag and ExFreePoolWithTag.
constexpr uint64_t kImagePoolTag = 0x4D797270;

// Registration state of the mapped image's exception/function table
// (IMAGE_DIRECTORY_ENTRY_EXCEPTION). Tracked INDEPENDENTLY of the entry
// outcome: the two lifecycles roll back separately. The states marked
// "resident" below are terminal for the map attempt - the image pages are
// never freed from that point on, because a registered (or
// possibly-registered) function table points into them.
enum class FunctionTableState {
    kNotRegistered,   // guaranteed unregistered (insert not attempted / not invoked)
    kRegistered,      // inserted; stays registered for the resident image
    kRegisterUnknown, // insert outcome unknown: MAY be registered -> resident
    kRemoved,         // was registered, then removed (known outcome)
    kRemoveFailed,    // removal guaranteed not run: STILL registered -> resident
    kRemoveUnknown,   // removal outcome unknown: MAY be registered -> resident
};

// Console/log label for a registration state ("not-registered",
// "registered", "register-unknown", "removed", "remove-failed",
// "remove-unknown"). A label reports the registration outcome ONLY -
// there is no RtlLookupFunctionEntry post-verification behind it.
const char* FunctionTableStateName(FunctionTableState state);

// True for the residual states (register-unknown / remove-failed /
// remove-unknown): the table MAY still point into the image, so the
// image/table may remain resident until reboot and reporting must say so
// clearly.
bool FunctionTableStateResidual(FunctionTableState state);

struct MapResult {
    uint64_t kernelBase = 0;
    uint64_t entryVa = 0;
    int64_t entryStatus = 0;  // NTSTATUS returned by the image entry
    bool entered = false;     // the entry was invoked (outcome known or not)

    // Function-table metadata for main's later reporting (map result /
    // --log): the registration outcome plus the .pdata geometry the
    // registration covered. RVAs are mapped-image-relative.
    FunctionTableState fnTableState = FunctionTableState::kNotRegistered;
    uint32_t fnTableRva = 0;
    uint32_t fnTableSize = 0;
    uint32_t fnTableEntries = 0;
};

// Map the PE image through the primitive and call its entry point as
// (NULL, NULL) - the driver's mapped-entry contract (see driver
// DriverEntry.c PryEntry).
//
// fnTable carries the RVAs of ntoskrnl's internal
// RtlInsertInvertedFunctionTable / RtlRemoveInvertedFunctionTable
// (NtFunctionTableRvas, resolved from the PDB matching the nt image -
// nt_symbols.hpp). They are never hardcoded here: the caller resolves
// them and is responsible for confirming the running kernel matches the
// identity the RVAs came from. MapDriver refuses zero/out-of-image RVAs
// rather than map an image whose exception table cannot be registered
// (crash KB 0bbfa8c40bf8).
//
// Call/result policy (deliberately conservative): both routines are
// VOID - no return register is interpreted, and there is no
// RtlLookupFunctionEntry post-verification. A COMPLETED call is a known
// outcome (registered / removed); any other outcome is judged solely by
// KernelPrimitive's *invoked flag.
//
// Cleanup contract (depends on KernelPrimitive's invocation contract),
// tracked as two independent axes - the function table and the image:
//  * a malformed or missing exception table is refused by PE staging,
//    before any kernel allocation exists;
//  * failure BEFORE the function-table insert frees the kernel
//    allocation (free failures are appended to *err, never swallowed);
//  * an insert that failed GUARANTEED NOT INVOKED registers nothing:
//    the ordinary pre-entry free applies;
//  * an insert of UNKNOWN outcome NEVER frees - a registered table may
//    point into the image (crash KB 0bbfa8c40bf8), so the image stays
//    resident and the error says so loudly;
//  * a successful insert followed by an entry failure GUARANTEED NOT
//    INVOKED removes the table, then frees - but only when the removal
//    itself completed (known outcome);
//  * an entry that RAN and returned a failure NTSTATUS also removes the
//    table and frees - pry_driver.sys's entry fully unwinds before
//    returning failure (documented in DriverEntry.c), so the pages are
//    unreferenced then;
//  * a removal failure or UNKNOWN outcome NEVER frees: the residual
//    table would point into freed pages, so both table state and image
//    are reported and left resident;
//  * an entry call that FAILED WITH *invoked == TRUE (exception, restore
//    failure) is an UNKNOWN outcome: the image may be live, so it is
//    NEVER freed and the registered table stays - the error says so
//    loudly; freeing live driver code is a bugcheck, leaking until
//    reboot is merely untidy;
//  * a successfully entered image is NEVER freed and its table stays
//    registered: resident until reboot (there is no self-free path, by
//    design).
bool MapDriver(KernelPrimitive& helper, const uint8_t* file, size_t fileSize,
               const NtFunctionTableRvas& fnTable, MapResult* result,
               std::string* err);

} // namespace prymap
