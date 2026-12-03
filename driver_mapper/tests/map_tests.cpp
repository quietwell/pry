// Unit tests for driver_mapper's mapping pipeline cleanup policy
// (map_driver.cpp) and helper identity checks (helper.cpp), driven through
// a fake kernel primitive. No helper driver, no kernel access, no target.
//
// The policy under test (the kdmapper reference mishandled all of it):
//   * ExFreePoolWithTag is called with the SAME tag as the allocation;
//   * free failures are appended to the error, never swallowed;
//   * the image's exception table is registered (RtlInsertInverted-
//     FunctionTable(ImageBase, SizeOfImage)) after the image is written
//     and BEFORE the entry runs - and refused outright when malformed;
//   * an insert that failed WITHOUT being invoked frees the image; an
//     insert of UNKNOWN outcome NEVER frees or enters (a registered table
//     may point into the image - crash KB 0bbfa8c40bf8);
//   * an entry failure (guaranteed-not-invoked, or a known failure
//     NTSTATUS) removes the function table first and frees ONLY when the
//     removal completed; a removal failure/unknown outcome NEVER frees
//     (a residual table must never point at freed pages);
//   * an entry call that failed AFTER being invoked (outcome unknown)
//     NEVER frees and keeps the table registered - live driver code must
//     not be freed;
//   * a successful image is never freed and its table stays registered.
//
// The forwarder section (bottom) drives forwarder.cpp over a fake kernel:
// named forwarders are followed strictly to their exact target, and every
// refusal rule (ordinal/malformed strings, missing targets, cycles,
// depth) fails loudly with the forwarding path.

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "forwarder.hpp"
#include "helper.hpp"
#include "map_driver.hpp"
#include "pe_builder.hpp"

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(bool cond, const char* test, const char* what)
{
    g_checks++;
    if (!cond) {
        g_failures++;
        printf("FAIL %s: %s\n", test, what);
    }
}

constexpr uint64_t kAllocFn = 0x1000;
constexpr uint64_t kFreeFn = 0x2000;
constexpr uint64_t kPoolBase = 0xFFFFF80012345000ull;
// PDB-resolved function-table RVAs MapDriver receives (nt_symbols.hpp) -
// never hardcoded by the mapper. The fake records the nt base it is given,
// so tests identify the insert/remove calls exactly as MapDriver computes
// them: nt.base + rva.
constexpr uint64_t kInsertRva = 0x1111;
constexpr uint64_t kRemoveRva = 0x2222;
constexpr uint64_t kEntryVa = kPoolBase + 0x1000; // staged entry at RVA 0x1000
constexpr uint32_t kImageSize = 0x4000;           // BuildBasicPe SizeOfImage

prymap::NtFunctionTableRvas FnRvas()
{
    return {kInsertRva, kRemoveRva};
}

struct FakePrimitive : prymap::KernelPrimitive {
    struct Call {
        uint64_t fn = 0;
        std::vector<uint64_t> args;
        size_t writesBefore = 0; // WriteKernel calls completed before this call
    };
    std::vector<Call> calls;
    std::function<bool(Call&, uint64_t*, bool*, std::string*)> onCall;
    std::function<bool(std::string*)> onWrite;
    uint64_t ntBase = 0; // captured via SetNtBase (the real local nt base)
    size_t writes = 0;

    void SetNtBase(uint64_t base) override { ntBase = base; }
    bool WriteKernel(uint64_t, const void*, size_t, std::string* err) override
    {
        writes++;
        return onWrite ? onWrite(err) : true;
    }
    bool GetKernelModuleExport(uint64_t, const char* funcName, uint64_t* out,
                               std::string*) override
    {
        if (!strcmp(funcName, "ExAllocatePoolWithTag")) {
            *out = kAllocFn;
        } else if (!strcmp(funcName, "ExFreePoolWithTag")) {
            *out = kFreeFn;
        } else {
            *out = 0x3000; // any import resolves to a fixed address
        }
        return true;
    }
    bool CallKernelFunction(uint64_t fn, const uint64_t* args, int argc, uint64_t* ret,
                            bool* invoked, std::string* err) override
    {
        Call c;
        c.fn = fn;
        c.args.assign(args, args + argc);
        c.writesBefore = writes;
        calls.push_back(c);
        if (invoked) {
            *invoked = false;
        }
        return onCall ? onCall(calls.back(), ret, invoked, err) : true;
    }

    uint64_t InsertFn() const { return ntBase + kInsertRva; }
    uint64_t RemoveFn() const { return ntBase + kRemoveRva; }

    int CountCalls(uint64_t fn) const
    {
        int n = 0;
        for (auto& c : calls) {
            if (c.fn == fn) {
                n++;
            }
        }
        return n;
    }
    const Call* LastCall(uint64_t fn) const
    {
        for (auto i = calls.size(); i-- > 0;) {
            if (calls[i].fn == fn) {
                return &calls[i];
            }
        }
        return nullptr;
    }
    int IndexOfCall(uint64_t fn) const
    {
        for (size_t i = 0; i < calls.size(); i++) {
            if (calls[i].fn == fn) {
                return (int)i;
            }
        }
        return -1;
    }
};

// Default scripting: alloc hands out kPoolBase, the function-table
// routines and the entry succeed, everything completes.
void ScriptDefault(FakePrimitive& f)
{
    f.onCall = [&f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked, std::string*) {
        if (invoked) {
            *invoked = true;
        }
        if (c.fn == kAllocFn) {
            *ret = kPoolBase;
        } else if (c.fn == kFreeFn || c.fn == f.InsertFn() || c.fn == f.RemoveFn()) {
            *ret = 0;
        } else {
            *ret = 0; // entry: NTSTATUS STATUS_SUCCESS
        }
        return true;
    };
}

bool Map(const std::vector<uint8_t>& pe, FakePrimitive& f, prymap::MapResult* r,
         std::string* err)
{
    *r = prymap::MapResult{};
    err->clear();
    return prymap::MapDriver(f, pe.data(), pe.size(), FnRvas(), r, err);
}

// ---- tests ------------------------------------------------------------

void TestFreeUsesTheAllocationTag()
{
    const char* T = "FreeUsesTheAllocationTag";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    ScriptDefault(f);
    // entry fails with a known NTSTATUS -> table removed, image freed
    f.onCall = [&f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked, std::string*) {
        if (invoked) {
            *invoked = true;
        }
        if (c.fn == kAllocFn) {
            *ret = kPoolBase;
            return true;
        }
        if (c.fn == kFreeFn || c.fn == f.InsertFn() || c.fn == f.RemoveFn()) {
            return true;
        }
        *ret = 0xC0000001ull; // STATUS_UNSUCCESSFUL in eax
        return true;
    };
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(!ok, T, "map fails on entry failure");
    Check(err.find("NTSTATUS") != std::string::npos, T, err.c_str());
    Check(err.find("allocation freed") != std::string::npos, T, err.c_str());
    Check(err.find("function table removed") != std::string::npos, T,
          "table removed before the free");
    // ExFreePoolWithTag(PVOID, ULONG Tag): two args - the tag must match
    // the one used at allocation (defect: it used to be called with one).
    const FakePrimitive::Call* free1 = f.LastCall(kFreeFn);
    Check(free1 != nullptr, T, "free was called");
    if (free1) {
        Check(free1->args.size() == 2, T, "free called with (base, tag)");
        Check(free1->args[0] == kPoolBase, T, "free base arg");
        Check(free1->args[1] == prymap::kImagePoolTag, T, "free tag arg");
    }
    // the allocation itself also used the tag
    const FakePrimitive::Call* alloc = f.LastCall(kAllocFn);
    Check(alloc && alloc->args.size() == 3 && alloc->args[2] == prymap::kImagePoolTag,
          T, "alloc tag arg");
    // the rollback removed the table first: (ImageBase) exactly once
    const FakePrimitive::Call* rm = f.LastCall(f.RemoveFn());
    Check(rm != nullptr && f.CountCalls(f.RemoveFn()) == 1, T, "remove called once");
    if (rm) {
        Check(rm->args.size() == 1 && rm->args[0] == kPoolBase, T,
              "remove called with (base)");
    }
    Check(f.IndexOfCall(f.RemoveFn()) < f.IndexOfCall(kFreeFn), T,
          "remove precedes free");
    Check(r.fnTableState == prymap::FunctionTableState::kRemoved, T, "state kRemoved");
}

void TestEntryNotInvokedFrees()
{
    const char* T = "EntryNotInvokedFrees";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    f.onCall = [&f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked, std::string* err) {
        if (c.fn == kAllocFn) {
            if (invoked) {
                *invoked = true;
            }
            *ret = kPoolBase;
            return true;
        }
        if (c.fn == f.InsertFn()) {
            if (invoked) {
                *invoked = true;
            }
            return true;
        }
        if (c.fn == kFreeFn) {
            if (invoked) {
                *invoked = true;
            }
            return true;
        }
        if (c.fn == f.RemoveFn()) {
            if (invoked) {
                *invoked = true;
            }
            return true;
        }
        // entry: thunk install failed - guaranteed never invoked
        if (invoked) {
            *invoked = false;
        }
        if (err) {
            *err = "thunk install failed";
        }
        return false;
    };
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(!ok, T, "map fails");
    Check(!r.entered, T, "result->entered false");
    Check(err.find("OUTCOME UNKNOWN") == std::string::npos, T, "no unknown-outcome warning");
    // the table WAS registered (insert completed), so it must come off
    // before the pages can go back to the pool
    Check(f.CountCalls(f.RemoveFn()) == 1, T, "function table removed first");
    Check(f.IndexOfCall(f.RemoveFn()) < f.IndexOfCall(kFreeFn), T,
          "remove precedes free");
    Check(f.CountCalls(kFreeFn) == 1, T, "image freed (never invoked)");
    Check(err.find("function table removed") != std::string::npos, T, err.c_str());
    Check(err.find("allocation freed") != std::string::npos, T, err.c_str());
    Check(r.fnTableState == prymap::FunctionTableState::kRemoved, T, "state kRemoved");
}

void TestEntryInvokedUnknownNeverFrees()
{
    const char* T = "EntryInvokedUnknownNeverFrees";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    f.onCall = [T, &f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked, std::string* err) {
        if (c.fn == kAllocFn) {
            if (invoked) {
                *invoked = true;
            }
            *ret = kPoolBase;
            return true;
        }
        if (c.fn == f.InsertFn()) {
            if (invoked) {
                *invoked = true;
            }
            return true;
        }
        if (c.fn == kFreeFn) {
            Check(false, T, "free must NEVER be called here");
            return true;
        }
        if (c.fn == f.RemoveFn()) {
            Check(false, T, "remove must NEVER be called here (image may be live)");
            return true;
        }
        // entry: the syscall raised mid-call - invoked, outcome unknown
        if (invoked) {
            *invoked = true;
        }
        if (err) {
            *err = "hooked call raised exception 0x5";
        }
        return false;
    };
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(!ok, T, "map fails");
    Check(r.entered, T, "result->entered true (invocation happened)");
    Check(err.find("OUTCOME UNKNOWN") != std::string::npos, T, err.c_str());
    Check(err.find("resident") != std::string::npos, T, err.c_str());
    Check(f.CountCalls(kFreeFn) == 0, T, "image NOT freed (may be live)");
    // entry outcome unknown: the table stays registered over the resident
    // image - it must never be rolled back under a possibly-live driver
    Check(f.CountCalls(f.RemoveFn()) == 0, T, "table NOT removed (stays registered)");
    Check(r.fnTableState == prymap::FunctionTableState::kRegistered, T,
          "state kRegistered (deliberately kept)");
}

void TestFreeFailuresAreAppended()
{
    const char* T = "FreeFailuresAreAppended";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    f.onCall = [](FakePrimitive::Call& c, uint64_t* ret, bool* invoked, std::string* err) {
        if (invoked) {
            *invoked = true;
        }
        if (c.fn == kAllocFn) {
            *ret = kPoolBase;
            return true;
        }
        if (c.fn == kFreeFn) {
            if (err) {
                *err = "pool is lava";
            }
            return false;
        }
        return true;
    };
    // write fails first -> free runs and also fails -> both must surface
    f.onWrite = [](std::string* err) {
        if (err) {
            *err = "disk on fire";
        }
        return false;
    };
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(!ok, T, "map fails on write failure");
    Check(err.find("disk on fire") != std::string::npos, T, err.c_str());
    Check(err.find("pool is lava") != std::string::npos, T,
          "free failure appended, not swallowed");
    Check(err.find("leaked until reboot") != std::string::npos, T, err.c_str());
    Check(f.CountCalls(kFreeFn) == 1, T, "free attempted once");
    // the write failed before registration: no table work happened
    Check(f.CountCalls(f.InsertFn()) == 0, T, "insert never reached");
    Check(r.fnTableState == prymap::FunctionTableState::kNotRegistered, T,
          "state kNotRegistered");
}

void TestSuccessNeverFrees()
{
    const char* T = "SuccessNeverFrees";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    ScriptDefault(f);
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(ok, T, err.empty() ? "map succeeds" : err.c_str());
    Check(r.entered && r.entryStatus == 0, T, "entered with STATUS_SUCCESS");
    Check(r.kernelBase == kPoolBase, T, "kernel base reported");
    Check(f.CountCalls(kFreeFn) == 0, T, "successful image never freed");
    // success leaves BOTH the image and its function table resident
    Check(f.CountCalls(f.RemoveFn()) == 0, T, "table never removed on success");
    Check(r.fnTableState == prymap::FunctionTableState::kRegistered, T,
          "state kRegistered");
    // registration metadata is reported for main's later logging
    Check(r.fnTableRva == prymap_test::kPdataRva, T, "fnTableRva reported");
    Check(r.fnTableSize == prymap_test::kPdataSize, T, "fnTableSize reported");
    Check(r.fnTableEntries == prymap_test::kPdataEntries, T, "fnTableEntries reported");
}

// ---- exception/function table registration (map_driver.cpp) ----------
//
// The rules under test: the image's .pdata is registered with the kernel
// AFTER the write and BEFORE the entry (exactly (ImageBase,
// SizeOfImage)), every rollback frees the image only when the table is
// provably off it, and anything unknown leaves both resident (crash KB
// 0bbfa8c40bf8 is what a freed/never-registered table costs).

void TestPdataMissingOrMalformedRefused()
{
    const char* T = "PdataMissingOrMalformedRefused";
    {
        auto pe = prymap_test::BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {0, 0};
        FakePrimitive f;
        ScriptDefault(f);
        prymap::MapResult r;
        std::string err;
        bool ok = Map(pe, f, &r, &err);
        Check(!ok, T, "missing .pdata refused");
        Check(err.find("pdata") != std::string::npos, T, err.c_str());
        Check(f.calls.empty(), T, "refused before ANY kernel call (no alloc)");
    }
    {
        // size not a whole RUNTIME_FUNCTION count
        auto pe = prymap_test::BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {
            prymap_test::kPdataRva, prymap_test::kPdataSize + 4};
        FakePrimitive f;
        ScriptDefault(f);
        prymap::MapResult r;
        std::string err;
        bool ok = Map(pe, f, &r, &err);
        Check(!ok, T, "partial-record .pdata refused");
        Check(err.find("RUNTIME_FUNCTION") != std::string::npos, T, err.c_str());
        Check(f.calls.empty(), T, "refused before ANY kernel call (no alloc)");
    }
    {
        // in-file but past SizeOfImage
        auto pe = prymap_test::BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {0x3FF8, 24};
        FakePrimitive f;
        ScriptDefault(f);
        prymap::MapResult r;
        std::string err;
        bool ok = Map(pe, f, &r, &err);
        Check(!ok, T, "out-of-image .pdata refused");
        Check(err.find("bounds") != std::string::npos, T, err.c_str());
        Check(f.calls.empty(), T, "refused before ANY kernel call (no alloc)");
    }
}

void TestZeroRvasRefused()
{
    const char* T = "ZeroRvasRefused";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    ScriptDefault(f);
    prymap::MapResult r;
    std::string err;
    // MapDriver refuses zero RVAs outright (defense in depth: main.cpp
    // resolves the real RVAs and proves the running kernel identity
    // first) - never map an image whose exception table cannot be
    // registered.
    bool ok = prymap::MapDriver(f, pe.data(), pe.size(), prymap::NtFunctionTableRvas{},
                                &r, &err);
    Check(!ok, T, "zero RVAs refused");
    Check(err.find("RVAs not resolved") != std::string::npos, T, err.c_str());
    Check(f.calls.empty(), T, "refused before ANY kernel call");
}

void TestInsertBetweenWriteAndEntry()
{
    const char* T = "InsertBetweenWriteAndEntry";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    ScriptDefault(f);
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(ok, T, err.empty() ? "map succeeds" : err.c_str());
    // exactly (mappedImageBase, SizeOfImage) at nt.base + insertRva
    const FakePrimitive::Call* ins = f.LastCall(f.InsertFn());
    Check(ins != nullptr, T, "insert called");
    if (ins) {
        Check(ins->args.size() == 2, T, "insert called with (ImageBase, SizeOfImage)");
        Check(ins->args[0] == kPoolBase, T, "insert ImageBase arg");
        Check(ins->args[1] == kImageSize, T, "insert SizeOfImage arg");
        Check(ins->writesBefore == f.writes && f.writes > 0, T,
              "insert runs AFTER the full image write");
        Check(f.IndexOfCall(f.InsertFn()) < f.IndexOfCall(kEntryVa), T,
              "insert runs BEFORE the entry call");
    }
    // on success nothing rolls back
    Check(f.CountCalls(f.RemoveFn()) == 0, T, "no rollback on success");
}

void TestInsertNotInvokedFrees()
{
    const char* T = "InsertNotInvokedFrees";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    f.onCall = [&f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked, std::string* err) {
        if (c.fn == kAllocFn) {
            if (invoked) {
                *invoked = true;
            }
            *ret = kPoolBase;
            return true;
        }
        if (c.fn == f.InsertFn()) {
            // thunk install failed - the target is guaranteed never invoked
            if (invoked) {
                *invoked = false;
            }
            if (err) {
                *err = "thunk install failed";
            }
            return false;
        }
        return true;
    };
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(!ok, T, "map fails");
    Check(f.CountCalls(kEntryVa) == 0, T, "entry NEVER called");
    Check(f.CountCalls(f.RemoveFn()) == 0, T, "nothing to remove (never registered)");
    Check(f.CountCalls(kFreeFn) == 1, T, "image freed (normal pre-entry free)");
    Check(err.find("OUTCOME UNKNOWN") == std::string::npos, T, "no unknown-outcome warning");
    Check(r.fnTableState == prymap::FunctionTableState::kNotRegistered, T,
          "state kNotRegistered");
}

void TestInsertUnknownNeverFreesOrEnters()
{
    const char* T = "InsertUnknownNeverFreesOrEnters";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    f.onCall = [T, &f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked,
                       std::string* err) {
        if (c.fn == kAllocFn) {
            if (invoked) {
                *invoked = true;
            }
            *ret = kPoolBase;
            return true;
        }
        if (c.fn == f.InsertFn()) {
            // raised mid-call - the registration MAY have happened
            if (invoked) {
                *invoked = true;
            }
            if (err) {
                *err = "hooked call raised exception 0x5";
            }
            return false;
        }
        Check(false, T, "neither entry nor free may run after an unknown insert");
        return true;
    };
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(!ok, T, "map fails");
    Check(f.CountCalls(kEntryVa) == 0, T, "entry NEVER called");
    Check(f.CountCalls(kFreeFn) == 0, T, "image NEVER freed (table may reference it)");
    Check(f.CountCalls(f.RemoveFn()) == 0, T, "remove NEVER called (state unknown)");
    Check(err.find("REGISTRATION OUTCOME UNKNOWN") != std::string::npos, T, err.c_str());
    Check(err.find("resident") != std::string::npos, T, err.c_str());
    Check(err.find("never be freed") != std::string::npos, T, err.c_str());
    Check(r.fnTableState == prymap::FunctionTableState::kRegisterUnknown, T,
          "state kRegisterUnknown");
}

void TestKnownEntryFailureRemovesThenFrees()
{
    const char* T = "KnownEntryFailureRemovesThenFrees";
    auto pe = prymap_test::BuildBasicPe();
    FakePrimitive f;
    ScriptDefault(f);
    f.onCall = [&f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked,
                    std::string*) {
        if (invoked) {
            *invoked = true;
        }
        if (c.fn == kAllocFn) {
            *ret = kPoolBase;
            return true;
        }
        if (c.fn == kEntryVa) {
            *ret = 0xC0000001ull; // known failure NTSTATUS
            return true;
        }
        return true; // insert/remove/free complete
    };
    prymap::MapResult r;
    std::string err;
    bool ok = Map(pe, f, &r, &err);
    Check(!ok, T, "map fails on entry failure");
    Check(err.find("NTSTATUS") != std::string::npos, T, err.c_str());
    Check(f.CountCalls(f.RemoveFn()) == 1, T, "table removed");
    Check(f.CountCalls(kFreeFn) == 1, T, "image freed after the removal");
    Check(f.IndexOfCall(f.RemoveFn()) < f.IndexOfCall(kFreeFn), T,
          "remove precedes free");
    const FakePrimitive::Call* rm = f.LastCall(f.RemoveFn());
    if (rm) {
        Check(rm->args.size() == 1 && rm->args[0] == kPoolBase, T,
              "remove called with (ImageBase)");
    }
    Check(err.find("function table removed") != std::string::npos, T, err.c_str());
    Check(err.find("allocation freed") != std::string::npos, T, err.c_str());
    Check(r.fnTableState == prymap::FunctionTableState::kRemoved, T, "state kRemoved");
}

void TestRemoveFailurePreventsFree()
{
    auto pe = prymap_test::BuildBasicPe();
    // (a) removal guaranteed not run: the table is STILL registered
    {
        const char* T = "RemoveNotInvokedPreventsFree";
        FakePrimitive f;
        f.onCall = [&f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked,
                        std::string* err) {
            if (c.fn == kAllocFn) {
                if (invoked) {
                    *invoked = true;
                }
                *ret = kPoolBase;
                return true;
            }
            if (c.fn == f.RemoveFn()) {
                if (invoked) {
                    *invoked = false;
                }
                if (err) {
                    *err = "device gone";
                }
                return false;
            }
            if (c.fn == kEntryVa) {
                if (invoked) {
                    *invoked = true;
                }
                *ret = 0xC0000001ull; // known failure: demands a removal
                return true;
            }
            if (invoked) {
                *invoked = true;
            }
            return true;
        };
        prymap::MapResult r;
        std::string err;
        bool ok = Map(pe, f, &r, &err);
        Check(!ok, T, "map fails");
        Check(f.CountCalls(kFreeFn) == 0, T, "image NEVER freed under a residual table");
        Check(err.find("STILL registered") != std::string::npos, T, err.c_str());
        Check(err.find("resident") != std::string::npos, T, err.c_str());
        Check(err.find("NOT freed") != std::string::npos, T, err.c_str());
        Check(r.fnTableState == prymap::FunctionTableState::kRemoveFailed, T,
              "state kRemoveFailed");
    }
    // (b) removal outcome unknown: the table MAY still be registered
    {
        const char* T = "RemoveUnknownPreventsFree";
        FakePrimitive f;
        f.onCall = [&f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked,
                        std::string* err) {
            if (c.fn == kAllocFn) {
                if (invoked) {
                    *invoked = true;
                }
                *ret = kPoolBase;
                return true;
            }
            if (c.fn == f.RemoveFn()) {
                if (invoked) {
                    *invoked = true;
                }
                if (err) {
                    *err = "hooked call raised exception 0x5";
                }
                return false;
            }
            if (c.fn == kEntryVa) {
                if (invoked) {
                    *invoked = false;
                }
                if (err) {
                    *err = "thunk install failed";
                }
                return false; // guaranteed-not-invoked entry: demands a removal
            }
            if (invoked) {
                *invoked = true;
            }
            return true;
        };
        prymap::MapResult r;
        std::string err;
        bool ok = Map(pe, f, &r, &err);
        Check(!ok, T, "map fails");
        Check(f.CountCalls(kFreeFn) == 0, T, "image NEVER freed under a residual table");
        Check(err.find("MAY still be registered") != std::string::npos, T, err.c_str());
        Check(err.find("resident") != std::string::npos, T, err.c_str());
        Check(err.find("NOT freed") != std::string::npos, T, err.c_str());
        Check(r.fnTableState == prymap::FunctionTableState::kRemoveUnknown, T,
              "state kRemoveUnknown");
    }
}

void TestEntryUnknownOrSuccessLeavesTableAndImage()
{
    auto pe = prymap_test::BuildBasicPe();
    // (a) success: image AND table stay resident
    {
        const char* T = "SuccessLeavesTableAndImage";
        FakePrimitive f;
        ScriptDefault(f);
        prymap::MapResult r;
        std::string err;
        bool ok = Map(pe, f, &r, &err);
        Check(ok, T, err.empty() ? "map succeeds" : err.c_str());
        Check(f.CountCalls(f.RemoveFn()) == 0, T, "table NOT removed");
        Check(f.CountCalls(kFreeFn) == 0, T, "image NOT freed");
        Check(r.fnTableState == prymap::FunctionTableState::kRegistered, T,
              "state kRegistered");
    }
    // (b) entry outcome unknown: image may be live - both stay
    {
        const char* T = "EntryUnknownLeavesTableAndImage";
        FakePrimitive f;
        f.onCall = [T, &f](FakePrimitive::Call& c, uint64_t* ret, bool* invoked,
                           std::string* err) {
            if (c.fn == kAllocFn) {
                if (invoked) {
                    *invoked = true;
                }
                *ret = kPoolBase;
                return true;
            }
            if (c.fn == f.InsertFn()) {
                if (invoked) {
                    *invoked = true;
                }
                return true;
            }
            if (c.fn == kEntryVa) {
                if (invoked) {
                    *invoked = true;
                }
                if (err) {
                    *err = "hooked call raised exception 0x5";
                }
                return false;
            }
            Check(false, T, "neither remove nor free may run");
            return true;
        };
        prymap::MapResult r;
        std::string err;
        bool ok = Map(pe, f, &r, &err);
        Check(!ok, T, "map fails");
        Check(r.entered, T, "invocation happened");
        Check(f.CountCalls(f.RemoveFn()) == 0, T, "table NOT removed (stays registered)");
        Check(f.CountCalls(kFreeFn) == 0, T, "image NOT freed");
        Check(err.find("OUTCOME UNKNOWN") != std::string::npos, T, err.c_str());
        Check(r.fnTableState == prymap::FunctionTableState::kRegistered, T,
              "state kRegistered");
    }
}

void TestHelperImagePathMatch()
{
    const char* T = "HelperImagePathMatch";
    using prymap::HelperImagePathMatches;
    const wchar_t* ours = L"C:\\Users\\a\\AppData\\Local\\Temp\\pry_driver_mapper_helper.sys";
    Check(HelperImagePathMatches(ours, ours), T, "identical matches");
    Check(HelperImagePathMatches(
              L"\\??\\C:\\Users\\a\\AppData\\Local\\Temp\\pry_driver_mapper_helper.sys", ours),
          T, "native prefix stripped");
    Check(HelperImagePathMatches(
              L"\"C:\\Users\\a\\AppData\\Local\\Temp\\pry_driver_mapper_helper.sys\"", ours),
          T, "quotes stripped");
    Check(HelperImagePathMatches(
              L"\\??\\c:\\users\\A\\appdata\\local\\temp\\PRY_DRIVER_MAPPER_HELPER.SYS", ours),
          T, "case-insensitive");
    Check(!HelperImagePathMatches(
              L"\\??\\C:\\Windows\\System32\\drivers\\other.sys", ours),
          T, "different path refused");
    Check(!HelperImagePathMatches(L"", ours), T, "empty service path refused");
    Check(!HelperImagePathMatches(ours, nullptr), T, "null expected refused");
}

// The map-result reporting helpers (map_driver.cpp): every state has a
// stable console/log label, and exactly the residual states are flagged
// as "may remain until reboot". The labels report the registration
// outcome only - no label may read as a post-verification.
void TestFunctionTableStateLabels()
{
    const char* T = "FunctionTableStateLabels";
    using prymap::FunctionTableState;
    using prymap::FunctionTableStateName;
    using prymap::FunctionTableStateResidual;
    Check(!strcmp(FunctionTableStateName(FunctionTableState::kNotRegistered),
                  "not-registered"),
          T, "not-registered label");
    Check(!strcmp(FunctionTableStateName(FunctionTableState::kRegistered),
                  "registered"),
          T, "registered label");
    Check(!strcmp(FunctionTableStateName(FunctionTableState::kRegisterUnknown),
                  "register-unknown"),
          T, "register-unknown label");
    Check(!strcmp(FunctionTableStateName(FunctionTableState::kRemoved), "removed"),
          T, "removed label");
    Check(!strcmp(FunctionTableStateName(FunctionTableState::kRemoveFailed),
                  "remove-failed"),
          T, "remove-failed label");
    Check(!strcmp(FunctionTableStateName(FunctionTableState::kRemoveUnknown),
                  "remove-unknown"),
          T, "remove-unknown label");
    Check(!FunctionTableStateResidual(FunctionTableState::kNotRegistered), T,
          "not-registered is not residual");
    Check(!FunctionTableStateResidual(FunctionTableState::kRegistered), T,
          "registered is not residual");
    Check(!FunctionTableStateResidual(FunctionTableState::kRemoved), T,
          "removed is not residual");
    Check(FunctionTableStateResidual(FunctionTableState::kRegisterUnknown), T,
          "register-unknown is residual");
    Check(FunctionTableStateResidual(FunctionTableState::kRemoveFailed), T,
          "remove-failed is residual");
    Check(FunctionTableStateResidual(FunctionTableState::kRemoveUnknown), T,
          "remove-unknown is residual");
}

// ---- named export forwarders (forwarder.cpp) over a fake kernel -------
//
// The rules under test: a named forwarder is followed ONLY to the exact
// module!function it encodes; conventional module spellings (with or
// without .dll/.exe/.sys) match the module list exactly; malformed,
// unterminated and ordinal forwarder strings are refused; missing targets,
// cycles and chains past the depth limit fail with the forwarding path in
// the error - there is no fallback binding.

std::string LowerStr(std::string s)
{
    for (auto& c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
    }
    return s;
}

// A forwarder string as it lives in an export table: NUL-terminated.
std::string Fwd(const char* s)
{
    return std::string(s, strlen(s) + 1);
}

struct FakeExport {
    uint64_t va = 0;
    std::string forwarder; // raw bounded read incl. its terminator (va == 0)
};

struct FakeKernel {
    struct Module {
        uint64_t base = 0;
        std::map<std::string, FakeExport> exports; // case-sensitive names
    };
    std::map<std::string, Module> modules; // lowercased file names

    FakeKernel& Add(const char* name, uint64_t base)
    {
        auto& m = modules[LowerStr(name)];
        m.base = base;
        return *this;
    }
    FakeKernel& Export(const char* mod, const char* fn, uint64_t va)
    {
        modules[LowerStr(mod)].exports[fn] = FakeExport{va, ""};
        return *this;
    }
    FakeKernel& Forward(const char* mod, const char* fn, const char* target)
    {
        modules[LowerStr(mod)].exports[fn] = FakeExport{0, Fwd(target)};
        return *this;
    }

    // Exact module-list lookup (the FindKernelModule contract).
    prymap::ModuleLookup ModuleLookupFn()
    {
        return [this](const char* name, uint64_t* base, std::string* err) {
            auto it = modules.find(LowerStr(name));
            if (it == modules.end()) {
                if (err) {
                    *err = std::string("kernel module not loaded: ") + name;
                }
                return false;
            }
            *base = it->second.base;
            return true;
        };
    }

    // Raw single-level lookup; export names match exactly (case-sensitive).
    prymap::RawExportLookup RawLookupFn()
    {
        return [this](uint64_t base, const char* fn, prymap::RawExport* out,
                      std::string* err) {
            for (auto& m : modules) {
                if (m.second.base != base) {
                    continue;
                }
                auto it = m.second.exports.find(fn);
                if (it == m.second.exports.end()) {
                    if (err) {
                        *err = std::string("export not found: ") + fn;
                    }
                    return false;
                }
                out->va = it->second.va;
                out->forwarder = it->second.forwarder;
                return true;
            }
            if (err) {
                *err = "unknown module base";
            }
            return false;
        };
    }
};

bool ResolveFrom(FakeKernel& k, uint64_t base, const char* fn, uint64_t* out,
                 std::string* err)
{
    return prymap::ResolveExportChain(base, fn, k.ModuleLookupFn(), k.RawLookupFn(),
                                      out, err);
}

void TestForwarderNamedResolves()
{
    const char* T = "ForwarderNamedResolves";
    FakeKernel k;
    k.Add("ntoskrnl.exe", 0xFFFFF80000000000ull)
        .Add("hal.dll", 0xFFFFF80000100000ull)
        .Add("cng.sys", 0xFFFFF80000200000ull);
    // representative named forwarder: the observed HAL-style shape
    k.Forward("ntoskrnl.exe", "KeQueryPerformanceCounter",
              "HAL.KeQueryPerformanceCounter");
    k.Export("hal.dll", "KeQueryPerformanceCounter", 0xFFFFF80000101234ull);
    uint64_t out = 0;
    std::string err;
    bool ok = ResolveFrom(k, 0xFFFFF80000000000ull, "KeQueryPerformanceCounter",
                          &out, &err);
    Check(ok, T, err.empty() ? "named forwarder resolved" : err.c_str());
    Check(out == 0xFFFFF80000101234ull, T, "forwarder target VA");

    // recursion through more than one hop (fake-kernel chain)
    k.Forward("ntoskrnl.exe", "FnA", "hal.dll.FnB");
    k.Forward("hal.dll", "FnB", "cng.sys.FnC");
    k.Export("cng.sys", "FnC", 0xFFFFF80000200008ull);
    out = 0;
    err.clear();
    ok = ResolveFrom(k, 0xFFFFF80000000000ull, "FnA", &out, &err);
    Check(ok, T, err.empty() ? "two-hop chain resolved" : err.c_str());
    Check(out == 0xFFFFF80000200008ull, T, "two-hop target VA");

    // direct (non-forwarded) exports pass through unchanged
    k.Export("ntoskrnl.exe", "Direct", 0xFFFFF80000000099ull);
    out = 0;
    err.clear();
    ok = ResolveFrom(k, 0xFFFFF80000000000ull, "Direct", &out, &err);
    Check(ok && out == 0xFFFFF80000000099ull, T, "direct export resolved");
}

void TestForwarderQualifiedModuleNames()
{
    const char* T = "ForwarderQualifiedModuleNames";
    FakeKernel k;
    k.Add("ntoskrnl.exe", 0x1000).Add("hal.dll", 0x2000).Add("pry_driver.sys", 0x3000);
    struct {
        const char* fn;
        const char* target;
        uint64_t va;
    } cases[] = {
        {"Q1", "HAL.dll.KeQ1", 0x2001},          // already-qualified .dll
        {"Q2", "ntoskrnl.exe.Real2", 0x1002},    // already-qualified .exe
        {"Q3", "pry_driver.sys.Real3", 0x3003},  // already-qualified .sys
        {"Q4", "HAL.KeQ4", 0x2004},              // conventional, no extension
        {"Q5", "hal.DLL.KeQ5", 0x2005},          // spelling case is not significant
    };
    for (const auto& c : cases) {
        k.Forward("ntoskrnl.exe", c.fn, c.target);
    }
    k.Export("hal.dll", "KeQ1", 0x2001);
    k.Export("ntoskrnl.exe", "Real2", 0x1002);
    k.Export("pry_driver.sys", "Real3", 0x3003);
    k.Export("hal.dll", "KeQ4", 0x2004);
    k.Export("hal.dll", "KeQ5", 0x2005);
    for (const auto& c : cases) {
        uint64_t out = 0;
        std::string err;
        bool ok = ResolveFrom(k, 0x1000, c.fn, &out, &err);
        Check(ok, T, err.empty() ? c.target : err.c_str());
        Check(out == c.va, T, c.target);
    }
}

void TestForwarderStringParsing()
{
    const char* T = "ForwarderStringParsing";
    using prymap::ForwarderTarget;
    auto Parse = [](const std::string& raw, ForwarderTarget* t, std::string* err) {
        return prymap::ParseForwarderString(raw.data(), raw.size(), t, err);
    };
    ForwarderTarget t;
    std::string err;

    // representative named forwarder parses into its exact halves
    err.clear();
    bool ok = Parse(Fwd("HAL.KeQueryPerformanceCounter"), &t, &err);
    Check(ok, T, err.empty() ? "HAL-style forwarder parses" : err.c_str());
    Check(t.module == "HAL" && t.function == "KeQueryPerformanceCounter", T,
          "exact halves preserved");

    // already-qualified module names keep their extension
    ok = Parse(Fwd("HAL.dll.KeQueryPerformanceCounter"), &t, &err);
    Check(ok && t.module == "HAL.dll" && t.function == "KeQueryPerformanceCounter",
          T, "qualified module name");
    Check(Parse(Fwd("ntoskrnl.exe.Fn"), &t, &err) && t.module == "ntoskrnl.exe",
          T, ".exe spelling");
    Check(Parse(Fwd("cng.sys.Fn"), &t, &err) && t.module == "cng.sys", T,
          ".sys spelling");

    // unterminated reads are refused - never guessed at
    std::string unterm("HAL.Fn", 6); // no terminator within the read window
    err.clear();
    ok = Parse(unterm, &t, &err);
    Check(!ok, T, "unterminated refused");
    Check(err.find("unterminated") != std::string::npos, T, err.c_str());
    std::string noRoom(prymap::kMaxForwarderBytes, 'A'); // fills the whole bound
    err.clear();
    ok = Parse(noRoom, &t, &err);
    Check(!ok && err.find("unterminated") != std::string::npos, T,
          "bound-filling read refused");

    // ordinal forwarders are refused
    err.clear();
    ok = Parse(Fwd("HAL.#123"), &t, &err);
    Check(!ok, T, "ordinal refused");
    Check(err.find("ordinal") != std::string::npos, T, err.c_str());
    Check(!Parse(Fwd("HAL.dll.#7"), &t, &err), T, "ordinal refused (qualified)");

    // malformed strings are refused
    const char* bad[] = {"",      "HAL.",      ".Fn",        "HAL..Fn",
                         "HAL.Fn.Extra",       "HALFn",      "H AL.Fn",
                         "HAL.Fn!",            "HAL.weirdext.Fn"};
    for (const char* b : bad) {
        err.clear();
        ok = Parse(Fwd(b), &t, &err);
        Check(!ok, T, (std::string("malformed refused: [") + b + "]").c_str());
        Check(err.find("malformed") != std::string::npos, T, err.c_str());
    }
    std::string tooLong = "HAL." + std::string(prymap::kMaxForwarderFunctionBytes + 1, 'F');
    std::string tooLongRaw(tooLong.c_str(), tooLong.size() + 1);
    err.clear();
    ok = Parse(tooLongRaw, &t, &err);
    Check(!ok && err.find("malformed") != std::string::npos, T,
          "oversized function name refused");
}

void TestForwarderMissingTarget()
{
    const char* T = "ForwarderMissingTarget";
    FakeKernel k;
    k.Add("ntoskrnl.exe", 0x1000).Add("hal.dll", 0x2000);
    k.Export("hal.dll", "KeQ", 0x2001);
    k.Forward("ntoskrnl.exe", "ToMissingModule", "NOPE.Fn");
    k.Forward("ntoskrnl.exe", "ToMissingExport", "hal.dll.Nope");
    uint64_t out = 0;
    std::string err;

    bool ok = ResolveFrom(k, 0x1000, "ToMissingModule", &out, &err);
    Check(!ok, T, "missing target module fails");
    Check(err.find("kernel module not loaded") != std::string::npos, T, err.c_str());
    Check(err.find("NOPE") != std::string::npos, T, err.c_str());
    Check(err.find("ToMissingModule -> NOPE!Fn") != std::string::npos, T,
          "error chain shows the forwarding path");

    err.clear();
    ok = ResolveFrom(k, 0x1000, "ToMissingExport", &out, &err);
    Check(!ok, T, "missing target export fails");
    Check(err.find("export not found: Nope") != std::string::npos, T, err.c_str());
    Check(err.find("ToMissingExport -> hal.dll!Nope") != std::string::npos, T,
          "error chain shows the forwarding path");

    // a no-hop failure keeps the underlying error verbatim (no chain noise)
    err.clear();
    ok = ResolveFrom(k, 0x1000, "NoSuchExport", &out, &err);
    Check(!ok && err == "export not found: NoSuchExport", T,
          "no-hop failure keeps the raw error");
}

void TestForwarderCaseSensitiveFunction()
{
    const char* T = "ForwarderCaseSensitiveFunction";
    FakeKernel k;
    k.Add("ntoskrnl.exe", 0x1000).Add("hal.dll", 0x2000);
    k.Export("hal.dll", "KeQueryPerformanceCounter", 0x2001);
    k.Forward("ntoskrnl.exe", "WrongCase", "hal.dll.Kequeryperformancecounter");
    k.Forward("ntoskrnl.exe", "RightCase", "hal.dll.KeQueryPerformanceCounter");
    uint64_t out = 0;
    std::string err;
    bool ok = ResolveFrom(k, 0x1000, "WrongCase", &out, &err);
    Check(!ok, T, "wrong-case target function refused");
    Check(err.find("export not found: Kequeryperformancecounter") != std::string::npos,
          T, err.c_str());
    err.clear();
    ok = ResolveFrom(k, 0x1000, "RightCase", &out, &err);
    Check(ok && out == 0x2001, T, err.empty() ? "exact-case target resolved" : err.c_str());
}

void TestForwarderCycleAndDepth()
{
    const char* T = "ForwarderCycleAndDepth";
    uint64_t out = 0;
    std::string err;

    // A -> B -> A is a cycle and must not be chased
    FakeKernel k;
    k.Add("a.sys", 0x1000).Add("b.sys", 0x2000);
    k.Forward("a.sys", "Ping", "b.sys.Pong");
    k.Forward("b.sys", "Pong", "a.sys.Ping");
    bool ok = ResolveFrom(k, 0x1000, "Ping", &out, &err);
    Check(!ok, T, "cycle refused");
    Check(err.find("cycle") != std::string::npos, T, err.c_str());
    Check(err.find("Ping -> b.sys!Pong -> a.sys!Ping") != std::string::npos, T,
          "error chain shows the cycle");

    // a self-forward is a cycle too
    k.Forward("a.sys", "Self", "a.sys.Self");
    err.clear();
    ok = ResolveFrom(k, 0x1000, "Self", &out, &err);
    Check(!ok && err.find("cycle") != std::string::npos, T, "self-forward refused");

    // a chain with exactly kMaxForwardDepth hops resolves...
    FakeKernel deep;
    for (int i = 0; i <= prymap::kMaxForwardDepth; i++) {
        char mod[16];
        snprintf(mod, sizeof(mod), "m%d.sys", i);
        deep.Add(mod, 0x1000ull * (uint64_t)(i + 1));
    }
    for (int i = 0; i < prymap::kMaxForwardDepth; i++) {
        char mod[16], fn[16], target[32];
        snprintf(mod, sizeof(mod), "m%d.sys", i);
        snprintf(fn, sizeof(fn), "F%d", i);
        snprintf(target, sizeof(target), "m%d.sys.F%d", i + 1, i + 1);
        deep.Forward(mod, fn, target);
    }
    deep.Export("m4.sys", "F4", 0x4444);
    err.clear();
    ok = ResolveFrom(deep, 0x1000, "F0", &out, &err);
    Check(ok && out == 0x4444, T,
          err.empty() ? "depth-limit chain resolves" : err.c_str());

    // ... one hop more is refused
    FakeKernel deeper;
    for (int i = 0; i <= prymap::kMaxForwardDepth + 1; i++) {
        char mod[16];
        snprintf(mod, sizeof(mod), "m%d.sys", i);
        deeper.Add(mod, 0x1000ull * (uint64_t)(i + 1));
    }
    for (int i = 0; i <= prymap::kMaxForwardDepth; i++) {
        char mod[16], fn[16], target[32];
        snprintf(mod, sizeof(mod), "m%d.sys", i);
        snprintf(fn, sizeof(fn), "F%d", i);
        snprintf(target, sizeof(target), "m%d.sys.F%d", i + 1, i + 1);
        deeper.Forward(mod, fn, target);
    }
    deeper.Export("m5.sys", "F5", 0x5555);
    err.clear();
    ok = ResolveFrom(deeper, 0x1000, "F0", &out, &err);
    Check(!ok, T, "over-deep chain refused");
    Check(err.find("depth") != std::string::npos, T, err.c_str());
    Check(err.find("forwarding chain: F0 -> m1.sys!F1") != std::string::npos, T,
          "error chain shows the forwarding path");
}

} // namespace

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    TestFreeUsesTheAllocationTag();
    TestEntryNotInvokedFrees();
    TestEntryInvokedUnknownNeverFrees();
    TestFreeFailuresAreAppended();
    TestSuccessNeverFrees();
    TestPdataMissingOrMalformedRefused();
    TestZeroRvasRefused();
    TestInsertBetweenWriteAndEntry();
    TestInsertNotInvokedFrees();
    TestInsertUnknownNeverFreesOrEnters();
    TestKnownEntryFailureRemovesThenFrees();
    TestRemoveFailurePreventsFree();
    TestEntryUnknownOrSuccessLeavesTableAndImage();
    TestHelperImagePathMatch();
    TestFunctionTableStateLabels();
    TestForwarderNamedResolves();
    TestForwarderQualifiedModuleNames();
    TestForwarderStringParsing();
    TestForwarderMissingTarget();
    TestForwarderCaseSensitiveFunction();
    TestForwarderCycleAndDepth();
    printf("driver_mapper map tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
