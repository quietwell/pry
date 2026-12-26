#include "PryDriver.h"

// VAD enumeration: walk EPROCESS->VadRoot. Layout verified against the LIVE
// kernel on build 26200 via kd (2026-09-05):
//   dt nt!_EPROCESS VadRoot      -> +0x558 : _RTL_AVL_TREE
//   dt nt!_RTL_AVL_TREE          -> +0x000 Root : Ptr64 (direct node pointer)
//   dt nt!_MMVAD_SHORT -b:
//     +0x000 VadNode (_RTL_BALANCED_NODE): Left +0x00, Right +0x08
//     +0x018 StartingVpn u32, +0x01c EndingVpn u32 (inclusive)
//     +0x020 StartingVpnHigh u8, +0x021 EndingVpnHigh u8, +0x022 CommitChargeHigh u8
//     +0x030 u.LongFlags u32: VadType bits 4..6, Protection bits 7..11
//            PrivateMemory bit 21; private VADs only (u.PrivateVadFlags,
//            _MM_PRIVATE_VAD_FLAGS): MemCommit bit 25
//     +0x034 CommitCharge u32 (the whole word; there is no _MMVAD_FLAGS1)
// PsGetProcessVadRoot is NOT exported on 24H2+ — read EPROCESS.VadRoot via the
// build-keyed offset (dynamic resolution first for older builds).

#define PRY_VAD_LEFT_OFF        0x00
#define PRY_VAD_RIGHT_OFF       0x08
#define PRY_VAD_START_VPN_OFF   0x18
#define PRY_VAD_END_VPN_OFF     0x1C
#define PRY_VAD_START_HIGH_OFF  0x20
#define PRY_VAD_END_HIGH_OFF    0x21
#define PRY_VAD_COMMIT_HIGH_OFF 0x22
#define PRY_VAD_FLAGS_OFF       0x30
#define PRY_VAD_COMMIT_OFF      0x34

#define PRY_VAD_FLAG_TYPE_SHIFT 4
#define PRY_VAD_FLAG_TYPE_MASK  0x7
#define PRY_VAD_FLAG_PROT_SHIFT 7
#define PRY_VAD_FLAG_PROT_MASK  0x1F

#define PRY_VAD_MAX_ENTRIES 8192
#define PRY_VAD_MAX_DEPTH 128

// per-build layout (RTL_AVL_TREE: Root pointer at +0x00).
//   EprocVadRootOff  EPROCESS.VadRoot
//   PrivateMemoryBit bit index of _MMVAD_FLAGS.PrivateMemory inside u.LongFlags
//                    (+0x30). Build-dependent: PreferredNode is 6 bits on
//                    19041-era layouts (PrivateMemory = bit 20) and 7 bits on
//                    newer ones (bit 21). MUST be verified per build with
//                    `dt nt!_MMVAD_FLAGS` on the lab kernel; a wrong bit makes
//                    PRY_VAD_F_PRIVATE report garbage.
//   MemCommitOff/Bit where MemCommit lives. 26100+: bit 25 of u.LongFlags
//                    (+0x30, _MM_PRIVATE_VAD_FLAGS). Older layouts: bit 31 of
//                    u1.LongFlags1 (+0x34, _MMVAD_FLAGS1). Only read for
//                    private VADs: in a shared VAD's flags bit 25 is undefined.
//   CommitMask       CommitCharge bits of the +0x34 word: all 32 on 26100+,
//                    the low 31 where bit 31 is MemCommit.
// The protection index -> Win32 decode lives in comm/abi/vad_prot.h
// (PryVadMmProtectToWin32). The VAD protection is the ALLOCATION-time one.
typedef struct _PRY_VAD_LAYOUT {
    UINT32 EprocVadRootOff;
    UINT32 PrivateMemoryBit;
    UINT32 MemCommitOff;
    UINT32 MemCommitBit;
    UINT32 CommitMask;
} PRY_VAD_LAYOUT;

// 26100/26200: VadRoot verified live; flag bits and CommitCharge from the
// ntkrnlmp PDB (GUID C29EBFB06B78B3C020DCA66D99713F9E, age 1)
static const PRY_VAD_LAYOUT PryVadLayout_26100 = {
    0x558, 21, PRY_VAD_FLAGS_OFF, 25, 0xFFFFFFFFu
};
// 22000-22621: all fields UNVERIFIED - check with kd
static const PRY_VAD_LAYOUT PryVadLayout_Legacy = {
    0x7C8, 20, PRY_VAD_COMMIT_OFF, 31, 0x7FFFFFFFu
};

static const PRY_VAD_LAYOUT* PryVadLayoutForBuild(VOID)
{
    if (PryNtBuild >= 26100) {
        return &PryVadLayout_26100;
    }
    if (PryNtBuild >= 22000) {
        return &PryVadLayout_Legacy;
    }
    return NULL;
}

// PsGetProcessVadRoot is exported on older builds but absent from 24H2+:
// resolve it dynamically when present (returns &VadRoot, Root at +0x00),
// else read EPROCESS.VadRoot via the build-keyed offset
typedef PVOID (*PRY_GET_VAD_ROOT_FN)(_In_ PEPROCESS Process);

static PVOID PryGetVadRoot(_In_ PEPROCESS Process, _In_ const PRY_VAD_LAYOUT* Layout)
{
    static PRY_GET_VAD_ROOT_FN fn = NULL;
    static BOOLEAN resolved = FALSE;
    PVOID tree;

    if (!resolved) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, L"PsGetProcessVadRoot");
        fn = (PRY_GET_VAD_ROOT_FN)(ULONG_PTR)MmGetSystemRoutineAddress(&name);
        resolved = TRUE;
    }
    // Both ways give the ADDRESS of the tree; the root node is read from it
    // once, below. Reading the field here as well started the walk at the
    // root's left child and lost the root and everything right of it.
    if (fn) {
        tree = fn(Process);
    } else {
        tree = (PUCHAR)Process + Layout->EprocVadRootOff;
    }
    if (!tree) {
        return NULL;
    }
    // RTL_AVL_TREE: the VAD tree hangs off Root (+0x00)
    __try {
        return *(PVOID*)tree;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return NULL;
    }
}

NTSTATUS PryVadList(_In_ UINT64 Pid, _Out_writes_bytes_(CapacityBytes) PVOID Buffer,
                      _In_ SIZE_T CapacityBytes, _Out_ PUINT32 Count, _Out_ PUINT32 Required)
{
    NTSTATUS st;
    PEPROCESS proc;
    KAPC_STATE apc;
    const PRY_VAD_LAYOUT* layout;
    PVOID root;
    UINT32 cap, total = 0, written = 0;
    PPRY_VAD_ENTRY out = (PPRY_VAD_ENTRY)Buffer;

    *Count = 0;
    *Required = 0;
    cap = (UINT32)(CapacityBytes / sizeof(PRY_VAD_ENTRY));

    layout = PryVadLayoutForBuild();
    if (!layout) {
        PryLog("VAD: unsupported build %u", PryNtBuild);
        return STATUS_NOT_SUPPORTED;
    }
    if (!Pid) {
        return STATUS_INVALID_PARAMETER;
    }
    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Pid, &proc);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    root = PryGetVadRoot(proc, layout);
    if (!root) {
        ObDereferenceObject(proc);
        return STATUS_INVALID_PARAMETER;
    }

    KeStackAttachProcess((PRKPROCESS)proc, &apc);
    st = STATUS_SUCCESS;
    __try {
        // iterative in-order walk; stack of node pointers, depth-capped
        PVOID stack[PRY_VAD_MAX_DEPTH];
        LONG sp = 0;
        PVOID node = root;

        while ((node || sp > 0) && total < PRY_VAD_MAX_ENTRIES) {
            if (node) {
                if (sp >= PRY_VAD_MAX_DEPTH) {
                    break; // corrupt tree guard
                }
                stack[sp++] = node;
                node = *(PVOID*)((PUCHAR)node + PRY_VAD_LEFT_OFF);
            } else {
                UINT64 vpnStart, vpnEnd, commit;
                UINT32 flags, ext;

                node = stack[--sp];
                vpnStart = *(UINT32*)((PUCHAR)node + PRY_VAD_START_VPN_OFF) |
                           ((UINT64)*(UCHAR*)((PUCHAR)node + PRY_VAD_START_HIGH_OFF) << 32);
                vpnEnd = *(UINT32*)((PUCHAR)node + PRY_VAD_END_VPN_OFF) |
                         ((UINT64)*(UCHAR*)((PUCHAR)node + PRY_VAD_END_HIGH_OFF) << 32);
                flags = *(UINT32*)((PUCHAR)node + PRY_VAD_FLAGS_OFF);
                commit = (*(UINT32*)((PUCHAR)node + PRY_VAD_COMMIT_OFF) & layout->CommitMask) |
                         ((UINT64)*(UCHAR*)((PUCHAR)node + PRY_VAD_COMMIT_HIGH_OFF) << 32);
                ext = PRY_VAD_F_EXT_VALID;
                if ((flags >> layout->PrivateMemoryBit) & 1) {
                    ext |= PRY_VAD_F_PRIVATE;
                    if ((*(UINT32*)((PUCHAR)node + layout->MemCommitOff) >> layout->MemCommitBit) & 1) {
                        ext |= PRY_VAD_F_MEM_COMMIT;
                    }
                }
                if (vpnEnd >= vpnStart) {
                    if (cap && written < cap && out) {
                        PPRY_VAD_ENTRY o = &out[written];
                        UINT32 prot = (flags >> PRY_VAD_FLAG_PROT_SHIFT) & PRY_VAD_FLAG_PROT_MASK;
                        o->StartVA = vpnStart << 12;
                        o->EndVA = (vpnEnd + 1) << 12; // EndingVpn is inclusive
                        o->Protect = PryVadMmProtectToWin32(prot);
                        o->VadType = (flags >> PRY_VAD_FLAG_TYPE_SHIFT) & PRY_VAD_FLAG_TYPE_MASK;
                        o->CommitCharge = commit;
                        o->Flags = ext;
                        o->RawProtection = prot;
                        written++;
                    }
                    total++;
                }
                node = *(PVOID*)((PUCHAR)node + PRY_VAD_RIGHT_OFF);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        st = STATUS_PARTIAL_COPY;
        PryLog("VAD partial pid=%llu after n=%u st=%x", Pid, total, GetExceptionCode());
    }
    KeUnstackDetachProcess(&apc);
    ObDereferenceObject(proc);

    *Count = written;
    *Required = total;
    if (st == STATUS_PARTIAL_COPY) {
        return st;
    }
    return total > written ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}
