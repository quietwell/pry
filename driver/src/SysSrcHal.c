/*
 * driver/src/SysSrcHal.c — proc_trace M7: syscall tier, source hal_etw.
 *
 * ARM (SYSCALL_ARM, two phases; see comm/abi/trace.h):
 *   LEARN   the static refusals and table checks run before the slot is touched. Only when they all
 *           pass does the slot get the LEARN forwarder, which records the stack of the calibration
 *           thread's NtQueryInformationProcess and NtCreateThreadEx events only (other SSNs of that thread
 *           take no window slot; other threads are ignored; round 4). The decode thread
 *           is created here, under SysLock, before the slot is written (F8): no free path can miss it.
 *   COMMIT  stops the learn writers (Mode 0), then waits for the rundown to read zero (F7) OUTSIDE
 *           SysLock, and only then verifies the learned layout against the agent's magic arguments and
 *           frees the learn storage. Any failure restores the slot before the call returns.
 * HOOK    the forwarder. The rundown counter is taken at any IRQL (the cell is fixed at entry, so the
 *         sum is exact even if the thread migrates). The work runs at DISPATCH_LEVEL only: the
 *         return-address check, the PID-set filter (lock-free, Trace.c), and for a tracked process
 *         only: the ETW record check (MED-4), HookId, the service-routine
 *         scan, the trap frame (CS 0x33 and SS 0x2B required), the argument capture from the kernel
 *         stack copy, the policy table and the staging ring. Counter blocks are checked before and
 *         after each increment (F10). The untracked path makes no MmIsAddressValid call and no
 *         interlocked operation besides the rundown (speed review 2026-12-02).
 * RESTORE is three steps: BEGIN under SysLock (slot written back, HookLive 0, Busy 1), WAIT with no lock
 *         (barrier, then the rundown must read zero within PRY_SYS_DRAIN_LIMIT_MS), END under SysLock.
 *         Only after a clean drain may memory be freed. If the rundown does not reach zero the subsystem
 *         is STUCK: memory is kept and arms are refused until a later drain succeeds (MED-1).
 * BUSY    while a restore or a commit is in its unlocked WAIT step, Busy is set. Every other entry point
 *         waits for Busy to clear (PASSIVE poll, SysLock released between polls).
 * REFS    the arm holds one reference; each syscall session holds one. The last release restores.
 *         A PENDING or LEARNING arm expires through Trace.c's lease (owed count); PrySysExpireArm
 *         ignores an expiry whose arm generation is stale (L-1/L-2).
 *
 * LOCKING (HIGH-4): SysLock is a KMUTEX taken at PASSIVE_LEVEL only. Taken by: arm, commit, restore
 * BEGIN and END, START acquire and unacquire, release, expire-arm, disarm, shutdown bookkeeping, and the
 * table readers (stats, counters, config, ssnmap). Lock order: SysLock -> Trace.c CtlLock, never the
 * reverse. Thread creation and the decode join run under SysLock (legal at PASSIVE; the decode path
 * never takes SysLock). Log lines are queued under SysLock and written by PrySysLogFlush after release.
 * Outside SysLock: the registry UBR read, the code-integrity query, RtlGetVersion, the rundown WAIT of a
 * restore or commit (up to PRY_SYS_DRAIN_LIMIT_MS, and the unbounded unload loop).
 *
 * KNOWN BREACH (MED-3): IoGetStackLimits is called at IRQL 2 on the hook path. It is an exported
 * routine that reads the current thread's stack bounds without taking a lock. Its documented IRQL
 * was not confirmed against this WDK. Unverified on the live target; the alternative (reading KTHREAD
 * StackBase/StackLimit at fixed offsets) would bind the driver to an undocumented layout.
 *
 * Rules: the hook never takes a lock, never pages, never logs.
 */

#include "SysSrc.h"
#include <intrin.h>

#define PRY_SYS_KERNEL_VA_FLOOR     0xFFFF800000000010ull     // ETW record pointers are kernel addresses
#define PRY_SYS_ROUTINE_NAME_TABLE  L"HalPrivateDispatchTable"
#define PRY_SYS_SCAN_BYTES          0x1000u
#define PRY_SYS_DRAIN_TAIL_MS       5
#define PRY_SYS_BUSY_POLL_MS        1
#define PRY_SYS_UNLOAD_RETRY_MS     1000
#define PRY_SYS_OBJ_ATTR_CASE_INSENSITIVE 0x40
#define PRY_SYS_KEY_PATH            L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
#define PRY_SYS_CLASS_CODEINTEGRITY 103            // SystemCodeIntegrityInformation
// HVCI / IUM bits of SYSTEM_CODEINTEGRITY_INFORMATION.CodeIntegrityOptions. Values from memory: the
// installed WDK headers define no CODEINTEGRITY_OPTION_* names, so these are UNVERIFIED (MED-6).
#define PRY_SYS_CI_HVCI_BITS        (0x00000400u | 0x00002000u)

PRY_SYS g_PrySys;

// Sorted (target, ssn) table, nt and win32k together. Built at LEARN, freed at restore/shutdown.
typedef struct _PRY_SYS_SSDT_ENT {
    UINT64 Target;
    ULONG  Ssn;
    ULONG  Pad;
} PRY_SYS_SSDT_ENT;
static PRY_SYS_SSDT_ENT* g_SsdtTab;
static ULONG             g_SsdtCount;
static KSPIN_LOCK        g_LogLock;

typedef ULONG_PTR (*PRY_SYS_FN6)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);

// ---------------------------------------------------------------- lock and log queue

static VOID PrySysLock(VOID)
{
    KeWaitForSingleObject(&g_PrySys.Lock, Executive, KernelMode, FALSE, NULL);
}

static VOID PrySysUnlock(VOID)
{
    KeReleaseMutex(&g_PrySys.Lock, FALSE);
}

// Waits (PASSIVE, SysLock held on entry and on return) until no unlocked phase owns the subsystem.
// SysLock is released between polls so the owner can finish its END step.
static VOID PrySysWaitNotBusyLocked(VOID)
{
    while (InterlockedCompareExchange(&g_PrySys.Busy, 0, 0) != 0) {
        LARGE_INTEGER t;
        PrySysUnlock();
        t.QuadPart = -10000LL * PRY_SYS_BUSY_POLL_MS;
        KeDelayExecutionThread(KernelMode, FALSE, &t);
        PrySysLock();
    }
}

// Queues one log line of up to 8 values (round 4). Safe under SysLock (short spinlock section, no I/O). The
// queue holds PRY_SYS_LOGQ_MAX lines; a line past that is dropped and counted in g_PrySys.LogDropped.
static VOID PrySysLogV(_In_ PCSTR Fmt, _In_reads_(8) const ULONG64* V)
{
    KIRQL irql;
    ULONG k;
    KeAcquireSpinLock(&g_LogLock, &irql);
    if (g_PrySys.LogN < PRY_SYS_LOGQ_MAX) {
        g_PrySys.LogQ[g_PrySys.LogN].Fmt = Fmt;
        for (k = 0; k < 8; k++) {
            g_PrySys.LogQ[g_PrySys.LogN].V[k] = V[k];
        }
        g_PrySys.LogN++;
    } else {
        g_PrySys.LogDropped++;
    }
    KeReleaseSpinLock(&g_LogLock, irql);
}

static VOID PrySysLog(_In_ PCSTR Fmt, _In_ ULONG64 A, _In_ ULONG64 B)
{
    ULONG64 v[8] = { A, B, 0, 0, 0, 0, 0, 0 };
    PrySysLogV(Fmt, v);
}

// Writes the queued lines. PASSIVE, and the caller holds NO SysLock (PryLog does synchronous file I/O).
VOID PrySysLogFlush(VOID)
{
    PRY_SYS_LOGQ local[PRY_SYS_LOGQ_MAX];
    ULONG n, i, k;
    KIRQL irql;

    KeAcquireSpinLock(&g_LogLock, &irql);
    n = g_PrySys.LogN;
    for (i = 0; i < n; i++) {
        local[i] = g_PrySys.LogQ[i];
    }
    g_PrySys.LogN = 0;
    KeReleaseSpinLock(&g_LogLock, irql);
    for (i = 0; i < n; i++) {
        // The format consumes what it names; the unused trailing values are ignored by the printf family.
        PryLog(local[i].Fmt, local[i].V[0], local[i].V[1], local[i].V[2], local[i].V[3],
               local[i].V[4], local[i].V[5], local[i].V[6], local[i].V[7]);
    }
    if (g_PrySys.LogDropped != 0) {
        KeAcquireSpinLock(&g_LogLock, &irql);
        k = g_PrySys.LogDropped;
        g_PrySys.LogDropped = 0;
        KeReleaseSpinLock(&g_LogLock, irql);
        PryLog("syscall: %llu log lines dropped (queue full)", (ULONG64)k, 0, 0, 0, 0, 0, 0, 0);
    }
}

// ---------------------------------------------------------------- pure analysis

static BOOLEAN PrySysUserVa(UINT64 V)
{
    return V != 0 && V < 0x00007FFFFFFFFFFFull;
}

// Learned layout (pure: no kernel calls, so the harness drives it directly). The learn window holds only the QIP
// and CreateThreadEx events of the calibration thread (PrySysLearnCapture), each with the return address it came from.
//
// Samples are matched by VALUE, never by order: a stored QIP event belongs to magic sample i when every magic argument
// of sample i is found in its window (the values are unique per sample). Offsets are chosen by votes over the matched
// events. A check passes when at least N - N/8 of the N samples agree (28 of 32). A disagreeing sample is an outlier:
// counted in Out->Outliers, not fatal, while the tolerance holds. Every check fills its facts into *Out. The first
// failed check sets Out->FailSub and Out->Reason (LEARN_INCONSISTENT, or BAD_ARG for a malformed magic set).

#define PRY_SYS_LEARN_TOL(n)  ((n) / 8u)

// Argument comparison. Register homes (args 1..4) compare whole: the caller passes them zero-extended. Stack homes
// (args 5..11) compare the low dword: a ULONG stack argument is written with a 32-bit store, so the upper dword of its
// qword slot is whatever the stack held (round 4: the CreateFlags slot, argument 7, of the 11-argument call). The magic
// low dwords are unique per sample, so the 32-bit compare stays exact.
static BOOLEAN PrySysArgMatch(_In_ UINT64 Observed, _In_ UINT64 Expected, _In_ ULONG Arg)
{
    if (Arg < 4u) {
        return Observed == Expected;
    }
    return (UINT32)Observed == (UINT32)Expected;
}

// Window index of the first slot of E that holds Expected for Arg, or -1.
static LONG PrySysLearnFindArg(_In_ const PRY_SYS_LEARN* E, _In_ UINT64 Expected, _In_ ULONG Arg)
{
    ULONG d;
    for (d = 0; d < PRY_SYS_LEARN_WIN; d++) {
        if (PrySysArgMatch(E->Win[d], Expected, Arg)) {
            return (LONG)d;
        }
    }
    return -1;
}

// TRUE when E holds every one of the five magic arguments of sample S (each at some offset).
static BOOLEAN PrySysLearnHoldsSample(_In_ const PRY_SYS_LEARN* E, _In_ const PRY_SYS_ARM_IN* In, _In_ ULONG S)
{
    ULONG j;
    for (j = 0; j < 5; j++) {
        if (PrySysLearnFindArg(E, In->Magic[S][j], j) < 0) {
            return FALSE;
        }
    }
    return TRUE;
}

// A stored event of the calibration: valid, and an SSN the window was asked to keep.
static BOOLEAN PrySysLearnIsCal(_In_ const PRY_SYS_LEARN* L, _In_ const PRY_SYS_ARM_IN* In)
{
    return L->Valid && (L->Ssn == (LONG)In->SsnQip || L->Ssn == (LONG)In->SsnCreateThreadEx);
}

static VOID PrySysCalibFail(_Out_ PRY_SYS_CALIB* Out, _In_ ULONG Sub, _In_ ULONG Reason)
{
    Out->Ok = FALSE;
    Out->FailSub = Sub;
    Out->Reason = Reason;
}

NTSTATUS PrySysAnalyzeLearn(_In_ const PRY_SYS_LEARN* Learn, _In_ ULONG Count,
                            _In_ const PRY_SYS_ARM_IN* In, _Out_ PRY_SYS_CALIB* Out)
{
    ULONG i, j, k, d, s, n, tol, raVotes, raTotal, nUsable, nQip, nCte, nMatch, dup, consistent;
    ULONG usable[PRY_SYS_LEARN_WINDOW_MAX];
    ULONG ev[PRY_SYS_LEARN_WINDOW_MAX];
    ULONG nEv, bestT, bestR, votes[PRY_SYS_LEARN_WIN], best, ties, ok, recorded;
    LONG  sampleEv[PRY_SYS_MAGIC_MAX];
    LONG  argD[5];
    LONG  bestM, bestK, cteEv, at;
    UINT64 ra = 0;

    RtlZeroMemory(Out, sizeof(*Out));
    Out->Stage = PRY_SYS_STAGE_LEARN;
    Out->Ok = FALSE;

    if (In->MagicCount == 0 || In->MagicCount > PRY_SYS_MAGIC_MAX) {
        Out->Reason = PRY_SYS_R_BAD_ARG;
        return STATUS_INVALID_PARAMETER;
    }
    n = In->MagicCount;
    Out->Samples = n;
    tol = PRY_SYS_LEARN_TOL(n);
    for (j = 0; j < 5; j++) {                                // the match compares low dwords for stack args: keep them unique
        for (s = 0; s < n; s++) {
            for (i = s + 1; i < n; i++) {
                if ((UINT32)In->Magic[s][j] == (UINT32)In->Magic[i][j]) {
                    PrySysCalibFail(Out, PRY_SYS_SUB_MAGIC_NOT_UNIQUE, PRY_SYS_R_BAD_ARG);
                    return STATUS_INVALID_PARAMETER;
                }
            }
        }
    }
    if (Count == 0) {
        PrySysCalibFail(Out, PRY_SYS_SUB_NO_EVENTS, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }

    // ---- return address: the one most stored events share. Events from another return address are outliers.
    raTotal = 0;
    for (i = 0; i < Count; i++) {
        if (PrySysLearnIsCal(&Learn[i], In)) {
            raTotal++;
        }
    }
    Out->RaTotal = raTotal;
    raVotes = 0;
    for (i = 0; i < Count; i++) {
        ULONG v = 0;
        if (!PrySysLearnIsCal(&Learn[i], In)) {
            continue;
        }
        for (k = 0; k < Count; k++) {
            if (PrySysLearnIsCal(&Learn[k], In) && Learn[k].Ra == Learn[i].Ra) {
                v++;
            }
        }
        if (v > raVotes) {
            raVotes = v;
            ra = Learn[i].Ra;
        }
    }
    Out->RaVotes = raVotes;
    Out->CallerRa = ra;
    if (raTotal == 0) {
        PrySysCalibFail(Out, PRY_SYS_SUB_NO_QIP, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }
    if (raVotes + tol < raTotal) {
        PrySysCalibFail(Out, PRY_SYS_SUB_RA_VOTE, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }

    // ---- usable events: calibration SSN, calibration return address
    nUsable = 0;
    nQip = 0;
    nCte = 0;
    for (i = 0; i < Count; i++) {
        if (!PrySysLearnIsCal(&Learn[i], In) || Learn[i].Ra != ra) {
            continue;
        }
        usable[nUsable++] = i;
        if (Learn[i].Ssn == (LONG)In->SsnQip) {
            nQip++;
        } else {
            nCte++;
        }
    }
    Out->QipUsable = nQip;
    Out->CteUsable = nCte;
    if (nQip == 0) {
        PrySysCalibFail(Out, PRY_SYS_SUB_NO_QIP, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }
    /* The NtCreateThreadEx event is checked after the samples: a window that lost samples reports that, not the CTE. */

    // ---- match QIP events to samples by value. Foreign QIP events (no sample) are ignored; a second event for a
    //      sample is a duplicate outlier and never replaces the first.
    for (s = 0; s < n; s++) {
        sampleEv[s] = -1;
    }
    nMatch = 0;
    dup = 0;
    for (k = 0; k < nUsable; k++) {
        const PRY_SYS_LEARN* E = &Learn[usable[k]];
        if (E->Ssn != (LONG)In->SsnQip) {
            continue;
        }
        for (s = 0; s < n; s++) {
            if (PrySysLearnHoldsSample(E, In, s)) {
                if (sampleEv[s] < 0) {
                    sampleEv[s] = (LONG)usable[k];
                    nMatch++;
                } else {
                    dup++;
                }
                break;
            }
        }
    }
    Out->Matched = nMatch;
    Out->Missing = n - nMatch;
    Out->Outliers = dup;
    if (nMatch + tol < n) {
        PrySysCalibFail(Out, PRY_SYS_SUB_TOO_FEW_MATCHED, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }

    // ---- offsets: per argument, the window slot that holds the sample's value in the most matched events
    for (j = 0; j < 5; j++) {
        bestT = 0;
        for (d = 0; d < PRY_SYS_LEARN_WIN; d++) {
            votes[d] = 0;
        }
        for (s = 0; s < n; s++) {
            if (sampleEv[s] < 0) {
                continue;
            }
            for (d = 0; d < PRY_SYS_LEARN_WIN; d++) {
                if (PrySysArgMatch(Learn[sampleEv[s]].Win[d], In->Magic[s][j], j)) {
                    votes[d]++;
                }
            }
        }
        best = 0;
        argD[j] = -1;
        for (d = 0; d < PRY_SYS_LEARN_WIN; d++) {
            if (votes[d] > best) {
                best = votes[d];
                argD[j] = (LONG)d;
            }
        }
        ties = 0;
        for (d = 0; d < PRY_SYS_LEARN_WIN && best > 0; d++) {
            if (votes[d] == best) {
                ties++;
            }
        }
        Out->ArgVotes[j] = best;
        Out->ArgTies[j] = ties;
        if (argD[j] < 0 || best + tol < nMatch) {
            Out->ArgFailed = j + 1;
            PrySysCalibFail(Out, PRY_SYS_SUB_ARG_NOT_FOUND, PRY_SYS_R_LEARN_INCONSISTENT);
            return STATUS_UNSUCCESSFUL;
        }
        Out->ArgOff[j] = argD[j] - (LONG)PRY_SYS_LEARN_BEFORE;
    }

    // ---- consistency: matched samples whose five arguments sit at the winning offsets
    consistent = 0;
    for (s = 0; s < n; s++) {
        const PRY_SYS_LEARN* E;
        ok = 1;
        if (sampleEv[s] < 0) {
            continue;
        }
        E = &Learn[sampleEv[s]];
        for (j = 0; j < 5 && ok; j++) {
            if (!PrySysArgMatch(E->Win[argD[j]], In->Magic[s][j], j)) {
                ok = 0;
            }
        }
        consistent += ok;
    }
    Out->Consistent = consistent;
    Out->Outliers = (nMatch - consistent) + dup;
    if (consistent + tol < n) {
        PrySysCalibFail(Out, PRY_SYS_SUB_TOO_MANY_OUTLIERS, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }

    // ---- the 11-argument sample (NtCreateThreadEx): args 1..4 at the learned slots, 5..11 contiguous after arg 5.
    //      One candidate must read back all eleven values; the first candidate's first mismatch is the diagnostic.
    cteEv = -1;
    recorded = 0;
    for (k = 0; k < nUsable; k++) {
        const PRY_SYS_LEARN* E = &Learn[usable[k]];
        if (E->Ssn != (LONG)In->SsnCreateThreadEx || E->Ssn == (LONG)In->SsnQip) {
            continue;
        }
        Out->CteCandidates++;
        ok = 1;
        for (j = 0; j < PRY_SYS_ARGS_VERIFIED && ok; j++) {
            LONG dk = (j < 4) ? argD[j] : (argD[4] + (LONG)(j - 4));
            if (dk < 0 || dk >= (LONG)PRY_SYS_LEARN_WIN || !PrySysArgMatch(E->Win[dk], In->Magic11[j], j)) {
                ok = 0;
                if (!recorded) {
                    recorded = 1;
                    Out->CteBadArg = j;
                    Out->CteObs = (dk >= 0 && dk < (LONG)PRY_SYS_LEARN_WIN) ? E->Win[dk] : 0;
                    Out->CteExp = In->Magic11[j];
                }
            }
        }
        if (ok) {
            cteEv = (LONG)usable[k];
            break;
        }
    }
    if (cteEv < 0) {
        PrySysCalibFail(Out, (Out->CteCandidates == 0) ? PRY_SYS_SUB_NO_CTE : PRY_SYS_SUB_CTE_NOT_CONTIG,
                        PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }
    Out->StackArgsContig = 1;

    // ---- trap frame and RAX: over the matched QIP events and the 11-argument event
    nEv = 0;
    for (s = 0; s < n; s++) {
        if (sampleEv[s] >= 0) {
            ev[nEv++] = (ULONG)sampleEv[s];
        }
    }
    ev[nEv++] = (ULONG)cteEv;
    Out->TrapEvents = nEv;
    bestM = -1;
    bestT = 0;
    for (k = 0; k + 4 < PRY_SYS_LEARN_TOP; k++) {
        ULONG v = 0;
        for (i = 0; i < nEv; i++) {
            const UINT64* t = Learn[ev[i]].Top;
            if (PrySysUserVa(t[k]) && t[k + 1] == 0x33 && t[k + 4] == 0x2B && PrySysUserVa(t[k + 3])) {
                v++;
            }
        }
        if (v > bestT) {
            bestT = v;
            bestM = (LONG)k;
        }
    }
    Out->TrapVotes = bestT;
    if (bestM < 0 || bestT + tol < nEv) {
        PrySysCalibFail(Out, PRY_SYS_SUB_TRAP_NOT_FOUND, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }
    Out->RipOff = (LONG)PRY_SYS_LEARN_TOP_BYTES - 8 * bestM;

    bestK = 0;
    bestR = 0;
    for (k = 1; k <= 64 && (LONG)k <= bestM; k++) {
        ULONG v = 0;
        at = bestM - (LONG)k;
        for (i = 0; i < nEv; i++) {
            const PRY_SYS_LEARN* E = &Learn[ev[i]];
            if ((USHORT)E->Top[at] == (USHORT)E->Ssn) {
                v++;
            }
        }
        if (v > bestR) {
            bestR = v;
            bestK = (LONG)k;
        }
    }
    Out->RaxVotes = bestR;
    if (bestK == 0 || bestR + tol < nEv) {
        PrySysCalibFail(Out, PRY_SYS_SUB_RAX_NOT_FOUND, PRY_SYS_R_LEARN_INCONSISTENT);
        return STATUS_UNSUCCESSFUL;
    }
    Out->RaxOff = -bestK;

    Out->ArgUnit = PRY_SYS_ARG_UNIT;
    Out->Ok = TRUE;
    Out->Reason = PRY_SYS_R_OK;
    Out->FailSub = PRY_SYS_SUB_NONE;
    return STATUS_SUCCESS;
}

// First failing refusal, in checklist order. Pure: the harness checks every row of the matrix.
ULONG PrySysRefuseChecks(_In_ ULONG Build, _In_ ULONG AgentUbr, _In_ ULONG RegUbr, _In_ BOOLEAN HvciOn,
                         _In_ BOOLEAN VbsRunning, _In_ BOOLEAN KdOn, _In_ ULONG Flags, _In_ ULONG SlotOffset,
                         _In_ ULONG TableVersion, _In_ ULONG TableVersionExpected, _In_ BOOLEAN LoggerOk)
{
    if (!(Flags & PRY_SYS_ARMF_HAL_ETW_ENABLED)) {
        return PRY_SYS_R_HAL_ETW_DISABLED;
    }
    if (!(Flags & PRY_SYS_ARMF_COST_ACCEPTED)) {
        return PRY_SYS_R_COST_NOT_ACCEPTED;
    }
    if (HvciOn || VbsRunning) {          // MED-6: the driver's own CI query OR the agent's VBS flag
        return PRY_SYS_R_VBS_HVCI_ON;
    }
    if (KdOn) {
        return PRY_SYS_R_KERNEL_DEBUGGER;
    }
    // L-11: the registry UBR is read by the driver; the agent's value must agree with it and with 9457.
    if (Build != PRY_SYS_BUILD || AgentUbr != PRY_SYS_UBR || RegUbr != PRY_SYS_UBR) {
        return PRY_SYS_R_BUILD_NOT_ALLOWLISTED;
    }
    if (!LoggerOk) {
        return PRY_SYS_R_LOGGER_OR_PMC_BUSY;
    }
    if (SlotOffset & 7u) {
        return PRY_SYS_R_BAD_ARG;
    }
    if (SlotOffset != 0 && (SlotOffset < 0x200u || SlotOffset >= 0x520u)) {
        return PRY_SYS_R_BAD_ARG;
    }
    if (TableVersionExpected != 0 && TableVersion != TableVersionExpected) {
        return PRY_SYS_R_TABLE_VERSION;
    }
    return PRY_SYS_R_OK;
}

// ---------------------------------------------------------------- kernel helpers (PASSIVE, no SysLock)

NTSYSAPI PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(PVOID Base);
NTSYSAPI PVOID NTAPI RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage);

typedef struct _PRY_SYS_CI_INFO {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} PRY_SYS_CI_INFO;

// TRUE when code integrity reports hypervisor-enforced code integrity. A failed query is treated as
// HVCI on (fail closed).
static BOOLEAN PrySysHvciOn(VOID)
{
    PRY_SYS_CI_INFO ci;
    ULONG ret = 0;
    NTSTATUS st;

    RtlZeroMemory(&ci, sizeof(ci));
    ci.Length = sizeof(ci);
    st = ZwQuerySystemInformation(PRY_SYS_CLASS_CODEINTEGRITY, &ci, sizeof(ci), &ret);
    if (!NT_SUCCESS(st)) {
        return TRUE;
    }
    return (ci.CodeIntegrityOptions & PRY_SYS_CI_HVCI_BITS) != 0;
}

static ULONG PrySysBuildNumber(VOID)
{
    RTL_OSVERSIONINFOW vi;
    RtlZeroMemory(&vi, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    (void)RtlGetVersion(&vi);
    return vi.dwBuildNumber;
}

// UBR from HKLM at PASSIVE (L-11). Returns 0 when the value cannot be read (refused).
static ULONG PrySysReadUbr(VOID)
{
    HANDLE key = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING path, valueName;
    UCHAR buf[64];
    ULONG got = 0, ubr = 0;
    NTSTATUS st;

    RtlInitUnicodeString(&path, PRY_SYS_KEY_PATH);
    RtlInitUnicodeString(&valueName, L"UBR");
    RtlZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &path;
    oa.Attributes = PRY_SYS_OBJ_ATTR_CASE_INSENSITIVE;
    st = ZwOpenKey(&key, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) {
        return 0;
    }
    st = ZwQueryValueKey(key, &valueName, KeyValuePartialInformation, buf, sizeof(buf), &got);
    ZwClose(key);
    if (NT_SUCCESS(st)) {
        PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (pi->Type == REG_DWORD && pi->DataLength == sizeof(ULONG)) {
            RtlCopyMemory(&ubr, pi->Data, sizeof(ULONG));
        }
    }
    return ubr;
}

static BOOLEAN PrySysInNtExec(ULONG64 Va)
{
    PIMAGE_NT_HEADERS nth = RtlImageNtHeader((PVOID)g_PrySys.NtBase);
    PIMAGE_SECTION_HEADER s;
    ULONG i, n;
    if (!nth) {
        return FALSE;
    }
    n = nth->FileHeader.NumberOfSections;
    s = IMAGE_FIRST_SECTION(nth);
    for (i = 0; i < n; i++) {
        ULONG64 lo = g_PrySys.NtBase + s[i].VirtualAddress;
        ULONG64 hi = lo + max(s[i].Misc.VirtualSize, s[i].SizeOfRawData);
        if ((s[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) && Va >= lo && Va < hi) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN PrySysRangeValid(ULONG64 Va, ULONG64 Len)
{
    ULONG64 p;
    if (!Va || !Len) {
        return FALSE;
    }
    for (p = Va & ~0xFFFull; p < Va + Len; p += PAGE_SIZE) {
        if (!MmIsAddressValid((PVOID)p)) {
            return FALSE;
        }
    }
    return TRUE;
}

static BOOLEAN PrySysResolveNtBase(VOID)
{
    UNICODE_STRING name;
    PVOID anchor, base = NULL;
    PIMAGE_NT_HEADERS nth;

    RtlInitUnicodeString(&name, L"KeBugCheckEx");
    anchor = MmGetSystemRoutineAddress(&name);
    if (anchor == NULL || RtlPcToFileHeader(anchor, &base) == NULL || base == NULL) {
        return FALSE;
    }
    nth = RtlImageNtHeader(base);
    if (nth == NULL) {
        return FALSE;
    }
    g_PrySys.NtBase = (ULONG64)(ULONG_PTR)base;
    g_PrySys.NtEnd = g_PrySys.NtBase + nth->OptionalHeader.SizeOfImage;
    return TRUE;
}

// KiServiceTable and the win32k shadow, by the KiSystemServiceRepeat pattern
//   4C 8D 15 rel32   lea r10, KeServiceDescriptorTable
//   4C 8D 1D rel32   lea r11, KeServiceDescriptorTableShadow
//   F7 ..            test
// Descriptor = { Base, Counters, Limit (ULONG), pad, ArgBytes }. Shadow: Base at +0x20, Count at +0x30,
// ArgBytes at +0x38. The win32k base is kept in W32Base (HIGH-3: it used to be dropped here).
static NTSTATUS PrySysFindTables(VOID)
{
    PIMAGE_NT_HEADERS nth = RtlImageNtHeader((PVOID)g_PrySys.NtBase);
    PIMAGE_SECTION_HEADER s;
    ULONG n, i;

    if (!nth) {
        return STATUS_NOT_FOUND;
    }
    n = nth->FileHeader.NumberOfSections;
    s = IMAGE_FIRST_SECTION(nth);
    for (i = 0; i < n; i++) {
        PUCHAR p, end;
        if (!(s[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) || RtlCompareMemory((PVOID)s[i].Name, (PVOID)".text", 5) != 5) {
            continue;
        }
        p = (PUCHAR)(g_PrySys.NtBase + s[i].VirtualAddress);
        end = p + s[i].Misc.VirtualSize - 16;
        for (; p < end; p++) {
            ULONG64 sdt, shadow, kst, argt, wb, wa;
            ULONG cnt, wc;
            if (p[0] != 0x4C || p[1] != 0x8D || p[2] != 0x15) {
                continue;
            }
            if (p[7] != 0x4C || p[8] != 0x8D || p[9] != 0x1D || p[14] != 0xF7) {
                continue;
            }
            sdt = (ULONG64)(p + 7) + (LONG64)*(LONG UNALIGNED*)(p + 3);
            shadow = (ULONG64)(p + 14) + (LONG64)*(LONG UNALIGNED*)(p + 10);
            if (sdt < g_PrySys.NtBase || sdt + 0x20 > g_PrySys.NtEnd || shadow < g_PrySys.NtBase ||
                shadow + 0x40 > g_PrySys.NtEnd) {
                continue;
            }
            kst = *(ULONG64*)sdt;
            cnt = *(ULONG*)(sdt + 0x10);
            argt = *(ULONG64*)(sdt + 0x18);
            if (kst < g_PrySys.NtBase || kst >= g_PrySys.NtEnd || cnt < 200 || cnt > PRY_SYS_NT_MAX) {
                continue;
            }
            g_PrySys.KiServiceVa = kst;
            g_PrySys.KiServiceRva = (ULONG)(kst - g_PrySys.NtBase);
            g_PrySys.NtCount = cnt;
            RtlZeroMemory(g_PrySys.NtArgBytes, sizeof(g_PrySys.NtArgBytes));
            if (argt >= g_PrySys.NtBase && argt + cnt <= g_PrySys.NtEnd) {
                RtlCopyMemory(g_PrySys.NtArgBytes, (PVOID)argt, cnt);
            }
            wb = *(ULONG64*)(shadow + 0x20);
            wc = *(ULONG*)(shadow + 0x30);
            wa = *(ULONG64*)(shadow + 0x38);
            RtlZeroMemory(g_PrySys.W32ArgBytes, sizeof(g_PrySys.W32ArgBytes));
            g_PrySys.W32Count = 0;
            g_PrySys.W32Base = 0;
            if (wb >= 0xFFFF800000000000ull && wc > 0 && wc <= PRY_SYS_W32_MAX && PrySysRangeValid(wb, (ULONG64)wc * 4)) {
                g_PrySys.W32Count = wc;
                g_PrySys.W32Base = wb;
                if (wa && PrySysRangeValid(wa, wc)) {
                    RtlCopyMemory(g_PrySys.W32ArgBytes, (PVOID)wa, wc);
                }
            }
            return STATUS_SUCCESS;
        }
    }
    return STATUS_NOT_FOUND;
}

static VOID PrySysSortSsdt(VOID)
{
    ULONG i, j;
    for (i = 1; i < g_SsdtCount; i++) {
        PRY_SYS_SSDT_ENT k = g_SsdtTab[i];
        j = i;
        while (j > 0 && g_SsdtTab[j - 1].Target > k.Target) {
            g_SsdtTab[j] = g_SsdtTab[j - 1];
            j--;
        }
        g_SsdtTab[j] = k;
    }
}

// Sorted (target -> SSN) table: nt entries 0..NtCount-1, win32k 0x1000|i (HIGH-3: built from W32Base).
static NTSTATUS PrySysBuildSsdt(VOID)
{
    ULONG i, n = 0;
    LONG* kst = (LONG*)g_PrySys.KiServiceVa;
    LONG* wt;
    ULONG64 w32Base = g_PrySys.W32Base;

    g_SsdtTab = (PRY_SYS_SSDT_ENT*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                    sizeof(PRY_SYS_SSDT_ENT) * (PRY_SYS_NT_MAX + PRY_SYS_W32_MAX), PRY_SYS_POOL_TAG);
    if (!g_SsdtTab) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (i = 0; i < g_PrySys.NtCount; i++) {
        g_SsdtTab[n].Target = g_PrySys.KiServiceVa + (ULONG64)(LONG64)(kst[i] >> 4);
        g_SsdtTab[n].Ssn = i;
        n++;
    }
    g_PrySys.W32Lo = ~0ull;
    g_PrySys.W32Hi = 0;
    if (g_PrySys.W32Count && w32Base) {
        wt = (LONG*)w32Base;
        for (i = 0; i < g_PrySys.W32Count; i++) {
            ULONG64 t = w32Base + (ULONG64)(LONG64)(wt[i] >> 4);
            g_SsdtTab[n].Target = t;
            g_SsdtTab[n].Ssn = 0x1000u | i;
            if (t < g_PrySys.W32Lo) {
                g_PrySys.W32Lo = t;
            }
            if (t > g_PrySys.W32Hi) {
                g_PrySys.W32Hi = t;
            }
            n++;
        }
    } else {
        g_PrySys.W32Lo = g_PrySys.W32Hi = 0;
    }
    g_SsdtCount = n;
    PrySysSortSsdt();
    return STATUS_SUCCESS;
}

static LONG PrySysSsnOf(ULONG64 Target)
{
    LONG lo = 0, hi = (LONG)g_SsdtCount - 1;
    while (lo <= hi) {
        LONG mid = (lo + hi) >> 1;
        if (g_SsdtTab[mid].Target == Target) {
            return (LONG)g_SsdtTab[mid].Ssn;
        }
        if (g_SsdtTab[mid].Target < Target) {
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return -1;
}

// TSC ticks per microsecond, calibrated once per arm (HIGH-2). A 1 ms stall timed with
// KeQueryPerformanceCounter; a result outside 0.5-5 ms of wall time leaves the calibration at 0.
static VOID PrySysCalibrateTsc(VOID)
{
    LARGE_INTEGER freq, p0, p1;
    ULONG64 t0, t1, us;

    g_PrySys.TscPerUs = 0;
    p0 = KeQueryPerformanceCounter(&freq);
    t0 = __rdtsc();
    KeStallExecutionProcessor(1000);
    t1 = __rdtsc();
    p1 = KeQueryPerformanceCounter(NULL);
    if (freq.QuadPart <= 0) {
        return;
    }
    us = (ULONG64)((p1.QuadPart - p0.QuadPart) * 1000000LL / freq.QuadPart);
    if (us >= 500 && us <= 5000 && t1 > t0) {
        g_PrySys.TscPerUs = (ULONG)((t1 - t0) / us);
    }
}

// ---------------------------------------------------------------- barrier, rundown, quiesce

static ULONG_PTR PrySysBarrierWorker(ULONG_PTR Context)
{
    UNREFERENCED_PARAMETER(Context);
    return 0;
}

// Runs a no-op on every processor and returns when all have run it. It orders the slot write-back for
// the processors. It does NOT wait for a forwarder that is mid-call on another CPU: the IPI can
// interrupt DISPATCH-level code, so it returns while a hook is still inside. The proof that no
// forwarder is still running is the rundown counter (PrySysDrainWait), MED-2.
static VOID PrySysBarrier(VOID)
{
    (void)KeIpiGenericCall(PrySysBarrierWorker, 0);
}

static LONG64 PrySysInflightSum(VOID)
{
    LONG64 sum = 0;
    ULONG c;
    for (c = 0; c < PRY_SYS_CPU_CELLS; c++) {                // every CPU cell and the shared one
        sum += g_PrySys.Cpu[c].Inflight;
    }
    return sum;
}

// Waits for the rundown to reach zero, up to LimitMs. PASSIVE, NO SysLock held. Returns the count still
// in flight (0 when clean).
static LONG64 PrySysDrainWait(ULONG LimitMs)
{
    ULONG waited = 0;
    for (;;) {
        LONG64 sum = PrySysInflightSum();
        if (sum <= 0 || waited >= LimitMs) {
            return sum;
        }
        {
            LARGE_INTEGER t;
            t.QuadPart = -10000LL * PRY_SYS_DRAIN_STEP_MS;
            KeDelayExecutionThread(KernelMode, FALSE, &t);
        }
        waited += PRY_SYS_DRAIN_STEP_MS;
    }
}

// The unlocked WAIT step shared by restore and commit (PASSIVE, NO SysLock held): the barrier, the
// bounded rundown wait (the proof), then a short tail on the return path. Returns the count left.
static LONG64 PrySysQuiesceUnlocked(VOID)
{
    LONG64 left;
    LARGE_INTEGER t;
    PrySysBarrier();
    left = PrySysDrainWait(PRY_SYS_DRAIN_LIMIT_MS);
    t.QuadPart = -10000LL * PRY_SYS_DRAIN_TAIL_MS;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
    return left;
}

// ---------------------------------------------------------------- restore (BEGIN / WAIT / END) and free

// BEGIN, under SysLock: writes the slot back with one compare-exchange and disables the hook. Sets Busy
// when the caller must run the unlocked WAIT. Returns TRUE in that case.
static BOOLEAN PrySysRestoreBeginLocked(VOID)
{
    if (g_PrySys.State != PRY_SYS_STATE_DISARMED && g_PrySys.Slot != NULL) {
        BOOLEAN ok;
        InterlockedExchange(&g_PrySys.HookLive, 0);          // new calls forward without work
        g_PrySys.Mode = 0;
        KeMemoryBarrier();
        ok = (InterlockedCompareExchangePointer(g_PrySys.Slot, g_PrySys.Orig, g_PrySys.Forwarder) == g_PrySys.Forwarder);
        if (!ok) {
            PrySysLog("syscall: slot changed by another writer; not restoring over it (orig=%llx)", (ULONG64)(ULONG_PTR)g_PrySys.Orig, 0);
        }
        g_PrySys.Refs = 0;
        InterlockedExchange(&g_PrySys.Busy, 1);
        return TRUE;
    }
    if (g_PrySys.Stuck) {
        InterlockedExchange(&g_PrySys.Busy, 1);              // a STUCK subsystem is re-drained on every disarm
        return TRUE;
    }
    return FALSE;
}

// END, under SysLock: DISARMED, or STUCK when the rundown did not drain (memory kept, MED-1).
static VOID PrySysRestoreEndLocked(_In_ LONG64 Left)
{
    g_PrySys.Mode = 0;
    g_PrySys.Calib.Ok = FALSE;
    g_PrySys.ArgUnit = 0;
    g_PrySys.State = PRY_SYS_STATE_DISARMED;
    g_PrySys.Refs = 0;
    InterlockedExchange(&g_PrySys.BlocksWanted, 0);
    PryTraceSysSetArmDeadline(0, 0);                         // L-1: a restored arm carries no lease
    PryTraceSysReleaseBlocks();                              // takes CtlLock (SysLock -> CtlLock)
    if (Left != 0) {
        g_PrySys.Stuck = TRUE;
        g_PrySys.LastReason = PRY_SYS_R_STUCK;
        PrySysLog("syscall: STUCK: %llu hook calls still in flight after the barrier; memory kept", (ULONG64)Left, 0);
    } else {
        if (g_PrySys.Stuck) {
            PrySysLog("syscall: STUCK cleared: rundown drained", 0, 0);
        }
        g_PrySys.Stuck = FALSE;
        PrySysLog("syscall: slot restored, drain clean", 0, 0);
    }
    InterlockedExchange(&g_PrySys.Busy, 0);
}

// Frees the decode thread, the staging ring and the tables. Caller holds SysLock. Never frees while
// STUCK (MED-1). The decode join is safe under SysLock: the decode path never takes it.
static VOID PrySysFreeResourcesLocked(VOID)
{
    if (g_PrySys.Stuck) {
        return;
    }
    PrySysDecodeStopAndJoin();
    PrySysStageFree();
    if (g_SsdtTab) {
        ExFreePoolWithTag(g_SsdtTab, PRY_SYS_POOL_TAG);
        g_SsdtTab = NULL;
        g_SsdtCount = 0;
    }
    if (g_PrySys.Learn) {
        ExFreePoolWithTag(g_PrySys.Learn, PRY_SYS_POOL_TAG);
        g_PrySys.Learn = NULL;
    }
    if (g_PrySys.Blocks) {
        ExFreePoolWithTag(g_PrySys.Blocks, PRY_SYS_POOL_TAG);
        g_PrySys.Blocks = NULL;
    }
}

// Entry: SysLock held, and no unlocked phase owns the subsystem (PrySysWaitNotBusyLocked was called).
// Exit: SysLock RELEASED. Restores (when armed or STUCK), waits outside the lock, ends, frees.
// The caller must have made its decision (state, references) under the same SysLock hold, so a START
// cannot slip between the decision and the BEGIN.
static VOID PrySysDisarmFromLocked(VOID)
{
    BOOLEAN need;
    LONG64 left = 0;

    need = PrySysRestoreBeginLocked();
    PrySysUnlock();
    if (need) {
        left = PrySysQuiesceUnlocked();
    }
    PrySysLock();
    if (need) {
        PrySysRestoreEndLocked(left);
    }
    PrySysFreeResourcesLocked();
    PrySysUnlock();
    PrySysLogFlush();
}

// ---------------------------------------------------------------- counter blocks (lock-free)

// A block is LIVE (owned by one process identity), CLAIM (being taken), DIRTY (released; a hook may
// still hold its index) or FREE (zeroed). Claims take FREE blocks only; the refill zeroes DIRTY blocks
// only after the rundown reads zero (F10, F14).
ULONG PrySysBlockClaim(_In_ UINT32 Pid, _In_ UINT64 CreateTime)
{
    ULONG b;
    if (g_PrySys.Blocks == NULL) {
        return PRY_SYS_BLOCK_NONE;
    }
    for (b = 0; b < PRY_SYS_BLOCKS; b++) {
        PRY_SYS_CNT_BLOCK* blk = &g_PrySys.Blocks[b];
        if (InterlockedCompareExchange(&blk->Owner, PRY_SYS_BLOCK_CLAIM, PRY_SYS_BLOCK_FREE) == PRY_SYS_BLOCK_FREE) {
            blk->Pid = Pid;
            blk->CreateTime = CreateTime;
            KeMemoryBarrier();
            InterlockedExchange(&blk->Owner, PRY_SYS_BLOCK_LIVE);
            return b;
        }
    }
    InterlockedIncrement64(&g_PrySys.StatBlockOverflow);
    return PRY_SYS_BLOCK_NONE;
}

// A released block becomes DIRTY. It is not zeroed here: a hook that read its index before the release
// may still increment it, and undoes that increment on its post-check.
VOID PrySysBlockRelease(_In_ ULONG Block)
{
    if (g_PrySys.Blocks == NULL || Block >= PRY_SYS_BLOCKS) {
        return;
    }
    InterlockedCompareExchange(&g_PrySys.Blocks[Block].Owner, PRY_SYS_BLOCK_DIRTY, PRY_SYS_BLOCK_LIVE);
}

// Zeroes DIRTY blocks and makes them FREE. Called at START under SysLock, NOT under CtlLock (F14).
// Proof: a hook touches a block only after it read the block LIVE, and it is counted in the rundown
// from before that read until after its undo. The DIRTY mark happened under CtlLock before this call,
// so a zero rundown sample taken now means every hook that could still hold the old index has left.
// A hook that starts later sees DIRTY and does not touch the block. A non-zero sample defers the refill
// to the next START (no wait, no lock held across a wait).
static VOID PrySysBlocksRefill(VOID)
{
    ULONG b;
    if (g_PrySys.Blocks == NULL) {
        return;
    }
    if (PrySysInflightSum() != 0) {
        return;
    }
    for (b = 0; b < PRY_SYS_BLOCKS; b++) {
        PRY_SYS_CNT_BLOCK* blk = &g_PrySys.Blocks[b];
        if (InterlockedCompareExchange(&blk->Owner, PRY_SYS_BLOCK_CLAIM, PRY_SYS_BLOCK_DIRTY) == PRY_SYS_BLOCK_DIRTY) {
            RtlZeroMemory((PVOID)blk->Cnt, sizeof(blk->Cnt));
            blk->Total = 0;
            blk->Pid = 0;
            blk->CreateTime = 0;
            KeMemoryBarrier();
            InterlockedExchange(&blk->Owner, PRY_SYS_BLOCK_FREE);
        }
    }
}

UINT32 PrySysSupportedClassBits(VOID)
{
    LONG st = g_PrySys.State;
    if (g_PrySys.Stuck || InterlockedCompareExchange(&g_PrySys.Busy, 0, 0) != 0) {
        return 0u;
    }
    return (st == PRY_SYS_STATE_PENDING || st == PRY_SYS_STATE_HELD) ? (UINT32)PRY_SYS_CLASS_ANY : 0u;
}

BOOLEAN PrySysBlocksWanted(VOID)
{
    return g_PrySys.BlocksWanted != 0;
}

BOOLEAN PrySysIsStuck(VOID)
{
    return g_PrySys.Stuck ? TRUE : FALSE;
}

VOID PrySysNoteRefusal(_In_ ULONG Reason)
{
    g_PrySys.LastReason = Reason;
}

// ---------------------------------------------------------------- hook

// Finds the SysCallEnter frame: [HookId][header][x][service routine] on the kernel stack above Frame.
// The first match from the frame upward is the nearest one to the reserve call (L-16).
static BOOLEAN PrySysScan(PVOID Frame, UINT64** PHit, ULONG* PHitIdx, LONG* PSsn, ULONG_PTR* PHigh, ULONG_PTR* PLow)
{
    ULONG_PTR lo, hi;
    ULONG64* p = (ULONG64*)Frame;
    ULONG64* end;
    ULONG i, n;

    IoGetStackLimits(&lo, &hi);                          // MED-3: see the note at the top of this file
    if ((ULONG_PTR)p < lo || (ULONG_PTR)p >= hi) {
        return FALSE;
    }
    end = (ULONG64*)min(hi, (ULONG_PTR)p + PRY_SYS_SCAN_BYTES);
    n = (ULONG)(end - p);
    for (i = 0; i + 3 < n; i++) {
        ULONG hdr;
        ULONG64 v;
        LONG ssn;
        if ((USHORT)p[i] != (USHORT)g_PrySys.HookId) {
            continue;
        }
        hdr = (ULONG)p[i + 1];
        if (hdr != g_PrySys.HeaderA && hdr != g_PrySys.HeaderB) {
            continue;
        }
        v = p[i + 3];
        if (!((v >= g_PrySys.NtBase && v < g_PrySys.NtEnd) || (g_PrySys.W32Hi && v >= g_PrySys.W32Lo && v <= g_PrySys.W32Hi))) {
            continue;
        }
        ssn = PrySysSsnOf(v);
        if (ssn >= 0) {
            *PHit = &p[i + 3];
            *PHitIdx = i + 3;
            *PSsn = ssn;
            *PHigh = hi;
            *PLow = lo;
            return TRUE;
        }
    }
    return FALSE;
}

// Learn capture for one calibration-thread event: stack window from hit-3 and the top-relative window.
// Round 4: the window keeps only the calibration's own SSNs (NtQueryInformationProcess and NtCreateThreadEx), so
// the other syscalls of the calibration thread (the COMMIT-side CONFIG call, logging, gRPC) take no slot and cannot
// push a sample out. Every other event is counted (WinOther, per SSN for the first distinct few) and dropped. The
// counters are per window: reset at LEARN, read at COMMIT under SysLock after the learn writers have stopped.
static VOID PrySysLearnNoteOther(_In_ ULONG Ssn)
{
    ULONG k;
    InterlockedIncrement(&g_PrySys.WinOther);
    for (k = 0; k < g_PrySys.WinOtherDistinct; k++) {
        if (g_PrySys.WinOtherSsn[k] == Ssn) {
            g_PrySys.WinOtherCnt[k]++;
            return;
        }
    }
    if (g_PrySys.WinOtherDistinct < PRY_SYS_LEARN_OTHER_MAX) {
        g_PrySys.WinOtherSsn[g_PrySys.WinOtherDistinct] = Ssn;
        g_PrySys.WinOtherCnt[g_PrySys.WinOtherDistinct] = 1;
        g_PrySys.WinOtherDistinct++;
    }
}

static VOID PrySysLearnCapture(UINT64 Ra, PVOID Frame)
{
    UINT64* hit = NULL;
    ULONG hitIdx = 0;
    LONG ssn = -1;
    ULONG_PTR hi = 0, lo = 0;
    LONG idx;
    PRY_SYS_LEARN* L;
    BOOLEAN ok;
    ULONG j;

    if (g_PrySys.Learn == NULL) {
        return;
    }
    InterlockedIncrement(&g_PrySys.WinSeen);              // a calibration-thread event that passed the HookId check
    InterlockedIncrement64(&g_PrySys.StatLearn);
    ok = PrySysScan(Frame, &hit, &hitIdx, &ssn, &hi, &lo);
    if (!ok) {
        InterlockedIncrement(&g_PrySys.WinScanMiss);
        InterlockedIncrement64(&g_PrySys.StatScanMiss);
        return;
    }
    if (ssn != (LONG)g_PrySys.SsnQip && ssn != (LONG)g_PrySys.SsnCreateThreadEx) {
        PrySysLearnNoteOther((ULONG)ssn);
        return;
    }
    idx = InterlockedIncrement(&g_PrySys.LearnCount) - 1;
    if (idx < 0 || idx >= PRY_SYS_LEARN_WINDOW_MAX) {
        InterlockedDecrement(&g_PrySys.LearnCount);       // the window stays at its size; the event is counted
        InterlockedIncrement(&g_PrySys.WinOverflow);
        return;
    }
    L = &g_PrySys.Learn[idx];
    RtlZeroMemory(L, sizeof(*L));
    L->Ra = Ra;
    L->Ssn = ssn;
    L->Valid = 1u;
    for (j = 0; j < PRY_SYS_LEARN_WIN; j++) {
        UINT64* a = hit - PRY_SYS_LEARN_BEFORE + j;
        L->Win[j] = ((ULONG_PTR)a >= (ULONG_PTR)Frame && (ULONG_PTR)(a + 1) <= hi) ? *a : 0;
    }
    if (hi >= lo + PRY_SYS_LEARN_TOP_BYTES + 8) {
        UINT64* base = (UINT64*)(hi - PRY_SYS_LEARN_TOP_BYTES);
        for (j = 0; j < PRY_SYS_LEARN_TOP; j++) {
            UINT64* a = base + j;
            L->Top[j] = ((ULONG_PTR)(a + 1) <= hi && (ULONG_PTR)a >= lo) ? *a : 0;
        }
    }
    (void)hitIdx;
}

// Identity of a counter block: LIVE and owned by this process identity (pid and create time).
static BOOLEAN PrySysBlockIdentity(_In_ const PRY_SYS_CNT_BLOCK* B, _In_ UINT32 Pid, _In_ UINT64 Ct)
{
    return B->Owner == PRY_SYS_BLOCK_LIVE && B->Pid == Pid && B->CreateTime == Ct;
}

// ---- hot-path helpers (speed review 2026-12-02; docs/plans/2026-12-02-m7-speed-review.md)

// IRQL of the current processor. On x64 KeGetCurrentIrql is a CR8 read; with these WDK headers the driver
// called the exported routine for it, so the hook reads CR8 itself (one instruction, no call).
static __forceinline KIRQL PrySysIrql(VOID)
{
    return (KIRQL)__readcr8();
}

// One statistic of a counter cell. A shared cell has several writers: interlocked. Any other cell is written
// only by its own CPU at exactly DISPATCH_LEVEL, where nothing on that CPU can interleave with the add (see
// PRY_SYS_CPU): a plain add is exact.
static __forceinline VOID PrySysCellAdd(_Inout_ LONG64* Field, _In_ BOOLEAN Shared)
{
    if (Shared) {
        InterlockedIncrement64((volatile LONG64*)Field);
    } else {
        *Field += 1;
    }
}

// MED-4: TRUE when the HookId word at A2 - 10 (bytes A2 - 10 and A2 - 9) may be read. MmIsAddressValid
// answers for the page that holds the address, so the second byte needs its own call only when it is the
// first byte of the next page (the old code always made both calls).
static __forceinline BOOLEAN PrySysHookIdReadable(_In_ ULONG_PTR A2)
{
    ULONG_PTR lo = A2 - 10;

    if (!MmIsAddressValid((PVOID)lo)) {
        return FALSE;
    }
    if (((lo + 1) & (PAGE_SIZE - 1)) == 0 && !MmIsAddressValid((PVOID)(lo + 1))) {
        return FALSE;
    }
    return TRUE;
}

// LEARN: calibration-thread events only. An event whose ETW record cannot be read or carries another
// HookId is counted (WinHookMiss): a missing sample is then explained in the refusal log. Not inlined:
// the committed path keeps a small frame.
__declspec(noinline)
static VOID PrySysOnLearn(UINT64 Ra, PVOID Frame, ULONG_PTR A2)
{
    UINT32 tid = (UINT32)(ULONG_PTR)PsGetCurrentThreadId();

    if (tid != g_PrySys.CalibTid || Ra == 0) {
        return;
    }
    if (A2 < PRY_SYS_KERNEL_VA_FLOOR || !PrySysHookIdReadable(A2)) {   // MED-4
        InterlockedIncrement(&g_PrySys.WinHookMiss);
        return;
    }
    if ((USHORT)(*(volatile USHORT*)(A2 - 10)) != (USHORT)g_PrySys.HookId) {
        InterlockedIncrement(&g_PrySys.WinHookMiss);
        return;
    }
    PrySysLearnCapture(Ra, Frame);
}

// The committed hook's work for a TRACKED process (the PID-set filter already matched). DISPATCH_LEVEL.
// Not inlined: the untracked path, which every syscall of the machine takes, keeps a small frame.
__declspec(noinline)
static VOID PrySysOnTracked(_In_ PVOID Frame, _In_ ULONG_PTR A2, _In_ PEPROCESS Proc, _In_ UINT32 Mask,
                            _In_ ULONG Blk, _In_reads_(PRY_TRACE_MAX_SESSIONS) const UINT32* Gen)
{
    UINT32 tid, pid;
    UINT64 ct;

    // MED-4: the ETW record is touched only here, after the filter.
    if (!PrySysHookIdReadable(A2)) {
        return;
    }
    if ((USHORT)(*(volatile USHORT*)(A2 - 10)) != (USHORT)g_PrySys.HookId) {
        InterlockedIncrement64(&g_PrySys.StatOtherHookIds);
        return;
    }
    tid = (UINT32)(ULONG_PTR)PsGetCurrentThreadId();
    pid = (UINT32)(ULONG_PTR)PsGetCurrentProcessId();
    ct = (UINT64)PsGetProcessCreateTimeQuadPart(Proc);
    {
        {
            UINT64* hit = NULL;
            ULONG hitIdx = 0;
            LONG ssn = -1;
            ULONG_PTR hi = 0, lo = 0;
            UINT64 rip = 0, rsp = 0, rax = 0, cs = 0, ss = 0;
            ULONG flags = PRY_SYS_EF_ARGS;
            ULONG ci, argc, rawArgc, j, policy;
            UINT64 args[PRY_SYS_ARGS_MAX];

            if (!PrySysScan(Frame, &hit, &hitIdx, &ssn, &hi, &lo)) {
                InterlockedIncrement64(&g_PrySys.StatScanMiss);
                return;
            }
            ci = PrySysCntIndex((ULONG)ssn);
            // Trap frame, top-relative (CS 0x33 and SS 0x2B are required, L-14). Absent or out of range:
            // unproven, so the call is treated as kernel mode and excluded.
            if (g_PrySys.Calib.RipOff > 0) {
                UINT64* r = (UINT64*)(hi - (ULONG_PTR)g_PrySys.Calib.RipOff);
                if ((ULONG_PTR)r >= (ULONG_PTR)Frame && (ULONG_PTR)(r + 5) <= hi) {
                    rip = r[0];
                    cs = r[1];
                    rsp = r[3];
                    ss = r[4];
                    if (g_PrySys.Calib.RaxOff < 0 && (ULONG_PTR)(r + g_PrySys.Calib.RaxOff) >= (ULONG_PTR)Frame) {
                        rax = r[g_PrySys.Calib.RaxOff];
                        if (cs == 0x33 && ss == 0x2B) {
                            flags |= PRY_SYS_EF_TRAP;
                        }
                    }
                }
            }
            if (!(flags & PRY_SYS_EF_TRAP) || (USHORT)rax != (USHORT)ssn) {
                // A nested kernel-mode Zw* call (RAX is the outer SSN), or no proof: never a process syscall.
                InterlockedIncrement64(&g_PrySys.StatKmode);
                return;
            }
            flags |= PRY_SYS_EF_USER;
            if (ssn & 0x1000) {
                flags |= PRY_SYS_EF_W32K;
            }
            // F1: the unit is the calibrated one (PRY_SYS_ARG_UNIT on this build; ArgUnit is 0 until commit).
            rawArgc = (ssn & 0x1000) ? 4 + (ULONG)g_PrySys.W32ArgBytes[((ULONG)ssn) & 0x7FF] / g_PrySys.ArgUnit
                                     : 4 + (ULONG)g_PrySys.NtArgBytes[(ULONG)ssn] / g_PrySys.ArgUnit;
            argc = rawArgc;
            if (argc > PRY_SYS_ARGS_VERIFIED) {                  // contiguity is verified through arg 11 only
                argc = PRY_SYS_ARGS_VERIFIED;
                flags |= PRY_SYS_EF_ARGS_CAPPED;
            }
            RtlZeroMemory(args, sizeof(args));
            for (j = 0; j < argc; j++) {
                LONG rel;                 // qword offset from the service-routine slot (hit)
                UINT64* a;
                if (j < 4) {
                    rel = g_PrySys.Calib.ArgOff[j];
                } else if (j == 4 || g_PrySys.Calib.StackArgsContig) {
                    rel = g_PrySys.Calib.ArgOff[4] + (LONG)(j - 4);
                } else {
                    break;
                }
                a = hit + rel;
                if ((ULONG_PTR)a >= (ULONG_PTR)Frame && (ULONG_PTR)(a + 1) <= hi) {
                    args[j] = *a;
                }
            }
            policy = g_PrySys.Policy[ci];
            if (policy == PRY_SYS_POLICY_COUNT || policy > PRY_SYS_POLICY_OBJECT) {
                if (Blk != PRY_SYS_BLOCK_NONE && Blk < PRY_SYS_BLOCKS && ci < PRY_SYS_CNT_SLOTS) {
                    PRY_SYS_CNT_BLOCK* b = &g_PrySys.Blocks[Blk];
                    // L-9 and F10: the block must belong to this process identity. The check is made before
                    // the increment and again after it; a block released in between is undone.
                    if (PrySysBlockIdentity(b, pid, ct)) {
                        InterlockedIncrement64(&b->Cnt[ci]);
                        InterlockedIncrement64(&b->Total);
                        if (!PrySysBlockIdentity(b, pid, ct)) {
                            InterlockedDecrement64(&b->Cnt[ci]);
                            InterlockedDecrement64(&b->Total);
                            InterlockedIncrement64(&g_PrySys.StatBlockStale);
                        }
                    } else {
                        InterlockedIncrement64(&g_PrySys.StatBlockStale);
                    }
                }
                InterlockedIncrement64(&g_PrySys.StatCounted);
                return;
            }
            // STORE / OBJECT: stage the synchronous capture for the decode thread, with the generations
            // captured by the tracked-set read (MED-5).
            PrySysStageEvent(pid, tid, ct, (ULONG)ssn, flags, rip, rsp, Mask, Gen, (UINT8)argc, args,
                             (UCHAR)policy, g_PrySys.DecodeKind[ci], g_PrySys.ObjectOp[ci],
                             g_PrySys.ObjectVerb[ci], (UCHAR)PrySysIrql());
        }
    }
}

// The hook work. Called by the forwarder at DISPATCH_LEVEL only (the PMC path). Order (speed review): the
// cheap rejects first, then the PID-set filter, and only for a tracked process the ETW record check
// (MmIsAddressValid) and everything else. The untracked path, which every syscall of the machine takes,
// makes no MmIsAddressValid call, no thread-id call and no interlocked operation.
static __forceinline VOID PrySysOnEnter(UINT64 Ra, PVOID Frame, ULONG_PTR A2, _Inout_ PRY_SYS_CPU* Pc,
                                        BOOLEAN Shared)
{
    ULONG mode = (ULONG)g_PrySys.Mode;
    UINT32 mask = 0;
    UINT32 gen[PRY_TRACE_MAX_SESSIONS];
    ULONG blk = PRY_SYS_BLOCK_NONE;
    PEPROCESS proc;

    if (mode != 2) {
        if (mode == 1) {
            PrySysOnLearn(Ra, Frame, A2);
        }
        return;
    }
    if (Ra != g_PrySys.Calib.CallerRa || g_PrySys.ArgUnit == 0) {
        return;
    }
    PrySysCellAdd(&Pc->CallerMatch, Shared);
    if (A2 < PRY_SYS_KERNEL_VA_FLOOR) {
        return;
    }
    // PID-set filter first: the lock-free tracked-set read (Trace.c). Nothing below runs for other processes.
    proc = PsGetCurrentProcess();
    if (!PryTraceSysTrackedMask(proc, PRY_SYS_CLASS_ANY, &mask, &blk, gen) || mask == 0) {
        PrySysCellAdd(&Pc->FilteredOut, Shared);
        return;
    }
    PrySysOnTracked(Frame, A2, proc, mask, blk, gen);
}

// The forwarder. The slot holds this address while armed. The rundown counter is taken at ANY IRQL, always
// interlocked: the cell is fixed at entry and the same cell is decremented at exit, so the sum stays exact
// even if the thread migrates between the two (F4). The work itself runs only at DISPATCH_LEVEL. A call at
// exactly DISPATCH_LEVEL on a CPU inside the table uses that CPU's cell, whose statistics only this CPU
// writes; every other call uses the shared cell (see PRY_SYS_CPU).
__declspec(noinline)
static ULONG_PTR PrySysForward(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6)
{
    PVOID ra = _ReturnAddress();
    PVOID frame = _AddressOfReturnAddress();
    KIRQL irql = PrySysIrql();
    ULONG cpu = KeGetCurrentProcessorIndex();
    BOOLEAN shared = (irql != DISPATCH_LEVEL || cpu >= PRY_SYS_MAX_CPUS) ? TRUE : FALSE;
    PRY_SYS_CPU* pc = &g_PrySys.Cpu[shared ? PRY_SYS_CPU_SHARED : cpu];
    ULONG_PTR ret;

    InterlockedIncrement64(&pc->Inflight);
    PrySysCellAdd(&pc->Calls, shared);
    if (irql == DISPATCH_LEVEL && g_PrySys.HookLive) {
        PrySysOnEnter((UINT64)(ULONG_PTR)ra, frame, a2, pc, shared);
    }
    ret = ((PRY_SYS_FN6)g_PrySys.Orig)(a1, a2, a3, a4, a5, a6);
    InterlockedDecrement64(&pc->Inflight);
    return ret;
}

// ---------------------------------------------------------------- ARM: LEARN and COMMIT

// Phase LEARN, under SysLock. Every refusal and table check runs BEFORE the slot is touched. The decode
// thread is created here, under the lock, before the slot is written (F8): a failure after that point
// joins the thread through the free path, so no free can miss a running thread.
static NTSTATUS PrySysArmLearnLocked(_In_ const PRY_SYS_ARM_IN* In, _Out_ PRY_SYS_ARM_OUT* Out,
                                     ULONG Build, ULONG RegUbr, BOOLEAN Hvci, BOOLEAN Kd)
{
    ULONG reason;
    PVOID table = NULL;
    PVOID volatile* slot;
    PVOID cur;
    ULONG slotOffset;
    UNICODE_STRING tname;
    NTSTATUS st;

    if (g_PrySys.Stuck) {
        g_PrySys.LastReason = PRY_SYS_R_STUCK;
        Out->Reason = PRY_SYS_R_STUCK;
        return STATUS_DEVICE_BUSY;
    }
    if (g_PrySys.State != PRY_SYS_STATE_DISARMED) {
        g_PrySys.LastReason = PRY_SYS_R_ALREADY_ARMED;
        Out->Reason = PRY_SYS_R_ALREADY_ARMED;
        return STATUS_DEVICE_BUSY;
    }
    if (In->SessionId < 1 || In->SessionId > PRY_TRACE_MAX_SESSIONS || In->CalibTid == 0 || In->SsnQip == 0 ||
        In->SsnCreateThreadEx == 0 || In->SsnQip == In->SsnCreateThreadEx || In->Reserved[0] != 0 ||
        In->Reserved[1] != 0) {
        g_PrySys.LastReason = PRY_SYS_R_BAD_ARG;
        Out->Reason = PRY_SYS_R_BAD_ARG;
        return STATUS_INVALID_PARAMETER;
    }
    slotOffset = In->SlotOffset ? In->SlotOffset : PRY_SYS_SLOT_DEFAULT;
    Out->SlotOffset = slotOffset;

    RtlInitUnicodeString(&tname, PRY_SYS_ROUTINE_NAME_TABLE);
    table = MmGetSystemRoutineAddress(&tname);
    if (table == NULL) {
        g_PrySys.LastReason = PRY_SYS_R_CALIBRATION_FAILED;
        Out->Reason = PRY_SYS_R_CALIBRATION_FAILED;
        Out->Stage = PRY_SYS_STAGE_STATIC;
        return STATUS_NOT_FOUND;
    }
    g_PrySys.TableVersion = *(volatile ULONG*)table;
    reason = PrySysRefuseChecks(Build, In->Ubr, RegUbr, Hvci, (In->Flags & PRY_SYS_ARMF_VBS_RUNNING) != 0, Kd,
                                In->Flags, slotOffset, g_PrySys.TableVersion, In->TableVersion,
                                (In->Flags & PRY_SYS_ARMF_LOGGER_OK) != 0);
    if (reason != PRY_SYS_R_OK) {
        g_PrySys.LastReason = reason;
        Out->Reason = reason;
        PrySysLog("syscall: arm refused: reason=%llu build=%llu", reason, Build);
        return (reason == PRY_SYS_R_BAD_ARG) ? STATUS_INVALID_PARAMETER : STATUS_NOT_SUPPORTED;
    }
    if (!PrySysResolveNtBase()) {
        Out->Reason = PRY_SYS_R_CALIBRATION_FAILED;
        Out->Stage = PRY_SYS_STAGE_STATIC;
        g_PrySys.LastReason = PRY_SYS_R_CALIBRATION_FAILED;
        return STATUS_NOT_SUPPORTED;
    }
    slot = (PVOID volatile*)((PUCHAR)table + slotOffset);
    cur = *slot;
    if (!PrySysInNtExec((ULONG64)(ULONG_PTR)cur)) {
        Out->Reason = PRY_SYS_R_SLOT_NOT_ORIGINAL;
        Out->Stage = PRY_SYS_STAGE_STATIC;
        g_PrySys.LastReason = PRY_SYS_R_SLOT_NOT_ORIGINAL;
        return STATUS_NOT_SUPPORTED;
    }
    st = PrySysFindTables();
    // F1: the NtCreateThreadEx table entry must carry its 7 stack arguments at the calibrated unit. Any other
    // unit (another build) fails closed here, before the slot is touched.
    if (!NT_SUCCESS(st) || In->SsnCreateThreadEx >= g_PrySys.NtCount ||
        g_PrySys.NtArgBytes[In->SsnCreateThreadEx] != 7u * PRY_SYS_ARG_UNIT) {
        Out->Reason = PRY_SYS_R_CALIBRATION_FAILED;   // no table, or NtCreateThreadEx is not 11 arguments at this unit
        Out->Stage = PRY_SYS_STAGE_STATIC;
        g_PrySys.LastReason = PRY_SYS_R_CALIBRATION_FAILED;
        return STATUS_NOT_SUPPORTED;
    }
    if (!NT_SUCCESS(PrySysBuildSsdt())) {
        Out->Reason = PRY_SYS_R_CALIBRATION_FAILED;
        Out->Stage = PRY_SYS_STAGE_STATIC;
        g_PrySys.LastReason = PRY_SYS_R_CALIBRATION_FAILED;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    g_PrySys.Learn = (PRY_SYS_LEARN*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                        sizeof(PRY_SYS_LEARN) * PRY_SYS_LEARN_WINDOW_MAX, PRY_SYS_POOL_TAG);
    g_PrySys.Blocks = (PRY_SYS_CNT_BLOCK*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                        sizeof(PRY_SYS_CNT_BLOCK) * PRY_SYS_BLOCKS, PRY_SYS_POOL_TAG);
    if (g_PrySys.Learn == NULL || g_PrySys.Blocks == NULL || !NT_SUCCESS(PrySysStageAlloc())) {
        PrySysFreeResourcesLocked();
        Out->Reason = PRY_SYS_R_CALIBRATION_FAILED;
        Out->Stage = PRY_SYS_STAGE_STATIC;
        g_PrySys.LastReason = PRY_SYS_R_CALIBRATION_FAILED;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_PrySys.Blocks, sizeof(PRY_SYS_CNT_BLOCK) * PRY_SYS_BLOCKS);   // every block FREE, counters zero
    RtlZeroMemory(g_PrySys.Policy, sizeof(g_PrySys.Policy));   // COUNT_ONLY until the agent configures
    RtlZeroMemory(g_PrySys.DecodeKind, sizeof(g_PrySys.DecodeKind));
    RtlZeroMemory(g_PrySys.ObjectOp, sizeof(g_PrySys.ObjectOp));
    RtlZeroMemory(g_PrySys.ObjectVerb, sizeof(g_PrySys.ObjectVerb));
    g_PrySys.PolicyStore = 0;
    g_PrySys.HookId = In->HookId ? In->HookId : PRY_SYS_HOOKID_SYSCALL_ENTER;
    g_PrySys.HeaderA = In->HeaderA ? In->HeaderA : PRY_SYS_HEADER_A;
    g_PrySys.HeaderB = In->HeaderB ? In->HeaderB : PRY_SYS_HEADER_B;
    g_PrySys.SsnCreateThreadEx = In->SsnCreateThreadEx;
    g_PrySys.Build = Build;
    g_PrySys.Ubr = RegUbr;
    g_PrySys.ArgUnit = 0;                                // published at COMMIT, after the layout is proven
    PrySysCalibrateTsc();
    g_PrySys.SlotOffset = slotOffset;
    g_PrySys.Slot = slot;
    g_PrySys.Orig = cur;
    g_PrySys.Forwarder = (PVOID)PrySysForward;
    g_PrySys.OrigRva = (ULONG)((ULONG64)(ULONG_PTR)cur - g_PrySys.NtBase);
    g_PrySys.LearnCount = 0;
    g_PrySys.SsnQip = In->SsnQip;
    g_PrySys.WinSeen = 0;
    g_PrySys.WinScanMiss = 0;
    g_PrySys.WinOther = 0;
    g_PrySys.WinHookMiss = 0;
    g_PrySys.WinOverflow = 0;
    g_PrySys.WinOtherDistinct = 0;
    RtlZeroMemory(g_PrySys.WinOtherSsn, sizeof(g_PrySys.WinOtherSsn));
    RtlZeroMemory(g_PrySys.WinOtherCnt, sizeof(g_PrySys.WinOtherCnt));
    g_PrySys.CalibFailSub = 0;
    g_PrySys.CalibMatched = 0;
    g_PrySys.CalibOutliers = 0;
    g_PrySys.CalibTid = In->CalibTid;
    g_PrySys.CalibPid = In->CalibPid;
    g_PrySys.Calib.Ok = FALSE;

    // F8: the decode thread exists before the slot is written. A failure here leaves nothing installed.
    st = PrySysDecodeStart();
    if (!NT_SUCCESS(st)) {
        PrySysFreeResourcesLocked();
        Out->Reason = PRY_SYS_R_CALIBRATION_FAILED;
        Out->Stage = PRY_SYS_STAGE_STATIC;
        g_PrySys.LastReason = PRY_SYS_R_CALIBRATION_FAILED;
        return st;
    }
    g_PrySys.Mode = 1;
    InterlockedExchange(&g_PrySys.HookLive, 1);
    KeMemoryBarrier();
    if (InterlockedCompareExchangePointer(slot, g_PrySys.Forwarder, cur) != cur) {
        InterlockedExchange(&g_PrySys.HookLive, 0);
        g_PrySys.Mode = 0;
        PrySysFreeResourcesLocked();                     // joins the decode thread created above
        g_PrySys.LastReason = PRY_SYS_R_SLOT_NOT_ORIGINAL;
        Out->Reason = PRY_SYS_R_SLOT_NOT_ORIGINAL;
        Out->Stage = PRY_SYS_STAGE_STATIC;
        return STATUS_RETRY;
    }
    g_PrySys.ArmSession = In->SessionId;
    g_PrySys.ArmGen++;                                   // L-1/L-2: this LEARN window is generation ArmGen
    g_PrySys.State = PRY_SYS_STATE_LEARNING;
    InterlockedExchange(&g_PrySys.Refs, 1);              // the arm reference
    PryTraceSysSetArmDeadline(KeQueryInterruptTime() / 10000ULL + PRY_SYS_ARM_LEASE_MS, g_PrySys.ArmGen);
    Out->NtCount = g_PrySys.NtCount;
    Out->W32Count = g_PrySys.W32Count;
    Out->KiServiceRva = g_PrySys.KiServiceRva;
    Out->OrigRva = g_PrySys.OrigRva;
    Out->Build = Build;
    Out->Ubr = RegUbr;
    Out->Stage = PRY_SYS_STAGE_LEARN;
    Out->Reason = PRY_SYS_R_OK;
    g_PrySys.LastReason = PRY_SYS_R_OK;
    PrySysLog("syscall: learn window open: nt=%llu w32=%llu", g_PrySys.NtCount, g_PrySys.W32Count);
    return STATUS_SUCCESS;
}

// COMMIT, phase 1 under SysLock: checks the state, stops the learn writers (Mode 0) and marks Busy. The
// caller then runs the unlocked rundown wait (F7). Returns TRUE when that wait is needed.
static NTSTATUS PrySysCommitBeginLocked(_In_ const PRY_SYS_ARM_IN* In, _Out_ PRY_SYS_ARM_OUT* Out, _Out_ PBOOLEAN Quiesce)
{
    UNREFERENCED_PARAMETER(In);
    *Quiesce = FALSE;
    Out->Stage = PRY_SYS_STAGE_COMMIT;
    if (g_PrySys.Stuck) {
        g_PrySys.LastReason = PRY_SYS_R_STUCK;
        Out->Reason = PRY_SYS_R_STUCK;
        return STATUS_DEVICE_BUSY;
    }
    if (g_PrySys.State != PRY_SYS_STATE_LEARNING) {
        Out->Reason = PRY_SYS_R_NOT_LEARNED;
        g_PrySys.LastReason = PRY_SYS_R_NOT_LEARNED;
        return STATUS_INVALID_DEVICE_STATE;
    }
    g_PrySys.Mode = 0;                                   // no new learn captures
    KeMemoryBarrier();
    InterlockedExchange(&g_PrySys.Busy, 1);
    *Quiesce = TRUE;
    return STATUS_SUCCESS;
}

// The facts of one COMMIT's analysis, queued under SysLock (written by PrySysLogFlush). About seven lines per arm.
static VOID PrySysLogCalib(_In_ const PRY_SYS_CALIB* c, _In_ ULONG Stored)
{
    ULONG64 v[8];
    ULONG j;

    RtlZeroMemory(v, sizeof(v));
    v[0] = g_PrySys.WinSeen;
    v[1] = Stored;
    v[2] = c->QipUsable;
    v[3] = c->CteUsable;
    v[4] = (ULONG64)g_PrySys.WinOther;
    v[5] = (ULONG64)g_PrySys.WinScanMiss;
    v[6] = (ULONG64)g_PrySys.WinHookMiss;
    v[7] = (ULONG64)g_PrySys.WinOverflow;
    PrySysLogV("syscall: calibration window: seen=%llu stored=%llu qip=%llu cte=%llu other=%llu scanmiss=%llu "
               "hookmiss=%llu overflow=%llu", v);

    RtlZeroMemory(v, sizeof(v));
    v[0] = c->Samples;
    v[1] = c->Matched;
    v[2] = c->Consistent;
    v[3] = c->Outliers;
    v[4] = c->Missing;
    v[5] = c->CallerRa;
    v[6] = c->RaVotes;
    v[7] = c->RaTotal;
    PrySysLogV("syscall: calibration samples=%llu matched=%llu consistent=%llu outliers=%llu missing=%llu "
               "ra=%llx ra_votes=%llu of %llu", v);

    RtlZeroMemory(v, sizeof(v));
    for (j = 0; j < 5; j++) {
        v[j] = (ULONG64)(LONG64)c->ArgOff[j];
    }
    PrySysLogV("syscall: calibration arg offsets from hit: %lld %lld %lld %lld %lld", v);
    for (j = 0; j < 5; j++) {
        v[j] = c->ArgVotes[j];
    }
    PrySysLogV("syscall: calibration arg votes: %llu %llu %llu %llu %llu (of matched samples)", v);
    for (j = 0; j < 5; j++) {
        v[j] = c->ArgTies[j];
    }
    PrySysLogV("syscall: calibration arg tied offsets: %llu %llu %llu %llu %llu (first taken)", v);

    RtlZeroMemory(v, sizeof(v));
    v[0] = c->TrapEvents;
    v[1] = c->TrapVotes;
    v[2] = (ULONG64)(LONG64)c->RipOff;
    v[3] = c->RaxVotes;
    v[4] = (ULONG64)(LONG64)c->RaxOff;
    v[5] = c->ArgFailed;
    PrySysLogV("syscall: calibration trap events=%llu votes=%llu rip_off=%lld rax_votes=%llu rax_off=%lld "
               "arg_failed=%llu", v);

    RtlZeroMemory(v, sizeof(v));
    v[0] = c->CteCandidates;
    v[1] = c->CteBadArg;
    v[2] = c->CteObs;
    v[3] = c->CteExp;
    PrySysLogV("syscall: calibration cte candidates=%llu first_bad_arg=%llu obs=%llx exp=%llx", v);

    if (g_PrySys.WinOtherDistinct != 0) {
        RtlZeroMemory(v, sizeof(v));
        for (j = 0; j < 4 && j < g_PrySys.WinOtherDistinct; j++) {
            v[2 * j] = g_PrySys.WinOtherSsn[j];
            v[2 * j + 1] = g_PrySys.WinOtherCnt[j];
        }
        PrySysLogV("syscall: calibration other ssns (ssn:count, first 4): %llx:%llu %llx:%llu %llx:%llu %llx:%llu", v);
    }
}

// Raw evidence of a REFUSED calibration (round 5): what the first stored NtQueryInformationProcess and NtCreateThreadEx
// events actually hold at the slots the spike layout names (hit+11..14 and hit+21..), what sample 0 expected there, where the
// first user trap frame pattern (CS 0x33, SS 0x2B) sits in the top-relative window, and the slot facts. Real kernel stack
// contents differ from every model, so the next live refusal must be decidable from the log alone. Queued under SysLock,
// written after it is released; one COMMIT writes it at most once (refusals only). Window index of hit is
// PRY_SYS_LEARN_BEFORE; the spike layout puts arg 1..4 at hit+11..14 and arg 5.. at hit+21.
static VOID PrySysLogRawLearn(_In_ const PRY_SYS_ARM_IN* In, _In_ ULONG Count)
{
    ULONG64 v[8];
    ULONG i, k, w;
    const PRY_SYS_LEARN* q = NULL;
    const PRY_SYS_LEARN* c = NULL;

    for (i = 0; i < Count && g_PrySys.Learn != NULL; i++) {
        if (!g_PrySys.Learn[i].Valid) {
            continue;
        }
        if (q == NULL && g_PrySys.Learn[i].Ssn == (LONG)In->SsnQip) {
            q = &g_PrySys.Learn[i];
        }
        if (c == NULL && g_PrySys.Learn[i].Ssn == (LONG)In->SsnCreateThreadEx) {
            c = &g_PrySys.Learn[i];
        }
    }
    RtlZeroMemory(v, sizeof(v));
    v[0] = (ULONG64)(ULONG_PTR)g_PrySys.Slot;
    v[1] = g_PrySys.Slot ? (ULONG64)(ULONG_PTR)*g_PrySys.Slot : 0;
    v[2] = (ULONG64)(ULONG_PTR)g_PrySys.Orig;
    v[3] = (ULONG64)(ULONG_PTR)g_PrySys.Forwarder;
    v[4] = g_PrySys.OrigRva;
    v[5] = g_PrySys.SlotOffset;
    PrySysLogV("syscall: raw slot=%llx now=%llx orig=%llx fwd=%llx orig_rva=%llx slot_off=%llx", v);
    if (q != NULL) {
        w = PRY_SYS_LEARN_BEFORE;
        RtlZeroMemory(v, sizeof(v));
        v[0] = (ULONG64)q->Ra;
        for (k = 0; k < 4; k++) {
            v[1 + k] = q->Win[w + 11 + k];
        }
        v[5] = q->Win[w + 21];
        v[6] = q->Win[w + 22];
        PrySysLogV("syscall: raw qip ev0 ra=%llx hit+11..14=%llx %llx %llx %llx hit+21,22=%llx %llx", v);
        RtlZeroMemory(v, sizeof(v));
        for (k = 0; k < 5; k++) {
            v[k] = In->Magic[0][k];
        }
        PrySysLogV("syscall: raw qip sample0 expected=%llx %llx %llx %llx %llx", v);
        RtlZeroMemory(v, sizeof(v));
        v[0] = (ULONG64)(LONG64)-1;
        for (k = 0; k + 4 < PRY_SYS_LEARN_TOP; k++) {
            if (q->Top[k + 1] == 0x33 && q->Top[k + 4] == 0x2B) {
                v[0] = k;
                v[1] = q->Top[k];
                v[2] = q->Top[k + 3];
                break;
            }
        }
        PrySysLogV("syscall: raw qip ev0 trap pattern at top-window qword=%lld rip=%llx rsp=%llx (-1 = none)", v);
    }
    if (c != NULL) {
        w = PRY_SYS_LEARN_BEFORE;
        RtlZeroMemory(v, sizeof(v));
        v[0] = (ULONG64)c->Ra;
        for (k = 0; k < 7; k++) {
            v[1 + k] = c->Win[w + 21 + k];
        }
        PrySysLogV("syscall: raw cte ev0 ra=%llx hit+21..27=%llx %llx %llx %llx %llx %llx %llx", v);
    }
}

// COMMIT, phase 2 under SysLock, after the rundown wait. F7: the learn storage is read and freed only
// once the rundown has drained (left == 0). Success publishes the committed layout and the arm
// generation; any failure sets *Restore and the caller runs the restore. Clears Busy on every path.
static NTSTATUS PrySysCommitEndLocked(_In_ const PRY_SYS_ARM_IN* In, _Out_ PRY_SYS_ARM_OUT* Out,
                                      _In_ LONG64 Left, _Out_ PBOOLEAN Restore)
{
    PRY_SYS_CALIB calib;
    NTSTATUS st;
    ULONG count, i;

    *Restore = FALSE;
    if (Left != 0) {
        Out->Reason = PRY_SYS_R_STUCK;
        g_PrySys.LastReason = PRY_SYS_R_STUCK;
        *Restore = TRUE;
        InterlockedExchange(&g_PrySys.Busy, 0);
        return STATUS_DEVICE_BUSY;
    }
    count = (ULONG)min(g_PrySys.LearnCount, PRY_SYS_LEARN_WINDOW_MAX);
    Out->LearnEvents = count;
    if (g_PrySys.WinSeen == 0) {
        // No SysCallEnter from the calibration thread at all: the trigger is off, or the thread made no syscalls.
        g_PrySys.LastReason = PRY_SYS_R_TRIGGER_SILENT;
        Out->Reason = PRY_SYS_R_TRIGGER_SILENT;
        Out->Stage = PRY_SYS_STAGE_COMMIT | ((ULONG)PRY_SYS_SUB_NO_EVENTS << PRY_SYS_SUB_SHIFT);
        g_PrySys.CalibFailSub = PRY_SYS_SUB_NO_EVENTS;
        {
            ULONG64 v[8];
            RtlZeroMemory(v, sizeof(v));
            v[0] = PRY_SYS_R_TRIGGER_SILENT;
            v[1] = g_PrySys.WinSeen;
            v[2] = g_PrySys.WinHookMiss;       // events of the calibration thread whose ETW record was unreadable or another HookId
            v[3] = g_PrySys.WinScanMiss;
            v[4] = (ULONG64)g_PrySys.StatLearn;
            v[5] = g_PrySys.CalibTid;
            PrySysLogV("syscall: calibration refused: reason=%llu (calibration thread seen=%llu hookmiss=%llu scanmiss=%llu "
                       "learn_total=%llu tid=%llu; no usable SysCallEnter recorded)", v);
        }
        *Restore = TRUE;
        InterlockedExchange(&g_PrySys.Busy, 0);
        return STATUS_UNSUCCESSFUL;
    }
    st = PrySysAnalyzeLearn(g_PrySys.Learn, count, In, &calib);
    g_PrySys.CalibFailSub = calib.FailSub;
    g_PrySys.CalibMatched = calib.Matched;
    g_PrySys.CalibOutliers = calib.Outliers;
    if (calib.RaTotal >= calib.RaVotes) {
        InterlockedAdd64(&g_PrySys.StatRaRejected, (LONG64)(calib.RaTotal - calib.RaVotes));
    }
    PrySysLogCalib(&calib, count);
    if (!NT_SUCCESS(st) || !calib.Ok) {
        ULONG reason = calib.Reason ? calib.Reason : PRY_SYS_R_LEARN_INCONSISTENT;
        *Restore = TRUE;
        InterlockedExchange(&g_PrySys.Busy, 0);
        PrySysLogRawLearn(In, count);
        g_PrySys.LastReason = reason;
        Out->Reason = reason;
        Out->Stage = PRY_SYS_STAGE_COMMIT | ((ULONG)calib.FailSub << PRY_SYS_SUB_SHIFT);   // FailSub in the high half
        PrySysLog("syscall: calibration refused: reason=%llu sub=%llu", reason, calib.FailSub);
        return STATUS_UNSUCCESSFUL;
    }
    // Publish the learned layout (with its unit), then the committed mode. The learn storage is no longer
    // read, and the rundown has drained, so it can be freed.
    g_PrySys.Calib = calib;
    g_PrySys.Calib.Ok = TRUE;
    g_PrySys.ArgUnit = calib.ArgUnit;
    KeMemoryBarrier();
    g_PrySys.Mode = 2;
    KeMemoryBarrier();
    if (g_PrySys.Learn) {
        ExFreePoolWithTag(g_PrySys.Learn, PRY_SYS_POOL_TAG);
        g_PrySys.Learn = NULL;
    }
    g_PrySys.ArmGen++;                                   // L-1/L-2: a LEARN lease expiring now is stale
    g_PrySys.State = PRY_SYS_STATE_PENDING;
    PryTraceSysSetArmDeadline(KeQueryInterruptTime() / 10000ULL + PRY_SYS_ARM_LEASE_MS, g_PrySys.ArmGen);
    Out->CallerRaRva = (ULONG)(calib.CallerRa - g_PrySys.NtBase);
    Out->RipOff = (ULONG)calib.RipOff;
    Out->RaxOff = calib.RaxOff;
    Out->StackArgsContig = calib.StackArgsContig;
    Out->ArgUnit = calib.ArgUnit;
    for (i = 0; i < 5; i++) {
        Out->ArgOff[i] = calib.ArgOff[i];
    }
    Out->Reason = PRY_SYS_R_OK;
    Out->Stage = PRY_SYS_STAGE_COMMIT;
    g_PrySys.LastReason = PRY_SYS_R_OK;
    InterlockedExchange(&g_PrySys.Busy, 0);
    PrySysLog("syscall: committed: caller rva=%llx ripoff=%llu", Out->CallerRaRva, (ULONG64)calib.RipOff);
    return STATUS_SUCCESS;
}

NTSTATUS PrySysCtlArm(_In_ const PRY_SYS_ARM_IN* In, _Out_ PRY_SYS_ARM_OUT* Out)
{
    NTSTATUS st;
    ULONG build, regUbr;
    BOOLEAN hvci, kd;

    RtlZeroMemory(Out, sizeof(*Out));
    // Reads that must not run under SysLock: code integrity, RtlGetVersion, the registry UBR (HIGH-4).
    build = PrySysBuildNumber();
    regUbr = PrySysReadUbr();
    hvci = PrySysHvciOn();
    kd = SharedUserData->KdDebuggerEnabled != 0;

    if (In->Phase == PRY_SYS_PHASE_LEARN) {
        PrySysLock();
        PrySysWaitNotBusyLocked();
        st = PrySysArmLearnLocked(In, Out, build, regUbr, hvci, kd);
        PrySysUnlock();
    } else if (In->Phase == PRY_SYS_PHASE_COMMIT) {
        BOOLEAN quiesce = FALSE, restore = FALSE;
        LONG64 left = 0;

        PrySysLock();
        PrySysWaitNotBusyLocked();
        st = PrySysCommitBeginLocked(In, Out, &quiesce);
        if (!quiesce) {
            PrySysUnlock();
        } else {
            PrySysUnlock();
            left = PrySysQuiesceUnlocked();              // F7: the rundown wait runs with no lock held
            PrySysLock();
            st = PrySysCommitEndLocked(In, Out, left, &restore);
            if (restore) {
                PrySysDisarmFromLocked();                // releases SysLock; restores the slot
            } else {
                PrySysUnlock();
            }
        }
    } else {
        Out->Reason = PRY_SYS_R_BAD_ARG;
        st = STATUS_INVALID_PARAMETER;
    }
    PrySysLock();
    Out->Status = (UINT32)st;
    Out->State = (UINT32)g_PrySys.State;
    PrySysUnlock();
    PrySysLogFlush();
    return st;
}

NTSTATUS PrySysCtlDisarm(_In_ const PRY_SYS_DISARM_IN* In, _Out_ PRY_SYS_DISARM_OUT* Out)
{
    NTSTATUS st = STATUS_SUCCESS;

    RtlZeroMemory(Out, sizeof(*Out));
    if (In->Flags != 0 || In->SessionId > PRY_TRACE_MAX_SESSIONS) {
        Out->Reason = PRY_SYS_R_BAD_ARG;
        return STATUS_INVALID_PARAMETER;
    }
    PrySysLock();
    PrySysWaitNotBusyLocked();
    if (g_PrySys.State == PRY_SYS_STATE_HELD) {
        Out->Reason = PRY_SYS_R_SESSIONS_HOLD_ARM;
        g_PrySys.LastReason = PRY_SYS_R_SESSIONS_HOLD_ARM;
        st = STATUS_DEVICE_BUSY;
        PrySysUnlock();
    } else {
        // The decision (not HELD) and the BEGIN happen under this one SysLock hold (see PrySysDisarmFromLocked).
        Out->Restored = (g_PrySys.State != PRY_SYS_STATE_DISARMED || g_PrySys.Stuck) ? 1u : 0u;
        PrySysDisarmFromLocked();                        // releases SysLock
        PrySysLock();
        if (g_PrySys.Stuck) {
            Out->Reason = PRY_SYS_R_STUCK;
            g_PrySys.LastReason = PRY_SYS_R_STUCK;
            st = STATUS_DEVICE_BUSY;
        }
        Out->InflightAtRestore = (ULONG)(g_PrySys.Stuck ? PrySysInflightSum() : 0);
        PrySysUnlock();
    }
    PrySysLock();
    Out->Status = (UINT32)st;
    Out->State = (UINT32)g_PrySys.State;
    Out->SlotMatchesOrig = (g_PrySys.Slot == NULL || *g_PrySys.Slot == g_PrySys.Orig) ? 1u : 0u;
    PrySysUnlock();
    PrySysLogFlush();
    return st;
}

// ---------------------------------------------------------------- lifecycle and the session references

VOID PrySysInit(VOID)
{
    KeInitializeMutex(&g_PrySys.Lock, 0);
    KeInitializeEvent(&g_PrySys.DecodeWake, SynchronizationEvent, FALSE);
    KeInitializeSpinLock(&g_LogLock);
    g_PrySys.State = PRY_SYS_STATE_DISARMED;
    g_PrySys.Refs = 0;
}

// START of a SYSCALL/OBJECT session (PASSIVE, no lock held by the caller). *Converted is TRUE when this
// call turned the arm's reference into the session's (PENDING -> HELD); PrySysUnacquire undoes exactly that.
NTSTATUS PrySysAcquire(_In_ UINT32 SessionId, _Out_ PBOOLEAN Converted)
{
    NTSTATUS st = STATUS_SUCCESS;

    *Converted = FALSE;
    PrySysLock();
    PrySysWaitNotBusyLocked();
    if (g_PrySys.Stuck) {                                   // MED-1: START while STUCK is reason 18
        g_PrySys.LastReason = PRY_SYS_R_STUCK;
        st = STATUS_DEVICE_BUSY;
    } else {
        switch (g_PrySys.State) {
        case PRY_SYS_STATE_PENDING:
            if (SessionId != g_PrySys.ArmSession) {
                st = STATUS_NOT_SUPPORTED;
                break;
            }
            g_PrySys.State = PRY_SYS_STATE_HELD;
            *Converted = TRUE;
            PryTraceSysSetArmDeadline(0, 0);                 // the arm reference is now the session's
            break;
        case PRY_SYS_STATE_HELD:
            InterlockedIncrement(&g_PrySys.Refs);
            break;
        default:
            st = STATUS_NOT_SUPPORTED;
            break;
        }
    }
    if (NT_SUCCESS(st)) {
        PrySysBlocksRefill();                                // F14: zero DIRTY blocks once no hook can hold them
        InterlockedExchange(&g_PrySys.BlocksWanted, 1);
        PryTraceSysAssignBlocks();
    } else if (!g_PrySys.Stuck) {
        g_PrySys.LastReason = PRY_SYS_R_NOT_ARMED;
    }
    PrySysUnlock();
    PrySysLogFlush();
    return st;
}

// F12: gives back the reference a START took (ring retry, or a session that was never published). Never
// tears the arm down: a converted START goes back to PENDING with the arm reference; a plain START only
// drops its own count, which never reaches zero here.
VOID PrySysUnacquire(_In_ BOOLEAN Converted)
{
    PrySysLock();
    PrySysWaitNotBusyLocked();
    if (Converted) {
        if (g_PrySys.State == PRY_SYS_STATE_HELD && g_PrySys.Refs == 1) {
            g_PrySys.State = PRY_SYS_STATE_PENDING;
            InterlockedExchange(&g_PrySys.BlocksWanted, 0);
            PryTraceSysReleaseBlocks();
            PryTraceSysSetArmDeadline(KeQueryInterruptTime() / 10000ULL + PRY_SYS_ARM_LEASE_MS, g_PrySys.ArmGen);
        }
    } else if (g_PrySys.State == PRY_SYS_STATE_HELD && g_PrySys.Refs > 1) {
        InterlockedDecrement(&g_PrySys.Refs);
    }
    PrySysUnlock();
    PrySysLogFlush();
}

// One syscall reference released: STOP, START rollback, or an owed release from the lease work
// routine. The last one restores the slot and frees the resources.
VOID PrySysRelease(VOID)
{
    PrySysLock();
    PrySysWaitNotBusyLocked();
    if (g_PrySys.Refs > 0 && InterlockedDecrement(&g_PrySys.Refs) == 0) {
        PrySysDisarmFromLocked();                        // releases SysLock
    } else {
        PrySysUnlock();
    }
    PrySysLogFlush();
}

VOID PrySysReleaseOwedFromWorkRoutine(VOID)
{
    PrySysRelease();
}

// The arm lease of generation ArmGen expired (owed by Trace.c, PASSIVE in the work routine). Acts
// only while that generation is still PENDING or LEARNING (L-1/L-2, serialized by SysLock).
VOID PrySysExpireArm(_In_ ULONG ArmGen)
{
    PrySysLock();
    PrySysWaitNotBusyLocked();
    if (ArmGen == g_PrySys.ArmGen &&
        (g_PrySys.State == PRY_SYS_STATE_PENDING || g_PrySys.State == PRY_SYS_STATE_LEARNING)) {
        g_PrySys.Refs = 0;
        g_PrySys.LastReason = PRY_SYS_R_NOT_ARMED;
        PrySysLog("syscall: arm lease expired: restoring", 0, 0);
        PrySysDisarmFromLocked();                        // releases SysLock
    } else {
        PrySysUnlock();
    }
    PrySysLogFlush();
}

// Unload path. Forces the restore whatever the references say, then waits without bound for the
// rundown to clear. The wait runs with no lock held, and nothing is freed until a clean drain (MED-1).
// DO NOT STOP THE SERVICE WHILE STUCK: this loop only ends when the rundown reads zero.
VOID PrySysShutdown(VOID)
{
    BOOLEAN stuck;

    for (;;) {
        PrySysLock();
        PrySysWaitNotBusyLocked();
        g_PrySys.Refs = 0;
        PrySysDisarmFromLocked();                        // releases SysLock; restores if armed or STUCK, frees when clean
        PrySysLock();
        stuck = g_PrySys.Stuck;
        PrySysUnlock();
        if (!stuck) {
            break;
        }
        {
            LARGE_INTEGER t;
            t.QuadPart = -10000LL * PRY_SYS_UNLOAD_RETRY_MS;
            KeDelayExecutionThread(KernelMode, FALSE, &t);
        }
    }
    PrySysLogFlush();
}

// ---------------------------------------------------------------- control: stats, counters, config, ssnmap

VOID PrySysCtlStats(_Out_ PRY_SYS_STATS_OUT* Out)
{
    ULONG c, b;

    RtlZeroMemory(Out, sizeof(*Out));
    PrySysLock();                                        // HIGH-5: the block and policy tables are read under SysLock
    Out->Status = STATUS_SUCCESS;
    Out->State = (UINT32)g_PrySys.State;
    Out->Reason = g_PrySys.LastReason;
    Out->Refs = (UINT32)g_PrySys.Refs;
    Out->HookLive = (UINT32)g_PrySys.HookLive;
    Out->ArgUnit = g_PrySys.ArgUnit;                      // F1 calibration fact (0 when not committed)
    for (c = 0; c < PRY_SYS_CPU_CELLS; c++) {                // every CPU cell and the shared one
        Out->Inflight += (UINT32)(g_PrySys.Cpu[c].Inflight > 0 ? g_PrySys.Cpu[c].Inflight : 0);
        Out->Calls += (UINT64)g_PrySys.Cpu[c].Calls;
        Out->CallerMatch += (UINT64)g_PrySys.Cpu[c].CallerMatch;
        Out->FilteredOut += (UINT64)g_PrySys.Cpu[c].FilteredOut;
    }
    if (g_PrySys.Blocks) {
        for (b = 0; b < PRY_SYS_BLOCKS; b++) {
            if (g_PrySys.Blocks[b].Owner == PRY_SYS_BLOCK_LIVE) {
                Out->TrackedWithBlock++;
            }
        }
    }
    for (c = 0; c < PRY_SYS_CNT_SLOTS; c++) {
        if (g_PrySys.Policy[c] == PRY_SYS_POLICY_STORE) {
            Out->PolicyStore++;
        }
    }
    Out->Stored = (UINT64)g_PrySys.StatStored;
    Out->Emitted = (UINT64)g_PrySys.StatEmitted;
    Out->Counted = (UINT64)g_PrySys.StatCounted;
    Out->KmodeExcluded = (UINT64)g_PrySys.StatKmode;
    Out->RingDropped = (UINT64)g_PrySys.StatRingDropped;
    Out->Toctou = (UINT64)g_PrySys.StatToctou;
    Out->Decoded = (UINT64)g_PrySys.StatDecoded;
    Out->OtherHookIds = (UINT64)g_PrySys.StatOtherHookIds;
    Out->ScanMiss = (UINT64)g_PrySys.StatScanMiss;
    Out->BlockOverflow = (UINT64)g_PrySys.StatBlockOverflow;
    Out->LearnEvents = (UINT64)g_PrySys.StatLearn;
    Out->RaRejected = (UINT64)g_PrySys.StatRaRejected;
    Out->CalibFailSub = g_PrySys.CalibFailSub;            // round 4: last COMMIT calibration facts
    Out->CalibMatched = g_PrySys.CalibMatched;
    Out->CalibOutliers = g_PrySys.CalibOutliers;
    PrySysUnlock();
}

static UINT32 PrySysIdxToSsn(ULONG Idx)
{
    if (Idx < PRY_SYS_NT_MAX) {
        return Idx;
    }
    if (Idx < 1024u + PRY_SYS_W32_MAX) {
        return 0x1000u | (Idx - 1024u);
    }
    return 0xFFFFFFFFu;
}

NTSTATUS PrySysCtlCounters(_In_ const PRY_SYS_COUNTERS_IN* In, _Out_ PRY_SYS_COUNTERS_OUT* Out)
{
    ULONG b, idx, nonzero = 0;

    RtlZeroMemory(Out, sizeof(*Out));
    Out->Status = STATUS_SUCCESS;
    Out->Pid = In->Pid;
    PrySysLock();                                        // HIGH-5: the blocks can be freed by a restore
    if (g_PrySys.Blocks == NULL) {
        PrySysUnlock();
        return STATUS_SUCCESS;
    }
    for (b = 0; b < PRY_SYS_BLOCKS; b++) {
        if (g_PrySys.Blocks[b].Owner == PRY_SYS_BLOCK_LIVE && g_PrySys.Blocks[b].Pid == In->Pid) {
            break;
        }
    }
    if (b == PRY_SYS_BLOCKS) {
        PrySysUnlock();
        return STATUS_SUCCESS;
    }
    Out->Found = 1;
    Out->CreateTime = g_PrySys.Blocks[b].CreateTime;
    Out->Total = (UINT64)g_PrySys.Blocks[b].Total;
    for (idx = 0; idx < PRY_SYS_CNT_SLOTS; idx++) {
        LONG64 v = g_PrySys.Blocks[b].Cnt[idx];
        if (v == 0) {
            continue;
        }
        if (nonzero >= In->StartIndex && Out->Returned < PRY_SYS_PAIRS_PER_REPLY) {
            Out->Pairs[Out->Returned].Ssn = PrySysIdxToSsn(idx);
            Out->Pairs[Out->Returned].Count = (UINT64)v;
            Out->Returned++;
        }
        nonzero++;
    }
    Out->TotalPairs = nonzero;
    PrySysUnlock();
    return STATUS_SUCCESS;
}

NTSTATUS PrySysCtlConfig(_In_ const PRY_SYS_CONFIG_IN* In, _Out_ PRY_SYS_CONFIG_OUT* Out)
{
    ULONG i, applied = 0, store = 0, idx;

    RtlZeroMemory(Out, sizeof(*Out));
    if (In->Count > PRY_SYS_CFG_MAX) {
        Out->Status = (UINT32)STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < In->Count; i++) {
        const PRY_SYS_CONFIG_ENTRY* e = &In->Entries[i];
        if (e->Policy > PRY_SYS_POLICY_OBJECT || e->DecodeKind > PRY_SYS_DK_MAX) {
            return STATUS_INVALID_PARAMETER;
        }
        if ((e->Ssn & 0x1000u) && (e->Ssn & 0x7FFu) >= PRY_SYS_W32_MAX) {
            return STATUS_INVALID_PARAMETER;
        }
        if (!(e->Ssn & 0x1000u) && e->Ssn >= PRY_SYS_NT_MAX) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    PrySysLock();
    if (In->Flags & PRY_SYS_CONFIG_F_RESET) {
        RtlZeroMemory(g_PrySys.Policy, sizeof(g_PrySys.Policy));
        RtlZeroMemory(g_PrySys.DecodeKind, sizeof(g_PrySys.DecodeKind));
        RtlZeroMemory(g_PrySys.ObjectOp, sizeof(g_PrySys.ObjectOp));
        RtlZeroMemory(g_PrySys.ObjectVerb, sizeof(g_PrySys.ObjectVerb));
    }
    for (i = 0; i < In->Count; i++) {
        const PRY_SYS_CONFIG_ENTRY* e = &In->Entries[i];
        idx = PrySysCntIndex(e->Ssn);
        if (idx >= PRY_SYS_CNT_UNKNOWN) {
            continue;
        }
        g_PrySys.Policy[idx] = e->Policy;
        g_PrySys.DecodeKind[idx] = e->DecodeKind;
        g_PrySys.ObjectOp[idx] = e->ObjectOp;
        g_PrySys.ObjectVerb[idx] = e->ObjectVerb;
        applied++;
    }
    for (idx = 0; idx < PRY_SYS_CNT_SLOTS; idx++) {
        if (g_PrySys.Policy[idx] == PRY_SYS_POLICY_STORE) {
            store++;
        }
    }
    g_PrySys.PolicyStore = store;
    PrySysUnlock();
    Out->Status = STATUS_SUCCESS;
    Out->Applied = applied;
    Out->PolicyStore = store;
    return STATUS_SUCCESS;
}

NTSTATUS PrySysCtlSsnMap(_In_ const PRY_SYS_SSNMAP_IN* In, _Out_ PRY_SYS_SSNMAP_OUT* Out)
{
    ULONG total, i;
    PUCHAR src;

    RtlZeroMemory(Out, sizeof(*Out));
    if (In->Table > 1 || In->Count > PRY_SYS_SSNMAP_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    PrySysLock();
    total = (In->Table == 0) ? g_PrySys.NtCount : g_PrySys.W32Count;
    src = (In->Table == 0) ? g_PrySys.NtArgBytes : g_PrySys.W32ArgBytes;
    Out->NtCount = g_PrySys.NtCount;
    Out->W32Count = g_PrySys.W32Count;
    Out->Table = In->Table;
    Out->Start = In->Start;
    Out->Build = g_PrySys.Build;
    Out->State = (UINT32)g_PrySys.State;
    Out->KiServiceRva = g_PrySys.KiServiceRva;
    Out->OrigRva = g_PrySys.OrigRva;
    Out->ArgUnit = g_PrySys.ArgUnit;                      // F1 calibration fact (0 when not committed)
    if (g_PrySys.Calib.Ok) {
        Out->CallerRaRva = (UINT32)(g_PrySys.Calib.CallerRa - g_PrySys.NtBase);
        Out->RipOff = (UINT32)g_PrySys.Calib.RipOff;
        Out->RaxOff = g_PrySys.Calib.RaxOff;
        for (i = 0; i < 5; i++) {
            Out->ArgOff[i] = g_PrySys.Calib.ArgOff[i];
        }
        Out->StackArgsContig = g_PrySys.Calib.StackArgsContig;
    }
    if (In->Start < total) {
        Out->Returned = min(In->Count, total - In->Start);
        for (i = 0; i < Out->Returned; i++) {
            Out->ArgBytes[i] = src[In->Start + i];
        }
    }
    PrySysUnlock();
    Out->Status = STATUS_SUCCESS;
    return STATUS_SUCCESS;
}
