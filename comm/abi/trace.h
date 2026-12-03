/*
 * comm/abi/trace.h — proc_trace M1: tracked-process set, trace ring and
 * session control. Function codes 0x8D0-0x8D6.
 *
 * Part of the pry wire ABI; see comm/pry_abi.h.
 * Fixed-layout, no pointers, no C++. Any change here is a breaking ABI
 * change: bump PRY_ABI_VERSION and the driver epoch.
 *
 * Authoritative contract: docs/plans/2026-12-01-proc-trace-contracts.md §1.
 *
 * Model in one paragraph: up to PRY_TRACE_MAX_SESSIONS sessions each select
 * processes (leaf or path globs, explicit pids, follow-children). Matching
 * processes are kept in a kernel tracked set keyed by (pid, create time).
 * Their process/thread/image events go into ONE byte ring of variable-length
 * PRY_TRACE_REC records, drained with TRACE_READ. Records carry a global
 * Seq that is gap-free at emit; when the ring overwrites records the next
 * READ starts with a synthesized META gap record. A session whose lease is
 * not refreshed by TRACE_HEARTBEAT is disarmed by the driver itself.
 */

#ifndef PRY_ABI_TRACE_H
#define PRY_ABI_TRACE_H

#include "version.h"

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

// ------------------------------------------------------------ IOCTLs ----
// 0x8D0-0x8D6. METHOD_OUT_DIRECT for READ (mirrors NOTIFY_READ); everything
// else METHOD_BUFFERED.
#define PRY_FUNC_TRACE_START      0x8D0
#define PRY_FUNC_TRACE_STOP       0x8D1
#define PRY_FUNC_TRACE_HEARTBEAT  0x8D2
#define PRY_FUNC_TRACE_READ       0x8D3
#define PRY_FUNC_TRACE_STATS      0x8D4
#define PRY_FUNC_TRACE_ADD_PID    0x8D5
#define PRY_FUNC_TRACE_TRACKED    0x8D6

#define PRY_IOCTL_TRACE_START      PRY_IOCTL(PRY_FUNC_TRACE_START,     METHOD_BUFFERED,   FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_STOP       PRY_IOCTL(PRY_FUNC_TRACE_STOP,      METHOD_BUFFERED,   FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_HEARTBEAT  PRY_IOCTL(PRY_FUNC_TRACE_HEARTBEAT, METHOD_BUFFERED,   FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_READ       PRY_IOCTL(PRY_FUNC_TRACE_READ,      METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_STATS      PRY_IOCTL(PRY_FUNC_TRACE_STATS,     METHOD_BUFFERED,   FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_ADD_PID    PRY_IOCTL(PRY_FUNC_TRACE_ADD_PID,   METHOD_BUFFERED,   FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_TRACKED    PRY_IOCTL(PRY_FUNC_TRACE_TRACKED,   METHOD_BUFFERED,   FILE_ANY_ACCESS)

// ----------------------------------------------------------- limits ----
#define PRY_TRACE_MAX_SESSIONS   4     // SessionId 1..4 (driver-side index = SessionId-1)
#define PRY_TRACE_MAX_GLOBS      4
#define PRY_TRACE_GLOB_CCH       128   // WCHARs incl. NUL, case-insensitive
#define PRY_TRACE_MAX_PIDS       16
#define PRY_TRACE_RING_MIB_DEF   16
#define PRY_TRACE_RING_MIB_MAX   64
#define PRY_TRACE_LEASE_MIN_MS   2000
#define PRY_TRACE_LEASE_MAX_MS   600000
#define PRY_TRACE_IMAGE_CCH      520   // string caps (chars, not bytes)
#define PRY_TRACE_CMDLINE_CCH    2048

// Record classes. ClassMask bits are (1 << Class); see PRY_TRACE_CLASS_BIT.
enum {
    PRY_TRC_PROC   = 1,
    PRY_TRC_THREAD = 2,
    PRY_TRC_IMAGE  = 3,
    PRY_TRC_FILE   = 4,
    PRY_TRC_REG    = 5,
    PRY_TRC_HANDLE = 6,
    PRY_TRC_OBJECT = 7,
    PRY_TRC_SYSCALL = 8,
    PRY_TRC_META   = 9
};
#define PRY_TRACE_CLASS_BIT(c) (1u << (c))

// START flags
#define PRY_TRACE_F_FOLLOW_CHILDREN  0x1   // default on (agent sets)
#define PRY_TRACE_F_MATCH_EXISTING   0x2   // also adopt already-running matches (+ their children)
#define PRY_TRACE_F_STACKS           0x4   // reserved (M4+), accepted and ignored in M1

// STOP flags
#define PRY_TRACE_STOP_F_KEEP        0x1   // keep pending ring records for READ (see Trace.c)

// Tracked-entry Flags (PRY_TRACE_TRACKED_ENTRY.Flags)
#define PRY_TRACE_TRK_ROOT      1   // matched a session glob
#define PRY_TRACE_TRK_CHILD     2   // inherited through follow-children
#define PRY_TRACE_TRK_EXPLICIT  3   // added by pid (START pids or TRACE_ADD_PID)

// ---------------------------------------------------- record header ----
// Record: 8-byte aligned, Size includes header + payload + padding.
// Class 0 is never a real class: the driver writes Class-0 filler records
// at the ring wrap point; TRACE_READ never returns them.
#define PRY_TRACE_RF_TRUNCATED   0x1   // a string/payload field was cut to its cap
#define PRY_TRACE_RF_REMOTE      0x2   // actor != owner (e.g. remote thread create)
#define PRY_TRACE_RF_PRE         0x4   // pre-op record (post-op pairing in M4/M5)
#define PRY_TRACE_RF_POST        0x8
#define PRY_TRACE_RF_INFERRED    0x10  // reconstructed from a snapshot, not observed

// Reserved op-code ranges for the informer classes (payload layouts are NOT
// defined here; each informer worker documents its own). Ranges only, so a
// later worker cannot collide with another class:
//   FILE   (PRY_TRC_FILE,   4): ops 1..63
//   REG    (PRY_TRC_REG,    5): ops 1..63
//   HANDLE (PRY_TRC_HANDLE, 6): ops 1..31
//   OBJECT (PRY_TRC_OBJECT, 7): ops 1..31
// Op 0 is never used in any class.
//
// Ops. PROC 1=create 2=exit | THREAD 1=create 2=exit | IMAGE 1=load
// META 1=gap 2=session_start 3=session_stop 4=lease_expired 5=adopted
#define PRY_TRACE_OP_PROC_CREATE     1
#define PRY_TRACE_OP_PROC_EXIT       2
#define PRY_TRACE_OP_THREAD_CREATE   1
#define PRY_TRACE_OP_THREAD_EXIT     2
#define PRY_TRACE_OP_IMAGE_LOAD      1
#define PRY_TRACE_OP_META_GAP        1
#define PRY_TRACE_OP_META_SESSION_START 2
#define PRY_TRACE_OP_META_SESSION_STOP  3
#define PRY_TRACE_OP_META_LEASE_EXPIRED 4
#define PRY_TRACE_OP_META_ADOPTED       5

typedef struct _PRY_TRACE_REC {
    UINT32 Size;             // 0  bytes of this record incl. header and padding
    UINT16 Class;            // 4  PRY_TRC_*
    UINT16 Op;               // 6  per-class op code above
    UINT64 Seq;              // 8  global, monotonic, gap-free at emit
    UINT64 Time100ns;        // 16 KeQuerySystemTimePrecise (FILETIME units)
    UINT32 Pid;              // 24 owner process (header semantics per op, see Trace.c)
    UINT32 Tid;              // 28 actor thread
    UINT32 SessionId;        // 32 1..PRY_TRACE_MAX_SESSIONS; 0 for global META
    INT32  Status;           // 36 NTSTATUS where meaningful, 0 otherwise
    UINT32 Flags;            // 40 PRY_TRACE_RF_*
    UINT32 PayloadLen;       // 44 bytes after the header, before padding
    UINT64 ProcCreateTime;   // 48 FILETIME create time of Pid (identity = (Pid, ProcCreateTime))
} PRY_TRACE_REC, *PPRY_TRACE_REC;             // 56 bytes; payload follows
C_ASSERT(sizeof(PRY_TRACE_REC) == 56);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REC, Seq) == 8);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REC, PayloadLen) == 44);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REC, ProcCreateTime) == 48);

// ------------------------------------------------------------ START ----
typedef struct _PRY_TRACE_START_IN {
    UINT32 SessionId;        // 1..PRY_TRACE_MAX_SESSIONS, chosen by the agent
    UINT32 ClassMask;        // PRY_TRACE_CLASS_BIT(c); META always on; M1 honours PROC|THREAD|IMAGE
    UINT32 Flags;            // PRY_TRACE_F_*
    UINT32 LeaseMs;          // heartbeat deadline; PRY_TRACE_LEASE_MIN_MS..MAX_MS
    UINT32 RingMiB;          // 0 = default; only honoured when the ring is not yet allocated
    UINT32 GlobCount;        // 0..PRY_TRACE_MAX_GLOBS
    UINT32 PidCount;         // 0..PRY_TRACE_MAX_PIDS
    UINT32 Reserved;         // must be 0
    WCHAR  Glob[PRY_TRACE_MAX_GLOBS][PRY_TRACE_GLOB_CCH];  // leaf glob, or full path glob if it contains '\'
    UINT32 Pid[PRY_TRACE_MAX_PIDS];
} PRY_TRACE_START_IN, *PPRY_TRACE_START_IN;
C_ASSERT(sizeof(PRY_TRACE_START_IN) == 32 + 4 * 128 * 2 + 16 * 4);   // 1120

typedef struct _PRY_TRACE_START_OUT {
    UINT32 Status;           // NTSTATUS
    UINT32 RingBytes;        // ring capacity in effect
    UINT32 AdoptedExisting;  // processes adopted by MATCH_EXISTING (incl. their children)
    UINT32 Reserved;
    UINT64 StartSeq;         // seq of the first record that can belong to this session
} PRY_TRACE_START_OUT, *PPRY_TRACE_START_OUT;
C_ASSERT(sizeof(PRY_TRACE_START_OUT) == 24);

// ------------------------------------------------------------- STOP ----
typedef struct _PRY_TRACE_STOP_IN {
    UINT32 SessionId;
    UINT32 Flags;            // PRY_TRACE_STOP_F_*
} PRY_TRACE_STOP_IN, *PPRY_TRACE_STOP_IN;
C_ASSERT(sizeof(PRY_TRACE_STOP_IN) == 8);

typedef struct _PRY_TRACE_STOP_OUT {
    UINT32 Status;           // NTSTATUS; STOP of an inactive session succeeds (idempotent)
    UINT32 TrackedAtStop;    // tracked entries released by this session
} PRY_TRACE_STOP_OUT, *PPRY_TRACE_STOP_OUT;
C_ASSERT(sizeof(PRY_TRACE_STOP_OUT) == 8);

// -------------------------------------------------------- HEARTBEAT ----
typedef struct _PRY_TRACE_HEARTBEAT_IN {
    UINT32 SessionId;
    UINT32 LeaseMs;          // new lease from now; PRY_TRACE_LEASE_MIN_MS..MAX_MS
} PRY_TRACE_HEARTBEAT_IN, *PPRY_TRACE_HEARTBEAT_IN;
C_ASSERT(sizeof(PRY_TRACE_HEARTBEAT_IN) == 8);

typedef struct _PRY_TRACE_HEARTBEAT_OUT {
    UINT32 Status;           // STATUS_NOT_FOUND once the session has been disarmed
    UINT32 RemainingMs;
} PRY_TRACE_HEARTBEAT_OUT, *PPRY_TRACE_HEARTBEAT_OUT;
C_ASSERT(sizeof(PRY_TRACE_HEARTBEAT_OUT) == 8);

// ------------------------------------------------------------- READ ----
// Input: MaxBytes (0 = as much as the output buffer holds) and Flags (must
// be 0 in M1). Output (METHOD_OUT_DIRECT): PRY_TRACE_READ_HDR followed by
// packed records, oldest first. A synthesized META gap record (Seq = 0,
// Op = PRY_TRACE_OP_META_GAP) precedes the records when records were lost
// since the previous READ. The output buffer must hold at least
// PRY_TRACE_READ_MIN_OUT bytes (the header plus the largest record). MaxBytes
// below PRY_TRACE_REC_MAX_BYTES is raised to PRY_TRACE_REC_MAX_BYTES.
// Too-small buffers: fewer than sizeof(PRY_TRACE_READ_HDR) bytes -> the IOCTL
// fails with STATUS_BUFFER_TOO_SMALL and nothing is written. From the header
// size up to PRY_TRACE_READ_MIN_OUT -> the IOCTL fails with
// STATUS_BUFFER_TOO_SMALL and only the header is written: Status is set to
// STATUS_BUFFER_TOO_SMALL and Reserved carries the required size.
#define PRY_TRACE_REC_MAX_BYTES      5232   // largest record: 56-byte header + payload, 8-aligned
#define PRY_TRACE_READ_MIN_OUT       (sizeof(PRY_TRACE_READ_HDR) + PRY_TRACE_REC_MAX_BYTES)
typedef struct _PRY_TRACE_READ_IN {
    UINT32 MaxBytes;
    UINT32 Flags;
} PRY_TRACE_READ_IN, *PPRY_TRACE_READ_IN;
C_ASSERT(sizeof(PRY_TRACE_READ_IN) == 8);

typedef struct _PRY_TRACE_READ_HDR {
    UINT32 Status;
    UINT32 Count;                // records following the header (gap record included)
    UINT32 Bytes;                // bytes of records following the header
    UINT32 Reserved;             // on STATUS_BUFFER_TOO_SMALL: the required output size (PRY_TRACE_READ_MIN_OUT); else 0
    UINT64 LastSeq;              // highest Seq in this batch (0 if none)
    UINT64 DroppedRecordsTotal;  // cumulative, since the ring was first allocated
    UINT64 DroppedBytesTotal;
    UINT64 RingCapacityBytes;
    UINT64 RingUsedBytes;
} PRY_TRACE_READ_HDR, *PPRY_TRACE_READ_HDR;
C_ASSERT(sizeof(PRY_TRACE_READ_HDR) == 56);

// META gap payload (32 bytes). Two sources, told apart by FirstLostSeq/LastLostSeq:
//  - ring losses, synthesized by TRACE_READ or written at emit time: the records the ring
//    overwrote or discarded between two reads (Seq range in FirstLostSeq..LastLostSeq);
//  - tracked-set drops (L7): a process match the table could not hold. DroppedRecords is then the
//    cumulative drop count (STATS TrackedDropped at the time of the gap), and FirstLostSeq =
//    LastLostSeq = 0. A gap is written on the first drop and then once every 64 drops.
typedef struct _PRY_TRACE_GAP_PAYLOAD {
    UINT64 DroppedRecords;
    UINT64 DroppedBytes;
    UINT64 FirstLostSeq;
    UINT64 LastLostSeq;
} PRY_TRACE_GAP_PAYLOAD, *PPRY_TRACE_GAP_PAYLOAD;
C_ASSERT(sizeof(PRY_TRACE_GAP_PAYLOAD) == 32);

// ------------------------------------------------------------ STATS ----
// Input SessionId: 0 = all sessions (Session[] filled, index = session-1);
// 1..4 = only that session's block is filled, the others are zero. The
// global block is always filled.
typedef struct _PRY_TRACE_STATS_IN {
    UINT32 SessionId;
} PRY_TRACE_STATS_IN, *PPRY_TRACE_STATS_IN;
C_ASSERT(sizeof(PRY_TRACE_STATS_IN) == 4);

typedef struct _PRY_TRACE_SESSION_STATS {
    UINT32 Active;
    UINT32 Tracked;          // tracked entries carrying this session's bit
    UINT64 EventsEmitted;    // records written for this session
    UINT64 EventsFiltered;   // tracked-process events dropped by the session's ClassMask
    UINT32 LeaseRemainingMs;
    UINT32 Reserved;
} PRY_TRACE_SESSION_STATS, *PPRY_TRACE_SESSION_STATS;
C_ASSERT(sizeof(PRY_TRACE_SESSION_STATS) == 32);

typedef struct _PRY_TRACE_STATS_OUT {
    UINT32 Status;
    UINT32 Reserved;
    PRY_TRACE_SESSION_STATS Session[PRY_TRACE_MAX_SESSIONS];
    UINT64 RingCapacity;
    UINT64 RingUsed;
    UINT64 DroppedRecords;
    UINT64 DroppedBytes;
    UINT64 NextSeq;
    UINT32 InflightCallbacks;
    // (C) PRY_TRACE_CLASS_BIT(c) of the active informers whose coverage is partial (FILE: only
    // the volumes present at its Enable are attached). Always a subset of ActiveInformerMask.
    // Replaces the reserved word that was here before; the offset is unchanged.
    UINT32 InformerPartialMask;
    UINT64 TrackedDropped;   // process matches not tracked: no table slot, or no payload buffer
    UINT32 TrackedTotal;     // live entries in the tracked set (all sessions)
    UINT32 Reserved3;        // zero
    UINT64 IrqlSkips;        // hook calls skipped because the IRQL was above APC_LEVEL (expected 0)
    // ---- appended after IrqlSkips (size 208 -> 224; the capability tail) ----
    UINT64 LockedFallbacks;  // lock-free tracked-set reads that gave up and were answered under the control lock
    UINT32 SupportedClassMask; // PRY_TRACE_CLASS_BIT(c) values START accepts: PROC|THREAD|IMAGE|META plus implemented informers
    UINT32 ActiveInformerMask; // PRY_TRACE_CLASS_BIT(c) of informers whose reference count is above zero right now
    // ---- appended after ActiveInformerMask (size 224 -> 256) ----
    // Events each informer did not report, summed over its drop kinds (rate, allocation, name,
    // IRQL; each informer documents which it has). Index = informer slot: [0] FILE (class 4),
    // [1] REG (5), [2] HANDLE (6), [3] OBJECT (7, always 0: no emitter). Cumulative since the
    // informer was attached, not reset by STOP.
    UINT64 InformerDropped[4];
    // ---- proc_trace M7: syscall tier summary, appended after InformerDropped (size 256 -> 312) ----
    // Full detail is SYSCALL_STATS (0x8DB). State/Reason as PRY_SYS_STATE_* / PRY_SYS_R_*.
    UINT32 SyscallState;     // 256
    UINT32 SyscallReason;    // 260 last typed refusal (PRY_SYS_R_*), 0 when none
    UINT64 SyscallStored;    // 264 events staged for STORE
    UINT64 SyscallCounted;   // 272 syscalls counted (COUNT_ONLY)
    UINT64 SyscallKmodeExcluded; // 280 nested kernel-mode calls (never emitted)
    UINT64 SyscallRingDropped;   // 288 staging ring overwritten before decode
    UINT64 SyscallToctou;    // 296 records flagged TOCTOU_OR_UNRESOLVED
    UINT64 SyscallEmitted;   // 304 records written by the decode thread
} PRY_TRACE_STATS_OUT, *PPRY_TRACE_STATS_OUT;
C_ASSERT(sizeof(PRY_TRACE_STATS_OUT) == 312);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, SyscallState) == 256);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, SyscallStored) == 264);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, SyscallEmitted) == 304);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, InflightCallbacks) == 176);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, InformerPartialMask) == 180);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, TrackedDropped) == 184);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, IrqlSkips) == 200);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, LockedFallbacks) == 208);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, SupportedClassMask) == 216);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, ActiveInformerMask) == 220);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_STATS_OUT, InformerDropped) == 224);

// ---------------------------------------------------------- ADD_PID ----
typedef struct _PRY_TRACE_ADD_PID_IN {
    UINT32 SessionId;
    UINT32 Pid;
    UINT32 Flags;            // must be 0 in M1
} PRY_TRACE_ADD_PID_IN, *PPRY_TRACE_ADD_PID_IN;
C_ASSERT(sizeof(PRY_TRACE_ADD_PID_IN) == 12);

typedef struct _PRY_TRACE_ADD_PID_OUT {
    UINT32 Status;
} PRY_TRACE_ADD_PID_OUT, *PPRY_TRACE_ADD_PID_OUT;
C_ASSERT(sizeof(PRY_TRACE_ADD_PID_OUT) == 4);

// ----------------------------------------------------------- TRACKED ----
// Output: PRY_TRACE_TRACKED_HDR followed by Count PRY_TRACE_TRACKED_ENTRY.
// Max bounds the entries returned; STATUS_BUFFER_OVERFLOW means more matched.
typedef struct _PRY_TRACE_TRACKED_IN {
    UINT32 SessionId;
    UINT32 Max;
} PRY_TRACE_TRACKED_IN, *PPRY_TRACE_TRACKED_IN;
C_ASSERT(sizeof(PRY_TRACE_TRACKED_IN) == 8);

typedef struct _PRY_TRACE_TRACKED_HDR {
    UINT32 Status;
    UINT32 Count;
} PRY_TRACE_TRACKED_HDR, *PPRY_TRACE_TRACKED_HDR;
C_ASSERT(sizeof(PRY_TRACE_TRACKED_HDR) == 8);

typedef struct _PRY_TRACE_TRACKED_ENTRY {
    UINT32 Pid;
    UINT32 Flags;            // PRY_TRACE_TRK_*
    UINT64 CreateTime;
    UINT32 ParentPid;
    UINT32 Reserved;
} PRY_TRACE_TRACKED_ENTRY, *PPRY_TRACE_TRACKED_ENTRY;
C_ASSERT(sizeof(PRY_TRACE_TRACKED_ENTRY) == 24);

// ---------------------------------------------- record payload layouts ----
// Strings in payloads are UTF-16LE and length-prefixed: UINT16 Bytes, then
// the characters, no NUL. Strings follow the fixed part in the order given
// below. Every record is padded with zeroes to 8 bytes (Size).

// PROC create (fixed part, then Image [cap PRY_TRACE_IMAGE_CCH], CmdLine [cap
// PRY_TRACE_CMDLINE_CCH]). Header Pid = new process, Tid = creator thread.
// IntegrityRid is 0 in M1 (not collected at create time, no allocation allowed).
typedef struct _PRY_TRACE_PROC_CREATE_FIXED {
    UINT32 ParentPid;
    UINT32 CreatorPid;
    UINT32 CreatorTid;
    UINT32 IntegrityRid;
    UINT32 SessionOfProc;
    UINT32 Reserved;
    UINT64 ParentCreateTime;
} PRY_TRACE_PROC_CREATE_FIXED, *PPRY_TRACE_PROC_CREATE_FIXED;
C_ASSERT(sizeof(PRY_TRACE_PROC_CREATE_FIXED) == 32);

// PROC exit. Header Tid = the thread that runs the exit notify (the exiting thread in the
// normal case). Tid is 0 when the exit was found at insert time (ADD_PID, START pids and
// MATCH_EXISTING claim a process that has already terminated; the exiting thread is not known).
typedef struct _PRY_TRACE_PROC_EXIT_PAYLOAD {
    UINT32 ExitStatus;
    UINT32 Reserved;
} PRY_TRACE_PROC_EXIT_PAYLOAD, *PPRY_TRACE_PROC_EXIT_PAYLOAD;
C_ASSERT(sizeof(PRY_TRACE_PROC_EXIT_PAYLOAD) == 8);

// THREAD create. Header Pid = owning process, Tid = creator thread;
// PRY_TRACE_RF_REMOTE when CreatorPid != Pid. StartAddress is 0 in M1.
typedef struct _PRY_TRACE_THREAD_CREATE_PAYLOAD {
    UINT32 ThreadId;
    UINT32 CreatorPid;
    UINT32 CreatorTid;
    UINT32 Reserved;
    UINT64 StartAddress;
} PRY_TRACE_THREAD_CREATE_PAYLOAD, *PPRY_TRACE_THREAD_CREATE_PAYLOAD;
C_ASSERT(sizeof(PRY_TRACE_THREAD_CREATE_PAYLOAD) == 24);

// THREAD exit. Header Tid = exiting thread.
typedef struct _PRY_TRACE_THREAD_EXIT_PAYLOAD {
    UINT32 ThreadId;
    UINT32 Reserved;
} PRY_TRACE_THREAD_EXIT_PAYLOAD, *PPRY_TRACE_THREAD_EXIT_PAYLOAD;
C_ASSERT(sizeof(PRY_TRACE_THREAD_EXIT_PAYLOAD) == 8);

// IMAGE load (fixed part, then Path [cap PRY_TRACE_IMAGE_CCH]). Flags bit0 =
// kernel-mode image (never emitted in M1: kernel images are not tracked).
typedef struct _PRY_TRACE_IMAGE_FIXED {
    UINT64 BaseAddress;
    UINT64 ImageSize;
    UINT32 Flags;
    UINT32 Reserved;
} PRY_TRACE_IMAGE_FIXED, *PPRY_TRACE_IMAGE_FIXED;
C_ASSERT(sizeof(PRY_TRACE_IMAGE_FIXED) == 24);

// META adopted uses the PROC create layout (PRY_TRACE_PROC_CREATE_FIXED plus
// Image; CmdLine empty) with PRY_TRACE_RF_INFERRED set.

// ===== Informer class sections. Each informer worker inserts its ops, payload
// layouts and C_ASSERTs IMMEDIATELY ABOVE its own marker line and nowhere else.
// ----- proc_trace M4: REG (class 5) -----
// Registry callback informer (driver/src/RegInformer.c, CmRegisterCallbackEx). Every
// REG record is emitted at POST-operation: the header carries PRY_TRACE_RF_POST and
// Status = the operation's NTSTATUS. Pid/Tid = the process and thread that made the
// registry call. Failed operations are reported too (Status says why).
#define PRY_TRACE_OP_REG_KEY_OPEN       1    // NtOpenKeyEx (Ex notifications only: the legacy NtOpenKey is not reported)
#define PRY_TRACE_OP_REG_KEY_CREATE     2    // NtCreateKeyEx (Ex only: the legacy NtCreateKey is not reported)
#define PRY_TRACE_OP_REG_VALUE_SET      3    // NtSetValueKey
#define PRY_TRACE_OP_REG_VALUE_DELETE   4    // NtDeleteValueKey
#define PRY_TRACE_OP_REG_KEY_DELETE     5    // NtDeleteKey
#define PRY_TRACE_OP_REG_VALUE_QUERY    6    // NtQueryValueKey
#define PRY_TRACE_OP_REG_KEY_ENUM       7    // NtEnumerateKey
#define PRY_TRACE_OP_REG_VALUE_ENUM     8    // NtEnumerateValueKey
#define PRY_TRACE_OP_REG_KEY_RENAME     9    // NtRenameKey
#define PRY_TRACE_OP_REG_KEY_QUERY      10   // NtQueryKey
#define PRY_TRACE_OP_REG_KEY_LOAD       11   // NtLoadKey (post)
#define PRY_TRACE_OP_REG_KEY_SAVE       12   // NtSaveKey
#define PRY_TRACE_OP_REG_KEY_FLUSH      13   // NtFlushKey

// Caps, in UTF-16 characters (the strings are length-prefixed, see the PROC layout).
#define PRY_TRACE_REG_KEY_CCH           520
#define PRY_TRACE_REG_VALUE_CCH         260
#define PRY_TRACE_REG_NEWNAME_CCH       520
#define PRY_TRACE_REG_PREVIEW           256  // bytes of value data kept (raw, not a string)

// PRY_TRACE_REG_FIXED.Flags
#define PRY_TRACE_REG_F_DATA_TRUNCATED  0x1  // DataSize > PreviewBytes, or the 1 KB output copy ended before the result did (the fault case is DATA_UNREADABLE)
#define PRY_TRACE_REG_F_DATA_UNREADABLE 0x2  // the value data or output buffer could not be read

// Payload = PRY_TRACE_REG_FIXED, then three length-prefixed UTF-16LE strings in this
// order (each UINT16 byte count, then the characters, no NUL; empty = 0 bytes):
//   KeyPath   (cap PRY_TRACE_REG_KEY_CCH): NT path, \REGISTRY\MACHINE\... or \REGISTRY\USER\<sid>\...
//   ValueName (cap PRY_TRACE_REG_VALUE_CCH): the value name for value ops; the enumerated child
//             name for key_enum (subkey) and value_enum (value); empty otherwise.
//   NewName   (cap PRY_TRACE_REG_NEWNAME_CCH): key_rename: the new leaf name; key_load: the hive
//             source file (NT path); empty otherwise.
// then PreviewBytes raw bytes: the first min(DataSize, PRY_TRACE_REG_PREVIEW) bytes of value data
// (value_set: the input data; value_query and value_enum: the output buffer). Zero for other ops.
// Index is the enumeration index (enum ops). DesiredAccess is set for open/create. Options is the
// create options (create), the save format (save), the load flags (load), and 0 otherwise.
typedef struct _PRY_TRACE_REG_FIXED {
    UINT32 DataType;         // 0   REG_* value type (value ops; 0 otherwise)
    UINT32 DataSize;         // 4   original size of the value data (value ops; 0 otherwise)
    UINT32 PreviewBytes;     // 8   raw bytes after the strings; <= PRY_TRACE_REG_PREVIEW
    UINT32 Flags;            // 12  PRY_TRACE_REG_F_*
    UINT32 Index;            // 16  enumeration index
    UINT32 DesiredAccess;    // 20  open/create
    UINT32 Options;          // 24  see above
    UINT32 Reserved;         // 28  zero
} PRY_TRACE_REG_FIXED, *PPRY_TRACE_REG_FIXED;
C_ASSERT(sizeof(PRY_TRACE_REG_FIXED) == 32);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REG_FIXED, DataSize) == 4);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REG_FIXED, PreviewBytes) == 8);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REG_FIXED, Flags) == 12);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REG_FIXED, Index) == 16);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REG_FIXED, DesiredAccess) == 20);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_REG_FIXED, Options) == 24);

// Largest REG payload: fixed part + three full strings + a full preview (2894 bytes).
#define PRY_TRACE_REG_MAX_PAYLOAD ((UINT32)sizeof(PRY_TRACE_REG_FIXED) + \
                                   (2u + PRY_TRACE_REG_KEY_CCH * 2u) + \
                                   (2u + PRY_TRACE_REG_VALUE_CCH * 2u) + \
                                   (2u + PRY_TRACE_REG_NEWNAME_CCH * 2u) + PRY_TRACE_REG_PREVIEW)
C_ASSERT(PRY_TRACE_REG_MAX_PAYLOAD == 2894);
C_ASSERT(PRY_TRACE_REG_MAX_PAYLOAD + sizeof(PRY_TRACE_REC) <= PRY_TRACE_REC_MAX_BYTES);

// @@TRACE_ABI_REG_END (class REG=5, M4)
// ===== FILE class (class 4, M5) =====================================
// Ops are the IRP-level callbacks of the minifilter FILE informer (driver/src/
// FsInformer.c). One record per operation, emitted from the post-operation
// callback with the status and the duration; the name and the write preview were
// captured in the pre-operation callback. Op 0 is never used.
#define PRY_TRACE_OP_FILE_CREATE             1
#define PRY_TRACE_OP_FILE_READ               2
#define PRY_TRACE_OP_FILE_WRITE              3
#define PRY_TRACE_OP_FILE_SET_INFORMATION   4   // rename, delete, disposition, allocation, EOF
#define PRY_TRACE_OP_FILE_CLEANUP            5
#define PRY_TRACE_OP_FILE_CLOSE              6   // reserved: IRP_MJ_CLOSE is not registered in M5
#define PRY_TRACE_OP_FILE_QUERY_INFORMATION 7
#define PRY_TRACE_OP_FILE_DIR_CONTROL        8   // IRP_MN_QUERY_DIRECTORY only (notify is never traced)
#define PRY_TRACE_OP_FILE_FSCTL              9
#define PRY_TRACE_OP_FILE_SECURITY          10   // query and set security
#define PRY_TRACE_OP_FILE_FLUSH             11

// FILE payload Flags (PRY_TRACE_FILE_FIXED.Flags).
#define PRY_TRACE_FILE_PF_PAGING_IO       0x01  // IRP_PAGING_IO (paging reads and writes are not registered; set on other ops)
#define PRY_TRACE_FILE_PF_FAST_IO         0x02  // FLT_IS_FASTIO_OPERATION (cached I/O through the fast path)
#define PRY_TRACE_FILE_PF_NON_CACHED      0x04  // IRP_NOCACHE
#define PRY_TRACE_FILE_PF_TRUNCATED       0x08  // a string, the preview or the payload was cut to its cap
#define PRY_TRACE_FILE_PF_NO_NAME         0x10  // the name could not be queried: Path is empty
#define PRY_TRACE_FILE_PF_PAYLOAD_DROPPED 0x20  // a payload capture was wanted but the ring refused it

#define PRY_TRACE_FILE_PATH_CCH           520   // Path and Path2 caps (chars), as the process image cap
#define PRY_TRACE_FILE_PREVIEW_MAX        256   // raw write preview cap (bytes)
#define PRY_TRACE_FILE_PAYLOAD_MAX        (4u * 1024u * 1024u)  // per-event payload cap (bytes); also the CONFIG hard cap

// Fixed part of a FILE record. Then, in order: Path (length-prefixed UTF-16LE,
// cap PRY_TRACE_FILE_PATH_CCH), Path2 (rename/link target, same cap, empty when not
// applicable), then PreviewBytes raw bytes (writes only). Strings and preview are
// packed without padding; the record is padded to 8 bytes by the driver.
// Round 8: the header Status of a FILE record is the completion status the post-operation saw. A write
// row can carry STATUS_FLT_NO_HANDLER_DEFINED (0xC01C0004): that is the status FltMgr reported for the
// operation, not a file-system result, so such a row's Information does not attest the bytes written.
// Data is attested by the payload records and by file_reconstruct, not by the row status alone.
typedef struct _PRY_TRACE_FILE_FIXED {
    UINT32 CreateOptions;   // 0  create: Options (CreateOptions in the low 24 bits, disposition in bits 24..31)
    UINT32 DesiredAccess;   // 4  create: desired access
    UINT32 ShareAccess;     // 8  create: share access
    UINT32 FileAttributes;  // 12 create: file attributes
    UINT64 Offset;          // 16 read/write: byte offset
    UINT64 Length;          // 24 read/write/query/set/dir/security: requested length
    UINT64 Information;     // 32 completed bytes (IoStatus.Information, post-op)
    UINT64 FileId;          // 40 always 0 in M5 (not collected)
    UINT32 InfoClass;       // 48 set/query info class, dir-control class, FSCTL code, security information bits
    UINT32 Flags;           // 52 PRY_TRACE_FILE_PF_*
    UINT64 DurationNs;      // 56 pre-operation to post-operation, nanoseconds
    UINT64 PayloadId;       // 64 monotonic payload id (see PRY_TRACE_PAYLOAD_*); 0 = no payload
    UINT32 PayloadLen;      // 72 bytes captured into the payload ring (0 when none)
    UINT32 PreviewBytes;    // 76 raw preview bytes that follow the strings (0..PRY_TRACE_FILE_PREVIEW_MAX)
} PRY_TRACE_FILE_FIXED, *PPRY_TRACE_FILE_FIXED;
C_ASSERT(sizeof(PRY_TRACE_FILE_FIXED) == 80);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_FILE_FIXED, PayloadId) == 64);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_FILE_FIXED, PreviewBytes) == 76);

// Largest FILE record payload: fixed part, two capped strings, the preview.
#define PRY_TRACE_FILE_REC_MAX_PAYLOAD (80u + 2u + PRY_TRACE_FILE_PATH_CCH * 2u + 2u + PRY_TRACE_FILE_PATH_CCH * 2u + PRY_TRACE_FILE_PREVIEW_MAX)

// ---------------------------------------------------- payload capture (M5) ----
// Writes of tracked processes can have their bytes copied into a driver payload
// ring (NonPaged, separate from the event ring). The ring is FIFO: PAYLOAD_READ
// returns the oldest records first and removes them. A capture that does not fit
// is dropped and counted (no overwrite): the event then carries PAYLOAD_DROPPED.
// PAYLOAD_CONFIG sets the per-event cap of one session (0 = off); the agent issues
// it right after every FILE START. Config is per session slot and is only consulted
// while that slot's session is active.
#define PRY_FUNC_TRACE_PAYLOAD_READ    0x8D7   // METHOD_OUT_DIRECT (mirrors TRACE_READ)
#define PRY_FUNC_TRACE_PAYLOAD_CONFIG  0x8D8   // METHOD_BUFFERED
#define PRY_IOCTL_TRACE_PAYLOAD_READ   PRY_IOCTL(PRY_FUNC_TRACE_PAYLOAD_READ, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_PAYLOAD_CONFIG PRY_IOCTL(PRY_FUNC_TRACE_PAYLOAD_CONFIG, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _PRY_TRACE_PAYLOAD_CONFIG_IN {
    UINT32 SessionId;       // 1..PRY_TRACE_MAX_SESSIONS; the session must be the one being configured
    UINT32 CaptureMax;      // bytes captured per write event: 0 = off, else min(this, PRY_TRACE_FILE_PAYLOAD_MAX)
} PRY_TRACE_PAYLOAD_CONFIG_IN, *PPRY_TRACE_PAYLOAD_CONFIG_IN;
C_ASSERT(sizeof(PRY_TRACE_PAYLOAD_CONFIG_IN) == 8);

typedef struct _PRY_TRACE_PAYLOAD_CONFIG_OUT {
    UINT32 Status;          // NTSTATUS; STATUS_INVALID_PARAMETER for a bad slot or a CaptureMax above the hard cap
    UINT32 CaptureMaxEffective;
    UINT32 RingBytes;       // payload ring capacity (0 when none is allocated)
    UINT32 Reserved;
} PRY_TRACE_PAYLOAD_CONFIG_OUT, *PPRY_TRACE_PAYLOAD_CONFIG_OUT;
C_ASSERT(sizeof(PRY_TRACE_PAYLOAD_CONFIG_OUT) == 16);

typedef struct _PRY_TRACE_PAYLOAD_READ_IN {
    UINT32 MaxBytes;        // 0 = as much as the output buffer holds; a nonzero value below PRY_TRACE_PAYLOAD_REC_MAX is raised to it (one record must fit)
    UINT32 Flags;           // must be 0
} PRY_TRACE_PAYLOAD_READ_IN, *PPRY_TRACE_PAYLOAD_READ_IN;
C_ASSERT(sizeof(PRY_TRACE_PAYLOAD_READ_IN) == 8);

// Output (METHOD_OUT_DIRECT): this header, then Count records, oldest first. Same
// buffer rules as TRACE_READ: below sizeof(header) nothing is written; below
// PRY_TRACE_PAYLOAD_READ_MIN_OUT only the header is written with STATUS_BUFFER_TOO_SMALL
// and Reserved = PRY_TRACE_PAYLOAD_READ_MIN_OUT.
typedef struct _PRY_TRACE_PAYLOAD_READ_HDR {
    UINT32 Status;
    UINT32 Count;               // records following the header
    UINT32 Bytes;               // bytes of records following the header (8-byte padded)
    UINT32 Reserved;            // BUFFER_TOO_SMALL: required output size; else 0
    UINT64 LastPayloadId;       // highest id in this batch (0 if none)
    UINT64 DroppedPayloads;     // cumulative refusals (ring full, no ring, copy fault), since the ring was allocated
    UINT64 DroppedBytes;
    UINT64 RingCapacityBytes;
    UINT64 RingUsedBytes;
} PRY_TRACE_PAYLOAD_READ_HDR, *PPRY_TRACE_PAYLOAD_READ_HDR;
C_ASSERT(sizeof(PRY_TRACE_PAYLOAD_READ_HDR) == 56);

// One payload record: this header, then Length bytes, then zero padding to 8 bytes.
typedef struct _PRY_TRACE_PAYLOAD_REC {
    UINT32 Size;            // 0  header + Length + padding
    UINT32 Length;          // 4  captured bytes (the write's data, from its start)
    UINT64 PayloadId;       // 8  monotonic, starts at 1
    UINT32 Pid;             // 16 writer process
    UINT32 Flags;           // 20 PRY_TRACE_PAYLOAD_F_*
    UINT64 Offset;          // 24 byte offset of the write (the event's Offset)
} PRY_TRACE_PAYLOAD_REC, *PPRY_TRACE_PAYLOAD_REC;
C_ASSERT(sizeof(PRY_TRACE_PAYLOAD_REC) == 32);

#define PRY_TRACE_PAYLOAD_F_TRUNCATED  0x1         // Length < the write's requested length (cap applied)
#define PRY_TRACE_PAYLOAD_F_FILLER     0x80000000u // driver wrap filler: skipped by READ, never returned
#define PRY_TRACE_PAYLOAD_REC_MAX      (32u + PRY_TRACE_FILE_PAYLOAD_MAX)
#define PRY_TRACE_PAYLOAD_READ_MIN_OUT (sizeof(PRY_TRACE_PAYLOAD_READ_HDR) + PRY_TRACE_PAYLOAD_REC_MAX)

// @@TRACE_ABI_FILE_END (class FILE=4, M5)
// ----- proc_trace M6: HANDLE (class 6) and OBJECT (class 7) -----
// HANDLE records are emitted by driver/src/ObInformer.c (ObRegisterCallbacks,
// pre-operation, read-only). OBJECT is schema only in M6: no driver code emits it.
//
// Header semantics for HANDLE: Pid = actor (the process that created or duplicated
// the handle), Tid = actor thread. A create is never a self-open (dropped), so its record
// has RF_REMOTE set. A duplicate is an event when the handle lands in a process other than
// the actor (D2): RF_REMOTE is set then, and only then. ProcCreateTime is the actor's create
// time when it was read, and 0 when it was not. A zero is not an identity, so a reader must
// not match on it. The handle counts are attempts, not grants: the callback never changes
// the access it sees.
//
// HANDLE ops: 1 process_handle (the object is a process), 2 thread_handle (the object
// is a thread; TargetTid names it). Both share PRY_TRACE_HANDLE_FIXED.
#define PRY_TRACE_OP_HANDLE_PROCESS          1
#define PRY_TRACE_OP_HANDLE_THREAD           2
#define PRY_TRACE_HANDLE_OPERATION_CREATE    1   // PRY_TRACE_HANDLE_FIXED.Operation
#define PRY_TRACE_HANDLE_OPERATION_DUPLICATE 2

// PRY_TRACE_HANDLE_FIXED.Flags
#define PRY_TRACE_HANDLE_F_KERNEL            0x00000001  // KernelHandle: opened by kernel-mode code
#define PRY_TRACE_HANDLE_F_SOURCE_IS_TARGET  0x00000002  // reserved: never set in M6 (self-opens are dropped)
#define PRY_TRACE_HANDLE_F_TARGET_TRACKED    0x00000004  // the target process is tracked (duplicates: or DupTargetPid is)
#define PRY_TRACE_HANDLE_F_SOURCE_TRACKED    0x00000008  // the actor is tracked (duplicates: or DupSourcePid is)
#define PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS 0x00000010  // cross-process, OriginalDesiredAccess has a suspicious bit

// String caps (characters). The driver writes the LEAF name of each process image
// (EPROCESS ImageFileName, at most 15 characters), never a full path.
#define PRY_TRACE_HANDLE_IMAGE_CCH           260
#define PRY_TRACE_OBJECT_NAME_CCH            520

// access_suspicious masks. A handle to a DIFFERENT process whose OriginalDesiredAccess
// has ANY bit of the mask for its object type is suspicious. The ALL_ACCESS values are
// the full masks (0x1FFFFF); they contain every bit above, so the bit test already
// covers them. Tested bitwise, never as a numeric comparison.
#define PRY_TRACE_PROC_VM_OPERATION          0x00000008  // PROCESS_VM_OPERATION
#define PRY_TRACE_PROC_CREATE_THREAD         0x00000002  // PROCESS_CREATE_THREAD
#define PRY_TRACE_PROC_VM_WRITE              0x00000020  // PROCESS_VM_WRITE
#define PRY_TRACE_PROC_DUP_HANDLE            0x00000040  // PROCESS_DUP_HANDLE
#define PRY_TRACE_PROC_SET_INFORMATION       0x00000200  // PROCESS_SET_INFORMATION
#define PRY_TRACE_PROC_ALL_ACCESS            0x001FFFFF  // PROCESS_ALL_ACCESS (contains the bits above)
#define PRY_TRACE_THREAD_SUSPEND_RESUME      0x00000002  // THREAD_SUSPEND_RESUME
#define PRY_TRACE_THREAD_SET_CONTEXT         0x00000010  // THREAD_SET_CONTEXT
#define PRY_TRACE_THREAD_ALL_ACCESS          0x001FFFFF  // THREAD_ALL_ACCESS (contains the bits above)
#define PRY_TRACE_ACCESS_SUSPICIOUS_PROC_MASK \
    (PRY_TRACE_PROC_VM_OPERATION | PRY_TRACE_PROC_CREATE_THREAD | PRY_TRACE_PROC_VM_WRITE | \
     PRY_TRACE_PROC_DUP_HANDLE | PRY_TRACE_PROC_SET_INFORMATION)
#define PRY_TRACE_ACCESS_SUSPICIOUS_THREAD_MASK \
    (PRY_TRACE_THREAD_SUSPEND_RESUME | PRY_TRACE_THREAD_SET_CONTEXT)

// HANDLE payload (ops 1 and 2): this fixed part, then SourceImage and TargetImage.
// Both strings are UTF-16LE, length-prefixed (UINT16 byte count, no NUL), leaf names,
// cap PRY_TRACE_HANDLE_IMAGE_CCH. A string the driver could not resolve is empty.
typedef struct _PRY_TRACE_HANDLE_FIXED {
    UINT32 SourcePid;             // 0   actor process (= header Pid)
    UINT32 SourceTid;             // 4   actor thread (= header Tid)
    UINT32 TargetPid;             // 8   process that owns the object
    UINT32 TargetTid;             // 12  target thread (thread_handle), 0 for process_handle
    UINT32 DesiredAccess;         // 16  access as the driver saw it (pry never modifies it)
    UINT32 OriginalDesiredAccess; // 20  access the caller asked for (decoders test this one)
    UINT32 Operation;             // 24  PRY_TRACE_HANDLE_OPERATION_*
    UINT32 Flags;                 // 28  PRY_TRACE_HANDLE_F_*
    UINT64 SourceCreateTime;      // 32  FILETIME create time of SourcePid
    UINT64 TargetCreateTime;      // 40  FILETIME create time of TargetPid
    UINT32 DupSourcePid;          // 48  duplicate only: process whose table held the source handle
    UINT32 DupTargetPid;          // 52  duplicate only: process that receives the new handle
} PRY_TRACE_HANDLE_FIXED, *PPRY_TRACE_HANDLE_FIXED;
C_ASSERT(sizeof(PRY_TRACE_HANDLE_FIXED) == 56);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_HANDLE_FIXED, OriginalDesiredAccess) == 20);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_HANDLE_FIXED, SourceCreateTime) == 32);
C_ASSERT(FIELD_OFFSET(PRY_TRACE_HANDLE_FIXED, DupSourcePid) == 48);

// OBJECT ops (class 7, reserved range 1..31). Schema for the future syscall tier.
#define PRY_TRACE_OP_OBJECT_MUTANT           1
#define PRY_TRACE_OP_OBJECT_SECTION          2
#define PRY_TRACE_OP_OBJECT_NAMED_PIPE       3
#define PRY_TRACE_OP_OBJECT_ALPC_PORT        4
#define PRY_TRACE_OP_OBJECT_TOKEN            5
#define PRY_TRACE_OP_OBJECT_JOB              6
#define PRY_TRACE_OBJECT_OP_CREATE           1   // PRY_TRACE_OBJECT_FIXED.Operation
#define PRY_TRACE_OBJECT_OP_OPEN             2

// OBJECT payload (generic, every op): this fixed part, then Name (UTF-16LE, length-
// prefixed, cap PRY_TRACE_OBJECT_NAME_CCH). Reserved fields are written as 0.
typedef struct _PRY_TRACE_OBJECT_FIXED {
    UINT32 Operation;             // 0   PRY_TRACE_OBJECT_OP_*
    UINT32 DesiredAccess;         // 4   requested access (raw, no per-type decoding in M6)
    UINT32 Flags;                 // 8   reserved, 0
    UINT32 Reserved;              // 12  0
} PRY_TRACE_OBJECT_FIXED, *PPRY_TRACE_OBJECT_FIXED;
C_ASSERT(sizeof(PRY_TRACE_OBJECT_FIXED) == 16);

// @@TRACE_ABI_OBJ_END (classes HANDLE=6 and OBJECT=7, M6)
// ===== proc_trace M7: syscall tier (class SYSCALL=8, OBJECT=7 via the syscall source) =====
// Source: hal_etw only (opt-in, lab-only, build-pinned to 26200 UBR 9457). Driver files:
// driver/src/SysSrc.h, SysSrcHal.c (arm/calibrate/hook/restore), SysDecode.c (decode thread).
// Contract: docs/plans/2026-12-01-proc-trace-contracts.md section 7.
//
// Arming is two-phase because calibration needs user-mode syscalls from the calibration thread
// (the agent's): PHASE_LEARN runs the static refuse checks, then opens a learn window that swaps
// the slot for a forwarder that records only the calibration TID; PHASE_COMMIT verifies what was
// learned against the agent's magic arguments and either installs the committed forwarder or
// restores the slot. Every refusal is typed (PRY_SYS_R_*) and the slot is restored before the
// call returns. The arm holds one syscall reference until a START takes over; a PENDING arm with
// no START is restored by the lease work routine when PRY_SYS_ARM_LEASE_MS expires.

#define PRY_FUNC_TRACE_SYSCALL_ARM       0x8D9
#define PRY_FUNC_TRACE_SYSCALL_DISARM    0x8DA
#define PRY_FUNC_TRACE_SYSCALL_STATS     0x8DB
#define PRY_FUNC_TRACE_SYSCALL_COUNTERS  0x8DC
#define PRY_FUNC_TRACE_SYSCALL_CONFIG    0x8DD
#define PRY_FUNC_TRACE_SYSCALL_SSNMAP    0x8DE
// 0x8DF: reserved, not allocated in M7.

#define PRY_IOCTL_TRACE_SYSCALL_ARM       PRY_IOCTL(PRY_FUNC_TRACE_SYSCALL_ARM,      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_SYSCALL_DISARM    PRY_IOCTL(PRY_FUNC_TRACE_SYSCALL_DISARM,   METHOD_BUFFERED, FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_SYSCALL_STATS     PRY_IOCTL(PRY_FUNC_TRACE_SYSCALL_STATS,    METHOD_BUFFERED, FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_SYSCALL_COUNTERS  PRY_IOCTL(PRY_FUNC_TRACE_SYSCALL_COUNTERS, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_SYSCALL_CONFIG    PRY_IOCTL(PRY_FUNC_TRACE_SYSCALL_CONFIG,   METHOD_BUFFERED, FILE_ANY_ACCESS)
#define PRY_IOCTL_TRACE_SYSCALL_SSNMAP    PRY_IOCTL(PRY_FUNC_TRACE_SYSCALL_SSNMAP,   METHOD_BUFFERED, FILE_ANY_ACCESS)

// Build pin and calibrated layout (26200.9457, validated by the spike reports).
#define PRY_SYS_BUILD              26200
#define PRY_SYS_UBR                9457
#define PRY_SYS_SLOT_DEFAULT       0x248     // HalPrivateDispatchTable slot read by the PMC reserve path
#define PRY_SYS_TABLE_VERSION      0x3d      // first dword of HalPrivateDispatchTable on that build
#define PRY_SYS_HOOKID_SYSCALL_ENTER 0x0F33 // PERFINFO_LOG_TYPE_SYSCALL_ENTER
#define PRY_SYS_HEADER_A           0x00601802
#define PRY_SYS_HEADER_B           0x00501802

// Limits. Counter index space: nt SSN n -> n (n < 1024); win32k 0x1000|n -> 1024 + (n & 0x7FF);
// everything else -> PRY_SYS_CNT_UNKNOWN.
#define PRY_SYS_NT_MAX             1024
#define PRY_SYS_W32_MAX            2048
#define PRY_SYS_CNT_SLOTS          4096
#define PRY_SYS_CNT_UNKNOWN        4095
#define PRY_SYS_BLOCKS             32        // per-process counter blocks (keyed by pid + create time)
#define PRY_SYS_ARGS_MAX           16        // staging array size; captured args are capped at PRY_SYS_ARGS_VERIFIED (11)
#define PRY_SYS_STAGE_EVENTS       32768     // staging ring (driver-internal; spike sized 32768)
#define PRY_SYS_CFG_MAX            256       // SYSCALL_CONFIG entries per call
#define PRY_SYS_PAIRS_PER_REPLY    128       // SYSCALL_COUNTERS (ssn, count) pairs per call
#define PRY_SYS_SSNMAP_MAX         256       // SYSCALL_SSNMAP entries per call
#define PRY_SYS_ARM_LEASE_MS       30000     // a PENDING or LEARNING arm with no START is restored after this
#define PRY_SYS_LEARN_WINDOW_MAX   64        // learn events kept per calibration: only the QIP and CreateThreadEx SSNs (33 needed; other SSNs do not take a slot; 64 leaves room for 31 duplicate or foreign events; driver-internal, NonPaged for the learn window only)
#define PRY_SYS_MAGIC_MAX          32        // COMMIT magic samples (NtQueryInformationProcess, 5 args each)

// Arm phases (PRY_SYS_ARM_IN.Phase).
#define PRY_SYS_PHASE_LEARN        1
#define PRY_SYS_PHASE_COMMIT       2

// PRY_SYS_ARM_IN.Flags
#define PRY_SYS_ARMF_COST_ACCEPTED   0x00000001  // operator accepted the system-wide cost (about +240 ns per syscall)
#define PRY_SYS_ARMF_HAL_ETW_ENABLED 0x00000002  // config gate: hal_etw source enabled on this agent
#define PRY_SYS_ARMF_LOGGER_OK       0x00000004  // agent preflight: its system-logger SYSCALL+PMC trigger holds a free slot
#define PRY_SYS_ARMF_VBS_RUNNING     0x00000008  // agent: Win32_DeviceGuard / registry says VBS is running (driver cannot see it alone; refuses vbs_hvci_on)

// Arm state (PRY_SYS_STATS_OUT.State, PRY_SYS_ARM_OUT.State).
#define PRY_SYS_STATE_DISARMED     0   // slot holds the original value; no hook
#define PRY_SYS_STATE_LEARNING     1   // learn window open; the slot holds the learn forwarder
#define PRY_SYS_STATE_PENDING      2   // committed hook installed; no syscall session yet (arm reference held)
#define PRY_SYS_STATE_HELD         3   // committed hook installed; one or more syscall sessions hold it

// Typed reasons (PRY_SYS_ARM_OUT.Reason and the refusal of START). Values are part of the ABI.
#define PRY_SYS_R_OK                    0
#define PRY_SYS_R_VBS_HVCI_ON           1   // code integrity reports HVCI (VBS-backed); refuse
#define PRY_SYS_R_KERNEL_DEBUGGER       2   // a kernel debugger is enabled (PatchGuard cannot be judged)
#define PRY_SYS_R_BUILD_NOT_ALLOWLISTED 3   // RtlGetVersion build is not 26200 or the UBR is not 9457
#define PRY_SYS_R_CALIBRATION_FAILED    4   // any calibration stage failed (see ARM_OUT.Stage)
#define PRY_SYS_R_LOGGER_OR_PMC_BUSY    5   // the agent reports its trigger slot is not free (LOGGER_OK clear)
#define PRY_SYS_R_COST_NOT_ACCEPTED     6   // COST_ACCEPTED not set
#define PRY_SYS_R_HAL_ETW_DISABLED      7   // HAL_ETW_ENABLED not set
#define PRY_SYS_R_NOT_ARMED             8   // START of a SYSCALL/OBJECT class with no armed subsystem
#define PRY_SYS_R_ALREADY_ARMED         9   // ARM while armed or learning
#define PRY_SYS_R_SESSIONS_HOLD_ARM    10   // DISARM while a syscall session holds the arm (STOP the session first)
#define PRY_SYS_R_SLOT_NOT_ORIGINAL    11   // the slot holds a target outside ntoskrnl code, or was already swapped
#define PRY_SYS_R_TABLE_VERSION        12   // HalPrivateDispatchTable version differs from the expectation
#define PRY_SYS_R_TRIGGER_SILENT       13   // learn saw no SysCallEnter from the calibration thread (trigger off)
#define PRY_SYS_R_BAD_ARG              14   // malformed IN block
#define PRY_SYS_R_NOT_LEARNED          15   // COMMIT without a learn window, or the window expired
#define PRY_SYS_R_LEARN_INCONSISTENT   16   // learned offsets disagree across samples or with the magic values
#define PRY_SYS_R_NOT_CALIBRATED       17   // reserved
#define PRY_SYS_R_STUCK                18   // an earlier restore did not drain in time: memory kept, arms refused until it drains

// Calibration stages (PRY_SYS_ARM_OUT.Stage, low 16 bits). The high 16 bits carry the FailSub code below
// (PRY_SYS_ARM_OUT.Stage = stage | (fail_sub << PRY_SYS_SUB_SHIFT)); a success has FailSub 0. Packed so the
// ARM_OUT size and the ABI revision stay unchanged (M7 review round 4).
#define PRY_SYS_STAGE_STATIC       1
#define PRY_SYS_STAGE_LEARN        2
#define PRY_SYS_STAGE_COMMIT       3
#define PRY_SYS_STAGE_MASK         0x0000FFFFu
#define PRY_SYS_SUB_SHIFT          16

// COMMIT failure sub-codes (the high 16 bits of ARM_OUT.Stage; the STATS CalibFailSub field holds the last one).
// Reason stays PRY_SYS_R_LEARN_INCONSISTENT (16) for every sub-code except the two noted.
#define PRY_SYS_SUB_NONE              0    // no failure
#define PRY_SYS_SUB_NO_EVENTS         1    // the learn window holds no QIP/CreateThreadEx event
#define PRY_SYS_SUB_RA_VOTE           2    // no return address is shared by enough learn events
#define PRY_SYS_SUB_NO_QIP            3    // no event with the NtQueryInformationProcess SSN and this return address
#define PRY_SYS_SUB_TOO_FEW_MATCHED   4    // fewer magic samples found in the window than (N - N/8)
#define PRY_SYS_SUB_ARG_NOT_FOUND     5    // an argument slot holds its magic in fewer samples than (N - N/8)
#define PRY_SYS_SUB_TOO_MANY_OUTLIERS 6    // matched samples disagree with the winning offsets beyond N/8
#define PRY_SYS_SUB_NO_CTE            7    // no event with the NtCreateThreadEx SSN and this return address
#define PRY_SYS_SUB_CTE_NOT_CONTIG    8    // the 11-argument sample does not read back args 1..11
#define PRY_SYS_SUB_TRAP_NOT_FOUND    9    // no trap-frame position holds a user frame for enough events
#define PRY_SYS_SUB_RAX_NOT_FOUND    10    // no trap-frame RAX slot holds each event's SSN for enough events
#define PRY_SYS_SUB_MAGIC_NOT_UNIQUE 11    // the magic low dwords of one argument repeat across samples (BAD_ARG)
// Learn-window tolerance: a calibration check passes when at least N - N/8 of the N magic samples agree (28 of 32).

// Policy per SSN (PRY_SYS_CONFIG_ENTRY.Policy). Unlisted SSNs are COUNT_ONLY.
#define PRY_SYS_POLICY_COUNT       0   // per-(pid, SSN) counter only
#define PRY_SYS_POLICY_STORE       1   // PRY_TRC_SYSCALL record (SYSCALL class)
#define PRY_SYS_POLICY_OBJECT      2   // PRY_TRC_OBJECT record (OBJECT class, op = ObjectOp)

// Decode kinds (PRY_SYS_CONFIG_ENTRY.DecodeKind): which arguments name handles and user pointers.
#define PRY_SYS_DK_NONE            0
#define PRY_SYS_DK_PROC_A1         1   // arg1 = process handle (target pid)
#define PRY_SYS_DK_VM_ALLOC        2   // arg1 process; arg2 *BaseAddress; arg4 *RegionSize
#define PRY_SYS_DK_VM_PROTECT      3   // arg1 process; arg2 *BaseAddress; arg3 *RegionSize; arg4 NewProtect
#define PRY_SYS_DK_VM_WRITE        4   // arg1 process; arg2 target address; arg4 size
#define PRY_SYS_DK_THREAD_A1       5   // arg1 = thread handle (target tid and pid)
#define PRY_SYS_DK_THREAD_CTX      6   // arg1 thread; arg2 *CONTEXT (Rbx read at offset 0x90)
#define PRY_SYS_DK_CREATE_THREAD   7   // arg4 process; arg5 start routine; stack args for the 11-arg form
#define PRY_SYS_DK_APC             8   // arg1 thread; arg2 APC routine
#define PRY_SYS_DK_SECTION_CREATE  9   // arg3 *OBJECT_ATTRIBUTES; stack arg 7 = file handle
#define PRY_SYS_DK_MAP_VIEW       10   // arg1 section; arg2 process; arg3 *BaseAddress; stack arg 7 *ViewSize
#define PRY_SYS_DK_OA_A3          11   // arg3 *OBJECT_ATTRIBUTES (name only)
#define PRY_SYS_DK_DUP            12   // arg1 source process; arg2 source handle; arg3 target process
#define PRY_SYS_DK_TOKEN_A1       13   // arg1 = token or process handle
#define PRY_SYS_DK_MAX            13

// Record flags for PRY_SYS_EVT_FIXED.Flags.
#define PRY_SYS_EF_DECODED                0x00000001
#define PRY_SYS_EF_TOCTOU_OR_UNRESOLVED   0x00000002  // a user pointer or handle was read later; or unresolved
#define PRY_SYS_EF_KMODE_EXCLUDED_COUNTED 0x00000004  // reserved: kernel-mode nested calls are never emitted
#define PRY_SYS_EF_TRAP                   0x00000008  // UserRip/UserRsp came from the user trap frame
#define PRY_SYS_EF_W32K                   0x00000010  // win32k table (Ssn = 0x1000 | index)
#define PRY_SYS_EF_ARGS                   0x00000020  // Args[] captured synchronously from the kernel stack
#define PRY_SYS_EF_USER                   0x00000040  // the trap frame RAX equals the SSN: a direct user syscall
#define PRY_SYS_EF_ARGS_CAPPED            0x00000080  // args beyond PRY_SYS_ARGS_VERIFIED were not captured (contiguity verified only to 11)

// PRY_TRC_SYSCALL op 1 payload: PRY_SYS_EVT_FIXED, then ArgCount UINT64 values, then TLVs.
// TLVs are {UINT16 Kind, UINT16 Len, Len bytes}, packed; kinds below. The record is padded by the driver.
#define PRY_TRACE_OP_SYSCALL_CALL  1
#define PRY_SYS_TLV_TARGET_PID     1   // UINT32
#define PRY_SYS_TLV_TARGET_TID     2   // UINT32
#define PRY_SYS_TLV_OBJECT_TYPE    3   // UINT32 (PRY_TRACE_OP_OBJECT_*)
#define PRY_SYS_TLV_NAME_UTF16     4   // bytes, UTF-16LE, no NUL (OBJECT_ATTRIBUTES name)
#define PRY_SYS_TLV_REGION_BASE    5   // UINT64 (*BaseAddress as read later)
#define PRY_SYS_TLV_REGION_SIZE    6   // UINT64 (*RegionSize as read later)
#define PRY_SYS_TLV_PROTECTION     7   // UINT32
#define PRY_SYS_TLV_ACCESS         8   // UINT32
#define PRY_SYS_TLV_SECTION_ATTRS  9   // UINT32
#define PRY_SYS_TLV_FILE_NAME_UTF16 10 // bytes, UTF-16LE (FileObject->FileName, no IRP)
#define PRY_SYS_TLV_APC_ROUTINE    11  // UINT64
#define PRY_SYS_TLV_CONTEXT_REG    12  // UINT64 (CONTEXT.Rbx)
#define PRY_SYS_TLV_TOCTOU         13  // PRY_SYS_TOCTOU_TLV: which handle/user-derived fields may be stale (HIGH-2)

// TOCTOU TLV (kind 13), emitted after the other TLVs of the same record when any field is flagged.
// Used by SYSCALL records and by OBJECT records (after the name; PRY_TRACE_OBJECT_FIXED is unchanged).
// FieldMask bits name the flagged fields. Reason bits say why:
//   LATENCY (1)              decode latency (TSC, calibrated at arm) exceeded PRY_SYS_DECODE_LATENCY_US
//   UNVERIFIABLE_HANDLE (2)  the value came from a real (non-pseudo) handle: nothing at decode time proves
//                            the handle still names the object it named at the syscall
//   USER_MEMORY (4)          the value was read from user memory after the syscall
// Pseudo handles (-1 process, -2 thread) name the event's own process/thread and are verifiable.
#define PRY_SYS_DECODE_LATENCY_US  50
#define PRY_SYS_TF_TARGET_PID      0x00000001
#define PRY_SYS_TF_TARGET_TID      0x00000002
#define PRY_SYS_TF_REGION          0x00000004
#define PRY_SYS_TF_NAME            0x00000008
#define PRY_SYS_TF_FILE            0x00000010
#define PRY_SYS_TF_ROUTINE         0x00000020
#define PRY_SYS_TF_CONTEXT         0x00000040
#define PRY_SYS_TR_LATENCY         0x00000001
#define PRY_SYS_TR_UNVERIFIABLE_HANDLE 0x00000002
#define PRY_SYS_TR_USER_MEMORY     0x00000004
#define PRY_SYS_TR_PARTIAL_NAME        0x00000008  // a file name that is relative to the open's root (FileObject->FileName), not a full path (F15)
#define PRY_SYS_ARGS_VERIFIED      11           // stack-argument contiguity is verified through argument 11 (NtCreateThreadEx)
// Stack-argument unit (F1): KiArgumentTable[ssn] is in 4-byte units on this build (NtCreateThreadEx = 0x1C -> 7
// stack args, 11 total). Calibration computes the unit and refuses unless the 11-argument magic call proves it
// (args 1..11 exact). The unit is reported as ArgUnit in ARM_OUT, SSNMAP_OUT and STATS_OUT.
#define PRY_SYS_ARG_UNIT           4

typedef struct _PRY_SYS_TOCTOU_TLV {
    UINT32 FieldMask;        // PRY_SYS_TF_*
    UINT32 Reason;           // PRY_SYS_TR_*
    UINT32 LatencyUs;        // decode latency measured at decode time (0 when not calibrated)
    UINT32 Reserved;         // 0
} PRY_SYS_TOCTOU_TLV, *PPRY_SYS_TOCTOU_TLV;
C_ASSERT(sizeof(PRY_SYS_TOCTOU_TLV) == 16);

typedef struct _PRY_SYS_EVT_FIXED {
    UINT32 Ssn;              // 0  win32k: 0x1000 | index
    UINT32 ArgCount;         // 4  4 + KiArgumentTable[ssn] / 4 (stack-arg bytes in 4-byte units), capped at PRY_SYS_ARGS_VERIFIED
    UINT32 Flags;            // 8  PRY_SYS_EF_*
    UINT32 DecodeKind;       // 12 PRY_SYS_DK_*
    UINT64 UserRip;          // 16 0 when no trap frame was found
    UINT64 UserRsp;          // 24
} PRY_SYS_EVT_FIXED, *PPRY_SYS_EVT_FIXED;
C_ASSERT(sizeof(PRY_SYS_EVT_FIXED) == 32);

typedef struct _PRY_SYS_TLV_HDR {
    UINT16 Kind;
    UINT16 Len;
} PRY_SYS_TLV_HDR, *PPRY_SYS_TLV_HDR;
C_ASSERT(sizeof(PRY_SYS_TLV_HDR) == 4);

// OBJECT record (class 7) from a policy OBJECT entry: PRY_TRACE_OBJECT_FIXED then Name (UTF-16LE).
// Op is the config ObjectOp (PRY_TRACE_OP_OBJECT_*).

// ---- SYSCALL_ARM (0x8D9) ----
typedef struct _PRY_SYS_ARM_IN {
    UINT32 SessionId;        // 0   1..PRY_TRACE_MAX_SESSIONS; the session START will use with a SYSCALL/OBJECT class
    UINT32 Phase;            // 4   PRY_SYS_PHASE_LEARN or PRY_SYS_PHASE_COMMIT
    UINT32 Flags;            // 8   PRY_SYS_ARMF_* (LEARN phase)
    UINT32 SlotOffset;       // 12  0 = PRY_SYS_SLOT_DEFAULT
    UINT32 TableVersion;     // 16  expected dword 0 of HalPrivateDispatchTable (0 = any)
    UINT32 Build;            // 20  build the agent observed (informative; the driver checks its own build)
    UINT32 Ubr;              // 24  UBR the agent read from the registry; must equal PRY_SYS_UBR
    UINT32 HookId;           // 28  0 = PRY_SYS_HOOKID_SYSCALL_ENTER
    UINT32 HeaderA;          // 32  0 = PRY_SYS_HEADER_A
    UINT32 HeaderB;          // 36  0 = PRY_SYS_HEADER_B
    UINT32 CalibPid;         // 40  LEARN: the calibration process
    UINT32 CalibTid;         // 44  LEARN: only SysCallEnter events of this thread are learned
    UINT32 SsnQip;           // 48  SSN of NtQueryInformationProcess (magic samples)
    UINT32 SsnCreateThreadEx;// 52  SSN of NtCreateThreadEx (11-argument check)
    UINT32 SsnGetCpu;        // 56  SSN of NtGetCurrentProcessorNumber (learn filler, 0 = none)
    UINT32 MagicCount;       // 60  COMMIT: magic samples in Magic[] (1..PRY_SYS_MAGIC_MAX)
    UINT32 Reserved[2];      // 64  zero
    UINT64 Magic[PRY_SYS_MAGIC_MAX][5];  // 72   COMMIT: args 1..5 of sample i (unique values per sample)
    UINT64 Magic11[11];      // 1352 COMMIT: args 1..11 of one NtCreateThreadEx call
} PRY_SYS_ARM_IN, *PPRY_SYS_ARM_IN;
C_ASSERT(sizeof(PRY_SYS_ARM_IN) == 1440);
C_ASSERT(FIELD_OFFSET(PRY_SYS_ARM_IN, Magic) == 72);
C_ASSERT(FIELD_OFFSET(PRY_SYS_ARM_IN, Magic11) == 1352);

typedef struct _PRY_SYS_ARM_OUT {
    UINT32 Status;           // 0   NTSTATUS
    UINT32 Reason;           // 4   PRY_SYS_R_*
    UINT32 State;            // 8   PRY_SYS_STATE_*
    UINT32 Stage;            // 12  PRY_SYS_STAGE_* (low 16 bits) | PRY_SYS_SUB_* FailSub (high 16 bits, COMMIT refusals)
    UINT32 NtCount;          // 16  KiServiceTable entries (static stage)
    UINT32 W32Count;         // 20  win32k shadow entries
    UINT32 KiServiceRva;     // 24  KiServiceTable RVA (nt image)
    UINT32 OrigRva;          // 28  original slot target RVA (nt image)
    UINT32 CallerRaRva;      // 32  learned/committed return address RVA
    UINT32 RipOff;           // 36  bytes below StackBase to the user trap frame RIP (commit)
    INT32  RaxOff;           // 40  qword offset of the trap-frame RAX from its RIP (commit)
    INT32  ArgOff[5];        // 44  qword offsets from the service-routine slot to args 1..5 (commit)
    UINT32 StackArgsContig;  // 64  1 = args 6..11 follow arg 5 contiguously (commit)
    UINT32 LearnEvents;      // 68  learn events captured for the calibration thread
    UINT32 Build;            // 72  RtlGetVersion build seen by the driver
    UINT32 Ubr;              // 76  UBR the driver was given
    UINT32 SlotOffset;       // 80  slot offset in use
    UINT32 ArgUnit;          // 84  calibration fact: bytes per KiArgumentTable entry unit (PRY_SYS_ARG_UNIT, 4 on 26200.9457)
} PRY_SYS_ARM_OUT, *PPRY_SYS_ARM_OUT;
C_ASSERT(sizeof(PRY_SYS_ARM_OUT) == 88);
C_ASSERT(FIELD_OFFSET(PRY_SYS_ARM_OUT, ArgUnit) == 84);   // F1 calibration fact (round 3)

// ---- SYSCALL_DISARM (0x8DA) ----
typedef struct _PRY_SYS_DISARM_IN {
    UINT32 SessionId;        // 0  0 = any; a syscall session still holding the arm refuses the DISARM
    UINT32 Flags;            // 4  must be 0
} PRY_SYS_DISARM_IN, *PPRY_SYS_DISARM_IN;
C_ASSERT(sizeof(PRY_SYS_DISARM_IN) == 8);

typedef struct _PRY_SYS_DISARM_OUT {
    UINT32 Status;           // 0  NTSTATUS
    UINT32 Reason;           // 4  PRY_SYS_R_*
    UINT32 State;            // 8  state after the call
    UINT32 Restored;         // 12 1 = this call restored the slot
    UINT32 SlotMatchesOrig;  // 16 1 = the slot holds the original value after the call
    UINT32 InflightAtRestore;// 20 hook calls that were still in flight when the drain finished
    UINT32 Reserved[2];      // 24
} PRY_SYS_DISARM_OUT, *PPRY_SYS_DISARM_OUT;
C_ASSERT(sizeof(PRY_SYS_DISARM_OUT) == 32);

// ---- SYSCALL_STATS (0x8DB) ----
typedef struct _PRY_SYS_STATS_IN {
    UINT32 Reserved;         // 0  must be 0
} PRY_SYS_STATS_IN, *PPRY_SYS_STATS_IN;
C_ASSERT(sizeof(PRY_SYS_STATS_IN) == 4);

typedef struct _PRY_SYS_STATS_OUT {
    UINT32 Status;           // 0
    UINT32 State;            // 4  PRY_SYS_STATE_*
    UINT32 Reason;           // 8  last refusal (PRY_SYS_R_*)
    UINT32 Refs;             // 12 syscall references (arm + sessions)
    UINT32 HookLive;         // 16 1 while the forwarder accepts work
    UINT32 Inflight;         // 20 hook calls in flight (sum of per-CPU rundown counters)
    UINT32 TrackedWithBlock; // 24 tracked processes that own a counter block
    UINT32 PolicyStore;      // 28 SSNs with POLICY_STORE
    UINT64 Calls;            // 32 every forwarder entry
    UINT64 CallerMatch;      // 40 SysCallEnter from the committed return address (or learn TID)
    UINT64 FilteredOut;      // 48 SysCallEnter of a process outside every syscall session's set
    UINT64 Stored;           // 56 events staged for STORE
    UINT64 Emitted;          // 64 PRY_TRC_SYSCALL/OBJECT records written by the decode thread
    UINT64 Counted;          // 72 syscalls counted (COUNT_ONLY)
    UINT64 KmodeExcluded;    // 80 nested kernel-mode calls (trap RAX != SSN): counted, never emitted
    UINT64 RingDropped;      // 88 staging ring overwritten before decode
    UINT64 Toctou;           // 96 records flagged TOCTOU_OR_UNRESOLVED
    UINT64 Decoded;          // 104 records with decoded target/object fields
    UINT64 OtherHookIds;     // 112 SysCallEnter-RA events with another hook id
    UINT64 ScanMiss;         // 120 stack scan found no service routine
    UINT64 BlockOverflow;    // 128 tracked processes with no counter block (no slot left)
    UINT64 LearnEvents;      // 136 learn events captured
    UINT64 RaRejected;       // 144 learn events dropped for another return address
    UINT32 ArgUnit;          // 152 calibration fact: the stack-argument unit in use (PRY_SYS_ARG_UNIT; 0 when not armed)
    UINT32 CalibFailSub;     // 156 PRY_SYS_SUB_* of the last COMMIT calibration refusal (0 = none or no COMMIT yet)
    UINT32 CalibMatched;     // 160 magic samples matched to a learned event at the last COMMIT (0 = none)
    UINT32 CalibOutliers;    // 164 matched samples that disagreed with the winning offsets, plus duplicates (last COMMIT)
} PRY_SYS_STATS_OUT, *PPRY_SYS_STATS_OUT;
C_ASSERT(sizeof(PRY_SYS_STATS_OUT) == 168);
C_ASSERT(FIELD_OFFSET(PRY_SYS_STATS_OUT, ArgUnit) == 152);   // F1 calibration fact (round 3)
C_ASSERT(FIELD_OFFSET(PRY_SYS_STATS_OUT, CalibFailSub) == 156);   // M7 review round 4
C_ASSERT(FIELD_OFFSET(PRY_SYS_STATS_OUT, CalibMatched) == 160);
C_ASSERT(FIELD_OFFSET(PRY_SYS_STATS_OUT, CalibOutliers) == 164);

// ---- SYSCALL_COUNTERS (0x8DC): nonzero per-SSN counts of one tracked process's block ----
typedef struct _PRY_SYS_COUNTERS_IN {
    UINT32 Pid;              // 0  tracked process
    UINT32 StartIndex;       // 4  first pair to return (pagination over the nonzero pairs)
} PRY_SYS_COUNTERS_IN, *PPRY_SYS_COUNTERS_IN;
C_ASSERT(sizeof(PRY_SYS_COUNTERS_IN) == 8);

typedef struct _PRY_SYS_COUNTER_PAIR {
    UINT32 Ssn;              // 0  nt SSN, or 0x1000 | win32k index; 0xFFFF_FFFF = unknown
    UINT32 Reserved;         // 4
    UINT64 Count;            // 8
} PRY_SYS_COUNTER_PAIR, *PPRY_SYS_COUNTER_PAIR;
C_ASSERT(sizeof(PRY_SYS_COUNTER_PAIR) == 16);

typedef struct _PRY_SYS_COUNTERS_OUT {
    UINT32 Status;           // 0
    UINT32 Found;            // 4  1 = a live block for Pid exists
    UINT32 TotalPairs;       // 8  nonzero pairs in the block
    UINT32 Returned;         // 12 pairs in Pairs[]
    UINT32 Pid;              // 16
    UINT32 Reserved;         // 20
    UINT64 CreateTime;       // 24 identity of the block
    UINT64 Total;            // 32 every counted syscall of the block (all SSNs)
    PRY_SYS_COUNTER_PAIR Pairs[PRY_SYS_PAIRS_PER_REPLY];  // 40
} PRY_SYS_COUNTERS_OUT, *PPRY_SYS_COUNTERS_OUT;
C_ASSERT(sizeof(PRY_SYS_COUNTERS_OUT) == 40 + PRY_SYS_PAIRS_PER_REPLY * 16);

// ---- SYSCALL_CONFIG (0x8DD): policy table, sent by the agent (which owns names) ----
// Flags bit0 = reset every entry to COUNT_ONLY / DK_NONE before applying Entries.
#define PRY_SYS_CONFIG_F_RESET     0x00000001

typedef struct _PRY_SYS_CONFIG_ENTRY {
    UINT32 Ssn;              // 0  nt SSN, or 0x1000 | win32k index
    UINT8  Policy;           // 4  PRY_SYS_POLICY_*
    UINT8  DecodeKind;       // 5  PRY_SYS_DK_*
    UINT8  ObjectOp;         // 6  OBJECT policy: PRY_TRACE_OP_OBJECT_*
    UINT8  ObjectVerb;       // 7  OBJECT policy: PRY_TRACE_OBJECT_OP_* (create/open)
} PRY_SYS_CONFIG_ENTRY, *PPRY_SYS_CONFIG_ENTRY;
C_ASSERT(sizeof(PRY_SYS_CONFIG_ENTRY) == 8);

typedef struct _PRY_SYS_CONFIG_IN {
    UINT32 Flags;            // 0  PRY_SYS_CONFIG_F_*
    UINT32 Count;            // 4  entries in Entries[] (0..PRY_SYS_CFG_MAX)
    PRY_SYS_CONFIG_ENTRY Entries[PRY_SYS_CFG_MAX];  // 8
} PRY_SYS_CONFIG_IN, *PPRY_SYS_CONFIG_IN;
C_ASSERT(sizeof(PRY_SYS_CONFIG_IN) == 8 + PRY_SYS_CFG_MAX * 8);

typedef struct _PRY_SYS_CONFIG_OUT {
    UINT32 Status;           // 0
    UINT32 Applied;          // 4  entries applied
    UINT32 PolicyStore;      // 8  SSNs now STORE
    UINT32 Reserved;         // 12
} PRY_SYS_CONFIG_OUT, *PPRY_SYS_CONFIG_OUT;
C_ASSERT(sizeof(PRY_SYS_CONFIG_OUT) == 16);

// ---- SYSCALL_SSNMAP (0x8DE): arg-count tables and calibration facts ----
typedef struct _PRY_SYS_SSNMAP_IN {
    UINT32 Table;            // 0  0 = nt (KiServiceTable), 1 = win32k shadow
    UINT32 Start;            // 4  first index
    UINT32 Count;            // 8  entries wanted (0..PRY_SYS_SSNMAP_MAX)
    UINT32 Reserved;         // 12
} PRY_SYS_SSNMAP_IN, *PPRY_SYS_SSNMAP_IN;
C_ASSERT(sizeof(PRY_SYS_SSNMAP_IN) == 16);

typedef struct _PRY_SYS_SSNMAP_OUT {
    UINT32 Status;           // 0
    UINT32 NtCount;          // 4
    UINT32 W32Count;         // 8
    UINT32 Table;            // 12 echo
    UINT32 Start;            // 16 echo
    UINT32 Returned;         // 20 entries in ArgBytes[]
    UINT32 Build;            // 24
    UINT32 State;            // 28 PRY_SYS_STATE_*
    UINT32 KiServiceRva;     // 32
    UINT32 OrigRva;          // 36
    UINT32 CallerRaRva;      // 40
    UINT32 RipOff;           // 44
    INT32  RaxOff;           // 48
    INT32  ArgOff[5];        // 52
    UINT32 StackArgsContig;  // 72
    UINT32 ArgUnit;          // 76  calibration fact: the unit of the ArgBytes division (4 on 26200.9457)
    UINT8  ArgBytes[PRY_SYS_SSNMAP_MAX];  // 80  stack-argument bytes per entry (argc = 4 + ArgBytes / ArgUnit)
} PRY_SYS_SSNMAP_OUT, *PPRY_SYS_SSNMAP_OUT;
C_ASSERT(sizeof(PRY_SYS_SSNMAP_OUT) == 80 + PRY_SYS_SSNMAP_MAX);
C_ASSERT(FIELD_OFFSET(PRY_SYS_SSNMAP_OUT, ArgUnit) == 76);   // F1 calibration fact (round 3)
C_ASSERT(FIELD_OFFSET(PRY_SYS_SSNMAP_OUT, ArgBytes) == 80);

// Growth of PRY_TRACE_STATS_OUT (appended after InformerDropped; offsets 0..255 unchanged).
// The detailed block is SYSCALL_STATS.
#define PRY_SYS_TRACE_STATS_TAIL_OFFSET 256

// @@TRACE_ABI_SYSCALL_END (classes SYSCALL=8, OBJECT ops for the syscall source, M7)

#ifdef __cplusplus
}
#endif

#endif // PRY_ABI_TRACE_H
