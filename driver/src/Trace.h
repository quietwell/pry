/*
 * driver/src/Trace.h — proc_trace M1: tracked-process set, trace ring, session
 * table and the informer plug-in interface. Implementation and the IRQL/locking
 * rules are in Trace.c.
 *
 * Public in-kernel API (stable for M4-M6): PryTraceActive,
 * PryTraceIsTrackedPid, PryTraceIsTrackedProcess, PryTraceEmit,
 * PryTraceAppendStr. Informers call the tracked-set queries first and drop
 * events for untracked processes.
 */

#ifndef PRY_TRACE_H
#define PRY_TRACE_H

#include "PryDriver.h"

// ---- lifecycle (DriverEntry.c) ----
// PryTraceInit: PASSIVE_LEVEL, no allocation, cannot fail. Called after
// PryNotifyInit and before any callback can be registered.
// PryTraceShutdown: PASSIVE_LEVEL. Stops every session, cancels the lease
// timer, releases the notify and informer references it holds (exactly one
// release per acquire, see Trace.c) and waits for in-flight hooks and the
// lease work item before freeing the ring and the tracked table. Must run
// before PryNotifyDisable.
VOID PryTraceInit(VOID);
VOID PryTraceShutdown(VOID);

// ---- public in-kernel API ----

// Any session active. One volatile read; safe at any IRQL.
BOOLEAN PryTraceActive(VOID);

// TRUE from the first instruction of PryTraceShutdown until the next PryTraceInit. An informer
// Disable that runs while this is TRUE may wait without a bound (B3: only the unload path).
BOOLEAN PryTraceUnloading(VOID);

// The sessions in Mask whose ClassMask selects Class (META is always selected). Counts the other
// valid bits in EventsFiltered. IRQL <= DISPATCH_LEVEL. Informers call this right after the tracked
// query and return before any token or allocation when it is zero (B2, D1).
UINT32 PryTraceSessionsWithClass(UINT32 Mask, UINT16 Class);

// D3: the thread running a control IOCTL right now, set and cleared by the dispatcher around the
// request (Dispatcher.c). Dispatch is serialized, so one value is enough. The HANDLE informer
// drops events whose actor thread is this one: the driver's own opens are not the target's activity.
extern PKTHREAD PryTraceDispatchThread;

// Session mask (bit i = SessionId i+1) of a live tracked process identified
// by pid. The create time is resolved with PsLookupProcessByProcessId, so
// the caller must be at IRQL <= APC_LEVEL. Above APC_LEVEL it returns FALSE
// and counts the call in STATS.IrqlSkips. Hot paths should use
// PryTraceIsTrackedProcess instead (IRQL <= DISPATCH_LEVEL).
BOOLEAN PryTraceIsTrackedPid(UINT32 Pid, UINT32* SessionMaskOut);

// Same as PryTraceIsTrackedPid for an EPROCESS the caller already holds (or
// is inside a callback for). IRQL <= DISPATCH_LEVEL. Lock-free, with a locked
// fallback when the lock-free read gives up (STATS.LockedFallbacks). Above
// DISPATCH_LEVEL it returns FALSE and counts the call in STATS.IrqlSkips (L1).
// The session bits are checked against a generation stamp taken before the table
// is read (M3); see the residual described at PryTraceEmit below.
BOOLEAN PryTraceIsTrackedProcess(PEPROCESS Process, UINT32* SessionMaskOut);

// One record per set bit of SessionMask (bit i = SessionId i+1) that passes
// the checks below, each with its own Seq. ProcCreateTime is taken from the
// tracked entry for Pid (0 when none). IRQL <= DISPATCH_LEVEL; above it the call
// is counted in STATS.IrqlSkips and returns STATUS_INVALID_DEVICE_STATE (L1).
// Bounded spinlock copy; no allocation, no logging, no paging. Payloads larger
// than PRY_TRACE_MAX_PAYLOAD are refused (STATUS_INVALID_PARAMETER); the caller
// truncates and sets the RF flag.
// Checks, in order, per session bit: the session is active when this call starts
// and when the record is written, its generation is the one stamped at the start
// of this call (a session that ended, or whose slot restarted, gets nothing), and,
// for every class but META, its ClassMask includes the record's class (M1). A bit
// that fails the class check is counted in STATS.Session[i].EventsFiltered.
#define PRY_TRACE_MAX_PAYLOAD (32u + 2u + PRY_TRACE_IMAGE_CCH * 2u + 2u + PRY_TRACE_CMDLINE_CCH * 2u)
NTSTATUS PryTraceEmit(UINT16 Class, UINT16 Op, UINT32 SessionMask, UINT32 Pid, UINT32 Tid,
                      INT32 Status, UINT32 Flags, const VOID* Payload, UINT32 PayloadLen);

// Appends one length-prefixed UTF-16LE string (UINT16 byte count, then at
// most CapChars characters, no NUL) to Dst. Returns the bytes written
// (2 + data), or 0 when Cap is too small for even the prefix. Sets
// PRY_TRACE_RF_TRUNCATED in *Flags when the source was cut. Reads Src at the
// caller's IRQL: PASSIVE_LEVEL when Src may be paged. Writes only Dst.
UINT32 PryTraceAppendStr(_Out_writes_bytes_(Cap) PUCHAR Dst, _In_ UINT32 Cap,
                         _In_reads_opt_(SrcChars) const WCHAR* Src, _In_ UINT32 SrcChars,
                         _In_ UINT32 CapChars, _Inout_ PUINT32 Flags);

// ---- control entry points (IOCTL handlers in dispatch_trace.c) ----
// All PASSIVE_LEVEL (IOCTL context, serialized by the dispatch lock).
NTSTATUS PryTraceCtlStart(_In_ const PRY_TRACE_START_IN* In, _Out_ PRY_TRACE_START_OUT* Out);
NTSTATUS PryTraceCtlStop(_In_ UINT32 SessionId, _In_ UINT32 Flags, _Out_ PUINT32 TrackedAtStop);
NTSTATUS PryTraceCtlHeartbeat(_In_ UINT32 SessionId, _In_ UINT32 LeaseMs, _Out_ PUINT32 RemainingMs);
NTSTATUS PryTraceCtlAddPid(_In_ UINT32 SessionId, _In_ UINT32 Pid, _In_ UINT32 Flags);
VOID     PryTraceCtlStats(_In_ UINT32 SessionId, _Out_ PRY_TRACE_STATS_OUT* Out);
NTSTATUS PryTraceCtlTracked(_In_ UINT32 SessionId, _In_ UINT32 Max,
                            _Out_writes_bytes_(CapBytes) PVOID Buf, _In_ SIZE_T CapBytes,
                            _Out_ PUINT32 Count);
// Writes the READ header at Buf followed by records; *TotalBytes = header +
// record bytes. MaxBytes 0 = as much as fits.
NTSTATUS PryTraceCtlRead(_In_ UINT32 MaxBytes, _Out_writes_bytes_(CapBytes) PVOID Buf,
                         _In_ SIZE_T CapBytes, _Out_ PSIZE_T TotalBytes);

// ---- hook points called from Notify.c callbacks ----
// Each is a no-op unless a session is active. Process-create runs at
// PASSIVE_LEVEL, before the child's first thread: tracked-ness is decided
// here. Process exit emits, then removes the entry.
// SELF (round 4): the START caller is never tracked (its exact pid and create time carry a SELF marker).
// A pry executable (image leaf: pry_agent.exe, pry_umagent.exe, driver_mapper.exe, mapper.exe,
// drv_exerciser.exe) is never tracked. SELF is NOT inherited: a child of the caller, including one the
// operator started through exec, is tracked by the session globs or by FOLLOW like any other process.
VOID PryTraceOnProcEx(_In_ PEPROCESS Process, _In_ HANDLE ProcessId,
                      _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo);
VOID PryTraceOnImage(_In_opt_ PUNICODE_STRING FullImageName, _In_ HANDLE ProcessId,
                     _In_ PIMAGE_INFO ImageInfo);
VOID PryTraceOnThread(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId, _In_ BOOLEAN Create);

// ---- informer plug-in interface (proc_trace Part 2) ----
//
// An informer is one event source for one record class (FILE=4, REG=5,
// HANDLE=6, OBJECT=7). Each informer .c file exports a descriptor. PryTraceInit
// attaches the four descriptors to PryTraceInformers[] (slot = class - 4) and
// builds the supported class mask from the descriptors with Implemented TRUE.
// START validates its ClassMask against that mask, so a class whose informer is
// not implemented is refused with STATUS_NOT_SUPPORTED and changes nothing.
//
// Reference counting (Trace.c): a START that requests a class takes one
// reference on it. The 0 -> 1 edge calls Enable, the 1 -> 0 edge calls Disable.
// Every session end path releases exactly what its session acquired. An Enable
// failure rolls the whole START back. Enable and Disable run at PASSIVE_LEVEL,
// under the informer mutex, and are never called from a callback.
//
// Hot-path contract for an informer callback (the events it reports):
//   1. call PryTraceActive() first; return at once when FALSE;
//   2. call PryTraceIsTrackedProcess() for the event's process and drop the
//      event when the mask is 0 (untracked processes are never recorded);
//   3. emit with PryTraceEmit(), passing only the class/op/payload the informer
//      built; PryTraceEmit re-checks the session bits itself. The mask from
//      PryTraceIsTrackedProcess is not a stamp. M3: its bits are checked against
//      the generations stamped before the table read, and again when the query
//      returns. A session that ends, or whose slot restarts, AFTER the query
//      returns and BEFORE PryTraceEmit takes its own stamp can still be named by
//      the mask, and the record is then written for the new generation. That is
//      the residual of this design. It is not closed. Emit in the same callback,
//      straight after the tracked-set query, to keep the window short;
//   4. never allocate pool, page, log or wait in the callback when the IRQL is
//      above APC_LEVEL; the PryTrace* entry points are DISPATCH-safe.
typedef struct _PRY_TRACE_INFORMER {
    UINT32 Class;                  // PRY_TRC_FILE / _REG / _HANDLE / _OBJECT
    const char* Name;              // for logs
    NTSTATUS (*Enable)(VOID);      // PASSIVE; called on the 0 -> 1 reference edge
    // PASSIVE; called on the 1 -> 0 reference edge. Returns a failure status when the informer
    // could not quiesce (B3, REG: a bounded drain timed out); the reference is released either way.
    NTSTATUS (*Disable)(VOID);
    BOOLEAN Implemented;           // FALSE: START refuses the class (NOT_SUPPORTED)
    // (A) Total events this informer did not report: rate, allocation, name and IRQL drops,
    // summed. Read by TRACE_STATS (InformerDropped[slot]). NULL = the informer keeps no count.
    UINT64 (*Dropped)(VOID);
    // (C) TRUE when the informer covers only part of its surface while it is active (FILE:
    // volumes mounted after Enable are not attached). TRACE_STATS sets its bit in
    // InformerPartialMask for as long as the informer's references are held.
    BOOLEAN PartialCoverage;
} PRY_TRACE_INFORMER;

#define PRY_TRACE_INFORMER_SLOTS 4u   // slot = Class - PRY_TRC_FILE: FILE, REG, HANDLE, OBJECT

// Attached by PryTraceInit from the descriptors below. NULL = no descriptor.
extern const PRY_TRACE_INFORMER* PryTraceInformers[PRY_TRACE_INFORMER_SLOTS];

// One descriptor per informer, each defined in its own file (L12):
//   FsInformer.c  FILE   (class 4)  PryFsInformerDescriptor
//   RegInformer.c REG    (class 5)  PryRegInformerDescriptor
//   ObInformer.c  HANDLE (class 6)  PryObHandleInformerDescriptor (real, M6)
//   ObInformer.c  OBJECT (class 7)  PryObInformerDescriptor (placeholder, Implemented FALSE)
// PryTraceInit attaches all four. Trace.c declares PryObHandleInformerDescriptor
// next to its attach call.
const PRY_TRACE_INFORMER* PryFsInformerDescriptor(VOID);
const PRY_TRACE_INFORMER* PryRegInformerDescriptor(VOID);
const PRY_TRACE_INFORMER* PryObInformerDescriptor(VOID);

#endif // PRY_TRACE_H
