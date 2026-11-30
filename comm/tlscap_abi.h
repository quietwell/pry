// comm/tlscap_abi.h — shared ABI between the pry umagent and the injected
// TLS-capture DLL (pry_tlscap.dll). Observe-only plaintext capture.
//
// Ownership model (keeps IPC trivial and reliable):
//   * The UMAGENT allocates the capture ring inside the TARGET process
//     (VirtualAllocEx, RW) and initialises its header. It therefore knows
//     the ring's absolute VA and reads committed records straight back
//     with ReadProcessMemory (um::MemRead) — no named section, no DACL,
//     no cross-session namespace juggling.
//   * The umagent writes a PryTlscapConfig into the target and calls the
//     DLL's exported PryTlscapInit(cfg_va) via CreateRemoteThread. The DLL
//     stores the ring VA, then installs MinHook detours for the selected
//     packs. Each detour copies plaintext into the ring.
//   * Teardown: the umagent calls PryTlscapShutdown(0) the same way; the
//     DLL disables + uninitialises its hooks. The DLL may stay loaded
//     (inert) — unloading is optional and not required for correctness.
//
// Concurrency: detours run on arbitrary target threads concurrently, so
// slot reservation is a single InterlockedIncrement on write_index
// (multi-producer). The ring is LINEAR / stop-when-full (no wrap) in v1:
// no overwrite races, no torn wrap. seq is published LAST (release store)
// so a reader that sees seq!=0 also sees the fully written payload. The
// umagent is the single consumer (ReadProcessMemory snapshots).
//
// This header is C/C++ and is included verbatim by BOTH the DLL and the
// umagent — keep it dependency-free (only <stdint.h>). Any layout change
// bumps PRY_TLSCAP_VERSION and both sides are rebuilt together.

#ifndef PRY_TLSCAP_ABI_H
#define PRY_TLSCAP_ABI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PRY_TLSCAP_VERSION      1u
#define PRY_TLSCAP_RING_MAGIC   0x434C5450u  /* 'PTLC' */
#define PRY_TLSCAP_CFG_MAGIC    0x474C5450u  /* 'PTLG' */

// Direction of the captured plaintext.
#define PRY_TLSCAP_DIR_OUT      0u  /* app -> wire: plaintext before encrypt */
#define PRY_TLSCAP_DIR_IN       1u  /* wire -> app: plaintext after decrypt  */

// Pack bitmask (PryTlscapConfig.pack_mask / PryTlscapRecord.pack).
#define PRY_TLSCAP_PACK_SCHANNEL 0x1u
#define PRY_TLSCAP_PACK_OPENSSL  0x2u
#define PRY_TLSCAP_PACK_NSS      0x4u

// Record flags.
#define PRY_TLSCAP_FLAG_TRUNCATED 0x1u  /* byte_len > cap_bytes; payload clipped */

#pragma pack(push, 8)

// One capture slot. `payload` is inline: the real stride is
// PryTlscapRingHeader.record_stride (= sizeof(PryTlscapRecord) rounded so
// payload holds cap_bytes). Readers index by stride, never by sizeof().
typedef struct PryTlscapRecord {
    volatile uint64_t seq;   // 0 = empty/uncommitted; = reservation index + 1, published LAST
    uint32_t tid;            // capturing thread id
    uint32_t direction;      // PRY_TLSCAP_DIR_*
    uint32_t byte_len;       // original plaintext length (pre-cap)
    uint32_t flags;          // PRY_TLSCAP_FLAG_*
    uint32_t pack;           // PRY_TLSCAP_PACK_* that produced the record
    uint32_t reserved;
    uint8_t  payload[1];     // inline; capacity = header.cap_bytes (>= 1)
} PryTlscapRecord;

// Ring header, at offset 0 of the shared allocation. records[] begin at
// `header_size`, each `record_stride` bytes apart, `capacity` of them.
typedef struct PryTlscapRingHeader {
    uint32_t magic;          // PRY_TLSCAP_RING_MAGIC
    uint32_t version;        // PRY_TLSCAP_VERSION
    uint32_t header_size;    // offset of records[0] from the ring base
    uint32_t record_stride;  // bytes between record starts
    uint32_t capacity;       // number of record slots
    uint32_t cap_bytes;      // max payload bytes per record
    volatile uint64_t write_index; // InterlockedIncrement reservation counter (producers)
    volatile uint64_t dropped;     // reservations past capacity, or copies that failed
} PryTlscapRingHeader;

// Config block the umagent writes into the target and hands to
// PryTlscapInit. `ring_va` is the ring's absolute VA *in the target*.
typedef struct PryTlscapConfig {
    uint32_t magic;          // PRY_TLSCAP_CFG_MAGIC
    uint32_t version;        // PRY_TLSCAP_VERSION
    uint64_t ring_va;        // absolute VA of the ring in the target process
    uint32_t ring_size;      // total bytes of the ring allocation
    uint32_t cap_bytes;      // payload cap per record (mirrors header.cap_bytes)
    uint32_t pack_mask;      // which packs to install (PRY_TLSCAP_PACK_*)
    uint32_t flags;          // reserved; observe-only == 0
    uint64_t result_va;      // optional: DLL writes a PryTlscapResult here (0 = none)
} PryTlscapConfig;

// Optional status the DLL writes back to result_va so the umagent can tell
// installation apart from a silent no-op.
typedef struct PryTlscapResult {
    uint32_t magic;          // PRY_TLSCAP_CFG_MAGIC
    uint32_t version;
    uint32_t installed_mask; // packs whose hooks actually armed
    int32_t  mh_status;      // last MinHook MH_STATUS (0 == MH_OK)
    uint32_t hooks_armed;    // count of enabled detours
    uint32_t reserved;
} PryTlscapResult;

#pragma pack(pop)

// Exported entry points of pry_tlscap.dll. Both match
// LPTHREAD_START_ROUTINE so the umagent can drive them with
// CreateRemoteThread(hProc, 0, 0, PryTlscapInit, cfg_va, 0, 0).
//   PryTlscapInit(cfg_va)     -> 0 on success, else an MH_STATUS/Win32 code.
//   PryTlscapShutdown(unused) -> 0 on success.
// (Declared here for documentation; the DLL defines them with
//  __declspec(dllexport) extern "C", the umagent resolves them by name in
//  the target's export table.)
#define PRY_TLSCAP_INIT_EXPORT     "PryTlscapInit"
#define PRY_TLSCAP_SHUTDOWN_EXPORT "PryTlscapShutdown"
#define PRY_TLSCAP_DLL_NAME        "pry_tlscap.dll"

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // PRY_TLSCAP_ABI_H
