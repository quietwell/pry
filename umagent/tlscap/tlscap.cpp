// umagent/tlscap/tlscap.cpp — pry_tlscap.dll, observe-only TLS plaintext
// capture. Injected into a target process by the umagent (tls_inject.cpp)
// and driven through the exported PryTlscapInit / PryTlscapShutdown entry
// points. Plaintext is copied into a ring that the umagent allocated inside
// the target and reads back with ReadProcessMemory. ABI: comm/tlscap_abi.h.
//
// Packs:
//   * schannel — EncryptMessage / DecryptMessage (sspicli.dll, secur32.dll
//                fallback). Outbound plaintext is captured before encrypt,
//                inbound plaintext after a successful decrypt.
//   * openssl  — SSL_write / SSL_read from whichever libssl/ssleay module is
//                already loaded in the target. Absent module = no-op.
//   * nss      — reserved; arms no hooks (see install_nss).
//
// Detours never modify data flowing through the hooked functions: they only
// read buffers and forward the original arguments and return value.

#include "tlscap_abi.h"

#include <windows.h>
#include <MinHook.h>

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <sspi.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace {

// Ring currently receiving records. NULL when no capture is active.
PryTlscapRingHeader* volatile g_ring = nullptr;

// Threads currently inside the ring-write critical section. Shutdown clears
// g_ring and waits for this to drain, so the umagent can free the ring
// without a detour writing into it afterwards.
volatile LONG g_busy = 0;

uint32_t g_installed_mask = 0;   // packs whose hooks were created
uint32_t g_hooks_armed = 0;      // enabled detours
int32_t  g_last_mh_status = 0;   // last non-OK MH_STATUS seen during install

typedef SECURITY_STATUS(SEC_ENTRY* PfnEncryptMessage)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
typedef SECURITY_STATUS(SEC_ENTRY* PfnDecryptMessage)(PCtxtHandle, PSecBufferDesc, ULONG, PULONG);
typedef int (*PfnSslWrite)(void*, const void*, int);
typedef int (*PfnSslRead)(void*, void*, int);

PfnEncryptMessage g_orig_EncryptMessage = nullptr;
PfnDecryptMessage g_orig_DecryptMessage = nullptr;
PfnSslWrite       g_orig_SSL_write      = nullptr;
PfnSslRead        g_orig_SSL_read       = nullptr;

// Bound on the SecBuffer array walk. SChannel calls use a handful of buffers.
constexpr ULONG kMaxSecBuffers = 16;

// RAII holder for the g_busy critical-section count.
struct BusyGuard {
    BusyGuard()  { InterlockedIncrement(&g_busy); }
    ~BusyGuard() { InterlockedDecrement(&g_busy); }
};

// Copies `n` bytes from `src`, returning false instead of faulting when the
// source pointer is invalid. Kept free of C++ objects so __try is legal.
bool safe_copy(void* dst, const void* src, size_t n)
{
    __try {
        memcpy(dst, src, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Reserves a ring slot, fills the record, and publishes seq last.
void tlscap_push(uint32_t direction, uint32_t pack, const void* data, uint32_t len)
{
    if (len == 0 || !data) return;
    BusyGuard busy;

    PryTlscapRingHeader* ring = g_ring;
    if (!ring) return;

    const uint64_t idx =
        (uint64_t)InterlockedIncrement64((volatile LONG64*)&ring->write_index) - 1;
    if (idx >= ring->capacity) {
        InterlockedIncrement64((volatile LONG64*)&ring->dropped);
        return;
    }

    uint8_t* slot = (uint8_t*)ring + ring->header_size + idx * ring->record_stride;
    PryTlscapRecord* rec = (PryTlscapRecord*)slot;

    const uint32_t cap = ring->cap_bytes;
    const uint32_t take = len < cap ? len : cap;

    rec->tid = GetCurrentThreadId();
    rec->direction = direction;
    rec->byte_len = len;
    rec->pack = pack;
    rec->flags = (len > cap) ? PRY_TLSCAP_FLAG_TRUNCATED : 0;
    rec->reserved = 0;

    if (take && !safe_copy(rec->payload, data, take)) {
        rec->flags |= PRY_TLSCAP_FLAG_TRUNCATED;
    }

    // Publish LAST: a reader that observes seq != 0 also observes the payload.
    InterlockedExchange64((volatile LONG64*)&rec->seq, (LONG64)(idx + 1));
}

// Captures every SECBUFFER_DATA buffer of an SSPI message. All reads of the
// caller-owned descriptor go through safe_copy so a bad pointer cannot fault
// inside the target.
void walk_secbuffers(PSecBufferDesc pMessage, uint32_t direction)
{
    if (!pMessage) return;

    SecBufferDesc desc;
    if (!safe_copy(&desc, pMessage, sizeof(desc))) return;
    if (!desc.pBuffers || desc.cBuffers == 0) return;

    const ULONG n = desc.cBuffers < kMaxSecBuffers ? desc.cBuffers : kMaxSecBuffers;
    SecBuffer bufs[kMaxSecBuffers];
    if (!safe_copy(bufs, desc.pBuffers, n * sizeof(SecBuffer))) return;

    for (ULONG i = 0; i < n; ++i) {
        // Low bits are the buffer type; high bits carry SECBUFFER_ATTRMASK.
        const ULONG type = bufs[i].BufferType & 0x0FFFFFFFu;
        if (type != SECBUFFER_DATA) continue;
        if (!bufs[i].pvBuffer || bufs[i].cbBuffer == 0) continue;
        tlscap_push(direction, PRY_TLSCAP_PACK_SCHANNEL, bufs[i].pvBuffer, bufs[i].cbBuffer);
    }
}

// ----- schannel detours -----------------------------------------------------

SECURITY_STATUS SEC_ENTRY Detour_EncryptMessage(PCtxtHandle ph, ULONG fQOP,
                                                PSecBufferDesc pMessage, ULONG seqno)
{
    // Plaintext is in the SECBUFFER_DATA buffers before encryption.
    walk_secbuffers(pMessage, PRY_TLSCAP_DIR_OUT);
    if (!g_orig_EncryptMessage) return SEC_E_INTERNAL_ERROR;
    return g_orig_EncryptMessage(ph, fQOP, pMessage, seqno);
}

SECURITY_STATUS SEC_ENTRY Detour_DecryptMessage(PCtxtHandle ph, PSecBufferDesc pMessage,
                                                ULONG seqno, PULONG pfQOP)
{
    if (!g_orig_DecryptMessage) return SEC_E_INTERNAL_ERROR;
    SECURITY_STATUS status = g_orig_DecryptMessage(ph, pMessage, seqno, pfQOP);
    // Decryption is in place: plaintext is in SECBUFFER_DATA after success.
    if (status == SEC_E_OK) {
        walk_secbuffers(pMessage, PRY_TLSCAP_DIR_IN);
    }
    return status;
}

// ----- openssl detours ------------------------------------------------------

int Detour_SSL_write(void* ssl, const void* buf, int num)
{
    if (num > 0) {
        tlscap_push(PRY_TLSCAP_DIR_OUT, PRY_TLSCAP_PACK_OPENSSL, buf, (uint32_t)num);
    }
    if (!g_orig_SSL_write) return -1;
    return g_orig_SSL_write(ssl, buf, num);
}

int Detour_SSL_read(void* ssl, void* buf, int num)
{
    if (!g_orig_SSL_read) return -1;
    const int r = g_orig_SSL_read(ssl, buf, num);
    if (r > 0) {
        tlscap_push(PRY_TLSCAP_DIR_IN, PRY_TLSCAP_PACK_OPENSSL, buf, (uint32_t)r);
    }
    return r;
}

// ----- pack installers ------------------------------------------------------

// Creates a hook on `name` from sspicli.dll, falling back to secur32.dll
// (which forwards to the same implementation).
MH_STATUS create_sspi_hook(const char* name, LPVOID detour, LPVOID* orig)
{
    MH_STATUS st = MH_CreateHookApi(L"sspicli.dll", name, detour, orig);
    if (st == MH_ERROR_MODULE_NOT_FOUND) {
        st = MH_CreateHookApi(L"secur32.dll", name, detour, orig);
    }
    return st;
}

// Returns the number of hooks created for the pack (they are enabled later
// by PryTlscapInit with MH_EnableHook(MH_ALL_HOOKS)).
uint32_t install_schannel()
{
    uint32_t created = 0;
    MH_STATUS st = create_sspi_hook("EncryptMessage", (LPVOID)&Detour_EncryptMessage,
                                    (LPVOID*)&g_orig_EncryptMessage);
    if (st == MH_OK) created++;
    else g_last_mh_status = st;

    st = create_sspi_hook("DecryptMessage", (LPVOID)&Detour_DecryptMessage,
                          (LPVOID*)&g_orig_DecryptMessage);
    if (st == MH_OK) created++;
    else g_last_mh_status = st;
    return created;
}

// Only already-loaded OpenSSL modules are hooked; nothing is loaded here.
uint32_t install_openssl()
{
    static const char* const kModules[] = {
        "libssl-3-x64.dll",
        "libssl-3.dll",
        "libssl-1_1-x64.dll",
        "ssleay32.dll",
    };
    HMODULE mod = nullptr;
    for (const char* name : kModules) {
        mod = GetModuleHandleA(name);
        if (mod) break;
    }
    if (!mod) return 0;

    uint32_t created = 0;
    FARPROC write_fn = GetProcAddress(mod, "SSL_write");
    if (write_fn) {
        MH_STATUS st = MH_CreateHook((LPVOID)write_fn, (LPVOID)&Detour_SSL_write,
                                     (LPVOID*)&g_orig_SSL_write);
        if (st == MH_OK) created++;
        else g_last_mh_status = st;
    }
    FARPROC read_fn = GetProcAddress(mod, "SSL_read");
    if (read_fn) {
        MH_STATUS st = MH_CreateHook((LPVOID)read_fn, (LPVOID)&Detour_SSL_read,
                                     (LPVOID*)&g_orig_SSL_read);
        if (st == MH_OK) created++;
        else g_last_mh_status = st;
    }
    return created;
}

// NSS layering (PR_Read/PR_Write vs. the SSL layer) is not settled, so the
// pack intentionally creates nothing. Requesting it yields hooks_armed == 0.
uint32_t install_nss()
{
    return 0;
}

// Writes the install outcome back to the umagent-owned result block.
void write_result(uint64_t result_va, uint32_t installed_mask)
{
    if (!result_va) return;
    PryTlscapResult res;
    memset(&res, 0, sizeof(res));
    res.magic = PRY_TLSCAP_CFG_MAGIC;
    res.version = PRY_TLSCAP_VERSION;
    res.installed_mask = installed_mask;
    res.mh_status = g_last_mh_status;
    res.hooks_armed = g_hooks_armed;
    memcpy((void*)(uintptr_t)result_va, &res, sizeof(res));
}

}  // namespace

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}

extern "C" __declspec(dllexport) DWORD WINAPI PryTlscapInit(LPVOID cfg_va)
{
    if (!cfg_va) return ERROR_INVALID_PARAMETER;
    const PryTlscapConfig* cfg = (const PryTlscapConfig*)cfg_va;
    if (cfg->magic != PRY_TLSCAP_CFG_MAGIC || cfg->version != PRY_TLSCAP_VERSION) {
        return ERROR_BAD_FORMAT;
    }
    if (!cfg->ring_va) return ERROR_INVALID_PARAMETER;

    // Same process: the umagent's VA is directly dereferenceable here.
    PryTlscapRingHeader* ring = (PryTlscapRingHeader*)(uintptr_t)cfg->ring_va;
    if (ring->magic != PRY_TLSCAP_RING_MAGIC || ring->version != PRY_TLSCAP_VERSION) {
        return ERROR_BAD_FORMAT;
    }
    if (ring->cap_bytes == 0 || ring->capacity == 0) return ERROR_BAD_FORMAT;

    g_ring = ring;
    g_last_mh_status = MH_OK;

    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
        g_ring = nullptr;
        g_last_mh_status = st;
        write_result(cfg->result_va, 0);
        return (DWORD)st;
    }

    const uint32_t want = cfg->pack_mask & (PRY_TLSCAP_PACK_SCHANNEL |
                                            PRY_TLSCAP_PACK_OPENSSL |
                                            PRY_TLSCAP_PACK_NSS);
    // Packs already hooked by an earlier Init keep their detours; only the
    // ring pointer changes.
    const uint32_t fresh = want & ~g_installed_mask;
    if (fresh & PRY_TLSCAP_PACK_SCHANNEL) {
        g_hooks_armed += install_schannel();
        g_installed_mask |= PRY_TLSCAP_PACK_SCHANNEL;
    }
    if (fresh & PRY_TLSCAP_PACK_OPENSSL) {
        g_hooks_armed += install_openssl();
        g_installed_mask |= PRY_TLSCAP_PACK_OPENSSL;
    }
    if (fresh & PRY_TLSCAP_PACK_NSS) {
        g_hooks_armed += install_nss();
        g_installed_mask |= PRY_TLSCAP_PACK_NSS;
    }

    st = MH_EnableHook(MH_ALL_HOOKS);
    if (st != MH_OK && st != MH_ERROR_ENABLED) {
        g_last_mh_status = st;
    }

    write_result(cfg->result_va, g_installed_mask & want);
    return 0;
}

extern "C" __declspec(dllexport) DWORD WINAPI PryTlscapShutdown(LPVOID)
{
    // Restore the original code of every hooked function.
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    g_installed_mask = 0;
    g_hooks_armed = 0;

    // Detours already past the g_ring read finish their copy, then the
    // umagent is free to release the ring.
    g_ring = nullptr;
    MemoryBarrier();
    for (int i = 0; i < 5000; ++i) {
        if (InterlockedCompareExchange(&g_busy, 0, 0) == 0) return 0;
        Sleep(1);
    }
    return ERROR_TIMEOUT;
}
