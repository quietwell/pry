/*
 * comm/abi/vad_prot.h - MI protection index -> Win32 PAGE_* table.
 *
 * Header-only, C, no CRT; usable from the kernel driver and from user-mode
 * host code (agent unit tests, tools). Not an ABI struct header: it carries
 * no wire layout, only the decode of _MMVAD_FLAGS.Protection (the 5-bit
 * "MI protection" index, WRK MmProtectToValue).
 *
 * Index layout (5 bits):
 *   bits 0..2  base protection
 *               0 NOACCESS  1 READONLY  2 EXECUTE  3 EXECUTE_READ
 *               4 READWRITE 5 WRITECOPY 6 EXECUTE_READWRITE 7 EXECUTE_WRITECOPY
 *   bits 3..4  modifier
 *               0 none  1 NOCACHE (idx 8..15)  2 GUARD (idx 16..23)
 *               3 WRITECOMBINE (idx 24..31)
 *   idx 8, 16, 24 (base NOACCESS with a modifier) all decode to plain
 *   PAGE_NOACCESS (16 is MM_DECOMMIT, 24 is MM_NOACCESS/reserved).
 *
 * NOTE: the VAD records the ALLOCATION-time protection. VirtualProtect never
 * updates it (the live per-page protection is in the PTEs), so this decode
 * answers "what was this region allocated as", not "what is it now".
 */

#ifndef PRY_ABI_VAD_PROT_H
#define PRY_ABI_VAD_PROT_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif

#ifndef PAGE_WRITECOMBINE
#define PAGE_WRITECOMBINE 0x400
#endif

#ifdef __cplusplus
extern "C" {
#endif

static __inline UINT32 PryVadMmProtectToWin32(UINT32 Index)
{
    static const UINT32 kBase[8] = {
        PAGE_NOACCESS,         PAGE_READONLY,          PAGE_EXECUTE,         PAGE_EXECUTE_READ,
        PAGE_READWRITE,        PAGE_WRITECOPY,         PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };
    static const UINT32 kMod[4] = { 0, PAGE_NOCACHE, PAGE_GUARD, PAGE_WRITECOMBINE };
    UINT32 idx = Index & 0x1F;
    UINT32 base = idx & 7;

    if (base == 0) {
        return PAGE_NOACCESS;
    }
    return kBase[base] | kMod[idx >> 3];
}

#ifdef __cplusplus
}
#endif

#endif // PRY_ABI_VAD_PROT_H
