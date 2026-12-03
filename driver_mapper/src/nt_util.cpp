#include "nt_util.hpp"

#include <cstring>

namespace prymap {
namespace {

constexpr ULONG kSystemModuleInformation = 11;
constexpr ULONG kSystemCodeIntegrityInformation = 103;
constexpr ULONG kCodeIntegrityOptionHvciKmciEnabled = 0x400;

typedef LONG(NTAPI* NtQuerySystemInformationFn)(ULONG, PVOID, ULONG, PULONG);

NtQuerySystemInformationFn NtQsi()
{
    static NtQuerySystemInformationFn fn = []() -> NtQuerySystemInformationFn {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? (NtQuerySystemInformationFn)GetProcAddress(ntdll, "NtQuerySystemInformation")
                     : nullptr;
    }();
    return fn;
}

bool NtOk(LONG st)
{
    return st >= 0;
}

// RTL_PROCESS_MODULE_INFORMATION (public x64 layout, as returned by
// SystemModuleInformation). LoadCount/OffsetToFileName are USHORTs - a
// ULONG here shifts the name offset and silently breaks name lookups.
struct ModuleInfo {
    PVOID Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
};

struct ModuleList {
    ULONG NumberOfModules;
    ModuleInfo Modules[1];
};

std::string Lower(std::string s)
{
    for (auto& c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
    }
    return s;
}

} // namespace

bool HvciEnabled(bool* enabled, std::string* err)
{
    struct CiInfo {
        ULONG Length;
        ULONG CodeIntegrityOptions;
    } ci{};
    if (!enabled) {
        if (err) *err = "bad argument";
        return false;
    }
    auto ntqsi = NtQsi();
    if (!ntqsi) {
        if (err) *err = "NtQuerySystemInformation unavailable";
        return false;
    }
    ci.Length = sizeof(ci);
    ULONG ret = 0;
    LONG st = ntqsi(kSystemCodeIntegrityInformation, &ci, sizeof(ci), &ret);
    if (!NtOk(st)) {
        if (err) *err = "SystemCodeIntegrityInformation failed st=" + std::to_string(st);
        return false;
    }
    *enabled = (ci.CodeIntegrityOptions & kCodeIntegrityOptionHvciKmciEnabled) != 0;
    return true;
}

bool ListKernelModules(std::vector<KernelModule>* out, std::string* err)
{
    if (!out) {
        if (err) *err = "bad argument";
        return false;
    }
    auto ntqsi = NtQsi();
    if (!ntqsi) {
        if (err) *err = "NtQuerySystemInformation unavailable";
        return false;
    }
    std::vector<BYTE> buf(64 * 1024);
    for (int attempt = 0; attempt < 8; attempt++) {
        ULONG ret = 0;
        LONG st = ntqsi(kSystemModuleInformation, buf.data(), (ULONG)buf.size(), &ret);
        if (st == (LONG)0xC0000004 /* STATUS_INFO_LENGTH_MISMATCH */) {
            buf.resize(buf.size() * 2);
            continue;
        }
        if (!NtOk(st)) {
            if (err) *err = "SystemModuleInformation failed st=" + std::to_string(st);
            return false;
        }
        const auto* list = (const ModuleList*)buf.data();
        out->clear();
        out->reserve(list->NumberOfModules);
        for (ULONG i = 0; i < list->NumberOfModules; i++) {
            const ModuleInfo& m = list->Modules[i];
            KernelModule km;
            km.base = (uint64_t)(uintptr_t)m.ImageBase;
            km.size = m.ImageSize;
            const char* name = (const char*)m.FullPathName + m.OffsetToFileName;
            // OffsetToFileName is caller-checked: a corrupt row must not
            // run the name read off the end of the fixed path buffer.
            km.name = (m.OffsetToFileName < sizeof(m.FullPathName)) ? Lower(name) : "";
            out->push_back(std::move(km));
        }
        return true;
    }
    if (err) *err = "SystemModuleInformation buffer kept growing";
    return false;
}

bool FindKernelModule(const char* name, KernelModule* out, std::string* err)
{
    if (!name || !out) {
        if (err) *err = "bad argument";
        return false;
    }
    std::vector<KernelModule> mods;
    if (!ListKernelModules(&mods, err)) {
        return false;
    }
    std::string want = Lower(name);
    for (auto& m : mods) {
        if (m.name == want) {
            *out = m;
            return true;
        }
    }
    if (err) *err = std::string("kernel module not loaded: ") + name;
    return false;
}

bool PryDriverPresent()
{
    HANDLE h = CreateFileW(L"\\\\.\\PryDrv", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return true;
    }
    return false;
}

} // namespace prymap
