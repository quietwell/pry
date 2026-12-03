#include "helper.hpp"

#include <algorithm>
#include <cstring>
#include <cwctype>
#include <vector>

#include "forwarder.hpp"
#include "nt_util.hpp"

namespace prymap {
namespace {

constexpr DWORD kNalIoctl = 0x80862007;

// Case-numbered request structs for the NAL-class helper. Field order and
// sizes must match the helper driver exactly (verified against the
// kdmapper reference, intel_driver.cpp).
struct CopyMemoryBuffer {
    uint64_t case_number;
    uint64_t reserved;
    uint64_t source;
    uint64_t destination;
    uint64_t length;
};

struct GetPhysAddressBuffer {
    uint64_t case_number;
    uint64_t reserved;
    uint64_t return_physical_address;
    uint64_t address_to_translate;
};

struct MapIoSpaceBuffer {
    uint64_t case_number;
    uint64_t reserved;
    uint64_t return_value;
    uint64_t return_virtual_address;
    uint64_t physical_address_to_map;
    uint32_t size;
};

struct UnmapIoSpaceBuffer {
    uint64_t case_number;
    uint64_t reserved1;
    uint64_t reserved2;
    uint64_t virt_address;
    uint64_t reserved3;
    uint32_t number_of_bytes;
};

constexpr uint64_t kCaseCopyMemory = 0x33;
constexpr uint64_t kCaseGetPhysAddress = 0x25;
constexpr uint64_t kCaseMapIoSpace = 0x19;
constexpr uint64_t kCaseUnmapIoSpace = 0x1A;

constexpr wchar_t kDeviceName[] = L"\\\\.\\Nal";

// The call thunk: mov rax, <fn>; jmp rax (12 bytes) spliced over
// ntoskrnl!NtAddAtom while a call runs.
constexpr size_t kThunkSize = 12;

bool Fail(std::string* err, const std::string& what)
{
    if (err) {
        *err = what;
    }
    return false;
}

std::string WinErr(const char* what, DWORD gle)
{
    return std::string(what) + " failed gle=" + std::to_string(gle);
}

// Exact memcpy-style kernel copy through the helper.
bool MemCopyIoctl(HANDLE dev, uint64_t dst, uint64_t src, uint64_t len, std::string* err)
{
    CopyMemoryBuffer b{};
    b.case_number = kCaseCopyMemory;
    b.source = src;
    b.destination = dst;
    b.length = len;
    DWORD ret = 0;
    if (!DeviceIoControl(dev, kNalIoctl, &b, sizeof(b), nullptr, 0, &ret, nullptr)) {
        return Fail(err, WinErr("helper MemCopy", GetLastError()));
    }
    return true;
}

// __try/__finally cannot live in a C++ frame with unwindable objects
// (C2712), so the trampoline call runs in its own POD-only function.
struct ThunkCall {
    FARPROC userNtAddAtom;
    uint64_t args[4];
    int argc;
    uint64_t ret;
    DWORD exceptionCode;
};

void InvokeHookedSyscall(ThunkCall* c)
{
    c->ret = 0;
    c->exceptionCode = 0;
    __try {
        switch (c->argc) {
        case 0:
            c->ret = ((uint64_t(__stdcall*)())c->userNtAddAtom)();
            break;
        case 1:
            c->ret = ((uint64_t(__stdcall*)(uint64_t))c->userNtAddAtom)(c->args[0]);
            break;
        case 2:
            c->ret = ((uint64_t(__stdcall*)(uint64_t, uint64_t))c->userNtAddAtom)(
                c->args[0], c->args[1]);
            break;
        case 3:
            c->ret = ((uint64_t(__stdcall*)(uint64_t, uint64_t, uint64_t))c->userNtAddAtom)(
                c->args[0], c->args[1], c->args[2]);
            break;
        default:
            c->ret = ((uint64_t(__stdcall*)(uint64_t, uint64_t, uint64_t, uint64_t))
                          c->userNtAddAtom)(c->args[0], c->args[1], c->args[2], c->args[3]);
            break;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        c->exceptionCode = GetExceptionCode();
    }
}

std::wstring NormalizeImagePath(std::wstring s)
{
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
    }
    if (s.rfind(L"\\??\\", 0) == 0 || s.rfind(L"\\\\?\\", 0) == 0) {
        s = s.substr(4);
    }
    for (auto& c : s) {
        c = (wchar_t)towupper(c);
    }
    return s;
}

bool FileSizeOf(const wchar_t* path, uint64_t* size)
{
    WIN32_FILE_ATTRIBUTE_DATA info{};
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &info)) {
        return false;
    }
    *size = ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    return true;
}

} // namespace

std::wstring HelperTempPath()
{
    wchar_t tempDir[MAX_PATH]{};
    DWORD n = GetTempPathW(MAX_PATH, tempDir);
    if (n == 0 || n >= MAX_PATH) {
        return L"";
    }
    return std::wstring(tempDir) + kHelperTempFileName;
}

bool HelperImagePathMatches(const wchar_t* serviceImagePath, const wchar_t* expectedPath)
{
    if (!serviceImagePath || !expectedPath) {
        return false;
    }
    std::wstring a = NormalizeImagePath(serviceImagePath);
    std::wstring b = NormalizeImagePath(expectedPath);
    return !a.empty() && a == b;
}

bool CleanupStaleHelper(std::string* err)
{
    std::wstring tempPath = HelperTempPath();
    std::string problems;

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        problems += WinErr("OpenSCManager", GetLastError()) + "; ";
    } else {
        SC_HANDLE svc = OpenServiceW(scm, kHelperServiceName,
                                     SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS |
                                         SERVICE_QUERY_CONFIG);
        if (!svc) {
            if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
                problems += WinErr("OpenService(PryMapHelper)", GetLastError()) + "; ";
            }
            // no service -> the temp copy is still ours to remove below
        } else {
            // Identity gate: only a service whose ImagePath points at our
            // deterministic copy is ours to stop/delete. Anything else is
            // left completely alone.
            DWORD needed = 0;
            QueryServiceConfigW(svc, nullptr, 0, &needed);
            std::vector<BYTE> cfgBuf(needed ? needed : sizeof(QUERY_SERVICE_CONFIGW));
            auto* cfg = (LPQUERY_SERVICE_CONFIGW)cfgBuf.data();
            if (!QueryServiceConfigW(svc, cfg, (DWORD)cfgBuf.size(), &needed)) {
                problems += WinErr("QueryServiceConfig(PryMapHelper)", GetLastError()) + "; ";
            } else if (!HelperImagePathMatches(cfg->lpBinaryPathName,
                                               (L"\\??\\" + tempPath).c_str())) {
                problems += "service PryMapHelper exists but its ImagePath is not ours; "
                            "refusing to touch it; ";
            } else {
                SERVICE_STATUS st{};
                if (!ControlService(svc, SERVICE_CONTROL_STOP, &st) &&
                    GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
                    problems += WinErr("ControlService(STOP)", GetLastError()) + "; ";
                }
                if (!DeleteService(svc) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) {
                    problems += WinErr("DeleteService(PryMapHelper)", GetLastError()) + "; ";
                }
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }

    // The temp file name is deterministic and owned by this tool.
    if (!tempPath.empty() && !DeleteFileW(tempPath.c_str()) &&
        GetLastError() != ERROR_FILE_NOT_FOUND) {
        problems += WinErr("DeleteFile(helper copy)", GetLastError()) + "; ";
    }
    if (!problems.empty()) {
        return Fail(err, "helper cleanup incomplete: " + problems +
                             "(manual removal may be needed)");
    }
    return true;
}

NalHelper::~NalHelper()
{
    if (IsLoaded() || service_ || serviceRunning_ || !tempPath_.empty()) {
        std::string ignored;
        Unload(&ignored);
    }
}

bool NalHelper::Ioctl(DWORD code, void* in, size_t inLen, std::string* err, const char* what)
{
    DWORD ret = 0;
    if (!DeviceIoControl(device_, code, in, (DWORD)inLen, nullptr, 0, &ret, nullptr)) {
        return Fail(err, WinErr(what, GetLastError()));
    }
    return true;
}

bool NalHelper::Load(const std::wstring& sourceSysPath, std::string* err)
{
    if (IsLoaded()) {
        return Fail(err, "helper already loaded");
    }
    tempPath_ = HelperTempPath();
    if (tempPath_.empty()) {
        return Fail(err, "cannot resolve the helper temp path");
    }

    uint64_t srcSize = 0;
    if (!FileSizeOf(sourceSysPath.c_str(), &srcSize)) {
        tempPath_.clear();
        return Fail(err, WinErr("helper source", GetLastError()));
    }

    // Deterministic staging copy. DeleteFile on unload - no shredding.
    if (!CopyFileW(sourceSysPath.c_str(), tempPath_.c_str(), FALSE)) {
        std::string e = WinErr("copying helper driver", GetLastError());
        tempPath_.clear();
        return Fail(err, e);
    }
    // Source/temp identity: the staged copy must be exactly the source.
    uint64_t dstSize = 0;
    if (!FileSizeOf(tempPath_.c_str(), &dstSize) || dstSize != srcSize) {
        DeleteFileW(tempPath_.c_str());
        tempPath_.clear();
        return Fail(err, "helper copy does not match the source (size mismatch)");
    }

    scm_ = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm_) {
        std::string e = WinErr("OpenSCManager", GetLastError());
        DeleteFileW(tempPath_.c_str());
        tempPath_.clear();
        return Fail(err, e);
    }
    std::wstring imagePath = L"\\??\\" + tempPath_;
    service_ = CreateServiceW(scm_, kHelperServiceName, kHelperServiceName,
                              SERVICE_START | SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS |
                                  SERVICE_QUERY_CONFIG,
                              SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                              SERVICE_ERROR_NORMAL, imagePath.c_str(), nullptr, nullptr,
                              nullptr, nullptr, nullptr);
    if (service_) {
        serviceCreated_ = true;
    } else if (GetLastError() == ERROR_SERVICE_EXISTS) {
        // Stale entry from a crashed run under the same deterministic name.
        // Adopt it ONLY after its ImagePath verifies against our copy -
        // never stop/delete a service this tool cannot prove it owns.
        service_ = OpenServiceW(scm_, kHelperServiceName,
                                SERVICE_START | SERVICE_STOP | DELETE |
                                    SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if (!service_) {
            std::string e = WinErr("OpenService(PryMapHelper)", GetLastError());
            Unload(nullptr);
            return Fail(err, e);
        }
        DWORD needed = 0;
        QueryServiceConfigW(service_, nullptr, 0, &needed);
        std::vector<BYTE> cfgBuf(needed ? needed : sizeof(QUERY_SERVICE_CONFIGW));
        auto* cfg = (LPQUERY_SERVICE_CONFIGW)cfgBuf.data();
        if (!QueryServiceConfigW(service_, cfg, (DWORD)cfgBuf.size(), &needed)) {
            std::string e = WinErr("QueryServiceConfig(PryMapHelper)", GetLastError());
            Unload(nullptr);
            return Fail(err, e);
        }
        if (!HelperImagePathMatches(cfg->lpBinaryPathName, imagePath.c_str())) {
            std::string e = "service PryMapHelper already exists with a different "
                            "ImagePath (not ours); refusing to adopt it";
            Unload(nullptr);
            return Fail(err, e);
        }
        serviceVerified_ = true;
    } else {
        std::string e = WinErr("CreateService(PryMapHelper)", GetLastError());
        Unload(nullptr);
        return Fail(err, e);
    }

    if (!StartServiceW(service_, 0, nullptr) &&
        GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        std::string e = WinErr("StartService(PryMapHelper)", GetLastError());
        Unload(nullptr);
        return Fail(err, e);
    }
    serviceRunning_ = true;

    device_ = CreateFileW(kDeviceName, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device_ == INVALID_HANDLE_VALUE) {
        std::string e = WinErr("opening \\\\.\\Nal", GetLastError());
        Unload(nullptr);
        return Fail(err, e);
    }
    return true;
}

bool NalHelper::Unload(std::string* err)
{
    std::string problems;
    if (device_ != INVALID_HANDLE_VALUE) {
        CloseHandle(device_);
        device_ = INVALID_HANDLE_VALUE;
    }
    // Stop/delete the service ONLY when this tool created it or verified a
    // stale one points at our copy. An unrecognized service is left alone.
    if (service_ && (serviceCreated_ || serviceVerified_)) {
        SERVICE_STATUS st{};
        if (serviceRunning_ && !ControlService(service_, SERVICE_CONTROL_STOP, &st) &&
            GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
            problems += WinErr("ControlService(STOP)", GetLastError()) + "; ";
        }
        serviceRunning_ = false;
        if (!DeleteService(service_) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) {
            problems += WinErr("DeleteService(PryMapHelper)", GetLastError()) + "; ";
        }
    } else {
        serviceRunning_ = false;
    }
    if (service_) {
        CloseServiceHandle(service_);
        service_ = nullptr;
    }
    serviceCreated_ = false;
    serviceVerified_ = false;
    if (scm_) {
        CloseServiceHandle(scm_);
        scm_ = nullptr;
    }
    if (!tempPath_.empty()) {
        if (!DeleteFileW(tempPath_.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) {
            problems += WinErr("DeleteFile(helper copy)", GetLastError()) + "; ";
        }
        tempPath_.clear();
    }
    if (!problems.empty()) {
        return Fail(err, "helper cleanup incomplete: " + problems +
                             "(service/file may need manual removal)");
    }
    return true;
}

bool NalHelper::ReadKernel(uint64_t addr, void* dst, size_t len, std::string* err)
{
    if (!IsLoaded()) {
        return Fail(err, "helper not loaded");
    }
    return MemCopyIoctl(device_, (uint64_t)(uintptr_t)dst, addr, len, err);
}

bool NalHelper::WriteKernel(uint64_t addr, const void* src, size_t len, std::string* err)
{
    if (!IsLoaded()) {
        return Fail(err, "helper not loaded");
    }
    return MemCopyIoctl(device_, addr, (uint64_t)(uintptr_t)src, len, err);
}

bool NalHelper::WriteToReadOnlyMemory(uint64_t addr, const void* src, size_t len, std::string* err)
{
    GetPhysAddressBuffer gp{};
    gp.case_number = kCaseGetPhysAddress;
    gp.address_to_translate = addr;
    if (!Ioctl(kNalIoctl, &gp, sizeof(gp), err, "helper GetPhysicalAddress") ||
        gp.return_physical_address == 0) {
        if (err && err->empty()) {
            *err = "physical translation returned 0";
        }
        return false;
    }
    MapIoSpaceBuffer map{};
    map.case_number = kCaseMapIoSpace;
    map.physical_address_to_map = gp.return_physical_address;
    map.size = (uint32_t)len;
    if (!Ioctl(kNalIoctl, &map, sizeof(map), err, "helper MapIoSpace") ||
        map.return_virtual_address == 0) {
        return false;
    }
    bool ok = WriteKernel(map.return_virtual_address, src, len, err);
    UnmapIoSpaceBuffer unmap{};
    unmap.case_number = kCaseUnmapIoSpace;
    unmap.virt_address = map.return_virtual_address;
    unmap.number_of_bytes = (uint32_t)len;
    std::string unmapErr;
    if (!Ioctl(kNalIoctl, &unmap, sizeof(unmap), &unmapErr, "helper UnmapIoSpace") && ok) {
        // the write landed but the alias leak is an operator-visible fact
        return Fail(err, "write ok but IO-space unmap failed: " + unmapErr);
    }
    return ok;
}

bool NalHelper::RestoreThunk(uint64_t hookedFn, const uint8_t* original, std::string* err)
{
    if (!WriteToReadOnlyMemory(hookedFn, original, kThunkSize, err)) {
        return Fail(err, "CRITICAL: failed to restore the hooked syscall - " +
                             (err ? *err : std::string("unknown")));
    }
    return true;
}

bool NalHelper::CallKernelFunction(uint64_t fn, const uint64_t* args, int argc,
                                   uint64_t* ret, bool* invoked, std::string* err)
{
    if (invoked) {
        *invoked = false;
    }
    if (!IsLoaded()) {
        return Fail(err, "helper not loaded");
    }
    if (!fn || !ret || argc < 0 || argc > 4) {
        return Fail(err, "bad argument");
    }
    if (!ntBase_) {
        return Fail(err, "ntoskrnl base not set (SetNtBase first)");
    }
    static uint64_t kernelNtAddAtom = 0;
    static FARPROC userNtAddAtom = nullptr;
    if (!kernelNtAddAtom) {
        if (!GetKernelModuleExport(ntBase_, "NtAddAtom", &kernelNtAddAtom, err)) {
            return false;
        }
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        userNtAddAtom = ntdll ? GetProcAddress(ntdll, "NtAddAtom") : nullptr;
        if (!userNtAddAtom) {
            kernelNtAddAtom = 0;
            return Fail(err, "ntdll!NtAddAtom unavailable");
        }
    }

    uint8_t original[kThunkSize];
    if (!ReadKernel(kernelNtAddAtom, original, sizeof(original), err)) {
        return false;
    }
    // The thunk shape is `mov rax, imm64; jmp rax`. Finding it already in
    // place means another mapper instance owns the window - never stack a
    // second trampoline on it.
    if (original[0] == 0x48 && original[1] == 0xB8 &&
        original[10] == 0xFF && original[11] == 0xE0) {
        return Fail(err, "kernel NtAddAtom is already hooked (another mapper instance?)");
    }

    uint8_t thunk[kThunkSize] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
    memcpy(thunk + 2, &fn, sizeof(fn));
    if (!WriteToReadOnlyMemory(kernelNtAddAtom, thunk, sizeof(thunk), err)) {
        // The target was NEVER called (*invoked stays false), but the
        // syscall bytes may have been partially written: put the originals
        // back so the box is not left with a broken NtAddAtom.
        std::string restoreErr;
        if (!WriteToReadOnlyMemory(kernelNtAddAtom, original, sizeof(original),
                                   &restoreErr)) {
            if (err) {
                *err += "; CRITICAL: syscall bytes could not be confirmed intact: " +
                        restoreErr;
            }
        }
        return false;
    }

    ThunkCall c{};
    c.userNtAddAtom = userNtAddAtom;
    c.argc = argc;
    for (int i = 0; i < argc; i++) {
        c.args[i] = args[i];
    }

    // From here the target is about to run. Everything below is
    // outcome-unknown on failure - never "not invoked".
    if (invoked) {
        *invoked = true;
    }
    InvokeHookedSyscall(&c);

    // Restore no matter what the call did - a leftover trampoline would
    // route every NtAddAtom on the box into the target function.
    std::string restoreErr;
    bool restored = RestoreThunk(kernelNtAddAtom, original, &restoreErr);
    if (c.exceptionCode != 0) {
        if (!restored) {
            return Fail(err, "hooked call raised 0x" + std::to_string(c.exceptionCode) +
                                 "; " + restoreErr);
        }
        return Fail(err, "hooked call raised exception 0x" +
                             std::to_string(c.exceptionCode));
    }
    if (!restored) {
        return Fail(err, restoreErr);
    }
    *ret = c.ret;
    return true;
}

namespace {

// Read funcName's entry from modBase's in-kernel export table WITHOUT
// following forwarders. Names are matched exactly (kernel exports are
// case-sensitive). A forwarded entry returns its raw string read: a
// window of at most kMaxForwarderBytes bytes clamped to the export
// directory, exactly what the parser must bound-check (NUL termination
// included - an unterminated read is refused later, never guessed at).
bool ReadKernelRawExport(NalHelper& helper, uint64_t modBase, const char* funcName,
                         RawExport* out, std::string* err)
{
    if (!modBase || !funcName || !out) {
        return Fail(err, "bad argument");
    }
    IMAGE_DOS_HEADER dos{};
    if (!helper.ReadKernel(modBase, &dos, sizeof(dos), err)) {
        return false;
    }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return Fail(err, "bad module DOS header");
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!helper.ReadKernel(modBase + dos.e_lfanew, &nt, sizeof(nt), err)) {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE) {
        return Fail(err, "bad module NT headers");
    }
    const auto& expDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir.VirtualAddress == 0 || expDir.Size == 0) {
        return Fail(err, "module has no export directory");
    }
    constexpr uint32_t kMaxExportDir = 4u * 1024 * 1024;
    if (expDir.Size > kMaxExportDir) {
        return Fail(err, "export directory unreasonably large");
    }
    std::vector<uint8_t> exp(expDir.Size);
    if (!helper.ReadKernel(modBase + expDir.VirtualAddress, exp.data(), exp.size(), err)) {
        return false;
    }
    const auto* dir = (const IMAGE_EXPORT_DIRECTORY*)exp.data();
    if (dir->NumberOfNames == 0 || dir->NumberOfNames > 200000 ||
        dir->NumberOfFunctions == 0 || dir->NumberOfFunctions > 200000) {
        return Fail(err, "bad export table counts");
    }
    // name/ordinal/function RVAs live inside the export blob only when the
    // directory is self-contained; read them from kernel memory instead of
    // assuming.
    std::vector<uint32_t> names(dir->NumberOfNames);
    std::vector<uint16_t> ords(dir->NumberOfNames);
    std::vector<uint32_t> funcs(dir->NumberOfFunctions);
    if (!helper.ReadKernel(modBase + dir->AddressOfNames, names.data(),
                           names.size() * sizeof(uint32_t), err) ||
        !helper.ReadKernel(modBase + dir->AddressOfNameOrdinals, ords.data(),
                           ords.size() * sizeof(uint16_t), err) ||
        !helper.ReadKernel(modBase + dir->AddressOfFunctions, funcs.data(),
                           funcs.size() * sizeof(uint32_t), err)) {
        return Fail(err, "export tables unreadable");
    }
    for (uint32_t i = 0; i < dir->NumberOfNames; i++) {
        char name[192]{};
        if (!helper.ReadKernel(modBase + names[i], name, sizeof(name) - 1, err)) {
            continue;
        }
        name[sizeof(name) - 1] = 0;
        if (strcmp(name, funcName) != 0) {
            continue; // exact match: kernel exports are case-sensitive
        }
        uint16_t ord = ords[i];
        if (ord >= funcs.size()) {
            return Fail(err, "export ordinal out of range");
        }
        uint32_t rva = funcs[ord];
        if (rva >= expDir.VirtualAddress && rva < expDir.VirtualAddress + expDir.Size) {
            // Forwarded export: the string starts inside the export blob.
            // Hand the parser exactly the bounded window that remains.
            size_t off = rva - expDir.VirtualAddress;
            size_t window = (std::min)(kMaxForwarderBytes, exp.size() - off);
            out->forwarder.assign((const char*)exp.data() + off, window);
            return true;
        }
        if (rva == 0) {
            return Fail(err, "export has a null RVA");
        }
        out->va = modBase + rva;
        return true;
    }
    return Fail(err, std::string("export not found: ") + funcName);
}

} // namespace

bool NalHelper::GetKernelModuleExport(uint64_t modBase, const char* funcName,
                                      uint64_t* out, std::string* err)
{
    if (!IsLoaded()) {
        return Fail(err, "helper not loaded");
    }
    if (!modBase || !funcName || !out) {
        return Fail(err, "bad argument");
    }
    // Named forwarders are followed through the strict bounded chain in
    // forwarder.hpp: raw single-level reads here, exact loaded-module
    // lookups (nt_util) for the targets. Ordinal forwarders, malformed
    // strings, missing targets, cycles and over-deep chains are refused
    // loudly - there is no fallback binding.
    RawExportLookup raw = [this](uint64_t base, const char* fn, RawExport* out,
                                 std::string* err) {
        return ReadKernelRawExport(*this, base, fn, out, err);
    };
    ModuleLookup mods = [](const char* name, uint64_t* base, std::string* err) {
        KernelModule km;
        if (!FindKernelModule(name, &km, err)) {
            return false;
        }
        *base = km.base;
        return true;
    };
    return ResolveExportChain(modBase, funcName, mods, raw, out, err);
}

} // namespace prymap
