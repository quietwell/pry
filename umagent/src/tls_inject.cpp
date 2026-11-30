// umagent/src/tls_inject.cpp — TLS plaintext capture driver (umagent side).
//
// Flow (see comm/tlscap_abi.h for the ownership model):
//   Install: LoadLibraryW(pry_tlscap.dll) in the target via CreateRemoteThread
//            -> find the module in the target -> resolve PryTlscapInit from
//            its export table -> allocate + initialise the ring and the
//            config block in the target -> run PryTlscapInit(cfg_va).
//   Poll:    ReadProcessMemory on the ring header and on the record window,
//            decoded by decode_ring/decode_record_block.
//   Remove:  run PryTlscapShutdown in the target, then free the ring.
//
// Limits (v1): 64-bit targets only; one active hook per pid, since the DLL
// keeps a single ring pointer per process.

#include "tls_inject.hpp"

#include "pe_reader.hpp"
#include "tls_ring_decode.hpp"
#include "umem.hpp"

#include <windows.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace um::tls {

namespace {

constexpr DWORD kRemoteWaitMs = 10000;
constexpr wchar_t kDllName[] = L"pry_tlscap.dll";
constexpr char kDllNameA[] = "pry_tlscap.dll";
constexpr uint64_t kCfgBytes = 128;      // PryTlscapConfig at +0, result at +64
constexpr uint64_t kResultOff = 64;

struct Hook {
    uint32_t hook_id = 0;
    uint32_t pid = 0;
    uint32_t pack_mask = 0;
    uint32_t cap_bytes = 0;
    uint32_t header_size = 0;
    uint32_t stride = 0;
    uint32_t capacity = 0;
    uint64_t ring_va = 0;
    uint64_t ring_size = 0;
    uint64_t cfg_va = 0;
    uint64_t captures = 0;   // ring slots observed at the last poll
};

std::mutex g_mu;
std::map<uint32_t, Hook> g_hooks;
uint32_t g_next_id = 1;

// ----- small helpers ---------------------------------------------------------

std::string Narrow(const std::wstring& w)
{
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0,
                                      nullptr, nullptr);
    if (n <= 0) return {};
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

InstallOut InstallFailed(std::string msg)
{
    InstallOut o;
    o.ok = false;
    o.error = std::move(msg);
    return o;
}

// Process handle with the rights needed for remote thread creation.
class InjectHandle {
public:
    InjectHandle() = default;
    ~InjectHandle()
    {
        if (h_) CloseHandle(h_);
    }
    InjectHandle(const InjectHandle&) = delete;
    InjectHandle& operator=(const InjectHandle&) = delete;

    bool Open(uint32_t pid, std::string* err)
    {
        const DWORD rights = PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                             PROCESS_VM_READ | PROCESS_VM_WRITE |
                             PROCESS_QUERY_INFORMATION;
        h_ = OpenProcess(rights, FALSE, pid);
        if (!h_) {
            *err = WinError("OpenProcess(inject)", GetLastError());
            return false;
        }
        BOOL wow = FALSE;
        if (IsWow64Process(h_, &wow) && wow) {
            *err = "32-bit (WOW64) targets are not supported by the TLS capture";
            return false;
        }
        return true;
    }

    HANDLE get() const { return h_; }

private:
    HANDLE h_ = nullptr;
};

bool ReadAt(uint32_t pid, uint64_t addr, void* dst, size_t len, std::string* err)
{
    size_t got = 0;
    if (!MemRead(pid, addr, dst, len, &got, err) || got != len) {
        if (err && err->empty()) *err = "short read from target";
        return false;
    }
    return true;
}

bool WriteAt(uint32_t pid, uint64_t addr, const void* src, size_t len, std::string* err)
{
    size_t written = 0;
    if (!MemWrite(pid, addr, src, len, &written, err) || written != len) {
        if (err && err->empty()) *err = "short write to target";
        return false;
    }
    return true;
}

// Frees target allocations when the enclosing scope exits, unless Keep()
// was called (used when detours may still reference them).
class RemoteAllocs {
public:
    explicit RemoteAllocs(uint32_t pid) : pid_(pid) {}
    ~RemoteAllocs()
    {
        if (keep_) return;
        for (uint64_t a : addrs_) {
            std::string ignored;
            MemFree(pid_, a, &ignored);
        }
    }
    RemoteAllocs(const RemoteAllocs&) = delete;
    RemoteAllocs& operator=(const RemoteAllocs&) = delete;

    void Add(uint64_t a) { addrs_.push_back(a); }
    void Keep() { keep_ = true; }

private:
    uint32_t pid_;
    bool keep_ = false;
    std::vector<uint64_t> addrs_;
};

bool ProcessAlive(uint32_t pid)
{
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        // ERROR_INVALID_PARAMETER: no such pid. Access denied means it exists.
        return GetLastError() != ERROR_INVALID_PARAMETER;
    }
    const bool alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
    CloseHandle(h);
    return alive;
}

// Drops registry entries whose process has exited (their ring went with it).
void PruneDeadLocked()
{
    for (auto it = g_hooks.begin(); it != g_hooks.end();) {
        if (!ProcessAlive(it->second.pid)) {
            it = g_hooks.erase(it);
        } else {
            ++it;
        }
    }
}

// Path of pry_tlscap.dll next to the running umagent executable.
bool LocalDllPath(std::wstring* out, std::string* err)
{
    constexpr DWORD kChars = MAX_PATH * 4;
    wchar_t exe[kChars];
    const DWORD n = GetModuleFileNameW(nullptr, exe, kChars);
    if (n == 0 || n >= kChars) {
        *err = WinError("GetModuleFileNameW", GetLastError());
        return false;
    }
    std::wstring path(exe, n);
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        *err = "umagent path has no directory component";
        return false;
    }
    path.resize(slash + 1);
    path += kDllName;
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        *err = "pry_tlscap.dll not found next to the umagent executable: " + Narrow(path);
        return false;
    }
    *out = path;
    return true;
}

// Looks up pry_tlscap.dll in the target's module list.
bool FindTlscapModule(uint32_t pid, uint64_t* base, bool* found, std::string* err)
{
    std::vector<um::Module> mods;
    *found = false;
    if (!um::Modules(pid, &mods, err)) return false;
    for (const auto& m : mods) {
        if (_stricmp(m.name.c_str(), kDllNameA) == 0) {
            *base = m.base;
            *found = true;
            return true;
        }
    }
    return true;
}

// Resolves an export of the module at `module_base` inside the target by
// walking its PE export directory through ReadProcessMemory.
bool ResolveExport(uint32_t pid, uint64_t module_base, const char* name, uint64_t* va,
                   std::string* err)
{
    auto read = [pid](uint64_t addr, void* dst, size_t n) {
        size_t got = 0;
        std::string e;
        return MemRead(pid, addr, dst, n, &got, &e) && got == n;
    };
    std::vector<pry::pe::ExpRow> exports;
    std::string perr;
    if (!pry::pe::ParseExports(module_base, read, exports, &perr)) {
        *err = "export table parse failed: " + perr;
        return false;
    }
    for (const auto& e : exports) {
        if (e.name == name) {
            *va = module_base + e.rva;
            return true;
        }
    }
    *err = std::string("export not found in pry_tlscap.dll: ") + name;
    return false;
}

uint64_t LoadLibraryWVa()
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return 0;
    return reinterpret_cast<uintptr_t>(GetProcAddress(k32, "LoadLibraryW"));
}

enum class RemoteRc { Ok, Timeout, Failed };

// Runs `fn(arg)` in the target and returns its exit code. Timeout means the
// remote thread may still be running, so callers must not free memory it
// could touch.
RemoteRc RemoteCall(HANDLE proc, uint64_t fn_va, uint64_t arg, DWORD* exit_code,
                    std::string* err)
{
    HANDLE t = CreateRemoteThread(
        proc, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(static_cast<uintptr_t>(fn_va)),
        reinterpret_cast<LPVOID>(static_cast<uintptr_t>(arg)), 0, nullptr);
    if (!t) {
        *err = WinError("CreateRemoteThread", GetLastError());
        return RemoteRc::Failed;
    }
    const DWORD w = WaitForSingleObject(t, kRemoteWaitMs);
    if (w == WAIT_TIMEOUT) {
        CloseHandle(t);
        *err = "remote call timed out";
        return RemoteRc::Timeout;
    }
    if (w != WAIT_OBJECT_0) {
        CloseHandle(t);
        *err = WinError("WaitForSingleObject", GetLastError());
        return RemoteRc::Failed;
    }
    DWORD code = 0;
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    if (exit_code) *exit_code = code;
    return RemoteRc::Ok;
}

// LoadLibraryW(pry_tlscap.dll) in the target. The exit code is not used:
// the module list is the authoritative check that the load happened.
bool InjectDll(uint32_t pid, HANDLE proc, const std::wstring& path, std::string* err)
{
    const uint64_t bytes = (uint64_t)(path.size() + 1) * sizeof(wchar_t);
    uint64_t str_va = 0;
    if (!MemAlloc(pid, bytes, PAGE_READWRITE, &str_va, err)) return false;
    if (!WriteAt(pid, str_va, path.c_str(), (size_t)bytes, err)) {
        std::string ignored;
        MemFree(pid, str_va, &ignored);
        return false;
    }
    const uint64_t ll = LoadLibraryWVa();
    if (!ll) {
        std::string ignored;
        MemFree(pid, str_va, &ignored);
        *err = "kernel32!LoadLibraryW not resolvable";
        return false;
    }
    DWORD code = 0;
    const RemoteRc rc = RemoteCall(proc, ll, str_va, &code, err);
    if (rc == RemoteRc::Timeout) {
        // The loader may still read the path string; keep it.
        return false;
    }
    std::string ignored;
    MemFree(pid, str_va, &ignored);
    return rc == RemoteRc::Ok;
}

// Runs PryTlscapShutdown in the target. True only when the DLL confirmed.
bool ShutdownInTarget(uint32_t pid, HANDLE proc, uint64_t module_base, std::string* err)
{
    uint64_t shutdown_va = 0;
    if (!ResolveExport(pid, module_base, PRY_TLSCAP_SHUTDOWN_EXPORT, &shutdown_va, err)) {
        return false;
    }
    DWORD code = 0;
    if (RemoteCall(proc, shutdown_va, 0, &code, err) != RemoteRc::Ok) return false;
    if (code != 0) {
        *err = "PryTlscapShutdown returned " + std::to_string(code);
        return false;
    }
    return true;
}

}  // namespace

// ----- public API -----------------------------------------------------------

InstallOut Install(uint32_t pid, uint32_t pack_mask, uint32_t cap_bytes)
{
#if !defined(_WIN64)
    return InstallFailed("umagent must be built 64-bit for TLS capture");
#endif
    std::lock_guard<std::mutex> lk(g_mu);
    if (pid == 0) return InstallFailed("pid required");
    if (pid == GetCurrentProcessId()) return InstallFailed("refusing to hook the umagent itself");
    if (pack_mask == 0 || (pack_mask & ~kPackAllKnown)) {
        return InstallFailed("unknown pack mask");
    }
    PruneDeadLocked();
    for (const auto& kv : g_hooks) {
        if (kv.second.pid == pid) {
            return InstallFailed("pid already has active hook_id " +
                                 std::to_string(kv.first) + "; remove it first");
        }
    }

    if (cap_bytes == 0) cap_bytes = kDefaultCapBytes;
    if (cap_bytes > kMaxCapBytes) cap_bytes = kMaxCapBytes;
    const uint32_t header_size = (uint32_t)align8(kRingHeaderBytes);
    const uint32_t stride = (uint32_t)align8(kRecPayloadOff + cap_bytes);
    const uint64_t ring_size = (uint64_t)header_size + (uint64_t)kRingCapacity * stride;

    std::string err;
    std::wstring dll_path;
    if (!LocalDllPath(&dll_path, &err)) return InstallFailed(err);

    InjectHandle proc;
    if (!proc.Open(pid, &err)) return InstallFailed(err);

    uint64_t base = 0;
    bool found = false;
    if (!FindTlscapModule(pid, &base, &found, &err)) return InstallFailed(err);
    if (!found) {
        if (!InjectDll(pid, proc.get(), dll_path, &err)) {
            return InstallFailed("LoadLibrary of pry_tlscap.dll failed: " + err);
        }
        if (!FindTlscapModule(pid, &base, &found, &err)) return InstallFailed(err);
        if (!found) {
            return InstallFailed("pry_tlscap.dll not visible in target after LoadLibrary");
        }
    }

    uint64_t init_va = 0;
    if (!ResolveExport(pid, base, PRY_TLSCAP_INIT_EXPORT, &init_va, &err)) {
        return InstallFailed(err);
    }

    RemoteAllocs allocs(pid);

    uint64_t ring_va = 0;
    if (!MemAlloc(pid, ring_size, PAGE_READWRITE, &ring_va, &err)) {
        return InstallFailed("ring allocation failed: " + err);
    }
    allocs.Add(ring_va);

    PryTlscapRingHeader hdr;
    std::memset(&hdr, 0, sizeof(hdr));
    hdr.magic = PRY_TLSCAP_RING_MAGIC;
    hdr.version = PRY_TLSCAP_VERSION;
    hdr.header_size = header_size;
    hdr.record_stride = stride;
    hdr.capacity = kRingCapacity;
    hdr.cap_bytes = cap_bytes;
    if (!WriteAt(pid, ring_va, &hdr, sizeof(hdr), &err)) {
        return InstallFailed("ring header write failed: " + err);
    }

    uint64_t cfg_va = 0;
    if (!MemAlloc(pid, kCfgBytes, PAGE_READWRITE, &cfg_va, &err)) {
        return InstallFailed("config allocation failed: " + err);
    }
    allocs.Add(cfg_va);

    PryTlscapConfig cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.magic = PRY_TLSCAP_CFG_MAGIC;
    cfg.version = PRY_TLSCAP_VERSION;
    cfg.ring_va = ring_va;
    cfg.ring_size = (uint32_t)ring_size;
    cfg.cap_bytes = cap_bytes;
    cfg.pack_mask = pack_mask;
    cfg.flags = 0;
    cfg.result_va = cfg_va + kResultOff;
    if (!WriteAt(pid, cfg_va, &cfg, sizeof(cfg), &err)) {
        return InstallFailed("config write failed: " + err);
    }

    DWORD init_rc = 0;
    const RemoteRc rc = RemoteCall(proc.get(), init_va, cfg_va, &init_rc, &err);
    if (rc == RemoteRc::Timeout) {
        // PryTlscapInit may still be running; its memory must stay valid.
        allocs.Keep();
        return InstallFailed("PryTlscapInit " + err + "; target allocations kept");
    }
    if (rc == RemoteRc::Failed) {
        return InstallFailed("PryTlscapInit: " + err);
    }

    PryTlscapResult res;
    std::memset(&res, 0, sizeof(res));
    std::string rerr;
    const bool have_res = ReadAt(pid, cfg_va + kResultOff, &res, sizeof(res), &rerr);

    if (init_rc != 0 || !have_res || res.hooks_armed == 0) {
        std::string why;
        if (init_rc != 0) {
            why = "PryTlscapInit returned " + std::to_string(init_rc);
        } else if (!have_res) {
            why = "could not read PryTlscapInit result: " + rerr;
        } else {
            why = "no capture hooks armed (target has no matching TLS library loaded"
                  ", mh_status=" + std::to_string(res.mh_status) + ")";
        }
        // Undo whatever was installed. Free memory only once the DLL confirms
        // it no longer writes into the ring.
        std::string serr;
        if (!ShutdownInTarget(pid, proc.get(), base, &serr)) {
            allocs.Keep();
            why += "; shutdown not confirmed (" + serr + "), target allocations kept";
        }
        return InstallFailed(why);
    }

    Hook h;
    h.hook_id = g_next_id++;
    if (h.hook_id == 0) h.hook_id = g_next_id++;
    h.pid = pid;
    h.pack_mask = pack_mask;
    h.cap_bytes = cap_bytes;
    h.header_size = header_size;
    h.stride = stride;
    h.capacity = kRingCapacity;
    h.ring_va = ring_va;
    h.ring_size = ring_size;
    h.cfg_va = cfg_va;
    g_hooks[h.hook_id] = h;
    allocs.Keep();

    InstallOut out;
    out.ok = true;
    out.hook_id = h.hook_id;
    out.hooks_armed = res.hooks_armed;
    return out;
}

bool Remove(uint32_t hook_id, std::string* err)
{
    std::lock_guard<std::mutex> lk(g_mu);
    PruneDeadLocked();
    auto it = g_hooks.find(hook_id);
    if (it == g_hooks.end()) {
        *err = "no such hook_id: " + std::to_string(hook_id);
        return false;
    }
    const Hook h = it->second;

    InjectHandle proc;
    if (!proc.Open(h.pid, err)) return false;

    uint64_t base = 0;
    bool found = false;
    if (!FindTlscapModule(h.pid, &base, &found, err)) return false;

    if (found) {
        std::string serr;
        if (!ShutdownInTarget(h.pid, proc.get(), base, &serr)) {
            *err = "shutdown not confirmed, ring kept: " + serr;
            return false;
        }
    }

    // No detour can run any more: release the ring and config block.
    std::string ignored;
    MemFree(h.pid, h.ring_va, &ignored);
    MemFree(h.pid, h.cfg_va, &ignored);
    g_hooks.erase(it);
    return true;
}

std::vector<HookRow> List(uint32_t pid)
{
    std::lock_guard<std::mutex> lk(g_mu);
    PruneDeadLocked();
    std::vector<HookRow> rows;
    for (const auto& kv : g_hooks) {
        const Hook& h = kv.second;
        if (pid && h.pid != pid) continue;
        HookRow r;
        r.hook_id = h.hook_id;
        r.pid = h.pid;
        r.pack_mask = h.pack_mask;
        r.cap_bytes = h.cap_bytes;
        r.captures = h.captures;
        r.active = true;
        rows.push_back(r);
    }
    return rows;
}

bool Poll(uint32_t hook_id, uint64_t since, uint32_t limit, PollOut* out, std::string* err)
{
    std::lock_guard<std::mutex> lk(g_mu);
    PruneDeadLocked();
    if (limit == 0) limit = kDefaultPollLimit;
    if (limit > kMaxPollLimit) limit = kMaxPollLimit;

    std::vector<Hook*> targets;
    if (hook_id) {
        auto it = g_hooks.find(hook_id);
        if (it == g_hooks.end()) {
            *err = "no such hook_id: " + std::to_string(hook_id);
            return false;
        }
        targets.push_back(&it->second);
    } else {
        for (auto& kv : g_hooks) targets.push_back(&kv.second);
    }

    out->records.clear();
    out->dropped = 0;
    out->last_seq = since;

    for (Hook* h : targets) {
        uint8_t hbuf[kRingHeaderBytes];
        if (!ReadAt(h->pid, h->ring_va, hbuf, sizeof(hbuf), err)) return false;

        RingHeaderView view;
        if (!parse_ring_header(hbuf, sizeof(hbuf), &view, err)) return false;
        if (view.header_size != h->header_size || view.record_stride != h->stride ||
            view.capacity != h->capacity) {
            *err = "ring header in target no longer matches the registry";
            return false;
        }

        const uint64_t count = ring_count(view);
        h->captures = count;
        out->dropped += view.dropped;

        uint64_t next = since;
        if (since < count) {
            const uint64_t n = std::min<uint64_t>(count - since, limit);
            std::vector<uint8_t> block((size_t)(n * h->stride));
            const uint64_t start = h->ring_va + h->header_size + since * h->stride;
            if (!ReadAt(h->pid, start, block.data(), block.size(), err)) return false;

            std::vector<DecodedRecord> recs;
            if (!decode_record_block(block.data(), block.size(), view, since, n, &recs,
                                     &next, err)) {
                return false;
            }
            for (auto& d : recs) {
                CaptureRow row;
                row.seq = d.seq;
                row.hook_id = h->hook_id;
                row.pid = h->pid;
                row.tid = d.tid;
                row.direction = d.direction;
                row.byte_len = d.byte_len;
                row.truncated = d.truncated();
                row.captured = std::move(d.captured);
                out->records.push_back(std::move(row));
            }
        }
        out->last_seq = std::max(out->last_seq, next);
    }
    return true;
}

}  // namespace um::tls
