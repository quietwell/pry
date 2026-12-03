// agent/src/trace/trace_syscall_etw_win.cpp — proc_trace M7: the real system logger (Windows calls).
//
// Calls, all documented: StartTraceW with EVENT_TRACE_SYSTEM_LOGGER_MODE and the SYSCALL flag,
// TraceSetInformation(TracePmcCounterListInfo) for the PMC source, TraceSetInformation(
// TracePmcEventListInfo) naming the PERFINFO SysCallEnter event, ControlTraceW(STOP), QueryAllTracesW,
// TraceQueryInformation(TraceProfileSourceListInfo). Needs SeSystemProfilePrivilege (LocalSystem has it).
// Mirrors the spike controller (driver/src/spike/spike_ctl.c, CmdEtwStart); not exercised on the dev host.

#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include "src/trace/trace_syscall_etw.hpp"

#include <cstring>
#include <memory>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace pry::trace {

namespace {

// Session GUID of the agent's syscall logger (generated for M7; any stable GUID works).
const GUID kSyscallSessionGuid = {0x5b9e2c7a, 0x1d3f, 0x4a8b, {0x9c, 0x6e, 0x7f, 0x0a, 0x2b, 0x4d, 0x8e, 0x11}};
// PERFINFO classic provider: SysCallEnter is event type 51 under it.
const GUID kPerfInfoGuid = {0xce1dbfb4, 0x137e, 0x4da6, {0x87, 0xb0, 0x3f, 0x59, 0xaa, 0x10, 0x2c, 0xbc}};
constexpr size_t kNameChars = 256;

// One properties block with room for the logger name, as the ETW calls expect.
struct PropsBuf {
    std::vector<BYTE> mem;
    EVENT_TRACE_PROPERTIES* p = nullptr;

    PropsBuf()
    {
        const size_t bytes = sizeof(EVENT_TRACE_PROPERTIES) + kNameChars * sizeof(WCHAR);
        mem.assign(bytes, 0);
        p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(mem.data());
        p->Wnode.BufferSize = static_cast<ULONG>(bytes);
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        p->LogFileNameOffset = 0;
    }
    WCHAR* Name() { return reinterpret_cast<WCHAR*>(mem.data() + sizeof(EVENT_TRACE_PROPERTIES)); }
};

bool EnableSystemProfile()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, L"SeSystemProfilePrivilege", &tp.Privileges[0].Luid)) {
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

class WindowsEtwSystemLogger final : public IEtwSystemLogger {
public:
    StartResult Start(const std::wstring& name, uint32_t pmc_source, uint32_t event_type) override
    {
        StartResult r;
        EnableSystemProfile();
        PropsBuf props;
        props.p->Wnode.Guid = kSyscallSessionGuid;
        props.p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.p->Wnode.ClientContext = 1;                       // QPC clock
        props.p->LogFileMode = EVENT_TRACE_SYSTEM_LOGGER_MODE | EVENT_TRACE_BUFFERING_MODE;
        props.p->EnableFlags = EVENT_TRACE_FLAG_SYSTEMCALL;
        props.p->BufferSize = 64;
        props.p->MinimumBuffers = 16;
        props.p->MaximumBuffers = 64;
        if (name.size() >= kNameChars) {
            r.error = ERROR_INVALID_PARAMETER;
            return r;
        }
        std::memcpy(props.Name(), name.c_str(), (name.size() + 1) * sizeof(WCHAR));

        TRACEHANDLE handle = 0;
        r.error = StartTraceW(&handle, name.c_str(), props.p);
        if (r.error != ERROR_SUCCESS) {
            r.step = 1;
            return r;
        }
        r.step = 2;
        ULONG src = static_cast<ULONG>(pmc_source);
        r.error = TraceSetInformation(handle, TracePmcCounterListInfo, &src, sizeof(src));
        if (r.error != ERROR_SUCCESS) return r;
        r.step = 3;
        CLASSIC_EVENT_ID ev{};
        ev.EventGuid = kPerfInfoGuid;
        ev.Type = static_cast<UCHAR>(event_type);
        r.error = TraceSetInformation(handle, TracePmcEventListInfo, &ev, sizeof(ev));
        return r;
    }

    uint32_t Stop(const std::wstring& name) override
    {
        PropsBuf props;
        props.p->Wnode.Guid = kSyscallSessionGuid;
        props.p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.p->LogFileMode = EVENT_TRACE_SYSTEM_LOGGER_MODE;
        if (name.size() >= kNameChars) return ERROR_INVALID_PARAMETER;
        std::memcpy(props.Name(), name.c_str(), (name.size() + 1) * sizeof(WCHAR));
        const ULONG st = ControlTraceW(0, name.c_str(), props.p, EVENT_TRACE_CONTROL_STOP);
        // ERROR_WMI_INSTANCE_NOT_FOUND (4201): the logger was not running; that is the goal already.
        return (st == ERROR_SUCCESS || st == 4201u) ? 0u : static_cast<uint32_t>(st);
    }

    std::vector<std::wstring> RunningPryLoggers() override
    {
        constexpr ULONG kMax = 64;
        std::vector<PropsBuf> bufs(kMax);
        std::vector<EVENT_TRACE_PROPERTIES*> arr(kMax);
        for (ULONG i = 0; i < kMax; ++i) {
            bufs[i].p->Wnode.Guid = kSyscallSessionGuid;
            bufs[i].p->LogFileMode = EVENT_TRACE_SYSTEM_LOGGER_MODE;
            arr[i] = bufs[i].p;
        }
        ULONG count = 0;
        std::vector<std::wstring> out;
        if (QueryAllTracesW(arr.data(), kMax, &count) != ERROR_SUCCESS) return out;
        for (ULONG i = 0; i < count && i < kMax; ++i) {
            const WCHAR* n = reinterpret_cast<const WCHAR*>(reinterpret_cast<const BYTE*>(arr[i]) +
                                                             arr[i]->LoggerNameOffset);
            if (n && n[0] != L'\0') out.emplace_back(n);
        }
        return out;
    }

    bool PmcSourceListed(uint32_t source, std::string* err) override
    {
        // The list has no size query: grow the buffer until the call fits (up to 1 MiB). A failed query is an error,
        // not an absent source.
        std::vector<BYTE> buf(16384);
        ULONG ret = 0;
        for (;;) {
            const ULONG status = TraceQueryInformation(0, TraceProfileSourceListInfo, buf.data(),
                                                       static_cast<ULONG>(buf.size()), &ret);
            if (status == ERROR_SUCCESS) break;
            if (status == ERROR_INSUFFICIENT_BUFFER && buf.size() < (1u << 20)) {
                buf.resize(buf.size() * 2);
                continue;
            }
            if (err) *err = "TraceQueryInformation error " + std::to_string(status);
            return false;
        }
        const BYTE* p = buf.data();
        for (;;) {
            const auto* info = reinterpret_cast<const PROFILE_SOURCE_INFO*>(p);
            if (info->Source == source) return true;
            if (!info->NextEntryOffset) break;
            p += info->NextEntryOffset;
        }
        return false;
    }
};

}  // namespace

std::unique_ptr<IEtwSystemLogger> MakeWindowsEtwSystemLogger()
{
    return std::make_unique<WindowsEtwSystemLogger>();
}

}  // namespace pry::trace
