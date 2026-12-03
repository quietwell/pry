#pragma once

// Target-machine fingerprint collector — identity, OS release, security
// posture, hardware. Pure struct output; the gRPC handler in
// grpc/services.cpp copies these fields onto the wire message. This file
// deliberately does NOT include the generated proto headers so it can be
// compiled without dragging grpcpp into every Windows header order.

#include <cstdint>
#include <string>
#include <vector>

namespace pry::host {

struct SecurityProductRow {
    std::string name;
    std::string state;    // "on" | "off" | "expired" | "snoozed" | "unknown"
    std::string version;
    std::string kind;     // "av" | "firewall" | "antispyware"
};

// A tri-state confidence tag on each posture bit, so the orchestrator can
// keep its `{value, confidence, note}` envelope honest.
struct SecurityFlag {
    bool value = false;
    // "driver"  — verified by the loaded pry driver (highest trust)
    // "registry" — usermode registry read (trustworthy but tamperable)
    // "api"     — usermode API call (NtQuerySystemInformation, firmware var, ...)
    // "unknown" — probe failed; value is a default and must not be trusted
    std::string source = "unknown";
};

struct HostInfo {
    // Identity
    std::string computer_name;      // NetBIOS
    std::string dns_hostname;       // fully qualified DNS
    std::string domain;
    std::string logged_on_user;     // active console session user
    std::string agent_run_as;       // whoever the agent process is running as
    bool is_elevated = false;

    // OS
    std::string product_name;       // "Windows 11 Pro"
    std::string edition_id;         // "Professional"
    std::string display_version;    // "25H2"
    std::string release_id;         // "2609"
    uint32_t build_major = 0;
    uint32_t build_ubr = 0;
    std::string full_build_string;  // "26200.9186"
    std::string install_date;       // ISO8601
    std::string boot_time;          // ISO8601
    std::string timezone;
    std::string arch;               // "x64" | "arm64" | "wow64"

    // Security posture
    SecurityFlag testsigning;
    SecurityFlag hvci;
    SecurityFlag secureboot;
    SecurityFlag kernel_debugger;
    SecurityFlag vbs_enabled;
    // VBS/HVCI *running* state (pry-mcp-fixes #10b) — WMI
    // Win32_DeviceGuard, source "wmi" on success. The registry-backed
    // vbs_enabled/hvci flags above are "configured" only.
    SecurityFlag vbs_running;
    SecurityFlag hvci_running;
    SecurityFlag credential_guard;
    SecurityFlag driver_blocklist_on;
    SecurityFlag lsa_protected;
    bool smep = false;
    bool smap = false;
    bool cet_shstk = false;
    std::string patchguard_state;   // "expected" | "kd_disables_pg" | "unknown"
    // Kernel VA Shadow (Meltdown mitigation) — from
    // NtQuerySystemInformation(SystemKernelVaShadowInformation=196) bit 0.
    SecurityFlag kva_shadow;

    // Hardware
    std::string cpu_brand;
    uint32_t cpu_cores = 0;
    uint32_t cpu_logical = 0;
    uint64_t phys_mem_bytes = 0;
    std::string hypervisor_vendor;
    bool is_vm = false;
    // Refined classification (pry-mcp-fixes #10b) — "vm" | "bare_metal" |
    // "bare_metal_hyperv_root" | "unknown", see ClassifyVirtualization.
    // is_vm above is kept for older consumers and is true only for "vm",
    // so a Hyper-V HOST (which sees its own root hypervisor) is no longer
    // tagged as a VM.
    std::string virtualization;
    // SMBIOS identity (HKLM\HARDWARE\DESCRIPTION\System\BIOS).
    std::string system_manufacturer;   // SystemManufacturer
    std::string system_model;          // SystemProductName

    // Uptime
    uint64_t pc_uptime_ms = 0;       // GetTickCount64 at collection time
    uint64_t agent_uptime_ms = 0;    // current process lifetime
    uint64_t service_uptime_ms = 0;  // SCM service lifetime (0 if not queryable)

    // Security products
    std::vector<SecurityProductRow> security_products;

    // Diagnostics — one entry per probe that couldn't answer, human-readable.
    std::vector<std::string> probe_errors;

    // network identity. One row per IPv4 unicast address
    // learned via GetAdaptersAddresses — the orchestrator uses this both
    // for the registry observed_endpoints self-heal and for the Phase 2.4
    // rediscover MAC-filter path.
    struct AdapterRow {
        std::string adapter;
        std::string address;
        uint32_t prefix_len = 0;
        std::string origin;   // "dhcp" | "static" | "unknown"
        std::string gateway;
        std::string mac;
        bool up = false;
    };
    std::vector<AdapterRow> ipv4;
};

// Pure virtualization classifier (pry-mcp-fixes #10b) — no OS calls, so
// agent/tests/unit_tests.cpp pins the behavior directly.
//   hypervisor_vendor        — CPUID leaf 0x40000000 vendor string; "" when
//                              CPUID.1:ECX bit 31 (hypervisor present) is
//                              clear or the leaf is absent.
//   hyperv_create_partitions — CPUID leaf 0x40000003 EBX bit 0
//                              (CreatePartitions). Set on the Hyper-V ROOT
//                              partition (it may create child partitions),
//                              clear in a Hyper-V guest.
//   smbios_manufacturer      — HKLM\HARDWARE\DESCRIPTION\System\BIOS
//                              SystemManufacturer
//   smbios_product           — the same key's SystemProductName
// Returns "vm" | "bare_metal" | "bare_metal_hyperv_root" | "unknown".
inline std::string ClassifyVirtualization(const std::string& hypervisor_vendor,
                                          bool hyperv_create_partitions,
                                          const std::string& smbios_manufacturer,
                                          const std::string& smbios_product)
{
    // The Hyper-V root partition also sees "Microsoft Hv"; the
    // CreatePartitions right is what tells the host apart from a guest.
    if (hypervisor_vendor == "Microsoft Hv") {
        return hyperv_create_partitions ? "bare_metal_hyperv_root" : "vm";
    }
    if (!hypervisor_vendor.empty()) {
        // Any other advertised hypervisor vendor means we are somebody's
        // guest (VMwareVMware, KVMKVMKVM, VBoxVBoxVBox, ...).
        return "vm";
    }
    // No CPUID hypervisor. SMBIOS strings are the fallback — some
    // hypervisors hide the CPUID bit but not the firmware identity.
    auto lower = [](const std::string& s) {
        std::string out = s;
        for (char& c : out) {
            if (c >= 'A' && c <= 'Z') {
                c = (char)(c - 'A' + 'a');
            }
        }
        return out;
    };
    const std::string man = lower(smbios_manufacturer);
    const std::string prod = lower(smbios_product);
    auto has = [](const std::string& hay, const char* needle) {
        return hay.find(needle) != std::string::npos;
    };
    const bool vm_string =
        has(man, "vmware") || has(prod, "vmware") ||
        has(man, "qemu") || has(prod, "qemu") ||
        has(man, "virtualbox") || has(prod, "virtualbox") ||
        (has(man, "microsoft corporation") && has(prod, "virtual machine")) ||
        has(man, "xen") || has(prod, "xen") ||
        has(man, "kvm") || has(prod, "kvm") ||
        has(man, "parallels") || has(prod, "parallels");
    if (vm_string) {
        return "vm";
    }
    if (!man.empty() || !prod.empty()) {
        // Firmware identity present and physical-looking.
        return "bare_metal";
    }
    return "unknown";
}

// Populate `out` with everything the collector can answer without the
// driver's help. Never throws; every failure lands in probe_errors instead.
// `driver_flags` and `driver_ok` come from DriverMgr::Query() — when
// `driver_ok` is true, the driver-verified bits are trusted over the
// usermode reads for testsigning / hvci / secureboot / kernel-debugger.
// `agent_uptime_ms` is the current agent-process lifetime (services.cpp
// already tracks this via AgentUptimeMs()); the collector fills PC
// uptime itself and best-effort queries SCM for the service lifetime.
void Collect(bool include_security_products, bool include_hardware,
             uint32_t driver_flags, bool driver_ok,
             uint64_t agent_uptime_ms, HostInfo& out);

// Split-TU probe API. Each Probe* function fills a subset of HostInfo
// fields — see the individual host_os.cpp / host_security.cpp /
// host_kernel.cpp translation units for behavior. All are best-effort;
// any failure lands in HostInfo::probe_errors.
namespace detail {

// host_os.cpp — OS/build/version collection
void ProbeOsRelease(HostInfo& out);

// host_security.cpp — usermode security-posture probes
void ProbeSecureBoot(HostInfo& out);
void ProbeVbsAndCredGuard(HostInfo& out);
void ProbeDriverBlocklist(HostInfo& out);
void ProbeLsaProtected(HostInfo& out);
void ProbeCpuFeatures(HostInfo& out);
void ProbeSecurityProducts(HostInfo& out);

// host_kernel.cpp — kernel-structure probes via NtQuerySystemInformation
void ProbeCodeIntegrity(HostInfo& out, uint32_t driver_flags, bool driver_ok);
void ProbeKernelDebugger(HostInfo& out);
void ProbeKvaShadow(HostInfo& out);
void ProbePatchGuard(HostInfo& out);

} // namespace detail

// adapter probe exposed at namespace scope so the
// Status handler can call it without the full Collect() cost (which pulls
// SCM, registry, NtQSI, ...).
void ProbeAdapters(HostInfo& out);

} // namespace pry::host
