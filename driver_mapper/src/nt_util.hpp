#pragma once

// User-mode NT probes used by driver_mapper before any kernel primitive
// exists: HVCI state (mapping is impossible under VBS-enforced code
// integrity) and the loaded-kernel-module list (module bases for import
// resolution). Plain NtQuerySystemInformation - no driver involved.

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace prymap {

struct KernelModule {
    uint64_t base = 0;
    uint64_t size = 0;
    std::string name; // file name only, lowercased ("ntoskrnl.exe")
};

// True when HVCI/KMCI is enforcing (CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED).
// On probe failure *err is set and the answer is false only when err is
// untouched... callers must treat "err non-empty" as "cannot tell".
bool HvciEnabled(bool* enabled, std::string* err);

// SystemModuleInformation. Returns the full list (entry 0 is ntoskrnl on
// every observed build, but callers should match by name).
bool ListKernelModules(std::vector<KernelModule>* out, std::string* err);

// Case-insensitive name lookup over ListKernelModules.
bool FindKernelModule(const char* name, KernelModule* out, std::string* err);

// True when the Pry control device answers an open (driver already loaded,
// service or mapped). Pure existence probe - no IOCTL is issued.
bool PryDriverPresent();

} // namespace prymap
