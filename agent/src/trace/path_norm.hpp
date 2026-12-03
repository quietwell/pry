// agent/src/trace/path_norm.hpp — NT path to DOS path normalisation for proc_trace (M2a).
//
// The driver reports NT names (\Device\HarddiskVolume3\Windows\x.exe). The store
// keeps whatever string the drainer hands it, so the drainer normalises first and
// rule globs such as C:\Users\* match. Pure core (NormalizeNtPathWith) takes an
// explicit device map so it is unit-testable off-target; the live wrappers build
// the map once from QueryDosDevice("A:".."Z:") and GetWindowsDirectory.
//
// Mappings handled: \Device\HarddiskVolumeN\... -> X:\..., \??\X:\... -> X:\...,
// \??\UNC\srv\share -> \\srv\share, \SystemRoot\... -> <windir>\...,
// \Device\Mup\srv\share and \Device\LanmanRedirector\... -> \\srv\share\...,
// \Device\NamedPipe\x -> \\.\pipe\x, \Registry\Machine\... -> HKLM\...,
// \Registry\User\... -> HKU\.... Anything else is returned unchanged.

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace pry::trace {

struct DeviceMapping {
    std::wstring nt_prefix;     // e.g. L"\\Device\\HarddiskVolume3"
    std::wstring dos_prefix;    // e.g. L"C:"
};

// Pure core. `system_root` is the DOS form of %SystemRoot%, e.g. L"C:\\Windows".
std::wstring NormalizeNtPathWith(std::wstring_view nt,
                                 const std::vector<DeviceMapping>& devices,
                                 std::wstring_view system_root);

// Live device map: QueryDosDeviceW for drive letters A: through Z:, built on first
// use and cached for the process lifetime. Subst drives ("\??\...") are skipped.
const std::vector<DeviceMapping>& LiveDeviceMap();

// GetWindowsDirectoryW, cached.
const std::wstring& LiveSystemRoot();

// Normalise with the live caches.
std::wstring NormalizeNtPath(std::wstring_view nt);
std::string NormalizeNtPathUtf8(std::string_view nt_utf8);

// UTF-8 <-> UTF-16 helpers (invalid input is replaced, never throws).
std::string Utf8FromWide(std::wstring_view wide);
std::wstring WideFromUtf8(std::string_view utf8);

}  // namespace pry::trace
