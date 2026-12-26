cmake_minimum_required(VERSION 3.24)
project(pry_agent CXX)

find_package(Protobuf CONFIG REQUIRED)
find_package(gRPC CONFIG REQUIRED)
# proc_trace M2a store: SQLite from the repo's vcpkg triplet
# (vcpkg install sqlite3:x64-windows-static-release).
find_package(unofficial-sqlite3 CONFIG REQUIRED)

# proc_trace M2a: gRPC-free trace store + query engine (agent/src/trace/).
# Compiled into pry_agent and into the pry_trace_tests executable below.
set(PRY_TRACE_SOURCES
    src/trace/trace_ops.cpp
    src/trace/trace_match.cpp
    src/trace/path_norm.cpp
    src/trace/trace_profile.cpp
    src/trace/trace_store.cpp
    src/trace/trace_query.cpp
    src/trace/trace_decode.cpp
    src/trace/trace_store_payload.cpp
    # proc_trace M7 — syscall tier: names, presets and decode plans (pure), SSN map from PE stubs (pure).
    src/trace/trace_syscall.cpp
    src/trace/trace_syscall_ssnmap.cpp)

# proc_trace M2c — class decoders. One file per driver class under src/trace/dec/, each
# self-registering with PRY_TRACE_REGISTER_DECODER. The glob re-runs at configure time
# (CONFIGURE_DEPENDS), so a new decoder file needs no CMake edit. The files are compiled
# straight into each executable (no static library), so their registrars are always linked;
# pry_trace_decode_tests checks that every decoder file is linked.
file(GLOB PRY_TRACE_DECODER_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/trace/dec/*.cpp)
list(APPEND PRY_TRACE_SOURCES ${PRY_TRACE_DECODER_SOURCES})

# proc_trace M2b — session manager, driver seam, record decoder and enrichment.
# Needs the comm/ ABI headers (pry_abi.h) and BCrypt, so it is kept out of
# PRY_TRACE_SOURCES; the agent and pry_trace_service_tests compile it.
set(PRY_TRACE_SVC_SOURCES
    src/trace/trace_records.cpp
    src/trace/trace_enrich.cpp
    src/trace/trace_session_mgr.cpp
    # proc_trace M7 — ETW trigger (system logger seam and the Windows calls), the syscall source manager.
    src/trace/trace_syscall_etw.cpp
    src/trace/trace_syscall_etw_win.cpp
    src/trace/trace_syscall_source.cpp)

set(PRY_AGENT_SOURCES
    src/main.cpp
    src/breadcrumb.cpp
    src/config.cpp
    src/driver_mgr.cpp
    src/driver_svc.cpp
    src/exec.cpp
    src/files.cpp
    src/listen_watch.cpp
    src/log_ring.cpp
    src/phone_home.cpp
    src/srv_log.cpp
    src/watch.cpp
    src/exec/detached.cpp
    src/exec/call_user.cpp
    src/dbg/dbg_engine.cpp
    src/dbg/dbg_process.cpp
    src/dbg/dbg_state.cpp
    src/dbg/dbg_mem.cpp
    src/dbg/dbg_bp.cpp
    src/dbg/dbg_exec.cpp
    src/dbg/debug_lease.cpp
    src/dump/dumper.cpp
    src/host/host_info.cpp
    src/host/net_pin.cpp
    src/host/capture_dxgi.cpp
    src/host/capture_wgc.cpp
    src/host/window_enum.cpp
    src/host/screen_dispatch.cpp
    src/host/screen_worker.cpp
    src/pe/pe_reader.cpp
    src/pe/iat_hook.cpp
    src/pe/heap_walker.cpp
    src/service/service_main.cpp
    src/grpc/services.cpp
    src/grpc/services_common.cpp
    src/grpc/services_agent.cpp
    src/grpc/services_memory.cpp
    src/grpc/services_debug.cpp
    src/grpc/services_bp.cpp
    src/grpc/services2.cpp
    src/grpc/services_files.cpp
    src/grpc/services_exec.cpp
    src/grpc/services_registry.cpp
    src/grpc/services_watchdog.cpp
    src/grpc/services_device.cpp
    src/grpc/services_events.cpp
    src/grpc/services_cpu.cpp
    src/grpc/services_selfprot.cpp
    # v16 (Memory scanner wave 1) — on-target typed scanner (ScanService).
    # One TU; registered by main.cpp. Compiles but stays dormant until
    # services_agent.cpp sets scan_service_version to 1 (opt-in after
    # build + e2e verification — plan §2.4).
    src/scan/scan_service.cpp
    # v17 (Memory scanner wave 2) — on-target pointer map snapshot,
    # reverse pointer scan, map-vs-map diff. Shares disk_spill.hpp
    # with scan_service.cpp. Compiles but stays dormant until
    # services_agent.cpp sets pointer_map_version to 1 (plan §2.3,
    # §4 Phase L).
    src/scan/pointer_map_service.cpp
    # v17 (Memory scanner wave 2) — per-slot dissect service. Shares
    # ModuleInfo with pointer_map_service.cpp. Same opt-in gating.
    src/scan/dissect_service.cpp
    # ---- Phase R0 SI adoption landing spots ----
    # Empty stubs populated by System Informer adoption Wave 1 PRs. See
    # an internal plan §4 (Phase R0) and
    # Keeping these in CMake today means feature PRs are one-file edits
    # inside the right directory, not CMake triage.
    # Feature 1 — image coherency scoring (shared with umagent)
    src/host/img_coherency.cpp
    src/grpc/services_coherency.cpp
    # Feature 2 — hidden-process detection (shared with umagent)
    src/host/hidden_proc.cpp
    src/host/csrss_scan.cpp
    src/grpc/services_hidden.cpp
    # Feature 6 — signer / Authenticode column (shared with umagent).
    # SI README numbers this feature #8; the slice doc file-numbers it 6.
    # services_sig.cpp registers pry.Signatures on the agent view and
    # links against wintrust.lib + crypt32.lib (see link line below).
    src/host/sig_verify.cpp
    src/host/sig_cache.cpp
    src/grpc/services_sig.cpp
    # Feature 7 — user-space stack walker (shared with umagent)
    src/host/user_stackwalk.cpp
    # Feature 8 — ETW consumer + RPC surface
    src/etw/etw_session.cpp
    src/etw/etw_consumer.cpp
    src/etw/etw_registry.cpp
    src/grpc/services_etw.cpp
    # Feature 9 — process-snapshot minidump + RPC surface
    src/dump/process_dump.cpp
    src/grpc/services_dump.cpp
    # SI Wave 1 features #6 + #9 — handle ops + kernel-stack walk.
    # Both are driver-backed; the TUs are thin façades over
    # Driver::HandleDup / HandleCloseRemote / HandleCompare / StackWalk.
    src/grpc/services_handles.cpp
    src/grpc/services_stackwalk.cpp
    # service skeletons (all RPCs UNIMPLEMENTED).
    # Slice branches (P2 identity-policy, P4 process-internals) fill
    # the handlers in-place.
    src/grpc/services_token.cpp
    src/grpc/services_mitigations.cpp
    src/grpc/services_thread_inspect.cpp
    # shared GetProcessMitigationPolicy
    # readout. Vendored into umagent via its CMakeLists.
    src/host/mitigations.cpp
    # token / privilege / SID view +
    # mutator primitives. Shared with umagent (same vendor pattern as
    # sig_verify + hidden_proc).
    src/host/token_view.cpp
    src/host/token_mutate.cpp
    src/host/token_lsa.cpp
    # target_manage.reboot — reliable InitiateShutdownW wrapper.
    src/host/system_power.cpp
    # proc_trace M2a — target-side store and query engine (no gRPC here).
    ${PRY_TRACE_SOURCES}
    # proc_trace M2b — session manager, the real driver seam and the Trace service.
    ${PRY_TRACE_SVC_SOURCES}
    src/trace/trace_driver_comm.cpp
    src/grpc/services_trace.cpp
    src/grpc/services_trace_register.cpp)

add_executable(pry_agent ${PRY_AGENT_SOURCES})
add_dependencies(pry_agent pry_proto_gen pry_build_version)
target_include_directories(pry_agent PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${PRY_PROTO_GEN_DIR}
    ${CMAKE_BINARY_DIR}/generated
    ${CMAKE_SOURCE_DIR}/comm
    # plain /I, not /external:I: external treatment of the vcpkg grpcpp
    # headers broke codegen visibility on this toolchain
    "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/include")
target_compile_definitions(pry_agent PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
# /Z7 instead of /Zi: parallel TUs sharing one .pdb deadlock on exFAT volumes
# /bigobj (v16 Memory scanner wave 1): the ScanService addition pushed
# pry.grpc.pb.cc past MSVC's 65k-section default (error C1128).
target_compile_options(pry_agent PRIVATE /Z7 /bigobj)
target_link_libraries(pry_agent PRIVATE
    pry_comm
    pry_proto
    gRPC::grpc++
    protobuf::libprotobuf
    ole32
    advapi32
    shell32
    userenv
    ntdll
    # net_pin adapter APIs + listener self-test
    iphlpapi
    ws2_32
    # T1.1d phone-home: outbound POST to the orchestrator dashboard.
    # Ships with the Windows SDK — no vcpkg dependency.
    winhttp
    # v15 screen capture / window telemetry
    user32
    gdi32
    psapi
    d3d11
    dxgi
    dwmapi
    wtsapi32
    windowscodecs
    windowsapp
    # SI Wave 1 feature #8: signer / Authenticode column —
    # WinVerifyTrust + WTHelper* live in wintrust.lib; CertGetNameStringW
    # + CryptCATAdmin* live in crypt32.lib. Both ship with the Windows
    # SDK — no vcpkg dependency.
    wintrust
    crypt32
    # SI Wave 1 feature #14: process-snapshot minidump —
    # MiniDumpWriteDump from dbghelp.lib and the SHA256 BCryptHash*
    # digest from bcrypt.lib. PssCaptureSnapshot/PssFreeSnapshot live
    # in kernel32 (already linked by default).
    dbghelp
    bcrypt
    # SI Wave 1 feature #10: private kernel ETW session —
    # TdhGetEventInformation / TdhGetProperty live in tdh.lib; the
    # StartTrace / EnableTraceEx2 / ProcessTrace surface is in
    # advapi32 (already linked above). tdh.lib ships with the Windows
    # SDK — no vcpkg dependency.
    tdh
    # proc_trace M2a: SQLite store (vcpkg sqlite3:x64-windows-static-release)
    unofficial::sqlite3::sqlite3)

# ---- C++ unit tests (no framework; registered with ctest) ----------------
# Host-only: real in-process gRPC server on 127.0.0.1 for the auth
# processor, plus pure helpers from comm/ and agent/src/. Never touches the
# driver. src/exec.cpp is linked for the fix14 timeout-kill test (it spawns
# a real child — no driver involved); src/driver_svc.cpp for the unload
# tests, src/driver_mgr.cpp for the mapper `symbols`-directory convention
# (MapperSymbolPathArgs). Run:
# ctest --test-dir build -C Release --output-on-failure
add_executable(pry_unit_tests tests/unit_tests.cpp src/exec.cpp src/driver_svc.cpp
    src/driver_mgr.cpp src/exec/detached.cpp src/exec/call_user.cpp
    src/grpc/services_exec.cpp src/log_ring.cpp src/files.cpp src/pe/heap_walker.cpp
    src/pe/pe_reader.cpp
    src/host/screen_dispatch.cpp src/host/screen_worker.cpp src/host/window_enum.cpp
    src/host/capture_wgc.cpp src/host/capture_dxgi.cpp)
add_dependencies(pry_unit_tests pry_proto_gen pry_build_version)
target_include_directories(pry_unit_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${PRY_PROTO_GEN_DIR}
    ${CMAKE_BINARY_DIR}/generated
    ${CMAKE_SOURCE_DIR}/comm
    "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/include")
target_compile_definitions(pry_unit_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_unit_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_unit_tests PRIVATE pry_comm pry_proto gRPC::grpc++ protobuf::libprotobuf ws2_32 shell32
    shlwapi user32 advapi32 userenv wtsapi32
    gdi32 ole32 psapi dwmapi d3d11 dxgi windowscodecs windowsapp)
add_test(NAME pry_unit_tests COMMAND pry_unit_tests)
set_tests_properties(pry_unit_tests PROPERTIES TIMEOUT 120)

# ---- typed value scan tests (fake paged reader, no driver) ----------------
# Drives the real RunFirstScan / RunRefine loops and the ScanService RPC
# handlers over simulated holes, short reads and result caps.
add_executable(pry_scan_tests tests/scan_service_tests.cpp src/scan/scan_service.cpp)
add_dependencies(pry_scan_tests pry_proto_gen pry_build_version)
target_include_directories(pry_scan_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${PRY_PROTO_GEN_DIR}
    ${CMAKE_BINARY_DIR}/generated
    ${CMAKE_SOURCE_DIR}/comm
    "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/include")
target_compile_definitions(pry_scan_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_scan_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_scan_tests PRIVATE pry_comm pry_proto gRPC::grpc++ protobuf::libprotobuf ws2_32 shell32)
add_test(NAME pry_scan_tests COMMAND pry_scan_tests)
set_tests_properties(pry_scan_tests PROPERTIES TIMEOUT 120)

# ---- ETW event ring tests (no session, no driver) -------------------------
add_executable(pry_etw_ring_tests tests/etw_ring_tests.cpp src/etw/etw_consumer.cpp
    src/etw/etw_session.cpp src/etw/etw_registry.cpp)
target_include_directories(pry_etw_ring_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(pry_etw_ring_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_etw_ring_tests PRIVATE /Z7)
target_link_libraries(pry_etw_ring_tests PRIVATE tdh advapi32 ole32 ws2_32)
add_test(NAME pry_etw_ring_tests COMMAND pry_etw_ring_tests)
set_tests_properties(pry_etw_ring_tests PROPERTIES TIMEOUT 120)

# ---- proc_trace M2a store/query tests (gRPC-free, no driver) --------------
# Default run is fast. The 5M-event performance run is opt-in: pry_trace_tests --perf
add_executable(pry_trace_tests tests/trace_store_tests.cpp ${PRY_TRACE_SOURCES})
target_include_directories(pry_trace_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/comm)
target_compile_definitions(pry_trace_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS
    PRY_TRACE_ABI_HEADER="${CMAKE_SOURCE_DIR}/comm/abi/trace.h"
    PRY_TRACE_OPS_HEADER="${CMAKE_CURRENT_SOURCE_DIR}/src/trace/trace_ops.hpp")
target_compile_options(pry_trace_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_trace_tests PRIVATE unofficial::sqlite3::sqlite3 advapi32)
add_test(NAME pry_trace_tests COMMAND pry_trace_tests)
set_tests_properties(pry_trace_tests PROPERTIES TIMEOUT 300)

# ---- proc_trace M2b session manager + Trace service tests (no driver) ----------
# FakeTraceDriver serves scripted records built from comm/abi/trace.h. The
# in-process gRPC test serves the real TraceService on 127.0.0.1 and calls it with
# a generated stub. Never loads a driver and never touches a lab machine.
add_executable(pry_trace_service_tests tests/trace_service_tests.cpp
    ${PRY_TRACE_SOURCES} ${PRY_TRACE_SVC_SOURCES} src/grpc/services_trace.cpp)
add_dependencies(pry_trace_service_tests pry_proto_gen)
target_include_directories(pry_trace_service_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${PRY_PROTO_GEN_DIR}
    ${CMAKE_BINARY_DIR}/generated
    ${CMAKE_SOURCE_DIR}/comm
    "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/include")
target_compile_definitions(pry_trace_service_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_trace_service_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_trace_service_tests PRIVATE pry_proto gRPC::grpc++ protobuf::libprotobuf
    unofficial::sqlite3::sqlite3 advapi32 bcrypt shell32 ws2_32)
add_test(NAME pry_trace_service_tests COMMAND pry_trace_service_tests)
set_tests_properties(pry_trace_service_tests PROPERTIES TIMEOUT 300)

# ---- proc_trace M2c class-decoder registry, fallback, fuzz and linkage (no driver) ----
# PRY_TRACE_DEC_DIR lets the linkage test scan the decoder sources.
add_executable(pry_trace_decode_tests tests/trace_decode_tests.cpp
    ${PRY_TRACE_SOURCES} ${PRY_TRACE_SVC_SOURCES})
target_include_directories(pry_trace_decode_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/comm)
target_compile_definitions(pry_trace_decode_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS
    PRY_TRACE_DEC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/src/trace/dec")
target_compile_options(pry_trace_decode_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_trace_decode_tests PRIVATE unofficial::sqlite3::sqlite3 advapi32 bcrypt shell32 ws2_32)
add_test(NAME pry_trace_decode_tests COMMAND pry_trace_decode_tests)
set_tests_properties(pry_trace_decode_tests PROPERTIES TIMEOUT 300)

# ---- proc_trace M5 FILE decoder, payload blobs, reconstruction, capture linkage (no driver) ----
add_executable(pry_trace_file_tests tests/trace_file_tests.cpp ${PRY_TRACE_SOURCES} ${PRY_TRACE_SVC_SOURCES})
target_include_directories(pry_trace_file_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/comm)
target_compile_definitions(pry_trace_file_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_trace_file_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_trace_file_tests PRIVATE unofficial::sqlite3::sqlite3 advapi32 bcrypt shell32 ws2_32)
add_test(NAME pry_trace_file_tests COMMAND pry_trace_file_tests)
set_tests_properties(pry_trace_file_tests PROPERTIES TIMEOUT 300)

# ---- proc_trace M6 HANDLE / OBJECT decoders and access-mask table (no driver) ----
# dec_handle.cpp is part of PRY_TRACE_SOURCES (decoder glob above), so this target links it.
add_executable(pry_trace_handle_tests tests/trace_handle_tests.cpp ${PRY_TRACE_SOURCES} ${PRY_TRACE_SVC_SOURCES})
target_include_directories(pry_trace_handle_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/comm)
target_compile_definitions(pry_trace_handle_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_trace_handle_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_trace_handle_tests PRIVATE unofficial::sqlite3::sqlite3 advapi32 bcrypt shell32 ws2_32)
add_test(NAME pry_trace_handle_tests COMMAND pry_trace_handle_tests)
set_tests_properties(pry_trace_handle_tests PROPERTIES TIMEOUT 300)

# ---- proc_trace M4 REG class decoder and op names (no driver) ----
add_executable(pry_trace_reg_tests tests/trace_reg_tests.cpp
    ${PRY_TRACE_SOURCES} ${PRY_TRACE_SVC_SOURCES})
target_include_directories(pry_trace_reg_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/comm)
target_compile_definitions(pry_trace_reg_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_trace_reg_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_trace_reg_tests PRIVATE unofficial::sqlite3::sqlite3 advapi32 bcrypt shell32 ws2_32)
add_test(NAME pry_trace_reg_tests COMMAND pry_trace_reg_tests)
set_tests_properties(pry_trace_reg_tests PROPERTIES TIMEOUT 300)

# ---- proc_trace M7 syscall tier: policy, SSN map, ETW trigger, source manager, decoder, session (no driver, no ETW) ----
# FakeTraceDriver and FakeEtwSystemLogger stand in for the driver and the system logger; ntdll and win32u are
# synthetic PE images built by the test.
add_executable(pry_trace_syscall_tests tests/trace_syscall_tests.cpp
    ${PRY_TRACE_SOURCES} ${PRY_TRACE_SVC_SOURCES})
target_include_directories(pry_trace_syscall_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/comm)
target_compile_definitions(pry_trace_syscall_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(pry_trace_syscall_tests PRIVATE /Z7 /bigobj)
target_link_libraries(pry_trace_syscall_tests PRIVATE unofficial::sqlite3::sqlite3 advapi32 bcrypt shell32 ws2_32)
add_test(NAME pry_trace_syscall_tests COMMAND pry_trace_syscall_tests)
set_tests_properties(pry_trace_syscall_tests PROPERTIES TIMEOUT 300)

# ---- debug lease (real DbgEng session on a child process) and umagent desktop input (no injection) ----
add_executable(pry_lease_tests tests/debug_lease_tests.cpp src/dbg/debug_lease.cpp src/dbg/dbg_engine.cpp
    src/dbg/dbg_process.cpp src/dbg/dbg_state.cpp src/dbg/dbg_mem.cpp src/dbg/dbg_bp.cpp src/dbg/dbg_exec.cpp)
add_executable(pry_input_tests tests/input_tests.cpp ../umagent/src/input_inject.cpp)
add_dependencies(pry_lease_tests pry_build_version)
add_dependencies(pry_input_tests pry_proto_gen)
target_include_directories(pry_lease_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/generated)
target_include_directories(pry_input_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../umagent ${PRY_PROTO_GEN_DIR}
    ${CMAKE_SOURCE_DIR}/comm)
foreach(t pry_lease_tests pry_input_tests)
    target_compile_definitions(${t} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
    target_compile_options(${t} PRIVATE /Z7 /bigobj)
    add_test(NAME ${t} COMMAND ${t})
    set_tests_properties(${t} PROPERTIES TIMEOUT 300)
endforeach()
target_link_libraries(pry_lease_tests PRIVATE ole32 advapi32)
target_link_libraries(pry_input_tests PRIVATE pry_proto protobuf::libprotobuf user32 advapi32 userenv wtsapi32)
