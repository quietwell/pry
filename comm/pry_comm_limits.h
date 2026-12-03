// comm/pry_comm_limits.h - output-buffer sizes of the trace and syscall IOCTLs that comm issues.
//
// Each output buffer must be at least the driver's minimum for its IOCTL. The driver's handlers answer a
// shorter buffer with STATUS_BUFFER_TOO_SMALL, which comm reports as a failed call, so a short buffer silently
// turns a working driver into a failing agent. The minimums are sizeof() of the reply structs in
// comm/abi/trace.h. The static_asserts that tie these buffers to those structs are in comm/pry_comm_trace.cpp,
// trace_driver_comm.cpp and agent/tests/trace_syscall_tests.cpp.
#pragma once

namespace pry {

// TRACE_STATS reply buffer. PRY_TRACE_STATS_OUT is 312 bytes (ABI 19); the rest is room for a later tail.
constexpr unsigned long kTraceStatsReplyBytes = 512;

} // namespace pry
