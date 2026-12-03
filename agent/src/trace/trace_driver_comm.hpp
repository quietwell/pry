// agent/src/trace/trace_driver_comm.hpp — ITraceDriver over pry::Driver (M2b).
//
// Agent-only (needs comm/pry_comm.h). Not part of the gRPC-free trace library:
// the pry_trace_tests and pry_trace_service_tests targets never compile it.

#pragma once

#include "src/trace/trace_driver.hpp"

#include "pry_comm.h"

#include <cstdint>
#include <string>
#include <vector>

namespace pry {

// Raw reply bytes of the last Driver::TraceStats call made on the calling thread
// (defined in comm/pry_comm_trace.cpp). False when that call did not complete.
bool TraceLastStatsReply(std::vector<uint8_t>* out);

} // namespace pry

namespace pry::trace {

class CommTraceDriver final : public ITraceDriver {
public:
    explicit CommTraceDriver(pry::Driver& drv) : drv_(drv) {}

    uint32_t AbiVersion() override;
    bool Start(const PRY_TRACE_START_IN& in, PRY_TRACE_START_OUT* out, std::string* err) override;
    bool Stop(uint32_t session, uint32_t flags, PRY_TRACE_STOP_OUT* out, std::string* err) override;
    bool Heartbeat(uint32_t session, uint32_t lease_ms, PRY_TRACE_HEARTBEAT_OUT* out,
                   std::string* err) override;
    bool Read(uint32_t max_bytes, DriverReadBatch* out, std::string* err) override;
    bool Stats(uint32_t session, PRY_TRACE_STATS_OUT* out, std::string* err) override;
    bool StatsEx(uint32_t session, PRY_TRACE_STATS_OUT* out, TraceStatsTail* tail, std::string* err) override;
    bool NotifyProcVariant(uint32_t* variant, std::string* err) override;
    bool AddPid(uint32_t session, uint32_t pid, uint32_t flags, std::string* err) override;
    bool Tracked(uint32_t session, uint32_t max, std::vector<PRY_TRACE_TRACKED_ENTRY>* out,
                 std::string* err) override;
    bool ReadPayloads(uint32_t max_bytes, DriverPayloadBatch* out, std::string* err) override;
    bool ConfigPayload(uint32_t session, uint32_t capture_max, PRY_TRACE_PAYLOAD_CONFIG_OUT* out,
                       std::string* err) override;
    // M7 syscall tier (SYSCALL_* IOCTLs). Mapped onto comm/abi/trace.h in trace_driver_comm.cpp.
    bool SyscallArmLearn(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err) override;
    bool SyscallArmCommit(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err) override;
    bool SyscallDisarm(uint32_t session, SyscallDisarmReply* reply, std::string* err) override;
    bool SyscallStats(SyscallStatsReply* out, std::string* err) override;
    bool SyscallCounters(uint32_t session, std::vector<SyscallCounterRow>* out, std::string* err) override;
    bool SyscallConfig(const std::vector<SyscallSsnRule>& rules, std::string* err) override;
    bool SyscallSsnMap(SyscallSsnMapReply* out, std::string* err) override;

private:
    // Opens the device if needed; on failure *err carries "driver_absent: ...".
    bool Ensure(std::string* err);
    // Maps a failed comm call onto the error prefixes the manager classifies.
    void Fail(std::string* err, const char* what);

    pry::Driver& drv_;
    // Reused READ buffer. Only the session manager's drain pass calls Read(),
    // and that pass is serialised, so no locking is needed here.
    std::vector<uint8_t> read_buf_;
    std::vector<uint8_t> payload_buf_;   // PAYLOAD_READ buffer, same ownership rule
};

} // namespace pry::trace
