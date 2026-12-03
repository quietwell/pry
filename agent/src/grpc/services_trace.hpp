// agent/src/grpc/services_trace.hpp — pry.Trace service (proc_trace M2b).
//
// Pure gRPC over trace::TraceSessionManager: no DriverMgr, no AgentConfig, so the
// in-process test target can link it. The agent registration lives in
// services_trace_register.cpp (RegisterTraceService).
//
// Include order: grpc headers first (the generated stubs must precede windows.h).

#pragma once

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_context.h>
#include <grpcpp/support/sync_stream.h>
#include "pry.grpc.pb.h"

#include "src/trace/trace_session_mgr.hpp"

#include <string>

namespace pry {

class TraceService final : public Trace::Service {
public:
    // token: bearer token checked per handler (empty = auth disabled, as in
    // comm/grpc_auth.hpp). The server-wide auth processor also covers every method.
    TraceService(trace::TraceSessionManager& mgr, std::string token);

    grpc::Status Start(grpc::ServerContext* ctx, const TraceStartRequest* req, TraceStartResponse* resp) override;
    grpc::Status Stop(grpc::ServerContext* ctx, const TraceStopRequest* req, TraceStopResponse* resp) override;
    grpc::Status Heartbeat(grpc::ServerContext* ctx, const TraceHeartbeatRequest* req,
                           TraceHeartbeatResponse* resp) override;
    grpc::Status Status(grpc::ServerContext* ctx, const TraceStatusRequest* req, TraceStatusResponse* resp) override;
    grpc::Status Query(grpc::ServerContext* ctx, const TraceQueryRequest* req, TraceQueryResponse* resp) override;
    grpc::Status Event(grpc::ServerContext* ctx, const TraceEventRequest* req, TraceEventResponse* resp) override;
    grpc::Status Summary(grpc::ServerContext* ctx, const TraceSummaryRequest* req, TraceSummaryResponse* resp) override;
    grpc::Status Tree(grpc::ServerContext* ctx, const TraceTreeRequest* req, TraceTreeResponse* resp) override;
    grpc::Status Timeline(grpc::ServerContext* ctx, const TraceTimelineRequest* req,
                          TraceTimelineResponse* resp) override;
    grpc::Status Find(grpc::ServerContext* ctx, const TraceFindRequest* req, TraceQueryResponse* resp) override;
    grpc::Status Payload(grpc::ServerContext* ctx, const TracePayloadRequest* req,
                         grpc::ServerWriter<TracePayloadChunk>* writer) override;
    grpc::Status FileReconstruct(grpc::ServerContext* ctx, const TraceFileReconstructRequest* req,
                                 TraceFileReconstructResponse* resp) override;
    grpc::Status ProfileSet(grpc::ServerContext* ctx, const TraceProfileSetRequest* req, OpStatus* resp) override;
    grpc::Status ProfileList(grpc::ServerContext* ctx, const TraceProfileListRequest* req,
                             TraceProfileListResponse* resp) override;
    grpc::Status ProfileDelete(grpc::ServerContext* ctx, const TraceProfileDeleteRequest* req,
                               OpStatus* resp) override;
    grpc::Status Purge(grpc::ServerContext* ctx, const TracePurgeRequest* req, TracePurgeResponse* resp) override;
    grpc::Status Export(grpc::ServerContext* ctx, const TraceExportRequest* req,
                        grpc::ServerWriter<TracePayloadChunk>* writer) override;

private:
    trace::TraceSessionManager& mgr_;
    std::string token_;
};

} // namespace pry
