// umagent/src/services_input.cpp — the pry.Input service (Click / Type / Key /
// Scroll).
//
// Input only reaches a desktop from a process inside its session. Installed as
// a SYSTEM service the umagent sits in session 0, so each request then runs in
// a short-lived helper (this exe with --input-helper) that carries our SYSTEM
// token into the logged-on session, which also reaches elevated windows. Run
// interactively in the active session, the umagent injects itself. Both paths
// run the same code (input_inject.cpp).
//
// Trust gate: actuator trust is enforced on the ORCHESTRATOR side via
// _check_actuator_trust in orchestrator/src/pry/mcp/tools/_runtime/
// guard.py, driven by capability-registry entries marked
// gate='min_trust_actuator'. The umagent view has no local notion of
// machine trust (um::Config carries none), so the `force` flag on the
// request messages is accepted at this layer but checked upstream. The
// per-RPC bearer-token auth (CheckAuth) is the only line of defence
// present here.

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_context.h>
#include "pry.grpc.pb.h"
#include "grpc_auth.hpp"

#include <string>

#include "input_inject.hpp"
#include "services_input.hpp"
#include "um_services.hpp"

namespace um {

namespace {

std::string Run(input::Kind kind, const std::string& request, const input::Cancelled& cancelled)
{
    DWORD budgetMs = 0;
    if (std::string err = input::TimeBudget(kind, request, &budgetMs); !err.empty()) return err;

    const DWORD active = pry::session::ActiveSession();
    if (active == 0xFFFFFFFF) {
        return "input: nobody is logged on at the target; log on there, then retry";
    }
    DWORD own = 0;
    if (ProcessIdToSessionId(GetCurrentProcessId(), &own) && own != 0 && own == active) {
        return input::Perform(kind, request, cancelled);
    }

    pry::session::Token token;
    if (std::string err = pry::session::OpenToken(pry::session::Who::System, &token);
        !err.empty()) {
        return "input: " + err +
               "; run pry_umagent as a SYSTEM service or inside the logged-on session";
    }
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    return input::RunInHelper(token, self, L"--input-helper", kind, request, budgetMs, cancelled);
}

class UmInputSvc final : public pry::Input::Service {
public:
    explicit UmInputSvc(const Config& cfg) : cfg_(cfg) {}

    grpc::Status Click(grpc::ServerContext* ctx, const pry::InputClickRequest* req,
                       pry::InputResponse* resp) override {
        return Serve(ctx, input::Kind::Click, *req, resp);
    }
    grpc::Status Type(grpc::ServerContext* ctx, const pry::InputTypeRequest* req,
                      pry::InputResponse* resp) override {
        return Serve(ctx, input::Kind::Type, *req, resp);
    }
    grpc::Status Key(grpc::ServerContext* ctx, const pry::InputKeyRequest* req,
                     pry::InputResponse* resp) override {
        return Serve(ctx, input::Kind::Key, *req, resp);
    }
    grpc::Status Scroll(grpc::ServerContext* ctx, const pry::InputScrollRequest* req,
                        pry::InputResponse* resp) override {
        return Serve(ctx, input::Kind::Scroll, *req, resp);
    }

private:
    grpc::Status Serve(grpc::ServerContext* ctx, input::Kind kind,
                       const google::protobuf::Message& req, pry::InputResponse* resp) {
        // One shared constant-time implementation (comm/grpc_auth.hpp). The
        // server-wide auth processor is authoritative; this is defence in depth.
        auto auth = pry::auth::CheckAuth(ctx, cfg_.token);
        if (!auth.ok()) return auth;
        FillStatus(resp, Run(kind, req.SerializeAsString(), [ctx] { return ctx->IsCancelled(); }));
        return grpc::Status::OK;
    }

    const Config& cfg_;
};

}  // namespace

void RegisterInputService(grpc::ServerBuilder& builder, const Config& cfg) {
    static UmInputSvc svc(cfg);
    builder.RegisterService(&svc);
}

}  // namespace um
