// umagent/src/services_tls.cpp — TlsInspect gRPC service (umagent-only).
//
// Install / Remove / List / Poll over the in-process TLS plaintext capture
// implemented in tls_inject.cpp (pry_tlscap.dll, MinHook). Observe-only:
// mode must be TLS_HOOK_OBSERVE. Explicit target_symbol / target_va are not
// supported yet; installs select hooks by pack name.

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_context.h>
#include "pry.grpc.pb.h"
#include "grpc_auth.hpp"

#include "tlscap_abi.h"
#include "tls_inject.hpp"
#include "um_services.hpp"

#include <cctype>
#include <string>

namespace um {

namespace {

// Pack names accepted by Install, mapped to PRY_TLSCAP_PACK_* bits.
uint32_t PackMaskFromName(const std::string& name)
{
    std::string n;
    n.reserve(name.size());
    for (char c : name) n.push_back((char)std::tolower((unsigned char)c));
    if (n == "schannel") return PRY_TLSCAP_PACK_SCHANNEL;
    if (n == "openssl") return PRY_TLSCAP_PACK_OPENSSL;
    if (n == "nss") return PRY_TLSCAP_PACK_NSS;
    return 0;
}

std::string PackNames(uint32_t mask)
{
    std::string out;
    auto add = [&](const char* s) {
        if (!out.empty()) out += ",";
        out += s;
    };
    if (mask & PRY_TLSCAP_PACK_SCHANNEL) add("schannel");
    if (mask & PRY_TLSCAP_PACK_OPENSSL) add("openssl");
    if (mask & PRY_TLSCAP_PACK_NSS) add("nss");
    return out;
}

void SetError(pry::OpStatus* st, const std::string& msg)
{
    st->set_ok(false);
    st->set_error(msg);
    st->set_errno_code(1);
}

class TlsInspectSvc final : public pry::TlsInspect::Service {
public:
    explicit TlsInspectSvc(const Config& cfg) : cfg_(cfg) {}

    grpc::Status Install(grpc::ServerContext* ctx,
                         const pry::TlsHookInstallRequest* req,
                         pry::TlsHookInstallResponse* resp) override
    {
        auto auth = pry::auth::CheckAuth(ctx, cfg_.token);
        if (!auth.ok()) return auth;

        pry::OpStatus* st = resp->mutable_status();
        if (req->mode() != pry::TLS_HOOK_OBSERVE) {
            SetError(st, "only mode=observe is implemented");
            return grpc::Status::OK;
        }
        if (req->target_va() != 0 || !req->target_symbol().empty()) {
            SetError(st, "explicit target_symbol/target_va not supported yet; pass pack=schannel|openssl");
            return grpc::Status::OK;
        }
        const uint32_t mask = PackMaskFromName(req->pack());
        if (mask == 0) {
            SetError(st, "pack must be one of schannel|openssl|nss");
            return grpc::Status::OK;
        }

        const um::tls::InstallOut out =
            um::tls::Install(req->pid(), mask, req->max_capture_bytes());
        if (!out.ok) {
            SetError(st, out.error);
            return grpc::Status::OK;
        }
        st->set_ok(true);
        resp->set_hook_id(out.hook_id);
        resp->set_resolved_va(0);
        resp->set_resolved_symbol("pack=" + PackNames(mask));
        return grpc::Status::OK;
    }

    grpc::Status Remove(grpc::ServerContext* ctx,
                        const pry::TlsHookRemoveRequest* req,
                        pry::OpStatus* resp) override
    {
        auto auth = pry::auth::CheckAuth(ctx, cfg_.token);
        if (!auth.ok()) return auth;

        std::string err;
        if (!um::tls::Remove(req->hook_id(), &err)) {
            SetError(resp, err);
        } else {
            resp->set_ok(true);
        }
        return grpc::Status::OK;
    }

    grpc::Status List(grpc::ServerContext* ctx,
                      const pry::TlsHookListRequest* req,
                      pry::TlsHookListResponse* resp) override
    {
        auto auth = pry::auth::CheckAuth(ctx, cfg_.token);
        if (!auth.ok()) return auth;

        resp->mutable_status()->set_ok(true);
        for (const auto& row : um::tls::List(req->pid())) {
            pry::TlsHookEntry* e = resp->add_hooks();
            e->set_hook_id(row.hook_id);
            e->set_pid(row.pid);
            e->set_va(0);
            e->set_symbol("");
            e->set_pack(PackNames(row.pack_mask));
            e->set_mode("observe");
            e->set_captures(row.captures);
            e->set_active(row.active);
        }
        return grpc::Status::OK;
    }

    grpc::Status Poll(grpc::ServerContext* ctx,
                      const pry::TlsCapturePollRequest* req,
                      pry::TlsCapturePollResponse* resp) override
    {
        auto auth = pry::auth::CheckAuth(ctx, cfg_.token);
        if (!auth.ok()) return auth;

        um::tls::PollOut out;
        std::string err;
        if (!um::tls::Poll(req->hook_id(), req->since_seq(), req->limit(), &out, &err)) {
            SetError(resp->mutable_status(), err);
            return grpc::Status::OK;
        }
        resp->mutable_status()->set_ok(true);
        for (const auto& r : out.records) {
            pry::TlsCaptureRecord* rec = resp->add_records();
            rec->set_seq(r.seq);
            rec->set_hook_id(r.hook_id);
            rec->set_pid(r.pid);
            rec->set_tid(r.tid);
            // Proto contract: 'write' = outbound (pre-encrypt),
            // 'read' = inbound (decrypted).
            rec->set_direction(r.direction == PRY_TLSCAP_DIR_OUT ? "write" : "read");
            rec->set_byte_len(r.byte_len);
            rec->set_captured(reinterpret_cast<const char*>(r.captured.data()),
                              r.captured.size());
            rec->set_truncated(r.truncated);
        }
        resp->set_last_seq(out.last_seq);
        resp->set_dropped(out.dropped);
        return grpc::Status::OK;
    }

private:
    Config cfg_;
};

}  // namespace

void RegisterTlsInspectService(grpc::ServerBuilder& builder, const Config& cfg)
{
    static TlsInspectSvc svc(cfg);
    builder.RegisterService(&svc);
}

}  // namespace um
