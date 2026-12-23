#pragma once

// umagent/src/services_input.hpp — desktop input injection.
//
// SendInput-backed Click / Type / Key / Scroll RPCs on the umagent view. The
// session-0 agent service does not serve these.

namespace grpc { class ServerBuilder; }

namespace um {

struct Config;

// Register the gRPC Input service on `builder`.
// Wired from RegisterServices() in um_services.cpp.
void RegisterInputService(grpc::ServerBuilder& builder, const Config& cfg);

namespace input {
// `pry_umagent --input-helper <pipe> <pipe>` (input_inject.cpp).
int HelperMain(int argc, char** argv);
}  // namespace input

}  // namespace um
