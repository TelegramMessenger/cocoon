#include "td/actor/coro.h"
#include "td/net/Pipe.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/OptionParser.h"
#include "td/utils/filesystem.h"
#include "td/utils/misc.h"
#include "tee/cocoon/RATLS.h"
#include "tee/cocoon/Tee.h"
#include "tee/cocoon/pow.h"
#include "tee/cocoon/tdx/Measure.h"
#include "tee/cocoon/tdx/tdx.h"
#include "tee/cocoon/utils.h"

#include <cstdio>
#include <memory>
#include <set>

namespace {

// A single connection needs only the verifier selected by the peer's certificate.
// In particular, inspecting a TDX peer must not require the AMD trust chains.
class InspectRATLS final : public cocoon::RATLSInterface {
 public:
  td::Result<tdx::RATLSAttestationReport> attest(const td::UInt512 &user_claims,
                                                 const tdx::RATLSExtensions &extensions) const override {
    TRY_RESULT(verifier, tdx::RATLSVerifier::make({}));
    return verifier.verify(user_claims, extensions);
  }

  td::Result<sev::RATLSAttestationReport> attest(const td::UInt512 &user_claims,
                                                 const sev::RATLSExtensions &extensions) const override {
    TRY_RESULT(verifier, sev::RATLSVerifier::make(nullptr, {}));
    return verifier.verify(user_claims, extensions);
  }
};

td::Result<tdx::LaunchParams> parse_measure_request(td::Slice path) {
  TRY_RESULT(content, td::read_file_str(path.str()));
  TRY_RESULT(json, td::json_decode(content));
  if (json.type() != td::JsonValue::Type::Object) {
    return td::Status::Error("measure request must be a JSON object");
  }
  auto &obj = json.get_object();

  static const std::set<std::string> known_fields{"ovmf",        "kernel",            "initrd",    "cmdline",
                                                  "memory_size", "acpi_table_loader", "acpi_rsdp", "acpi_tables",
                                                  "rtmr3_events"};
  td::Status status;
  obj.foreach([&](td::Slice name, const td::JsonValue &) {
    if (status.is_ok() && !known_fields.count(name.str())) {
      status = td::Status::Error(PSTRING() << "unknown field in measure request: " << name);
    }
  });
  TRY_STATUS(std::move(status));

  auto get_digest = [&](td::Slice name) -> td::Result<td::UInt384> {
    TRY_RESULT(hex, obj.get_required_string_field(name));
    TRY_RESULT(bytes, td::hex_decode(hex));
    if (bytes.size() != sizeof(td::UInt384)) {
      return td::Status::Error(PSTRING() << name << " must be 48 bytes in hex, got " << bytes.size() << " bytes");
    }
    td::UInt384 digest;
    digest.as_mutable_slice().copy_from(bytes);
    return digest;
  };

  tdx::LaunchParams params;
  TRY_RESULT_ASSIGN(params.ovmf_path, obj.get_required_string_field("ovmf"));
  TRY_RESULT_ASSIGN(params.kernel_path, obj.get_required_string_field("kernel"));
  TRY_RESULT_ASSIGN(params.initrd_path, obj.get_required_string_field("initrd"));
  TRY_RESULT_ASSIGN(params.cmdline, obj.get_required_string_field("cmdline"));
  TRY_RESULT(memory_size, obj.get_required_long_field("memory_size"));
  if (memory_size <= 0) {
    return td::Status::Error("memory_size must be positive");
  }
  params.memory_size = static_cast<td::uint64>(memory_size);
  TRY_RESULT_ASSIGN(params.acpi_table_loader, get_digest("acpi_table_loader"));
  TRY_RESULT_ASSIGN(params.acpi_rsdp, get_digest("acpi_rsdp"));
  TRY_RESULT_ASSIGN(params.acpi_tables, get_digest("acpi_tables"));

  TRY_RESULT(events, obj.extract_required_field("rtmr3_events", td::JsonValue::Type::Array));
  for (auto &event : events.get_array()) {
    if (event.type() != td::JsonValue::Type::String) {
      return td::Status::Error("rtmr3_events must be an array of strings");
    }
    params.rtmr3_events.push_back(event.get_string().str());
  }

  return params;
}

td::Status measure(td::Slice path) {
  TRY_RESULT(params, parse_measure_request(path));
  TRY_RESULT(data, tdx::launch_measurement(params));

  std::printf("{\"mr_td\":\"%s\"", td::hex_encode(data.mr_td.as_slice()).c_str());
  for (size_t i = 0; i < data.rtmr.size(); i++) {
    std::printf(",\"rtmr%zu\":\"%s\"", i, td::hex_encode(data.rtmr[i].as_slice()).c_str());
  }
  std::printf(",\"image_hash\":\"%s\"}\n", td::hex_encode(tdx::image_hash(data).as_slice()).c_str());
  return td::Status::OK();
}

}  // namespace

td::actor::Task<td::Unit> check_task(td::actor::Task<td::Unit> t) {
  auto r = (co_await std::move(t).wrap());
  if (r.is_error()) {
    LOG(ERROR) << r.error();
    std::_Exit(1);
  }
  std::_Exit(0);
  co_return td::Unit();
}

td::actor::Task<td::Unit> run(td::CSlice host, td::int32 port, bool fake_tee) {
  cocoon::RATLSInterfaceRef ratls;
  if (fake_tee) {
    ratls = co_await cocoon::RATLSInterface::make(nullptr, true);
  } else {
    ratls = std::make_shared<InspectRATLS>();
  }
  td::IPAddress ip_address;
  co_await ip_address.init_host_port(host, port);
  auto cert = co_await cocoon::generate_cert_and_key(nullptr);
  auto socket = co_await td::SocketFd::open(ip_address);
  td::IPAddress source_addr;
  co_await source_addr.init_socket_address(socket);
  auto socket_pipe = co_await cocoon::pow::solve_pow_client(td::make_socket_pipe(std::move(socket)), 30);
  auto [pipe, peer_info] =
      co_await cocoon::wrap_tls_client("Inspect", std::move(socket_pipe), std::move(cert),
                                       cocoon::RATLSPolicy::make(std::move(ratls)), source_addr, ip_address);

  LOG(INFO) << "Connection established";
  LOG(INFO) << peer_info.report();
  LOG(INFO) << "Image hash: " << td::hex_encode(peer_info.report().image_hash().as_slice());
  co_return td::Unit();
}
int main(int argc, char **argv) {
  SET_VERBOSITY_LEVEL(VERBOSITY_NAME(DEBUG));

  td::OptionParser option_parser;
  bool fake_tee = false;

  option_parser.add_checked_option('f', "fake-tee", "Accept a peer with a fake attestation", [&]() {
    fake_tee = true;
    return td::Status::OK();
  });

  std::string measure_request;
  option_parser.add_option(
      0, "measure",
      "Compute MRTD, RTMRs and image hash offline, without launching a VM; takes a JSON file with: ovmf, kernel, "
      "initrd (paths), cmdline, memory_size (bytes), acpi_table_loader, acpi_rsdp, acpi_tables (SHA-384 in hex), "
      "rtmr3_events (strings)",
      [&](td::Slice path) { measure_request = path.str(); });

  option_parser.add_option('h', "help", "Show this help message", [&]() {
    LOG(PLAIN) << option_parser;
    std::_Exit(0);
  });

  option_parser.set_description(
      "Connect to a RA-TLS server and print its attestation report\n"
      "Usage: tdx-info <host> <port>\n       tdx-info --measure <request.json>\n");

  auto r_args = option_parser.run(argc, argv);
  if (r_args.is_error()) {
    LOG(ERROR) << r_args.error();
    LOG(ERROR) << option_parser;
    return 1;
  }
  auto args = r_args.move_as_ok();
  if (!measure_request.empty()) {
    auto status = args.empty() ? measure(measure_request) : td::Status::Error("--measure takes no other arguments");
    if (status.is_error()) {
      LOG(ERROR) << status;
      return 1;
    }
    return 0;
  }
  if (args.size() != 2) {
    LOG(ERROR) << "Expected <host> <port>";
    LOG(ERROR) << option_parser;
    return 1;
  }
  auto host = td::CSlice(args[0]);
  auto port = td::to_integer<td::int32>(td::CSlice(args[1]));
  // Start scheduler
  td::actor::Scheduler sched{{1}};

  sched.run_in_context([&] { check_task(run(host, port, fake_tee)).start().detach("check_task"); });

  sched.start();
  while (sched.run(10)) {
    // empty
  }

  return 0;
}
