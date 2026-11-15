#include "td/actor/coro.h"
#include "td/net/Pipe.h"
#include "td/utils/OptionParser.h"
#include "td/utils/misc.h"
#include "tee/cocoon/RATLS.h"
#include "tee/cocoon/Tee.h"
#include "tee/cocoon/pow.h"
#include "tee/cocoon/utils.h"

td::actor::Task<td::Unit> check_task(td::actor::Task<td::Unit> t) {
  auto r = (co_await std::move(t).wrap());
  if (r.is_error()) {
    LOG(ERROR) << r.error();
    std::_Exit(1);
  }
  std::_Exit(0);
  co_return td::Unit();
}

td::actor::Task<td::Unit> run(td::CSlice host, td::int32 port, bool fake_tee, td::actor::Scheduler *scheduler) {
  auto ratls = co_await cocoon::RATLSInterface::make(scheduler, fake_tee);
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

  option_parser.add_option('h', "help", "Show this help message", [&]() {
    LOG(PLAIN) << option_parser;
    std::_Exit(0);
  });

  option_parser.set_description(
      "Connect to a RA-TLS server and print its attestation report\nUsage: tdx-info <host> <port>\n");

  auto r_args = option_parser.run(argc, argv, 2);
  if (r_args.is_error()) {
    LOG(ERROR) << r_args.error();
    LOG(ERROR) << option_parser;
    return 1;
  }
  auto args = r_args.move_as_ok();
  auto host = td::CSlice(args[0]);
  auto port = td::to_integer<td::int32>(td::CSlice(args[1]));
  // Start scheduler
  td::actor::Scheduler sched{{1}};

  sched.run_in_context([&] {
    // Create proxy actors for each configured port
    check_task(run(host, port, fake_tee, &sched)).start().detach("check_task");
  });

  LOG(INFO) << "Proxies started";
  sched.start();
  while (sched.run(10)) {
    // empty
  }

  return 0;
}
