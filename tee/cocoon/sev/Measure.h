#pragma once

#include <string>

#include "td/utils/Status.h"
#include "td/utils/UInt.h"
#include "td/utils/int_types.h"

namespace sev {

struct LaunchParams {
  std::string ovmf_path;
  std::string kernel_path;
  std::string initrd_path;
  std::string cmdline;
  td::uint32 vcpus{0};
  td::uint32 cpu_signature{0};  // CPUID Fn0000_0001 EAX as seen by the guest
  td::uint64 sev_features{0};
};

td::Result<td::UInt384> launch_measurement(const LaunchParams &params);

}  // namespace sev
