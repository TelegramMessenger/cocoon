#pragma once

#include <string>
#include <vector>

#include "td/utils/Status.h"
#include "td/utils/UInt.h"
#include "td/utils/int_types.h"

#include "tee/cocoon/tdx/tdx.h"

namespace tdx {

struct LaunchParams {
  std::string ovmf_path;
  std::string kernel_path;
  std::string initrd_path;
  std::string cmdline;
  td::uint64 memory_size{0};
  // SHA-384 of the QEMU fw_cfg files etc/table-loader, etc/acpi/rsdp and etc/acpi/tables
  td::UInt384 acpi_table_loader;
  td::UInt384 acpi_rsdp;
  td::UInt384 acpi_tables;
  std::vector<std::string> rtmr3_events;
};

td::Result<TdxAttestationData> launch_measurement(const LaunchParams &params);

}  // namespace tdx
