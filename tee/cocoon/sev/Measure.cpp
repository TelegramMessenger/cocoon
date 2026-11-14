#include "tee/cocoon/sev/Measure.h"

#include "tee/cocoon/sev/GuestCTX.h"
#include "tee/cocoon/sev/OVMF.h"
#include "tee/cocoon/sev/SEVHashes.h"
#include "tee/cocoon/sev/VMSA.h"

namespace sev {

td::Result<td::UInt384> launch_measurement(const LaunchParams &params) {
  if (params.vcpus == 0) {
    return td::Status::Error("Measure: vcpus must be positive");
  }
  if (!(params.sev_features & VMSA::kSnpActive)) {
    return td::Status::Error("Measure: sev_features must have SNPActive (bit 0) set");
  }

  TRY_RESULT(ovmf, OVMF::open(params.ovmf_path));
  TRY_RESULT(sev_hashes, SEVHashes::create(params.kernel_path, params.initrd_path, params.cmdline));
  TRY_RESULT(sev_hashes_table_gpa, ovmf.sev_hashes_table_gpa());
  TRY_RESULT(ap_reset_rip, ovmf.sev_ap_reset_rip());

  GuestCTX ctx;

  TRY_STATUS(ctx.update_normal_pages(ovmf.gpa(), ovmf.image()));

  auto check_single_page = [](const OVMF::Section &section, td::Slice name) {
    if (section.length != GuestCTX::kPageSize) {
      return td::Status::Error(PSTRING() << "Measure: " << name << " section must be one page, got "
                                         << section.length << " bytes");
    }
    return td::Status::OK();
  };

  bool has_kernel_hashes = false;
  for (const auto &section : ovmf.sections()) {
    switch (section.kind) {
      case OVMF::SectionKind::SnpSecMem:
      case OVMF::SectionKind::SnpSvsmCaa:
        TRY_STATUS(ctx.update_zero_pages(section.address, section.length));
        break;

      case OVMF::SectionKind::SnpSecrets:
        TRY_STATUS(check_single_page(section, "secrets"));
        ctx.update_secrets_page(section.address);
        break;

      case OVMF::SectionKind::CpuId:
        TRY_STATUS(check_single_page(section, "CPUID"));
        ctx.update_cpuid_page(section.address);
        break;

      case OVMF::SectionKind::KernelHashes: {
        TRY_STATUS(check_single_page(section, "kernel hashes"));
        if (has_kernel_hashes) {
          return td::Status::Error("Measure: more than one kernel hashes section in OVMF");
        }
        if (sev_hashes_table_gpa < section.address || sev_hashes_table_gpa - section.address >= section.length) {
          return td::Status::Error("Measure: SEV hashes table is outside of the kernel hashes section");
        }
        TRY_RESULT(page, sev_hashes.build_page(sev_hashes_table_gpa));
        TRY_STATUS(ctx.update_normal_pages(section.address, page));
        has_kernel_hashes = true;
        break;
      }
    }
  }
  if (!has_kernel_hashes) {
    return td::Status::Error("Measure: OVMF has no kernel hashes section, kernel/initrd/cmdline would not be measured");
  }

  VMSA vmsa(ap_reset_rip, params.cpu_signature, params.sev_features);
  for (td::uint32 i = 0; i < params.vcpus; i++) {
    TRY_STATUS(ctx.update_vmsa_page(i == 0 ? vmsa.bsp_page() : vmsa.ap_page()));
  }

  return ctx.digest();
}

}  // namespace sev
