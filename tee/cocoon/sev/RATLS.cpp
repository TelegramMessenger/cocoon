#include "tee/cocoon/sev/RATLS.h"

#include <cstring>
#include <optional>

#include "td/utils/format.h"
#include "td/utils/misc.h"
#include "td/utils/tl_helpers.h"

#include "tee/cocoon/sev/ABI.h"
#include "tee/cocoon/sev/PKI.h"

namespace sev {

td::UInt256 image_hash(const RATLSAttestationReport &report) {
  auto copy = report;
  copy.reportdata = td::UInt512{};
  auto serialized = td::serialize(copy);

  td::UInt256 hash;
  td::sha256(serialized, hash.as_mutable_slice());

  return hash;
}

td::StringBuilder &operator<<(td::StringBuilder &sb, const RATLSAttestationReport &report) {
  auto p = [&](td::Slice name, auto value) {
    sb << name << ": " << td::Slice(td::hex_encode(value.as_slice())) << "\n";
  };

  sb << "AMD SEV AttestationReport\n";
  p("MEASUREMENT", report.measurement);
  p("REPORTDATA", report.reportdata);
  p("HOST_DATA", report.host_data);

  return sb;
}

namespace {

td::Status check_guest_policy(const GuestPolicy &policy) {
  // DEBUG=1 lets the hypervisor use SNP_DBG_DECRYPT / SNP_DBG_ENCRYPT on guest memory.
  if (policy.debug) {
    return td::Status::Error("SEV-SNP guest policy allows debugging (POLICY.DEBUG=1)");
  }
  // MIGRATE_MA=1 allows a migration agent (chosen by the host) to be bound to the guest and export its memory.
  if (policy.migrate_ma) {
    return td::Status::Error("SEV-SNP guest policy allows a migration agent (POLICY.MIGRATE_MA=1)");
  }
  return td::Status::OK();
}

struct MinTcb {
  long fmc;  // Turin (VCEK structVersion 1) only; ignored for older products
  long boot_loader;
  long tee;
  long snp;
};

// Minimum acceptable SEV-SNP firmware TCB per product (the microcode minimum is per CPU variant, see below).
// Without this, a host running known-vulnerable SNP firmware or microcode still passes attestation: AMD keeps
// issuing (and does not revoke) VCEKs for old TCBs.
//
// Values are taken only from AMD security bulletins. Currently AMD-SB-3019 / CVE-2024-56161:
//   Milan: SEV FW 1.55.29 -> TCB[SNP] = 0x18;  Genoa: SEV FW 1.55.40 -> TCB[SNP] = 0x17.
// The bulletin specifies no boot loader / TEE / FMC minimums, and no TCB[SNP] for Turin (only microcode), so
// those are 0. Raise values whenever AMD publishes a TCB-relevant fix; see docs/amd-tee.md, "Minimum TCB".
// A missing entry rejects that product (fail closed).
std::optional<MinTcb> min_tcb_for(ProductName product) {
  switch (product) {
    case ProductName::Milan:
      return MinTcb{.fmc = 0, .boot_loader = 0, .tee = 0, .snp = 0x18};
    case ProductName::Genoa:
      return MinTcb{.fmc = 0, .boot_loader = 0, .tee = 0, .snp = 0x17};
    case ProductName::Turin:
      return MinTcb{.fmc = 0, .boot_loader = 0, .tee = 0, .snp = 0};
    case ProductName::Siena:  // Siena/Bergamo VCEKs carry the Genoa product name; never reached
      return std::nullopt;
  }

  return std::nullopt;
}

struct MicrocodeMin {
  int family;    // CPUID_FAM_ID from the report
  int model;     // CPUID_MOD_ID from the report
  int stepping;  // CPUID_STEP from the report
  long microcode;
  const char *name;
};

// Minimum microcode SPL per CPU variant, from AMD-SB-3019 (CVE-2024-56161: improper signature verification in
// the microcode patch loader). The SPL is the low byte of the patch level listed in the bulletin. Variants that
// share a VCEK product name (Milan/Milan-X, Genoa/Genoa-X/Bergamo/Siena, Turin/Turin Dense) have different
// microcode numbering, so the variant is taken from the CPUID fields of the signed report (report version >= 3).
constexpr MicrocodeMin kMicrocodeMins[] = {
    {0x19, 0x01, 0x1, 0xDB, "Milan (CPUID 0x00A00F11, uCode 0x0A0011DB)"},
    {0x19, 0x01, 0x2, 0x44, "Milan-X (CPUID 0x00A00F12, uCode 0x0A001244)"},
    {0x19, 0x11, 0x1, 0x54, "Genoa (CPUID 0x00A10F11, uCode 0x0A101154)"},
    {0x19, 0x11, 0x2, 0x4F, "Genoa-X (CPUID 0x00A10F12, uCode 0x0A10124F)"},
    {0x19, 0xA0, 0x2, 0x19, "Bergamo/Siena (CPUID 0x00AA0F02, uCode 0x0AA00219)"},
    {0x1A, 0x02, 0x1, 0x47, "Turin C1 (CPUID 0x00B00F21, uCode 0x0B002147)"},
    {0x1A, 0x11, 0x0, 0x47, "Turin Dense B0 (CPUID 0x00B10F10, uCode 0x0B101047)"},
};

td::Result<const MicrocodeMin *> microcode_min_for(const AttestationReport &report) {
  if (report.version < 3) {
    return td::Status::Error(PSTRING() << "SEV-SNP report version " << report.version
                                       << " has no CPUID fields; cannot determine the microcode minimum");
  }
  for (const auto &m : kMicrocodeMins) {
    if (m.family == report.cpuid_fam_id && m.model == report.cpuid_mod_id && m.stepping == report.cpuid_step) {
      return &m;
    }
  }
  return td::Status::Error(PSTRING() << "No microcode minimum for CPU family 0x" << td::format::as_hex(report.cpuid_fam_id)
                                     << " model 0x" << td::format::as_hex(report.cpuid_mod_id) << " stepping "
                                     << static_cast<int>(report.cpuid_step));
}

// Enforce the minimum on the TCB the VCEK was issued for. The VCEK's SPL extensions are signed by AMD (ASK/ARK) and
// firmware can only derive VCEKs for TCBs at or below its own, so they lower-bound the firmware that produced the
// signature. REPORTED_TCB in the report must match them exactly (it is the TCB the firmware signed with).
td::Status check_tcb(ProductName product, const VCEKCertificate &vcek, const AttestationReport &report) {
  const td::uint64 reported_tcb = report.reported_tcb;
  TRY_RESULT(struct_version, vcek.structVersion());
  const bool has_fmc = struct_version == 1;  // same rule as VCEKCertificate::fmcSPL()

  TCBVersionCastDevice tcb;
  tcb.as_uint64 = reported_tcb;
  const long rep_fmc = has_fmc ? static_cast<long>(tcb.as_v1.fmc) : 0;
  const long rep_bl = has_fmc ? static_cast<long>(tcb.as_v1.boot_loader) : static_cast<long>(tcb.as_v0.boot_loader);
  const long rep_tee = has_fmc ? static_cast<long>(tcb.as_v1.tee) : static_cast<long>(tcb.as_v0.tee);
  const long rep_snp = has_fmc ? static_cast<long>(tcb.as_v1.snp) : static_cast<long>(tcb.as_v0.snp);
  const long rep_ucode = has_fmc ? static_cast<long>(tcb.as_v1.microcode) : static_cast<long>(tcb.as_v0.microcode);

  TRY_RESULT(vcek_bl, vcek.blSPL());
  TRY_RESULT(vcek_tee, vcek.teeSPL());
  TRY_RESULT(vcek_snp, vcek.snpSPL());
  TRY_RESULT(vcek_ucode, vcek.ucodeSPL());
  long vcek_fmc = 0;
  if (has_fmc) {
    TRY_RESULT_ASSIGN(vcek_fmc, vcek.fmcSPL());
  }

  if (vcek_bl != rep_bl || vcek_tee != rep_tee || vcek_snp != rep_snp || vcek_ucode != rep_ucode ||
      vcek_fmc != rep_fmc) {
    return td::Status::Error(PSTRING() << "VCEK TCB does not match REPORTED_TCB: vcek fmc/bl/tee/snp/ucode="
                                       << vcek_fmc << "/" << vcek_bl << "/" << vcek_tee << "/" << vcek_snp << "/"
                                       << vcek_ucode << " report=" << rep_fmc << "/" << rep_bl << "/" << rep_tee
                                       << "/" << rep_snp << "/" << rep_ucode);
  }

  const auto min = min_tcb_for(product);
  if (!min) {
    return td::Status::Error(PSTRING() << "No minimum SEV-SNP TCB configured for " << product);
  }
  if ((has_fmc && vcek_fmc < min->fmc) || vcek_bl < min->boot_loader || vcek_tee < min->tee ||
      vcek_snp < min->snp) {
    return td::Status::Error(PSTRING() << "SEV-SNP TCB below minimum for " << product
                                       << ": fmc/bl/tee/snp=" << vcek_fmc << "/" << vcek_bl << "/" << vcek_tee
                                       << "/" << vcek_snp << " min=" << min->fmc << "/" << min->boot_loader << "/"
                                       << min->tee << "/" << min->snp);
  }

  TRY_RESULT(ucode_min, microcode_min_for(report));
  if (vcek_ucode < ucode_min->microcode) {
    return td::Status::Error(PSTRING() << "SEV-SNP microcode SPL 0x" << td::format::as_hex(vcek_ucode)
                                       << " below minimum 0x" << td::format::as_hex(ucode_min->microcode) << " for "
                                       << ucode_min->name << " (CVE-2024-56161)");
  }

  TCBVersionCastDevice committed;
  committed.as_uint64 = report.commited_tcb;
  const long com_fmc = has_fmc ? static_cast<long>(committed.as_v1.fmc) : 0;
  const long com_bl =
      has_fmc ? static_cast<long>(committed.as_v1.boot_loader) : static_cast<long>(committed.as_v0.boot_loader);
  const long com_tee = has_fmc ? static_cast<long>(committed.as_v1.tee) : static_cast<long>(committed.as_v0.tee);
  const long com_snp = has_fmc ? static_cast<long>(committed.as_v1.snp) : static_cast<long>(committed.as_v0.snp);
  const long com_ucode =
      has_fmc ? static_cast<long>(committed.as_v1.microcode) : static_cast<long>(committed.as_v0.microcode);
  if ((has_fmc && com_fmc < min->fmc) || com_bl < min->boot_loader || com_tee < min->tee || com_snp < min->snp ||
      com_ucode < ucode_min->microcode) {
    return td::Status::Error(PSTRING() << "SEV-SNP COMMITTED_TCB below minimum for " << product
                                       << ": fmc/bl/tee/snp/ucode=" << com_fmc << "/" << com_bl << "/" << com_tee
                                       << "/" << com_snp << "/" << com_ucode << " min=" << min->fmc << "/"
                                       << min->boot_loader << "/" << min->tee << "/" << min->snp << "/"
                                       << ucode_min->microcode);
  }

  return td::Status::OK();
}

}  // namespace

td::Status check_report_policy_and_tcb(ProductName product, const VCEKCertificate &vcek,
                                       const AttestationReport &report) {
  TRY_STATUS(check_guest_policy(report.policy));
  TRY_STATUS(check_tcb(product, vcek, report));
  return td::Status::OK();
}

td::Result<td::uint64> min_reported_tcb(ProductName product, const AttestationReport &report) {
  if (product == ProductName::Siena) {
    product = ProductName::Genoa;  // Siena/Bergamo use the Genoa VCEK product name and TCB minimums
  }
  const auto min = min_tcb_for(product);
  if (!min) {
    return td::Status::Error(PSTRING() << "No minimum SEV-SNP TCB configured for " << product);
  }
  TRY_RESULT(ucode_min, microcode_min_for(report));

  TCBVersionCastDevice tcb;
  tcb.as_uint64 = 0;
  if (product == ProductName::Turin) {
    tcb.as_v1.fmc = static_cast<td::uint64>(min->fmc);
    tcb.as_v1.boot_loader = static_cast<td::uint64>(min->boot_loader);
    tcb.as_v1.tee = static_cast<td::uint64>(min->tee);
    tcb.as_v1.snp = static_cast<td::uint64>(min->snp);
    tcb.as_v1.microcode = static_cast<td::uint64>(ucode_min->microcode);
  } else {
    tcb.as_v0.boot_loader = static_cast<td::uint64>(min->boot_loader);
    tcb.as_v0.tee = static_cast<td::uint64>(min->tee);
    tcb.as_v0.snp = static_cast<td::uint64>(min->snp);
    tcb.as_v0.microcode = static_cast<td::uint64>(ucode_min->microcode);
  }
  return tcb.as_uint64;
}

td::Result<RATLSVerifier> RATLSVerifier::make(td::actor::Scheduler *scheduler, const Config &config) {
  TRY_RESULT(trust_chain_manager, TrustChainManager::make(scheduler, config.PKI_ROOT_DIR));

  return RATLSVerifier(std::move(trust_chain_manager));
}

td::Result<RATLSAttestationReport> RATLSVerifier::verify(const td::UInt512 &user_claims,
                                                         const RATLSExtensions &extensions) const {
  if (!extensions.report_data.has_value()) {
    return td::Status::Error("No SEV_REPORT_DATA extension found");
  }
  const auto &report_data = extensions.report_data.value();
  if (report_data.size() != sizeof(user_claims.raw)) {
    return td::Status::Error("Unexpected SEV_REPORT_DATA size");
  }
  if (memcmp(&user_claims.raw[0], report_data.data(), sizeof(user_claims.raw))) {
    return td::Status::Error("SEV_REPORT_DATA mismatch with user_claims");
  }

  if (!extensions.attestation_report.has_value()) {
    return td::Status::Error("No SEV_ATTESTATION_REPORT extension found");
  }
  const AttestationReport *attestation_report;
  if (extensions.attestation_report.value().size() != sizeof(*attestation_report)) {
    return td::Status::Error("Unexpected SEV_ATTESTATION_REPORT size");
  }
  attestation_report = reinterpret_cast<const AttestationReport *>(extensions.attestation_report.value().data());
  if (attestation_report->report_data != user_claims) {
    return td::Status::Error("AttestationReport has wrong report_data");
  }

  if (!extensions.vcek.has_value()) {
    return td::Status::Error("No SEV_VCEK extension found");
  }
  TRY_RESULT(vcek, VCEKCertificate::create(extensions.vcek.value()));
  // VCEK productName may carry a stepping suffix (e.g. "Milan-B1").
  TRY_RESULT(product_name_and_stepping, vcek.productName());
  TRY_RESULT(product_name, product_name_from_name_and_stepping(product_name_and_stepping));
  TRY_STATUS(trust_chain_manager_.verify_cert(product_name, vcek.native_handle()));

  TRY_RESULT(hw_id, vcek.hwID());
  if (hw_id != attestation_report->chip_id.as_slice().substr(0, hw_id.size())) {
    return td::Status::Error("VCEK certificate hw_id mismatches chip_id from attestation report");
  }

  TRY_STATUS(vcek.verify_report(*attestation_report, user_claims));

  // The guest policy is covered by the report signature but is NOT part of MEASUREMENT, so the official
  // image launched with a weaker policy yields an identical measurement. Enforce it explicitly; this must
  // happen only after the signature has been verified.
  TRY_STATUS(check_report_policy_and_tcb(product_name, vcek, *attestation_report));

  // HOST_DATA is part of the signed report and is folded into image_hash(), so the allowlisted SEV image hash
  // pins (launch measurement, spec tree hash) just like the TDX image hash pins MRTD + RTMR3.
  return RATLSAttestationReport{.measurement = attestation_report->measurement,
                                .reportdata = attestation_report->report_data,
                                .host_data = attestation_report->host_data};
}

}  // namespace sev
