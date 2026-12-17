#include "tee/cocoon/tdx/Measure.h"

#include "tee/cocoon/sev/UUID.h"

#include "td/utils/filesystem.h"
#include "td/utils/misc.h"

#include <algorithm>
#include <cstring>
#include <openssl/sha.h>

namespace tdx {

namespace {

constexpr td::uint64 kPageSize = 4096;
constexpr td::uint64 kMrExtendChunkSize = 256;

td::UInt384 sha384(td::Slice data) {
  td::UInt384 digest;
  ::SHA384(data.ubegin(), data.size(), digest.raw);
  return digest;
}

void extend(td::UInt384 &rtmr, const td::UInt384 &digest) {
  rtmr = sha384(rtmr.as_slice().str() + digest.as_slice().str());
}

template <class T>
td::Result<T> read_le(td::Slice data, td::uint64 offset) {
  if (offset > data.size() || data.size() - offset < sizeof(T)) {
    return td::Status::Error(PSTRING() << "read of " << sizeof(T) << " bytes at offset " << offset
                                       << " is out of bounds");
  }
  T value;
  std::memcpy(&value, data.data() + offset, sizeof(T));
  return value;
}

template <class T>
void append_le(std::string &to, T value) {
  to.append(reinterpret_cast<const char *>(&value), sizeof(T));
}

std::string guid(td::CSlice uuid) {
  return sev::uuid_bswap(sev::uuid_to_bytes(uuid).move_as_ok()).as_slice().str();
}

std::string utf16(td::Slice ascii) {
  std::string result;
  for (auto c : ascii) {
    append_le<td::uint16>(result, static_cast<unsigned char>(c));
  }
  return result;
}

struct TdvfSection {
  enum Type : td::uint32 { Bfv = 0, Cfv = 1, TdHob = 2, TempMem = 3 };
  static constexpr td::uint32 kMrExtend = 1;

  td::uint32 data_offset;
  td::uint32 raw_data_size;
  td::uint64 memory_address;
  td::uint64 memory_size;
  td::uint32 type;
  td::uint32 attributes;

  bool has_data() const {
    return type == Bfv || type == Cfv;
  }
};

td::Result<td::uint32> find_tdx_metadata_offset(td::Slice image) {
  constexpr td::uint64 kTailSize = 32;
  constexpr td::uint64 kEntryHeaderSize = 18;
  if (image.size() < kTailSize + kEntryHeaderSize) {
    return td::Status::Error("image is too small");
  }
  auto table_end = image.size() - kTailSize;
  if (image.substr(table_end - 16, 16) != guid("96b582de-1fb2-45f7-baea-a366c55a082d")) {
    return td::Status::Error("no GUIDed table footer");
  }
  TRY_RESULT(table_size, read_le<td::uint16>(image, table_end - kEntryHeaderSize));
  if (table_size < kEntryHeaderSize || table_size > table_end) {
    return td::Status::Error("bad GUIDed table size");
  }

  auto entries_begin = table_end - table_size;
  auto entry_end = table_end - kEntryHeaderSize;
  while (entry_end > entries_begin) {
    if (entry_end - entries_begin < kEntryHeaderSize) {
      return td::Status::Error("truncated GUIDed table entry");
    }
    TRY_RESULT(entry_size, read_le<td::uint16>(image, entry_end - kEntryHeaderSize));
    if (entry_size < kEntryHeaderSize || entry_size > entry_end - entries_begin) {
      return td::Status::Error("bad GUIDed table entry size");
    }
    if (image.substr(entry_end - 16, 16) == guid("e47a6535-984a-4798-865e-4685a7bf8ec2")) {
      if (entry_size != kEntryHeaderSize + sizeof(td::uint32)) {
        return td::Status::Error("bad TDX metadata offset entry size");
      }
      return read_le<td::uint32>(image, entry_end - entry_size);
    }
    entry_end -= entry_size;
  }
  return td::Status::Error("no TDX metadata offset entry, the firmware is not built for TDX");
}

td::Result<std::vector<TdvfSection>> parse_tdvf_sections(td::Slice image) {
  TRY_RESULT(offset_from_end, find_tdx_metadata_offset(image));
  if (offset_from_end > image.size()) {
    return td::Status::Error("TDX metadata offset is out of bounds");
  }
  td::uint64 offset = image.size() - offset_from_end;

  TRY_RESULT(signature, read_le<td::uint32>(image, offset));
  TRY_RESULT(length, read_le<td::uint32>(image, offset + 4));
  TRY_RESULT(version, read_le<td::uint32>(image, offset + 8));
  TRY_RESULT(count, read_le<td::uint32>(image, offset + 12));
  constexpr td::uint64 kHeaderSize = 16;
  constexpr td::uint64 kSectionSize = 32;
  if (signature != 0x46564454) {
    return td::Status::Error("bad TDX metadata signature");
  }
  if (version != 1) {
    return td::Status::Error(PSTRING() << "unsupported TDX metadata version " << version);
  }
  if (length != kHeaderSize + kSectionSize * count) {
    return td::Status::Error("TDX metadata length does not match the number of sections");
  }

  std::vector<TdvfSection> sections;
  for (td::uint32 i = 0; i < count; i++) {
    auto base = offset + kHeaderSize + kSectionSize * i;
    TdvfSection section;
    TRY_RESULT_ASSIGN(section.data_offset, read_le<td::uint32>(image, base));
    TRY_RESULT_ASSIGN(section.raw_data_size, read_le<td::uint32>(image, base + 4));
    TRY_RESULT_ASSIGN(section.memory_address, read_le<td::uint64>(image, base + 8));
    TRY_RESULT_ASSIGN(section.memory_size, read_le<td::uint64>(image, base + 16));
    TRY_RESULT_ASSIGN(section.type, read_le<td::uint32>(image, base + 24));
    TRY_RESULT_ASSIGN(section.attributes, read_le<td::uint32>(image, base + 28));

    if (section.type > TdvfSection::TempMem) {
      return td::Status::Error(PSTRING() << "unsupported TDX metadata section type " << section.type);
    }
    if (section.attributes & ~TdvfSection::kMrExtend) {
      return td::Status::Error(PSTRING() << "unsupported TDX metadata section attributes " << section.attributes);
    }
    if (section.memory_size == 0 || section.memory_address % kPageSize != 0 || section.memory_size % kPageSize != 0) {
      return td::Status::Error("TDX metadata section is not page aligned");
    }
    if (section.has_data()) {
      if (section.raw_data_size != section.memory_size || section.data_offset > image.size() ||
          image.size() - section.data_offset < section.raw_data_size) {
        return td::Status::Error("TDX metadata section data does not match its memory range");
      }
    } else if (section.raw_data_size != 0 || section.attributes != 0) {
      return td::Status::Error("TDX metadata memory section must have no data and no attributes");
    }
    sections.push_back(section);
  }
  return sections;
}

td::Result<TdvfSection> find_single_section(const std::vector<TdvfSection> &sections, td::uint32 type,
                                            td::Slice name) {
  const TdvfSection *found = nullptr;
  for (auto &section : sections) {
    if (section.type == type) {
      if (found) {
        return td::Status::Error(PSTRING() << "more than one " << name << " section in TDX metadata");
      }
      found = &section;
    }
  }
  if (!found) {
    return td::Status::Error(PSTRING() << "no " << name << " section in TDX metadata");
  }
  return *found;
}

td::UInt384 mr_td(td::Slice image, const std::vector<TdvfSection> &sections) {
  std::string log;
  auto append_operation = [&](td::Slice name, td::uint64 gpa) {
    char operation[128] = {};
    std::memcpy(operation, name.data(), name.size());
    std::memcpy(operation + 16, &gpa, sizeof(gpa));
    log.append(operation, sizeof(operation));
  };

  for (auto &section : sections) {
    for (td::uint64 page = 0; page < section.memory_size; page += kPageSize) {
      append_operation("MEM.PAGE.ADD", section.memory_address + page);
      if (!(section.attributes & TdvfSection::kMrExtend)) {
        continue;
      }
      for (td::uint64 chunk = page; chunk < page + kPageSize; chunk += kMrExtendChunkSize) {
        append_operation("MR.EXTEND", section.memory_address + chunk);
        auto data = image.substr(section.data_offset + chunk, kMrExtendChunkSize);
        log.append(data.data(), data.size());
      }
    }
  }
  return sha384(log);
}

td::Result<td::UInt384> td_hob_digest(const std::vector<TdvfSection> &sections, td::uint64 memory_size) {
  // q35 keeps 2G below 4G and puts the rest above 4G when the guest has at least 2.75G
  constexpr td::uint64 kMinMemorySize = 0xb0000000;
  constexpr td::uint64 kLowMemorySize = 0x80000000;
  constexpr td::uint64 kHighMemoryBase = 1ULL << 32;
  if (memory_size < kMinMemorySize) {
    return td::Status::Error("memory size below 2816M is not supported");
  }

  struct Range {
    td::uint64 begin;
    td::uint64 end;
    bool accepted;
  };
  std::vector<Range> ranges{{0, kLowMemorySize, false},
                            {kHighMemoryBase, kHighMemoryBase + memory_size - kLowMemorySize, false}};
  for (auto &section : sections) {
    if (section.has_data()) {
      continue;
    }
    auto begin = section.memory_address;
    auto end = begin + section.memory_size;
    auto it = std::find_if(ranges.begin(), ranges.end(),
                           [&](const Range &r) { return !r.accepted && r.begin <= begin && end <= r.end; });
    if (it == ranges.end()) {
      return td::Status::Error("TDX metadata memory section is outside of guest RAM or overlaps another one");
    }
    auto range = *it;
    *it = Range{begin, end, true};
    if (range.begin < begin) {
      ranges.push_back(Range{range.begin, begin, false});
    }
    if (end < range.end) {
      ranges.push_back(Range{end, range.end, false});
    }
  }
  std::sort(ranges.begin(), ranges.end(), [](const Range &a, const Range &b) { return a.begin < b.begin; });

  TRY_RESULT(td_hob, find_single_section(sections, TdvfSection::TdHob, "TD HOB"));
  constexpr td::uint64 kHandoffSize = 56;
  constexpr td::uint64 kResourceSize = 48;
  constexpr td::uint64 kEndSize = 8;
  auto hob_size = kHandoffSize + kResourceSize * ranges.size();
  if (hob_size + kEndSize > td_hob.memory_size) {
    return td::Status::Error("TD HOB does not fit into its section");
  }

  std::string hob;
  append_le<td::uint16>(hob, 0x0001);
  append_le<td::uint16>(hob, kHandoffSize);
  append_le<td::uint32>(hob, 0);
  append_le<td::uint32>(hob, 9);
  append_le<td::uint32>(hob, 0);
  for (int i = 0; i < 4; i++) {
    append_le<td::uint64>(hob, 0);
  }
  append_le<td::uint64>(hob, td_hob.memory_address + hob_size + kEndSize);
  for (auto &range : ranges) {
    constexpr td::uint32 kSystemMemory = 0;
    constexpr td::uint32 kUnacceptedMemory = 7;
    constexpr td::uint32 kPresentInitializedTested = 7;
    append_le<td::uint16>(hob, 0x0003);
    append_le<td::uint16>(hob, kResourceSize);
    append_le<td::uint32>(hob, 0);
    hob.append(16, '\0');
    append_le<td::uint32>(hob, range.accepted ? kSystemMemory : kUnacceptedMemory);
    append_le<td::uint32>(hob, kPresentInitializedTested);
    append_le<td::uint64>(hob, range.begin);
    append_le<td::uint64>(hob, range.end - range.begin);
  }
  // The firmware hashes the HOB list without its end-of-list entry
  return sha384(hob);
}

td::Result<td::UInt384> pe_image_digest(td::Slice image) {
  TRY_RESULT(dos_magic, read_le<td::uint16>(image, 0));
  TRY_RESULT(pe_offset, read_le<td::uint32>(image, 0x3c));
  TRY_RESULT(pe_magic, read_le<td::uint32>(image, pe_offset));
  if (dos_magic != 0x5a4d || pe_magic != 0x00004550) {
    return td::Status::Error("not a PE image");
  }
  TRY_RESULT(section_count, read_le<td::uint16>(image, pe_offset + 6));
  TRY_RESULT(optional_header_size, read_le<td::uint16>(image, pe_offset + 20));
  td::uint64 optional_header = pe_offset + 24;
  TRY_RESULT(optional_magic, read_le<td::uint16>(image, optional_header));
  if (optional_magic != 0x20b) {
    return td::Status::Error("not a PE32+ image");
  }
  TRY_RESULT(headers_size, read_le<td::uint32>(image, optional_header + 60));
  TRY_RESULT(directory_count, read_le<td::uint32>(image, optional_header + 108));
  constexpr td::uint32 kCertificateDirectory = 4;
  if (directory_count <= kCertificateDirectory) {
    return td::Status::Error("PE image has no certificate table directory entry");
  }
  td::uint64 checksum = optional_header + 64;
  td::uint64 certificate_entry = optional_header + 112 + 8 * kCertificateDirectory;
  TRY_RESULT(certificate_size, read_le<td::uint32>(image, certificate_entry + 4));
  if (certificate_entry + 8 > headers_size || headers_size > image.size()) {
    return td::Status::Error("bad PE headers size");
  }

  std::string hashed;
  auto append = [&](td::uint64 begin, td::uint64 end) {
    hashed.append(image.data() + begin, end - begin);
  };
  append(0, checksum);
  append(checksum + 4, certificate_entry);
  append(certificate_entry + 8, headers_size);

  std::vector<std::pair<td::uint32, td::uint32>> sections;
  td::uint64 section_table = optional_header + optional_header_size;
  for (td::uint32 i = 0; i < section_count; i++) {
    TRY_RESULT(raw_size, read_le<td::uint32>(image, section_table + 40 * i + 16));
    TRY_RESULT(raw_offset, read_le<td::uint32>(image, section_table + 40 * i + 20));
    if (raw_size == 0) {
      continue;
    }
    if (raw_offset > image.size() || image.size() - raw_offset < raw_size) {
      return td::Status::Error("PE section is out of bounds");
    }
    sections.emplace_back(raw_offset, raw_size);
  }
  std::sort(sections.begin(), sections.end());
  td::uint64 hashed_size = headers_size;
  for (auto [raw_offset, raw_size] : sections) {
    append(raw_offset, td::uint64{raw_offset} + raw_size);
    hashed_size += raw_size;
  }
  if (image.size() > hashed_size) {
    if (certificate_size > image.size() - hashed_size) {
      return td::Status::Error("bad PE certificate table size");
    }
    append(hashed_size, image.size() - certificate_size);
  }
  return sha384(hashed);
}

td::UInt384 efi_variable_digest(td::CSlice vendor_uuid, td::Slice name, td::Slice value) {
  std::string data = guid(vendor_uuid);
  append_le<td::uint64>(data, name.size());
  append_le<td::uint64>(data, value.size());
  data += utf16(name);
  data.append(value.data(), value.size());
  return sha384(data);
}

std::string ui_app_load_option() {
  constexpr td::uint32 kActiveHiddenApplication = 0x00000109;
  std::string device_path;
  auto append_media_node = [&](char sub_type, td::CSlice uuid) {
    device_path += std::string{'\x04', sub_type, '\x14', '\x00'};
    device_path += guid(uuid);
  };
  append_media_node('\x07', "7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1");
  append_media_node('\x06', "462caa21-7614-4503-836e-8ab6f4662331");
  device_path += std::string{'\x7f', '\xff', '\x04', '\x00'};

  std::string option;
  append_le<td::uint32>(option, kActiveHiddenApplication);
  append_le<td::uint16>(option, static_cast<td::uint16>(device_path.size()));
  option += utf16(td::Slice("UiApp\0", 6));
  option += device_path;
  return option;
}

}  // namespace

td::Result<TdxAttestationData> launch_measurement(const LaunchParams &params) {
  for (auto c : params.cmdline) {
    if (static_cast<unsigned char>(c) >= 0x80 || c == '\0') {
      return td::Status::Error("Measure: cmdline must be ASCII");
    }
  }

  TRY_RESULT(ovmf, td::read_file_str(params.ovmf_path));
  TRY_RESULT(kernel, td::read_file_str(params.kernel_path));
  TRY_RESULT(initrd, td::read_file_str(params.initrd_path));

  TRY_RESULT_PREFIX(sections, parse_tdvf_sections(ovmf), "Measure: OVMF: ");
  TRY_RESULT_PREFIX(cfv, find_single_section(sections, TdvfSection::Cfv, "CFV"), "Measure: OVMF: ");
  TRY_RESULT_PREFIX(td_hob, td_hob_digest(sections, params.memory_size), "Measure: ");
  TRY_RESULT_PREFIX(kernel_digest, pe_image_digest(kernel), "Measure: kernel: ");

  TdxAttestationData data;
  data.mr_td = mr_td(ovmf, sections);
  data.mr_config_id = td::UInt384::zero();
  data.mr_owner = td::UInt384::zero();
  data.mr_owner_config = td::UInt384::zero();
  data.reportdata = td::UInt512::zero();
  for (auto &rtmr : data.rtmr) {
    rtmr = td::UInt384::zero();
  }

  td::CSlice kEfiGlobalVariable = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
  td::CSlice kEfiImageSecurityDatabase = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
  auto separator = sha384(td::Slice("\0\0\0\0", 4));

  auto &firmware = data.rtmr[0];
  extend(firmware, td_hob);
  extend(firmware, sha384(td::Slice(ovmf).substr(cfv.data_offset, cfv.raw_data_size)));
  extend(firmware, efi_variable_digest(kEfiGlobalVariable, "SecureBoot", ""));
  extend(firmware, efi_variable_digest(kEfiGlobalVariable, "PK", ""));
  extend(firmware, efi_variable_digest(kEfiGlobalVariable, "KEK", ""));
  extend(firmware, efi_variable_digest(kEfiImageSecurityDatabase, "db", ""));
  extend(firmware, efi_variable_digest(kEfiImageSecurityDatabase, "dbx", ""));
  extend(firmware, separator);
  extend(firmware, params.acpi_table_loader);
  extend(firmware, params.acpi_rsdp);
  extend(firmware, params.acpi_tables);
  // Unlike the Secure Boot variables above, boot variables are measured by their value only.
  // With direct kernel boot the only boot option is the firmware's own UiApp.
  extend(firmware, sha384(td::Slice("\0\0", 2)));
  extend(firmware, sha384(ui_app_load_option()));

  auto &boot = data.rtmr[1];
  extend(boot, kernel_digest);
  extend(boot, sha384("Calling EFI Application from Boot Option"));
  extend(boot, separator);
  extend(boot, sha384("Exit Boot Services Invocation"));
  extend(boot, sha384("Exit Boot Services Returned with Success"));

  auto &kernel_inputs = data.rtmr[2];
  // The firmware appends the initrd argument before passing the command line to the kernel as UTF-16 load options
  extend(kernel_inputs, sha384(utf16(params.cmdline + " initrd=initrd" + std::string(1, '\0'))));
  extend(kernel_inputs, sha384(initrd));

  for (auto &event : params.rtmr3_events) {
    extend(data.rtmr[3], sha384(event));
  }

  return data;
}

}  // namespace tdx
