// Guest init for cocoon-measure: prints the QEMU fw_cfg files that hold the ACPI tables and powers the guest off.
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/io.h>
#include <sys/reboot.h>
#include <unistd.h>

#define FW_CFG_SELECTOR 0x510
#define FW_CFG_DATA 0x511
#define FW_CFG_FILE_DIR 0x19

struct fw_cfg_file {
  uint32_t size;
  uint16_t select;
  uint16_t reserved;
  char name[56];
};

// Byte by byte on purpose: a string read (insb) loses data when it faults on a page boundary of the buffer.
static void read_data(void *buffer, size_t size) {
  uint8_t *bytes = buffer;
  for (size_t i = 0; i < size; i++) {
    bytes[i] = inb(FW_CFG_DATA);
  }
}

static void power_off(void) {
  fflush(stdout);
  sync();
  reboot(RB_POWER_OFF);
  for (;;) {
    pause();
  }
}

int main(void) {
  static const char *names[] = {"etc/table-loader", "etc/acpi/rsdp", "etc/acpi/tables"};
  enum { NAME_COUNT = sizeof(names) / sizeof(names[0]) };
  struct fw_cfg_file files[NAME_COUNT];
  int found[NAME_COUNT] = {0};

  if (iopl(3) != 0) {
    perror("FWCFG-ERROR iopl");
    power_off();
  }

  uint32_t count;
  outw(FW_CFG_FILE_DIR, FW_CFG_SELECTOR);
  read_data(&count, sizeof(count));
  count = ntohl(count);
  for (uint32_t i = 0; i < count; i++) {
    struct fw_cfg_file file;
    read_data(&file, sizeof(file));
    for (int j = 0; j < NAME_COUNT; j++) {
      if (strncmp(file.name, names[j], sizeof(file.name)) == 0) {
        files[j] = file;
        found[j] = 1;
      }
    }
  }

  for (int j = 0; j < NAME_COUNT; j++) {
    if (!found[j]) {
      printf("FWCFG-ERROR no fw_cfg file %s\n", names[j]);
      power_off();
    }
    uint32_t size = ntohl(files[j].size);
    uint8_t *data = malloc(size);
    if (!data) {
      printf("FWCFG-ERROR out of memory\n");
      power_off();
    }
    outw(ntohs(files[j].select), FW_CFG_SELECTOR);
    read_data(data, size);
    printf("FWCFG %s %u ", names[j], size);
    for (uint32_t k = 0; k < size; k++) {
      printf("%02x", data[k]);
    }
    printf("\n");
    free(data);
  }
  printf("FWCFG-DONE\n");
  power_off();
}
