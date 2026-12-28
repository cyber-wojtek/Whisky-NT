/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "whisky_ntmm.h"

static int load_file(const char *path, void **data, size_t *size)
{
    struct stat st;
    int fd;
    ssize_t received;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) < 0 || st.st_size <= 0) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    *size = (size_t)st.st_size;
    *data = malloc(*size);
    if (!*data) {
        close(fd);
        return -1;
    }
    received = read(fd, *data, *size);
    close(fd);
    if (received != (ssize_t)*size) {
        free(*data);
        *data = NULL;
        return -1;
    }
    return 0;
}

static uint16_t read_le16(const unsigned char *data)
{
    return (uint16_t)data[0] | (uint16_t)data[1] << 8;
}

static uint32_t read_le32(const unsigned char *data)
{
    return (uint32_t)data[0] | (uint32_t)data[1] << 8 |
           (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
}

static void write_le32(unsigned char *data, uint32_t value)
{
    data[0] = (unsigned char)value;
    data[1] = (unsigned char)(value >> 8);
    data[2] = (unsigned char)(value >> 16);
    data[3] = (unsigned char)(value >> 24);
}

static int expect_overlapping_sections_rejected(
    int fd, const void *image, size_t size, __u32 flags,
    const char *module_name)
{
    struct whisky_ntmm_pe_load malformed = {0};
    unsigned char *copy = malloc(size);
    size_t pe_offset;
    size_t optional_offset;
    size_t section_table;
    uint16_t section_count;
    uint16_t optional_size;
    uint32_t first_address = 0;
    bool found_first = false;

    if (!copy)
        return -1;
    memcpy(copy, image, size);
    if (size < 0x40 || read_le16(copy) != 0x5a4d)
        goto invalid_image;
    pe_offset = read_le32(copy + 0x3c);
    if (pe_offset > size || size - pe_offset < 24 ||
        read_le32(copy + pe_offset) != 0x00004550)
        goto invalid_image;
    section_count = read_le16(copy + pe_offset + 6);
    optional_size = read_le16(copy + pe_offset + 20);
    optional_offset = pe_offset + 24;
    if (section_count < 2 || optional_offset > size ||
        optional_size > size - optional_offset)
        goto invalid_image;
    section_table = optional_offset + optional_size;
    if (section_table > size || (size - section_table) / 40 < section_count)
        goto invalid_image;

    for (uint16_t index = 0; index < section_count; ++index) {
        unsigned char *section = copy + section_table + (size_t)index * 40;
        uint32_t extent = read_le32(section + 8);

        if (!extent)
            extent = read_le32(section + 16);
        if (!extent)
            continue;
        if (!found_first) {
            first_address = read_le32(section + 12);
            found_first = true;
            continue;
        }
        write_le32(section + 12, first_address);
        malformed.image = (uintptr_t)copy;
        malformed.size = size;
        malformed.flags = flags | WHISKY_NTMM_PE_ALLOW_UNRESOLVED;
        if (module_name) {
            malformed.module_name = (uintptr_t)module_name;
            malformed.module_name_length = strlen(module_name);
        }
        errno = 0;
        if (ioctl(fd, WHISKY_NTMM_PE_LOAD, &malformed) >= 0 ||
            errno != ENOEXEC) {
            fprintf(stderr,
                    "overlapping PE sections were not rejected: errno=%d\n",
                    errno);
            free(copy);
            return -1;
        }
        free(copy);
        return 0;
    }

invalid_image:
    fprintf(stderr, "cannot construct overlapping-section PE fixture\n");
    free(copy);
    return -1;
}

/* Use the successful load's verified table RVA, and only corrupt a private
 * copy. The first entry must not designate the non-executable PE header. */
static int expect_guard_data_rejected(int fd, const unsigned char *image,
                                      size_t size,
                                      const struct whisky_ntmm_pe_load *loaded)
{
    struct whisky_ntmm_pe_load bad = {
        .size = size,
        .flags = loaded->flags,
        .module_name = loaded->module_name,
        .module_name_length = loaded->module_name_length,
    };
    uint64_t table = loaded->guard_cf_table_rva;
    size_t pe, sections, count;

    if (!loaded->guard_cf_count)
        return 0;
    if (size < 64 || (pe = read_le32(image + 0x3c)) > size || size - pe < 24)
        return -1;
    count = read_le16(image + pe + 6);
    sections = pe + 24 + read_le16(image + pe + 20);
    if (sections > size || count > (size - sections) / 40)
        return -1;

    for (size_t i = 0; i < count; ++i) {
        const unsigned char *section = image + sections + i * 40;
        uint32_t base = read_le32(section + 12);
        uint32_t length = read_le32(section + 16);
        uint32_t raw = read_le32(section + 20);
        uint64_t offset;
        unsigned char *copy;
        int result, error;

        if (table < base || table - base >= length)
            continue;
        offset = raw + (table - base);
        if (length - (table - base) < 4 || offset > size || size - offset < 4)
            return -1;
        copy = malloc(size);
        if (!copy)
            return -1;
        memcpy(copy, image, size);
        write_le32(copy + offset, 0);
        bad.image = (uintptr_t)copy;
        errno = 0;
        result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &bad);
        error = errno;
        free(copy);
        if (result == 0 && bad.image_id)
            ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &bad.image_id);
        if (result != -1 || error != EINVAL || bad.image_id) {
            fprintf(stderr, "GuardCF header target result=%d errno=%d id=%" PRIu64 "\n",
                    result, error, (uint64_t)bad.image_id);
            return -1;
        }
        puts("PASS GuardCF header target rejected before publication");
        return 0;
    }
    fprintf(stderr, "cannot locate GuardCF table in file-backed sections\n");
    return -1;
}

int main(int argc, char **argv)
{
    struct whisky_ntmm_pe_load request;
    void *image;
    size_t size;
    int fd;
    int result;
    unsigned long expected_cfg_count = 8;
    unsigned long expected_cfg_table = 0x7000;
    unsigned long expected_targets_installed = 1;
    unsigned long expected_ibt_landing_count = ULONG_MAX;
    __u32 image_kind = 0;
    __u32 executable = 0;
    const char *module_name = NULL;
    const char *expected_landing = getenv("WHISKY_EXPECT_IBT_LANDING_COUNT");

    if (expected_landing && *expected_landing) {
        char *end;

        errno = 0;
        expected_ibt_landing_count = strtoul(expected_landing, &end, 0);
        if (errno || *end || expected_ibt_landing_count > UINT32_MAX) {
            fprintf(stderr, "invalid expected IBT landing count: %s\n",
                    expected_landing);
            return 2;
        }
    }

    if (argc >= 3) {
        char *end;

        errno = 0;
        expected_cfg_count = strtoul(argv[2], &end, 0);
        if (errno || !argv[2][0] || *end || expected_cfg_count > UINT32_MAX) {
            fprintf(stderr, "invalid Guard CF function count: %s\n", argv[2]);
            return 2;
        }
    }
    if (argc >= 4) {
        char *end;

        errno = 0;
        expected_cfg_table = strtoul(argv[3], &end, 0);
        if (errno || !argv[3][0] || *end) {
            fprintf(stderr, "invalid Guard CF table RVA: %s\n", argv[3]);
            return 2;
        }
    }
    if (argc >= 5) {
        char *end;

        errno = 0;
        expected_targets_installed = strtoul(argv[4], &end, 0);
        if (errno || !argv[4][0] || *end || expected_targets_installed > 1) {
            fprintf(stderr, "invalid expected guard target state: %s\n", argv[4]);
            return 2;
        }
    }
    if (argc >= 6) {
        if (strcmp(argv[5], "kernel") == 0)
            image_kind = WHISKY_NTMM_PE_KERNEL_IMAGE;
        else if (strcmp(argv[5], "user") == 0)
            image_kind = WHISKY_NTMM_PE_USER_IMAGE;
        else if (strcmp(argv[5], "auto") != 0) {
            fprintf(stderr, "invalid image kind: %s\n", argv[5]);
            return 2;
        }
    }
    if (argc >= 7) {
        if (strcmp(argv[6], "exec") == 0) {
            executable = WHISKY_NTMM_PE_EXECUTABLE;
        } else if (strcmp(argv[6], "provider") == 0) {
            image_kind |= WHISKY_NTMM_PE_EXPORT_PROVIDER;
        } else if (strcmp(argv[6], "provider-exec") == 0) {
            image_kind |= WHISKY_NTMM_PE_EXPORT_PROVIDER;
            executable = WHISKY_NTMM_PE_EXECUTABLE;
        } else {
            fprintf(stderr, "invalid execution mode: %s\n", argv[6]);
            return 2;
        }
    }
    if (argc == 8)
        module_name = argv[7];
    if ((image_kind & WHISKY_NTMM_PE_EXPORT_PROVIDER) && !module_name) {
        fprintf(stderr, "provider mode requires a module name\n");
        return 2;
    }
    if (argc < 2 || argc > 8) {
        fprintf(stderr, "usage: %s DRIVER.SYS [EXPECTED_GUARD_CF_COUNT] "
                "[EXPECTED_GUARD_CF_TABLE_RVA] [EXPECTED_TARGETS_INSTALLED] "
                "[auto|kernel|user] [exec|provider|provider-exec] "
                "[provider-module-name]\n",
                argv[0]);
        return 2;
    }
    if (load_file(argv[1], &image, &size)) {
        perror("read driver");
        return 1;
    }
    fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror("open /dev/whisky_ntmm");
        free(image);
        return 1;
    }
    memset(&request, 0, sizeof(request));
    request.image = (uintptr_t)image;
    request.size = size;
    request.flags = image_kind | executable;
    if (module_name) {
        request.flags |= WHISKY_NTMM_PE_EXPORT_PROVIDER;
        request.module_name = (uintptr_t)module_name;
        request.module_name_length = strlen(module_name);
    }
    if (expect_overlapping_sections_rejected(
            fd, image, size, request.flags,
            module_name ? module_name : NULL)) {
        close(fd);
        free(image);
        return 1;
    }
    errno = 0;
    result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &request);
    if (result < 0 && errno != EOPNOTSUPP) {
        fprintf(stderr, "unexpected default PE_LOAD result=%d errno=%d imports=%u\n",
                result, errno, request.import_count);
        close(fd);
        free(image);
        return 1;
    }
    if (result < 0) {
        request.flags |= WHISKY_NTMM_PE_ALLOW_UNRESOLVED;
        result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &request);
        if (result < 0) {
            fprintf(stderr, "PE_LOAD failed: %s (%d)\n", strerror(errno), errno);
            close(fd);
            free(image);
            return 1;
        }
    }
    if (request.executable != !!executable ||
        request.unresolved_imports + request.resolved_imports !=
            request.import_count ||
        !request.security_cookie_initialized ||
        !request.guard_cf_table_validated ||
        request.guard_cf_targets_installed != expected_targets_installed ||
        (expected_ibt_landing_count != ULONG_MAX &&
         request.ibt_landing_count != expected_ibt_landing_count) ||
        request.guard_cf_count != expected_cfg_count ||
        request.guard_cf_table_rva != expected_cfg_table ||
        request.machine != 0x8664 || !request.image_id) {
        fprintf(stderr, "invalid inspection result: executable=%u unresolved=%u "
                "cookie_initialized=%u cfg_count=%u cfg_table_validated=%u "
                "cfg_table_rva=0x%" PRIx64 " targets_installed=%u "
                "ibt_landing_count=%u machine=0x%x image_id=%" PRIu64 "\n",
                request.executable, request.unresolved_imports,
                request.security_cookie_initialized, request.guard_cf_count,
                request.guard_cf_table_validated,
                (uint64_t)request.guard_cf_table_rva,
                request.guard_cf_targets_installed, request.ibt_landing_count,
                request.machine,
                (uint64_t)request.image_id);
        ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &request.image_id);
        close(fd);
        free(image);
        return 1;
    }
    result = ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &request.image_id);
    if (result < 0) {
        fprintf(stderr, "PE_UNLOAD failed: %s (%d)\n", strerror(errno), errno);
        close(fd);
        free(image);
        return 1;
    }
    if (expect_guard_data_rejected(fd, image, size, &request)) {
        close(fd);
        free(image);
        return 1;
    }
    printf("PASS image_id=%" PRIu64 " base=0x%" PRIx64
           " entry_rva=0x%" PRIx64 " size=0x%" PRIx64
           " imports=%u resolved=%u unresolved=%u executable=%u cookie_initialized=%u "
           "guard_cf_count=%u guard_cf_table_rva=0x%" PRIx64
           " guard_cf_table_validated=%u targets_installed=%u"
           " ibt_landing_count=%u machine=0x%x\n",
           (uint64_t)request.image_id, (uint64_t)request.image_base,
           (uint64_t)request.entry_rva, (uint64_t)request.mapped_size,
           request.import_count, request.resolved_imports,
           request.unresolved_imports, request.executable,
           request.security_cookie_initialized, request.guard_cf_count,
           (uint64_t)request.guard_cf_table_rva,
           request.guard_cf_table_validated,
           request.guard_cf_targets_installed, request.ibt_landing_count,
           request.machine);
    close(fd);
    free(image);
    return 0;
}
