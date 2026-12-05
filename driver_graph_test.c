/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include "whisky_ntmm.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile unsigned char selector;

static void trace_progress(const char *message)
{
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    fputs(message, stderr);
    fflush(stderr);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

static long gateway_call(void *gateway, long nr, long a1, long a2, long a3)
{
    typedef long (*fn)(long, long, long, long, long, long, long);
    return ((fn)gateway)(nr, a1, a2, a3, 0, 0, 0);
}

static void stage_registry_value(int fd, void *gateway)
{
    static const uint16_t key_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','C','o','n','t','r','o','l','S','e','t',
        '0','0','1','\\','S','e','r','v','i','c','e',
        's','\\','p','a','r','t','m','g','r','\\','P','a','r','a','m','e','t','e','r','s'
    };
    static const uint16_t value_name[] = { 'S','a','n','P','o','l','i','c','y' };
    static const uint16_t select_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','S','e','l','e','c','t'
    };
    static const uint16_t current_name[] = { 'C','u','r','r','e','n','t' };
    uint32_t san_policy = 1;
    uint32_t current_control_set = 1;
    struct whisky_ntmm_registry_value value = {
        .key_path = (uintptr_t)key_path,
        .key_path_length = sizeof(key_path),
        .value_name = (uintptr_t)value_name,
        .value_name_length = sizeof(value_name),
        .type = 4,
        .data = (uintptr_t)&san_policy,
        .data_length = sizeof(san_policy),
    };

    value.key_path = (uintptr_t)select_path;
    value.key_path_length = sizeof(select_path);
    value.value_name = (uintptr_t)current_name;
    value.value_name_length = sizeof(current_name);
    value.data = (uintptr_t)&current_control_set;
    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                     (long)(uintptr_t)&value)) {
        perror("registry select");
        exit(EXIT_FAILURE);
    }
    value.key_path = (uintptr_t)key_path;
    value.key_path_length = sizeof(key_path);
    value.value_name = (uintptr_t)value_name;
    value.value_name_length = sizeof(value_name);
    value.data = (uintptr_t)&san_policy;
    value.data_length = sizeof(san_policy);
    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                     (long)(uintptr_t)&value)) {
        perror("registry set");
        exit(EXIT_FAILURE);
    }
}

static uint32_t read_u32(FILE *file)
{
    uint32_t value;

    if (fread(&value, sizeof(value), 1, file) != 1) {
        fprintf(stderr, "truncated SYSTEM Registry snapshot\n");
        exit(EXIT_FAILURE);
    }
    return value;
}

static void stage_registry_snapshot(int fd, void *gateway, const char *path)
{
    char magic[4];
    FILE *file = fopen(path, "rb");
    uint32_t value_count;

    if (!file) {
        perror(path);
        exit(EXIT_FAILURE);
    }
    if (fread(magic, sizeof(magic), 1, file) != 1 ||
        memcmp(magic, "WHRG", sizeof(magic))) {
        fprintf(stderr, "%s is not a Whisky Registry snapshot\n", path);
        exit(EXIT_FAILURE);
    }
    value_count = read_u32(file);
    trace_progress("staging active SYSTEM Registry branches\n");
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    for (uint32_t index = 0; index < value_count; ++index) {
        struct whisky_ntmm_registry_value request = {};
        uint16_t *key_path;
        uint16_t *value_name;
        void *data;

        request.key_path_length = read_u32(file);
        request.value_name_length = read_u32(file);
        request.type = read_u32(file);
        request.data_length = read_u32(file);
        if ((request.key_path_length & 1) ||
            (request.value_name_length & 1) ||
            request.key_path_length > 0xfffe ||
            request.value_name_length > 0xfffe ||
            request.data_length > 16 * 1024 * 1024) {
            fprintf(stderr, "invalid Registry snapshot record %u\n", index);
            exit(EXIT_FAILURE);
        }
        key_path = malloc(request.key_path_length);
        value_name = request.value_name_length ?
            malloc(request.value_name_length) : NULL;
        data = request.data_length ? malloc(request.data_length) : NULL;
        if (!key_path || (request.value_name_length && !value_name) ||
            (request.data_length && !data)) {
            perror("allocate Registry snapshot record");
            exit(EXIT_FAILURE);
        }
        if (fread(key_path, request.key_path_length, 1, file) != 1 ||
            (request.value_name_length &&
             fread(value_name, request.value_name_length, 1, file) != 1) ||
            (request.data_length &&
             fread(data, request.data_length, 1, file) != 1)) {
            fprintf(stderr, "truncated Registry snapshot record %u\n", index);
            exit(EXIT_FAILURE);
        }
        request.key_path = (uintptr_t)key_path;
        request.value_name = (uintptr_t)value_name;
        request.data = (uintptr_t)data;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                         (long)(uintptr_t)&request)) {
            fprintf(stderr, "Registry snapshot record %u failed\n", index);
            perror("registry snapshot");
            exit(EXIT_FAILURE);
        }
        free(key_path);
        free(value_name);
        free(data);
    }
    if (fgetc(file) != EOF) {
        fprintf(stderr, "trailing data in SYSTEM Registry snapshot\n");
        exit(EXIT_FAILURE);
    }
    fclose(file);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

static void stage_boot_volume(int fd, void *gateway, const struct stat *volume_stat)
{
    struct whisky_ntmm_boot_volume volume = {
        .version = WHISKY_NTMM_ABI_VERSION,
        .initialization_phase = 1,
        .windows_disk_number = 0,
        .windows_partition_number = 1,
        .disk_signature = 0,
        .partition_signature = 0,
    };

    volume.linux_device_major = major(volume_stat->st_dev);
    volume.linux_device_minor = minor(volume_stat->st_dev);
    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_BOOT_VOLUME,
                     (long)(uintptr_t)&volume)) {
        perror("boot volume");
        exit(EXIT_FAILURE);
    }
}

static void run_boot_phase(int fd, void *gateway, __u32 phase)
{
    struct whisky_ntmm_boot_phase request = {
        .version = WHISKY_NTMM_ABI_VERSION,
        .phase = phase,
    };
    long result = gateway_call(gateway, SYS_ioctl, fd,
                               WHISKY_NTMM_BOOT_PHASE,
                               (long)(uintptr_t)&request);

    if (result || (int32_t)request.status < 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        errno = result ? errno : EIO;
        fprintf(stderr,
                "NT boot phase %u failed ioctl=%ld errno=%d status=0x%08x\n",
                phase, result, errno, request.status);
        exit(EXIT_FAILURE);
    }
    trace_progress("NT HAL phase 7 initialized from guest ACPI tables\n");
}

static void read_image(const char *path, void **data, size_t *size)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    void *mapping;

    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0)
        goto fail;
    *size = (size_t)st.st_size;
    *data = malloc(*size);
    if (!*data)
        goto fail;
    mapping = mmap(NULL, *size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapping == MAP_FAILED)
        goto fail;
    memcpy(*data, mapping, *size);
    munmap(mapping, *size);
    close(fd);
    return;
fail:
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
    free(*data);
    *data = NULL;
    *size = 0;
    fprintf(stderr, "%s: failed to read image, errno=%d (%s)\n",
            path, errno, strerror(errno));
    exit(EXIT_FAILURE);
}

static void stage(int fd, void *gateway, const char *name, void *data,
                  size_t size, uint32_t flags,
                  struct whisky_ntmm_pe_load *image,
                  const char *image_path)
{
    long result;

    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    fprintf(stderr, "staging %s\n", name);
    fflush(stderr);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;

    memset(image, 0, sizeof(*image));
    image->image = (uintptr_t)data;
    image->size = size;
    image->flags = flags;
    image->module_name = (uintptr_t)name;
    image->module_name_length = strlen(name);
    image->image_path = (uintptr_t)image_path;
    image->image_path_length = strlen(image_path);
    result = gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                          (long)(uintptr_t)image);
    if (result || image->unresolved_imports ||
        ((flags & WHISKY_NTMM_PE_EXECUTABLE) && !image->executable)) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        perror(name);
        fprintf(stderr, "%s: ioctl=%ld errno=%d imports=%u resolved=%u unresolved=%u executable=%u\n",
                name, result, errno, image->import_count,
                image->resolved_imports, image->unresolved_imports,
                image->executable);
        exit(EXIT_FAILURE);
    }
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    fprintf(stderr, "%s base=%p mapped=%zu\n", name,
            (void *)(uintptr_t)image->image_base,
            (size_t)image->mapped_size);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

static int unload_image(int fd, __u64 *image_id, const char *name)
{
    struct timespec retry_delay = { .tv_sec = 0, .tv_nsec = 10000000 };

    for (unsigned int attempt = 0; attempt < 100; ++attempt) {
        if (ioctl(fd, WHISKY_NTMM_PE_UNLOAD, image_id) == 0)
            return 0;
        if (errno != EBUSY)
            break;
        nanosleep(&retry_delay, NULL);
    }
    fprintf(stderr, "PE_UNLOAD %s failed errno=%d (%s)\n",
            name, errno, strerror(errno));
    return -1;
}

int main(int argc, char **argv)
{
    struct whisky_ntmm_registration registration = {
        .version = WHISKY_NTMM_ABI_VERSION,
    };
    struct whisky_ntmm_pe_load kernel = {}, hal = {}, wmilib = {}, wpp = {},
                               partmgr = {}, pshed = {}, pci_second = {};
    struct whisky_ntmm_unicode_string driver_name = {}, registry_path = {};
    struct whisky_ntmm_driver_start start = {};
    struct whisky_ntmm_driver_stop stop = {};
    struct whisky_ntmm_unicode_string acpi_driver_name_second = {};
    struct whisky_ntmm_unicode_string acpi_registry_path_second = {};
    struct whisky_ntmm_driver_start acpi_start = {};
    struct whisky_ntmm_driver_stop acpi_stop = {};
    __u64 image_ids[7] = {};
    const char *stage_names[7] = {
        "ntoskrnl.exe", "hal.dll", "wmilib.sys", "WppRecorder.sys",
        "partmgr.sys", "PSHED.DLL", "pci.sys"
    };
    struct whisky_ntmm_pe_load *images[7];
    void *kernel_data = NULL, *hal_data = NULL, *wmilib_data = NULL,
         *wpp_data = NULL, *partmgr_data = NULL, *pshed_data = NULL,
         *pci_data = NULL, *em_data = NULL;
    size_t kernel_size, hal_size, wmilib_size, wpp_size = 0, partmgr_size;
    size_t pshed_size = 0, pci_size = 0, em_size = 0;
    struct whisky_ntmm_em_database em_database = {};
    const char *em_database_path = getenv("WHISKY_EM_DATABASE");
    uint16_t driver_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'P', 'a', 'r', 't', 'm', 'g', 'r', 0
    };
    uint16_t registry_buffer[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c', 'h',
        'i', 'n', 'e', '\\', 'S', 'y', 's', 't', 'e', 'm', '\\', 'C', 'u', 'r',
        'r', 'e', 'n', 't', 'C', 'o', 'n', 't', 'r', 'o', 'l', 'S', 'e', 't', '\\',
        'S', 'e', 'r', 'v', 'i', 'c', 'e', 's', '\\', 'P', 'a', 'r', 't', 'm', 'g', 'r', 0
    };
    uint16_t acpi_driver_name[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'A', 'C', 'P', 'I', 0
    };
    uint16_t acpi_registry_path[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c', 'h',
        'i', 'n', 'e', '\\', 'S', 'y', 's', 't', 'e', 'm', '\\', 'C', 'u', 'r',
        'r', 'e', 'n', 't', 'C', 'o', 'n', 't', 'r', 'o', 'l', 'S', 'e', 't', '\\',
        'S', 'e', 'r', 'v', 'i', 'c', 'e', 's', '\\', 'A', 'C', 'P', 'I', 0
    };
    uint16_t pci_driver_name[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'P', 'C', 'I', 0
    };
    uint16_t pci_registry_path[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c', 'h',
        'i', 'n', 'e', '\\', 'S', 'y', 's', 't', 'e', 'm', '\\', 'C', 'u', 'r',
        'r', 'e', 'n', 't', 'C', 'o', 'n', 't', 'r', 'o', 'l', 'S', 'e', 't', '\\',
        'S', 'e', 'r', 'v', 'i', 'c', 'e', 's', '\\', 'P', 'C', 'I', 0
    };
    bool acpi_mode;
    bool pci_mode;
    bool pshed_mode;
    bool registry_snapshot_mode;
    bool combined_mode;
    const char *consumer_name;
    const char *consumer_image_path;
    const char *windows_root;
    const char *registry_snapshot = NULL;
    int fd;
    void *gateway;
    struct stat volume_stat;

    if (argc != 6 && argc != 7 && argc != 8 && argc != 9 && argc != 10) {
        fprintf(stderr, "usage: %s ntoskrnl.exe hal.dll wmilib.sys partmgr.sys windows-root\n"
                "       %s ntoskrnl.exe hal.dll wmilib.sys partmgr.sys windows-root registry-snapshot\n"
                "       %s ntoskrnl.exe hal.dll wmilib.sys WppRecorder.sys DRIVER.sys windows-root\n"
                "       %s ntoskrnl.exe hal.dll wmilib.sys WppRecorder.sys PSHED.DLL pci.sys windows-root [registry-snapshot]\n"
                "       %s ntoskrnl.exe hal.dll wmilib.sys WppRecorder.sys PSHED.DLL acpi.sys pci.sys windows-root registry-snapshot\n",
                argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }
    combined_mode = argc == 10;
    registry_snapshot_mode = argc == 7 &&
                             strstr(argv[4], "WppRecorder.sys") == NULL;
    acpi_mode = argc >= 7 && !registry_snapshot_mode;
    pshed_mode = argc >= 8;
    pci_mode = combined_mode ||
               (acpi_mode && strstr(argv[5], "pci.sys") != NULL) || pshed_mode;
    consumer_name = pci_mode ? "pci.sys" :
                    acpi_mode ? "acpi.sys" : "partmgr.sys";
    consumer_image_path = pci_mode ?
        "\\SystemRoot\\System32\\drivers\\pci.sys" :
        acpi_mode ? "\\SystemRoot\\System32\\drivers\\acpi.sys" :
                    "\\SystemRoot\\System32\\drivers\\partmgr.sys";
    windows_root = combined_mode ? argv[8] :
                   pshed_mode ? argv[7] : acpi_mode ? argv[6] : argv[5];
    if (argc == 9)
        registry_snapshot = argv[8];
    else if (combined_mode)
        registry_snapshot = argv[9];
    else if (registry_snapshot_mode)
        registry_snapshot = argv[6];
    stage_names[4] = consumer_name;
    read_image(argv[1], &kernel_data, &kernel_size);
    read_image(argv[2], &hal_data, &hal_size);
    read_image(argv[3], &wmilib_data, &wmilib_size);
    if (em_database_path)
        read_image(em_database_path, &em_data, &em_size);
    if (acpi_mode || pshed_mode) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "reading WppRecorder %s\n", argv[4]);
        fflush(stderr);
        read_image(argv[4], &wpp_data, &wpp_size);
        if (pshed_mode)
            read_image(argv[5], &pshed_data, &pshed_size);
        if (combined_mode) {
            fprintf(stderr, "reading acpi.sys %s\n", argv[6]);
            fflush(stderr);
            read_image(argv[6], &partmgr_data, &partmgr_size);
            fprintf(stderr, "reading pci.sys %s\n", argv[7]);
            fflush(stderr);
            read_image(argv[7], &pci_data, &pci_size);
        } else {
            fprintf(stderr, "reading %s %s\n", consumer_name,
                    pshed_mode ? argv[6] : argv[5]);
            fflush(stderr);
            read_image(pshed_mode ? argv[6] : argv[5],
                       &partmgr_data, &partmgr_size);
        }
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    } else {
        read_image(argv[4], &partmgr_data, &partmgr_size);
    }
    fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror("open whisky_ntmm");
        return 1;
    }
    if (stat(windows_root, &volume_stat) || !S_ISDIR(volume_stat.st_mode)) {
        perror(windows_root);
        return 1;
    }
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED) {
        perror("mmap gateway");
        return 1;
    }
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector)) {
        perror("prctl SUD");
        return 1;
    }
    registration.selector = (uintptr_t)&selector;
    registration.gateway_start = (uintptr_t)gateway;
    registration.gateway_end = (uintptr_t)gateway + 4096;
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &registration)) {
        perror("register");
        return 1;
    }
    stage_boot_volume(fd, gateway, &volume_stat);
    if (registry_snapshot)
        stage_registry_snapshot(fd, gateway, registry_snapshot);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    trace_progress("staging export providers\n");
    stage(fd, gateway, "ntoskrnl.exe", kernel_data, kernel_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
              WHISKY_NTMM_PE_EXECUTABLE, &kernel,
          "\\SystemRoot\\System32\\ntoskrnl.exe");
    if (em_data) {
        em_database.data = (uintptr_t)em_data;
        em_database.length = em_size;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        long em_result = gateway_call(gateway, SYS_ioctl, fd,
                                      WHISKY_NTMM_EM_DATABASE,
                                      (long)(uintptr_t)&em_database);
        if (em_result) {
            int em_errno = errno;
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "EM database ioctl=%ld errno=%d length=%u\n",
                    em_result, em_errno, em_database.length);
            perror("load NT executive metrics database");
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        trace_progress("loaded NT executive metrics catalogs from errata.inf\n");
    }
    stage(fd, gateway, "hal.dll", hal_data, hal_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER, &hal,
          "\\SystemRoot\\System32\\hal.dll");
    run_boot_phase(fd, gateway, 7);
    stage(fd, gateway, "wmilib.sys", wmilib_data, wmilib_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
              WHISKY_NTMM_PE_EXECUTABLE, &wmilib,
              "\\SystemRoot\\System32\\drivers\\wmilib.sys");
    if (acpi_mode || pci_mode)
        stage(fd, gateway, "WppRecorder.sys", wpp_data, wpp_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE, &wpp,
                  "\\SystemRoot\\System32\\drivers\\WppRecorder.sys");
    if (pshed_mode) {
        stage(fd, gateway, "PSHED.DLL", pshed_data, pshed_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE,
              &pshed, "\\SystemRoot\\System32\\PSHED.DLL");
        stage_names[5] = "PSHED.DLL";
    }
    stage(fd, gateway, combined_mode ? "acpi.sys" : consumer_name,
          partmgr_data, partmgr_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE, &partmgr,
          combined_mode ? "\\SystemRoot\\System32\\drivers\\acpi.sys" :
                          consumer_image_path);
    if (combined_mode) {
        stage(fd, gateway, "pci.sys", pci_data, pci_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &pci_second, "\\SystemRoot\\System32\\drivers\\pci.sys");
        stage_names[4] = "acpi.sys";
        stage_names[6] = "pci.sys";
    }
    images[0] = &kernel;
    images[1] = &hal;
    images[2] = &wmilib;
    images[3] = &wpp;
    images[4] = &partmgr;
    images[5] = &pshed;
    images[6] = &pci_second;
    for (unsigned int index = 0; index < 7; ++index)
        image_ids[index] = images[index]->image_id;
    if (!acpi_mode && !pci_mode)
        stage_registry_value(fd, gateway);

    if (combined_mode) {
        acpi_driver_name_second.length =
            sizeof(acpi_driver_name) - sizeof(uint16_t);
        acpi_driver_name_second.maximum_length = sizeof(acpi_driver_name);
        acpi_driver_name_second.buffer = (uintptr_t)acpi_driver_name;
        acpi_registry_path_second.length =
            sizeof(acpi_registry_path) - sizeof(uint16_t);
        acpi_registry_path_second.maximum_length = sizeof(acpi_registry_path);
        acpi_registry_path_second.buffer = (uintptr_t)acpi_registry_path;
        acpi_start.image_id = partmgr.image_id;
        acpi_start.driver_name = (uintptr_t)&acpi_driver_name_second;
        acpi_start.registry_path = (uintptr_t)&acpi_registry_path_second;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting acpi.sys image=%llu\n",
                (unsigned long long)acpi_start.image_id);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&acpi_start) ||
            (int32_t)acpi_start.entry_status < 0 ||
            !acpi_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "acpi.sys start failed status=0x%08x object=%p\n",
                    acpi_start.entry_status,
                    (void *)(uintptr_t)acpi_start.driver_object);
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "acpi.sys DriverEntry returned 0x%08x object=%p\n",
                acpi_start.entry_status,
                (void *)(uintptr_t)acpi_start.driver_object);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    }

    memset(&driver_name, 0, sizeof(driver_name));
    driver_name.length = pci_mode ? sizeof(pci_driver_name) - sizeof(uint16_t) :
                         acpi_mode ? sizeof(acpi_driver_name) - sizeof(uint16_t) :
                                    sizeof(driver_name_buffer) - sizeof(uint16_t);
    driver_name.maximum_length = pci_mode ? sizeof(pci_driver_name) :
                                 acpi_mode ? sizeof(acpi_driver_name) :
                                            sizeof(driver_name_buffer);
    driver_name.buffer = (uintptr_t)(pci_mode ? pci_driver_name :
                                     acpi_mode ? acpi_driver_name :
                                                driver_name_buffer);
    memset(&registry_path, 0, sizeof(registry_path));
    registry_path.length = pci_mode ? sizeof(pci_registry_path) - sizeof(uint16_t) :
                           acpi_mode ? sizeof(acpi_registry_path) - sizeof(uint16_t) :
                                      sizeof(registry_buffer) - sizeof(uint16_t);
    registry_path.maximum_length = pci_mode ? sizeof(pci_registry_path) :
                                  acpi_mode ? sizeof(acpi_registry_path) :
                                             sizeof(registry_buffer);
    registry_path.buffer = (uintptr_t)(pci_mode ? pci_registry_path :
                                       acpi_mode ? acpi_registry_path :
                                                  registry_buffer);
    start.image_id = combined_mode ? pci_second.image_id : partmgr.image_id;
    start.driver_name = (uintptr_t)&driver_name;
    start.registry_path = (uintptr_t)&registry_path;
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    fprintf(stderr, "starting %s image=%llu\n", consumer_name,
            (unsigned long long)start.image_id);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&start)) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "%s start ioctl=%d status=0x%x\n",
                consumer_name, errno,
                start.entry_status);
        return 1;
    }
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    fprintf(stderr, "%s start ioctl returned status=0x%x object=%p\n",
            consumer_name,
            start.entry_status, (void *)(uintptr_t)start.driver_object);
    if ((int32_t)start.entry_status < 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "DriverEntry failed with NTSTATUS 0x%08x\n",
                start.entry_status);
        return 1;
    }
    fprintf(stderr, "DriverEntry returned NTSTATUS 0x%08x\n",
            start.entry_status);
    fflush(stderr);
    if (!start.driver_object) {
        fprintf(stderr, "%s DriverEntry returned success without DRIVER_OBJECT\n",
                consumer_name);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        return 1;
    }
    stop.driver_object = start.driver_object;
    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                     (long)(uintptr_t)&stop)) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        perror(consumer_name);
        return 1;
    }
    if (!stop.unload_called) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "%s did not invoke its registered DriverUnload\n",
                consumer_name);
        return 1;
    }
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    fprintf(stderr, "%s DriverUnload passed\n", consumer_name);
    fflush(stderr);
    if (combined_mode) {
        acpi_stop.driver_object = acpi_start.driver_object;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&acpi_stop) ||
            !acpi_stop.unload_called) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "acpi.sys DriverUnload failed\n");
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "acpi.sys DriverUnload passed\n");
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    }
    /* Consumers release callbacks before provider images are unloaded. */
    if (image_ids[6]) {
        if (unload_image(fd, &image_ids[6], stage_names[6]))
            return 1;
        fprintf(stderr, "%s unload passed\n", stage_names[6]);
        fflush(stderr);
    }
    if (image_ids[4]) {
        if (unload_image(fd, &image_ids[4], stage_names[4]))
            return 1;
        fprintf(stderr, "%s unload passed\n", stage_names[4]);
        fflush(stderr);
    }
    for (int index = 5; index >= 0; --index) {
        if (index == 4)
            continue;
        if ((index == 3 && !acpi_mode && !pci_mode) ||
            (index == 5 && !pshed_mode) || !image_ids[index])
            continue;
        if (unload_image(fd, &image_ids[index], stage_names[index]))
            return 1;
        fprintf(stderr, "%s unload passed\n", stage_names[index]);
        fflush(stderr);
    }
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    munmap(gateway, 4096);
    close(fd);
    free(kernel_data);
    free(hal_data);
    free(wmilib_data);
    free(wpp_data);
    free(partmgr_data);
    free(pshed_data);
    free(pci_data);
    free(em_data);
    (void)start;
    return 0;
}
