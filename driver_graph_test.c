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
                               partmgr = {};
    struct whisky_ntmm_unicode_string driver_name = {}, registry_path = {};
    struct whisky_ntmm_driver_start start = {};
    struct whisky_ntmm_driver_stop stop = {};
    __u64 image_ids[5] = {};
    const char *stage_names[5] = {
        "ntoskrnl.exe", "hal.dll", "wmilib.sys", "WppRecorder.sys", "partmgr.sys"
    };
    struct whisky_ntmm_pe_load *images[5];
    void *kernel_data = NULL, *hal_data = NULL, *wmilib_data = NULL,
         *wpp_data = NULL, *partmgr_data = NULL;
    size_t kernel_size, hal_size, wmilib_size, wpp_size = 0, partmgr_size;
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
    const char *consumer_name;
    const char *consumer_image_path;
    const char *windows_root;
    int fd;
    void *gateway;
    struct stat volume_stat;

    if (argc != 6 && argc != 7) {
        fprintf(stderr, "usage: %s ntoskrnl.exe hal.dll wmilib.sys partmgr.sys windows-root\n"
                "       %s ntoskrnl.exe hal.dll wmilib.sys WppRecorder.sys DRIVER.sys windows-root\n",
                argv[0], argv[0]);
        return 2;
    }
    acpi_mode = argc == 7;
    pci_mode = acpi_mode && strstr(argv[5], "pci.sys") != NULL;
    consumer_name = !acpi_mode ? "partmgr.sys" :
                    pci_mode ? "pci.sys" : "acpi.sys";
    consumer_image_path = !acpi_mode ?
        "\\SystemRoot\\System32\\drivers\\partmgr.sys" :
        pci_mode ? "\\SystemRoot\\System32\\drivers\\pci.sys" :
                   "\\SystemRoot\\System32\\drivers\\acpi.sys";
    windows_root = acpi_mode ? argv[6] : argv[5];
    stage_names[4] = consumer_name;
    read_image(argv[1], &kernel_data, &kernel_size);
    read_image(argv[2], &hal_data, &hal_size);
    read_image(argv[3], &wmilib_data, &wmilib_size);
    if (acpi_mode) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "reading WppRecorder %s\n", argv[4]);
        fflush(stderr);
        read_image(argv[4], &wpp_data, &wpp_size);
        fprintf(stderr, "reading %s %s\n", consumer_name, argv[5]);
        fflush(stderr);
        read_image(argv[5], &partmgr_data, &partmgr_size);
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
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    trace_progress("staging export providers\n");
    stage(fd, gateway, "ntoskrnl.exe", kernel_data, kernel_size,
          WHISKY_NTMM_PE_EXPORT_PROVIDER, &kernel,
          "\\SystemRoot\\System32\\ntoskrnl.exe");
    stage(fd, gateway, "hal.dll", hal_data, hal_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER, &hal,
          "\\SystemRoot\\System32\\hal.dll");
    run_boot_phase(fd, gateway, 7);
    stage(fd, gateway, "wmilib.sys", wmilib_data, wmilib_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
              WHISKY_NTMM_PE_EXECUTABLE, &wmilib,
              "\\SystemRoot\\System32\\drivers\\wmilib.sys");
    if (acpi_mode)
        stage(fd, gateway, "WppRecorder.sys", wpp_data, wpp_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE, &wpp,
                  "\\SystemRoot\\System32\\drivers\\WppRecorder.sys");
    stage(fd, gateway, consumer_name,
          partmgr_data, partmgr_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE, &partmgr,
          consumer_image_path);
    images[0] = &kernel;
    images[1] = &hal;
    images[2] = &wmilib;
    images[3] = &wpp;
    images[4] = &partmgr;
    for (unsigned int index = 0; index < 5; ++index)
        image_ids[index] = images[index]->image_id;
    if (!acpi_mode && !pci_mode)
        stage_registry_value(fd, gateway);

    memset(&driver_name, 0, sizeof(driver_name));
    driver_name.length = acpi_mode ? sizeof(acpi_driver_name) - sizeof(uint16_t) :
                         pci_mode ? sizeof(pci_driver_name) - sizeof(uint16_t) :
                                    sizeof(driver_name_buffer) - sizeof(uint16_t);
    driver_name.maximum_length = acpi_mode ? sizeof(acpi_driver_name) :
                                 pci_mode ? sizeof(pci_driver_name) :
                                            sizeof(driver_name_buffer);
    driver_name.buffer = (uintptr_t)(acpi_mode ? acpi_driver_name :
                                     pci_mode ? pci_driver_name :
                                                driver_name_buffer);
    memset(&registry_path, 0, sizeof(registry_path));
    registry_path.length = acpi_mode ? sizeof(acpi_registry_path) - sizeof(uint16_t) :
                           pci_mode ? sizeof(pci_registry_path) - sizeof(uint16_t) :
                                      sizeof(registry_buffer) - sizeof(uint16_t);
    registry_path.maximum_length = acpi_mode ? sizeof(acpi_registry_path) :
                                  pci_mode ? sizeof(pci_registry_path) :
                                             sizeof(registry_buffer);
    registry_path.buffer = (uintptr_t)(acpi_mode ? acpi_registry_path :
                                       pci_mode ? pci_registry_path :
                                                  registry_buffer);
    start.image_id = partmgr.image_id;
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
    for (int index = 4; index >= 0; --index) {
        if ((index == 3 && !acpi_mode) || !image_ids[index])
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
    (void)start;
    return 0;
}
