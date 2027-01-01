#define _GNU_SOURCE
#include "whisky_ntmm.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/prctl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile unsigned char selector;

/* Check while the creator still owns its mm. Process exit would hide an
 * orphaned ALPC view. Object deletion may still be on the release queue. */
static bool alpc_views_drained(void)
{
    for (unsigned int attempt = 0; attempt < 200; ++attempt) {
        FILE *maps = fopen("/proc/self/maps", "r");
        char *line = NULL;
        size_t capacity = 0;
        bool found = false;

        if (!maps) {
            perror("open process maps");
            return false;
        }
        while (getline(&line, &capacity, maps) >= 0) {
            if (strstr(line, "whisky_alpc_section")) {
                found = true;
                break;
            }
        }
        free(line);
        bool complete = feof(maps) && !ferror(maps);
        fclose(maps);
        if (!found)
            return complete;
        usleep(10000);
    }
    fprintf(stderr, "ALPC view still mapped after driver teardown\n");
    return false;
}

static int read_firmware_field(const char *entry, const char *field,
                               char *value, size_t capacity)
{
    char path[512];
    FILE *file;
    int result;

    if (snprintf(path, sizeof(path), "/sys/firmware/memmap/%s/%s",
                 entry, field) >= (int)sizeof(path))
        return -1;
    file = fopen(path, "r");
    if (!file)
        return -1;
    result = fgets(value, capacity, file) ? 0 : -1;
    fclose(file);
    if (!result)
        value[strcspn(value, "\r\n")] = 0;
    return result;
}

static int compare_firmware_ranges(const void *left, const void *right)
{
    const struct whisky_ntmm_firmware_range *a = left;
    const struct whisky_ntmm_firmware_range *b = right;

    return (a->address > b->address) - (a->address < b->address);
}

static unsigned read_firmware_ranges(struct whisky_ntmm_firmware_range *ranges)
{
    DIR *directory = opendir("/sys/firmware/memmap");
    struct dirent *entry;
    unsigned count = 0;

    if (!directory)
        return 0;
    while ((entry = readdir(directory))) {
        char start[32], end[32], type[64];
        char *tail;
        uint64_t first, last;

        if (entry->d_name[0] == '.')
            continue;
        if (count == WHISKY_NTMM_FIRMWARE_MAX_RANGES ||
            read_firmware_field(entry->d_name, "start", start, sizeof(start)) ||
            read_firmware_field(entry->d_name, "end", end, sizeof(end)) ||
            read_firmware_field(entry->d_name, "type", type, sizeof(type)))
            goto fail;
        errno = 0;
        first = strtoull(start, &tail, 0);
        if (errno || tail == start || *tail)
            goto fail;
        last = strtoull(end, &tail, 0);
        if (errno || tail == end || *tail || last < first || last - first == UINT64_MAX)
            goto fail;
        ranges[count++] = (struct whisky_ntmm_firmware_range){
            .address = first,
            .length = last - first + 1,
            .type = !strcmp(type, "System RAM") ? 1 :
                    !strcmp(type, "ACPI Tables") ? 3 :
                    !strcmp(type, "ACPI Non-volatile Storage") ? 4 :
                    !strcmp(type, "Unusable memory") ? 5 : 2,
        };
    }
    closedir(directory);
    qsort(ranges, count, sizeof(*ranges), compare_firmware_ranges);
    return count;
fail:
    closedir(directory);
    return 0;
}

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
        '\\','S','y','s','t','e','m','\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t',
        '\\','S','e','r','v','i','c','e',
        's','\\','p','a','r','t','m','g','r','\\','P','a','r','a','m','e','t','e','r','s'
    };
    static const uint16_t value_name[] = { 'S','a','n','P','o','l','i','c','y' };
    uint32_t san_policy = 1;
    struct whisky_ntmm_registry_value value = {
        .key_path = (uintptr_t)key_path,
        .key_path_length = sizeof(key_path),
        .value_name = (uintptr_t)value_name,
        .value_name_length = sizeof(value_name),
        .type = 4,
        .data = (uintptr_t)&san_policy,
        .data_length = sizeof(san_policy),
    };

    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                     (long)(uintptr_t)&value)) {
        perror("registry set");
        exit(EXIT_FAILURE);
    }
}

static void stage_registry_dword(int fd, void *gateway,
                                 const uint16_t *key_path,
                                 size_t key_path_size,
                                 const uint16_t *value_name,
                                 size_t value_name_size, uint32_t data)
{
    struct whisky_ntmm_registry_value value = {
        .key_path = (uintptr_t)key_path,
        .key_path_length = key_path_size - sizeof(uint16_t),
        .value_name = (uintptr_t)value_name,
        .value_name_length = value_name_size - sizeof(uint16_t),
        .type = 4,
        .data = (uintptr_t)&data,
        .data_length = sizeof(data),
    };

    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                     (long)(uintptr_t)&value)) {
        perror("stage diagnostic Registry value");
        exit(EXIT_FAILURE);
    }
}

static void stage_wdf_diagnostics(int fd, void *gateway)
{
    static const uint16_t wdf_key[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Wdf\\Kmdf\\Diagnostics";
    static const uint16_t wdf_value[] = u"DbgPrintOn";
    static const uint16_t filter_key[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Debug Print Filter";
    static const uint16_t filter_value[] = u"DEFAULT";

    stage_registry_dword(fd, gateway, wdf_key, sizeof(wdf_key),
                         wdf_value, sizeof(wdf_value), 1);
    stage_registry_dword(fd, gateway, filter_key, sizeof(filter_key),
                         filter_value, sizeof(filter_value), 8);
}

static int stage_registry_snapshot(int fd, void *gateway, const char *path)
{
    struct whisky_ntmm_registry_snapshot request = {};
    size_t capacity = 0, used = 0;
    unsigned char *bytes = NULL;
    FILE *file;
    long rc;
    int result = -1;

    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    file = fopen(path, "rb");
    if (!file) {
        perror(path);
        goto out;
    }
    /* Preserve stream input. Finish all file I/O before sending a single
     * immutable snapshot to the Executive, including the metadata tail. */
    for (;;) {
        if (capacity == used) {
            size_t next = capacity ? capacity * 2 : 65536;
            unsigned char *larger;

            if (next <= capacity) {
                fprintf(stderr, "Registry snapshot exceeds addressable memory\n");
                goto out;
            }
            larger = realloc(bytes, next);
            if (!larger) {
                perror("allocate Registry snapshot");
                goto out;
            }
            bytes = larger;
            capacity = next;
        }
        used += fread(bytes + used, 1, capacity - used, file);
        if (ferror(file)) {
            perror("read Registry snapshot");
            goto out;
        }
        if (feof(file))
            break;
    }
    if (fclose(file)) {
        file = NULL;
        perror("close Registry snapshot");
        goto out;
    }
    file = NULL;
    fputs("staging active SYSTEM Registry branches\n", stderr);
    fflush(stderr);
    request.bytes = (uintptr_t)bytes;
    request.length = used;
    rc = gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SNAPSHOT,
                      (long)(uintptr_t)&request);
    if (rc) {
        fprintf(stderr, "Registry snapshot failed (%ld, %s)\n", rc,
                rc < 0 ? strerror((int)-rc) : "unexpected result");
        goto out;
    }
    result = 0;
out:
    free(bytes);
    if (file)
        fclose(file);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    return result;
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

static void read_driver_image(const char *windows_root, const char *name,
                              void **data, size_t *size)
{
    char path[PATH_MAX];
    int length;

    length = snprintf(path, sizeof(path), "%s/System32/drivers/%s",
                      windows_root, name);
    if (length < 0 || length >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        fprintf(stderr, "%s: driver image path is too long\n", name);
        exit(EXIT_FAILURE);
    }
    if (access(path, R_OK)) {
        length = snprintf(path, sizeof(path), "%s/%s", windows_root, name);
        if (length < 0 || length >= (int)sizeof(path)) {
            errno = ENAMETOOLONG;
            fprintf(stderr, "%s: driver image path is too long\n", name);
            exit(EXIT_FAILURE);
        }
    }
    read_image(path, data, size);
}

static int compile_em_inf(const char *inf_path, void **data_out,
                          size_t *size_out)
{
    int pipe_fd[2];
    pid_t child;
    char executable[PATH_MAX];
    char compiler[PATH_MAX];
    ssize_t executable_length;
    size_t used = 0;
    size_t capacity = 64 * 1024;
    void *compiled;
    int child_status;

    *data_out = NULL;
    *size_out = 0;
    executable_length = readlink("/proc/self/exe", executable,
                                 sizeof(executable) - 1);
    if (executable_length <= 0 ||
        (size_t)executable_length >= sizeof(executable) - 1)
        return -1;
    executable[executable_length] = 0;
    char *separator = strrchr(executable, '/');
    if (!separator)
        return -1;
    separator[1] = 0;
    if (snprintf(compiler, sizeof(compiler), "%sscripts/compile_em_inf.py",
                 executable) >= (int)sizeof(compiler))
        return -1;
    if (pipe2(pipe_fd, O_CLOEXEC))
        return -1;
    compiled = malloc(capacity);
    if (!compiled) {
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        return -1;
    }
    child = fork();
    if (child < 0) {
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        free(compiled);
        return -1;
    }
    if (!child) {
        close(pipe_fd[0]);
        if (dup2(pipe_fd[1], STDOUT_FILENO) < 0)
            _exit(126);
        close(pipe_fd[1]);
        execlp("python3", "python3", compiler, inf_path, (char *)NULL);
        _exit(127);
    }
    close(pipe_fd[1]);
    for (;;) {
        ssize_t count;

        if (used == capacity) {
            size_t new_capacity;
            void *new_compiled;

            if (capacity >= 4 * 1024 * 1024) {
                close(pipe_fd[0]);
                waitpid(child, NULL, 0);
                free(compiled);
                errno = EFBIG;
                return -1;
            }
            new_capacity = capacity * 2;
            if (new_capacity > 4 * 1024 * 1024)
                new_capacity = 4 * 1024 * 1024;
            new_compiled = realloc(compiled, new_capacity);
            if (!new_compiled) {
                close(pipe_fd[0]);
                waitpid(child, NULL, 0);
                free(compiled);
                return -1;
            }
            compiled = new_compiled;
            capacity = new_capacity;
        }
        count = read(pipe_fd[0], (char *)compiled + used, capacity - used);
        if (count == 0)
            break;
        if (count < 0) {
            if (errno == EINTR)
                continue;
            close(pipe_fd[0]);
            waitpid(child, NULL, 0);
            free(compiled);
            return -1;
        }
        used += count;
    }
    close(pipe_fd[0]);
    if (waitpid(child, &child_status, 0) != child ||
        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0 || !used) {
        free(compiled);
        errno = EINVAL;
        return -1;
    }
    *data_out = compiled;
    *size_out = used;
    return 0;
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
        if (result < 0)
            fprintf(stderr, "%s: PE load failed (%s)\n",
                    name, strerror((int)-result));
        fprintf(stderr, "%s: ioctl=%ld imports=%u resolved=%u unresolved=%u executable=%u\n",
                name, result, image->import_count,
                image->resolved_imports, image->unresolved_imports,
                image->executable);
        exit(EXIT_FAILURE);
    }
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    fprintf(stderr, "%s base=%p mapped=%zu executable=%u ibt_landings=%u\n", name,
            (void *)(uintptr_t)image->image_base,
            (size_t)image->mapped_size, image->executable,
            image->ibt_landing_count);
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

/* Registry import can fail after provider publication. Release only images
 * acquired by this invocation, in reverse dependency order, before dropping
 * the dispatch registration. Preserve the original failure on every path. */
static int registry_stage_failure(int fd, struct whisky_ntmm_pe_load *kernel,
                                  struct whisky_ntmm_pe_load *hal,
                                  struct whisky_ntmm_pe_load *wmilib)
{
    int failed = 0;

    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (wmilib->image_id && unload_image(fd, &wmilib->image_id, "wmilib.sys"))
        failed = 1;
    if (hal->image_id && unload_image(fd, &hal->image_id, "hal.dll"))
        failed = 1;
    if (kernel->image_id && unload_image(fd, &kernel->image_id, "ntoskrnl.exe"))
        failed = 1;
    if (ioctl(fd, WHISKY_NTMM_PNP_DRAIN, 0)) {
        perror("drain PnP actions after Registry failure");
        failed = 1;
    }
    if (ioctl(fd, WHISKY_NTMM_UNREGISTER, 0)) {
        perror("unregister after Registry failure");
        failed = 1;
    }
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0)) {
        perror("restore dispatch after Registry failure");
        failed = 1;
    }
    fprintf(stderr, "Registry import failed, provider cleanup %s\n",
            failed ? "failed" : "complete");
    return EXIT_FAILURE;
}

static int start_boot_services(int fd, void *gateway, const char *sequence,
                               const char *windows_root)
{
    char *services, *cursor, *service;

    if (!sequence || !*sequence)
        return 0;
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    services = strdup(sequence);
    if (!services)
        return -1;
    cursor = services;
    while ((service = strsep(&cursor, ","))) {
        char module_name[260], image_path[320];
        char driver_path[272], registry_path[340];
        uint16_t driver_text[272], registry_text[340];
        struct whisky_ntmm_unicode_string driver_name, registry_name;
        struct whisky_ntmm_pe_load image;
        struct whisky_ntmm_driver_start request = {};
        void *data = NULL;
        size_t size = 0, chars;
        long result;

        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        chars = strlen(service);
        if (!chars || chars > 255 || strspn(service,
            "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_.-") != chars) {
            fprintf(stderr, "invalid boot service sequence member %s\n", service);
            goto fail;
        }
        snprintf(module_name, sizeof(module_name), "%s.sys", service);
        snprintf(image_path, sizeof(image_path),
                 "\\SystemRoot\\System32\\drivers\\%s", module_name);
        snprintf(driver_path, sizeof(driver_path), "\\Driver\\%s", service);
        snprintf(registry_path, sizeof(registry_path),
                 "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", service);
        read_driver_image(windows_root, module_name, &data, &size);
        stage(fd, gateway, module_name, data, size,
            WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE |
                WHISKY_NTMM_PE_EXPORT_PROVIDER, &image, image_path);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        free(data);
        chars = strlen(driver_path);
        for (size_t index = 0; index <= chars; ++index)
            driver_text[index] = (unsigned char)driver_path[index];
        driver_name = (struct whisky_ntmm_unicode_string){
            .length = chars * sizeof(uint16_t),
            .maximum_length = (chars + 1) * sizeof(uint16_t),
            .buffer = (uintptr_t)driver_text,
        };
        chars = strlen(registry_path);
        for (size_t index = 0; index <= chars; ++index)
            registry_text[index] = (unsigned char)registry_path[index];
        registry_name = (struct whisky_ntmm_unicode_string){
            .length = chars * sizeof(uint16_t),
            .maximum_length = (chars + 1) * sizeof(uint16_t),
            .buffer = (uintptr_t)registry_text,
        };
        request.image_id = image.image_id;
        request.driver_name = (uintptr_t)&driver_name;
        request.registry_path = (uintptr_t)&registry_name;
        request.flags = WHISKY_NTMM_DRIVER_START_SYSTEM;
        fprintf(stderr, "starting boot service %s image=%llu\n", service,
                (unsigned long long)image.image_id);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        result = gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                              (long)(uintptr_t)&request);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "%s DriverEntry returned 0x%08x object=%p ioctl=%ld\n",
                service, request.entry_status,
                (void *)(uintptr_t)request.driver_object, result);
        if (result || (int32_t)request.entry_status < 0 || !request.driver_object)
            goto fail;
    }
    free(services);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    return 0;
fail:
    free(services);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    return -1;
}

static void start_unload_fixture_target(
    int fd, void *gateway, const char *name, void *data, size_t size,
    const uint16_t *driver, size_t driver_size, const uint16_t *key, size_t key_size,
    struct whisky_ntmm_pe_load *image, struct whisky_ntmm_driver_start *start)
{
    char image_path[320];
    struct whisky_ntmm_unicode_string driver_name = {
        .length = driver_size - sizeof(uint16_t), .maximum_length = driver_size,
        .buffer = (uintptr_t)driver,
    };
    struct whisky_ntmm_unicode_string registry_name = {
        .length = key_size - sizeof(uint16_t), .maximum_length = key_size,
        .buffer = (uintptr_t)key,
    };

    snprintf(image_path, sizeof(image_path), "\\SystemRoot\\System32\\drivers\\%s", name);
    stage(fd, gateway, name, data, size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE, image, image_path);
    start->image_id = image->image_id;
    start->driver_name = (uintptr_t)&driver_name;
    start->registry_path = (uintptr_t)&registry_name;
    if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)start) || start->entry_status ||
        !start->driver_object) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "%s unload target start status=0x%08x\n", name,
                start->entry_status);
        exit(EXIT_FAILURE);
    }
}

struct staged_provider {
    struct staged_provider *previous;
    __u64 image_id;
    char name[256];
};

static int stage_boot_providers(int fd, void *gateway, const char *sequence,
                                const char *windows_root,
                                struct staged_provider **providers)
{
    char *names, *cursor, *name;

    if (!sequence || !*sequence)
        return 0;
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    names = strdup(sequence);
    if (!names)
        return -1;
    cursor = names;
    while ((name = strsep(&cursor, ","))) {
        struct whisky_ntmm_pe_load image;
        struct staged_provider *provider;
        char image_path[320];
        void *data = NULL;
        size_t size = 0, length = strlen(name);

        if (!length || length >= sizeof(provider->name) ||
            !strcmp(name, ".") || !strcmp(name, "..") ||
            strspn(name, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_.-") != length) {
            fprintf(stderr, "invalid boot provider %s\n", name);
            goto fail;
        }
        provider = calloc(1, sizeof(*provider));
        if (!provider)
            goto fail;
        memcpy(provider->name, name, length + 1);
        snprintf(image_path, sizeof(image_path),
                 "\\SystemRoot\\System32\\drivers\\%s", name);
        read_driver_image(windows_root, name, &data, &size);
        stage(fd, gateway, name, data, size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE, &image, image_path);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        free(data);
        provider->image_id = image.image_id;
        provider->previous = *providers;
        *providers = provider;
    }
    free(names);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    return 0;
fail:
    free(names);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    return -1;
}

int main(int argc, char **argv)
{
    struct whisky_ntmm_registration registration = {
        .version = WHISKY_NTMM_ABI_VERSION,
    };
    struct whisky_ntmm_pe_load kernel = {}, hal = {}, wmilib = {}, wpp = {},
                               wdfldr = {}, partmgr = {}, pshed = {},
                               pci_second = {}, sleepstudy = {},
                               prerequisite = {}, acpiex = {};
    struct whisky_ntmm_pe_load hal_query_fixture = {}, pnp_fixture = {};
    struct whisky_ntmm_pe_load pci_config_fixture = {};
    struct whisky_ntmm_pe_load rtl_string_fixture = {};
    struct whisky_ntmm_pe_load slist_fixture = {};
    struct whisky_ntmm_pe_load interlocked_list_fixture = {};
    struct whisky_ntmm_unicode_string driver_name = {}, registry_path = {};
    struct whisky_ntmm_driver_start start = {};
    struct whisky_ntmm_driver_stop stop = {};
    struct whisky_ntmm_unicode_string acpi_driver_name_second = {};
    struct whisky_ntmm_unicode_string acpi_registry_path_second = {};
    struct whisky_ntmm_unicode_string pci_driver_name_second = {};
    struct whisky_ntmm_unicode_string pci_registry_path_second = {};
    struct whisky_ntmm_driver_start acpi_start = {};
    struct whisky_ntmm_driver_stop acpi_stop = {};
    struct whisky_ntmm_driver_start pci_start = {};
    struct whisky_ntmm_driver_start prerequisite_start = {};
    struct whisky_ntmm_driver_stop prerequisite_stop = {};
    struct whisky_ntmm_driver_start acpiex_start = {};
    __u64 image_ids[7] = {};
    const char *stage_names[7] = {
        "ntoskrnl.exe", "hal.dll", "wmilib.sys", "WppRecorder.sys",
        "partmgr.sys", "PSHED.DLL", "pci.sys"
    };
    struct whisky_ntmm_pe_load *images[7];
    void *kernel_data = NULL, *hal_data = NULL, *wmilib_data = NULL,
         *wpp_data = NULL, *partmgr_data = NULL, *pshed_data = NULL,
         *wdfldr_data = NULL, *sleepstudy_data = NULL, *prerequisite_data = NULL,
         *pci_data = NULL, *acpiex_data = NULL, *em_data = NULL,
         *hal_query_fixture_data = NULL,
         *pnp_fixture_data = NULL, *pci_config_fixture_data = NULL,
         *rtl_string_fixture_data = NULL, *slist_fixture_data = NULL,
         *interlocked_list_fixture_data = NULL;
    size_t kernel_size, hal_size, wmilib_size, wpp_size = 0, partmgr_size;
    size_t pshed_size = 0, wdfldr_size = 0, sleepstudy_size = 0,
           prerequisite_size = 0, pci_size = 0, acpiex_size = 0, em_size = 0;
    size_t hal_query_fixture_size = 0, pnp_fixture_size = 0;
    size_t pci_config_fixture_size = 0;
    size_t rtl_string_fixture_size = 0;
    size_t slist_fixture_size = 0;
    size_t interlocked_list_fixture_size = 0;
    struct whisky_ntmm_em_database em_database = {};
    const char *em_database_path = getenv("WHISKY_EM_DATABASE");
    const char *hal_query_fixture_path = getenv("WHISKY_HAL_QUERY_FIXTURE");
    const char *pnp_fixture_path = getenv("WHISKY_PNP_FIXTURE");
    const char *pci_config_fixture_path = getenv("WHISKY_PCI_CONFIG_FIXTURE");
    const char *rtl_string_fixture_path = getenv("WHISKY_RTL_STRING_FIXTURE");
    const char *slist_fixture_path = getenv("WHISKY_SLIST_FIXTURE");
    const char *interlocked_list_fixture_path =
        getenv("WHISKY_INTERLOCKED_LIST_FIXTURE");
    __u64 hal_query_fixture_image_id = 0;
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
    uint16_t acpiex_driver_name[] = u"\\Driver\\AcpiEx";
    uint16_t acpiex_registry_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\AcpiEx";
    struct whisky_ntmm_unicode_string acpiex_name = {
        .length = sizeof(acpiex_driver_name) - sizeof(uint16_t),
        .maximum_length = sizeof(acpiex_driver_name),
        .buffer = (uintptr_t)acpiex_driver_name,
    };
    struct whisky_ntmm_unicode_string acpiex_service_path = {
        .length = sizeof(acpiex_registry_path) - sizeof(uint16_t),
        .maximum_length = sizeof(acpiex_registry_path),
        .buffer = (uintptr_t)acpiex_registry_path,
    };
    bool acpi_mode;
    bool pci_mode;
    bool pshed_mode;
    bool registry_snapshot_mode;
    bool combined_mode;
    const char *core_services = getenv("WHISKY_BOOT_CORE_SERVICES");
    bool unload_fixture = getenv("WHISKY_DRIVER_UNLOAD_FIXTURE") != NULL;
    struct whisky_ntmm_pe_load unload_target = {};
    struct whisky_ntmm_pe_load unload_pnp_target = {};
    struct whisky_ntmm_driver_stop unload_pnp_stop = {};
    const char *services_before_pci = getenv("WHISKY_BOOT_BEFORE_PCI");
    const char *services_after_pci = getenv("WHISKY_BOOT_AFTER_PCI");
    const char *provider_sequence = getenv("WHISKY_BOOT_PROVIDERS");
    struct staged_provider *extra_providers = NULL;
    bool start_acpiex = getenv("WHISKY_START_ACPIEX") != NULL;
    const char *service = getenv("WHISKY_BOOT_SERVICE");
    const char *prerequisite_service = getenv("WHISKY_BOOT_PREREQUISITE");
    bool keep_running = getenv("WHISKY_KEEP_BOOT_SERVICE") != NULL;
    bool defer_prerequisite_start =
        getenv("WHISKY_DEFER_BOOT_PREREQUISITE") != NULL;
    bool bind_firmware = getenv("WHISKY_BIND_FIRMWARE") != NULL;
    bool start_firmware = getenv("WHISKY_START_FIRMWARE") != NULL;
    const char *firmware_snapshot = getenv("WHISKY_FIRMWARE_REGISTRY");
    char module_name[260], image_path[320], consumer_image_path_storage[320];
    char service_path[320], object_name[272];
    uint16_t prerequisite_name[] = u"\\Driver\\Wdf01000";
    uint16_t prerequisite_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Wdf01000";
    struct whisky_ntmm_unicode_string prerequisite_driver_name = {
        .length = sizeof(prerequisite_name) - sizeof(uint16_t),
        .maximum_length = sizeof(prerequisite_name),
        .buffer = (uintptr_t)prerequisite_name,
    };
    struct whisky_ntmm_unicode_string prerequisite_registry_path = {
        .length = sizeof(prerequisite_path) - sizeof(uint16_t),
        .maximum_length = sizeof(prerequisite_path),
        .buffer = (uintptr_t)prerequisite_path,
    };
    uint16_t service_path_utf16[320], object_name_utf16[272];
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
    if ((core_services || services_before_pci || services_after_pci) &&
        (!combined_mode || !keep_running)) {
        fprintf(stderr, "ordered boot services require a resident combined graph\n");
        return 2;
    }
    if (start_acpiex && (!combined_mode || !keep_running)) {
        fprintf(stderr,
                "WHISKY_START_ACPIEX requires a combined boot graph kept resident\n");
        return 2;
    }
    registry_snapshot_mode = !service && argc == 7 &&
                             strstr(argv[4], "WppRecorder.sys") == NULL;
    acpi_mode = (!service && argc >= 7 && !registry_snapshot_mode) ||
                (service && !strcmp(service, "acpi"));
    pshed_mode = argc >= 8;
    pci_mode = combined_mode ||
               (acpi_mode && strstr(argv[5], "pci.sys") != NULL) || pshed_mode;
    if (keep_running && !service && !bind_firmware) {
        fprintf(stderr, "WHISKY_KEEP_BOOT_SERVICE requires a boot-driver graph\n");
        return 2;
    }
    if (prerequisite_service &&
        (!service || strcmp(prerequisite_service, "wdf01000"))) {
        fprintf(stderr, "WHISKY_BOOT_PREREQUISITE currently supports wdf01000 for a single service graph\n");
        return 2;
    }
    if ((start_firmware && !bind_firmware) ||
        (bind_firmware && (!acpi_mode || (pci_mode && !combined_mode)))) {
        fprintf(stderr, "WHISKY_BIND_FIRMWARE requires an ACPI graph\n");
        return 2;
    }
    consumer_name = pci_mode ? "pci.sys" :
                    acpi_mode ? "acpi.sys" : "partmgr.sys";
    consumer_image_path = pci_mode ?
        "\\SystemRoot\\System32\\drivers\\pci.sys" :
        acpi_mode ? "\\SystemRoot\\System32\\drivers\\acpi.sys" :
                    "\\SystemRoot\\System32\\drivers\\partmgr.sys";
    windows_root = service ? argv[5] : combined_mode ? argv[8] :
                   pshed_mode ? argv[7] : acpi_mode ? argv[6] : argv[5];
    if (argc == 9)
        registry_snapshot = argv[8];
    else if (combined_mode)
        registry_snapshot = argv[9];
    else if (registry_snapshot_mode || service)
        registry_snapshot = argv[6];
    if (bind_firmware && firmware_snapshot)
        registry_snapshot = firmware_snapshot;
    if (service) {
        size_t length = strlen(service);

        if ((!registry_snapshot_mode && !service) || !length || length > 255 ||
            strspn(service, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    "abcdefghijklmnopqrstuvwxyz_.-") != length) {
            fprintf(stderr, "WHISKY_BOOT_SERVICE requires a service name and the single-driver form with a Registry snapshot\n");
            return 2;
        }
        snprintf(module_name, sizeof(module_name), "%s.sys", service);
        snprintf(image_path, sizeof(image_path),
                 "\\SystemRoot\\System32\\drivers\\%s", module_name);
        snprintf(object_name, sizeof(object_name), "\\Driver\\%s", service);
        snprintf(service_path, sizeof(service_path),
                 "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s",
                 service);
        consumer_name = module_name;
        snprintf(consumer_image_path_storage,
                 sizeof(consumer_image_path_storage),
                 "\\SystemRoot\\System32\\drivers\\%s", module_name);
        consumer_image_path = consumer_image_path_storage;
    }
    stage_names[4] = consumer_name;
    read_image(argv[1], &kernel_data, &kernel_size);
    read_image(argv[2], &hal_data, &hal_size);
    read_image(argv[3], &wmilib_data, &wmilib_size);
    if (em_database_path && compile_em_inf(em_database_path,
                                           &em_data, &em_size)) {
        perror("compile userspace Executive Metrics INF");
        return 1;
    }
    if (hal_query_fixture_path)
        read_image(hal_query_fixture_path, &hal_query_fixture_data,
                   &hal_query_fixture_size);
    if (pnp_fixture_path)
        read_image(pnp_fixture_path, &pnp_fixture_data, &pnp_fixture_size);
    if (pci_config_fixture_path)
        read_image(pci_config_fixture_path, &pci_config_fixture_data,
                   &pci_config_fixture_size);
    if (rtl_string_fixture_path)
        read_image(rtl_string_fixture_path, &rtl_string_fixture_data,
                   &rtl_string_fixture_size);
    if (slist_fixture_path)
        read_image(slist_fixture_path, &slist_fixture_data,
                   &slist_fixture_size);
    if (interlocked_list_fixture_path)
        read_image(interlocked_list_fixture_path, &interlocked_list_fixture_data,
                   &interlocked_list_fixture_size);
    if (acpi_mode || pshed_mode || service) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (service) {
            read_driver_image(windows_root, "WppRecorder.sys",
                              &wpp_data, &wpp_size);
            read_driver_image(windows_root, "WdfLdr.sys",
                              &wdfldr_data, &wdfldr_size);
            read_driver_image(windows_root, "SleepStudyHelper.sys",
                              &sleepstudy_data, &sleepstudy_size);
            if (prerequisite_service) {
                read_driver_image(windows_root, "Wdf01000.sys",
                                  &prerequisite_data, &prerequisite_size);
            }
        } else {
            fprintf(stderr, "reading WppRecorder %s\n", argv[4]);
            fflush(stderr);
            read_image(argv[4], &wpp_data, &wpp_size);
        }
        if (pshed_mode)
            read_image(argv[5], &pshed_data, &pshed_size);
        if (combined_mode) {
            fprintf(stderr, "reading acpi.sys %s\n", argv[6]);
            fflush(stderr);
            read_image(argv[6], &partmgr_data, &partmgr_size);
            fprintf(stderr, "reading pci.sys %s\n", argv[7]);
            fflush(stderr);
            read_image(argv[7], &pci_data, &pci_size);
            if (start_acpiex) {
                read_driver_image(windows_root, "WdfLdr.sys",
                                  &wdfldr_data, &wdfldr_size);
                read_driver_image(windows_root, "SleepStudyHelper.sys",
                                  &sleepstudy_data, &sleepstudy_size);
                read_driver_image(windows_root, "Wdf01000.sys",
                                  &prerequisite_data, &prerequisite_size);
                read_driver_image(windows_root, "acpiex.sys",
                                  &acpiex_data, &acpiex_size);
            }
        } else {
            const char *consumer_path = service ? argv[4] :
                                        pshed_mode ? argv[6] : argv[5];

            fprintf(stderr, "reading %s %s\n", consumer_name,
                    consumer_path);
            fflush(stderr);
            read_image(consumer_path, &partmgr_data, &partmgr_size);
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
    if (getenv("WHISKY_STANDALONE_PE")) {
        stage_boot_volume(fd, gateway, &volume_stat);
        if (getenv("WHISKY_STANDALONE_HAL")) {
            stage(fd, gateway, "ntoskrnl.exe", kernel_data, kernel_size,
                  WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER,
                  &kernel, "\\SystemRoot\\System32\\ntoskrnl.exe");
            stage(fd, gateway, "hal.dll", hal_data, hal_size,
                  WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER,
                  &hal, "\\SystemRoot\\System32\\hal.dll");
            stage(fd, gateway, "wmilib.sys", wmilib_data, wmilib_size,
                  WHISKY_NTMM_PE_KERNEL_IMAGE |
                      WHISKY_NTMM_PE_EXPORT_PROVIDER |
                      WHISKY_NTMM_PE_EXECUTABLE,
                  &wmilib, "\\SystemRoot\\System32\\drivers\\wmilib.sys");
        }
        if (registry_snapshot && stage_registry_snapshot(fd, gateway, registry_snapshot))
            return registry_stage_failure(fd, &kernel, &hal, &wmilib);
        if (getenv("WHISKY_STANDALONE_PSHED")) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            read_image(getenv("WHISKY_STANDALONE_PSHED"), &pshed_data, &pshed_size);
            stage(fd, gateway, "PSHED.DLL", pshed_data, pshed_size,
                  WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE, &pshed, "\\SystemRoot\\System32\\PSHED.DLL");
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            free(pshed_data);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        }
        /* A staged provider and an initialized HAL are distinct states.
         * Keep the pre-init path available to semantic fixtures. */
        if (getenv("WHISKY_STANDALONE_HAL_PHASE7")) {
            if (!getenv("WHISKY_STANDALONE_HAL")) {
                fprintf(stderr, "HAL phase 7 requires staged HAL providers\n");
                return 1;
            }
            run_boot_phase(fd, gateway, 7);
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        struct whisky_ntmm_pe_load fixture = {
            .image = (uintptr_t)partmgr_data,
            .size = partmgr_size,
            .flags = WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
        };
        static const uint16_t name[] = u"\\Driver\\WhiskyStandalone";
        static const uint16_t service_path[] =
            u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\WhiskyStandalone";
        struct whisky_ntmm_unicode_string object_name = {
            .length = sizeof(name) - sizeof(name[0]),
            .maximum_length = sizeof(name),
            .buffer = (uintptr_t)name,
        };
        struct whisky_ntmm_unicode_string service_key = {
            .length = sizeof(service_path) - sizeof(service_path[0]),
            .maximum_length = sizeof(service_path),
            .buffer = (uintptr_t)service_path,
        };
        const char *image_kind = getenv("WHISKY_STANDALONE_IMAGE_KIND");

        if (image_kind) {
            if (!strcmp(image_kind, "auto"))
                fixture.flags = WHISKY_NTMM_PE_EXECUTABLE;
            else if (!strcmp(image_kind, "user"))
                fixture.flags = WHISKY_NTMM_PE_USER_IMAGE |
                                WHISKY_NTMM_PE_EXECUTABLE;
            else if (strcmp(image_kind, "kernel"))
                return 2;
        }
        cpu_set_t host_affinity_before;
        cpu_set_t host_affinity_after;
        bool host_affinity_saved =
            sched_getaffinity(0, sizeof(host_affinity_before),
                              &host_affinity_before) == 0;
        long result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &fixture);
        int load_errno = result < 0 ? errno : 0;
        int rejection = getenv("WHISKY_STANDALONE_DENIED") ? EPERM :
                        getenv("WHISKY_STANDALONE_REJECT") ? EOPNOTSUPP : 0;
        bool passed = false;
        bool host_affinity_restored = false;
        long start_result = -1;
        int start_errno = 0;
        long stop_result = -1;
        int stop_errno = 0;
        long image_unload_result = 0;
        int image_unload_errno = 0;

        if (result < 0 && rejection && errno == rejection) {
            passed = true;
        } else if (!result && !rejection && fixture.executable && !fixture.unresolved_imports) {
            start.image_id = fixture.image_id;
            start.driver_name = (uintptr_t)&object_name;
            if (getenv("WHISKY_STANDALONE_DRIVER_KEY"))
                start.registry_path = (uintptr_t)&service_key;
            if (getenv("WHISKY_STANDALONE_BOOT"))
                start.flags = WHISKY_NTMM_DRIVER_START_SYSTEM;
            start_result = ioctl(fd, WHISKY_NTMM_DRIVER_START, &start);
            start_errno = start_result < 0 ? errno : 0;

            if (!start_result &&
                !start.entry_status && start.driver_object) {
                bool shutdown_passed = true;

                if (getenv("WHISKY_STANDALONE_SHUTDOWN")) {
                    if (ioctl(fd, WHISKY_NTMM_SHUTDOWN_IO,
                              (unsigned long)WHISKY_NTMM_SHUTDOWN_LAST_CHANCE) != -1 ||
                        errno != EINVAL ||
                        ioctl(fd, WHISKY_NTMM_SHUTDOWN_IO,
                              (unsigned long)WHISKY_NTMM_SHUTDOWN_ORDINARY) ||
                        ioctl(fd, WHISKY_NTMM_SHUTDOWN_IO,
                              (unsigned long)WHISKY_NTMM_SHUTDOWN_ORDINARY) ||
                        ioctl(fd, WHISKY_NTMM_SHUTDOWN_IO,
                              (unsigned long)WHISKY_NTMM_SHUTDOWN_LAST_CHANCE) ||
                        ioctl(fd, WHISKY_NTMM_SHUTDOWN_IO,
                              (unsigned long)WHISKY_NTMM_SHUTDOWN_LAST_CHANCE)) {
                        perror("I/O shutdown phases");
                        shutdown_passed = false;
                    }
                }
                stop.driver_object = start.driver_object;
                stop_result = ioctl(fd, WHISKY_NTMM_DRIVER_STOP, &stop);
                stop_errno = stop_result < 0 ? errno : 0;
                passed = shutdown_passed && !stop_result && stop.unload_called;
            } else {
                fprintf(stderr,
                        "Standalone PE DriverEntry failed status=0x%08x object=%p ioctl=%ld\n",
                        start.entry_status,
                        (void *)(uintptr_t)start.driver_object, start_result);
            }
        }
        /* Repeat a full entry/stop on the same mapped image so a fixture
         * can inspect its own storage after Executive driver teardown. */
        if (passed && !rejection && getenv("WHISKY_STANDALONE_RESTART")) {
            struct whisky_ntmm_driver_start again = start;
            struct whisky_ntmm_driver_stop finish = {};
            long entry_rc, close_rc = -1;
            int entry_error, close_error = 0;

            again.entry_status = 0;
            again.driver_object = 0;
            entry_rc = ioctl(fd, WHISKY_NTMM_DRIVER_START, &again);
            entry_error = entry_rc < 0 ? errno : 0;
            if (!entry_rc && !again.entry_status && again.driver_object) {
                finish.driver_object = again.driver_object;
                close_rc = ioctl(fd, WHISKY_NTMM_DRIVER_STOP, &finish);
                close_error = close_rc < 0 ? errno : 0;
            }
            passed = !entry_rc && !again.entry_status && again.driver_object &&
                     !close_rc && finish.unload_called;
            fprintf(stderr, "Standalone restart %s start=%ld/%d entry=%08x "
                    "stop=%ld/%d unload_called=%u\n", passed ? "PASS" : "FAIL",
                    entry_rc, entry_error, again.entry_status, close_rc, close_error,
                    finish.unload_called);
        }
        if (fixture.image_id) {
            image_unload_result = ioctl(fd, WHISKY_NTMM_PE_UNLOAD,
                                        &fixture.image_id);
            image_unload_errno = image_unload_result < 0 ? errno : 0;
        }
        if (image_unload_result)
            passed = false;
        if (pshed.image_id && unload_image(fd, &pshed.image_id, "PSHED.DLL"))
            passed = false;
        if (wmilib.image_id && unload_image(fd, &wmilib.image_id, "wmilib.sys"))
            passed = false;
        if (hal.image_id && unload_image(fd, &hal.image_id, "hal.dll"))
            passed = false;
        if (host_affinity_saved &&
            !sched_getaffinity(0, sizeof(host_affinity_after),
                               &host_affinity_after))
            host_affinity_restored =
                CPU_EQUAL(&host_affinity_before, &host_affinity_after);
        if (!host_affinity_restored)
            passed = false;
        if (kernel.image_id && unload_image(fd, &kernel.image_id, "ntoskrnl.exe"))
            passed = false;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (ioctl(fd, WHISKY_NTMM_PNP_DRAIN, 0)) {
            perror("drain PnP actions");
            passed = false;
        }
        if (ioctl(fd, WHISKY_NTMM_UNREGISTER, 0) ||
            prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0))
            passed = false;
        if (!alpc_views_drained())
            passed = false;
        printf("Standalone PE %s%s%s %s load=%ld/%d executable=%u unresolved=%u "
               "entry=%08x object=%p start=%ld/%d stop=%ld/%d unload_called=%u "
               "image_unload=%ld/%d host_mask_restored=%u\n",
               rejection ? "rejection" : "lifecycle", image_kind ? " " : "",
               image_kind ?: "", passed ? "PASS" : "FAIL", result, load_errno,
               fixture.executable, fixture.unresolved_imports, start.entry_status,
               (void *)(uintptr_t)start.driver_object, start_result, start_errno,
               stop_result, stop_errno, stop.unload_called, image_unload_result,
               image_unload_errno, host_affinity_restored);
        return passed ? 0 : 1;
    }
    if (getenv("WHISKY_CHECK_IMPORT_ADMISSION")) {
        static const uint16_t name[] = u"\\Driver\\WhiskyIncomplete";
        struct whisky_ntmm_unicode_string object_name = {
            .length = sizeof(name) - sizeof(name[0]),
            .maximum_length = sizeof(name),
            .buffer = (uintptr_t)name,
        };
        struct whisky_ntmm_pe_load fixture = {
            .image = (uintptr_t)partmgr_data,
            .size = partmgr_size,
            .flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                     WHISKY_NTMM_PE_ALLOW_UNRESOLVED |
                     WHISKY_NTMM_PE_EXECUTABLE,
        };
        long result;
        bool passed;

        stage(fd, gateway, "ntoskrnl.exe", kernel_data, kernel_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER,
              &kernel, "\\SystemRoot\\System32\\ntoskrnl.exe");
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &fixture);
        passed = result < 0 && errno == EOPNOTSUPP && !fixture.image_id;
        if (fixture.image_id && ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &fixture.image_id))
            passed = false;
        fixture.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                        WHISKY_NTMM_PE_ALLOW_UNRESOLVED;
        fixture.image_id = 0;
        result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &fixture);
        if (result || fixture.executable || fixture.import_count != 2 ||
            fixture.unresolved_imports != 1 || fixture.resolved_imports != 1 ||
            !fixture.image_id) {
            passed = false;
        } else {
            start.image_id = fixture.image_id;
            start.driver_name = (uintptr_t)&object_name;
            for (unsigned int flags = 0;
                 flags <= WHISKY_NTMM_DRIVER_START_SYSTEM; ++flags) {
                start.flags = flags;
                result = ioctl(fd, WHISKY_NTMM_DRIVER_START, &start);
                if (result >= 0 || errno != EOPNOTSUPP)
                    passed = false;
            }
        }
        if (fixture.image_id && ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &fixture.image_id))
            passed = false;
        if (ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &kernel.image_id) ||
            ioctl(fd, WHISKY_NTMM_UNREGISTER, 0) ||
            prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0))
            passed = false;
        printf("Incomplete import admission %s\n", passed ? "PASS" : "FAIL");
        return passed ? 0 : 1;
    }
    stage_boot_volume(fd, gateway, &volume_stat);
    if (registry_snapshot && stage_registry_snapshot(fd, gateway, registry_snapshot))
        return registry_stage_failure(fd, &kernel, &hal, &wmilib);
    if (getenv("WHISKY_WDF_DIAGNOSTICS"))
        stage_wdf_diagnostics(fd, gateway);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    trace_progress("staging export providers\n");
    stage(fd, gateway, "ntoskrnl.exe", kernel_data, kernel_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER,
          &kernel,
          "\\SystemRoot\\System32\\ntoskrnl.exe");
    if (em_data) {
        em_database.data = (uintptr_t)em_data;
        em_database.length = em_size;
        em_database.format_version = WHISKY_NTMM_EM_WIRE_VERSION;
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
        trace_progress("loaded compiled NT Executive Metrics data\n");
    }
    stage(fd, gateway, "hal.dll", hal_data, hal_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER, &hal,
          "\\SystemRoot\\System32\\hal.dll");
    run_boot_phase(fd, gateway, 7);
    if (slist_fixture_data) {
        static const char fixture_module_name[] = "slist_semantic_test.sys";
        static const char fixture_image_path[] =
            "\\SystemRoot\\System32\\drivers\\slist_semantic_test.sys";
        static const uint16_t fixture_driver_name[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'l', 'i',
            's', 't', 'T', 'e', 's', 't', 0
        };
        struct whisky_ntmm_unicode_string fixture_name = {
            .length = sizeof(fixture_driver_name) - sizeof(uint16_t),
            .maximum_length = sizeof(fixture_driver_name),
            .buffer = (uintptr_t)fixture_driver_name,
        };
        struct whisky_ntmm_driver_start fixture_start = {};
        struct whisky_ntmm_driver_stop fixture_stop = {};
        __u64 fixture_image_id;
        long fixture_stop_result;
        int fixture_unload_result;

        stage(fd, gateway, fixture_module_name, slist_fixture_data,
              slist_fixture_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &slist_fixture, fixture_image_path);
        fixture_image_id = slist_fixture.image_id;
        fixture_start.image_id = fixture_image_id;
        fixture_start.driver_name = (uintptr_t)&fixture_name;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting %s\n", fixture_module_name);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&fixture_start) ||
            (int32_t)fixture_start.entry_status < 0 ||
            !fixture_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "SList semantic fixture failed status=0x%08x\n",
                    fixture_start.entry_status);
            return 1;
        }
        fixture_stop.driver_object = fixture_start.driver_object;
        fixture_stop_result = gateway_call(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&fixture_stop);
        if (fixture_stop_result || !fixture_stop.unload_called) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "SList semantic fixture stop failed result=%ld unload=%u\n",
                    fixture_stop_result, fixture_stop.unload_called);
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fixture_unload_result =
            unload_image(fd, &fixture_image_id, fixture_module_name);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (fixture_unload_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            return 1;
        }
        trace_progress("SList semantic fixture passed\n");
    }
    if (interlocked_list_fixture_data) {
        static const char fixture_module_name[] =
            "interlocked_list_semantic_test.sys";
        static const char fixture_image_path[] =
            "\\SystemRoot\\System32\\drivers\\interlocked_list_semantic_test.sys";
        static const uint16_t fixture_driver_name[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'I', 'n', 't',
            'e', 'r', 'l', 'o', 'c', 'k', 'e', 'd', 'L', 'i', 's', 't',
            'T', 'e', 's', 't', 0
        };
        struct whisky_ntmm_unicode_string fixture_name = {
            .length = sizeof(fixture_driver_name) - sizeof(uint16_t),
            .maximum_length = sizeof(fixture_driver_name),
            .buffer = (uintptr_t)fixture_driver_name,
        };
        struct whisky_ntmm_driver_start fixture_start = {};
        struct whisky_ntmm_driver_stop fixture_stop = {};
        __u64 fixture_image_id;
        long fixture_stop_result;

        stage(fd, gateway, fixture_module_name, interlocked_list_fixture_data,
              interlocked_list_fixture_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &interlocked_list_fixture, fixture_image_path);
        fixture_image_id = interlocked_list_fixture.image_id;
        fixture_start.image_id = fixture_image_id;
        fixture_start.driver_name = (uintptr_t)&fixture_name;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting %s\n", fixture_module_name);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&fixture_start) ||
            (int32_t)fixture_start.entry_status < 0 ||
            !fixture_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "interlocked-list semantic fixture failed status=0x%08x\n",
                    fixture_start.entry_status);
            return 1;
        }
        fixture_stop.driver_object = fixture_start.driver_object;
        fixture_stop_result = gateway_call(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&fixture_stop);
        if (fixture_stop_result || !fixture_stop.unload_called) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "interlocked-list semantic fixture stop failed result=%ld unload=%u\n",
                    fixture_stop_result, fixture_stop.unload_called);
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (unload_image(fd, &fixture_image_id, fixture_module_name))
            return 1;
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        trace_progress("interlocked-list semantic fixture passed\n");
    }
    if (pci_config_fixture_data) {
        static const char fixture_module_name[] = "pci_config_semantic_test.sys";
        static const char fixture_image_path[] =
            "\\SystemRoot\\System32\\drivers\\pci_config_semantic_test.sys";
        static const uint16_t fixture_driver_name[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'P', 'c', 'i',
            'C', 'o', 'n', 'f', 'i', 'g', 'T', 'e', 's', 't', 0
        };
        struct whisky_ntmm_unicode_string fixture_name = {
            .length = sizeof(fixture_driver_name) - sizeof(uint16_t),
            .maximum_length = sizeof(fixture_driver_name),
            .buffer = (uintptr_t)fixture_driver_name,
        };
        struct whisky_ntmm_driver_start fixture_start = {};
        struct whisky_ntmm_driver_stop fixture_stop = {};
        __u64 fixture_image_id;

        stage(fd, gateway, fixture_module_name, pci_config_fixture_data,
              pci_config_fixture_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &pci_config_fixture, fixture_image_path);
        fixture_image_id = pci_config_fixture.image_id;
        fixture_start.image_id = fixture_image_id;
        fixture_start.driver_name = (uintptr_t)&fixture_name;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting %s\n", fixture_module_name);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&fixture_start) ||
            (int32_t)fixture_start.entry_status < 0 ||
            !fixture_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "PCI config fixture failed status=0x%08x\n",
                    fixture_start.entry_status);
            return 1;
        }
        fixture_stop.driver_object = fixture_start.driver_object;
        long fixture_stop_result = gateway_call(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&fixture_stop);
        int fixture_image_unload_result = -1;

        if (!fixture_stop_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fixture_image_unload_result =
                unload_image(fd, &fixture_image_id, fixture_module_name);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        }
        if (fixture_stop_result || !fixture_stop.unload_called ||
            fixture_image_unload_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "PCI config fixture teardown failed stop=%ld errno=%d unload_called=%u image_unload=%d\n",
                    fixture_stop_result, errno, fixture_stop.unload_called,
                    fixture_image_unload_result);
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        trace_progress("PCI config semantic fixture passed\n");
    }
    if (hal_query_fixture_data) {
        const char *fixture_service = getenv("WHISKY_FIXTURE_SERVICE");
        uint16_t fixture_registry_text[340];
        struct whisky_ntmm_unicode_string fixture_registry_path;
        static const char fixture_module_name[] = "hal_query_semantic_test.sys";
        static const char fixture_image_path[] =
            "\\SystemRoot\\System32\\drivers\\hal_query_semantic_test.sys";
        static const uint16_t fixture_driver_name[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'H', 'a', 'l',
            'Q', 'u', 'e', 'r', 'y', 'T', 'e', 's', 't', 0
        };
        struct whisky_ntmm_unicode_string fixture_name = {
            .length = sizeof(fixture_driver_name) - sizeof(uint16_t),
            .maximum_length = sizeof(fixture_driver_name),
            .buffer = (uintptr_t)fixture_driver_name,
        };
        struct whisky_ntmm_driver_start fixture_start = {};
        struct whisky_ntmm_driver_stop fixture_stop = {};

        stage(fd, gateway, fixture_module_name, hal_query_fixture_data,
              hal_query_fixture_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &hal_query_fixture, fixture_image_path);
        hal_query_fixture_image_id = hal_query_fixture.image_id;
        fixture_start.image_id = hal_query_fixture_image_id;
        fixture_start.driver_name = (uintptr_t)&fixture_name;
        if (fixture_service) {
            char path[340];
            size_t length = strlen(fixture_service);

            if (!length || length > 255 || strspn(fixture_service,
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_.-") != length)
                return 2;
            snprintf(path, sizeof(path),
                "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s",
                fixture_service);
            length = strlen(path);
            for (size_t index = 0; index <= length; ++index)
                fixture_registry_text[index] = (unsigned char)path[index];
            fixture_registry_path = (struct whisky_ntmm_unicode_string){
                .length = length * sizeof(uint16_t),
                .maximum_length = (length + 1) * sizeof(uint16_t),
                .buffer = (uintptr_t)fixture_registry_text,
            };
            fixture_start.registry_path = (uintptr_t)&fixture_registry_path;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting %s HAL class fixture\n", fixture_module_name);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&fixture_start) ||
            (int32_t)fixture_start.entry_status < 0 ||
            !fixture_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "HAL class fixture failed status=0x%08x object=%p\n",
                    fixture_start.entry_status,
                    (void *)(uintptr_t)fixture_start.driver_object);
            return 1;
        }
        if (getenv("WHISKY_PNP_FIXTURE_ONLY")) {
            const struct timespec file_rundown_interval = {
                .tv_sec = 0,
                .tv_nsec = 25 * 1000 * 1000,
            };

            nanosleep(&file_rundown_interval, NULL);
        }
        if (getenv("WHISKY_FIXTURE_OBSERVE_MS")) {
            const char *text = getenv("WHISKY_FIXTURE_OBSERVE_MS");
            char *end;
            unsigned long milliseconds;

            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            errno = 0;
            milliseconds = strtoul(text, &end, 10);
            if (errno || end == text || *end || milliseconds > 60000)
                return 2;
            struct timespec interval = {
                .tv_sec = milliseconds / 1000,
                .tv_nsec = milliseconds % 1000 * 1000000,
            };
            while (nanosleep(&interval, &interval) && errno == EINTR)
                ;
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        }
        fixture_stop.driver_object = fixture_start.driver_object;
        long fixture_stop_result = gateway_call(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&fixture_stop);
        int fixture_unload_result = -1;

        if (!fixture_stop_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fixture_unload_result = unload_image(
                fd, &hal_query_fixture_image_id, fixture_module_name);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        }
        if (fixture_stop_result || !fixture_stop.unload_called ||
            fixture_unload_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "HAL class fixture teardown failed stop=%ld errno=%d unload_called=%u image_result=%d\n",
                    fixture_stop_result, errno, fixture_stop.unload_called,
                    fixture_unload_result);
            return 1;
        }
        trace_progress("active HAL information class fixture passed\n");
    }
    if (rtl_string_fixture_data) {
        static const char fixture_module_name[] = "rtl_string_semantic_test.sys";
        static const char fixture_image_path[] =
            "\\SystemRoot\\System32\\drivers\\rtl_string_semantic_test.sys";
        static const uint16_t fixture_driver_name[] =
            { '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'R', 't', 'l',
              'S', 't', 'r', 'i', 'n', 'g', 'T', 'e', 's', 't', 0 };
        struct whisky_ntmm_unicode_string fixture_name = {
            .length = sizeof(fixture_driver_name) - sizeof(uint16_t),
            .maximum_length = sizeof(fixture_driver_name),
            .buffer = (uintptr_t)fixture_driver_name,
        };
        struct whisky_ntmm_driver_start fixture_start = {};
        struct whisky_ntmm_driver_stop fixture_stop = {};

        stage(fd, gateway, fixture_module_name, rtl_string_fixture_data,
              rtl_string_fixture_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &rtl_string_fixture, fixture_image_path);
        fixture_start.image_id = rtl_string_fixture.image_id;
        fixture_start.driver_name = (uintptr_t)&fixture_name;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting focused RTL string size fixture\n");
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&fixture_start) ||
            (int32_t)fixture_start.entry_status < 0 ||
            !fixture_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "RTL string fixture failed status=0x%08x\n",
                    fixture_start.entry_status);
            return 1;
        }
        fixture_stop.driver_object = fixture_start.driver_object;
        long fixture_stop_result = gateway_call(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&fixture_stop);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        int fixture_unload_result = fixture_stop_result ? -1 :
            unload_image(fd, &rtl_string_fixture.image_id, fixture_module_name);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (fixture_stop_result || !fixture_stop.unload_called ||
            fixture_unload_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "RTL string fixture teardown failed stop=%ld unload_called=%u image_unload=%d\n",
                    fixture_stop_result, fixture_stop.unload_called,
                    fixture_unload_result);
            return 1;
        }
        trace_progress("focused RTL string size fixture passed\n");
    }
    if (pnp_fixture_data) {
        static const char fixture_module_name[] = "pnp_semantic_test.sys";
        static const char fixture_image_path[] =
            "\\SystemRoot\\System32\\drivers\\pnp_semantic_test.sys";
        static const uint16_t fixture_driver_name[] = {
            '\\','D','r','i','v','e','r','\\','P','n','p',0
        };
        struct whisky_ntmm_unicode_string fixture_name = {
            .length = sizeof(fixture_driver_name) - sizeof(uint16_t),
            .maximum_length = sizeof(fixture_driver_name),
            .buffer = (uintptr_t)fixture_driver_name,
        };
        struct whisky_ntmm_driver_start fixture_start = {};
        struct whisky_ntmm_driver_stop fixture_stop = {};

        stage(fd, gateway, fixture_module_name, pnp_fixture_data,
              pnp_fixture_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &pnp_fixture, fixture_image_path);
        fixture_start.image_id = pnp_fixture.image_id;
        fixture_start.driver_name = (uintptr_t)&fixture_name;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting %s focused PnP fixture\n", fixture_module_name);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&fixture_start) ||
            (int32_t)fixture_start.entry_status < 0 ||
            !fixture_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "PnP relation fixture failed status=0x%08x object=%p\n",
                    fixture_start.entry_status,
                    (void *)(uintptr_t)fixture_start.driver_object);
            return 1;
        }
        fixture_stop.driver_object = fixture_start.driver_object;
        long fixture_stop_result = gateway_call(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&fixture_stop);
        int fixture_unload_result = fixture_stop_result ? -1 :
            unload_image(fd, &pnp_fixture.image_id, fixture_module_name);
        if (fixture_stop_result || !fixture_stop.unload_called ||
            fixture_unload_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "PnP relation fixture teardown failed start=%08x stop=%ld unload_called=%u image_unload=%d errno=%d\n",
                    fixture_start.entry_status, fixture_stop_result,
                    fixture_stop.unload_called, fixture_unload_result, errno);
            return 1;
        }
        trace_progress("target-device relation fixture passed\n");
        if (getenv("WHISKY_PNP_FIXTURE_ONLY")) {
            if (unload_image(fd, &hal.image_id, "hal.dll") ||
                unload_image(fd, &kernel.image_id, "ntoskrnl.exe"))
                return 1;
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            if (ioctl(fd, WHISKY_NTMM_UNREGISTER) ||
                munmap(gateway, 4096) || close(fd)) {
                perror("release focused PnP context");
                return 1;
            }
            free(kernel_data);
            free(hal_data);
            free(wmilib_data);
            free(partmgr_data);
            free(em_data);
            free(hal_query_fixture_data);
            free(pnp_fixture_data);
            free(interlocked_list_fixture_data);
            fprintf(stderr, "focused PnP relation teardown passed\n");
            return 0;
        }
    }
    stage(fd, gateway, "wmilib.sys", wmilib_data, wmilib_size,
          WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
              WHISKY_NTMM_PE_EXECUTABLE, &wmilib,
              "\\SystemRoot\\System32\\drivers\\wmilib.sys");
    if (unload_fixture) {
        static const uint16_t null_key[] =
            u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Null";
        static const uint16_t pnp_key[] =
            u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\WhiskyUnloadPnp";
        static const uint16_t null_name[] = u"\\Driver\\Null";
        static const uint16_t pnp_name[] = u"\\Driver\\WhiskyUnloadPnp";
        const char *pnp_path = getenv("WHISKY_DRIVER_UNLOAD_PNP_PE");
        struct whisky_ntmm_driver_start pnp_start = {};
        struct whisky_ntmm_driver_start null_start = {};
        void *bytes = NULL;
        size_t size = 0;

        if (!pnp_path) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "WHISKY_DRIVER_UNLOAD_PNP_PE is required for the unload fixture\n");
            return 1;
        }
        stage_registry_dword(fd, gateway, pnp_key, sizeof(pnp_key),
                             u"Type", sizeof(u"Type"), 1);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        read_driver_image(windows_root, "null.sys", &bytes, &size);
        start_unload_fixture_target(fd, gateway, "null.sys", bytes, size,
                                    null_name, sizeof(null_name), null_key,
                                    sizeof(null_key), &unload_target, &null_start);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        free(bytes);
        read_image(pnp_path, &bytes, &size);
        start_unload_fixture_target(fd, gateway, "driver_unload_pnp_fixture.sys",
                                    bytes, size, pnp_name, sizeof(pnp_name), pnp_key,
                                    sizeof(pnp_key), &unload_pnp_target, &pnp_start);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        free(bytes);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        unload_pnp_stop.driver_object = pnp_start.driver_object;
    }
    /* Core-group services precede the WDF and boot-bus driver groups in the
     * active SYSTEM hive. Start them once the kernel, HAL and WMILIB export
     * providers are present and before staging or starting later groups. */
    if (start_boot_services(fd, gateway, core_services, windows_root))
        return 1;
    if (service || start_acpiex) {
        stage(fd, gateway, "WppRecorder.sys", wpp_data, wpp_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE, &wpp,
              "\\SystemRoot\\System32\\drivers\\WppRecorder.sys");
        stage(fd, gateway, "WDFLDR.SYS", wdfldr_data, wdfldr_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE, &wdfldr,
              "\\SystemRoot\\System32\\drivers\\WdfLdr.sys");
        stage(fd, gateway, "SleepStudyHelper.sys", sleepstudy_data,
              sleepstudy_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXPORT_PROVIDER |
                  WHISKY_NTMM_PE_EXECUTABLE, &sleepstudy,
              "\\SystemRoot\\System32\\drivers\\SleepStudyHelper.sys");
    }
    if (prerequisite_service || start_acpiex) {
        stage(fd, gateway, "wdf01000.sys", prerequisite_data,
              prerequisite_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &prerequisite,
              "\\SystemRoot\\System32\\drivers\\Wdf01000.sys");
    }
    if (start_acpiex) {
        stage(fd, gateway, "acpiex.sys", acpiex_data, acpiex_size,
              WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
              &acpiex, "\\SystemRoot\\System32\\drivers\\acpiex.sys");
    }
    if ((acpi_mode || pci_mode) && !service && !start_acpiex)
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
    if (stage_boot_providers(fd, gateway, provider_sequence, windows_root,
                             &extra_providers))
        return 1;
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
    /* Each PE load copies its source synchronously. Release host buffers at
     * the staging boundary so later driver execution cannot depend on them. */
    free(kernel_data);
    kernel_data = NULL;
    free(hal_data);
    hal_data = NULL;
    free(wmilib_data);
    wmilib_data = NULL;
    free(wpp_data);
    wpp_data = NULL;
    free(wdfldr_data);
    wdfldr_data = NULL;
    free(sleepstudy_data);
    sleepstudy_data = NULL;
    free(prerequisite_data);
    prerequisite_data = NULL;
    free(partmgr_data);
    partmgr_data = NULL;
    free(pshed_data);
    pshed_data = NULL;
    free(pci_data);
    pci_data = NULL;
    free(acpiex_data);
    acpiex_data = NULL;
    free(pci_config_fixture_data);
    pci_config_fixture_data = NULL;
    free(em_data);
    em_data = NULL;
    free(hal_query_fixture_data);
    hal_query_fixture_data = NULL;
    free(pnp_fixture_data);
    free(interlocked_list_fixture_data);
    pnp_fixture_data = NULL;
    interlocked_list_fixture_data = NULL;
    if (prerequisite_service && !defer_prerequisite_start) {
        prerequisite_start.image_id = prerequisite.image_id;
        prerequisite_start.driver_name =
            (uintptr_t)&prerequisite_driver_name;
        prerequisite_start.registry_path =
            (uintptr_t)&prerequisite_registry_path;
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting prerequisite wdf01000.sys\n");
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&prerequisite_start) ||
            (int32_t)prerequisite_start.entry_status < 0 ||
            !prerequisite_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "wdf01000 prerequisite failed status=%08x object=%p\n",
                    prerequisite_start.entry_status,
                    (void *)(uintptr_t)prerequisite_start.driver_object);
            return 1;
        }
        fprintf(stderr, "wdf01000 DriverEntry returned 0x%08x object=%p\n",
                prerequisite_start.entry_status,
                (void *)(uintptr_t)prerequisite_start.driver_object);
    }
    if (!acpi_mode && !pci_mode && !service)
        stage_registry_value(fd, gateway);

    if (combined_mode) {
        /* ControlSet001 orders WdfLoadGroup ahead of Boot Bus Extender, and
         * AcpiEx's tag precedes ACPI and PCI. Reproduce that dependency order
         * so framework power registration sees the same provider state as the
         * target boot sequence. */
        if (start_acpiex) {
            prerequisite_start.image_id = prerequisite.image_id;
            prerequisite_start.driver_name =
                (uintptr_t)&prerequisite_driver_name;
            prerequisite_start.registry_path =
                (uintptr_t)&prerequisite_registry_path;
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "starting prerequisite wdf01000.sys\n");
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
            if (gateway_call(gateway, SYS_ioctl, fd,
                             WHISKY_NTMM_DRIVER_START,
                             (long)(uintptr_t)&prerequisite_start) ||
                (int32_t)prerequisite_start.entry_status < 0 ||
                !prerequisite_start.driver_object) {
                selector = SYSCALL_DISPATCH_FILTER_ALLOW;
                fprintf(stderr,
                        "wdf01000 prerequisite failed status=%08x object=%p\n",
                        prerequisite_start.entry_status,
                        (void *)(uintptr_t)prerequisite_start.driver_object);
                return 1;
            }
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "wdf01000 DriverEntry returned 0x%08x object=%p\n",
                    prerequisite_start.entry_status,
                    (void *)(uintptr_t)prerequisite_start.driver_object);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;

            acpiex_start.image_id = acpiex.image_id;
            acpiex_start.driver_name = (uintptr_t)&acpiex_name;
            acpiex_start.registry_path =
                (uintptr_t)&acpiex_service_path;
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "starting acpiex.sys image=%llu\n",
                    (unsigned long long)acpiex_start.image_id);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
            if (gateway_call(gateway, SYS_ioctl, fd,
                             WHISKY_NTMM_DRIVER_START,
                             (long)(uintptr_t)&acpiex_start) ||
                (int32_t)acpiex_start.entry_status < 0 ||
                !acpiex_start.driver_object) {
                selector = SYSCALL_DISPATCH_FILTER_ALLOW;
                fprintf(stderr,
                        "acpiex.sys start failed status=%08x object=%p\n",
                        acpiex_start.entry_status,
                        (void *)(uintptr_t)acpiex_start.driver_object);
                return 1;
            }
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "acpiex.sys DriverEntry returned 0x%08x object=%p\n",
                    acpiex_start.entry_status,
                    (void *)(uintptr_t)acpiex_start.driver_object);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        }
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
        /* ACPI starts a system thread whose first instruction publishes the
         * thread object used by DriverUnload. Let the asynchronous NT start
         * routine run before this harness immediately requests teardown. */
        {
            const struct timespec thread_start_interval = {
                .tv_sec = 0,
                .tv_nsec = 10 * 1000 * 1000,
            };

            nanosleep(&thread_start_interval, NULL);
        }
        if (start_boot_services(fd, gateway, services_before_pci, windows_root))
            return 1;
        {
            pci_driver_name_second.length =
                sizeof(pci_driver_name) - sizeof(uint16_t);
            pci_driver_name_second.maximum_length = sizeof(pci_driver_name);
            pci_driver_name_second.buffer = (uintptr_t)pci_driver_name;
            pci_registry_path_second.length =
                sizeof(pci_registry_path) - sizeof(uint16_t);
            pci_registry_path_second.maximum_length =
                sizeof(pci_registry_path);
            pci_registry_path_second.buffer = (uintptr_t)pci_registry_path;
            pci_start.image_id = pci_second.image_id;
            pci_start.driver_name = (uintptr_t)&pci_driver_name_second;
            pci_start.registry_path = (uintptr_t)&pci_registry_path_second;
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "starting pci.sys image=%llu\n",
                    (unsigned long long)pci_start.image_id);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
            if (gateway_call(gateway, SYS_ioctl, fd,
                             WHISKY_NTMM_DRIVER_START,
                             (long)(uintptr_t)&pci_start) ||
                (int32_t)pci_start.entry_status < 0 ||
                !pci_start.driver_object) {
                selector = SYSCALL_DISPATCH_FILTER_ALLOW;
                fprintf(stderr,
                        "pci.sys start failed status=0x%08x object=%p\n",
                        pci_start.entry_status,
                        (void *)(uintptr_t)pci_start.driver_object);
                return 1;
            }
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "pci.sys DriverEntry returned 0x%08x object=%p\n",
                    pci_start.entry_status,
                    (void *)(uintptr_t)pci_start.driver_object);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
            start = pci_start;
        }
        if (start_boot_services(fd, gateway, services_after_pci, windows_root))
            return 1;
        if (bind_firmware) {
            long complete_result = gateway_call(
                gateway, SYS_ioctl, fd,
                WHISKY_NTMM_BOOT_DRIVERS_COMPLETE, 0);

            if (complete_result) {
                selector = SYSCALL_DISPATCH_FILTER_ALLOW;
                fprintf(stderr,
                        "boot-driver reinitialization completion failed ioctl=%ld errno=%d\n",
                        complete_result, errno);
                return 1;
            }
            trace_progress("boot-driver reinitialization callbacks completed\n");
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            struct whisky_ntmm_firmware_range *ranges = NULL;
            struct whisky_ntmm_pnp_bind_firmware bind = {
                .driver_object = acpi_start.driver_object,
                .flags = start_firmware ? WHISKY_NTMM_PNP_START_FIRMWARE : 0,
            };

            if (start_firmware) {
                fprintf(stderr, "reading Linux firmware memory map\n");
                fflush(stderr);
                ranges = calloc(WHISKY_NTMM_FIRMWARE_MAX_RANGES,
                                sizeof(*ranges));
                if (!ranges)
                    return 1;
                bind.firmware_ranges = (uintptr_t)ranges;
                bind.firmware_range_count = read_firmware_ranges(ranges);
                fprintf(stderr, "read Linux firmware memory map count=%u\n",
                        bind.firmware_range_count);
                fflush(stderr);
                if (!bind.firmware_range_count) {
                    fprintf(stderr,
                            "could not read the Linux firmware memory map\n");
                    free(ranges);
                    return 1;
                }
            }
            fprintf(stderr, "calling firmware PNP bind ioctl\n");
            fflush(stderr);
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
            long bind_result = gateway_call(
                gateway, SYS_ioctl, fd, WHISKY_NTMM_PNP_BIND_FIRMWARE,
                (long)(uintptr_t)&bind);
            free(ranges);
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "firmware PDO AddDevice returned 0x%08x (ioctl %ld)\n",
                    bind.status, bind_result);
            if (bind_result || (int32_t)bind.status < 0)
                return 1;
            if (start_firmware) {
                fprintf(stderr,
                        "firmware PDO StartDevice returned 0x%08x\n",
                        bind.start_status);
                if ((int32_t)bind.start_status < 0)
                    return 1;
            }
            selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        }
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
    if (service) {
        size_t object_length = strlen(object_name);
        size_t service_length = strlen(service_path);

        for (size_t i = 0; i <= object_length; ++i)
            object_name_utf16[i] = (unsigned char)object_name[i];
        for (size_t i = 0; i <= service_length; ++i)
            service_path_utf16[i] = (unsigned char)service_path[i];
        driver_name.length = object_length * sizeof(uint16_t);
        driver_name.maximum_length = driver_name.length + sizeof(uint16_t);
        driver_name.buffer = (uintptr_t)object_name_utf16;
        registry_path.length = service_length * sizeof(uint16_t);
        registry_path.maximum_length = registry_path.length + sizeof(uint16_t);
        registry_path.buffer = (uintptr_t)service_path_utf16;
    }
    start.image_id = combined_mode ? pci_second.image_id : partmgr.image_id;
    start.driver_name = (uintptr_t)&driver_name;
    start.registry_path = (uintptr_t)&registry_path;
    if (!combined_mode) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "starting %s image=%llu\n", consumer_name,
                (unsigned long long)start.image_id);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&start)) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "%s start ioctl=%d status=0x%x\n",
                    consumer_name, errno, start.entry_status);
            return 1;
        }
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
    if (unload_fixture) {
        if (ioctl(fd, WHISKY_NTMM_DRIVER_STOP, &unload_pnp_stop) ||
            !unload_pnp_stop.unload_called ||
            unload_image(fd, &unload_pnp_target.image_id, "driver_unload_pnp_fixture.sys") ||
            unload_image(fd, &unload_target.image_id, "null.sys"))
            return 1;
    }
    fflush(stderr);
    if (!start.driver_object) {
        fprintf(stderr, "%s DriverEntry returned success without DRIVER_OBJECT\n",
                consumer_name);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        return 1;
    }
    if (bind_firmware && !combined_mode) {
        long complete_result = gateway_call(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_BOOT_DRIVERS_COMPLETE, 0);

        if (complete_result) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "boot-driver reinitialization completion failed ioctl=%ld errno=%d\n",
                    complete_result, errno);
            return 1;
        }
        trace_progress("boot-driver reinitialization callbacks completed\n");
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    }
    if (bind_firmware && !combined_mode) {
        struct whisky_ntmm_firmware_range *ranges = NULL;
        struct whisky_ntmm_pnp_bind_firmware bind = {
            .driver_object = start.driver_object,
            .flags = start_firmware ? WHISKY_NTMM_PNP_START_FIRMWARE : 0,
        };
        if (start_firmware) {
            ranges = calloc(WHISKY_NTMM_FIRMWARE_MAX_RANGES, sizeof(*ranges));
            if (!ranges)
                return 1;
            bind.firmware_ranges = (uintptr_t)ranges;
            bind.firmware_range_count = read_firmware_ranges(ranges);
            if (!bind.firmware_range_count) {
                fprintf(stderr, "could not read the Linux firmware memory map\n");
                free(ranges);
                return 1;
            }
        }
        long result = gateway_call(gateway, SYS_ioctl, fd,
            WHISKY_NTMM_PNP_BIND_FIRMWARE, (long)(uintptr_t)&bind);

        free(ranges);
        fprintf(stderr, "firmware PDO AddDevice returned 0x%08x (ioctl %ld)\n",
                bind.status, result);
        if (result || (int32_t)bind.status < 0)
            return 1;
        if (start_firmware) {
            fprintf(stderr, "firmware PDO StartDevice returned 0x%08x\n",
                    bind.start_status);
            if ((int32_t)bind.start_status < 0)
                return 1;
        }
    }
    if (keep_running) {
        fprintf(stderr, "%s left running for module shutdown\n", consumer_name);
        goto release_harness;
    }
    if (acpi_mode && !combined_mode) {
        const struct timespec thread_start_interval = {
            .tv_sec = 0,
            .tv_nsec = 10 * 1000 * 1000,
        };

        /* ACPI's unload path waits on a worker object published by its
         * asynchronous system-thread start routine. */
        nanosleep(&thread_start_interval, NULL);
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
    }
    if (prerequisite_service && !defer_prerequisite_start) {
        prerequisite_stop.driver_object = prerequisite_start.driver_object;
        if (gateway_call(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&prerequisite_stop) ||
            !prerequisite_stop.unload_called) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "wdf01000 DriverUnload failed\n");
            return 1;
        }
        if (unload_image(fd, &prerequisite.image_id, "wdf01000.sys"))
            return 1;
        fprintf(stderr, "wdf01000 DriverUnload and image unload passed\n");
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
    while (extra_providers) {
        struct staged_provider *provider = extra_providers;

        if (unload_image(fd, &provider->image_id, provider->name))
            return 1;
        fprintf(stderr, "%s unload passed\n", provider->name);
        extra_providers = provider->previous;
        free(provider);
    }
    if (service && wdfldr.image_id) {
        if (unload_image(fd, &wdfldr.image_id, "WDFLDR.SYS"))
            return 1;
    }
    if (service && sleepstudy.image_id) {
        if (unload_image(fd, &sleepstudy.image_id, "SleepStudyHelper.sys"))
            return 1;
    }
    if (service && wpp.image_id) {
        if (unload_image(fd, &wpp.image_id, "WppRecorder.sys"))
            return 1;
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
release_harness:
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    munmap(gateway, 4096);
    close(fd);
    free(kernel_data);
    free(hal_data);
    free(wmilib_data);
    free(wpp_data);
    free(wdfldr_data);
    free(sleepstudy_data);
    free(prerequisite_data);
    free(partmgr_data);
    free(pshed_data);
    free(pci_data);
    free(acpiex_data);
    free(em_data);
    free(hal_query_fixture_data);
    free(pnp_fixture_data);
    (void)start;
    return 0;
}
