/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include "whisky_ntmm.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

struct loaded_file {
    void *data;
    size_t size;
    struct whisky_ntmm_pe_load image;
};

static int read_file(const char *path, struct loaded_file *file)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t received;

    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0)
        goto fail;
    file->size = st.st_size;
    file->data = malloc(file->size);
    if (!file->data)
        goto fail;
    received = read(fd, file->data, file->size);
    close(fd);
    return received == (ssize_t)file->size ? 0 : -1;
fail:
    if (fd >= 0)
        close(fd);
    free(file->data);
    memset(file, 0, sizeof(*file));
    return -1;
}

static int stage(int fd, const char *path, const char *module, __u32 flags,
                 struct loaded_file *file)
{
    int result;

    memset(file, 0, sizeof(*file));
    if (read_file(path, file))
        return -1;
    file->image.image = (uintptr_t)file->data;
    file->image.size = file->size;
    file->image.flags = flags;
    file->image.module_name = (uintptr_t)module;
    file->image.module_name_length = strlen(module);
    result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &file->image);
    if (result && errno == EOPNOTSUPP) {
        file->image.flags = (file->image.flags & ~WHISKY_NTMM_PE_EXECUTABLE) |
                            WHISKY_NTMM_PE_ALLOW_UNRESOLVED;
        result = ioctl(fd, WHISKY_NTMM_PE_LOAD, &file->image);
        if (result)
            goto fail;
    } else if (!result) {
        goto loaded;
    } else {
fail:
        fprintf(stderr, "%s PE_LOAD failed errno=%d (%s)\n", module,
                errno, strerror(errno));
        return -1;
    }
loaded:
    printf("%s imports=%u resolved=%u unresolved=%u executable=%u exports=%u\n",
           module, file->image.import_count, file->image.resolved_imports,
           file->image.unresolved_imports, file->image.executable,
           file->image.export_provider);
    return 0;
}

static int test_module_imports(const char *provider_path, const char *consumer_path)
{
    static const char provider_name[] = "module_import_provider_test.dll";
    static const char consumer_name[] = "module_import_semantic_test.sys";
    static const uint16_t name[] = u"\\Driver\\WhiskyModuleImportFixture";
    struct whisky_ntmm_unicode_string driver_name = {
        .length = sizeof(name) - sizeof(name[0]),
        .maximum_length = sizeof(name),
        .buffer = (uintptr_t)name,
    };
    struct whisky_ntmm_driver_start start = {
        .driver_name = (uintptr_t)&driver_name,
    };
    struct whisky_ntmm_driver_stop stop = {};
    struct whisky_ntmm_registration registration = {
        .version = WHISKY_NTMM_ABI_VERSION,
    };
    struct loaded_file absent = {}, provider = {}, consumer = {};
    volatile unsigned char selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    void *gateway = MAP_FAILED;
    bool registered = false;
    int result = 1;
    int unload_result;
    int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);

    if (fd < 0) {
        perror("open module import test control");
        return 1;
    }
    if (stage(fd, consumer_path, consumer_name, WHISKY_NTMM_PE_KERNEL_IMAGE |
              WHISKY_NTMM_PE_ALLOW_UNRESOLVED, &absent) ||
        absent.image.import_count != 3 || absent.image.unresolved_imports != 3 ||
        absent.image.executable) {
        fprintf(stderr, "missing provider resolved an import\n");
        goto out;
    }
    if (stage(fd, provider_path, provider_name, WHISKY_NTMM_PE_KERNEL_IMAGE |
              WHISKY_NTMM_PE_EXPORT_PROVIDER | WHISKY_NTMM_PE_EXECUTABLE,
              &provider) || !provider.image.executable ||
        stage(fd, consumer_path, consumer_name, WHISKY_NTMM_PE_KERNEL_IMAGE |
              WHISKY_NTMM_PE_EXECUTABLE, &consumer) ||
        consumer.image.resolved_imports != 3 || !consumer.image.executable) {
        fprintf(stderr, "named and ordinal imports did not resolve\n");
        goto out;
    }
    if (!provider.image.guard_cf_table_validated ||
        !provider.image.guard_cf_targets_installed ||
        provider.image.guard_cf_count < 2 ||
        !consumer.image.guard_cf_table_validated ||
        !consumer.image.guard_cf_targets_installed ||
        !consumer.image.guard_cf_count) {
        fprintf(stderr, "GuardCF provider or consumer is missing active targets\n");
        goto out;
    }
    printf("GuardCF installed provider=%u consumer=%u\n",
           provider.image.guard_cf_count, consumer.image.guard_cf_count);
    errno = 0;
    unload_result = ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &provider.image.image_id);
    if (unload_result != -1 || errno != EBUSY) {
        fprintf(stderr, "unload provider with bound consumer result=%d errno=%d\n",
                unload_result, errno);
        if (!unload_result)
            provider.image.image_id = 0;
        goto out;
    }

    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED ||
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096UL, (unsigned long)&selector)) {
        perror("configure module import test gateway");
        goto out;
    }
    registration.selector = (uintptr_t)&selector;
    registration.gateway_start = (uintptr_t)gateway;
    registration.gateway_end = (uintptr_t)gateway + 4096;
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &registration)) {
        perror("register module import test thread");
        goto out;
    }
    registered = true;
    start.image_id = consumer.image.image_id;
    if (ioctl(fd, WHISKY_NTMM_DRIVER_START, &start)) {
        perror("start module import fixture");
        goto out;
    }
    if (start.entry_status || !start.driver_object) {
        fprintf(stderr, "module import DriverEntry status=0x%x\n", start.entry_status);
        goto out;
    }
    result = 0;

out:
    if (start.driver_object) {
        stop.driver_object = start.driver_object;
        if (ioctl(fd, WHISKY_NTMM_DRIVER_STOP, &stop)) {
            perror("stop module import fixture");
            result = 1;
        }
    }
    if (consumer.image.image_id && ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &consumer.image.image_id)) {
        perror("unload import consumer");
        result = 1;
    }
    if (provider.image.image_id && ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &provider.image.image_id)) {
        perror("unload import provider");
        result = 1;
    }
    if (absent.image.image_id && ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &absent.image.image_id)) {
        perror("unload unresolved import fixture");
        result = 1;
    }
    if (registered && ioctl(fd, WHISKY_NTMM_UNREGISTER)) {
        perror("unregister module import test thread");
        result = 1;
    }
    if (gateway != MAP_FAILED) {
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0UL, 0UL, 0UL);
        munmap(gateway, 4096);
    }
    free(consumer.data);
    free(provider.data);
    free(absent.data);
    close(fd);
    if (!result)
        puts("PASS module-qualified name and ordinal imports, guarded calls, tail dispatch and provider lifetime");
    return result;
}

int main(int argc, char **argv)
{
    struct loaded_file kernel, hal, wmilib, partmgr;
    int fd;

    if (argc == 4 && !strcmp(argv[1], "--module-imports"))
        return test_module_imports(argv[2], argv[3]);
    if (argc != 5 && argc != 7) {
        fprintf(stderr,
                "usage: %s ntoskrnl.exe hal.dll wmilib.sys partmgr.sys\n"
                "       %s ntoskrnl.exe hal.dll wmilib.sys partmgr.sys DRIVER.SYS DRIVER_NAME\n"
                "       %s --module-imports PROVIDER.DLL CONSUMER.SYS\n",
                argv[0], argv[0], argv[0]);
        return 2;
    }
    const char *consumer_path = argc == 7 ? argv[5] : argv[4];
    const char *consumer_name = argc == 7 ? argv[6] : "partmgr.sys";
    fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return 1;
    if (stage(fd, argv[1], "ntoskrnl.exe", WHISKY_NTMM_PE_EXPORT_PROVIDER,
              &kernel) ||
        stage(fd, argv[2], "hal.dll", WHISKY_NTMM_PE_KERNEL_IMAGE |
              WHISKY_NTMM_PE_EXPORT_PROVIDER,
              &hal) ||
        stage(fd, argv[3], "wmilib.sys", WHISKY_NTMM_PE_KERNEL_IMAGE |
              WHISKY_NTMM_PE_EXPORT_PROVIDER | WHISKY_NTMM_PE_EXECUTABLE,
              &wmilib) ||
        stage(fd, consumer_path, consumer_name, WHISKY_NTMM_PE_KERNEL_IMAGE |
              WHISKY_NTMM_PE_EXECUTABLE, &partmgr)) {
        perror("provider graph stage");
        return 1;
    }
    if (!partmgr.image.resolved_imports) {
        fprintf(stderr, "%s resolved no imports\n", consumer_name);
        return 1;
    }
    ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &partmgr.image.image_id);
    ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &wmilib.image.image_id);
    ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &hal.image.image_id);
    ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &kernel.image.image_id);
    free(partmgr.data);
    free(wmilib.data);
    free(hal.data);
    free(kernel.data);
    close(fd);
    puts("PASS provider graph");
    return 0;
}
