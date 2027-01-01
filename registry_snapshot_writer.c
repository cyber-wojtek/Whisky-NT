// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "whisky_ntmm.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PR_SYS_DISPATCH_EXCLUSIVE_ON
#define PR_SYS_DISPATCH_EXCLUSIVE_ON PR_SYS_DISPATCH_ON
#endif

/* One registration per writer. Do not load duplicate PE providers. */
int main(int argc, char **argv)
{
    struct whisky_ntmm_registration reg = { .version = WHISKY_NTMM_ABI_VERSION };
    struct whisky_ntmm_registry_snapshot request = {};
    volatile unsigned char selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    struct stat st;
    unsigned long count;
    char *end;
    int input, fd, expected, rc = 1;
    void *data, *gateway;

    if (argc != 4)
        return 2;
    count = strtoul(argv[2], &end, 10);
    if (*end || !count || count > 100000)
        return 2;
    expected = strtol(argv[3], &end, 10);
    if (*end || (expected && expected != EINVAL && expected != ENOMEM))
        return 2;
    input = open(argv[1], O_RDONLY | O_CLOEXEC);
    if (input < 0 || fstat(input, &st) || st.st_size <= 0)
        return 2;
    data = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, input, 0);
    close(input);
    if (data == MAP_FAILED)
        return 2;
    request.bytes = (uintptr_t)data;
    request.length = st.st_size;
    fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return 2;
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED ||
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector)) {
        perror("snapshot gateway");
        return 2;
    }
    reg.selector = (uintptr_t)&selector;
    reg.gateway_start = (uintptr_t)gateway;
    reg.gateway_end = reg.gateway_start + 4096;
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &reg)) {
        perror("register snapshot writer");
        goto restore;
    }
    puts("ready");
    fflush(stdout);
    if (getchar() != 'g')
        goto done;
    for (unsigned long i = 0; i < count; ++i) {
        int status = ioctl(fd, WHISKY_NTMM_REGISTRY_SNAPSHOT, &request);
        int error = status < 0 ? errno : 0;

        if (status > 0 || error != expected) {
            fprintf(stderr, "snapshot %lu returned %d errno=%d expected=%d\n",
                    i, status, error, expected);
            goto done;
        }
    }
    rc = 0;
done:
    if (ioctl(fd, WHISKY_NTMM_UNREGISTER, 0)) {
        perror("unregister snapshot writer");
        rc = 1;
    }
restore:
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0))
        rc = 1;
    if (munmap(gateway, 4096) || close(fd) || munmap(data, st.st_size))
        rc = 1;
    if (!rc)
        printf("completed=%lu errno=%d\n",count,expected);
    return rc;
}
