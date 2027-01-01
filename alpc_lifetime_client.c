// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "whisky_ntmm.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <linux/prctl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

#ifndef PR_SYS_DISPATCH_EXCLUSIVE_ON
#define PR_SYS_DISPATCH_EXCLUSIVE_ON PR_SYS_DISPATCH_ON
#endif

/* Keep the owner alive until the harness has inspected its mappings. */
static unsigned char *base, *moved;
static atomic_bool stop_racer;
static atomic_uint replacements;

static unsigned char *find_owner_view(void)
{
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[512];
    unsigned long start, end;
    unsigned char *view = NULL;

    if (!maps)
        abort();
    while (fgets(line, sizeof(line), maps)) {
        if (strstr(line, "whisky_alpc_section") &&
            sscanf(line, "%lx-%lx", &start, &end) == 2 && end - start == 32768) {
            if (view)
                abort();
            view = (unsigned char *)start;
        }
    }
    fclose(maps);
    if (!view)
        abort();
    return view;
}

static unsigned char *replace_page(unsigned char *address)
{
    if (mmap(address, 4096, PROT_READ | PROT_WRITE,
             MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != address)
        abort();
    *address = 0xad;
    return address;
}

static void *replace_loop(void *unused)
{
    (void)unused;
    do {
        replace_page(base + 6 * 4096);
        atomic_fetch_add(&replacements, 1);
    } while (!atomic_load(&stop_racer));
    return NULL;
}

static void split_view(void)
{
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[512];
    unsigned long start, end;

    if (!maps)
        abort();
    while (fgets(line, sizeof(line), maps)) {
        if (strstr(line, "whisky_alpc_section") &&
            sscanf(line, "%lx-%lx", &start, &end) == 2 && end - start == 32768) {
            base = (unsigned char *)start;
            break;
        }
    }
    fclose(maps);
    if (!base)
        abort();
    base[37] = 0xa6;
    base[4096 * 4] = 0xbc;
    void *target = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (target == MAP_FAILED || mprotect(base + 4096, 4096, PROT_READ) ||
        munmap(base + 8192, 4096))
        abort();
    replace_page(base + 3 * 4096);
    moved = mremap(base + 4 * 4096, 4096, 4096, MREMAP_FIXED | MREMAP_MAYMOVE, target);
    if (moved != target || *moved != 0xbc)
        abort();
}

int main(int argc, char **argv)
{
    struct whisky_ntmm_registration reg = { .version = WHISKY_NTMM_ABI_VERSION };
    volatile unsigned char selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    int fd, rc = 1;
    void *gateway;
    unsigned char *hold_sentinel = NULL;

    fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return 2;
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED ||
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector)) {
        perror("lifetime gateway");
        return 2;
    }
    reg.selector = (uintptr_t)&selector;
    reg.gateway_start = (uintptr_t)gateway;
    reg.gateway_end = reg.gateway_start + 4096;
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &reg)) {
        perror("register lifetime client");
        goto restore;
    }
    if (argc == 2 && !strcmp(argv[1], "hold")) {
        hold_sentinel = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (hold_sentinel == MAP_FAILED)
            abort();
        *hold_sentinel = 0x75;
    }
    pthread_t racer;
    if (argc == 2 && !strcmp(argv[1], "split")) {
        split_view();
        if (pthread_create(&racer, NULL, replace_loop, NULL))
            abort();
        struct timespec now, start;
        if (clock_gettime(CLOCK_MONOTONIC, &start))
            abort();
        while (atomic_load(&replacements) < 10) {
            if (clock_gettime(CLOCK_MONOTONIC, &now) ||
                now.tv_sec - start.tv_sec >= 5)
                abort();
            usleep(100);
        }
    }
    puts("ready");
    fflush(stdout);
    int command = getchar();
    if (argc == 2 && !strcmp(argv[1], "owner") && command == 'v') {
        volatile unsigned char *view = find_owner_view();
        unsigned char *sentinel = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        unsigned char resident[8];

        if (sentinel == MAP_FAILED)
            abort();
        *sentinel = 0x75;
        for (unsigned int i = 0; i < 8; i++) {
            view[i * 4096] = 0x60 + i;
            view[i * 4096 + 4095] = 0xe0 + i;
        }
        for (unsigned int i = 0; i < 8; i++)
            if (view[i * 4096] != 0x60 + i ||
                view[i * 4096 + 4095] != 0xe0 + i)
                abort();
        puts("owner view bytes verified");
        fflush(stdout);
        if (getchar() != 'd')
            abort();
        errno = 0;
        if (mincore((void *)view, 32768, resident) != -1 || errno != ENOMEM ||
            *sentinel != 0x75 || munmap(sentinel, 4096))
            abort();
        puts("owner view removed sentinel intact");
        fflush(stdout);
        command = getchar();
    }
    if (base) {
        atomic_store(&stop_racer, true);
        if (pthread_join(racer, NULL))
            abort();
        unsigned int count = atomic_load(&replacements);
        if (base[3 * 4096] != 0xad || base[6 * 4096] != 0xad)
            abort();
        printf("sentinels intact replacements=%u\n", count);
        fflush(stdout);
    }
    rc = command == 'g' ? 0 : 1;
    if (ioctl(fd, WHISKY_NTMM_UNREGISTER, 0)) {
        perror("unregister lifetime client");
        rc = 1;
    }
    if (hold_sentinel && !rc) {
        /* Each detached registration owns a separate running reference. */
        for (unsigned int i = 0; i < 3; ++i)
            if (ioctl(fd, WHISKY_NTMM_REGISTER, &reg) ||
                ioctl(fd, WHISKY_NTMM_UNREGISTER, 0))
                abort();
    }
restore:
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0))
        rc = 1;
    if (munmap(gateway, 4096) || close(fd))
        rc = 1;
    if (argc == 2 && !strcmp(argv[1], "hold") && !rc) {
        puts("detached registrations=4");
        fflush(stdout);
        if (getchar() != 'q' || *hold_sentinel != 0x75 ||
            munmap(hold_sentinel, 4096))
            return 3;
        puts("held owner sentinel intact");
    }
    return rc;
}
