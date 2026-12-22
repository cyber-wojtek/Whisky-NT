#define _GNU_SOURCE
#include "whisky_ntmm.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

static uint64_t read_u64(const unsigned char *address)
{
    uint64_t value;

    memcpy(&value, address, sizeof(value));
    return value;
}

static uint64_t clock_ns(clockid_t clock)
{
    struct timespec time;

    if (clock_gettime(clock, &time))
        fail("read host clock");
    return (uint64_t)time.tv_sec * 1000000000 + time.tv_nsec;
}

static void verify_precise_publication(const unsigned char *alias)
{
    for (unsigned index = 0; index < 40; ++index) {
        uint64_t sequence, boot_base, real_base, baseline, increment, bias;
        uint64_t qpc, boot_before, boot_after, real_before, real_after;
        unsigned shift;

        do {
            boot_before = clock_ns(CLOCK_BOOTTIME) / 100;
            real_before = clock_ns(CLOCK_REALTIME) / 100 + UINT64_C(116444736000000000);
            sequence = __atomic_load_n((const uint64_t *)(alias + 0x340), __ATOMIC_ACQUIRE);
            if (sequence & 1)
                continue;
            boot_base = read_u64(alias + 0x08);
            real_base = read_u64(alias + 0x14);
            baseline = read_u64(alias + 0x350);
            increment = read_u64(alias + 0x360);
            bias = read_u64(alias + 0x3b0);
            shift = alias[0x369];
            qpc = clock_ns(CLOCK_MONOTONIC);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
        } while ((sequence & 1) || sequence !=
                 __atomic_load_n((const uint64_t *)(alias + 0x340), __ATOMIC_ACQUIRE));
        boot_after = clock_ns(CLOCK_BOOTTIME) / 100;
        real_after = clock_ns(CLOCK_REALTIME) / 100 + UINT64_C(116444736000000000);
        uint64_t delta = qpc > baseline ? qpc - baseline - 1 : 0;
        uint64_t elapsed = (uint64_t)(((__uint128_t)(delta << (shift & 63)) * increment) >> 64);
        if (shift >= 64 || boot_base + elapsed + 2 < boot_before ||
            boot_base + elapsed > boot_after + 2 ||
            real_base + elapsed + 2 < real_before ||
            real_base + elapsed > real_after + 2 ||
            boot_base - bias != baseline / 100) {
            fprintf(stderr, "KUSER interpolation failed shift=%u increment=%#llx\n",
                    shift, (unsigned long long)increment);
            exit(EXIT_FAILURE);
        }
        struct timespec delay = { .tv_nsec = 2000000 };
        nanosleep(&delay, NULL);
    }
}

int main(void)
{
    int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    unsigned char *alias;
    unsigned char *backing;
    uint32_t before;
    uint32_t after;
    pid_t child;
    int status;

    if (fd < 0)
        fail("open /dev/whisky_ntmm");
    alias = mmap((void *)0x7ffe0000UL, 4096, PROT_READ,
                 MAP_SHARED | MAP_FIXED_NOREPLACE, fd,
                 (off_t)WHISKY_NTMM_KUSER_PGOFF * 4096);
    if (alias == MAP_FAILED)
        fail("map KUSER alias");
    backing = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (backing == MAP_FAILED)
        fail("map KUSER backing");

    backing[0x3c] = 0x5a;
    if (alias[0x3c] != 0x5a)
        fail("shared KUSER byte");
    if (mmap((void *)0x7ffe0000UL, 4096, PROT_READ,
             MAP_SHARED | MAP_FIXED_NOREPLACE, fd,
             (off_t)WHISKY_NTMM_KUSER_PGOFF * 4096) != MAP_FAILED ||
        errno != EEXIST)
        fail("KUSER MAP_FIXED_NOREPLACE");

    memcpy(&before, backing + 0x08, sizeof(before));
    {
        struct timespec delay = { .tv_nsec = 25000000L };
        nanosleep(&delay, NULL);
    }
    memcpy(&after, backing + 0x08, sizeof(after));
    if (before == after) {
        fprintf(stderr, "publisher unchanged before=%08x after=%08x lock=%016llx bytes=",
                before, after,
                (unsigned long long)*(uint64_t *)(backing + 0x340));
        for (unsigned int i = 0; i < 24; ++i)
            fprintf(stderr, "%02x", backing[i]);
        fprintf(stderr, "\n");
        fail("KUSER publisher");
    }
    verify_precise_publication(alias);

    child = fork();
    if (child < 0)
        fail("fork KUSER protection");
    if (child == 0) {
        alias[0x3c] = 0xa5;
        _exit(EXIT_SUCCESS);
    }
    if (waitpid(child, &status, 0) != child || !WIFSIGNALED(status) ||
        (WTERMSIG(status) != SIGSEGV && WTERMSIG(status) != SIGBUS))
        fail("KUSER read-only protection");

    if (munmap(alias, 4096) || munmap(backing, 4096))
        fail("unmap KUSER aliases");
    close(fd);
    puts("KUSER_ALIAS PASS");
    return EXIT_SUCCESS;
}
