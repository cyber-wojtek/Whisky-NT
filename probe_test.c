/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include "whisky_ntmm.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <setjmp.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

static void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

static sigjmp_buf upper_fault_return;

static void upper_fault_handler(int signal_number)
{
    (void)signal_number;
    siglongjmp(upper_fault_return, 1);
}

static int try_upper_write(volatile unsigned char *address, unsigned char value)
{
    struct sigaction action = {0};
    struct sigaction previous_segv;
    struct sigaction previous_bus;
    int result = 0;

    action.sa_handler = upper_fault_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, &previous_segv) != 0)
        return -1;
    if (sigaction(SIGBUS, &action, &previous_bus) != 0) {
        sigaction(SIGSEGV, &previous_segv, NULL);
        return -1;
    }
    if (sigsetjmp(upper_fault_return, 1) == 0)
        *address = value;
    else
        result = -1;
    sigaction(SIGBUS, &previous_bus, NULL);
    sigaction(SIGSEGV, &previous_segv, NULL);
    return result;
}

static int try_upper_read(volatile unsigned char *address, unsigned char *value)
{
    struct sigaction action = {0};
    struct sigaction previous_segv;
    struct sigaction previous_bus;
    int result = 0;

    action.sa_handler = upper_fault_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, &previous_segv) != 0)
        return -1;
    if (sigaction(SIGBUS, &action, &previous_bus) != 0) {
        sigaction(SIGSEGV, &previous_segv, NULL);
        return -1;
    }
    if (sigsetjmp(upper_fault_return, 1) == 0)
        *value = *address;
    else
        result = -1;
    sigaction(SIGBUS, &previous_bus, NULL);
    sigaction(SIGSEGV, &previous_segv, NULL);
    return result;
}

static pid_t start_affinity_migrator(cpu_set_t *original_affinity)
{
    cpu_set_t allowed;
    int cpu_a = -1;
    int cpu_b = -1;
    pid_t target = getpid();
    pid_t child;

    if (sched_getaffinity(0, sizeof(*original_affinity), original_affinity) != 0)
        return -1;
    allowed = *original_affinity;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &allowed))
            continue;
        if (cpu_a < 0)
            cpu_a = cpu;
        else {
            cpu_b = cpu;
            break;
        }
    }
    if (cpu_b < 0)
        return -1;
    child = fork();
    if (child != 0)
        return child;

    const struct timespec delay = {.tv_sec = 0, .tv_nsec = 1000000};
    for (int iteration = 0; iteration < 128; ++iteration) {
        cpu_set_t selected;

        CPU_ZERO(&selected);
        CPU_SET((iteration & 1) ? cpu_a : cpu_b, &selected);
        if (sched_setaffinity(target, sizeof(selected), &selected) != 0)
            _exit(EXIT_FAILURE);
        nanosleep(&delay, NULL);
    }
    if (sched_setaffinity(target, sizeof(*original_affinity), original_affinity) != 0)
        _exit(EXIT_FAILURE);
    _exit(EXIT_SUCCESS);
}

int main(void)
{
    const int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0) fail("open");

    struct whisky_ntmm_xstate_test xstate_test = {
        .iterations = 64,
    };
    cpu_set_t original_affinity;
    pid_t migrator = start_affinity_migrator(&original_affinity);
    if (migrator < 0) {
        fprintf(stderr, "xstate migration test needs two allowed CPUs\n");
        return EXIT_FAILURE;
    }
    if (ioctl(fd, WHISKY_NTMM_XSTATE_HANDOFF, &xstate_test) != 0)
        fail("xstate handoff");
    int migrator_status = 0;
    if (waitpid(migrator, &migrator_status, 0) < 0)
        fail("wait for affinity migrator");
    printf("xstate_iterations=%u migrations=%u mismatches=%u\n",
           xstate_test.iterations, xstate_test.migrations,
           xstate_test.mismatches);
    if (!WIFEXITED(migrator_status) || WEXITSTATUS(migrator_status) != 0) {
        fprintf(stderr, "affinity migration controller failed\n");
        return EXIT_FAILURE;
    }
    if (!xstate_test.migrations) {
        fprintf(stderr, "xstate test did not observe CPU migration\n");
        return EXIT_FAILURE;
    }
    if (xstate_test.mismatches) {
        fprintf(stderr, "xstate mismatches=%u migrations=%u\n",
                xstate_test.mismatches, xstate_test.migrations);
        return EXIT_FAILURE;
    }

    struct whisky_ntmm_info info = {0};
    if (ioctl(fd, WHISKY_NTMM_QUERY, &info) != 0) fail("query");
    if (!info.shared_page_pfn || !info.kernel_pgd || !info.user_pgd ||
        !info.pti_enabled || info.kernel_pgd == info.user_pgd ||
        info.shared_page_count < 4) {
        fprintf(stderr, "unexpected PTI state: kernel_pgd=0x%" PRIx64
                " user_pgd=0x%" PRIx64 " pfn=%" PRIu64 " pti=%u\n",
                (uint64_t)info.kernel_pgd, (uint64_t)info.user_pgd,
                (uint64_t)info.shared_page_pfn,
                info.pti_enabled);
        return EXIT_FAILURE;
    }

    unsigned char *first = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                MAP_SHARED, fd, 0);
    unsigned char *second = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, fd, 0);
    if (first == MAP_FAILED || second == MAP_FAILED) fail("mmap");
    first[0] = 0x5a;
    if (second[0] != 0x5a) {
        fprintf(stderr, "shared backing mismatch: 0x%02x\n", second[0]);
        return EXIT_FAILURE;
    }

    if (ioctl(fd, WHISKY_NTMM_FLUSH) != 0) fail("flush");
    struct whisky_ntmm_info flushed = {0};
    if (ioctl(fd, WHISKY_NTMM_QUERY, &flushed) != 0) fail("query after flush");
    if (!flushed.callback_count) {
        fprintf(stderr, "cross-CPU callback did not run\n");
        return EXIT_FAILURE;
    }

    if (munmap(first, 4096) != 0 || munmap(second, 4096) != 0)
        fail("munmap");
    struct whisky_ntmm_info unmapped = {0};
    if (ioctl(fd, WHISKY_NTMM_QUERY, &unmapped) != 0) fail("query after unmap");
    if (unmapped.mapping_count != 0) {
        fprintf(stderr, "mapping lifetime leak: %u\n", unmapped.mapping_count);
        return EXIT_FAILURE;
    }
    unsigned char *stack_backing = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                        MAP_SHARED, fd, 4096);
    if (stack_backing == MAP_FAILED) fail("stack mmap");
    if (stack_backing[0] != 0) {
        fprintf(stderr, "new shared page was not zeroed: 0x%02x\n",
                stack_backing[0]);
        return EXIT_FAILURE;
    }

    if (ioctl(fd, WHISKY_NTMM_UPPER_MAP) != 0) fail("upper map");
    struct whisky_ntmm_info upper = {0};
    if (ioctl(fd, WHISKY_NTMM_QUERY, &upper) != 0) fail("upper query");
    if (!upper.upper_mapped || !upper.upper_address ||
        upper.upper_mapping_count != 1 || upper.upper_page_count < 4 ||
        !upper.upper_pte_value ||
        upper.upper_protection != 3 ||
        (upper.upper_pgd_value & UINT64_C(1)) == 0 ||
        (upper.upper_p4d_value & UINT64_C(1)) == 0 ||
        (upper.upper_pud_value & UINT64_C(1)) == 0 ||
        (upper.upper_pmd_value & UINT64_C(1)) == 0 ||
        (upper.upper_pte_value & UINT64_C(1)) == 0 ||
        (upper.upper_pgd_value & UINT64_C(4)) == 0 ||
        (upper.upper_p4d_value & UINT64_C(4)) == 0 ||
        (upper.upper_pud_value & UINT64_C(4)) == 0 ||
        (upper.upper_pmd_value & UINT64_C(4)) == 0 ||
        (upper.upper_pte_value & UINT64_C(4)) == 0) {
        fprintf(stderr, "upper mapping was not installed: mapped=%u count=%u"
                " address=0x%" PRIx64 " pte=0x%" PRIx64 " prot=%u\n",
                upper.upper_mapped, upper.upper_mapping_count,
                (uint64_t)upper.upper_address, (uint64_t)upper.upper_pte_value,
                upper.upper_protection);
        return EXIT_FAILURE;
    }
    if (upper.kernel_upper_pgd_value !=
        upper.kernel_upper_pgd_original_value) {
        fprintf(stderr, "kernel-root entry changed during installation\n");
        return EXIT_FAILURE;
    }
    const uint64_t kernel_root_value = upper.kernel_upper_pgd_value;
    volatile unsigned char *upper_address =
        (volatile unsigned char *)(uintptr_t)upper.upper_address;
    if (*upper_address != 0x5a) {
        fprintf(stderr, "upper direct read mismatch: 0x%02x\n",
                *upper_address);
        return EXIT_FAILURE;
    }
    if (try_upper_write(upper_address, 0xa5) != 0) {
        fprintf(stderr, "upper direct write faulted\n");
        return EXIT_FAILURE;
    }
    volatile unsigned char *upper_stack = upper_address + 4096;
    *upper_stack = 0x6d;
    if (stack_backing[0] != 0x6d) {
        fprintf(stderr, "upper stack page did not reach shared backing\n");
        return EXIT_FAILURE;
    }
    if (munmap(stack_backing, 4096) != 0) fail("stack munmap");
    unsigned char *verify = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, fd, 0);
    if (verify == MAP_FAILED) fail("verify mmap");
    if (verify[0] != 0xa5) {
        fprintf(stderr, "upper write did not reach shared backing: 0x%02x\n",
                verify[0]);
        return EXIT_FAILURE;
    }
    if (munmap(verify, 4096) != 0) fail("verify munmap");
    /* Populate code through the ordinary shared view before making the
     * upper mapping executable.  The sequence returns 0x13579bdf. */
    unsigned char *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_SHARED, fd, 0);
    if (code == MAP_FAILED) fail("code mmap");
    const unsigned char return_code[] = {
        0xb8, 0xdf, 0x9b, 0x57, 0x13, /* mov eax, 0x13579bdf */
        0xc3                                      /* ret */
    };
    memcpy(code, return_code, sizeof(return_code));
    if (munmap(code, 4096) != 0) fail("code munmap");

    uint32_t read_exec = WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_EXEC;
    if (ioctl(fd, WHISKY_NTMM_UPPER_PROTECT, &read_exec) != 0)
        fail("upper protect read-exec");
    if (ioctl(fd, WHISKY_NTMM_QUERY, &upper) != 0) fail("upper rx query");
    if (upper.upper_protection != read_exec) {
        fprintf(stderr, "upper executable transition failed: %u\n",
                upper.upper_protection);
        return EXIT_FAILURE;
    }
    typedef uint32_t (*upper_code_fn)(void);
    if (((upper_code_fn)(uintptr_t)upper.upper_address)() != UINT32_C(0x13579bdf)) {
        fprintf(stderr, "upper executable page returned the wrong value\n");
        return EXIT_FAILURE;
    }

    uint32_t read_only = WHISKY_NTMM_PROT_READ;
    if (ioctl(fd, WHISKY_NTMM_UPPER_PROTECT, &read_only) != 0)
        fail("upper protect read-only");
    if (ioctl(fd, WHISKY_NTMM_QUERY, &upper) != 0) fail("upper ro query");
    if (upper.upper_protection != 1) {
        fprintf(stderr, "upper protection transition failed: %u\n",
                upper.upper_protection);
        return EXIT_FAILURE;
    }
    if (*upper_address != return_code[0]) {
        fprintf(stderr, "upper read-only read mismatch: 0x%02x\n",
                *upper_address);
        return EXIT_FAILURE;
    }
    if (try_upper_write(upper_address, 0x3c) == 0) {
        fprintf(stderr, "upper read-only write was not blocked\n");
        return EXIT_FAILURE;
    }
    if (ioctl(fd, WHISKY_NTMM_QUERY, &upper) != 0) fail("upper ro requery");
    if (upper.kernel_upper_pgd_value != kernel_root_value) {
        fprintf(stderr, "kernel-root entry changed unexpectedly\n");
        return EXIT_FAILURE;
    }
    uint32_t read_write = WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_WRITE;
    if (ioctl(fd, WHISKY_NTMM_UPPER_PROTECT, &read_write) != 0)
        fail("upper protect read-write");
    const uint64_t parent_upper_address = upper.upper_address;

    int child_pipe[2];
    if (pipe(child_pipe) != 0) fail("pipe");

    const pid_t child = fork();
    if (child < 0) fail("fork");
    if (child == 0) {
        close(child_pipe[0]);
        const int child_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
        if (child_fd < 0) _exit(EXIT_FAILURE);
        if (ioctl(child_fd, WHISKY_NTMM_UPPER_MAP) != 0)
            _exit(EXIT_FAILURE);
        struct whisky_ntmm_info child_info = {0};
        if (ioctl(child_fd, WHISKY_NTMM_QUERY, &child_info) != 0)
            _exit(EXIT_FAILURE);
        if (write(child_pipe[1], &child_info, sizeof(child_info)) !=
            (ssize_t)sizeof(child_info))
            _exit(EXIT_FAILURE);
        unsigned char *child_mapping = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                            MAP_SHARED, child_fd, 0);
        if (child_mapping == MAP_FAILED) _exit(EXIT_FAILURE);
        child_mapping[0] = 0x33;
        _exit(EXIT_SUCCESS);
    }
    close(child_pipe[1]);
    int status = 0;
    if (waitpid(child, &status, 0) < 0) fail("waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS) {
        fprintf(stderr, "process-exit mapping test failed\n");
        return EXIT_FAILURE;
    }
    struct whisky_ntmm_info child_info = {0};
    if (read(child_pipe[0], &child_info, sizeof(child_info)) !=
        (ssize_t)sizeof(child_info))
        fail("child upper query");
    close(child_pipe[0]);
    if (child_info.kernel_pgd == upper.kernel_pgd ||
        child_info.upper_pgd == upper.upper_pgd ||
        child_info.upper_pte == upper.upper_pte ||
        child_info.upper_address != parent_upper_address ||
        ((child_info.upper_pte_value >> 12) & UINT64_C(0xffffffffff)) !=
            ((upper.upper_pte_value >> 12) & UINT64_C(0xffffffffff))) {
        fprintf(stderr, "child upper mapping was not independent: parent pgd=0x%" PRIx64
                " child pgd=0x%" PRIx64 " parent branch=0x%" PRIx64
                " child branch=0x%" PRIx64 " parent addr=0x%" PRIx64
                " child addr=0x%" PRIx64 " parent pte=0x%" PRIx64
                " child pte=0x%" PRIx64 "\n",
                (uint64_t)upper.kernel_pgd, (uint64_t)child_info.kernel_pgd,
                (uint64_t)upper.upper_pgd, (uint64_t)child_info.upper_pgd,
                parent_upper_address, (uint64_t)child_info.upper_address,
                (uint64_t)upper.upper_pte_value,
                (uint64_t)child_info.upper_pte_value);
        return EXIT_FAILURE;
    }
    struct whisky_ntmm_info after_exit = {0};
    if (ioctl(fd, WHISKY_NTMM_QUERY, &after_exit) != 0) fail("query after exit");
    if (after_exit.mapping_count != 0 || after_exit.upper_mapping_count != 1) {
        fprintf(stderr, "process-exit mapping leak: %u\n", after_exit.mapping_count);
        return EXIT_FAILURE;
    }
    if (ioctl(fd, WHISKY_NTMM_UPPER_UNMAP) != 0) fail("upper unmap");
    if (ioctl(fd, WHISKY_NTMM_QUERY, &upper) != 0) fail("upper final query");
    if (upper.upper_mapped || upper.upper_mapping_count != 0) {
        fprintf(stderr, "upper mapping lifetime leak\n");
        return EXIT_FAILURE;
    }
    unsigned char unmapped_value = 0;
    if (try_upper_read(upper_address, &unmapped_value) == 0) {
        fprintf(stderr, "upper address remained accessible after unmap\n");
        return EXIT_FAILURE;
    }

    unsigned char *mirror_source = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mirror_source == MAP_FAILED)
        fail("mirror source mmap");
    mirror_source[0] = 0x71;
    struct whisky_ntmm_mirror mirror = {
        .source_address = (uintptr_t)mirror_source,
        .size = 4096,
        .protection = WHISKY_NTMM_PROT_READ,
    };
    if (ioctl(fd, WHISKY_NTMM_UPPER_MIRROR, &mirror) != 0)
        fail("read-only mirror");
    if (ioctl(fd, WHISKY_NTMM_QUERY, &upper) != 0)
        fail("mirror query");
    volatile unsigned char *mirror_address =
        (volatile unsigned char *)(uintptr_t)mirror.upper_address;
    if (*mirror_address != 0x71 || upper.upper_protection !=
        WHISKY_NTMM_PROT_READ || try_upper_write(mirror_address, 0x72) == 0) {
        fprintf(stderr, "mirror PTE did not enforce read-only protection\n");
        return EXIT_FAILURE;
    }
    if (ioctl(fd, WHISKY_NTMM_UPPER_UNMAP) != 0)
        fail("mirror unmap");
    if (mprotect(mirror_source, 4096, PROT_READ) != 0)
        fail("mirror source protect");
    mirror.protection = WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_WRITE;
    errno = 0;
    const int denied_mirror = ioctl(fd, WHISKY_NTMM_UPPER_MIRROR, &mirror);
    if (denied_mirror != -1 || errno != EACCES) {
        fprintf(stderr, "mirror accepted write without writable source VMA result=%d errno=%d\n",
                denied_mirror, errno);
        return EXIT_FAILURE;
    }
    munmap(mirror_source, 4096);
    printf("PASS pti=1 shared_pfn=%" PRIu64 " callbacks=%u upper=0x%" PRIx64
           " xstate_iterations=%u xstate_migrations=%u\n",
           (uint64_t)info.shared_page_pfn, flushed.callback_count,
           parent_upper_address, xstate_test.iterations,
           xstate_test.migrations);
    close(fd);
    return EXIT_SUCCESS;
}
