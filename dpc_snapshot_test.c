// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "whisky_ntmm.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static uint64_t image_id;
static pthread_barrier_t delivery_start;
static atomic_uint active_runners;
static atomic_uint completed_runners;
struct runner {
    int cpu;
    uint16_t role;
    uint32_t status;
    uint64_t object;
    struct runner **retired;
};
static bool delivery_runner(const struct runner *r)
{
    return r->role == 'H' || r->role == 'P';
}

/* Even a setup failure must release the other CPU and the probe thread. */
static void enter_delivery(const struct runner *r)
{
    if (!delivery_runner(r))
        return;
    if (r->status)
        atomic_fetch_add(&completed_runners, 1);
    else
        atomic_fetch_add(&active_runners, 1);
    pthread_barrier_wait(&delivery_start);
}

static void *run(void *argument)
{
    struct runner *r = argument;
    volatile unsigned char selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(r->cpu, &mask);
    if (sched_setaffinity(0, sizeof(mask), &mask)) {
        r->status = 1;
        enter_delivery(r);
        return NULL;
    }
    int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    void *gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                        (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (fd < 0 || gateway == MAP_FAILED ||
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096UL, (unsigned long)&selector)) {
        r->status = 2;
        if (gateway != MAP_FAILED)
            munmap(gateway, 4096);
        if (fd >= 0)
            close(fd);
        enter_delivery(r);
        return NULL;
    }
    struct whisky_ntmm_registration registration = {
        .version = WHISKY_NTMM_ABI_VERSION,
        .selector = (uintptr_t)&selector,
        .gateway_start = (uintptr_t)gateway,
        .gateway_end = (uintptr_t)gateway + 4096,
    };
    uint16_t name[64];
    char ascii[64];
    snprintf(ascii, sizeof(ascii), "\\Driver\\DpcSnapshot%c", r->role);
    size_t length = strlen(ascii);
    for (size_t i = 0; i <= length; ++i)
        name[i] = ascii[i];
    struct whisky_ntmm_unicode_string driver_name = {
        .length = length * 2, .maximum_length = (length + 1) * 2,
        .buffer = (uintptr_t)name,
    };
    struct whisky_ntmm_unicode_string role = {
        .length = 2, .maximum_length = 2, .buffer = (uintptr_t)&r->role,
    };
    struct whisky_ntmm_driver_start start = {
        .image_id = image_id, .driver_name = (uintptr_t)&driver_name,
        .registry_path = (uintptr_t)&role,
    };
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &registration))
        r->status = 3;
    enter_delivery(r);
    if (!r->status) {
        typedef long (*gateway_fn)(long, long, long, long, long, long, long);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        long result = 0;
        if (r->retired) {
            for (unsigned i = 0; i < 3; ++i) {
                if (!r->retired[i]->object)
                    continue;
                struct whisky_ntmm_driver_stop stop = {
                    .driver_object = r->retired[i]->object,
                };
                long stopped = ((gateway_fn)gateway)(SYS_ioctl, fd,
                    WHISKY_NTMM_DRIVER_STOP, (long)&stop, 0, 0, 0);
                if (stopped) {
                    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
                    fprintf(stderr, "stop role %c failed result=%ld\n",
                            r->retired[i]->role, stopped);
                    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
                    result = stopped;
                }
            }
        } else {
            result = ((gateway_fn)gateway)(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                                          (long)&start, 0, 0, 0);
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (delivery_runner(r)) {
            atomic_fetch_sub(&active_runners, 1);
            atomic_fetch_add(&completed_runners, 1);
        }
        r->status = result ? 4 : start.entry_status;
        r->object = start.driver_object;
        if (ioctl(fd, WHISKY_NTMM_UNREGISTER))
            r->status = 5;
    }
    prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0UL, 0UL, 0UL);
    munmap(gateway, 4096);
    close(fd);
    return NULL;
}
int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    int input = open(argv[1], O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || input < 0 || fstat(input, &st))
        return 2;
    void *bytes = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, input, 0);
    if (bytes == MAP_FAILED)
        return 2;
    struct whisky_ntmm_pe_load image = {
        .image = (uintptr_t)bytes, .size = st.st_size,
        .flags = WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE,
        .module_name = (uintptr_t)"dpc_snapshot_semantic_test.sys",
        .module_name_length = sizeof("dpc_snapshot_semantic_test.sys") - 1,
    };
    if (ioctl(fd, WHISKY_NTMM_PE_LOAD, &image)) {
        perror("stage DPC snapshot fixture");
        return 1;
    }
    image_id = image.image_id;
    struct runner setup = {.cpu = 1, .role = 'S'};
    struct runner holder = {.cpu = 0, .role = 'H'};
    struct runner producer = {.cpu = 1, .role = 'P'};
    run(&setup);
    if (!setup.status) {
        int result = ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &image_id);
        if (result != -1 || errno != EBUSY) {
            fprintf(stderr, "expected busy image after DPC setup, rc=%d errno=%d\n",
                    result, errno);
            return 1;
        }
        puts("DPC registered image unload rejected with EBUSY");
    }
    pthread_t a, b;
    if (setup.status || pthread_barrier_init(&delivery_start, NULL, 3) ||
        pthread_create(&a, NULL, run, &holder) ||
        pthread_create(&b, NULL, run, &producer))
        return 1;
    pthread_barrier_wait(&delivery_start);
    unsigned int busy = 0;
    int bad_unload = 0;
    while (atomic_load(&completed_runners) != 2 && busy < 128) {
        if (!atomic_load(&active_runners))
            break;
        if (ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &image_id) != -1 || errno != EBUSY) {
            fprintf(stderr, "unexpected PE unload during delivery: errno=%d\n", errno);
            bad_unload = 1;
            break;
        }
        ++busy;
        usleep(10000);
    }
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    pthread_barrier_destroy(&delivery_start);
    printf("DPC unload probes while runners active=%u\n", busy);
    printf("DPC snapshot setup=%08x holder=%08x producer=%08x\n",
           setup.status, holder.status, producer.status);
    int failed = setup.status || holder.status || producer.status ||
                 bad_unload || !busy;
    struct runner *all[] = {&producer, &holder, &setup};
    struct runner cleanup = {.cpu = 1, .retired = all};
    run(&cleanup);
    failed |= cleanup.status != 0;
    int unload_result;
    unsigned retry = 0;
    do {
        unload_result = ioctl(fd, WHISKY_NTMM_PE_UNLOAD, &image_id);
        if (!unload_result || errno != EBUSY)
            break;
        usleep(10000);
    } while (++retry < 500);
    if (unload_result) {
        fprintf(stderr, "unload fixture failed errno=%d\n", errno);
        failed = 1;
    }
    munmap(bytes, st.st_size);
    close(input);
    close(fd);
    puts(failed ? "FAIL" : "PASS");
    return failed;
}
