/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include "whisky_ntmm.h"
#include <fcntl.h>
#include <errno.h>
#include <linux/prctl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static _Thread_local void *gateway;
static _Thread_local int fd;
static int worker_fd;
static void *worker_gateway;
static uint64_t image_id;
static _Thread_local volatile unsigned char selector;
static volatile int worker_status;
static atomic_bool owner_ready;
static atomic_bool owner_may_exit;
static __u64 owner_driver;
static __u64 started_drivers[64];
static atomic_uint started_driver_count;
static void *cross_irp_output;

static void fail(const char *stage)
{
    perror(stage);
    exit(1);
}

static int module_refs(void)
{
    FILE *refcnt = fopen("/sys/module/whisky_ntmm/refcnt", "r");
    int refs;

    if (!refcnt)
        fail("read module reference count");
    if (fscanf(refcnt, "%d", &refs) != 1) {
        fprintf(stderr, "invalid module reference count\n");
        exit(1);
    }
    fclose(refcnt);
    return refs;
}

static long gateway_call(long nr, long a1, long a2, long a3)
{
    typedef long (*call_t)(long, long, long, long, long, long, long);
    return ((call_t)gateway)(nr, a1, a2, a3, 0, 0, 0);
}

static void register_current(void)
{
    struct whisky_ntmm_registration registration = {
        .version = WHISKY_NTMM_ABI_VERSION,
        .selector = (uintptr_t)&selector,
        .gateway_start = (uintptr_t)gateway,
        .gateway_end = (uintptr_t)gateway + 4096,
    };

    {
        long result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_REGISTER,
                                   (long)(uintptr_t)&registration);

        if (result) {
            fprintf(stderr, "register thread result=%ld\n", result);
            fail("register thread");
        }
    }
}

static void stage_irp_timeout(void)
{
    static const uint16_t select_key[] = u"\\Registry\\Machine\\System\\Select";
    static const uint16_t current_name[] = u"Current";
    static const uint16_t policy_key[] =
        u"\\Registry\\Machine\\System\\ControlSet001\\Control\\Session Manager\\I/O System";
    static const uint16_t timeout_name[] = u"IoIrpCompletionTimeoutInSeconds";
    uint32_t current = 1;
    uint32_t seconds = 2;
    struct whisky_ntmm_registry_value value = {
        .key_path = (uintptr_t)select_key,
        .key_path_length = sizeof(select_key) - 2,
        .value_name = (uintptr_t)current_name,
        .value_name_length = sizeof(current_name) - 2,
        .type = 4,
        .data = (uintptr_t)&current,
        .data_length = sizeof(current),
    };

    if (ioctl(fd, WHISKY_NTMM_REGISTRY_SET, &value))
        fail("select the IRP policy control set");
    value.key_path = (uintptr_t)policy_key;
    value.key_path_length = sizeof(policy_key) - 2;
    value.value_name = (uintptr_t)timeout_name;
    value.value_name_length = sizeof(timeout_name) - 2;
    value.data = (uintptr_t)&seconds;
    if (ioctl(fd, WHISKY_NTMM_REGISTRY_SET, &value))
        fail("stage the two-second IRP rundown policy");
}

static int start_driver_with_object(const char *name, uint16_t role,
                                    __u64 *driver_object)
{
    uint16_t name_buffer[64];
    uint16_t role_data[5] = {role};
    struct whisky_ntmm_unicode_string driver_name = {};
    struct whisky_ntmm_unicode_string registry_path = {
        .length = sizeof(role),
        .maximum_length = sizeof(role_data),
        .buffer = (uintptr_t)role_data,
    };
    struct whisky_ntmm_driver_start start = {};
    size_t length = strlen(name);
    size_t index;

    for (index = 0; index < length; ++index)
        name_buffer[index] = (uint16_t)name[index];
    driver_name.length = (uint16_t)(length * sizeof(uint16_t));
    driver_name.maximum_length = driver_name.length + sizeof(uint16_t);
    driver_name.buffer = (uintptr_t)name_buffer;
    start.image_id = image_id;
    start.driver_name = (uintptr_t)&driver_name;
    if (role == 'I') {
        uintptr_t output = (uintptr_t)cross_irp_output;

        memcpy(role_data + 1, &output, sizeof(output));
        registry_path.length = sizeof(role_data);
    }
    if (role)
        start.registry_path = (uintptr_t)&registry_path;
    long result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                               (long)(uintptr_t)&start);
    if (result) {
        fprintf(stderr, "DriverStart failed name=%s role=%u result=%ld\n",
                name, role, result);
        return -1;
    }
    if (driver_object)
        *driver_object = start.driver_object;
    return (int)start.entry_status;
}

static int start_driver(const char *name, uint16_t role)
{
    __u64 object;
    int status = start_driver_with_object(name, role, &object);

    if (!status) {
        unsigned int index = atomic_fetch_add(&started_driver_count, 1);

        if (index >= sizeof(started_drivers) / sizeof(started_drivers[0]))
            abort();
        started_drivers[index] = object;
    }
    return status;
}

static void attach_dispatcher(int control_fd)
{
    fd = control_fd;
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED)
        fail("map worker gateway");
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector))
        fail("worker SUD");
    register_current();
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

static void disable_dispatcher(void)
{
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (gateway_call(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                     PR_SYS_DISPATCH_OFF, 0))
        fail("worker disable SUD");
}

static void *dispatcher_thread(void *role)
{
    uint16_t driver_role = (uintptr_t)role;

    attach_dispatcher(worker_fd);
    worker_gateway = gateway;
    if (driver_role == 'I')
        worker_status = start_driver("\\Driver\\DispatchIrpRequestor", driver_role);
    else if (driver_role == 'T')
        worker_status = start_driver("\\Driver\\DispatchIrpTimeout", driver_role);
    else if (driver_role == 'j')
        worker_status = start_driver("\\Driver\\DispatchInFlight", driver_role);
    else if (role)
        worker_status = start_driver("\\Driver\\DispatchApcWaiter", 'W');
    else if (getenv("WHISKY_OWNER_DPC_ONLY"))
        worker_status = start_driver_with_object("\\Driver\\DispatchOwner",
                                                 'D', &owner_driver);
    else
        worker_status = start_driver_with_object("\\Driver\\DispatchOwner", 0,
                                                 &owner_driver);
    disable_dispatcher();
    if (!role) {
        atomic_store_explicit(&owner_ready, 1, memory_order_release);
        while (!atomic_load_explicit(&owner_may_exit, memory_order_acquire))
            sched_yield();
    }
    return NULL;
}

struct dispatch_stop {
    struct whisky_ntmm_driver_stop request;
    long result;
};

static void *stop_test_driver(void *opaque)
{
    struct dispatch_stop *stop = opaque;
    int control_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);

    if (control_fd < 0)
        fail("open driver-stop control");
    attach_dispatcher(control_fd);
    stop->result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                                (long)(uintptr_t)&stop->request);
    disable_dispatcher();
    if (munmap(gateway, 4096) || close(fd))
        fail("close driver-stop control");
    return NULL;
}

static void test_dispatch_stop(void)
{
    struct dispatch_stop stop = {};
    pthread_t dispatch_thread, stop_thread;
    int status, verify_status;

    status = start_driver_with_object("\\Driver\\DispatchUnloadTarget", 'B',
                                      &stop.request.driver_object);
    if (status || !stop.request.driver_object) {
        fprintf(stderr, "dispatch-stop setup status=0x%x\n", status);
        exit(1);
    }
    worker_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (worker_fd < 0 || pthread_create(&dispatch_thread, NULL, dispatcher_thread,
                                       (void *)(uintptr_t)'j'))
        fail("start held dispatch");
    status = start_driver("\\Driver\\DispatchUnloadReady", 'G');
    if (status) {
        fprintf(stderr, "dispatch-stop rendezvous status=0x%x\n", status);
        exit(1);
    }
    if (pthread_create(&stop_thread, NULL, stop_test_driver, &stop))
        fail("start concurrent driver stop");
    status = start_driver("\\Driver\\DispatchUnloadProbe", 'R');
    if (pthread_join(stop_thread, NULL) || pthread_join(dispatch_thread, NULL) ||
        munmap(worker_gateway, 4096) || close(worker_fd))
        fail("retire dispatch-stop threads");
    verify_status = start_driver("\\Driver\\DispatchUnloadVerify", 'V');
    if (status || verify_status || worker_status || stop.result ||
        !stop.request.unload_called) {
        fprintf(stderr,
                "dispatch-stop probe=0x%x verify=0x%x dispatch=0x%x stop=%ld unload=%u\n",
                status, verify_status, worker_status, stop.result,
                stop.request.unload_called);
        exit(1);
    }
}

static void test_pending_irp_stop(void)
{
    struct whisky_ntmm_driver_stop stop = {};
    long result;
    int status;
    int refs, pending_refs, completed_refs;

    status = start_driver_with_object("\\Driver\\DispatchPendingTarget", 'B',
                                      &stop.driver_object);
    if (status || !stop.driver_object) {
        fprintf(stderr, "pending-stop setup status=0x%x\n", status);
        exit(1);
    }
    refs = module_refs();
    status = start_driver("\\Driver\\DispatchPendingPost", 'P');
    if (status) {
        fprintf(stderr, "pending-stop post status=0x%x\n", status);
        exit(1);
    }
    result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                          (long)(uintptr_t)&stop);
    pending_refs = module_refs();
    status = start_driver("\\Driver\\DispatchPendingComplete", 'K');
    completed_refs = module_refs();
    if (result != -EBUSY || stop.unload_called || status ||
        pending_refs != refs + 1 || completed_refs != refs) {
        fprintf(stderr, "pending-stop result=%ld unload=%u completion=0x%x refs=%d/%d/%d\n",
                result, stop.unload_called, status, refs, pending_refs, completed_refs);
        exit(1);
    }
    result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                          (long)(uintptr_t)&stop);
    status = start_driver("\\Driver\\DispatchPendingVerify", 'V');
    if (result || !stop.unload_called || status) {
        fprintf(stderr, "pending-stop retry=%ld unload=%u verify=0x%x\n",
                result, stop.unload_called, status);
        exit(1);
    }
}

static void test_completion_registration_stop(void)
{
    struct whisky_ntmm_driver_stop stop = {};
    long result;
    int status;
    int refs, registered_refs, freed_refs;

    status = start_driver_with_object("\\Driver\\DispatchCompletionTarget", 'B',
                                      &stop.driver_object);
    if (status || !stop.driver_object) {
        fprintf(stderr, "completion-stop setup status=0x%x\n", status);
        exit(1);
    }
    refs = module_refs();
    status = start_driver("\\Driver\\DispatchCompletionRegister", 'F');
    if (status) {
        fprintf(stderr, "completion-stop register status=0x%x\n", status);
        exit(1);
    }
    result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                          (long)(uintptr_t)&stop);
    registered_refs = module_refs();
    status = start_driver("\\Driver\\DispatchCompletionFree", 'H');
    freed_refs = module_refs();
    if (result != -EBUSY || stop.unload_called || status ||
        registered_refs != refs + 1 || freed_refs != refs) {
        fprintf(stderr, "completion-stop result=%ld unload=%u free=0x%x refs=%d/%d/%d\n",
                result, stop.unload_called, status, refs, registered_refs, freed_refs);
        exit(1);
    }
    result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                          (long)(uintptr_t)&stop);
    status = start_driver("\\Driver\\DispatchCompletionVerify", 'V');
    if (result || !stop.unload_called || status) {
        fprintf(stderr, "completion-stop retry=%ld unload=%u verify=0x%x\n",
                result, stop.unload_called, status);
        exit(1);
    }
}

struct irp_test_thread {
    const char *name;
    uint16_t role;
    int status;
    int control_fd;
    void *mapping;
};

static void *run_irp_test_driver(void *opaque)
{
    struct irp_test_thread *worker = opaque;

    worker->control_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (worker->control_fd < 0)
        fail("open IRP rundown control");
    attach_dispatcher(worker->control_fd);
    worker->mapping = gateway;
    worker->status = start_driver(worker->name, worker->role);
    disable_dispatcher();
    return NULL;
}

static void test_completion_during_rundown(void)
{
    struct irp_test_thread requestor = {
        .name = "\\Driver\\DispatchCompletionRundownRequestor", .role = 'X',
    };
    struct irp_test_thread completion = {
        .name = "\\Driver\\DispatchCompletionRundownCompleter", .role = 'Y',
    };
    pthread_t requestor_thread, completion_thread;
    int status;

    status = start_driver("\\Driver\\DispatchCompletionRundownSetup", 'A');
    if (status) {
        fprintf(stderr, "completion rundown setup status=0x%x\n", status);
        exit(1);
    }
    if (pthread_create(&requestor_thread, NULL, run_irp_test_driver, &requestor) ||
        pthread_create(&completion_thread, NULL, run_irp_test_driver, &completion))
        fail("start IRP rundown fixture threads");
    if (pthread_join(requestor_thread, NULL) || munmap(requestor.mapping, 4096) ||
        close(requestor.control_fd))
        fail("retire in-flight IRP requestor");
    status = start_driver("\\Driver\\DispatchCompletionRundownRelease", 'Z');
    if (pthread_join(completion_thread, NULL) || munmap(completion.mapping, 4096) ||
        close(completion.control_fd))
        fail("retire in-flight IRP completer");
    if (requestor.status || completion.status || status) {
        fprintf(stderr, "completion rundown requestor=0x%x completer=0x%x release=0x%x\n",
                requestor.status, completion.status, status);
        exit(1);
    }
}

static void test_close_completion(void)
{
    struct irp_test_thread requestor = {
        .name = "\\Driver\\DispatchCloseRequestor", .role = 'n',
    };
    pthread_t requestor_thread;
    int status;

    status = start_driver("\\Driver\\DispatchCloseSetup", 'M');
    if (status) {
        fprintf(stderr, "close completion setup status=0x%x\n", status);
        exit(1);
    }
    if (pthread_create(&requestor_thread, NULL, run_irp_test_driver, &requestor))
        fail("start close IRP requestor");
    status = start_driver("\\Driver\\DispatchCloseCompleter", 'O');
    if (pthread_join(requestor_thread, NULL) || munmap(requestor.mapping, 4096) ||
        close(requestor.control_fd))
        fail("retire close IRP requestor");
    if (requestor.status || status) {
        fprintf(stderr, "close completion requestor=0x%x completer=0x%x\n",
                requestor.status, status);
        exit(1);
    }
}

static void test_pending_create_completion(void)
{
    struct irp_test_thread requestor = {
        .name = "\\Driver\\DispatchPendingCreateRequestor", .role = 'Q',
    };
    pthread_t requestor_thread;
    int status;

    status = start_driver("\\Driver\\DispatchPendingCreateSetup", 'J');
    if (status) {
        fprintf(stderr, "pending create setup status=0x%x\n", status);
        exit(1);
    }
    if (pthread_create(&requestor_thread, NULL, run_irp_test_driver, &requestor))
        fail("start pending create IRP requestor");
    status = start_driver("\\Driver\\DispatchPendingCreateCompleter", 'U');
    if (pthread_join(requestor_thread, NULL) || munmap(requestor.mapping, 4096) ||
        close(requestor.control_fd))
        fail("retire pending create IRP requestor");
    if (requestor.status || status) {
        fprintf(stderr, "pending create completion requestor=0x%x completer=0x%x\n",
                requestor.status, status);
        exit(1);
    }
}

static void test_paging_completion(void)
{
    struct irp_test_thread requestor = {
        .name = "\\Driver\\DispatchPagingRequestor", .role = 'b',
    };
    struct whisky_ntmm_driver_stop stop = {};
    pthread_t requestor_thread;
    int status;
    long busy[2], stopped;
    int completion_status[2];

    status = start_driver_with_object("\\Driver\\DispatchPagingTarget", 'a',
                                      &stop.driver_object);
    if (status || !stop.driver_object) {
        fprintf(stderr, "paging completion setup status=0x%x\n", status);
        exit(1);
    }
    if (pthread_create(&requestor_thread, NULL, run_irp_test_driver, &requestor))
        fail("start paging IRP requestor");
    status = start_driver("\\Driver\\DispatchPagingReady", 'c');
    if (status) {
        fprintf(stderr, "paging completion readiness status=0x%x\n", status);
        exit(1);
    }
    busy[0] = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                            (long)(uintptr_t)&stop);
    if (busy[0] != -EBUSY) {
        fprintf(stderr, "paging stop with two requests result=%ld\n", busy[0]);
        exit(1);
    }
    completion_status[0] = start_driver("\\Driver\\DispatchPagingReadComplete", 'd');
    busy[1] = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                            (long)(uintptr_t)&stop);
    if (busy[1] != -EBUSY) {
        fprintf(stderr, "paging stop with one request result=%ld\n", busy[1]);
        exit(1);
    }
    completion_status[1] = start_driver("\\Driver\\DispatchPagingCloseComplete", 'e');
    if (pthread_join(requestor_thread, NULL) || munmap(requestor.mapping, 4096) ||
        close(requestor.control_fd))
        fail("retire paging IRP requestor");
    stopped = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                            (long)(uintptr_t)&stop);
    if (requestor.status || completion_status[0] || completion_status[1] || stopped) {
        fprintf(stderr,
                "paging completion requestor=0x%x read=0x%x close=0x%x stop=%ld\n",
                requestor.status, completion_status[0], completion_status[1], stopped);
        exit(1);
    }
}

static void test_async_paging_completion(void)
{
    struct irp_test_thread requestor = {
        .name = "\\Driver\\DispatchAsyncPagingRequestor", .role = 'g',
    };
    struct whisky_ntmm_driver_stop stop = {};
    pthread_t requestor_thread;
    int status;
    long result;

    status = start_driver_with_object("\\Driver\\DispatchAsyncPagingTarget", 'f',
                                      &stop.driver_object);
    if (status || !stop.driver_object) {
        fprintf(stderr, "async paging setup status=0x%x\n", status);
        exit(1);
    }
    if (pthread_create(&requestor_thread, NULL, run_irp_test_driver, &requestor))
        fail("start async paging requestor");
    status = start_driver("\\Driver\\DispatchAsyncPagingReady", 'h');
    if (status) {
        fprintf(stderr, "async paging readiness status=0x%x\n", status);
        exit(1);
    }
    result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                          (long)(uintptr_t)&stop);
    if (result != -EBUSY) {
        fprintf(stderr, "async paging stop with pending request result=%ld\n", result);
        exit(1);
    }
    status = start_driver("\\Driver\\DispatchAsyncPagingComplete", 'i');
    if (pthread_join(requestor_thread, NULL) || munmap(requestor.mapping, 4096) ||
        close(requestor.control_fd))
        fail("retire async paging requestor");
    result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                          (long)(uintptr_t)&stop);
    if (requestor.status || status || result) {
        fprintf(stderr, "async paging requestor=0x%x completer=0x%x stop=%ld\n",
                requestor.status, status, result);
        exit(1);
    }
}

static void read_file(const char *path, void **data, size_t *size)
{
    int input = open(path, O_RDONLY | O_CLOEXEC);
    off_t length;

    if (input < 0 || (length = lseek(input, 0, SEEK_END)) <= 0 ||
        lseek(input, 0, SEEK_SET) < 0)
        abort();
    *size = (size_t)length;
    *data = malloc(*size);
    if (!*data || read(input, *data, *size) != (ssize_t)*size)
        abort();
    close(input);
}

int main(int argc, char **argv)
{
    struct whisky_ntmm_pe_load image = {};
    pthread_t thread;
    void *data;
    size_t size;

    if (argc != 2 && (argc != 3 || strcmp(argv[2], "--invalid-pool-free")))
        return 2;
    setbuf(stdout, NULL);
    setbuf(stderr, NULL);
    read_file(argv[1], &data, &size);
    fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        fail("open module");
    cross_irp_output = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cross_irp_output == MAP_FAILED)
        fail("reserve demand-zero IRP output");
    worker_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (worker_fd < 0)
        fail("open worker module");
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED)
        fail("map gateway");
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector))
        fail("main SUD");
    register_current();
    stage_irp_timeout();
    image.image = (uintptr_t)data;
    image.size = size;
    image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_EXECUTABLE;
    image.module_name = (uintptr_t)"dispatcher_semantic_test.sys";
    image.module_name_length = strlen((const char *)image.module_name);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    if (gateway_call(SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&image) || image.unresolved_imports)
        fail("stage image");
    image_id = image.image_id;
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (argc == 3) {
        int status = start_driver("\\Driver\\DispatchInvalidPoolFree", 'N');

        fprintf(stderr, "invalid pool free returned status=0x%x\n", status);
        return 1;
    }
    {
        int status = start_driver("\\Driver\\DispatchDpc", 'D');

        if (status) {
            fprintf(stderr, "DPC semantic fixture status=0x%x\n", status);
            return 1;
        }
        puts("DPC queue lifecycle passed");
        if (getenv("WHISKY_DPC_ONLY")) {
            struct whisky_ntmm_driver_stop stop = {
                .driver_object = started_drivers[0],
            };
            long stop_result = gateway_call(
                SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                (long)(uintptr_t)&stop);
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            if (stop_result || !stop.unload_called) {
                fprintf(stderr,
                        "DPC-only stop failed result=%ld unload_called=%u\n",
                        stop_result, stop.unload_called);
                return 1;
            }
            long unload_result = gateway_call(
                SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                (long)(uintptr_t)&image_id);
            if (unload_result) {
                fprintf(stderr, "DPC-only image unload failed result=%ld\n",
                        unload_result);
                return 1;
            }
            if (ioctl(fd, WHISKY_NTMM_UNREGISTER))
                fail("DPC-only unregister");
            if (gateway_call(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                             PR_SYS_DISPATCH_OFF, 0))
                fail("DPC-only disable SUD");
            if (close(worker_fd))
                fail("DPC-only close worker");
            if (munmap(gateway, 4096))
                fail("DPC-only unmap gateway");
            if (close(fd))
                fail("DPC-only close module");
            free(data);
            puts("DPC_ONLY PASS");
            return 0;
        }
    }
    if (pthread_create(&thread, NULL, dispatcher_thread, NULL) != 0)
        fail("create owner thread");
    while (!atomic_load_explicit(&owner_ready, memory_order_acquire))
        sched_yield();
    if (worker_status != 0) {
        fprintf(stderr, "owner DriverEntry status=0x%x\n", worker_status);
        atomic_store_explicit(&owner_may_exit, 1, memory_order_release);
        pthread_join(thread, NULL);
        return 1;
    }
    if (getenv("WHISKY_OWNER_DPC_ONLY")) {
        struct whisky_ntmm_driver_stop stop = {
            .driver_object = owner_driver,
        };
        long stop_result = gateway_call(SYS_ioctl, fd,
                                        WHISKY_NTMM_DRIVER_STOP,
                                        (long)(uintptr_t)&stop);
        atomic_store_explicit(&owner_may_exit, 1, memory_order_release);
        if (pthread_join(thread, NULL))
            fail("join owner DPC thread");
        if (stop_result || !stop.unload_called) {
            fprintf(stderr,
                    "owner DPC stop failed result=%ld unload_called=%u\n",
                    stop_result, stop.unload_called);
            return 1;
        }
        struct whisky_ntmm_driver_stop direct_stop = {
            .driver_object = started_drivers[0],
        };
        long direct_stop_result = gateway_call(
            SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&direct_stop);
        if (direct_stop_result || !direct_stop.unload_called) {
            fprintf(stderr,
                    "direct DPC stop failed result=%ld unload_called=%u\n",
                    direct_stop_result, direct_stop.unload_called);
            return 1;
        }
        long unload_result = gateway_call(
            SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
            (long)(uintptr_t)&image_id);
        if (unload_result) {
            fprintf(stderr, "owner DPC image unload failed result=%ld\n",
                    unload_result);
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (ioctl(fd, WHISKY_NTMM_UNREGISTER))
            fail("owner DPC unregister");
        if (gateway_call(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                         PR_SYS_DISPATCH_OFF, 0))
            fail("owner DPC disable SUD");
        if (munmap(gateway, 4096) || close(fd))
            fail("owner DPC close");
        free(data);
        puts("OWNER_DPC_ONLY PASS");
        return 0;
    }
    if (munmap(worker_gateway, 4096) || close(worker_fd))
        fail("detach sibling gateway with a queued APC");
    struct whisky_ntmm_driver_stop owner_stop = {
        .driver_object = owner_driver,
    };
    long unload_while_running = gateway_call(
        SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD, (long)(uintptr_t)&image_id);
    long stop_owner = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                                   (long)(uintptr_t)&owner_stop);
    long unload_while_queued = gateway_call(
        SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD, (long)(uintptr_t)&image_id);
    atomic_store_explicit(&owner_may_exit, 1, memory_order_release);
    if (pthread_join(thread, NULL) != 0)
        fail("join owner thread");
    if (unload_while_running != -EBUSY || stop_owner ||
        unload_while_queued != -EBUSY) {
        fprintf(stderr, "image unload running=%ld owner stop=%ld queued APC=%ld\n",
                unload_while_running, stop_owner, unload_while_queued);
        return 1;
    }
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    worker_status = start_driver("\\Driver\\DispatchWaiter", 0);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (worker_status != 0) {
        fprintf(stderr, "waiter DriverEntry status=0x%x errno=%d\n",
                worker_status, errno);
        return 1;
    }
    worker_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (worker_fd < 0)
        fail("open APC waiter module");
    if (pthread_create(&thread, NULL, dispatcher_thread, &worker_fd))
        fail("create APC waiter thread");
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    int sender_status = start_driver("\\Driver\\DispatchApcSender", 'S');
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (pthread_join(thread, NULL))
        fail("join APC waiter thread");
    if (munmap(worker_gateway, 4096) || close(worker_fd))
        fail("retire APC waiter");
    if (sender_status || worker_status) {
        fprintf(stderr, "APC sender=0x%x waiter=0x%x\n",
                sender_status, worker_status);
        return 1;
    }
    worker_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (worker_fd < 0 || pthread_create(&thread, NULL, dispatcher_thread,
                                       (void *)(uintptr_t)'I'))
        fail("create IRP requestor thread");
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    int completion_status = start_driver("\\Driver\\DispatchIrpCompleter", 'C');
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (pthread_join(thread, NULL) || munmap(worker_gateway, 4096) ||
        close(worker_fd))
        fail("retire IRP requestor thread");
    if (completion_status || worker_status) {
        fprintf(stderr, "IRP completer=0x%x requestor=0x%x\n",
                completion_status, worker_status);
        return 1;
    }
    if (*(const unsigned char *)cross_irp_output != 0xc7)
        fail("publish IRP output to a demand-zero page");
    if (munmap(cross_irp_output, 4096))
        fail("release IRP output page");
    {
        struct timespec begin, end;

        worker_fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
        clock_gettime(CLOCK_MONOTONIC, &begin);
        if (worker_fd < 0 || pthread_create(&thread, NULL, dispatcher_thread,
                                          (void *)(uintptr_t)'T') ||
            pthread_join(thread, NULL) || munmap(worker_gateway, 4096) ||
            close(worker_fd))
            fail("retire requestor with an outstanding IRP");
        clock_gettime(CLOCK_MONOTONIC, &end);
        long elapsed_ms = (end.tv_sec - begin.tv_sec) * 1000 +
                          (end.tv_nsec - begin.tv_nsec) / 1000000;
        if (worker_status || elapsed_ms < 1900 || elapsed_ms > 6000) {
            fprintf(stderr, "IRP disassociation status=0x%x elapsed=%ldms\n",
                    worker_status, elapsed_ms);
            return 1;
        }
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        completion_status = start_driver("\\Driver\\DispatchIrpLate", 'L');
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (completion_status) {
            fprintf(stderr, "late IRP completion status=0x%x\n", completion_status);
            return 1;
        }
    }
    test_completion_during_rundown();
    test_close_completion();
    int deferred_status = start_driver("\\Driver\\DispatchDeferredCreate", 'E');
    if (deferred_status) {
        fprintf(stderr, "deferred create completion status=0x%x\n", deferred_status);
        return 1;
    }
    test_pending_create_completion();
    test_paging_completion();
    test_async_paging_completion();
    test_dispatch_stop();
    test_pending_irp_stop();
    test_completion_registration_stop();
    for (unsigned int index = atomic_load(&started_driver_count); index; --index) {
        struct whisky_ntmm_driver_stop stop = {
            .driver_object = started_drivers[index - 1],
        };
        long result = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                                   (long)(uintptr_t)&stop);

        if (result) {
            fprintf(stderr, "fixture driver stop index=%u status=%ld\n",
                    index - 1, result);
            return 1;
        }
    }
    if (ioctl(fd, WHISKY_NTMM_UNREGISTER) ||
        gateway_call(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                     PR_SYS_DISPATCH_OFF, 0))
        fail("main unregister");
    long unloaded = gateway_call(SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                                 (long)(uintptr_t)&image_id);
    if (unloaded) {
        fprintf(stderr, "fixture image unload status=%ld\n", unloaded);
        return 1;
    }
    munmap(gateway, 4096);
    close(fd);
    free(data);
    puts("dispatcher owner-exit PASS");
    return 0;
}
