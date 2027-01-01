// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>

/* Deliberately use the public AMD64 ABI independently of the Executive. */
struct configuration {
    uint32_t disks, floppies, cdroms, tapes, scsi, serial, parallel;
    uint8_t primary, secondary;
    uint32_t version, changers;
};
_Static_assert(sizeof(struct configuration) == 40, "configuration size");
_Static_assert(offsetof(struct configuration, version) == 32, "configuration version");
extern volatile struct configuration *IoGetConfigurationInformation(void);
extern uint32_t IoCreateDevice(void *,uint32_t,void *,uint32_t,uint32_t,uint8_t,void **);
extern void IoDeleteDevice(void *);
extern uint32_t PsCreateSystemThread(uintptr_t *,uint32_t,void *,uintptr_t,void *,
                                     void (*)(void *),void *);
extern void PsTerminateSystemThread(uint32_t);
extern uint32_t ZwWaitForSingleObject(uintptr_t,uint8_t,const int64_t *);
extern uint32_t ZwClose(uintptr_t);

static volatile struct configuration *shared;
static volatile uint32_t worker_status;
static uint32_t original_disks;
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static void observe(void *unused)
{
    volatile struct configuration *info = IoGetConfigurationInformation();
    (void)unused;
    if (info != shared || info->version != 40 || info->disks != original_disks + 1)
        worker_status = 0xc00c0005;
    else {
        --info->disks;
        worker_status = 0;
    }
    PsTerminateSystemThread(0);
}

uint32_t DriverEntry(void *driver, void *registry)
{
    uintptr_t thread = 0;
    void *device = 0;
    uint32_t result;
    (void)registry;
    *(void **)((uint8_t *)driver+0x68) = (void *)anchor;
    shared = IoGetConfigurationInformation();
    if (!shared || shared != IoGetConfigurationInformation() || shared->version != 40)
        return 0xc00c0001;
    original_disks = shared->disks;
    if (IoCreateDevice(driver,0,0,7,0,0,&device))
        return 0xc00c0002;
    result = shared->disks == original_disks ? 0 : 0xc00c0003;
    IoDeleteDevice(device);
    if (result || shared->disks != original_disks)
        return 0xc00c0003;
    /* Standalone test only. No other storage driver is active. */
    ++shared->disks;
    worker_status = 0xc00c0004;
    result = PsCreateSystemThread(&thread,0x100000,0,0,0,observe,0);
    if (!result) {
        result = ZwWaitForSingleObject(thread,0,0);
        if (ZwClose(thread) && !result)
            result = 0xc00c0006;
        if (!result)
            result = worker_status;
        if (!result && (shared->disks != original_disks ||
                        IoGetConfigurationInformation() != shared))
            result = 0xc00c0007;
    }
    shared->disks = original_disks;
    return result;
}
