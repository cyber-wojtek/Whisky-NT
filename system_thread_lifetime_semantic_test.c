// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

extern uint32_t PsCreateSystemThread(uintptr_t *, uint32_t, const void *,
                                     uintptr_t, void *, void (*)(void *), void *);
__declspec(noreturn) void PsTerminateSystemThread(uint32_t);
extern uint32_t KeDelayExecutionThread(uint8_t, uint8_t, const int64_t *);
extern uint32_t ZwClose(uintptr_t);
extern uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);

#ifndef EXPLICIT_TERMINATION
#define EXPLICIT_TERMINATION 0
#endif

static void worker(void *unused)
{
    const int64_t interval = -100000000;
    uint32_t status;

    (void)unused;
    DbgPrintEx(0, 0, "W138 waiting explicit=%u\n", EXPLICIT_TERMINATION);
    status = KeDelayExecutionThread(0, 0, &interval);
    DbgPrintEx(0, 0, "W138 leaving explicit=%u status=%08x\n",
               EXPLICIT_TERMINATION, status);
    if (EXPLICIT_TERMINATION)
        PsTerminateSystemThread(status);
}

static void unload(void *driver)
{
    (void)driver;
    /* Deliberately leave the bounded worker alive. The image execution
     * reference must reject PE unload while its creator closes registration. */
    DbgPrintEx(0, 0, "W138 creator rundown explicit=%u\n", EXPLICIT_TERMINATION);
}
static void (*volatile unload_pointer)(void *) = unload;

uint32_t DriverEntry(void *driver, void *path)
{
    uintptr_t thread = 0;
    uint32_t status;

    (void)path;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = unload_pointer;
    status = PsCreateSystemThread(&thread, 0x100000, 0, 0, 0, worker, 0);
    if (status)
        return status;
    status = ZwClose(thread);
    DbgPrintEx(0, 0, "W138 creator closed thread explicit=%u status=%08x\n",
               EXPLICIT_TERMINATION, status);
    return status;
}
