// SPDX-License-Identifier: GPL-2.0
#ifndef WHISKY_NT_POWER_WATCHDOG_H
#define WHISKY_NT_POWER_WATCHDOG_H

/* PopComputeWatchdogTimeout, RVA 39813c. Only S0 and D0 use resume
 * policy. Keep arming and remaining-time queries on the same policy. */
static u32 whisky_watchdog_timeout(u32 type, u32 state, u32 sleep, u32 resume)
{
    return type <= 1 && state == 1 ? resume : sleep;
}

/* The last, reserved IO_STACK_LOCATION contains the POP_IRP_DATA pointer.
 * Callers hold the power lock while borrowing the queue and packet. */
static u64 whisky_watchdog_deadline(void *irp, u32 sleep, u32 resume)
{
    struct whisky_nt_pop_irp_data *data;
    u8 count;
    u32 seconds;

    if (!irp)
        return U64_MAX;
    count = READ_ONCE(*((u8 *)irp + 0x42));
    if (!count || count > 127)
        return U64_MAX;
    data = READ_ONCE(*(struct whisky_nt_pop_irp_data **)((u8 *)irp +
        WHISKY_NT_IRP_HEADER_SIZE + (count - 1) * WHISKY_NT_IRP_STACK_SIZE + 0x40));
    if (!data || !data->watchdog_enabled)
        return U64_MAX;
    seconds = whisky_watchdog_timeout(data->power_state_type, data->power_state,
                                     sleep, resume);
    return data->watchdog_start + (u64)seconds * 10000000;
}

static u64 whisky_watchdog_earliest(const struct whisky_nt_po_irp_manager_layout *manager,
                                     u32 sleep, u32 resume)
{
    u64 device = whisky_watchdog_deadline(manager->device_irp_queue.current_irp,
                                           sleep, resume);
    u64 system = whisky_watchdog_deadline(manager->system_irp_queue.current_irp,
                                           sleep, resume);

    return device < system ? device : system;
}

static bool whisky_watchdog_remaining(u64 deadline, u64 now, u32 *seconds)
{
    if (deadline == U64_MAX)
        return false;
    *seconds = now >= deadline ? 0 : (deadline - now) / 10000000;
    return true;
}
#endif
