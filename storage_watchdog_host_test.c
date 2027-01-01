// SPDX-License-Identifier: GPL-2.0
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define U64_MAX UINT64_MAX
#define WHISKY_NT_IRP_HEADER_SIZE 0xd0
#define WHISKY_NT_IRP_STACK_SIZE 0x48
#define READ_ONCE(v) (v)

struct whisky_nt_pop_irp_data {
    u8 prefix[0x30];
    u64 watchdog_start;
    u8 middle[0xbc-0x38];
    u32 power_state_type, power_state;
    u8 watchdog_enabled;
};
struct queue { void *current_irp, *pending; };
struct whisky_nt_po_irp_manager_layout {
    struct queue device_irp_queue, system_irp_queue;
};
#include "whisky_nt_power_watchdog.h"

int main(void)
{
    _Alignas(8) u8 device[0xd0+3*0x48] = {0}, system[0xd0+2*0x48] = {0};
    struct whisky_nt_pop_irp_data dev = {.power_state_type=1,.power_state=4};
    struct whisky_nt_pop_irp_data sys = {.power_state_type=0,.power_state=1};
    struct whisky_nt_po_irp_manager_layout queues = {{NULL,device},{NULL,system}};
    u32 seconds = 123;
    u64 deadline;

    device[0x42]=3;
    system[0x42]=2;
    *(void **)(device+0xc8+3*0x48)=&dev;
    *(void **)(system+0xc8+2*0x48)=&sys;
    assert(whisky_watchdog_earliest(&queues,70,20)==U64_MAX);
    assert(!whisky_watchdog_remaining(U64_MAX,0,&seconds) && seconds==123);
    queues.device_irp_queue.current_irp=device;
    queues.system_irp_queue.current_irp=system;
    assert(whisky_watchdog_earliest(&queues,70,20)==U64_MAX);
    dev.watchdog_start=UINT64_C(123456789000);
    dev.watchdog_enabled=1;
    assert(whisky_watchdog_earliest(&queues,70,20)==dev.watchdog_start+700000000);
    sys.watchdog_start=dev.watchdog_start+10000000;
    sys.watchdog_enabled=1;
    deadline=whisky_watchdog_earliest(&queues,70,20);
    assert(deadline==sys.watchdog_start+200000000);
    assert(whisky_watchdog_remaining(deadline,sys.watchdog_start,&seconds) && seconds==20);
    assert(whisky_watchdog_remaining(deadline,sys.watchdog_start+1,&seconds) && seconds==19);
    assert(whisky_watchdog_remaining(deadline,deadline-1,&seconds) && !seconds);
    assert(whisky_watchdog_remaining(deadline,deadline,&seconds) && !seconds);
    assert(whisky_watchdog_remaining(deadline,deadline+1,&seconds) && !seconds);
    dev.power_state=1;
    assert(whisky_watchdog_earliest(&queues,70,20)==dev.watchdog_start+200000000);
    dev.watchdog_enabled=0;
    assert(whisky_watchdog_earliest(&queues,70,20)==deadline);
    queues.system_irp_queue.current_irp=NULL;
    assert(whisky_watchdog_earliest(&queues,70,20)==U64_MAX);
    assert(whisky_watchdog_timeout(2,1,70,20)==70);
    puts("power watchdog PASS inactive, pending, dual active, resume and sleep, elapsed and retired");
}
