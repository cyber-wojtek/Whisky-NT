/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_POWER_REQUEST_H
#define WHISKY_NT_POWER_REQUEST_H

#define WHISKY_NT_POWER_SYSTEM_STATE 0
#define WHISKY_NT_POWER_DEVICE_STATE 1
#define WHISKY_NT_DO_POWER_INRUSH 0x4000U

struct whisky_nt_power_input {
    struct whisky_nt_pnp_device_node *node;
    struct whisky_nt_object *caller;
    struct whisky_nt_object *pdo;
    struct whisky_nt_object *target;
    struct whisky_nt_image *completion_image;
    void *completion;
    void *context;
    u32 state;
    u8 minor;
    bool module_reference;
    bool inrush;
};

/* The packet hash owns the request. Dispatch, completion and retirement
 * take packet metadata references, so inline completion or device deletion
 * cannot invalidate queued work or the reserved stack slot. */
struct whisky_nt_power_request {
    struct whisky_nt_pop_irp_data native;
    struct whisky_nt_irp_meta *meta;
    struct whisky_nt_power_input input;
    struct whisky_nt_pofx_device *fx_device;
    struct list_head inrush_link;
    struct whisky_nt_power_work retire_work;
    struct hrtimer watchdog;
    struct whisky_nt_power_request *next;
    bool published;
    bool retiring;
};

struct whisky_nt_pofx_power_reservation {
    struct whisky_nt_power_request *request;
    struct whisky_nt_power_input queued[2];
    unsigned int head;
    unsigned int count;
    bool busy;
};

static struct whisky_nt_list_entry_layout whisky_nt_power_requests = {
    .flink = &whisky_nt_power_requests,
    .blink = &whisky_nt_power_requests,
};
static LIST_HEAD(whisky_nt_power_inrush_wait);
static struct whisky_nt_power_request *whisky_nt_power_inrush_active;
static atomic_t whisky_nt_power_sequence = ATOMIC_INIT(0);

extern void whisky_call_nt_power_completion(void *target, void *device,
    u8 minor, u32 state, void *context, void *iosb);

static bool whisky_nt_power_packet_published(const struct whisky_nt_irp_meta *meta)
{
    return meta->power_request && READ_ONCE(meta->power_request->published);
}

static DEFINE_MUTEX(whisky_nt_power_watchdog_policy_lock);
static bool whisky_nt_power_watchdog_policy_initialized;
static u32 whisky_nt_power_watchdog_sleep = 600;
static u32 whisky_nt_power_watchdog_resume = 600;

static void whisky_nt_initialize_power_watchdog_policy(void)
{
    static const u16 path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Power";
    static const u16 sleep_name[] = u"WatchdogSleepTimeout";
    static const u16 resume_name[] = u"WatchdogResumeTimeout";
    struct whisky_nt_object *key;
    struct whisky_registry_value *value;

    mutex_lock(&whisky_nt_power_watchdog_policy_lock);
    if (whisky_nt_power_watchdog_policy_initialized)
        goto unlock;
    key = whisky_registry_namespace_key(path, sizeof(path) - sizeof(u16), false);
    if (key) {
        mutex_lock(&key->registry_values->lock);
        value = whisky_registry_find_value_locked(key->registry_values,
            sleep_name, sizeof(sleep_name) - sizeof(u16));
        if (value && value->type == WHISKY_NT_REG_DWORD &&
            value->data_length == sizeof(u32))
            WRITE_ONCE(whisky_nt_power_watchdog_sleep, get_unaligned_le32(value->data));
        value = whisky_registry_find_value_locked(key->registry_values,
            resume_name, sizeof(resume_name) - sizeof(u16));
        if (value && value->type == WHISKY_NT_REG_DWORD &&
            value->data_length == sizeof(u32))
            WRITE_ONCE(whisky_nt_power_watchdog_resume, get_unaligned_le32(value->data));
        mutex_unlock(&key->registry_values->lock);
        whisky_object_put(key);
    }
    whisky_nt_power_watchdog_policy_initialized = true;
unlock:
    mutex_unlock(&whisky_nt_power_watchdog_policy_lock);
}

static __noreturn void whisky_nt_power_watchdog_bugcheck(
    struct whisky_nt_power_request *request)
{
    /* The IRP list is native. Linux has no Windows crash-dump worker queue
     * or NT power worker list to include in this triage record. */
    struct {
        u16 signature;
        u16 revision;
        struct whisky_nt_list_entry_layout *irp_list;
        void *thread_list;
        void *delayed_work_queue;
    } triage = {
        .signature = 0x8000,
        .revision = 2,
        .irp_list = &whisky_nt_power_requests,
    };

    whisky_nt_KeBugCheckEx(0x9f, 3, (unsigned long)request->native.pdo,
                           (unsigned long)&triage, (unsigned long)request->native.irp);
}

static void WHISKY_NT_MS_ABI whisky_nt_power_watchdog_dpc(
    void *dpc, void *context, void *argument1, void *argument2)
{
    whisky_nt_power_watchdog_bugcheck(context);
}

static enum hrtimer_restart whisky_nt_power_watchdog_expire(struct hrtimer *timer)
{
    struct whisky_nt_power_request *request =
        container_of(timer, struct whisky_nt_power_request, watchdog);

    whisky_nt_power_watchdog_bugcheck(request);
}

#include "whisky_nt_power_watchdog.h"

static_assert(offsetof(struct whisky_nt_device_node_layout,
                       po_irp_manager.device_irp_queue.current_irp) == 0x108);
static_assert(offsetof(struct whisky_nt_device_node_layout,
                       po_irp_manager.system_irp_queue.current_irp) == 0x118);
static_assert(offsetof(struct whisky_nt_pop_irp_data, watchdog_enabled) == 0xc4);
static_assert(offsetof(struct whisky_nt_pop_irp_data, watchdog_start) == 0x30);
static_assert(WHISKY_NT_IRP_HEADER_SIZE + 0x40 - WHISKY_NT_IRP_STACK_SIZE == 0xc8);

static u8 WHISKY_NT_MS_ABI whisky_nt_PoQueryWatchdogTime(void *device, u32 *seconds)
{
    struct whisky_nt_pnp_device_node *node = whisky_nt_pnp_node_from_device(device);
    unsigned long flags;
    u64 deadline;
    u32 remaining;

    if (!node)
        return false;
    spin_lock_irqsave(&whisky_nt_power_lock, flags);
    deadline = whisky_watchdog_earliest(&node->native.po_irp_manager,
        READ_ONCE(whisky_nt_power_watchdog_sleep),
        READ_ONCE(whisky_nt_power_watchdog_resume));
    spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
    whisky_nt_pnp_node_put(node);
    if (!whisky_watchdog_remaining(deadline, div_u64(ktime_get_ns(), 100), &remaining))
        return false;
    if (whisky_copy_to_kernel_nofault(seconds, &remaining, sizeof(remaining)))
        whisky_nt_raise_access_violation(seconds, true);
    return true;
}

static void whisky_nt_power_arm_watchdog(struct whisky_nt_power_request *request)
{
    struct whisky_nt_pop_irp_data *native = &request->native;
    struct whisky_nt_ktimer_layout *timer = &native->watchdog_timer;
    u32 seconds;
    unsigned long flags;

    if (native->minor_function == WHISKY_NT_IRP_MN_WAIT_WAKE)
        return;
    seconds = whisky_watchdog_timeout(native->power_state_type, native->power_state,
        READ_ONCE(whisky_nt_power_watchdog_sleep), READ_ONCE(whisky_nt_power_watchdog_resume));
    if (!seconds)
        return;
    spin_lock_irqsave(&whisky_nt_power_lock, flags);
    native->watchdog_start = div_u64(ktime_get_ns(), 100);
    timer->header.type = 8;
    timer->header.wait_list_head.flink = &timer->header.wait_list_head;
    timer->header.wait_list_head.blink = &timer->header.wait_list_head;
    timer->due_time.quad_part = native->watchdog_start + (u64)seconds * 10000000;
    timer->dpc = (void *)&native->watchdog_dpc;
    native->watchdog_dpc.target_info = 0x113;
    native->watchdog_dpc.deferred_routine = whisky_nt_power_watchdog_dpc;
    native->watchdog_dpc.deferred_context = request;
    hrtimer_start(&request->watchdog, ns_to_ktime((u64)seconds * NSEC_PER_SEC),
                  HRTIMER_MODE_REL);
    native->watchdog_enabled = 1;
    spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
}

static void whisky_nt_power_record_current_device(struct whisky_nt_irp_meta *meta,
                                                   void *device)
{
    if (meta->power_request)
        WRITE_ONCE(meta->power_request->native.current_device, device);
}

static int whisky_nt_power_system_wake(void *irp, bool set)
{
    struct whisky_nt_irp_meta *meta;
    struct whisky_nt_power_request *request;
    struct whisky_nt_pop_irp_data *native = NULL;
    bool valid = false;
    u8 wake = 0;

    whisky_nt_xstate_suspend();
    meta = whisky_irp_meta_get(irp);
    if (meta && meta->power_request) {
        size_t owner_context = WHISKY_NT_IRP_HEADER_SIZE +
            (meta->stack_count - 1) * WHISKY_NT_IRP_STACK_SIZE + 0x40;

        request = meta->power_request;
        native = READ_ONCE(*(struct whisky_nt_pop_irp_data **)
                           ((u8 *)irp + owner_context));
        valid = native == &request->native;
        if (valid && native->minor_function == WHISKY_NT_IRP_MN_WAIT_WAKE) {
            if (set)
                WRITE_ONCE(native->device.system_wake, 1);
            wake = READ_ONCE(native->device.system_wake);
        }
    }
    whisky_irp_meta_put(meta);
    whisky_nt_xstate_resume();
    return valid ? wake : -EFAULT;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_PoGetSystemWake(void *irp)
{
    int wake = whisky_nt_power_system_wake(irp, false);

    if (wake < 0)
        whisky_seh_ExRaiseStatus(WHISKY_NT_STATUS_ACCESS_VIOLATION);
    return wake;
}

static void WHISKY_NT_MS_ABI whisky_nt_PoSetSystemWake(void *irp)
{
    if (whisky_nt_power_system_wake(irp, true) < 0)
        whisky_seh_ExRaiseStatus(WHISKY_NT_STATUS_ACCESS_VIOLATION);
}

static void whisky_nt_power_release_input(struct whisky_nt_power_input *input)
{
    whisky_image_release_callback(input->completion_image);
    whisky_object_put(input->target);
    whisky_object_put(input->pdo);
    whisky_object_put(input->caller);
    whisky_nt_pnp_node_put(input->node);
    if (input->module_reference)
        module_put(THIS_MODULE);
}

static void whisky_nt_power_request_put(struct whisky_nt_power_request *request)
{
    bool module_reference;

    if (!request)
        return;
    if (WARN_ON_ONCE(request->published))
        return;
    module_reference = request->input.module_reference;
    request->input.module_reference = false;
    whisky_nt_power_release_input(&request->input);
    kfree(request);
    if (module_reference)
        module_put(THIS_MODULE);
}

static struct whisky_nt_pofx_device *whisky_nt_power_reference_fx(
    struct whisky_nt_pnp_device_node *node)
{
    struct whisky_nt_pofx_device *device;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_pofx_devices_lock, flags);
    list_for_each_entry(device, &whisky_nt_pofx_devices, link) {
        if (device->node == node) {
            refcount_inc(&device->references);
            spin_unlock_irqrestore(&whisky_nt_pofx_devices_lock, flags);
            return device;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_pofx_devices_lock, flags);
    return NULL;
}

static struct whisky_nt_po_irp_queue_layout *whisky_nt_power_request_queue(
    struct whisky_nt_power_request *request)
{
    return &request->input.node->native.po_irp_manager.device_irp_queue;
}

static struct whisky_nt_power_request *whisky_nt_power_request_from_link(
    struct whisky_nt_list_entry_layout *link)
{
    return container_of(link, struct whisky_nt_power_request, native.link);
}

static void whisky_nt_power_submit_dispatch(struct whisky_nt_power_request *request)
{
    void *irp = request->native.irp;
    bool admitted = false;
    u32 status;

    if (READ_ONCE(request->input.node->removed))
        status = WHISKY_NT_STATUS_DELETE_PENDING;
    else {
        whisky_nt_power_arm_watchdog(request);
        status = whisky_nt_IoCallDriver_dispatch(request->native.target_device,
                                                 irp, &admitted);
    }
    if (!admitted) {
        /* Deliver a rejected dispatch to the same completion routine that
         * a lower driver would reach after entering the stack. */
        --*(u8 *)((u8 *)irp + 0x43);
        *(u8 **)((u8 *)irp + 0xb8) -= WHISKY_NT_IRP_STACK_SIZE;
        WRITE_ONCE(*(u32 *)((u8 *)irp + 0x30), status);
        whisky_nt_complete_request(irp, 0, false);
    }
    whisky_irp_meta_put(request->meta);
}

static struct whisky_nt_power_request *whisky_nt_power_activate_locked(
    struct whisky_nt_power_request *request)
{
    lockdep_assert_held(&whisky_nt_power_lock);
    if (request->input.inrush) {
        if (whisky_nt_power_inrush_active) {
            list_add_tail(&request->inrush_link, &whisky_nt_power_inrush_wait);
            return NULL;
        }
        whisky_nt_power_inrush_active = request;
    }
    refcount_inc(&request->meta->refs);
    return request;
}

/* Release the active slot after the requester callback. Reentrant requests
 * therefore queue behind the completion that triggered them. */
static void whisky_nt_power_retire_request(struct whisky_nt_power_request *request)
{
    struct whisky_nt_power_request *ready = NULL;
    struct whisky_nt_power_request *inrush = NULL;
    struct whisky_nt_list_entry_layout *link = &request->native.link;
    struct whisky_nt_po_irp_queue_layout *queue;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_power_lock, flags);
    link->blink->flink = link->flink;
    link->flink->blink = link->blink;
    WRITE_ONCE(request->published, false);
    if (request->native.minor_function != WHISKY_NT_IRP_MN_WAIT_WAKE) {
        struct whisky_nt_power_request *next = request->next;

        queue = whisky_nt_power_request_queue(request);
        WARN_ON_ONCE(queue->current_irp != request->native.irp);
        queue->current_irp = next ? next->native.irp : NULL;
        queue->pending_irp_list = next && next->next ? next->next->native.irp : NULL;
        if (request == whisky_nt_power_inrush_active) {
            whisky_nt_power_inrush_active = NULL;
            inrush = list_first_entry_or_null(&whisky_nt_power_inrush_wait,
                            struct whisky_nt_power_request, inrush_link);
            if (inrush) {
                list_del_init(&inrush->inrush_link);
                inrush = whisky_nt_power_activate_locked(inrush);
            }
        }
        if (next)
            ready = whisky_nt_power_activate_locked(next);
    }
    spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
    if (inrush)
        whisky_nt_power_submit_dispatch(inrush);
    if (ready)
        whisky_nt_power_submit_dispatch(ready);
}

static void whisky_nt_power_finish_fx_request(struct whisky_nt_power_request *);
static u32 WHISKY_NT_MS_ABI whisky_nt_power_completion(
    void *device, void *irp, void *argument)
{
    struct whisky_nt_power_request *request = argument;
    struct whisky_nt_pop_irp_data *native = &request->native;

    whisky_nt_xstate_suspend();
    if (native->device.caller_completion) {
        unsigned int depth = whisky_nt_callback_enter();

        whisky_call_nt_power_completion(native->device.caller_completion,
            native->device.caller_device, native->minor_function,
            native->power_state, native->device.caller_context, (u8 *)irp + 0x30);
        whisky_nt_callback_leave(depth);
    }
    if (native->watchdog_enabled) {
        unsigned long flags;

        if (hrtimer_try_to_cancel(&request->watchdog) != 1)
            whisky_nt_power_watchdog_bugcheck(request);
        spin_lock_irqsave(&whisky_nt_power_lock, flags);
        native->watchdog_enabled = 0;
        spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
    }
    whisky_nt_power_retire_request(request);
    if (request->fx_device)
        whisky_nt_power_finish_fx_request(request);
    else
        whisky_nt_IoFreeIrp_impl(irp);
    whisky_nt_xstate_resume();
    return WHISKY_NT_STATUS_MORE_PROCESSING_REQUIRED;
}

static void whisky_nt_power_cancel_removed(struct whisky_nt_power_work *work)
{
    struct whisky_nt_power_request *request =
        container_of(work, struct whisky_nt_power_request, retire_work);

    whisky_irp_cancel(request->native.irp, request->meta, NULL);
    whisky_irp_meta_put(request->meta);
}

static void whisky_nt_power_retire_device(struct whisky_nt_pnp_device_node *node)
{
    struct whisky_nt_list_entry_layout *link;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_power_lock, flags);
    for (link = whisky_nt_power_requests.flink; link != &whisky_nt_power_requests;
         link = link->flink) {
        struct whisky_nt_power_request *request =
            whisky_nt_power_request_from_link(link);

        if (request->input.node != node || request->retiring)
            continue;
        request->retiring = true;
        refcount_inc(&request->meta->refs);
        whisky_nt_power_queue_work_locked(&request->retire_work);
    }
    spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
}

static struct whisky_nt_power_request *whisky_nt_power_allocate_request(u8 count)
{
    struct whisky_nt_power_request *request;
    struct whisky_nt_irp_meta *meta;
    void *irp;

    if (!count || count >= S8_MAX)
        return NULL;
    request = kzalloc(sizeof(*request), in_atomic() || irqs_disabled() ?
                      GFP_ATOMIC : GFP_KERNEL);
    if (!request)
        return NULL;
    irp = whisky_irp_allocate(count + 1, false);
    if (!irp) {
        kfree(request);
        return NULL;
    }
    meta = whisky_irp_meta_get(irp);
    request->meta = meta;
    request->native.irp = irp;
    meta->power_request = request;
    INIT_LIST_HEAD(&request->inrush_link);
    hrtimer_setup(&request->watchdog, whisky_nt_power_watchdog_expire,
                  CLOCK_MONOTONIC, HRTIMER_MODE_REL);
    request->retire_work.invoke = whisky_nt_power_cancel_removed;
    whisky_irp_meta_put(meta); /* The registered packet owns the request. */
    return request;
}

static u32 whisky_nt_pofx_allocate_power_request(struct whisky_nt_pofx_device *device)
{
    struct whisky_nt_device_object_layout *top = device->target_reference->native_body;
    struct whisky_nt_pofx_power_reservation *reservation;
    struct whisky_nt_power_request *request;

    reservation = kzalloc(sizeof(*reservation), GFP_KERNEL);
    if (!reservation)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    request = whisky_nt_power_allocate_request(READ_ONCE(top->stack_size));
    if (!request) {
        kfree(reservation);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    request->fx_device = device;
    reservation->request = request;
    device->power_reservation = reservation;
    device->native.irp = request->native.irp;
    device->native.irp_data = &request->native;
    return WHISKY_NT_STATUS_SUCCESS;
}

static void whisky_nt_pofx_free_power_request(struct whisky_nt_pofx_device *device)
{
    struct whisky_nt_pofx_power_reservation *reservation = device->power_reservation;

    if (!reservation)
        return;
    WARN_ON_ONCE(reservation->busy || reservation->count);
    whisky_nt_IoFreeIrp_impl(device->native.irp);
    kfree(reservation);
}

static void whisky_nt_power_prepare_packet(struct whisky_nt_power_request *request,
                                           const struct whisky_nt_power_input *input)
{
    struct whisky_nt_pop_irp_data *native = &request->native;
    void *irp = request->meta->irp;
    bool wake = input->minor == WHISKY_NT_IRP_MN_WAIT_WAKE;
    u8 *reserved, *stack;

    request->input = *input;
    request->next = NULL;
    memset(native, 0, sizeof(*native));
    native->irp = irp;
    native->pdo = input->pdo->native_body;
    native->target_device = input->target->native_body;
    native->minor_function = input->minor;
    native->power_state_type = wake ? WHISKY_NT_POWER_SYSTEM_STATE :
                                    WHISKY_NT_POWER_DEVICE_STATE;
    native->power_state = input->state;
    native->device.caller_device = input->caller->native_body;
    native->device.caller_completion = input->completion;
    native->device.caller_context = input->context;
    native->irp_sequence_id = atomic_inc_return(&whisky_nt_power_sequence);
    if (request->fx_device)
        native->fx_device = &request->fx_device->native;
    WRITE_ONCE(*(u32 *)((u8 *)irp + 0x30), WHISKY_NT_STATUS_NOT_SUPPORTED);
    reserved = *(u8 **)((u8 *)irp + 0xb8) - WHISKY_NT_IRP_STACK_SIZE;
    *(struct whisky_nt_pop_irp_data **)(reserved + 0x40) = native;
    *(u8 **)((u8 *)irp + 0xb8) = reserved;
    --*(u8 *)((u8 *)irp + 0x43);
    *(void **)((u8 *)irp + 0xa8) = (u8 *)irp + 0xa8;
    *(void **)((u8 *)irp + 0xb0) = (u8 *)irp + 0xa8;
    stack = reserved - WHISKY_NT_IRP_STACK_SIZE;
    stack[0] = WHISKY_NT_IRP_MJ_POWER;
    stack[1] = input->minor;
    stack[3] = 0xe0;
    *(void **)(stack + 0x28) = native->target_device;
    *(void **)(stack + 0x38) = whisky_nt_power_completion;
    *(void **)(stack + 0x40) = request;
    if (wake) {
        *(u32 *)(stack + 8) = input->state;
    } else {
        *(u32 *)(stack + 0x10) = native->power_state_type;
        *(u32 *)(stack + 0x18) = input->state;
    }
}

static struct whisky_nt_power_request *whisky_nt_power_publish_locked(
    struct whisky_nt_power_request *request, void **output)
{
    struct whisky_nt_pop_irp_data *native = &request->native;
    struct whisky_nt_po_irp_queue_layout *queue;
    struct whisky_nt_irp_meta *active;
    struct whisky_nt_power_request *tail;
    void *irp = native->irp;

    lockdep_assert_held(&whisky_nt_power_lock);
    native->link.flink = &whisky_nt_power_requests;
    native->link.blink = whisky_nt_power_requests.blink;
    native->link.blink->flink = &native->link;
    whisky_nt_power_requests.blink = &native->link;
    WRITE_ONCE(request->published, true);
    if (output)
        xchg(output, irp);
    if (native->minor_function == WHISKY_NT_IRP_MN_WAIT_WAKE)
        return whisky_nt_power_activate_locked(request);

    queue = whisky_nt_power_request_queue(request);
    if (!queue->current_irp) {
        queue->current_irp = irp;
        return whisky_nt_power_activate_locked(request);
    }
    active = whisky_irp_meta_get(queue->current_irp);
    tail = active->power_request;
    while (tail->next)
        tail = tail->next;
    tail->next = request;
    if (active->power_request != tail)
        WRITE_ONCE(*(void **)((u8 *)tail->native.irp + 0x78), irp);
    if (!queue->pending_irp_list)
        queue->pending_irp_list = irp;
    whisky_irp_meta_put(active);
    return NULL;
}

static void whisky_nt_power_fx_store_input(struct whisky_nt_pofx_device *device,
    unsigned int index, const struct whisky_nt_power_input *input)
{
    struct whisky_nt_pop_fx_device *native = &device->native;

    native->next_irp_device_object[index] = input ? input->caller->native_body : NULL;
    native->next_irp_power_state[index] = input ? input->state : 0;
    native->next_irp_caller_completion[index] = input ? input->completion : NULL;
    native->next_irp_caller_context[index] = input ? input->context : NULL;
}

static void whisky_nt_power_finish_fx_request(struct whisky_nt_power_request *request)
{
    struct whisky_nt_pofx_device *device = request->fx_device;
    struct whisky_nt_pofx_power_reservation *reservation = device->power_reservation;
    struct whisky_nt_power_input finished = request->input;
    struct whisky_nt_power_request *ready = NULL;
    unsigned long flags;

    whisky_nt_IoReuseIrp_impl(request->native.irp, WHISKY_NT_STATUS_NOT_SUPPORTED);
    spin_lock_irqsave(&whisky_nt_power_lock, flags);
    memset(&request->input, 0, sizeof(request->input));
    if (reservation->count) {
        unsigned int index = reservation->head;

        whisky_nt_power_prepare_packet(request, &reservation->queued[index]);
        memset(&reservation->queued[index], 0, sizeof(reservation->queued[index]));
        whisky_nt_power_fx_store_input(device, index, NULL);
        reservation->head = (index + 1) % ARRAY_SIZE(reservation->queued);
        reservation->count--;
        ready = whisky_nt_power_publish_locked(request, NULL);
    } else {
        reservation->busy = false;
        device->native.status &= ~0x10U;
        whisky_nt_KeSetEvent((void *)&device->native.irp_complete_event, 0, 0);
    }
    if (!reservation->count)
        device->native.status &= ~0x20U;
    spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
    whisky_nt_power_release_input(&finished);
    whisky_nt_pofx_put(device);
    if (ready)
        whisky_nt_power_submit_dispatch(ready);
}

static u32 whisky_nt_power_submit_fx(struct whisky_nt_pofx_device *device,
                                     const struct whisky_nt_power_input *input,
                                     void **output)
{
    struct whisky_nt_pofx_power_reservation *reservation = device->power_reservation;
    struct whisky_nt_power_request *ready = NULL;
    unsigned long flags;
    u32 status = WHISKY_NT_STATUS_PENDING;

    spin_lock_irqsave(&whisky_nt_power_lock, flags);
    if (READ_ONCE(device->retiring) || READ_ONCE(input->node->removed)) {
        status = WHISKY_NT_STATUS_DELETE_PENDING;
    } else if (reservation->busy) {
        if (reservation->count == ARRAY_SIZE(reservation->queued)) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        } else {
            unsigned int index = (reservation->head + reservation->count) %
                                 ARRAY_SIZE(reservation->queued);
            reservation->queued[index] = *input;
            reservation->count++;
            device->native.status |= 0x20U;
            whisky_nt_power_fx_store_input(device, index, input);
        }
    } else {
        reservation->busy = true;
        device->native.status |= 0x10U;
        whisky_nt_KeClearEvent((void *)&device->native.irp_complete_event);
        whisky_nt_power_prepare_packet(reservation->request, input);
        ready = whisky_nt_power_publish_locked(reservation->request, output);
    }
    spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
    if (ready)
        whisky_nt_power_submit_dispatch(ready);
    return status;
}

static u32 whisky_nt_power_capture_request(struct whisky_nt_power_input *input,
    void *device, u8 minor, u32 state, void *completion, void *context)
{
    struct whisky_nt_device_object_layout *target;
    void *base;
    unsigned long flags;

    input->caller = whisky_reference_native_body(device, WHISKY_NT_OBJECT_DEVICE);
    if (!input->caller)
        return WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
    base = whisky_nt_IoGetDeviceAttachmentBaseRef(device);
    target = whisky_nt_IoGetAttachedDeviceReference(device);
    input->pdo = whisky_adopt_native_body_reference(base, WHISKY_NT_OBJECT_DEVICE);
    input->target = whisky_adopt_native_body_reference(target, WHISKY_NT_OBJECT_DEVICE);
    if (!input->pdo || !input->target)
        return WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
    input->node = whisky_nt_pnp_node_from_device(base);
    if (!input->node)
        return WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
    if (!whisky_image_claim_callback(completion, &input->completion_image))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (!try_module_get(THIS_MODULE))
        return WHISKY_NT_STATUS_DELETE_PENDING;
    input->module_reference = true;
    input->minor = minor;
    input->state = state;
    input->completion = completion;
    input->context = context;

    if (minor == WHISKY_NT_IRP_MN_SET_POWER && state == 1) {
        spin_lock_irqsave(&whisky_nt_device_lock, flags);
        while (target) {
            struct whisky_nt_device_object_extension_layout *extension =
                target->device_object_extension;

            if (READ_ONCE(target->flags) & WHISKY_NT_DO_POWER_INRUSH) {
                input->inrush = true;
                break;
            }
            target = extension->attached_to;
        }
        spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    }
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_request_power_irp(void *device, u8 minor, u32 state,
                                       void *completion, void *context,
                                       void **output)
{
    struct whisky_nt_power_input input = {};
    struct whisky_nt_power_request *request, *ready;
    struct whisky_nt_device_object_layout *target;
    unsigned long flags;
    u32 status;
    u8 count;

    if (output)
        xchg(output, NULL);
    if (minor != WHISKY_NT_IRP_MN_WAIT_WAKE &&
        minor != WHISKY_NT_IRP_MN_SET_POWER &&
        minor != WHISKY_NT_IRP_MN_QUERY_POWER)
        return WHISKY_NT_STATUS_INVALID_PARAMETER_2;

    status = whisky_nt_power_capture_request(&input, device, minor, state,
                                              completion, context);
    if (status)
        goto failed;
    target = input.target->native_body;
    count = READ_ONCE(target->stack_size);
    if (minor == WHISKY_NT_IRP_MN_SET_POWER) {
        struct whisky_nt_pofx_device *fx = whisky_nt_power_reference_fx(input.node);

        if (fx) {
            if (count < fx->power_reservation->request->meta->stack_count) {
                status = whisky_nt_power_submit_fx(fx, &input, output);
                if (status == WHISKY_NT_STATUS_PENDING)
                    return status;
                whisky_nt_pofx_put(fx);
                goto failed;
            }
            whisky_nt_pofx_put(fx);
        }
    }

    request = whisky_nt_power_allocate_request(count);
    if (!request) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto failed;
    }
    whisky_nt_power_prepare_packet(request, &input);

    spin_lock_irqsave(&whisky_nt_power_lock, flags);
    if (READ_ONCE(input.node->removed)) {
        spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
        whisky_nt_IoFreeIrp_impl(request->native.irp);
        return WHISKY_NT_STATUS_DELETE_PENDING;
    }
    ready = whisky_nt_power_publish_locked(request, output);
    spin_unlock_irqrestore(&whisky_nt_power_lock, flags);
    if (ready)
        whisky_nt_power_submit_dispatch(ready);
    return WHISKY_NT_STATUS_PENDING;

failed:
    whisky_nt_power_release_input(&input);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_PoRequestPowerIrp(void *device, u8 minor,
    u32 state, void *completion, void *context, void **output)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_request_power_irp(device, minor, state, completion,
                                         context, output);
    whisky_nt_xstate_resume();
    return status;
}

#endif
