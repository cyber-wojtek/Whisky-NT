/* SPDX-License-Identifier: GPL-2.0 */
#include "whisky_rm_transport.h"

static bool whisky_rm_get(enum whisky_nt_rm_object kind, const void *ptr)
{
    struct whisky_nt_object *object = (void *)ptr;
    u32 type = kind == WHISKY_RM_PROCESS ? WHISKY_NT_OBJECT_PROCESS :
               kind == WHISKY_RM_SILO ? WHISKY_NT_OBJECT_JOB :
                                        WHISKY_NT_OBJECT_ALPC_PORT;

    return object && object->type == type && whisky_object_get(object);
}

static void whisky_rm_put(enum whisky_nt_rm_object kind, const void *ptr)
{
    whisky_object_put((void *)ptr);
}

static bool whisky_rm_link_locked(struct whisky_nt_object *object,
                                  struct whisky_nt_object *peer,
                                  struct whisky_nt_object *client,
                                  struct whisky_nt_object *server)
{
    struct whisky_nt_alpc_port *p = object->native_body, *q = peer->native_body;

    lockdep_assert_held(&whisky_alpc_transport);
    return p->role == WHISKY_ALPC_CLIENT && q->role == WHISKY_ALPC_SERVER &&
           p->peer == q && q->peer == p && q->listener &&
           !READ_ONCE(q->listener->disconnected) &&
           !READ_ONCE(p->disconnected) && !READ_ONCE(q->disconnected) &&
           p->connecting_process == client && READ_ONCE(p->owner_process) == client &&
           READ_ONCE(q->owner_process) == server &&
           p->attributes.max_message_length == 512 &&
           q->attributes.max_message_length == 512;
}

static bool whisky_rm_live_locked(struct whisky_rm_transport *ch)
{
    struct whisky_nt_object *process = ch->launch->process;
    struct whisky_nt_alpc_port *r = ch->reverse->native_body;

    return !ch->cancelled && !ch->launch->silo &&
        ch->server == ch->launch->service &&
        !whisky_nt_PsGetProcessServerSilo(process->native_body) &&
        !whisky_nt_PsGetProcessServerSilo(ch->server->native_body) &&
        whisky_rm_link_locked(ch->command, ch->command_peer, process, ch->server) &&
        whisky_rm_link_locked(ch->reverse, ch->reverse_peer, process, ch->server) &&
        whisky_alpc_accepts_requests(r);
}

/* SepRmDispatchDataToLsa, RVAs 32051f, 474c11 and 474c84. For audit
 * command 1 the packed array starts after two DWORDs, or the same offset
 * holds an address in the recipient process. No kernel VA goes on wire. */
struct whisky_rm_request {
    struct whisky_nt_port_message header;
    u32 command;
    u32 storage;
    u8 payload[];
};

static_assert(offsetof(struct whisky_rm_request, payload) == 48);
static_assert(PAGE_SIZE == 4096);
#define WHISKY_RM_INLINE_MAX (512 - sizeof(struct whisky_rm_request))

/* The ALPC peer is an Executive object. Bind the address space through
 * that exact object while the process is linked, never through a wire CID.
 * Retain mm_count only. The delivery worker borrows live page tables just
 * for setup, so a blocked ALPC sender cannot prevent recipient exit. */
static struct mm_struct *whisky_rm_recipient_mm(struct whisky_nt_object *object)
{
    struct whisky_nt_process *process;
    struct task_struct *leader = NULL;
    struct mm_struct *mm;
    unsigned long flags;
    unsigned int bucket;

    spin_lock_irqsave(&whisky_nt_process_lock, flags);
    hash_for_each(whisky_nt_processes, bucket, process, node) {
        if (process->linked && process->native_object == object) {
            leader = get_task_struct(process->leader);
            break;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_process_lock, flags);
    if (!leader)
        return NULL;
    mm = get_task_mm(leader);
    put_task_struct(leader);
    if (mm) {
        mmgrab(mm);
        mmput_async(mm);
    }
    return mm;
}

/* The setup file is never installed as a descriptor. The VMA takes the
 * private shmem file and its fault handlers before mmap_lock is dropped.
 * Keep a separate host reservation for transient allocations. Outside
 * the committed extent the file has no pages and faults are rejected. */
static int whisky_rm_mmap(struct file *setup, struct vm_area_struct *vma)
{
    struct whisky_rm_view *view = setup->private_data;
    int rc;

    if (vma->vm_pgoff || vma->vm_end - vma->vm_start != view->capacity ||
        (vma->vm_flags & VM_EXEC) || !(vma->vm_flags & VM_READ) ||
        !!(vma->vm_flags & VM_WRITE) != (view->capacity > PAGE_SIZE))
        return -EACCES;
    vma_set_file(vma, view->file);
    rc = vfs_mmap(view->file, vma);
    if (rc)
        return rc;
    vm_flags_set(vma, VM_DONTCOPY | VM_DONTDUMP | VM_DONTEXPAND);
    vm_flags_clear(vma, VM_MAYEXEC | (view->capacity == PAGE_SIZE ? VM_MAYWRITE : 0));
    return 0;
}

static const struct file_operations whisky_rm_view_ops = {
    .owner = THIS_MODULE,
    .mmap = whisky_rm_mmap,
};

static bool whisky_rm_owned(struct mm_struct *mm, const struct whisky_rm_view *view)
{
    struct vm_area_struct *vma = find_vma(mm, view->base);
    unsigned long required = VM_READ | VM_DONTCOPY | VM_DONTDUMP | VM_DONTEXPAND;

    mmap_assert_locked(mm);
    if (view->capacity > PAGE_SIZE)
        required |= VM_WRITE | VM_MAYWRITE | VM_SHARED;
    return vma && vma->vm_start == view->base &&
           vma->vm_end == view->base + view->capacity &&
           vma->vm_file == view->file && !vma->vm_pgoff &&
           (vma->vm_flags & (required | VM_WRITE | VM_MAYWRITE | VM_MAYEXEC)) == required;
}

static void whisky_rm_scrub(struct whisky_rm_view *view)
{
    for (unsigned int i = 0; i < view->count; ++i)
        memzero_explicit(page_address(view->pages[i]), PAGE_SIZE);
}

/* Release by backing identity. A different task can disconnect and the
 * recipient may already have replaced its VMA. Never unmap a stale VA.
 * Invalidate before dropping the pins, including any partial allocation.
 * VM_NORESERVE accounts per page so truncation also returns the charge. */
static void whisky_rm_release_pages(struct whisky_rm_view *view)
{
    struct inode *inode = file_inode(view->file);

    inode_lock(inode);
    i_size_write(inode, 0);
    unmap_mapping_range(inode->i_mapping, 0, 0, 1);
    whisky_rm_scrub(view);
    shmem_truncate_range(inode, 0, -1);
    unmap_mapping_range(inode->i_mapping, 0, 0, 1);
    inode_unlock(inode);
    while (view->count)
        put_page(view->pages[--view->count]);
    kfree(view->pages);
    view->pages = NULL;
}

static int whisky_rm_revoke_view(struct whisky_rm_view *view)
{
    int error;

    if (!view->file)
        return 0;
    if (view->pages)
        whisky_rm_release_pages(view);
    error = whisky_retire_user_mapping(view->retirement);
    fput(view->file);
    *view = (struct whisky_rm_view){};
    return error;
}

static u32 whisky_rm_map_view(struct mm_struct *mm, struct whisky_rm_view *view,
                              unsigned long length)
{
    /* SepRmAllocateClientMemory +92809c passes the packed record length
     * as RegionSize. The VM allocation rounds it to complete pages. */
    unsigned long capacity = PAGE_ALIGN(length);
    bool transient = capacity > PAGE_SIZE;
    struct file *file, *setup;
    unsigned long base;

    file = shmem_file_setup("whisky_rm_view", 0, VM_NORESERVE);
    if (IS_ERR(file))
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    view->retirement = kzalloc(sizeof(*view->retirement), GFP_KERNEL);
    if (!view->retirement) {
        fput(file);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    view->retirement->file = get_file(file);
    view->retirement->mm = mm;
    mmgrab(mm);
    view->file = file;
    view->capacity = capacity;
    setup = anon_inode_getfile("whisky_rm_setup", &whisky_rm_view_ops, view,
                               transient ? O_RDWR : O_RDONLY);
    if (IS_ERR(setup))
        goto fail;
    kthread_use_mm(mm);
    base = vm_mmap(setup, 0, capacity, PROT_READ | (transient ? PROT_WRITE : 0),
                   MAP_SHARED, 0);
    kthread_unuse_mm(mm);
    fput(setup);
    if (IS_ERR_VALUE(base))
        goto fail;
    view->base = base;
    return 0;
fail:
    whisky_rm_revoke_view(view);
    return WHISKY_NT_STATUS_NO_MEMORY;
}

/* The helper at +92805c allocates before sending. Keep references to
 * each page so outstanding MDLs can be cleared synchronously on reply.
 * The transient file grows only to this allocation's rounded size. */
static u32 whisky_rm_commit_pages(struct whisky_rm_view *view,
                                  const struct whisky_nt_audit_parameters *record)
{
    struct inode *inode = file_inode(view->file);
    unsigned int count = DIV_ROUND_UP(record->length, PAGE_SIZE);
    u32 status = WHISKY_NT_STATUS_NO_MEMORY;

    view->pages = kcalloc(count, sizeof(*view->pages), GFP_KERNEL);
    if (!view->pages)
        return status;
    inode_lock(inode);
    i_size_write(inode, count * PAGE_SIZE);
    inode_unlock(inode);
    while (view->count < count) {
        struct page *page = shmem_read_mapping_page(inode->i_mapping, view->count);
        if (IS_ERR(page))
            goto fail;
        view->pages[view->count++] = page;
    }
    if (view->capacity > PAGE_SIZE) {
        loff_t offset = 0;
        ssize_t copied = kernel_write(view->file, record, record->length, &offset);

        if (copied != record->length) {
            status = copied < 0 ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
                                  WHISKY_NT_STATUS_UNSUCCESSFUL;
            goto fail;
        }
    }
    return 0;
fail:
    whisky_rm_release_pages(view);
    return status;
}

/* Only the serialized audit worker prepares or retires a view. It holds
 * no transport lock while entering the mm or allocating backing pages. */
static u32 whisky_rm_prepare(struct whisky_rm_transport *ch, struct whisky_rm_view *view,
                             const struct whisky_nt_audit_parameters *record)
{
    struct mm_struct *mm = ch->mm;
    bool transient = record->length > PAGE_SIZE;
    u32 status = 0;

    if (current->mm || !(current->flags & PF_KTHREAD) || !mmget_not_zero(mm))
        return WHISKY_NT_STATUS_PORT_DISCONNECTED;
    if (view->file) {
        bool valid;

        mmap_read_lock(mm);
        valid = whisky_rm_owned(mm, view);
        mmap_read_unlock(mm);
        if (!valid)
            whisky_rm_revoke_view(view);
    }
    if (!view->file)
        status = whisky_rm_map_view(mm, view, record->length);
    if (!status && !view->pages)
        status = whisky_rm_commit_pages(view, record);
    if (status && transient)
        whisky_rm_revoke_view(view);
    mmput_async(mm);
    return status;
}

static u32 whisky_rm_release_allocation(struct whisky_rm_transport *ch)
{
    struct whisky_rm_view *view = &ch->allocation;
    struct mm_struct *mm = ch->mm;
    u32 status = 0xc000010aU; /* STATUS_PROCESS_IS_TERMINATING */

    if (mmget_not_zero(mm)) {
        mmap_read_lock(mm);
        status = whisky_rm_owned(mm, view) ? 0 : 0xc00000a0U; /* STATUS_MEMORY_NOT_ALLOCATED */
        mmap_read_unlock(mm);
        mmput_async(mm);
    }
    /* +474cf8 requests MEM_RELEASE for every dispatched type 3 record.
     * Drop the reservation as well as its committed backing, preserving
     * unrelated replacement VMAs and retaining failed removal for retry. */
    if (whisky_rm_revoke_view(view) && !status)
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    return status;
}

static u32 whisky_rm_copy_locked(struct whisky_alpc_transfer *t, void *out)
{
    struct whisky_rm_transport *ch = t->rm_transport;
    struct whisky_rm_view *view = t->rm_view;
    struct whisky_rm_request *msg = (void *)t->data;
    u32 status = WHISKY_NT_STATUS_ACCESS_VIOLATION;

    lockdep_assert_held(&whisky_alpc_transport);
    if (current->mm != ch->mm || !whisky_rm_live_locked(ch) ||
        ch->launch->verify(ch->launch, ch->command, ch->reverse) != ch->binding.grant)
        return WHISKY_NT_STATUS_ACCESS_DENIED;
    if (!view)
        return whisky_copy_to_kernel_nofault(out, msg, msg->header.total_length) ? status : 0;
    if (!mmap_read_trylock(ch->mm))
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    if (whisky_rm_owned(ch->mm, view)) {
        put_unaligned_le64(view->base, msg->payload);
        if (!whisky_copy_to_kernel_nofault(out, msg, msg->header.total_length)) {
            if (view == &ch->view)
                memcpy(page_address(view->pages[0]), t->rm_record, t->rm_record->length);
            status = 0;
        }
    }
    mmap_read_unlock(ch->mm);
    return status;
}

static void whisky_rm_clear_locked(struct whisky_alpc_transfer *t)
{
    if (t->rm_view && t->received)
        whisky_rm_scrub(t->rm_view);
}

static u64 whisky_rm_verify(const struct whisky_nt_rm_refs *refs,
                            const void *process, const void *silo,
                            const void *command, const void *reverse)
{
    struct whisky_rm_transport *ch = container_of(refs, struct whisky_rm_transport, refs);
    u64 grant;

    if (ch->launch->process != process || ch->launch->silo != silo ||
        ch->command != command || ch->reverse != reverse)
        return 0;
    grant = ch->launch->verify(ch->launch, ch->command, ch->reverse);
    mutex_lock(&whisky_alpc_transport);
    if (!whisky_rm_live_locked(ch))
        grant = 0;
    mutex_unlock(&whisky_alpc_transport);
    return grant;
}

static bool whisky_rm_peer_exit(void *opaque, const void *object)
{
    struct whisky_rm_transport *ch = opaque;

    return object == ch->command_peer || object == ch->reverse_peer;
}

static void whisky_rm_cancel(void *opaque)
{
    struct whisky_rm_transport *ch = opaque;
    struct whisky_nt_alpc_port *command = ch->command->native_body;

    mutex_lock(&whisky_alpc_transport);
    ch->cancelled = true;
    if (command->rm_channel == ch) {
        command->rm_channel = NULL;
        command->rm_session = (struct whisky_nt_rm_session){};
    }
    if (ch->pending && !ch->pending->finished)
        whisky_alpc_finish_locked(ch->pending, WHISKY_NT_STATUS_PORT_DISCONNECTED);
    mutex_unlock(&whisky_alpc_transport);
}

/* The delivery lock pins ch and the RM references. A synchronous transfer
 * borrows no workqueue task identity. Its server process is referenced,
 * and the receiver must own the reverse client endpoint to acknowledge it.
 * Shared requests borrow the immutable record until the worker returns. */
static s32 whisky_rm_deliver(const struct whisky_nt_audit_parameters *record,
                             void *opaque, enum whisky_nt_audit_stage *stage)
{
    struct whisky_rm_transport *ch = opaque;
    struct whisky_alpc_transfer *t;
    struct whisky_rm_request *msg;
    bool shared = record->length > WHISKY_RM_INLINE_MAX;
    bool transient = record->length > PAGE_SIZE;
    size_t size = sizeof(*msg) + (shared ? sizeof(u64) : record->length);
    struct whisky_nt_alpc_port *target = ch->reverse->native_body;
    struct whisky_nt_eprocess_layout *server = ch->server->native_body;
    u32 status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    u64 grant;

    if (stage || !(record->flags & WHISKY_NT_AUDIT_SELF_RELATIVE) ||
        record->length > WHISKY_NT_AUDIT_MAXIMUM)
        return (s32)0xc000002fU;
    t = kzalloc(sizeof(*t), GFP_KERNEL);
    if (!t)
        return status;
    msg = kzalloc(size, GFP_KERNEL);
    if (!msg)
        goto free;
    t->data = &msg->header;
    msg->header.total_length = size;
    msg->header.data_length = size - sizeof(msg->header);
    msg->header.type = ALPC_REQUEST;
    msg->header.client_process_id = (unsigned long)server->unique_process_id;
    msg->command = 1;
    msg->storage = transient ? 3 : shared ? 2 : 1;
    t->rm_transport = ch;
    if (shared) {
        t->rm_view = transient ? &ch->allocation : &ch->view;
        t->rm_record = record;
    } else {
        memcpy(msg->payload, record, record->length);
    }
    grant = ch->launch->verify(ch->launch, ch->command, ch->reverse);
    mutex_lock(&whisky_alpc_transport);
    if (!grant || grant != ch->binding.grant || !whisky_rm_live_locked(ch)) {
        status = WHISKY_NT_STATUS_ACCESS_DENIED;
        goto unlock;
    }
    if (shared) {
        mutex_unlock(&whisky_alpc_transport);
        status = whisky_rm_prepare(ch, t->rm_view, record);
        if (status)
            goto free;
        grant = ch->launch->verify(ch->launch, ch->command, ch->reverse);
        mutex_lock(&whisky_alpc_transport);
        if (!grant || grant != ch->binding.grant || !whisky_rm_live_locked(ch)) {
            status = WHISKY_NT_STATUS_ACCESS_DENIED;
            goto unlock;
        }
    }
    status = whisky_alpc_assign_id(t);
    if (status)
        goto unlock;
    t->waiting_process = whisky_object_get(ch->server);
    t->rm_receiver = ch->launch->process;
    t->sender = ch->reverse_peer->native_body;
    t->receiver = t->inbox = target;
    t->synchronous = true;
    t->attr.port_context = target->port_context;
    t->attr.sequence = ++target->receive_sequence;
    ch->pending = t;
    list_add_tail(&t->link, &whisky_alpc_transfers);
    wake_up_all(&whisky_alpc_changed);
    mutex_unlock(&whisky_alpc_transport);
    wait_event_timeout(whisky_alpc_changed, READ_ONCE(t->finished), msecs_to_jiffies(5000));
    mutex_lock(&whisky_alpc_transport);
    if (!t->finished)
        whisky_alpc_finish_locked(t, 0xc00000b5U);
    ch->pending = NULL;
    status = t->status;
    if (!status) {
        if (t->data->type != ALPC_REPLY || t->data->data_length != sizeof(u32))
            status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        else
            status = get_unaligned_le32(t->data + 1);
    }
unlock:
    mutex_unlock(&whisky_alpc_transport);
    /* Scrub retired backing and pinned aliases before another delivery; a freed
     * VA may be reused. Detach waits for this worker before releasing ch. */
    if (transient && ch->allocation.pages) {
        /* +474ce5 overwrites the delivery result with ZwFreeVirtualMemory's
         * status after a send. Failures before dispatch keep their error. */
        u32 released = whisky_rm_release_allocation(ch);

        if (t->finished)
            status = released;
    } else if (shared && t->status && t->received) {
        whisky_rm_revoke_view(&ch->view);
    }
free:
    whisky_alpc_free_transfer(t);
    return status;
}

static void whisky_rm_release_peers(struct whisky_rm_transport *ch)
{
    if (ch->mm) {
        mmdrop(ch->mm);
        ch->mm = NULL;
    }
    whisky_object_put(ch->server);
    whisky_object_put(ch->command_peer);
    whisky_object_put(ch->reverse_peer);
    ch->server = ch->command_peer = ch->reverse_peer = NULL;
}

static void whisky_rm_released(const struct whisky_nt_rm_refs *refs)
{
    struct whisky_rm_transport *ch = container_of(refs, struct whisky_rm_transport, refs);

    whisky_rm_revoke_view(&ch->view);
    whisky_rm_revoke_view(&ch->allocation);
    whisky_rm_release_peers(ch);
}

/* This function is callable only from the linked Executive. Neither the
 * image export table nor the device ioctl interface exposes it. */
int whisky_rm_handoff(struct whisky_rm_transport *ch,
                      const struct whisky_rm_launch *launch,
                      struct whisky_nt_object *command,
                      struct whisky_nt_object *reverse,
                      struct whisky_nt_rm_session *session)
{
    struct whisky_nt_alpc_port *c, *r;
    struct whisky_nt_rm_session issued;
    struct whisky_nt_rm_refs *refs;
    unsigned long irq_flags;
    int status = -EACCES;

    if (!launch || !launch->verify || !launch->process || launch->silo ||
        !launch->service || launch->service->type != WHISKY_NT_OBJECT_PROCESS ||
        launch->process->type != WHISKY_NT_OBJECT_PROCESS)
        return -EACCES;
    if (!ch || !session || !command || !reverse || command == reverse ||
        command->type != WHISKY_NT_OBJECT_ALPC_PORT ||
        reverse->type != WHISKY_NT_OBJECT_ALPC_PORT)
        return -EINVAL;
    if (READ_ONCE(ch->binding.generation))
        return -EBUSY;
    c = command->native_body;
    r = reverse->native_body;
    *ch = (struct whisky_rm_transport) {
        .launch = launch, .command = command, .reverse = reverse,
        .refs = { .get = whisky_rm_get, .put = whisky_rm_put,
                  .authorize = whisky_rm_verify, .released = whisky_rm_released },
        .recipient = { .deliver = whisky_rm_deliver, .cancel = whisky_rm_cancel,
                       .owns_peer = whisky_rm_peer_exit, .context = ch },
    };
    refs = &ch->refs;
    mutex_lock(&whisky_alpc_transport);
    if (c->peer && r->peer && !c->rm_channel && !r->rm_channel) {
        ch->command_peer = whisky_object_get(c->peer->object);
        ch->reverse_peer = whisky_object_get(r->peer->object);
        spin_lock_irqsave(&c->peer->lock, irq_flags);
        ch->server = whisky_object_get(c->peer->owner_process);
        spin_unlock_irqrestore(&c->peer->lock, irq_flags);
    }
    mutex_unlock(&whisky_alpc_transport);
    if (ch->server != launch->service || ch->server == launch->process ||
        !ch->command_peer || !ch->reverse_peer)
        goto release;
    ch->mm = whisky_rm_recipient_mm(launch->process);
    if (!ch->mm)
        goto release;
    status = whisky_nt_rm_bind(&ch->binding, &issued, refs, launch->process,
                                NULL, launch->process, NULL, command, reverse,
                                launch->process, 512, &ch->recipient);
    if (status)
        goto release;
    mutex_lock(&whisky_alpc_transport);
    if (!ch->cancelled && whisky_rm_live_locked(ch)) {
        c->rm_session = issued;
        c->rm_channel = ch;
        *session = issued;
    } else {
        status = -ENOTCONN;
    }
    mutex_unlock(&whisky_alpc_transport);
    if (status)
        whisky_nt_rm_disconnect(issued);
    return status;
release:
    whisky_rm_release_peers(ch);
    return status;
}

static bool whisky_security_pin(const void *process)
{
    return whisky_rm_get(WHISKY_RM_PROCESS, process);
}

static void whisky_security_unpin(const void *process)
{
    whisky_object_put((void *)process);
}

static bool whisky_security_describe(const void *object, const void **silo, u8 *protection)
{
    const struct whisky_nt_object *process = object;
    const struct whisky_nt_eprocess_layout *body = process->native_body;

    *silo = whisky_nt_PsGetProcessServerSilo(body);
    *protection = READ_ONCE(body->protection);
    return true;
}

s32 whisky_security_publish(const struct whisky_security_launch *launch,
                            const struct whisky_nt_audit_endpoint *target,
                            u64 *registration)
{
    static const struct whisky_nt_security_refs refs = {
        .get = whisky_security_pin, .put = whisky_security_unpin,
        .describe = whisky_security_describe,
    };
    u64 provider, logger;
    s32 status;

    if (!launch || !launch->verify || !launch->provider || !launch->logger ||
        launch->provider->type != WHISKY_NT_OBJECT_PROCESS ||
        launch->logger->type != WHISKY_NT_OBJECT_PROCESS ||
        !target || !registration || !launch->verify(launch, target))
        return WHISKY_NT_STATUS_ACCESS_DENIED;
    status = whisky_nt_security_register(&refs, launch->provider, NULL, &provider);
    if (status)
        return status;
    status = whisky_nt_security_start(provider, launch->logger, NULL, target, &logger);
    if (status)
        whisky_nt_security_unregister(provider);
    else
        *registration = provider;
    return status;
}
