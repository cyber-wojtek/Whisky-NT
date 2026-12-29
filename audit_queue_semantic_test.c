// SPDX-License-Identifier: GPL-2.0
#include <linux/completion.h>
#include <linux/module.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/sched/task.h>

#include "whisky_nt_audit.h"

static DECLARE_COMPLETION(delivered);
static DECLARE_COMPLETION(entered);
static DECLARE_COMPLETION(release_delivery);
static DECLARE_COMPLETION(detached);
static unsigned int seen;
static bool bad;
static const u32 expected_id[] = { 11, 12, 13, 14, 15 };

static int receive(const struct whisky_nt_audit_parameters *record, void *context)
{
    const u8 *wire = (const void *)record;
    unsigned int index = seen++;
    bool lsa = context != NULL;

    if (index >= ARRAY_SIZE(expected_id) || record->id != expected_id[index] ||
        !(record->flags & WHISKY_NT_AUDIT_SELF_RELATIVE) ||
        lsa != (record->id == 12))
        bad = true;
    if (record->id == 11) {
        const u64 *buffer = (const void *)(wire + record->entries[0].offset + 8);

        if (record->length != 80 || record->entries[0].offset != 56 ||
            *buffer != 72 || wire[*buffer] != 'N')
            bad = true;
    }
    if (record->id == 15) {
        complete(&entered);
        wait_for_completion(&release_delivery);
    }
    complete(&delivered);
    return record->id == 13 ? -EIO : 0;
}

static const struct whisky_nt_audit_endpoint etw = { .deliver = receive };
static const struct whisky_nt_audit_endpoint lsa = {
    .deliver = receive,
    .context = (void *)1,
};

static int detach_thread(void *unused)
{
    whisky_nt_audit_detach(WHISKY_NT_AUDIT_CHANNEL_ETW, &etw);
    complete(&detached);
    return 0;
}

#define CHECK(condition) do { \
    if (!(condition)) { \
        pr_err("audit fixture failed at %d\n", __LINE__); \
        goto out; \
    } \
} while (0)
#define WAIT(done) wait_for_completion_timeout(&(done), msecs_to_jiffies(1500))

static int __init audit_fixture_init(void)
{
    struct whisky_nt_audit_parameters *record;
    u16 values[WHISKY_NT_AUDIT_SUBCATEGORIES] = {1, 2, 3};
    u16 name[] = { 'N', 'T' };
    const struct { u16 length, maximum; u32 padding; const u16 *buffer; } string = {
        sizeof(name), sizeof(name), 0, name,
    };
    struct task_struct *detach_task = NULL;
    int status = -EINVAL;

    record = kzalloc(sizeof(*record), GFP_KERNEL);
    if (!record)
        return -ENOMEM;
    CHECK(whisky_nt_audit_submit(NULL, false) == -EINVAL);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(whisky_nt_audit_publish_policy(&lsa, values, false) == -ENOTCONN);
    record->id = 12;
    record->flags = WHISKY_NT_AUDIT_LSA;
    CHECK(whisky_nt_audit_submit(record, false) == 1);
    record->flags = 0;
    record->count = 1;
    record->entries[0].type = 22;
    CHECK(whisky_nt_audit_submit(record, true) == 1);
    record->id = 11;
    record->entries[0] = (struct whisky_nt_audit_parameter) {
        .type = 1, .length = sizeof(string) + sizeof(name), .address = &string,
    };
    CHECK(whisky_nt_audit_submit(record, true) == 0);
    name[0] = 'X';
    record->entries[0].address = NULL;
    CHECK(whisky_nt_audit_submit(record, false) == -EFAULT);
    record->entries[0].type = 4;
    record->entries[0].length = ~0U;
    CHECK(whisky_nt_audit_submit(record, false) == -E2BIG);
    record->count = 0;
    CHECK(!completion_done(&delivered));
    CHECK(whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_LSA, &lsa) == 0);
    CHECK(whisky_nt_audit_publish_policy(&lsa, values, true) == 0);
    CHECK(whisky_nt_audit_submit(NULL, false) == -EINVAL);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(whisky_nt_audit_publish_policy(&lsa, values, false) == 0);
    CHECK(whisky_nt_audit_should_report(100, 8, false));
    CHECK(!whisky_nt_audit_should_report(100, 16, false));
    CHECK(whisky_nt_audit_should_report(101, 16, false));
    CHECK(whisky_nt_audit_should_report(102, 8, false) &&
          whisky_nt_audit_should_report(102, 16, false));
    CHECK(!whisky_nt_audit_should_report(99, 8, true));
    CHECK(!whisky_nt_audit_should_report(159, 8, true));
    /* Dispatch compares EventType with success exactly, then selects failure. */
    for (u16 event_type = 8; event_type <= 56; event_type += 8) {
        CHECK(whisky_nt_audit_should_report(100, event_type, true) ==
              (event_type == 8));
        CHECK(whisky_nt_audit_should_report(101, event_type, true) ==
              (event_type != 8));
        CHECK(whisky_nt_audit_should_report(101, event_type, false) ==
              (event_type == 16));
    }
    record->id = 12;
    record->flags = WHISKY_NT_AUDIT_LSA;
    CHECK(whisky_nt_audit_submit(record, false) == 0);
    whisky_nt_audit_detach(WHISKY_NT_AUDIT_CHANNEL_LSA, &lsa);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(!whisky_nt_audit_should_report(101, 16, true));
    CHECK(whisky_nt_audit_publish_policy(&lsa, values, false) == -ENOTCONN);
    CHECK(whisky_nt_audit_submit(record, false) == 1);
    record->flags = 0;
    record->id = 13;
    CHECK(whisky_nt_audit_submit(record, true) == 0);
    record->id = 14;
    CHECK(whisky_nt_audit_submit(record, false) == 0);
    CHECK(whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_ETW, &etw) == 0);
    CHECK(WAIT(delivered) && seen == 1 && !bad);
    CHECK(whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_LSA, &lsa) == 0);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(whisky_nt_audit_publish_policy(&etw, values, false) == -ENOTCONN);
    CHECK(!whisky_nt_audit_publish_policy(&lsa, values, false));
    CHECK(whisky_nt_audit_should_report(100, 8, true));
    CHECK(WAIT(delivered));
    CHECK(WAIT(delivered));
    CHECK(WAIT(delivered) && seen == 4 && !bad);
    record->id = 15;
    CHECK(whisky_nt_audit_submit(record, false) == 0);
    CHECK(WAIT(entered));
    detach_task = kthread_create(detach_thread, NULL, "whisky-audit-check");
    if (IS_ERR(detach_task)) {
        detach_task = NULL;
        goto out;
    }
    get_task_struct(detach_task);
    wake_up_process(detach_task);
    msleep(40);
    bad |= completion_done(&detached);
    complete(&release_delivery);
    CHECK(WAIT(detached));
    CHECK(WAIT(delivered) && seen == 5 && !bad);
    record->id = 16;
    CHECK(whisky_nt_audit_submit(record, false) == 0);
    whisky_nt_audit_shutdown();
    CHECK(seen == 5 && whisky_nt_audit_submit(record, false) == -ESHUTDOWN);
    CHECK(whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_ETW, &etw) == -ESHUTDOWN);
    pr_info("whisky audit fixture PASS: data ownership, routes, policy, failure, detach, shutdown\n");
    status = 0;
out:
    complete_all(&release_delivery);
    whisky_nt_audit_shutdown();
    if (detach_task) {
        kthread_stop(detach_task);
        put_task_struct(detach_task);
    }
    kfree(record);
    return status;
}

static void __exit audit_fixture_exit(void)
{
}

module_init(audit_fixture_init);
module_exit(audit_fixture_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Whisky audit queue ownership, policy and lifetime regression");
