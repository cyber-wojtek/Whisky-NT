// SPDX-License-Identifier: GPL-2.0
#include <linux/completion.h>
#include <linux/module.h>
#include <linux/kthread.h>
#include <linux/unaligned.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/sched/task.h>

#include "whisky_nt_audit.h"

static DECLARE_COMPLETION(delivered);
static DECLARE_COMPLETION(entered);
static DECLARE_COMPLETION(release_delivery);
static DECLARE_COMPLETION(detached);
static unsigned int seen, escalated;
static bool bad;
static const u32 expected_id[] = { 11, 12, 13, 14, 17, 15 };

static int receive(const struct whisky_nt_audit_parameters *record, void *context,
                   enum whisky_nt_audit_stage *stage)
{
    const u8 *wire = (const void *)record;
    unsigned int index = seen++;
    bool lsa = context != NULL;

    if (index >= ARRAY_SIZE(expected_id) || record->id != expected_id[index] ||
        !(record->flags & WHISKY_NT_AUDIT_SELF_RELATIVE) ||
        lsa != (record->id == 12))
        bad = true;
    if (lsa != !stage ||
        (stage && *stage))
        bad = true;
    if (stage && (record->id == 13 || record->id == 14))
        *stage = WHISKY_AUDIT_SECURITY_WRITE;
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
    if (record->id == 17)
        return 0x40000000; /* informational NTSTATUS, no escalation */
    if (record->id == 13)
        return (s32)0xc00002feU;
    return record->id == 14 ? -ENOSPC : 0;
}

static void audit_failure(int status, void *context)
{
    struct whisky_nt_audit_failures f = {};

    whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_ETW, &f);
    ++escalated;
    if (context || status != -ENOSPC || seen != 4 || f.count != 2 ||
        f.suppressed != 1 || f.escalations != 1 || f.last_id != 14 ||
        f.last_status != status || f.failed_sequence != 4 ||
        f.retired_at_failure != 3)
        bad = true;
}

static const struct whisky_nt_audit_endpoint etw = {
    .deliver = receive, .audit_failed = audit_failure,
};
static const struct whisky_nt_audit_endpoint lsa = {
    .deliver = receive,
    .context = (void *)1,
};

static u64 provider, logger;
static u8 provider_identity, logger_identity;
static unsigned int security_refs;

static bool security_get(const void *object)
{
    if (object != &provider_identity && object != &logger_identity)
        return false;
    ++security_refs;
    return true;
}

static void security_put(const void *object)
{
    if (!security_refs)
        bad = true;
    else
        --security_refs;
}

static bool security_describe(const void *object, const void **silo, u8 *protection)
{
    *silo = NULL;
    *protection = object == &logger_identity ? 0x51 : 0;
    return true;
}

static const struct whisky_nt_security_refs provider_refs = {
    .get = security_get, .put = security_put, .describe = security_describe,
};

static int detach_thread(void *unused)
{
    whisky_nt_security_stop(logger);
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

static int reject_kind = -1;
static unsigned int rm_live[WHISKY_RM_OBJECT_COUNT];
static unsigned int released;

static bool rm_get(enum whisky_nt_rm_object kind, const void *object)
{
    if (!object || kind >= WHISKY_RM_OBJECT_COUNT || reject_kind == (int)kind)
        return false;
    ++rm_live[kind];
    return true;
}

static void rm_put(enum whisky_nt_rm_object kind, const void *object)
{
    if (!object || kind >= WHISKY_RM_OBJECT_COUNT || !rm_live[kind]) {
        bad = true;
        return;
    }
    released = (released << 4) | (kind + 1);
    --rm_live[kind];
}

static bool rm_empty(void)
{
    for (unsigned int i = 0; i < ARRAY_SIZE(rm_live); ++i)
        if (rm_live[i])
            return false;
    return true;
}

/* Test-only authority. No production caller installs this verifier. */
static u64 fixture_grant = 1;
static const void *grant_owner, *grant_command, *grant_reverse;
static unsigned int grant_checks;

static u64 rm_authorize(const struct whisky_nt_rm_refs *refs,
                        const void *process, const void *silo,
                        const void *command, const void *reverse)
{
    if (!rm_live[WHISKY_RM_PROCESS] || !rm_live[WHISKY_RM_COMMAND_PORT] ||
        !rm_live[WHISKY_RM_REVERSE_PORT] || (silo && !rm_live[WHISKY_RM_SILO]))
        bad = true;
    ++grant_checks;
    if (grant_owner && (process != grant_owner || silo ||
                        command != grant_command || reverse != grant_reverse))
        return 0;
    return fixture_grant;
}

static const struct whisky_nt_rm_refs rm_refs = {
    .get = rm_get, .put = rm_put, .authorize = rm_authorize,
};
static struct whisky_nt_rm_binding host_binding;
static struct whisky_nt_rm_session host_session;
static DECLARE_COMPLETION(rm_entered);
static DECLARE_COMPLETION(rm_release);
static DECLARE_COMPLETION(rm_disconnected);
static DECLARE_COMPLETION(rm_cancelled);

static int rm_receive(const struct whisky_nt_audit_parameters *record,
                      void *context, enum whisky_nt_audit_stage *attempted)
{
    if (attempted || context != &host_binding || record->id != 18)
        bad = true;
    complete(&rm_entered);
    wait_for_completion(&rm_release);
    return 0;
}

static void rm_cancel(void *context)
{
    if (context != &host_binding)
        bad = true;
    complete(&rm_cancelled);
}

static const struct whisky_nt_audit_endpoint rm_endpoint = {
    .cancel = rm_cancel,
    .deliver = rm_receive, .context = &host_binding,
};

static int rm_disconnect_thread(void *unused)
{
    whisky_nt_rm_disconnect(host_session);
    complete(&rm_disconnected);
    return 0;
}

/* Model a transport whose peer never replies. Only the cancellation
 * callback can complete this wait. A timeout is a test failure. */
struct rm_wait {
    struct completion entered;
    struct completion cancelled;
    struct completion finished;
    unsigned int cancels;
    bool early_release;
    bool timed_out;
};

static int rm_wait_for_peer(const struct whisky_nt_audit_parameters *record,
                            void *context, enum whisky_nt_audit_stage *stage)
{
    struct rm_wait *wait = context;

    if (stage || record->id != 19)
        bad = true;
    complete(&wait->entered);
    if (!wait_for_completion_timeout(&wait->cancelled, msecs_to_jiffies(3000)))
        wait->timed_out = true;
    if (!rm_live[WHISKY_RM_PROCESS] || !rm_live[WHISKY_RM_COMMAND_PORT] ||
        !rm_live[WHISKY_RM_REVERSE_PORT])
        wait->early_release = true;
    complete(&wait->finished);
    return (s32)0xc0000037U;
}

static void rm_cancel_peer(void *context)
{
    struct rm_wait *wait = context;

    if (whisky_nt_audit_should_report(100, 8, false) ||
        !rm_live[WHISKY_RM_PROCESS] || !rm_live[WHISKY_RM_COMMAND_PORT] ||
        !rm_live[WHISKY_RM_REVERSE_PORT])
        wait->early_release = true;
    ++wait->cancels;
    complete(&wait->cancelled);
}

static void rm_wait_init(struct rm_wait *wait)
{
    *wait = (struct rm_wait){};
    init_completion(&wait->entered);
    init_completion(&wait->cancelled);
    init_completion(&wait->finished);
}

/* Delay the worker until the original session has disconnected. The
 * second record is a FIFO barrier for the old destination check. */
static DECLARE_COMPLETION(replacement_received);
static unsigned int replacement_count;
static bool replacement_leak;

static s32 replacement_receive(const struct whisky_nt_audit_parameters *record,
                               void *context, enum whisky_nt_audit_stage *stage)
{
    ++replacement_count;
    if (record->id != 0x8914 || stage ||
        !(record->flags & WHISKY_NT_AUDIT_SELF_RELATIVE))
        replacement_leak = true;
    if (record->id == 0x8914)
        complete(&replacement_received);
    return 0;
}

static const struct whisky_nt_audit_endpoint replacement_endpoint = {
    .deliver = replacement_receive,
};

static int __init audit_fixture_init(void)
{
    struct whisky_nt_audit_parameters *record;
    u16 values[WHISKY_NT_AUDIT_SUBCATEGORIES] = {1, 2, 3};
    u16 name[] = { 'N', 'T' };
    const struct { u16 length, maximum; u32 padding; const u16 *buffer; } string = {
        sizeof(name), sizeof(name), 0, name,
    };
    struct task_struct *detach_task = NULL, *rm_task = NULL;
    struct whisky_nt_rm_binding isolated = {}, conflict = {}, copy = {};
    struct whisky_nt_rm_session silo_session = {}, conflict_session = {}, copied_session;
    struct rm_wait peer_wait;
    const struct whisky_nt_audit_endpoint pending = {
        .deliver = rm_wait_for_peer,
        .cancel = rm_cancel_peer,
        .context = &peer_wait,
    };
    u8 wire[44 + 2 * WHISKY_NT_AUDIT_SUBCATEGORIES] = {};
    u8 owner, other, silo, command, reverse, isolated_command, isolated_reverse;
    enum whisky_nt_audit_stage stage;
    u32 sizes[] = {0xdbff, 1};
    struct whisky_nt_audit_failures failures = {};
    struct whisky_nt_audit_settings settings;
    int status = -EINVAL;

    record = kzalloc(sizeof(*record), GFP_KERNEL);
    if (!record)
        return -ENOMEM;
    CHECK(!whisky_nt_audit_check_payload(sizes, 2, &stage));
    CHECK(stage == WHISKY_AUDIT_PACKAGING);
    sizes[1] = 2;
    CHECK(whisky_nt_audit_check_payload(sizes, 2, &stage) == (s32)0x80000005U);
    CHECK(stage == WHISKY_AUDIT_OVERSIZE);
    sizes[1] = ~0U;
    CHECK(whisky_nt_audit_check_payload(sizes, 2, &stage) == (s32)0x80000005U);
    CHECK(whisky_nt_audit_check_payload(NULL, 1, &stage) == (s32)0xc000000dU);
    CHECK(stage == WHISKY_AUDIT_PACKAGING);
    whisky_nt_audit_get_settings(&settings);
    CHECK(settings.minimum == 8192 && settings.maximum == 12288 &&
          !settings.crash_on_fail);
    whisky_nt_audit_configure(1, 32, 16);
    whisky_nt_audit_configure(3, 31, 16);
    whisky_nt_audit_configure(~0U, 35, 15);
    whisky_nt_audit_configure(3, 16, ~0U);
    whisky_nt_audit_get_settings(&settings);
    CHECK(settings.minimum == 16 && settings.maximum == 32 && settings.crash_on_fail);
    whisky_nt_audit_configure(2, 16, 16);
    whisky_nt_audit_get_settings(&settings);
    CHECK(!settings.crash_on_fail && settings.maximum == 32);
    whisky_nt_audit_configure(1, 33, 17);
    whisky_nt_audit_configure(0, 0, 0);
    whisky_nt_audit_get_settings(&settings);
    CHECK(!settings.crash_on_fail && settings.minimum == 17 && settings.maximum == 33);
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
    CHECK(whisky_nt_audit_withdraw_policy(&etw) == -ENOTCONN);
    CHECK(!whisky_nt_audit_withdraw_policy(&lsa));
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(!whisky_nt_audit_publish_policy(&lsa, values, false));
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
    record->id = 17;
    CHECK(!whisky_nt_audit_submit(record, true));
    whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_ETW, &failures);
    CHECK(!seen && !failures.count && !escalated);
    CHECK(whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_ETW, &etw) == -EACCES);
    CHECK(!whisky_nt_security_register(&provider_refs, &provider_identity, NULL, &provider));
    CHECK(!seen && security_refs == 1 && !completion_done(&delivered));
    CHECK(!whisky_nt_security_start(provider, &logger_identity, NULL, &etw, &logger));
    CHECK(WAIT(delivered) && seen == 1 && !bad);
    CHECK(whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_LSA, &lsa) == 0);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    msleep(40);
    CHECK(!completion_done(&delivered) && seen == 1);
    CHECK(whisky_nt_audit_publish_policy(&etw, values, false) == -ENOTCONN);
    CHECK(!whisky_nt_audit_publish_policy(&lsa, values, false));
    CHECK(whisky_nt_audit_should_report(100, 8, true));
    CHECK(WAIT(delivered));
    CHECK(WAIT(delivered));
    CHECK(WAIT(delivered));
    CHECK(WAIT(delivered) && seen == 5 && !bad && escalated == 1);
    whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_ETW, &failures);
    CHECK(failures.count == 2 && failures.last_status == -ENOSPC &&
          failures.last_id == 14 && failures.suppressed == 1 &&
          failures.escalations == 1 && failures.failed_sequence == 4 &&
          failures.retired_at_failure == 3);
    whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_LSA, &failures);
    CHECK(!failures.count);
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
    CHECK(WAIT(delivered) && seen == 6 && !bad);
    whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_ETW, &failures);
    CHECK(failures.count == 2 && failures.last_id == 14 && escalated == 1);
    whisky_nt_audit_detach(WHISKY_NT_AUDIT_CHANNEL_LSA, &lsa);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    put_unaligned_le16(sizeof(wire) - 40, wire);
    put_unaligned_le16(sizeof(wire), wire + 2);
    put_unaligned_le16(0x8001, wire + 4);
    put_unaligned_le32(1, wire + 40);
    put_unaligned_le16(1, wire + 44);
    put_unaligned_le16(2, wire + sizeof(wire) - 2);
    CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, NULL, NULL, &owner, NULL,
                            &command, &reverse, &owner, 512, &rm_endpoint) == -EACCES);
    CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &other, NULL,
                            &command, &reverse, &other, 512, &rm_endpoint) == -EACCES);
    CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &owner, &silo,
                            &command, &reverse, &owner, 512, &rm_endpoint) == -EACCES);
    CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &owner, NULL,
                            &command, &reverse, &other, 512, &rm_endpoint) == -EACCES);
    CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &owner, NULL,
                            &command, &reverse, &owner, 511, &rm_endpoint) == -EMSGSIZE);
    CHECK(!host_binding.process && !host_binding.recipient && rm_empty());
    for (reject_kind = 0; reject_kind < WHISKY_RM_OBJECT_COUNT; ++reject_kind) {
        static const unsigned int expected[] = { 0, 1, 0x21, 0x321 };

        silo_session.binding = &host_binding;
        silo_session.generation = 0x123456789abcdef0ULL;
        released = 0;
        CHECK(whisky_nt_rm_bind(&isolated, &silo_session, &rm_refs, &other, &silo, &other, &silo,
                                &isolated_command, &isolated_reverse, &other, 512, &lsa) == -ESTALE);
        CHECK(silo_session.binding == &host_binding &&
              silo_session.generation == 0x123456789abcdef0ULL);
        CHECK(rm_empty() && !isolated.process && released == expected[reject_kind]);
    }
    reject_kind = -1;
    CHECK(!whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_LSA, &lsa));
    released = 0;
    CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &owner, NULL,
                            &command, &reverse, &owner, 512, &rm_endpoint) == -EBUSY);
    CHECK(!host_binding.process && rm_empty() && released == 0x432);
    whisky_nt_audit_detach(WHISKY_NT_AUDIT_CHANNEL_LSA, &lsa);
    CHECK(!whisky_nt_rm_bind(&isolated, &silo_session, &rm_refs, &other, &silo, &other, &silo,
                             &isolated_command, &isolated_reverse, &other, 512, &lsa));
    CHECK(whisky_nt_rm_bind(&conflict, &conflict_session, &rm_refs, &owner, &silo, &owner, &silo,
                            &command, &reverse, &owner, 512, &rm_endpoint) == -EBUSY);
    CHECK(!whisky_nt_rm_command(silo_session, &other, &silo, &isolated_command,
                                wire, sizeof(wire)));
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &owner, NULL,
                             &command, &reverse, &owner, 512, &rm_endpoint));
    CHECK(whisky_nt_rm_bind(&conflict, &conflict_session, &rm_refs, &owner, NULL, &owner, NULL,
                            &command, &reverse, &owner, 512, &lsa) == -EBUSY);
    CHECK(!conflict.process && !conflict.recipient);
    /* A valid address without an issued generation cannot retire the owner. */
    copied_session = host_session;
    copied_session.generation = 0;
    CHECK(whisky_nt_rm_command(copied_session, &owner, NULL, &command,
                               wire, sizeof(wire)) == -ENOTCONN);
    whisky_nt_rm_disconnect(copied_session);
    CHECK(host_binding.process && !whisky_nt_audit_should_report(100, 8, false));
    /* A copy contains every current identity, but owns no registration. */
    copy = host_binding;
    copied_session = host_session;
    copied_session.binding = &copy;
    CHECK(whisky_nt_rm_command(copied_session, &owner, NULL, &command, wire, sizeof(wire)) == -ENOTCONN);
    whisky_nt_rm_disconnect(copied_session);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    put_unaligned_le16(4, wire);
    put_unaligned_le16(44, wire + 2);
    CHECK(whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, 44) == -EMSGSIZE);
    put_unaligned_le16(sizeof(wire) - 40, wire);
    put_unaligned_le16(sizeof(wire), wire + 2);
    CHECK(whisky_nt_rm_command(host_session, &other, NULL, &command, wire, sizeof(wire)) == -EACCES);
    CHECK(whisky_nt_rm_command(host_session, &owner, &silo, &command, wire, sizeof(wire)) == -EACCES);
    CHECK(whisky_nt_rm_command(host_session, &owner, NULL, &reverse, wire, sizeof(wire)) == -EACCES);
    CHECK(whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, 12) == -EINVAL);
    put_unaligned_le32(2, wire + 40);
    CHECK(whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, sizeof(wire)) == -EOPNOTSUPP);
    put_unaligned_le32(1, wire + 40);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(!whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, sizeof(wire)));
    whisky_nt_rm_silo_exit(&owner);
    CHECK(isolated.process && host_binding.process);
    released = 0;
    whisky_nt_rm_silo_exit(&silo);
    CHECK(!isolated.process && host_binding.process && released == 0x4321);
    CHECK(!rm_live[WHISKY_RM_SILO] && rm_live[WHISKY_RM_PROCESS] == 1);
    CHECK(whisky_nt_audit_should_report(100, 8, false));
    CHECK(whisky_nt_audit_should_report(158, 16, false));
    CHECK(!whisky_nt_audit_should_report(158, 8, false));
    CHECK(!whisky_nt_security_start(provider, &logger_identity, NULL, &etw, &logger));
    record->flags = WHISKY_NT_AUDIT_LSA;
    record->id = 18;
    CHECK(!whisky_nt_audit_submit(record, false));
    CHECK(WAIT(rm_entered));
    rm_task = kthread_create(rm_disconnect_thread, NULL, "whisky-rm-close");
    if (IS_ERR(rm_task)) {
        rm_task = NULL;
        goto out;
    }
    get_task_struct(rm_task);
    wake_up_process(rm_task);
    CHECK(WAIT(rm_cancelled));
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(!completion_done(&rm_disconnected) && whisky_nt_audit_submit(record, false) == 1);
    CHECK(rm_live[WHISKY_RM_PROCESS] == 1 && rm_live[WHISKY_RM_COMMAND_PORT] == 1 &&
          rm_live[WHISKY_RM_REVERSE_PORT] == 1);
    complete(&rm_release);
    CHECK(WAIT(rm_disconnected) && !bad && !host_binding.process && rm_empty());
    whisky_nt_rm_disconnect(host_session);
    /* Reuse of the same endpoint cannot reactivate the retired binding. */
    CHECK(!whisky_nt_rm_bind(&conflict, &conflict_session, &rm_refs, &owner, NULL, &owner, NULL,
                             &command, &reverse, &owner, 512, &rm_endpoint));
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(whisky_nt_rm_command(copied_session, &owner, NULL, &command, wire, sizeof(wire)) == -ENOTCONN);
    CHECK(whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, sizeof(wire)) == -ENOTCONN);
    CHECK(!whisky_nt_rm_command(conflict_session, &owner, NULL, &command, wire, sizeof(wire)));
    whisky_nt_rm_disconnect(copied_session);
    CHECK(whisky_nt_audit_should_report(100, 8, false));
    whisky_nt_rm_process_exit(&other);
    CHECK(whisky_nt_audit_should_report(100, 8, false));
    released = 0;
    whisky_nt_rm_process_exit(&owner);
    CHECK(rm_empty() && !conflict.process && released == 0x432);
    CHECK(!whisky_nt_audit_should_report(100, 8, false));
    CHECK(whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, sizeof(wire)) == -ENOTCONN);
    /* Exercise each teardown initiator while delivery is asleep. */
    for (unsigned int trigger = 0; trigger < 2; ++trigger) {
        struct whisky_nt_rm_session retired;

        rm_wait_init(&peer_wait);
        CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &owner, NULL,
                                 &command, &reverse, &owner, 512, &pending));
        CHECK(!whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, sizeof(wire)));
        record->flags = WHISKY_NT_AUDIT_LSA;
        record->id = 19;
        CHECK(!whisky_nt_audit_submit(record, false));
        CHECK(WAIT(peer_wait.entered));
        retired = host_session;
        released = 0;
        if (trigger)
            whisky_nt_rm_process_exit(&owner);
        else
            whisky_nt_rm_disconnect(host_session);
        CHECK(completion_done(&peer_wait.finished) && peer_wait.cancels == 1);
        CHECK(!peer_wait.timed_out && !peer_wait.early_release && rm_empty() && !bad);
        CHECK(!whisky_nt_audit_should_report(100, 8, false));
        whisky_nt_rm_disconnect(host_session);
        CHECK(peer_wait.cancels == 1 && released == 0x432);

        /* Dispatch the saved work after reusing the exact binding, object
         * identities and recipient. The wire still selects success. */
        rm_wait_init(&peer_wait);
        CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL,
                                 &owner, NULL, &command, &reverse, &owner, 512, &pending));
        CHECK(retired.binding == host_session.binding && retired.generation &&
              host_session.generation && retired.generation != host_session.generation);
        CHECK(whisky_nt_rm_command(retired, &owner, NULL, &command,
                                   wire, sizeof(wire)) == -ENOTCONN);
        CHECK(!whisky_nt_audit_should_report(100, 8, false));
        put_unaligned_le16(2, wire + 44);
        CHECK(!whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, sizeof(wire)));
        put_unaligned_le16(1, wire + 44);
        CHECK(whisky_nt_rm_command(retired, &owner, NULL, &command,
                                   wire, sizeof(wire)) == -ENOTCONN);
        whisky_nt_rm_disconnect(retired);
        CHECK(!peer_wait.cancels && !whisky_nt_audit_should_report(100, 8, false));
        CHECK(whisky_nt_audit_should_report(100, 16, false));
        released = 0;
        whisky_nt_rm_disconnect(host_session);
        CHECK(peer_wait.cancels == 1 && !peer_wait.early_release && released == 0x432);
        CHECK(rm_empty() && !whisky_nt_audit_should_report(100, 16, false));
    }
    whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_LSA, &failures);
    CHECK(failures.count == 2 && failures.last_id == 19 &&
          failures.last_status == (s32)0xc0000037U && !failures.escalations);
    whisky_nt_security_stop(logger);
    CHECK(security_refs == 1);
    /* Equal object pointers alone cannot authorize policy publication. */
    {
        static const struct whisky_nt_rm_refs missing = {
            .get = rm_get, .put = rm_put,
        };
        struct whisky_nt_rm_session saved = host_session;
        unsigned int checks;

        grant_owner = &owner;
        grant_command = &command;
        grant_reverse = &reverse;
        CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &missing,
            &owner, NULL, &owner, NULL, &command, &reverse, &owner, 512, &lsa) == -EACCES);
        CHECK(rm_empty());
        released = 0;
        CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs,
            &owner, NULL, &owner, NULL, &command, &isolated_reverse, &owner, 512, &lsa) == -EACCES);
        CHECK(rm_empty() && released == 0x432);
        fixture_grant = 0;
        CHECK(whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs,
            &owner, NULL, &owner, NULL, &command, &reverse, &owner, 512, &lsa) == -EACCES);
        CHECK(rm_empty() && host_session.binding == saved.binding &&
              host_session.generation == saved.generation);
        put_unaligned_le16(1, wire + 44);
        for (unsigned int attempt = 0; attempt < 2; ++attempt) {
            fixture_grant = 17 + attempt;
            CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs,
                &owner, NULL, &owner, NULL, &command, &reverse, &owner, 512, &lsa));
            CHECK(!whisky_nt_rm_command(host_session, &owner, NULL,
                                        &command, wire, sizeof(wire)));
            CHECK(whisky_nt_audit_should_report(100, 8, false));
            checks = grant_checks;
            fixture_grant = attempt ? 19 : 0;
            CHECK(whisky_nt_rm_command(host_session, &other, NULL,
                &command, wire, sizeof(wire)) == -EACCES);
            CHECK(grant_checks == checks && whisky_nt_audit_should_report(100, 8, false));
            released = 0;
            CHECK(whisky_nt_rm_command(host_session, &owner, NULL,
                &command, wire, sizeof(wire)) == -EACCES);
            CHECK(rm_empty() && released == 0x432 && !host_binding.grant &&
                  !whisky_nt_audit_should_report(100, 8, false));
            CHECK(whisky_nt_rm_command(host_session, &owner, NULL,
                &command, wire, sizeof(wire)) == -ENOTCONN);
        }
        /* The caller holds a transport reference throughout notification.
         * Drop either end and make sure a late command cannot republish. */
        fixture_grant = 20;
        for (unsigned int role = 0; role < 2; ++role) {
            const void *closing = role ? &reverse : &command;

            CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs,
                &owner, NULL, &owner, NULL, &command, &reverse, &owner, 512, &lsa));
            CHECK(!whisky_nt_rm_command(host_session, &owner, NULL,
                                        &command, wire, sizeof(wire)));
            whisky_nt_rm_port_exit(NULL);
            whisky_nt_rm_port_exit(&other);
            CHECK(whisky_nt_audit_should_report(100, 8, false));
            released = 0;
            whisky_nt_rm_port_exit(closing);
            whisky_nt_rm_port_exit(closing);
            CHECK(rm_empty() && released == 0x432 && !host_binding.generation);
            CHECK(!whisky_nt_audit_should_report(100, 8, false));
            CHECK(whisky_nt_rm_command(host_session, &owner, NULL,
                &command, wire, sizeof(wire)) == -ENOTCONN);
        }
        grant_owner = grant_command = grant_reverse = NULL;
        fixture_grant = 20;
    }
    /* Reuse every identity, both ports, the binding and the recipient.
     * The logger is stopped, so the first record cannot be borrowed. */
    {
        struct whisky_nt_rm_session old;
        struct whisky_nt_audit_failures before = {};

        whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_LSA, &before);
        put_unaligned_le16(1, wire + 44);
        CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs,
            &owner, NULL, &owner, NULL, &command, &reverse, &owner, 512,
            &replacement_endpoint));
        old = host_session;
        CHECK(!whisky_nt_rm_command(old, &owner, NULL, &command, wire, sizeof(wire)));
        record->flags = WHISKY_NT_AUDIT_LSA;
        record->count = 0;
        record->id = 0x8913;
        CHECK(!whisky_nt_audit_submit(record, true));
        whisky_nt_rm_disconnect(old);
        CHECK(!replacement_count && rm_empty() &&
              !whisky_nt_audit_should_report(100, 8, false));
        CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs,
            &owner, NULL, &owner, NULL, &command, &reverse, &owner, 512,
            &replacement_endpoint));
        CHECK(host_session.generation != old.generation);
        CHECK(!whisky_nt_rm_command(host_session, &owner, NULL, &command, wire, sizeof(wire)));
        record->id = 0x8914;
        CHECK(!whisky_nt_audit_submit(record, false));
        CHECK(!whisky_nt_security_start(provider, &logger_identity, NULL, &etw, &logger));
        CHECK(WAIT(replacement_received));
        whisky_nt_rm_disconnect(host_session);
        whisky_nt_security_stop(logger);
        whisky_nt_audit_get_failures(WHISKY_NT_AUDIT_CHANNEL_LSA, &failures);
        CHECK(!replacement_leak && replacement_count == 1);
        CHECK(failures.count == before.count + 1 && failures.last_id == 0x8913 &&
              failures.last_status == (s32)0xc0000037U &&
              failures.escalations == before.escalations);
        CHECK(rm_empty() && security_refs == 1 && !bad);
    }
    record->flags = 0;
    record->id = 16;
    CHECK(whisky_nt_audit_submit(record, false) == 0);
    for (unsigned int i = 1; i < 33; ++i)
        CHECK(!whisky_nt_audit_submit(record, i & 1));
    CHECK(whisky_nt_audit_submit(record, false) == -ENOSPC);
    CHECK(whisky_nt_audit_submit(record, true) == -ENOSPC);
    CHECK(!whisky_nt_rm_bind(&isolated, &silo_session, &rm_refs, &other, &silo, &other, &silo,
                             &isolated_command, &isolated_reverse, &other, 512, &lsa));
    rm_wait_init(&peer_wait);
    CHECK(!whisky_nt_rm_bind(&host_binding, &host_session, &rm_refs, &owner, NULL, &owner, NULL,
                             &command, &reverse, &owner, 512, &pending));
    whisky_nt_audit_shutdown();
    CHECK(!security_refs);
    CHECK(whisky_nt_security_register(&provider_refs, &provider_identity, NULL,
                                       &provider) == (s32)0xc0000022U);
    CHECK(!host_binding.process && peer_wait.cancels == 1 && !peer_wait.early_release);
    CHECK(!isolated.process && !isolated.recipient && rm_empty() && !bad);
    CHECK(whisky_nt_rm_bind(&isolated, &silo_session, &rm_refs, &other, &silo, &other, &silo,
                            &isolated_command, &isolated_reverse, &other, 512, &lsa) == -ESHUTDOWN);
    whisky_nt_audit_configure(1, 64, 32);
    whisky_nt_audit_get_settings(&settings);
    CHECK(!settings.crash_on_fail && settings.minimum == 17 && settings.maximum == 33);
    CHECK(seen == 6 && whisky_nt_audit_submit(record, false) == -ESHUTDOWN);
    CHECK(whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_ETW, &etw) == -ESHUTDOWN);
    pr_info("whisky audit fixture PASS: data ownership, routes, policy, failure, detach, shutdown, suppressed=1 escalations=1 retired_before=3 informational=1 bounds=33/17 rm_rundown=1 silo_unique=1 payload_limit=1 registered_only=1 refs_rollback=4 exit_rundown=1 cancelled_waits=2 session_reuse=2 bind_output=4 zero_generation=1 grant_denied=3 grant_revoked=2 foreign_preserved=2 transport_rundown=2 replacement_only=1 stale_record=1\n");
    status = 0;
out:
    complete_all(&release_delivery);
    complete_all(&rm_release);
    if (rm_task) {
        kthread_stop(rm_task);
        put_task_struct(rm_task);
    }
    whisky_nt_rm_disconnect(silo_session);
    whisky_nt_rm_disconnect(conflict_session);
    whisky_nt_rm_disconnect(host_session);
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
