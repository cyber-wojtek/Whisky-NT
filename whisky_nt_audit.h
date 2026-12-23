/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_AUDIT_H
#define WHISKY_NT_AUDIT_H

#include <linux/types.h>

#define WHISKY_NT_AUDIT_SUBCATEGORIES 59
#define WHISKY_NT_AUDIT_CATEGORIES 9
#define WHISKY_NT_AUDIT_SELF_RELATIVE 1
#define WHISKY_NT_AUDIT_LSA 2

struct whisky_nt_audit_parameter {
    u32 type;
    u32 length;
    u64 data[2];
    union {
        const void *address;
        u64 offset;
    };
};

struct whisky_nt_audit_parameters {
    u32 category;
    u32 id;
    u32 count;
    u32 length;
    u16 subcategory;
    u16 event_type;
    u32 flags;
    struct whisky_nt_audit_parameter entries[32];
};

enum whisky_nt_audit_channel {
    WHISKY_NT_AUDIT_CHANNEL_ETW,
    WHISKY_NT_AUDIT_CHANNEL_LSA,
    WHISKY_NT_AUDIT_CHANNEL_COUNT,
};

/*
 * Internal executive interface. The endpoint and its context remain live
 * until detach returns. A delivery may sleep and borrows the packed record
 * until return. Endpoint callbacks must not call attach, detach or shutdown.
 */
struct whisky_nt_audit_endpoint {
    int (*deliver)(const struct whisky_nt_audit_parameters *record, void *context);
    void *context;
};

int whisky_nt_audit_attach(enum whisky_nt_audit_channel channel,
                           const struct whisky_nt_audit_endpoint *endpoint);
void whisky_nt_audit_detach(enum whisky_nt_audit_channel channel,
                             const struct whisky_nt_audit_endpoint *endpoint);
int whisky_nt_audit_publish_policy(const struct whisky_nt_audit_endpoint *owner,
                                  const u16 values[WHISKY_NT_AUDIT_SUBCATEGORIES],
                                  bool server_silo);
bool whisky_nt_audit_should_report(u32 subcategory, u16 event_type, bool dispatch);
int whisky_nt_audit_submit(const struct whisky_nt_audit_parameters *record,
                           bool dispatch);
void whisky_nt_audit_shutdown(void);

#endif
