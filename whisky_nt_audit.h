/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_AUDIT_H
#define WHISKY_NT_AUDIT_H

#include <linux/types.h>
#include <linux/sizes.h>
#include <linux/list.h>

#define WHISKY_NT_AUDIT_MAXIMUM SZ_1M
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
/* AdtpWriteToEtw distinguishes packaging errors, rejected oversized
 * descriptors and failure of the final security logger write. */
enum whisky_nt_audit_stage {
    WHISKY_AUDIT_PACKAGING,
    WHISKY_AUDIT_OVERSIZE,
    WHISKY_AUDIT_SECURITY_WRITE,
};

s32 whisky_nt_audit_check_payload(const u32 *sizes, size_t count,
                                   enum whisky_nt_audit_stage *stage);

struct whisky_nt_audit_endpoint {
    /* Delivery returns a signed NTSTATUS. Informational results retire
     * normally. The submit interface separately uses Linux errno. */
    s32 (*deliver)(const struct whisky_nt_audit_parameters *record, void *context,
                   enum whisky_nt_audit_stage *stage);
    void (*audit_failed)(s32 status, void *context);
    /* Called after admission closes and before waiting for a borrowed
     * record. Permanently stop accepting new waits for this attachment,
     * including a deliver callback just selected by the worker. Wake any
     * pending transport wait. Do not free the endpoint or reenter RM. */
    void (*cancel)(void *context);
    bool (*owns_peer)(void *context, const void *port);
    void *context;
};

/* The transport supplies stable object pointers while bind runs. The
 * session acquires its own references before exposing either endpoint.
 * The reference operations may not enter RM or wait for delivery.
 * Silo NULL denotes the host and has no reference to acquire. */
enum whisky_nt_rm_object {
    WHISKY_RM_SILO,
    WHISKY_RM_PROCESS,
    WHISKY_RM_COMMAND_PORT,
    WHISKY_RM_REVERSE_PORT,
    WHISKY_RM_OBJECT_COUNT,
};

/* A trusted Executive verifier must independently check launch provenance
 * and the live transport objects. Return zero on denial or a nonzero grant
 * generation that changes whenever the grant is replaced. This value is
 * never supplied by a wire message. Runs under rm_lock with all objects
 * referenced. The issuer must serialize revocation with RM disconnect. */
struct whisky_nt_rm_refs {
    void (*released)(const struct whisky_nt_rm_refs *refs);
    u64 (*authorize)(const struct whisky_nt_rm_refs *refs,
                     const void *process, const void *silo,
                     const void *command_port, const void *reverse_port);
    bool (*get)(enum whisky_nt_rm_object kind, const void *object);
    void (*put)(enum whisky_nt_rm_object kind, const void *object);
};

/* Caller-owned storage and recipient remain at stable addresses until
 * disconnect or exit rundown completes. */
struct whisky_nt_rm_binding {
    struct list_head link;
    u64 generation;
    u64 grant;
    const struct whisky_nt_rm_refs *refs;
    const void *process;
    const void *silo;
    const void *command_port;
    const void *reverse_port;
    const struct whisky_nt_audit_endpoint *recipient;
};

/* Bind returns a value for this attachment only. Capture it with each
 * queued command or close. Never reconstruct it from mutable binding
 * storage or wire data. Keep the output separate from the binding.
 * Failed binds leave the output unchanged. */
struct whisky_nt_rm_session {
    struct whisky_nt_rm_binding *binding;
    u64 generation;
};

int whisky_nt_rm_bind(struct whisky_nt_rm_binding *binding,
                      struct whisky_nt_rm_session *session,
                      const struct whisky_nt_rm_refs *refs,
                      const void *trusted_process, const void *silo,
                      const void *client_process, const void *client_silo,
                      const void *command_port, const void *reverse_port,
                      const void *reverse_owner, u32 reverse_limit,
                      const struct whisky_nt_audit_endpoint *recipient);
int whisky_nt_rm_command(struct whisky_nt_rm_session session,
                         const void *sender, const void *silo,
                         const void *command_port, const void *message,
                         size_t length);
void whisky_nt_rm_disconnect(struct whisky_nt_rm_session session);
/* Called with a live Executive port reference after dropping the
 * transport and handle-table locks. This is a terminal notification. */
void whisky_nt_rm_port_exit(const void *port);
void whisky_nt_rm_process_exit(const void *process);
void whisky_nt_rm_silo_exit(const void *silo);

/* Host security logger. Executive callers supply live object identities,
 * never request bytes or PIDs. The transport pins the endpoint and context
 * until stop returns. Reference callbacks cannot enter audit control paths.
 * describe reads silo and protection from the referenced process object. */
struct whisky_nt_security_refs {
    bool (*get)(const void *process);
    void (*put)(const void *process);
    bool (*describe)(const void *process, const void **silo, u8 *protection);
};

s32 whisky_nt_security_register(const struct whisky_nt_security_refs *refs,
                                 const void *process, const void *silo, u64 *provider);
s32 whisky_nt_security_start(u64 provider, const void *process, const void *silo,
                              const struct whisky_nt_audit_endpoint *target, u64 *logger);
void whisky_nt_security_stop(u64 logger);
void whisky_nt_security_unregister(u64 provider);

/* Direct attachment is restricted to the RM channel. */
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
struct whisky_nt_audit_failures {
    u32 count;
    s32 last_status;
    u32 last_id;
    u32 suppressed;
    u32 escalations;
    u32 failed_sequence;
    u32 retired_at_failure;
};
void whisky_nt_audit_get_failures(enum whisky_nt_audit_channel channel,
                                  struct whisky_nt_audit_failures *out);
int whisky_nt_audit_withdraw_policy(const struct whisky_nt_audit_endpoint *owner);
/* The registry publishes a coherent snapshot under its value-table mutex.
 * An absent or malformed DWORD disables the response. Invalid queue bounds
 * leave the previous valid pair in place. */
struct whisky_nt_audit_settings {
    u32 minimum;
    u32 maximum;
    bool crash_on_fail;
};
void whisky_nt_audit_configure(u32 crash, u32 maximum, u32 minimum);
void whisky_nt_audit_get_settings(struct whisky_nt_audit_settings *out);
void whisky_nt_audit_shutdown(void);

#endif
