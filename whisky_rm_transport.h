/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_RM_TRANSPORT_H
#define WHISKY_RM_TRANSPORT_H

/* Internal Executive handoff. There is no user or PE grant registration.
 * The independently trusted issuer retains its evidence and these objects
 * through disconnect. No verifier is installed by default. A nonzero
 * generation covers this exact launch, process, silo and pair of ports.
 * The verifier cannot enter RM or ALPC. Revoke through disconnect before
 * dropping the issuer's references. NULL silo is the host. */
struct whisky_nt_object;
struct whisky_rm_launch {
    struct whisky_nt_object *process;
    /* The trusted issuer pins the intended Executive service as well. */
    struct whisky_nt_object *service;
    struct whisky_nt_object *silo;
    u64 (*verify)(const struct whisky_rm_launch *launch,
                  const struct whisky_nt_object *command,
                  const struct whisky_nt_object *reverse);
};

struct whisky_rm_view {
    struct file *file;
    struct whisky_user_mapping *retirement;
    struct page **pages;
    unsigned int count;
    unsigned long base, capacity;
};

struct whisky_rm_transport {
    struct mm_struct *mm;
    struct whisky_rm_view view, allocation;
    struct whisky_nt_rm_binding binding;
    struct whisky_nt_rm_refs refs;
    struct whisky_nt_audit_endpoint recipient;
    const struct whisky_rm_launch *launch;
    struct whisky_nt_object *command, *reverse;
    struct whisky_nt_object *command_peer, *reverse_peer;
    struct whisky_nt_object *server;
    struct whisky_alpc_transfer *pending;
    bool cancelled;
};

/* Storage must be zero-initialized and owned by a single issuer. Reuse
 * only after synchronous disconnect. Arguments are pinned client ends. */
int whisky_rm_handoff(struct whisky_rm_transport *channel,
                      const struct whisky_rm_launch *launch,
                      struct whisky_nt_object *command,
                      struct whisky_nt_object *reverse,
                      struct whisky_nt_rm_session *session);


/* The trace dispatcher must authorize the exact referenced provider and
 * logger independently of LSA. The observer is supplied by that dispatcher.
 * The caller retains the target until unregister has drained delivery. */
struct whisky_security_launch {
    struct whisky_nt_object *provider;
    struct whisky_nt_object *logger;
    bool (*verify)(const struct whisky_security_launch *launch,
                   const struct whisky_nt_audit_endpoint *target);
};
s32 whisky_security_publish(const struct whisky_security_launch *launch,
                            const struct whisky_nt_audit_endpoint *target,
                            u64 *registration);
#endif
