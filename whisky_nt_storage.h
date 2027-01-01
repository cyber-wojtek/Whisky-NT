/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_STORAGE_H
#define WHISKY_NT_STORAGE_H

#include <linux/types.h>

/* Trusted kernel manager interface, never an NT driver import or user
 * ioctl. Call at passive level. Keep the supplied object live until the
 * call returns. Pair successful starts with stop using the returned ID.
 * A process exit also retires its account. Parent zero selects a root. */
int whisky_nt_disk_account_start(void *process_body, u64 parent, u64 *id);
int whisky_nt_disk_account_stop(u64 id);
struct whisky_nt_disk_usage {
    u64 outstanding, queue_time, service_time, bytes, units;
};
int whisky_nt_disk_account_query(u64 id, struct whisky_nt_disk_usage *reads,
                                struct whisky_nt_disk_usage *writes);

/* Only the paging manager may publish, after accepting the opened file
 * as backing store. Withdraw before releasing its final open handle.
 * The registration holds an additional object reference until withdrawal. */
int whisky_nt_paging_file_register(void *file_body, u64 *registration);
int whisky_nt_paging_file_unregister(u64 registration);
#endif
