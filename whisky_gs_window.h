/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_GS_WINDOW_H
#define WHISKY_GS_WINDOW_H

#include <linux/types.h>

int whisky_gs_window_init(size_t size);
void whisky_gs_window_destroy(void);
bool whisky_gs_window_available(void);
void *whisky_gs_window_for_cpu(unsigned int cpu);
void *whisky_gs_window_current(void);

#endif
