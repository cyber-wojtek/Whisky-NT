/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

uintptr_t __security_cookie = UINT64_C(0x00002b992ddfa232);
typedef unsigned long (*provider_callback)(unsigned long, unsigned long,
    unsigned long, unsigned long, unsigned long, unsigned long);
