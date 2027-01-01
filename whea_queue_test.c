// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/uaccess.h>
#include "whea_queue_cases.h"

static struct whisky_whea_early pending;

static int __init whea_test_init(void)
{
    int result = whisky_whea_test_routes(&pending);

    if (result)
        return result;
    pr_info("WHEA queue PASS 32 deferred records, two FIFO drains, all flag combinations, malformed length and missing destination\n");
    return 0;
}
static void __exit whea_test_exit(void) {}
module_init(whea_test_init);
module_exit(whea_test_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Whisky WHEA deferred event queue and routing tests");
