// SPDX-License-Identifier: GPL-2.0
/* Build the actual getter as a shared object, then unload and reload it.
 * This tests data-segment lifetime in userspace, not kernel module loading. */
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <pthread.h>

typedef uint32_t u32;
typedef uint8_t u8;
#define WHISKY_NT_MS_ABI __attribute__((ms_abi))
#include "whisky_nt_configuration.h"

#ifdef WHISKY_TEST_PROVIDER
__attribute__((visibility("default"))) void *WHISKY_NT_MS_ABI configuration_get(void)
{
    return whisky_nt_IoGetConfigurationInformation();
}
#else
typedef void *(WHISKY_NT_MS_ABI *get_fn)(void);
static get_fn get_config;
static void *observer(void *expected)
{
    uint32_t *fields = get_config();
    assert(fields == expected && fields[0] == 1 && fields[8] == 40);
    --fields[0];
    return NULL;
}

int main(int argc, char **argv)
{
    static const unsigned char initial[40] = { [32] = 40 };
    assert(argc == 2);
    assert(!memcmp(whisky_nt_IoGetConfigurationInformation(), initial, sizeof(initial)));
    for (unsigned boot = 0; boot < 16; ++boot) {
        void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        assert(module);
        get_config = (get_fn)dlsym(module,"configuration_get");
        assert(get_config);
        struct whisky_nt_configuration_information *info = get_config();
        assert(info && !memcmp(info, initial, sizeof(initial)));
        assert(info == get_config() && (uintptr_t)info % 8 == 0);
        uint32_t assigned = info->disk_count++;
        assert(assigned == 0);
        pthread_t thread;
        assert(!pthread_create(&thread,NULL,observer,info));
        assert(!pthread_join(thread,NULL));
        assert(!info->disk_count);
        info->disk_count = 19;
        info->floppy_count = 2;
        info->cdrom_count = 3;
        info->tape_count = 4;
        info->scsi_port_count = 5;
        info->serial_count = 6;
        info->parallel_count = 7;
        info->at_disk_primary_address_claimed = 1;
        info->at_disk_secondary_address_claimed = 1;
        info->medium_changer_count = 11;
        uint32_t expected[10] = {19,2,3,4,5,6,7,0x101,40,11};
        assert(!memcmp(get_config(),expected,sizeof(expected)));
        assert(!dlclose(module));
        get_config = NULL;
    }
    puts("configuration PASS 16 userspace provider loads, cross-thread identity, mutable fields and reset");
    return 0;
}
#endif
