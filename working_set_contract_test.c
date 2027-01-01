/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "whisky_nt_working_set.h"

typedef u32 (__attribute__((ms_abi)) *target_fn)(void *, u64 *, u64 *, u32, u32);
static target_fn target;
static u64 comparisons, results[3];
static u64 random_state = 0x9418fc731cea4ULL;

static u64 next_random(void)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return random_state;
}

static void compare(u32 state, u32 flags, u32 mode, int present, u64 locked,
                    u64 minimum, u64 maximum)
{
    struct whisky_nt_mmwsl_instance_layout list = { .locked_entries = locked };
    struct whisky_nt_mmsupport_instance_layout support = {
        .working_set_list = present ? &list : NULL, .flags = state,
    }, saved = support;
    unsigned char raw[0xc0], raw_list[0x28], raw_saved[0xc0];
    void *raw_pointer = present ? raw_list : NULL;
    u64 low = minimum, high = maximum, want_low = minimum, want_high = maximum;
    u32 status, expected;

    memset(raw, 0xa5, sizeof(raw));
    memset(raw_list, 0x5a, sizeof(raw_list));
    memcpy(raw + 0x10, &raw_pointer, 8);
    memcpy(raw + 0xb8, &state, 4);
    memcpy(raw_list + 0x20, &locked, 8);
    memcpy(raw_saved, raw, sizeof(raw));
    expected = target(raw, &want_low, &want_high, flags, mode);
    status = whisky_nt_working_set_normalize(&support, &low, &high, flags, mode);
    ++comparisons;
    if (status != expected || low != want_low || high != want_high ||
        memcmp(&support, &saved, sizeof(saved)) ||
        memcmp(raw, raw_saved, sizeof(raw)) || list.locked_entries != locked ||
        memcmp(raw_list + 0x20, &locked, 8)) {
        fprintf(stderr, "mismatch case=%" PRIu64 " state=%x flags=%x mode=%x present=%d locked=%" PRIx64
                " input=%" PRIx64 ",%" PRIx64 " actual=%x/%" PRIx64 ",%" PRIx64
                " target=%x/%" PRIx64 ",%" PRIx64 "\n",
                comparisons, state, flags, mode, present, locked, minimum, maximum,
                status, low, high, expected, want_low, want_high);
        exit(1);
    }
    switch (status) {
    case 0: ++results[0]; break;
    case 0x40000002U: ++results[1]; break;
    case 0xc000004cU: ++results[2]; break;
    default: abort();
    }
}

static void golden(void)
{
    static const struct {
        u32 state, flags, mode;
        int present;
        u64 locked, low, high;
        u32 status;
        u64 out_low, out_high;
    } cases[] = {
        {0,0,0,0,0,20,27,0,20,27},
        {0,0,0,0,0,20,26,0xc000004c,20,26},
        {0,0,1,0,0,0,0,0x40000002,20,27},
        {0,0,0,0,0,0,26,0xc000004c,0,26},
        {0,0,0,1,0,0,20,0x40000002,20,20},
        {0,0,0,1,0,100,99,0xc000004c,100,99},
        {0,0,1,1,0,100,99,0x40000002,100,100},
        {0x80,0,0,1,0,100,106,0xc000004c,100,106},
        {0x80,8,0,1,0,100,106,0,100,106},
        {0x40,2,0,1,0,100,106,0,100,106},
        {0,1,0,1,0,100,106,0xc000004c,100,106},
        {0,4,1,1,0,100,106,0x40000002,100,107},
        {2,4,0,1,0,100,4095,0xc000004c,100,4095},
        {2,4,1,1,0,100,4095,0x40000002,100,4096},
        {2,0,0,1,0,100,4095,0,100,4095},
        {0,0,0,1,0,20,~0ULL,0x40000002,20,0x7fffffff0ULL},
        {0,0,0,1,0,~0ULL,~0ULL,0x40000002,0x7fffffff0ULL,0x7fffffff0ULL},
        {0x40,0,0,1,0,~0ULL,~0ULL,0xc000004c,~0ULL,~0ULL},
        {0x40,0,1,1,0,~0ULL,~0ULL,0x40000002,0x7fffffff0ULL,0x7fffffff7ULL},
        {0,0,1,1,~0ULL-6,20,20,0x40000002,20,0},
        {0,0,0,1,~0ULL,20,20,0,20,20},
        {0xc0,10,0,1,0,100,100,0,100,100},
        {0xc0,15,0,1,0,100,100,0xc000004c,100,100},
        {0,0,2,1,0,100,99,0xc000004c,100,99},
        {0,0,3,1,0,100,99,0x40000002,100,100},
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        struct whisky_nt_mmwsl_instance_layout list = { .locked_entries = cases[i].locked };
        struct whisky_nt_mmsupport_instance_layout support = {
            .working_set_list = cases[i].present ? &list : NULL, .flags = cases[i].state,
        };
        u64 low = cases[i].low, high = cases[i].high;
        u32 status = whisky_nt_working_set_normalize(&support, &low, &high,
                                                    cases[i].flags, cases[i].mode);
        if (status != cases[i].status || low != cases[i].out_low || high != cases[i].out_high) {
            fprintf(stderr, "golden case=%u status=%x low=%" PRIx64 " high=%" PRIx64 "\n", i,status,low,high);
            exit(1);
        }
        if (target)
            compare(cases[i].state, cases[i].flags, cases[i].mode, cases[i].present,
                    cases[i].locked, cases[i].low, cases[i].high);
    }
    printf("golden=%zu passed\n", sizeof(cases)/sizeof(cases[0]));
}

int main(int argc, char **argv)
{
    static const u64 edges[] = {
        0,1,6,7,13,14,19,20,21,25,26,27,28,63,64,65,100,106,107,108,
        4094,4095,4096,4097,0x7ffffffe9ULL,0x7ffffffeaULL,0x7ffffffefULL,
        0x7fffffff0ULL,0x7fffffff1ULL,0x7ffffffffULL,~0ULL-7,~0ULL-6,~0ULL,
    };
    void *image = MAP_FAILED;
    struct stat st = {0};
    if (argc > 2)
        return 2;
    if (argc == 2) {
        int fd = open(argv[1], O_RDONLY);
        if (fd < 0 || fstat(fd, &st) || st.st_size < 0x473cd7) {
            perror("open mapped image");
            return 2;
        }
        image = mmap(NULL, st.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
        close(fd);
        if (image == MAP_FAILED) {
            perror("map target code");
            return 2;
        }
        target = (target_fn)((unsigned char *)image + 0x31cea4);
    }
    golden();
    if (!target)
        return 0;
    /* Every state byte, every flag byte, both mode bits, missing/present
     * list, plus unrelated high flag/state bits. */
    for (u32 state = 0; state < 256; ++state)
        for (u32 flags = 0; flags < 256; ++flags)
            for (u32 mode = 0; mode < 4; ++mode)
                for (unsigned k = 0; k < 8; ++k)
                    compare(state | 0xa5000000U, flags | 0x5a000000U, mode, k & 1,
                            k & 4 ? 100 : 0, k & 2 ? 100 : 0, k & 2 ? 106 : 26);
    /* Full boundary cross product, including wrap in LockedEntries+6/+7. */
    for (unsigned i = 0; i < sizeof(edges)/sizeof(edges[0]); ++i)
        for (unsigned j = 0; j < sizeof(edges)/sizeof(edges[0]); ++j)
            for (unsigned k = 0; k < sizeof(edges)/sizeof(edges[0]); ++k)
                for (unsigned f = 0; f < 16; ++f)
                    for (unsigned mode = 0; mode < 2; ++mode)
                        compare(f & 1 ? 0xc2 : 0, f, mode, 1, edges[k], edges[i], edges[j]);
    for (unsigned i = 0; i < 1000000; ++i) {
        u64 a = next_random(), b = next_random(), c = next_random(), d = next_random();
        compare(a >> 32, a, b >> 32, b & 1, c & 1 ? c : c & 0x1fff,
                d & 1 ? d : d & 0x1fff, b & 2 ? b : b & 0x1fff);
    }
    printf("exact-code comparisons=%" PRIu64 " success=%" PRIu64 " adjusted=%" PRIu64
           " error=%" PRIu64 " passed\n", comparisons, results[0], results[1], results[2]);
    munmap(image, st.st_size);
    return 0;
}
