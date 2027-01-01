// SPDX-License-Identifier: GPL-2.0
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
static unsigned live, calls, fail_at, emitted, reads;
static void *whisky_etw_alloc(size_t n)
{
    if (++calls == fail_at)
        return NULL;
    void *p = malloc(n);
    assert(p);
    ++live;
    return p;
}
static void whisky_etw_free(void *p)
{
    if (p)
        --live;
    free(p);
}
static int whisky_etw_read(void *p, const void *src, size_t n)
{
    ++reads;
    if (!src)
        return -1;
    memcpy(p, src, n);
    return 0;
}
struct whisky_etw_record;
static u64 sequence;
static u64 whisky_etw_next_sequence(void) { return ++sequence; }
static void whisky_etw_fragment(u64, const struct whisky_etw_record *, u32, u32);
#include "whisky_etw_capture.h"
static u8 provider[16] = {1}, descriptor[16] = {2}, activity[16] = {3}, related[16] = {4};
static u8 expected[65536];
static u32 size, flags, descriptors;
static unsigned fragments, received;
static u8 assembled[65536];
static void whisky_etw_fragment(u64 seq, const struct whisky_etw_record *e,
                                u32 offset, u32 length)
{
    const u8 zero[16] = {0};
    assert(e->length == size && e->count == descriptors && e->supplied == flags);
    assert(!memcmp(e->provider, provider, 16) && !memcmp(e->descriptor, descriptor, 16));
    assert(!memcmp(e->activity, flags & 1 ? activity : zero, 16));
    assert(!memcmp(e->related, flags & 2 ? related : zero, 16));
    assert(seq == emitted + 1 && offset == received && offset <= size);
    assert(length == (size - offset > 1024 ? 1024 : size - offset));
    memcpy(assembled + offset, e->bytes + offset, length);
    received += length;
    ++fragments;
    if (received == size) {
        assert(!memcmp(assembled, expected, size));
        received = 0;
        ++emitted;
    }
}
int main(void)
{
    struct whisky_etw_data d[128] = {0};
    for (flags = 0; flags < 4; ++flags) {
        for (descriptors = 0; descriptors <= 128; ++descriptors) {
            size = 0;
            for (unsigned j = 0; j < descriptors; ++j) {
                expected[size] = (u8)j;
                d[j].size = j % 3 ? 1 : 0;
                d[j].address = d[j].size ? (uintptr_t)&expected[size++] : 0;
            }
            assert(!whisky_etw_capture(provider, descriptor, flags & 1 ? activity : NULL,
                                       flags & 2 ? related : NULL, descriptors, d));
            assert(!live);
        }
    }
    flags = 0;
    descriptors = 1;
    size = 65535;
    d[0] = (struct whisky_etw_data){(uintptr_t)expected, size, 0};
    assert(!whisky_etw_capture(provider, descriptor, NULL, NULL, 1, d));
    reads = 0;
    assert(whisky_etw_capture(provider, descriptor, NULL, NULL, 129, NULL) == 0xc000000dU);
    assert(!reads);
    assert(whisky_etw_capture(provider, descriptor, NULL, NULL, 2, d) == 0xc0000095U);
    assert(whisky_etw_capture(provider, descriptor, NULL, NULL, 1, NULL) == 0xc0000005U);
    d[0].address = 0;
    assert(whisky_etw_capture(provider, descriptor, NULL, NULL, 1, d) == 0xc0000005U);
    for (fail_at = 1; fail_at <= 2; ++fail_at) {
        calls = 0;
        assert(whisky_etw_capture(provider, descriptor, NULL, NULL, 1, d) == 0xc000009aU);
        assert(!live);
    }
    assert(sequence == 517 && emitted == 517 && !live);
    fail_at = 0;
    for (unsigned i = 0; i < sizeof(expected); ++i)
        expected[i] = (u8)(i * 37 + i / 1024);
    descriptors = 2;
    for (unsigned boundary = 1024; boundary < 65536; boundary += 1024) {
        for (size = boundary - 1; size <= boundary + 1; ++size) {
            unsigned before = fragments;
            d[0] = (struct whisky_etw_data){(uintptr_t)expected, 511, 0};
            d[1] = (struct whisky_etw_data){(uintptr_t)(expected + 511), size - 511, 0};
            assert(!whisky_etw_capture(provider, descriptor, NULL, NULL, 2, d));
            assert(fragments - before == (size + 1023) / 1024 && !live);
        }
    }
    d[1].address = 0;
    assert(whisky_etw_capture(provider, descriptor, NULL, NULL, 2, d) == 0xc0000005U);
    assert(sequence == 706 && emitted == 706 && !received && !live);
    printf("706 records, %u fragments, 7 rejected inputs, no live allocations\n", fragments);
}
