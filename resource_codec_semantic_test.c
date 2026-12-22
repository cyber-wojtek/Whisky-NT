// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
__declspec(dllimport) NTSTATUS RtlCmEncodeMemIoResource(void *, uint8_t, uint64_t, uint64_t);
__declspec(dllimport) NTSTATUS RtlIoEncodeMemIoResource(void *, uint8_t, uint64_t, uint64_t, uint64_t, uint64_t);
__declspec(dllimport) uint64_t RtlCmDecodeMemIoResource(const void *, uint64_t *);
__declspec(dllimport) uint64_t RtlIoDecodeMemIoResource(const void *, uint64_t *, uint64_t *, uint64_t *);
__declspec(dllimport) void *memset(void *, int, size_t);

static void unload(void *driver) { (void)driver; }
static void (*volatile relocation_anchor)(void *) = unload;
static uint64_t read_integer(const uint8_t *bytes, unsigned count)
{
    uint64_t value = 0;
    for (unsigned index = 0; index < count; ++index)
        value |= (uint64_t)bytes[index] << (index * 8);
    return value;
}
static int filled(const uint8_t *bytes, unsigned count, uint8_t value)
{
    for (unsigned index = 0; index < count; ++index)
        if (bytes[index] != value)
            return 0;
    return 1;
}
NTSTATUS DriverEntry(void *driver, void *registry)
{
    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020700;
    static const struct {
        uint64_t length;
        uint32_t encoded;
        uint16_t large_flag;
    } cases[] = {
        {0, 0, 0}, {1, 1, 0}, {UINT32_MAX, UINT32_MAX, 0},
        {UINT64_C(0x100000000), 0x1000000, 0x200},
        {UINT64_C(0xffffffff00), UINT32_MAX, 0x200},
        {UINT64_C(0x10000000000), 0x1000000, 0x400},
        {UINT64_C(0xffffffff0000), UINT32_MAX, 0x400},
        {UINT64_C(0x1000000000000), 0x10000, 0x800},
        {UINT64_C(0xffffffff00000000), UINT32_MAX, 0x800},
    };
    _Alignas(8) uint8_t cm[20], io[32], bytes[258];
    const uint64_t address = UINT64_C(0x1234567887654321);
    /* Exercise all resource type bytes and flag combinations independently
     * of the encoders, including reserved types and conflicting large flags. */
    for (unsigned type = 0; type <= UINT8_MAX; ++type) {
        for (unsigned flags = 0; flags < 8; ++flags) {
            uint64_t alignment, minimum, maximum;
            unsigned shift = flags & 1 ? 8 : flags & 2 ? 16 : flags & 4 ? 32 : 0;
            uint64_t expected_length = UINT32_MAX;
            uint64_t expected_alignment = 0x87654321;
            memset(io, 0, sizeof(io));
            io[1] = (uint8_t)type;
            *(uint16_t *)(io + 4) = (uint16_t)(flags << 9);
            *(uint32_t *)(io + 8) = UINT32_MAX;
            *(uint32_t *)(io + 12) = 0x87654321;
            *(uint64_t *)(io + 16) = address;
            *(uint64_t *)(io + 24) = UINT64_MAX;
            if (type != 1 && type != 3) {
                expected_length = flags ? expected_length << shift : 0;
                expected_alignment = flags ? expected_alignment << shift : 0;
            }
            for (unsigned outputs = 0; outputs < 8; ++outputs) {
                alignment = minimum = maximum = 0x55;
                if (RtlIoDecodeMemIoResource(io, outputs & 1 ? &alignment : 0,
                        outputs & 2 ? &minimum : 0, outputs & 4 ? &maximum : 0) !=
                        expected_length ||
                    alignment != (outputs & 1 ? expected_alignment : 0x55) ||
                    minimum != (outputs & 2 ? address : 0x55) ||
                    maximum != (outputs & 4 ? UINT64_MAX : 0x55))
                    return (NTSTATUS)0xc0020740;
            }
        }
    }
    /* Output stores precede subsequent descriptor reads in the target. */
    io[1] = 3;
    *(uint64_t *)(io + 16) = address;
    if (RtlIoDecodeMemIoResource(io, (uint64_t *)(io + 16),
                                (uint64_t *)(io + 24), (uint64_t *)(io + 16)) !=
            UINT32_MAX || read_integer(io + 16, 8) != 0x87654321 ||
            read_integer(io + 24, 8) != 0x87654321)
        return (NTSTATUS)0xc0020741;
    for (unsigned index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        uint64_t decoded_start = 0;
        memset(cm, 0xa5, sizeof(cm));
        *(uint16_t *)(cm + 2) = 0xffff;
        if (RtlCmEncodeMemIoResource(cm, 3, cases[index].length, address) ||
            cm[0] != (cases[index].large_flag ? 7 : 3) || cm[1] != 0xa5 ||
            read_integer(cm + 2, 2) != (0xf1ffU | cases[index].large_flag) ||
            read_integer(cm + 4, 8) != address ||
            read_integer(cm + 12, 4) != cases[index].encoded ||
            !filled(cm + 16, 4, 0xa5) ||
            RtlCmDecodeMemIoResource(cm, &decoded_start) != cases[index].length ||
            decoded_start != address ||
            RtlCmDecodeMemIoResource(cm, 0) != cases[index].length)
            return (NTSTATUS)(0xc0020710 + index);
        memset(io, 0xa5, sizeof(io));
        *(uint16_t *)(io + 4) = 0xffff;
        if (RtlIoEncodeMemIoResource(io, 7, cases[index].length, 1, 0x1234, 0x9876) ||
            io[1] != (cases[index].large_flag ? 7 : 3) || io[0] != 0xa5 ||
            read_integer(io + 4, 2) != (0xf1ffU | cases[index].large_flag) ||
            read_integer(io + 8, 4) != cases[index].encoded ||
            read_integer(io + 12, 4) != 1 ||
            read_integer(io + 16, 8) != 0x1234 ||
            read_integer(io + 24, 8) != 0x9876)
            return (NTSTATUS)(0xc0020720 + index);
    }
    memset(cm, 0xa5, sizeof(cm));
    if (RtlCmEncodeMemIoResource(cm, 2, 1, address) != (NTSTATUS)0xc000000d ||
        !filled(cm, sizeof(cm), 0xa5) ||
        RtlCmEncodeMemIoResource(cm, 1, UINT64_C(0x100000000), address) !=
            (NTSTATUS)0xc000000d || !filled(cm, sizeof(cm), 0xa5))
        return (NTSTATUS)0xc0020730;
    *(uint16_t *)(cm + 2) = 0xffff;
    if (RtlCmEncodeMemIoResource(cm, 3, UINT64_C(0x100000001), address) !=
        (NTSTATUS)0xc0000001 || cm[0] != 0xa5 ||
        read_integer(cm + 2, 2) != 0xf1ff || read_integer(cm + 4, 8) != address ||
        !filled(cm + 12, 8, 0xa5))
        return (NTSTATUS)0xc0020731;
    memset(io, 0xa5, sizeof(io));
    if (RtlIoEncodeMemIoResource(io, 1, 1, UINT64_C(0x100000000), 0, 0) !=
        (NTSTATUS)0xc000000d || !filled(io, sizeof(io), 0xa5))
        return (NTSTATUS)0xc0020732;
    if (RtlIoEncodeMemIoResource(io, 3, UINT64_C(0x100000000), 3, 0, UINT64_MAX) ||
        read_integer(io + 12, 4) != 3)
        return (NTSTATUS)0xc0020733;
    memset(io, 0xa5, sizeof(io));
    *(uint16_t *)(io + 4) = 0xffff;
    if (RtlIoEncodeMemIoResource(io, 3, UINT64_C(0x100000001), 1, 0x1234, 0x9876) !=
        (NTSTATUS)0xc0000001 || io[1] != 0xa5 ||
        read_integer(io + 4, 2) != 0xf1ff || !filled(io + 8, 8, 0xa5) ||
        read_integer(io + 16, 8) != 0x1234 || read_integer(io + 24, 8) != 0x9876)
        return (NTSTATUS)0xc0020734;
    if (memset((void *)(uintptr_t)1, 0, 0) != (void *)(uintptr_t)1)
        return (NTSTATUS)0xc0020735;
    for (unsigned count = 0; count <= 256; ++count) {
        memset(bytes, 0xa5, sizeof(bytes));
        if (memset(bytes + 1, 0x17f, count) != bytes + 1 || bytes[0] != 0xa5 ||
            bytes[count + 1] != 0xa5 || !filled(bytes + 1, count, 0x7f))
            return (NTSTATUS)0xc0020736;
    }
    return 0;
}
