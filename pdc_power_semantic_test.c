#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
#define INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define ACCESS_VIOLATION ((NTSTATUS)0xc0000005)
#define NOT_IMPLEMENTED ((NTSTATUS)0xc0000002)
#define INSUFFICIENT_RESOURCES ((NTSTATUS)0xc000009a)
#define CALLBACK_STATUS ((NTSTATUS)0xc0000123)

__declspec(dllimport) NTSTATUS ZwPowerInformation(
    uint32_t level, const void *input, uint32_t input_length,
    void *output, uint32_t output_length);

struct pdc_request {
    uint32_t operation;
    uint32_t reserved;
    uintptr_t callbacks[22];
};

struct ppm_profile_descriptor {
    const uint8_t *guid;
    const uint16_t *name;
    uint8_t priority;
    uint8_t reserved[7];
    void *profile;
};

struct ppm_profile {
    const uint16_t *name;
    uint8_t id;
    uint8_t reserved09[3];
    uint8_t guid[16];
    uint32_t flags;
    uint8_t priority;
    uint8_t reserved21[7];
    uint8_t settings[2][0xab0];
    uint64_t start_time;
    uint64_t count;
    uint64_t max_duration;
    uint64_t min_duration;
    uint64_t total_duration;
};

_Static_assert(sizeof(struct pdc_request) == 0xb8, "PDC input vector ABI");
_Static_assert(sizeof(struct ppm_profile_descriptor) == 0x20,
               "PDC PPM descriptor ABI");
_Static_assert(offsetof(struct ppm_profile, guid) == 0x0c,
               "POP_PPM_PROFILE.Guid");
_Static_assert(offsetof(struct ppm_profile, settings) == 0x28,
               "POP_PPM_PROFILE.Settings");
_Static_assert(offsetof(struct ppm_profile, start_time) == 0x1588,
               "POP_PPM_PROFILE.StartTime");
_Static_assert(sizeof(struct ppm_profile) == 0x15b0,
               "POP_PPM_PROFILE size");

typedef NTSTATUS (*pdc_register_profiles_fn)(
    uint8_t profile_count, struct ppm_profile_descriptor *profiles);

static uintptr_t output[20];
static uint32_t calls;
static uint32_t replace_in_callback;

/* Keep the fixture's Guard CF load-config valid. The Windows image loader
 * initializes this per-image cookie before DriverEntry. */
uintptr_t __security_cookie = UINT64_C(0x00002b992ddfa232);

void *memset(void *destination, int value, size_t size)
{
    unsigned char *bytes = destination;
    for (size_t index = 0; index < size; ++index)
        bytes[index] = (unsigned char)value;
    return destination;
}

static NTSTATUS query_callback(void *first, void *second)
{
    ++calls;
    if ((uintptr_t)first != UINT64_C(0x1122334455667788) ||
        (uintptr_t)second != UINT64_C(0x8877665544332211))
        return INVALID_PARAMETER;
    if (replace_in_callback) {
        struct pdc_request replacement = {0};
        uintptr_t replacement_output[20];
        NTSTATUS status = ZwPowerInformation(
            0x43, &replacement, sizeof(replacement),
            replacement_output, sizeof(replacement_output));
        if (status)
            return status;
    }
    return CALLBACK_STATUS;
}

static void DriverUnload(void *driver)
{
    (void)driver;
}
static void (*volatile unload_target)(void *) = DriverUnload;
static NTSTATUS (*volatile callback_target)(void *, void *) = query_callback;

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    struct pdc_request request = {0};
    struct pdc_request invocation = { .operation = 1 };
    NTSTATUS status;
    (void)registry_path;

    *(void **)((unsigned char *)driver + 0x68) = unload_target;
    for (uint32_t index = 0; index < 20; ++index)
        output[index] = UINT64_C(0xabababababababab);

    if (ZwPowerInformation(0x43, NULL, sizeof(request), output, sizeof(output)) !=
            INVALID_PARAMETER ||
        ZwPowerInformation(0x43, &request, sizeof(request) - 1,
                           output, sizeof(output)) != INVALID_PARAMETER ||
        ZwPowerInformation(0x43, &request, sizeof(request),
                           output, sizeof(output) - 8) != INVALID_PARAMETER ||
        ZwPowerInformation(0x43, &request, sizeof(request), NULL, 0) !=
            INVALID_PARAMETER)
        return (NTSTATUS)0xc0024001;
    for (uint32_t index = 0; index < 20; ++index)
        if (output[index] != UINT64_C(0xabababababababab))
            return (NTSTATUS)0xc0024002;

    if (ZwPowerInformation(0x43, &invocation, sizeof(invocation), NULL, 0) !=
            NOT_IMPLEMENTED)
        return (NTSTATUS)0xc0024003;
    request.reserved = 0x12345678;
    for (uint32_t index = 0; index < 22; ++index)
        request.callbacks[index] = (uintptr_t)callback_target;
    status = ZwPowerInformation(0x43, &request, sizeof(request),
                                output, sizeof(output));
    if (status)
        return (NTSTATUS)0xc0024004;
    for (uint32_t index = 0; index < 20; ++index) {
        if (!output[index] || output[index] == UINT64_C(0xabababababababab))
            return (NTSTATUS)0xc0024005;
        for (uint32_t previous = 0; previous < index; ++previous)
            if (output[index] == output[previous])
                return (NTSTATUS)0xc0024006;
    }
    if (((NTSTATUS (*)(void))output[12])())
        return (NTSTATUS)0xc0024007;

    {
        static uint8_t first_guid[16] = {
            0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        };
        static uint8_t second_guid[16] = {
            0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        };
        static uint16_t first_name[] = {
            'P', 'P', 'M', ' ', 'F', 'i', 'r', 's', 't', 0,
        };
        static uint16_t second_name[] = {
            'P', 'P', 'M', ' ', 'S', 'e', 'c', 'o', 'n', 'd', 0,
        };
        struct ppm_profile_descriptor descriptors[2] = {
            { first_guid, first_name, 7, {0},
              (void *)UINT64_C(0xabababababababab) },
            { second_guid, second_name, 9, {0},
              (void *)UINT64_C(0xabababababababab) },
        };
        struct ppm_profile *first;
        struct ppm_profile *second;
        struct ppm_profile_descriptor invalid_name = {
            first_guid, NULL, 7, {0},
            (void *)UINT64_C(0xabababababababab),
        };
        pdc_register_profiles_fn register_profiles =
            (pdc_register_profiles_fn)output[13];

        if (register_profiles(32, descriptors) != INVALID_PARAMETER ||
            register_profiles(1, &invalid_name) != INVALID_PARAMETER ||
            invalid_name.profile != (void *)UINT64_C(0xabababababababab) ||
            register_profiles(0, NULL) != 0)
            return (NTSTATUS)0xc0024020;

        if (register_profiles(2, descriptors))
            return (NTSTATUS)0xc0024021;
        first = descriptors[0].profile;
        second = descriptors[1].profile;
        if (!first || !second || first == second ||
            first->id != 1 || second->id != 2 ||
            first->priority != 7 || second->priority != 9 ||
            first->flags || second->flags ||
            first->min_duration != UINT64_MAX ||
            second->min_duration != UINT64_MAX)
            return (NTSTATUS)0xc0024022;
        for (uint32_t index = 0; index != sizeof(first_guid); ++index)
            if (first->guid[index] != first_guid[index] ||
                second->guid[index] != second_guid[index])
                return (NTSTATUS)0xc0024023;
        for (uint32_t index = 0; index != sizeof(first->settings); ++index)
            if (((const uint8_t *)first->settings)[index] ||
                ((const uint8_t *)second->settings)[index])
                return (NTSTATUS)0xc0024024;
        first_name[0] = 'X';
        second_name[0] = 'Y';
        if (first->name == first_name || second->name == second_name ||
            first->name[0] != 'P' || second->name[0] != 'P')
            return (NTSTATUS)0xc0024025;
    }

    invocation.callbacks[0] = UINT64_C(0x8877665544332211);
    invocation.callbacks[1] = UINT64_C(0x1122334455667788);
    uintptr_t unchanged[20];
    for (uint32_t index = 0; index < 20; ++index)
        unchanged[index] = output[index];
    if (ZwPowerInformation(0x43, &invocation, sizeof(invocation),
                           output, sizeof(output)) != CALLBACK_STATUS || calls != 1)
        return (NTSTATUS)0xc0024008;
    for (uint32_t index = 0; index < 20; ++index)
        if (output[index] != unchanged[index])
            return (NTSTATUS)0xc0024009;
    if (ZwPowerInformation(0x43, &invocation, sizeof(invocation), NULL, 37) !=
            CALLBACK_STATUS || calls != 2)
        return (NTSTATUS)0xc002400a;
    if (ZwPowerInformation(0x43, &invocation, sizeof(invocation), output, 0) !=
            CALLBACK_STATUS || calls != 3)
        return (NTSTATUS)0xc002400b;

    replace_in_callback = 1;
    if (ZwPowerInformation(0x43, &invocation, sizeof(invocation), NULL, 0) !=
            CALLBACK_STATUS || calls != 4)
        return (NTSTATUS)0xc002400c;
    if (ZwPowerInformation(0x43, &invocation, sizeof(invocation), NULL, 0) !=
            NOT_IMPLEMENTED || calls != 4)
        return (NTSTATUS)0xc002400d;
    replace_in_callback = 0;

    request.operation = 2;
    if (ZwPowerInformation(0x43, &request, sizeof(request),
                           output, sizeof(output)) != INVALID_PARAMETER)
        return (NTSTATUS)0xc0024010;
    request.operation = 0;
    /* Invalid callback values are stored by registration. They are never
     * dispatched by this fixture. Guard validation still applies on use. */
    request.callbacks[4] = 1;
    if (ZwPowerInformation(0x43, &request, sizeof(request),
                           output, sizeof(output)))
        return (NTSTATUS)0xc0024011;
    request.callbacks[4] = (uintptr_t)callback_target;
    if (ZwPowerInformation(0x43, &request, sizeof(request),
                           output, sizeof(output)))
        return (NTSTATUS)0xc0024012;
    return 0;
}
