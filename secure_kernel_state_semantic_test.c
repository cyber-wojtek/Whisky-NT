/* SPDX-License-Identifier: GPL-2.0 */
__declspec(dllimport) long SkIsSecureKernel(void);

typedef struct _UNICODE_STRING {
    unsigned short Length;
    unsigned short MaximumLength;
    unsigned short *Buffer;
} UNICODE_STRING;

typedef struct _DRIVER_OBJECT DRIVER_OBJECT;
typedef void (*DRIVER_UNLOAD)(DRIVER_OBJECT *driver_object);

struct _DRIVER_OBJECT {
    short Type;
    short Size;
    void *DeviceObject;
    unsigned long Flags;
    void *DriverStart;
    unsigned long DriverSize;
    void *DriverSection;
    void *DriverExtension;
    UNICODE_STRING DriverName;
    UNICODE_STRING *HardwareDatabase;
    void *FastIoDispatch;
    void *DriverInit;
    void *DriverStartIo;
    DRIVER_UNLOAD DriverUnload;
    void *MajorFunction[28];
};

_Static_assert(__builtin_offsetof(DRIVER_OBJECT, DriverUnload) == 0x68,
               "DRIVER_OBJECT.DriverUnload offset");
_Static_assert(sizeof(DRIVER_OBJECT) == 0x150, "DRIVER_OBJECT size");

static void *volatile image_anchor = (void *)&image_anchor;

static void DriverUnload(DRIVER_OBJECT *driver_object)
{
    (void)driver_object;
}

long DriverEntry(void *driver_object, void *registry_path)
{
    (void)registry_path;

    if (!driver_object)
        return (long)0xc0010102UL;
    if (image_anchor != (void *)&image_anchor)
        return (long)0xc0010100UL;
    if (SkIsSecureKernel() != (long)0xc0000002UL)
        return (long)0xc0010101UL;
    ((DRIVER_OBJECT *)driver_object)->DriverUnload = DriverUnload;
    return 0;
}
