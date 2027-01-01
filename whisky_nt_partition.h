// SPDX-License-Identifier: GPL-2.0
#ifndef WHISKY_NT_PARTITION_H
#define WHISKY_NT_PARTITION_H

/* AMD64 DRIVE_LAYOUT_INFORMATION_EX and PARTITION_INFORMATION_EX.
 * The bytes on disk are decoded separately from the aligned NT records. */
struct whisky_partition {
    u32 style, pad;
    u64 offset, length;
    u32 number;
    u8 rewrite, service, reserved[2];
    union {
        struct {
            u8 type, boot, recognized, pad;
            u32 hidden, signature, zero;
            u64 offset;
        } mbr;
        struct {
            u8 type[16], id[16];
            u64 attributes;
            u8 name[72];
        } gpt;
    };
};

struct whisky_drive_layout {
    u32 style, count;
    union {
        struct { u32 signature, checksum; } mbr;
        struct { u8 id[16]; u64 start, length; u32 maximum; } gpt;
    };
    struct whisky_partition entries[];
};

static_assert(sizeof(struct whisky_partition) == 0x90, "partition size");
static_assert(offsetof(struct whisky_partition, gpt.name) == 0x48, "GPT name");
static_assert(offsetof(struct whisky_partition, mbr.offset) == 0x30, "MBR identity");
static_assert(sizeof(struct whisky_drive_layout) == 0x30, "drive layout");

#define WHISKY_DISK_CORRUPT 0xc0000032U
#define WHISKY_DISK_NO_MEMORY 0xc000009aU
#define WHISKY_DISK_SHORT_IO 0xc0000185U
#define WHISKY_DISK_NOT_READY 0xc00000a3U
#define WHISKY_DISK_LENGTH 0x7405cU
#define WHISKY_DISK_GEOMETRY 0x70000U

struct whisky_disk {
    void *device;
    u64 sectors;
    u32 sector_size, media;
    u8 *sector;
};

/* The adapter supplies control, read, allocation, free and CRC primitives.
 * All successful reads must account for the complete requested range. */
static u32 whisky_disk_u32(const u8 *p)
{
    u32 v;

    memcpy(&v, p, sizeof(v));
    return v; /* Both the target and the host are little endian AMD64. */
}

static u64 whisky_disk_u64(const u8 *p)
{
    u64 v;

    memcpy(&v, p, sizeof(v));
    return v;
}

static u32 whisky_disk_read(struct whisky_disk *disk, u64 lba, void *out, u32 bytes)
{
    u64 done = 0;
    u32 status;

    if (!bytes || bytes % disk->sector_size || lba >= disk->sectors ||
        bytes / disk->sector_size > disk->sectors - lba)
        return WHISKY_DISK_CORRUPT;
    status = whisky_disk_transfer(disk->device, lba * disk->sector_size,
                                  out, bytes, &done);
    if (status)
        return status;
    return done == bytes ? 0 : WHISKY_DISK_SHORT_IO;
}

static struct whisky_drive_layout *whisky_disk_layout(u32 capacity)
{
    size_t size = sizeof(struct whisky_drive_layout) +
                  (size_t)capacity * sizeof(struct whisky_partition);
    struct whisky_drive_layout *layout = whisky_disk_alloc(size);

    if (layout)
        memset(layout, 0, size);
    return layout;
}

/* MBR_HEADER::CheckSum sums exactly 128 little-endian DWORDs even on 4K media. */
static u32 whisky_mbr_checksum(const u8 *p)
{
    u32 sum = 0;

    for (unsigned int i = 0; i < 512; i += 4)
        sum -= whisky_disk_u32(p + i);
    return sum;
}

static bool whisky_mbr_signed(const u8 *p)
{
    return p[510] == 0x55 && p[511] == 0xaa;
}

static bool whisky_mbr_link(u8 type)
{
    return type == 5 || type == 15;
}

static bool whisky_mbr_valid(const u8 *entry, u64 base, u64 sectors)
{
    u32 start = whisky_disk_u32(entry + 8);
    u64 lba = base + start;

    /* The reference Validate routine allows an end up to 1.5 times
     * the reported capacity. Sector reads themselves stay in bounds. */
    if (!entry[4] || entry[4] == 0xee)
        return true;
    return (!whisky_mbr_link(entry[4]) || start) && lba < sectors &&
           whisky_disk_u32(entry + 12) <= sectors + sectors / 2 - lba;
}

static bool whisky_disk_is_vbr(const struct whisky_disk *disk)
{
    const u8 *p = disk->sector;
    bool empty = true;

    if (*p != 0xeb && *p != 0xe9)
        return false;
    for (unsigned int i = 0; i < 4; ++i) {
        const u8 *e = p + 446 + 16 * i;

        if (!whisky_mbr_valid(e, 0, disk->sectors))
            return true;
        if (e[4])
            empty = false;
    }
    return disk->media == 11 && (empty || !memcmp(p + 3, "NTFS    ", 8));
}

static void whisky_mbr_fill(struct whisky_partition *part, u8 type, bool boot,
                            u32 hidden, u64 offset, u64 length, u32 signature)
{
    part->offset = offset;
    part->length = length;
    part->number = ~(u32)0;
    part->mbr.type = type;
    part->mbr.boot = boot;
    part->mbr.recognized = type && !whisky_mbr_link(type);
    part->mbr.hidden = hidden;
    part->mbr.signature = signature;
    part->mbr.offset = offset;
}

static u32 whisky_disk_raw(struct whisky_disk *disk, struct whisky_drive_layout **out)
{
    struct whisky_drive_layout *layout = whisky_disk_layout(1);

    if (!layout)
        return WHISKY_DISK_NO_MEMORY;
    /* SC_RAW emits MBR-style information. Removable media and signed
     * volume boot records expose a single whole-volume partition. */
    layout->mbr.checksum = whisky_mbr_checksum(disk->sector);
    if (disk->media == 11 || whisky_mbr_signed(disk->sector)) {
        layout->count = 1;
        layout->mbr.signature = 1;
        whisky_mbr_fill(layout->entries, 4, false, 0, 0,
                        disk->sectors * disk->sector_size, 1);
    }
    *out = layout;
    return 0;
}

static u32 whisky_disk_mbr(struct whisky_disk *disk, struct whisky_drive_layout **out)
{
    struct whisky_drive_layout *layout = whisky_disk_layout(4);
    u64 table = 0, root = 0;
    u32 status = 0, capacity = 4;

    if (!layout)
        return WHISKY_DISK_NO_MEMORY;
    layout->mbr.signature = whisky_disk_u32(disk->sector + 440);
    layout->mbr.checksum = whisky_mbr_checksum(disk->sector);
    while (whisky_mbr_signed(disk->sector)) {
        u64 next = 0;
        bool invalid = false;

        for (unsigned int i = 0; i < 4; ++i) {
            const u8 *e = disk->sector + 446 + 16 * i;
            u32 start = whisky_disk_u32(e + 8);
            u64 base = whisky_mbr_link(e[4]) ? root : table;
            u64 lba = base + start;

            if (!whisky_mbr_valid(e, base, disk->sectors) ||
                (whisky_mbr_link(e[4]) && next)) {
                invalid = true;
                continue;
            }
            if (whisky_mbr_link(e[4]))
                next = lba;
            whisky_mbr_fill(&layout->entries[layout->count++], e[4], e[0] == 0x80,
                            start, lba * disk->sector_size,
                            (u64)whisky_disk_u32(e + 12) * disk->sector_size,
                            layout->mbr.signature);
        }
        if (invalid || !next)
            break;
        /* Every previous link is already in the output. Reject loops
         * before issuing another device request, including self-links. */
        for (u32 i = 0; i + 4 < layout->count; ++i) {
            const struct whisky_partition *part = &layout->entries[i];

            if (whisky_mbr_link(part->mbr.type) &&
                part->offset == next * disk->sector_size) {
                status = WHISKY_DISK_CORRUPT;
                goto fail;
            }
        }
        if (!root)
            root = next;
        table = next;
        if (layout->count > capacity - 4) {
            struct whisky_drive_layout *larger;

            if (capacity > (~(u32)0 / sizeof(struct whisky_partition)) / 2) {
                status = WHISKY_DISK_NO_MEMORY;
                goto fail;
            }
            capacity *= 2;
            larger = whisky_disk_layout(capacity);
            if (!larger) {
                status = WHISKY_DISK_NO_MEMORY;
                goto fail;
            }
            memcpy(larger, layout, sizeof(*layout) + layout->count * sizeof(*layout->entries));
            whisky_disk_free(layout);
            layout = larger;
        }
        status = whisky_disk_read(disk, table, disk->sector, disk->sector_size);
        if (status)
            goto fail;
    }
    layout->count = (layout->count + 3) & ~3U;
    *out = layout;
    return 0;
fail:
    whisky_disk_free(layout);
    return status;
}

static u32 whisky_disk_gpt(struct whisky_disk *disk, u64 lba,
                            struct whisky_drive_layout **out, bool *invalid)
{
    u8 *h = disk->sector, *array;
    u32 size = disk->sector_size, count, bytes, rounded, crc, status;
    u64 first, last, entries;
    struct whisky_drive_layout *layout;

    *invalid = false;
    status = whisky_disk_read(disk, lba, h, size);
    if (status)
        return status;
    *invalid = true;
    count = whisky_disk_u32(h + 80);
    if (memcmp(h, "EFI PART", 8) || whisky_disk_u32(h + 8) != 0x10000 ||
        whisky_disk_u32(h + 12) != 92 || whisky_disk_u32(h + 84) != 128 ||
        !count || count > 1024 || whisky_disk_u64(h + 24) != lba)
        return WHISKY_DISK_CORRUPT;
    crc = whisky_disk_u32(h + 16);
    memset(h + 16, 0, 4);
    if (whisky_disk_crc(h, 92) != crc)
        return WHISKY_DISK_CORRUPT;
    first = whisky_disk_u64(h + 40);
    last = whisky_disk_u64(h + 48);
    entries = whisky_disk_u64(h + 72);
    bytes = count * 128;
    rounded = (bytes + size - 1) & ~(size - 1);
    if (first < 2 + rounded / size || last < first || last >= disk->sectors ||
        entries < 2 || entries >= disk->sectors || rounded / size > disk->sectors - entries)
        return WHISKY_DISK_CORRUPT;
    *invalid = false;
    array = whisky_disk_alloc(rounded);
    if (!array)
        return WHISKY_DISK_NO_MEMORY;
    status = whisky_disk_read(disk, entries, array, rounded);
    if (status)
        goto done;
    if (whisky_disk_crc(array, bytes) != whisky_disk_u32(h + 88)) {
        *invalid = true;
        status = WHISKY_DISK_CORRUPT;
        goto done;
    }
    layout = whisky_disk_layout(count);
    if (!layout) {
        status = WHISKY_DISK_NO_MEMORY;
        goto done;
    }
    layout->style = 1;
    memcpy(layout->gpt.id, h + 56, 16);
    layout->gpt.start = first * size;
    layout->gpt.length = (last - first + 1) * size;
    layout->gpt.maximum = count;
    for (u32 i = 0; i < count; ++i) {
        const u8 *e = array + 128 * i;
        struct whisky_partition *part;
        u64 start, end;

        if (!whisky_disk_u64(e) && !whisky_disk_u64(e + 8))
            continue;
        start = whisky_disk_u64(e + 32);
        end = whisky_disk_u64(e + 40);
        if (start < first || end > last || end < start) {
            whisky_disk_free(layout);
            *invalid = true;
            status = WHISKY_DISK_CORRUPT;
            goto done;
        }
        part = &layout->entries[layout->count++];
        part->style = 1;
        part->number = ~(u32)0;
        part->offset = start * size;
        part->length = (end - start + 1) * size;
        memcpy(part->gpt.type, e, 16);
        memcpy(part->gpt.id, e + 16, 16);
        part->gpt.attributes = whisky_disk_u64(e + 48);
        memcpy(part->gpt.name, e + 56, 72);
    }
    *out = layout;
done:
    whisky_disk_free(array);
    return status;
}

static u32 whisky_read_layout(void *device, struct whisky_drive_layout **out)
{
    struct whisky_disk disk = { .device = device };
    u8 geometry[24];
    u64 length = 0, done = 0;
    u32 status;

    *out = NULL;
    status = whisky_disk_control(device, WHISKY_DISK_LENGTH, &length, sizeof(length), &done);
    if (status)
        return status;
    if (done != sizeof(length))
        return WHISKY_DISK_SHORT_IO;
    if (!length || length >> 63)
        return WHISKY_DISK_NOT_READY;
    done = 0;
    status = whisky_disk_control(device, WHISKY_DISK_GEOMETRY, geometry, sizeof(geometry), &done);
    if (status)
        return status;
    if (done != sizeof(geometry))
        return WHISKY_DISK_SHORT_IO;
    disk.media = whisky_disk_u32(geometry + 8);
    disk.sector_size = whisky_disk_u32(geometry + 20);
    if (!disk.sector_size)
        return WHISKY_DISK_NOT_READY;
    if (disk.sector_size < 512 || disk.sector_size > 65536 ||
        (disk.sector_size & (disk.sector_size - 1)) || length < disk.sector_size)
        return WHISKY_DISK_CORRUPT;
    disk.sectors = length / disk.sector_size;
    disk.sector = whisky_disk_alloc(disk.sector_size);
    if (!disk.sector)
        return WHISKY_DISK_NO_MEMORY;
    status = whisky_disk_read(&disk, 0, disk.sector, disk.sector_size);
    if (status)
        goto done;
    if (!whisky_mbr_signed(disk.sector)) {
        status = whisky_disk_raw(&disk, out);
    } else if (disk.sector[450] == 0xee && !disk.sector[466] &&
               !disk.sector[482] && !disk.sector[498]) {
        bool invalid;

        /* SC_GPT retries the secondary copy. SC_DISK then rereads LBA0
         * for a protective MBR if neither copy validates. Never turn
         * allocation or transport failures into a fabricated layout. */
        if (disk.sectors < 3) {
            status = WHISKY_DISK_CORRUPT;
            goto done;
        }
        status = whisky_disk_gpt(&disk, 1, out, &invalid);
        if (invalid)
            status = whisky_disk_gpt(&disk, disk.sectors - 1, out, &invalid);
        if (invalid) {
            status = whisky_disk_read(&disk, 0, disk.sector, disk.sector_size);
            if (!status)
                status = whisky_disk_mbr(&disk, out);
        }
    } else if (whisky_disk_is_vbr(&disk)) {
        status = whisky_disk_raw(&disk, out);
    } else {
        status = whisky_disk_mbr(&disk, out);
    }
done:
    whisky_disk_free(disk.sector);
    return status;
}
#endif
