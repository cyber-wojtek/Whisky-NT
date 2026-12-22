/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_SECURITY_ACL_H
#define WHISKY_NT_SECURITY_ACL_H

/* The caller owns validated ACL storage throughout each operation. These
 * routines operate on the complete wire headers and variable-sized ACEs.
 * Exact target evidence: ntoskrnl 19041.2965 RVAs 0x6047b0 and 0x604870. */
struct whisky_security_acl {
    unsigned char revision;
    unsigned char reserved1;
    unsigned short size;
    unsigned short ace_count;
    unsigned short reserved2;
};

struct whisky_security_ace {
    unsigned char type;
    unsigned char flags;
    unsigned short size;
    unsigned int mask;
};

_Static_assert(sizeof(struct whisky_security_acl) == 8, "ACL header ABI");
_Static_assert(sizeof(struct whisky_security_ace) == 8, "ACE header ABI");

static inline unsigned int whisky_nt_sacl_ace_information(unsigned char type)
{
    switch (type) {
    case 2:
    case 3:
    case 7:
    case 8:
    case 13:
    case 14:
    case 15:
    case 16:
        return 8;
    case 17:
        return 0x10;
    case 18:
        return 0x20;
    case 19:
        return 0x40;
    case 20:
        return 0x80;
    case 21:
        return 0x100;
    default:
        return 0;
    }
}

/* sources follow the target's output order. A NULL audit source with no
 * selected ACEs produces a NULL SACL. An existing empty audit ACL remains an
 * empty ACL. The caller performs SECURITY_INFORMATION source selection. */
static inline unsigned int whisky_nt_sacl_merge(
    const struct whisky_security_acl *const sources[6],
    struct whisky_security_acl *output, unsigned int capacity,
    unsigned int *required)
{
    static const unsigned int categories[6] = {8, 0x10, 0x80, 0x100, 0x20, 0x40};
    unsigned int size = sizeof(*output);
    unsigned int revision = 2;
    unsigned int count = 0;
    unsigned char *destination;

    for (unsigned int category = 0; category < 6; ++category) {
        const struct whisky_security_acl *acl = sources[category];
        const unsigned char *cursor;
        unsigned int remaining;

        if (!acl)
            continue;
        if (acl->size < sizeof(*acl) || acl->revision < 2 || acl->revision > 4)
            return 0xc0000077U;
        cursor = (const unsigned char *)(acl + 1);
        remaining = acl->size - sizeof(*acl);
        for (unsigned int index = 0; index < acl->ace_count; ++index) {
            const struct whisky_security_ace *ace = (const void *)cursor;

            if (remaining < sizeof(*ace) || ace->size < sizeof(*ace) ||
                ace->size > remaining || (ace->size & 3))
                return 0xc0000077U;
            if (whisky_nt_sacl_ace_information(ace->type) == categories[category]) {
                size += ace->size;
                if (size > 0xfffc)
                    return 0xc000000dU;
                ++count;
                if (revision < acl->revision)
                    revision = acl->revision;
            }
            remaining -= ace->size;
            cursor += ace->size;
        }
    }
    *required = !sources[0] && !count ? 0 : size;
    if (!*required)
        return 0;
    if (!output || capacity < size)
        return 0xc0000023U;
    memset(output, 0, size);
    output->revision = revision;
    output->size = size;
    output->ace_count = count;
    destination = (unsigned char *)(output + 1);
    for (unsigned int category = 0; category < 6; ++category) {
        const struct whisky_security_acl *acl = sources[category];
        const unsigned char *cursor;

        if (!acl)
            continue;
        cursor = (const unsigned char *)(acl + 1);
        for (unsigned int index = 0; index < acl->ace_count; ++index) {
            const struct whisky_security_ace *ace = (const void *)cursor;

            if (whisky_nt_sacl_ace_information(ace->type) == categories[category]) {
                memcpy(destination, ace, ace->size);
                destination += ace->size;
            }
            cursor += ace->size;
        }
    }
    return 0;
}

static inline void whisky_nt_security_map_acl(
    struct whisky_security_acl *acl, const unsigned int mapping[4])
{
    unsigned char *cursor;

    if (!acl)
        return;
    cursor = (unsigned char *)(acl + 1);
    for (unsigned int index = 0; index < acl->ace_count; ++index) {
        struct whisky_security_ace *ace = (void *)cursor;

        if ((ace->type < 11 || ace->type == 13 || ace->type == 14) &&
            !(ace->flags & 8)) {
            unsigned int mask = ace->mask;
            unsigned int valid = mapping[3] | 0x01000000U;

            for (unsigned int generic = 0; generic < 4; ++generic)
                if (mask & (0x80000000U >> generic))
                    mask |= mapping[generic];
            if (ace->type < 11 && (0x673U & (1U << ace->type)))
                valid = mapping[3];
            ace->mask = mask & valid & 0x0fffffffU;
        }
        cursor += ace->size;
    }
}

#endif
