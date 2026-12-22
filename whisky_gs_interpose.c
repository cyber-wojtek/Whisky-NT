#include <linux/kprobes.h>
#include <linux/cpu.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <asm/cpufeature.h>
#include <asm/processor-flags.h>
#include <asm/special_insns.h>

#define WHISKY_GS_RUNTIME_MARKER 0x5748534bU
#define WHISKY_ERROR_ENTRY_SCAN 512
#define WHISKY_ERROR_RETURN_SCAN 32
#define WHISKY_PATCH_WORD_SIZE 8

typedef void *(*whisky_text_poke_fn)(void *address, const void *opcode,
                                     size_t length);
static whisky_text_poke_fn whisky_text_poke;
static struct mutex *whisky_text_mutex;

unsigned long *whisky_gs_per_cpu_offsets;
unsigned long whisky_gs_error_return_target;
unsigned long whisky_gs_error_entry_continue_target;
extern void whisky_gs_runtime_entry(void);
extern void whisky_gs_runtime_restore(void);
static unsigned long whisky_gs_runtime_entry_address =
    (unsigned long)whisky_gs_runtime_entry;
static unsigned long whisky_gs_runtime_restore_address =
    (unsigned long)whisky_gs_runtime_restore;

int whisky_gs_runtime_interpose_install(void);
void whisky_gs_runtime_interpose_remove(void);

static unsigned long whisky_gs_entry_patch_site;
static unsigned long whisky_gs_entry_patch_word;
static unsigned int whisky_gs_kernel_branch_word_offset;
static unsigned long whisky_gs_entry_cave_word;
static unsigned long whisky_gs_kernel_branch_word;
static u8 whisky_gs_kernel_branch_original;
static unsigned long whisky_gs_return_branch;
static unsigned long whisky_gs_return_displacement;
static u8 whisky_gs_entry_cave_original[WHISKY_PATCH_WORD_SIZE];
static u8 whisky_gs_return_original[WHISKY_PATCH_WORD_SIZE];
static bool whisky_gs_runtime_installed;

static unsigned long whisky_gs_resolve_kernel_symbol(const char *name)
{
    struct kprobe probe = { .symbol_name = name };
    unsigned long address;
    int result;

    result = register_kprobe(&probe);
    address = (unsigned long)probe.addr;
    if (!result)
        unregister_kprobe(&probe);

    return address;
}

static int whisky_gs_find_error_entry_patch(unsigned long entry,
                                            unsigned long *site)
{
    static const u8 kernel_test[] = {
        0xf6, 0x84, 0x24, 0x90, 0x00, 0x00, 0x00, 0x03
    };
    const u8 *code = (const u8 *)entry;
    unsigned int branch_matches = 0;
    unsigned int cave_matches = 0;
    unsigned long branch_opcode = 0;
    unsigned long kernel_target = 0;

    for (unsigned int offset = 0;
         offset + sizeof(kernel_test) + 2 <=
             WHISKY_ERROR_ENTRY_SCAN; ++offset) {
        s8 displacement;

        if (memcmp(code + offset, kernel_test, sizeof(kernel_test)) ||
            code[offset + sizeof(kernel_test)] != 0x74)
            continue;
        branch_opcode = entry + offset + sizeof(kernel_test);
        displacement = (s8)code[offset + sizeof(kernel_test) + 1];
        kernel_target = branch_opcode + 2 + displacement;
        ++branch_matches;
    }
    if (branch_matches != 1 || !kernel_target)
        return -ENOEXEC;

    for (unsigned int offset = 1; offset + 2 < WHISKY_ERROR_ENTRY_SCAN;
         ++offset) {
        unsigned long cave;
        unsigned int target;

        if (code[offset] != 0xeb)
            continue;
        target = offset + 2 + (s8)code[offset + 1];
        if (target >= kernel_target - entry || target <= offset + 2)
            continue;
        cave = ALIGN(entry + offset + 2, WHISKY_PATCH_WORD_SIZE);
        if (cave < entry + offset + 2 || cave + 8 > entry + target ||
            memcmp((const void *)cave, "\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc", 8))
            continue;
        whisky_gs_entry_cave_word = cave;
        ++cave_matches;
        break;
    }
    if (cave_matches != 1)
        return -ENOEXEC;

    *site = branch_opcode + 1;
    whisky_gs_kernel_branch_word = ALIGN_DOWN(*site,
                                              WHISKY_PATCH_WORD_SIZE);
    whisky_gs_kernel_branch_word_offset = *site -
                                           whisky_gs_kernel_branch_word;
    whisky_gs_kernel_branch_original = READ_ONCE(*(u8 *)*site);
    whisky_gs_entry_patch_word = whisky_gs_kernel_branch_word;
    whisky_gs_entry_patch_site = branch_opcode;
        whisky_gs_error_entry_continue_target = kernel_target;
    return 0;
}

static int whisky_gs_find_error_return_branch(unsigned long entry,
                                               unsigned long *branch,
                                               unsigned long *displacement_site,
                                               unsigned long *target)
{
    const u8 *code = (const u8 *)entry;
    unsigned int match_count = 0;

    for (unsigned int offset = 0;
         offset + 6 <= WHISKY_ERROR_RETURN_SCAN; ++offset) {
        s32 displacement;

        if (code[offset] != 0x0f || code[offset + 1] != 0x84)
            continue;
        memcpy(&displacement, code + offset + 2, sizeof(displacement));
        *displacement_site = entry + offset + 2;
        *branch = ALIGN_DOWN(*displacement_site, WHISKY_PATCH_WORD_SIZE);
        *target = entry + offset + 6 + displacement;
        ++match_count;
    }

    return match_count == 1 ? 0 : -ENOEXEC;
}

struct whisky_gs_patch_request {
    bool install;
    int result;
};

static int whisky_gs_patch_text(void *argument)
{
    struct whisky_gs_patch_request *request = argument;
    u8 entry_patch[WHISKY_PATCH_WORD_SIZE];
    u8 cave_patch[WHISKY_PATCH_WORD_SIZE];
    u8 return_patch[WHISKY_PATCH_WORD_SIZE];
    unsigned int return_displacement_offset;
    s8 branch_displacement;
    s32 cave_displacement;
    s32 return_displacement;

    return_displacement = (s32)(whisky_gs_runtime_restore_address -
                                (whisky_gs_return_displacement + 4));
    if ((s64)return_displacement !=
        (s64)(whisky_gs_runtime_restore_address -
              (whisky_gs_return_displacement + 4))) {
        request->result = -ERANGE;
        return 0;
    }

    return_displacement_offset = whisky_gs_return_displacement -
                                 whisky_gs_return_branch;
    memcpy(entry_patch, (const void *)whisky_gs_entry_patch_word,
           sizeof(entry_patch));
    memcpy(cave_patch, (const void *)whisky_gs_entry_cave_word,
           sizeof(cave_patch));
    memcpy(return_patch, (const void *)whisky_gs_return_branch,
           sizeof(return_patch));
    if (request->install) {
        branch_displacement = (s8)(whisky_gs_entry_cave_word -
                                   (whisky_gs_entry_patch_site + 2));
        if ((s64)branch_displacement !=
            (s64)(whisky_gs_entry_cave_word -
                  (whisky_gs_entry_patch_site + 2))) {
            request->result = -ERANGE;
            return 0;
        }
        entry_patch[whisky_gs_kernel_branch_word_offset] =
            (u8)branch_displacement;
        cave_displacement = (s32)(whisky_gs_runtime_entry_address -
                                  (whisky_gs_entry_cave_word + 5));
        if ((s64)cave_displacement !=
            (s64)(whisky_gs_runtime_entry_address -
                  (whisky_gs_entry_cave_word + 5))) {
            request->result = -ERANGE;
            return 0;
        }
        cave_patch[0] = 0xe9;
        memcpy(cave_patch + 1, &cave_displacement,
               sizeof(cave_displacement));
        cave_patch[5] = 0x90;
        cave_patch[6] = 0xcc;
        cave_patch[7] = 0xcc;
        memcpy(return_patch + return_displacement_offset,
               &return_displacement, sizeof(return_displacement));
    } else {
        entry_patch[whisky_gs_kernel_branch_word_offset] =
            whisky_gs_kernel_branch_original;
        memcpy(cave_patch, whisky_gs_entry_cave_original,
               sizeof(cave_patch));
        memcpy(return_patch, whisky_gs_return_original, sizeof(return_patch));
    }

    cpus_read_lock();
    mutex_lock(whisky_text_mutex);
    if (request->install) {
        whisky_text_poke((void *)whisky_gs_entry_cave_word, cave_patch,
                         sizeof(cave_patch));
        whisky_text_poke((void *)whisky_gs_kernel_branch_word, entry_patch,
                         sizeof(entry_patch));
    } else {
        whisky_text_poke((void *)whisky_gs_kernel_branch_word, entry_patch,
                         sizeof(entry_patch));
        whisky_text_poke((void *)whisky_gs_entry_cave_word, cave_patch,
                         sizeof(cave_patch));
    }
    whisky_text_poke((void *)whisky_gs_return_branch, return_patch,
                     sizeof(return_patch));
    mutex_unlock(whisky_text_mutex);
    cpus_read_unlock();
    request->result = 0;
    return 0;
}

int whisky_gs_runtime_interpose_install(void)
{
    unsigned long error_entry;
    unsigned long error_return;
    unsigned long per_cpu_offsets;
    unsigned long text_poke_address;
    unsigned long text_mutex_address;
    unsigned long return_target;
    struct whisky_gs_patch_request request = {.install = true};
    s32 displacement;
    int result;

    if (boot_cpu_has(X86_FEATURE_FRED))
        return -EOPNOTSUPP;

    error_entry = whisky_gs_resolve_kernel_symbol("error_entry");
    error_return = whisky_gs_resolve_kernel_symbol("error_return");
    per_cpu_offsets = whisky_gs_resolve_kernel_symbol("__per_cpu_offset");
    text_poke_address = whisky_gs_resolve_kernel_symbol("text_poke");
    text_mutex_address = whisky_gs_resolve_kernel_symbol("text_mutex");
    if (!error_entry || !error_return || !per_cpu_offsets ||
        !text_poke_address || !text_mutex_address)
        return -ENOENT;
    result = whisky_gs_find_error_entry_patch(error_entry,
                                               &whisky_gs_entry_patch_site);
    if (result) {
        pr_warn("whisky_ntmm: runtime GS entry layout rejected entry=%px error=%d\n",
                (void *)error_entry, result);
        return result;
    }
    result = whisky_gs_find_error_return_branch(error_return,
                                                &whisky_gs_return_branch,
                                                &whisky_gs_return_displacement,
                                                &return_target);
    if (result) {
        pr_warn("whisky_ntmm: runtime GS return layout rejected return=%px error=%d\n",
                (void *)error_return, result);
        return result;
    }

    displacement = (s32)(whisky_gs_runtime_restore_address -
                         (whisky_gs_return_displacement + sizeof(displacement)));
    if ((s64)displacement !=
        (s64)(whisky_gs_runtime_restore_address -
              (whisky_gs_return_displacement + sizeof(displacement))))
        return -ERANGE;
    whisky_gs_error_return_target = return_target;
    whisky_gs_per_cpu_offsets = (unsigned long *)per_cpu_offsets;
    whisky_text_poke = (whisky_text_poke_fn)text_poke_address;
    whisky_text_mutex = (struct mutex *)text_mutex_address;
    memcpy(whisky_gs_entry_cave_original,
           (const void *)whisky_gs_entry_cave_word,
           sizeof(whisky_gs_entry_cave_original));
    memcpy(whisky_gs_return_original, (const void *)whisky_gs_return_branch,
           sizeof(whisky_gs_return_original));

    pr_info("whisky_ntmm: runtime GS resolved entry=%px patch=%px return=%px branch=%px text_poke=%px mutex=%px\n",
            (void *)error_entry, (void *)whisky_gs_entry_patch_site,
            (void *)error_return, (void *)whisky_gs_return_branch,
            (void *)text_poke_address, (void *)text_mutex_address);

    result = whisky_gs_patch_text(&request);
    if (result)
        return result;
    if (request.result) {
        pr_warn("whisky_ntmm: runtime GS patch rejected error=%d\n",
                request.result);
        return request.result;
    }
    WRITE_ONCE(whisky_gs_runtime_installed, true);
    pr_info("whisky_ntmm: installed runtime GS entry interposer at %px/%px\n",
            (void *)whisky_gs_entry_patch_site,
            (void *)whisky_gs_return_branch);
    return 0;
}

void whisky_gs_runtime_interpose_remove(void)
{
    struct whisky_gs_patch_request request = {.install = false};

    if (!xchg(&whisky_gs_runtime_installed, false))
        return;
    if (whisky_gs_patch_text(&request) || request.result)
        pr_emerg("whisky_ntmm: failed to remove runtime GS entry interposer\n");
}
