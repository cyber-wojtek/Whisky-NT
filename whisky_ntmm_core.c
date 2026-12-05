// SPDX-License-Identifier: GPL-2.0
/*
 * Whisky NTMM is an experimental DKMS boundary probe. It deliberately maps
 * one module-owned page through ordinary user VMAs while reporting the PTI
 * root relationship and exercising exported TLB/SMP callbacks. It also
 * installs one bounded, cloned upper-half page-table branch per mm.
 */
#include <linux/atomic.h>
#include <linux/acpi.h>
#include <linux/bitmap.h>
#include <linux/capability.h>
#include <linux/completion.h>
#include <linux/fs.h>
#include <linux/falloc.h>
#include <linux/ftrace.h>
#include <linux/hashtable.h>
#include <linux/kdebug.h>
#include <linux/hex.h>
#include <linux/hrtimer.h>
#include <linux/ioctl.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mmu_notifier.h>
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/ktime.h>
#include <linux/kthread.h>
#include <linux/mutex.h>
#include <linux/kprobes.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/random.h>
#include <linux/rbtree.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/mm.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/xarray.h>
#include <linux/limits.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/wait.h>
#include <linux/jiffies.h>
#include <linux/syscall_user_dispatch_types.h>
#include <asm/paravirt.h>
#include <asm/fpu/api.h>
#include <asm/cpufeature.h>
#include <asm/ptrace.h>
#include <asm/pgtable.h>
#include <asm/special_insns.h>

#define WHISKY_NT_MS_ABI __attribute__((ms_abi))
#include <asm/processor.h>
#include <asm/tlbflush.h>
#include <linux/unaligned.h>
#include <linux/tracepoint.h>

#include "whisky_ntmm.h"
#include "whisky_seh.h"

/* The selector values are UAPI-defined but are not present in the in-kernel
 * syscall_user_dispatch_types.h on all supported build trees. */
#ifndef SYSCALL_DISPATCH_FILTER_BLOCK
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

#ifndef WHISKY_NTMM_BUGCHECK_PANIC
#define WHISKY_NTMM_BUGCHECK_PANIC 1
#endif

#define WHISKY_NTMM_SHARED_PAGE_COUNT 4
#define WHISKY_NTMM_UPPER_BASE 0xffff800000100000UL
#define WHISKY_NTMM_TASK_HASH_BITS 6
#define WHISKY_NT_NTCLOSE 0x0fUL
#define WHISKY_NT_NTOPEN_KEY 0x12UL
#define WHISKY_NT_NTQUERY_VALUE_KEY 0x17UL
#define WHISKY_NT_NTENUMERATE_VALUE_KEY 0x13UL
#define WHISKY_NT_NTSET_VALUE_KEY 0x60UL
#define WHISKY_NT_NTDELETE_VALUE_KEY 0xd7UL
#define WHISKY_NT_NTOPEN_PROCESS_TOKEN_EX 0x30UL
#define WHISKY_NT_NTADJUST_PRIVILEGES_TOKEN 0x41UL
#define WHISKY_NT_NTOPEN_PROCESS_TOKEN 0x129UL
#define WHISKY_NT_NTMAKE_PERMANENT_OBJECT 0x10fUL
#define WHISKY_NT_NTMAKE_TEMPORARY_OBJECT 0x110UL
#define WHISKY_NT_NTYIELD_EXECUTION 0x46UL
#define WHISKY_NT_STATUS_SUCCESS 0x00000000UL
#define WHISKY_NT_STATUS_TIMEOUT 0x00000102UL
#define WHISKY_NT_STATUS_ALERTED 0x00000101UL
#define WHISKY_NT_STATUS_PENDING 0x00000103UL
#define WHISKY_NT_STATUS_NOTIFY_ENUM_DIR 0x0000010cUL
#define WHISKY_NT_STATUS_CANCELLED 0xc0000120UL
#define WHISKY_NT_STATUS_MORE_PROCESSING_REQUIRED 0xc0000016UL
#define WHISKY_NT_STATUS_ABANDONED_WAIT_0 0x00000080UL
#define WHISKY_NT_STATUS_NO_YIELD_PERFORMED 0x40000024UL
#define WHISKY_NT_STATUS_NOT_ALL_ASSIGNED 0x00000106UL
#define WHISKY_NT_STATUS_INVALID_HANDLE 0xc0000008UL
#define WHISKY_NT_STATUS_INVALID_SYSTEM_SERVICE 0xc000001cUL
#define WHISKY_NT_STATUS_INVALID_PARAMETER 0xc000000dUL
#define WHISKY_NT_STATUS_INVALID_IMAGE_FORMAT 0xc000007bUL
#define WHISKY_NT_STATUS_FILE_CORRUPT_ERROR 0xc0000102UL
#define WHISKY_NT_STATUS_UNSUCCESSFUL 0xc0000001UL
#define WHISKY_NT_STATUS_ACCESS_VIOLATION 0xc0000005UL
#define WHISKY_NT_STATUS_ACCESS_DENIED 0xc0000022UL
#define WHISKY_NT_STATUS_BAD_IMPERSONATION_LEVEL 0xc00000a5UL
#define WHISKY_NT_STATUS_DELETE_PENDING 0xc0000056UL
#define WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES 0xc000009aUL
#define WHISKY_NT_STATUS_ILLEGAL_INSTRUCTION 0xc000001dUL
#define WHISKY_NT_STATUS_INTEGER_DIVIDE_BY_ZERO 0xc0000094UL
#define WHISKY_NT_STATUS_BREAKPOINT 0x80000003UL
#define WHISKY_NT_STATUS_SINGLE_STEP 0x80000004UL
#define WHISKY_NT_STATUS_OBJECT_NAME_COLLISION 0xc0000035UL
#define WHISKY_NT_STATUS_OBJECT_NAME_EXISTS 0x40000000UL
#define WHISKY_NT_STATUS_PRIVILEGE_NOT_HELD 0xc0000061UL
#define WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST 0xc0000010UL
#define WHISKY_NT_STATUS_INVALID_DEVICE_STATE 0xc0000184UL
#define WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND 0xc0000034UL
#define WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND 0xc000003aUL
#define WHISKY_NT_STATUS_OBJECT_PATH_SYNTAX_BAD 0xc000003bUL
#define WHISKY_NT_STATUS_SHARING_VIOLATION 0xc0000043UL
#define WHISKY_NT_STATUS_NOT_SUPPORTED 0xc00000bbUL
#define WHISKY_NT_STATUS_NOT_FOUND 0xc0000225UL
#define WHISKY_NT_STATUS_PROCEDURE_NOT_FOUND 0xc000007aUL
#define WHISKY_NT_STATUS_ALREADY_REGISTERED 0xc0000718UL
#define WHISKY_NT_STATUS_NO_MEMORY 0xc0000017UL
#define WHISKY_NT_STATUS_NAME_TOO_LONG 0xc0000106UL
#define WHISKY_NT_STATUS_BUFFER_TOO_SMALL 0xc0000023UL
#define WHISKY_NT_STATUS_NO_MORE_ENTRIES 0x8000001aUL
#define WHISKY_NT_STATUS_BUFFER_OVERFLOW 0x80000005UL
#define WHISKY_NT_STATUS_NO_MORE_ENTRIES 0x8000001aUL
#define WHISKY_NT_STATUS_VERIFY_REQUIRED 0x80000016UL
#define WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT 0x80000002UL
#define WHISKY_NT_STATUS_OBJECT_NAME_INVALID 0xc0000033UL
#define WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH 0xc0000024UL
#define WHISKY_NT_STATUS_UNSUCCESSFUL 0xc0000001UL
#define WHISKY_NT_STATUS_MUTANT_NOT_OWNED 0xc0000046UL
#define WHISKY_NT_STATUS_DEVICE_NOT_READY 0xc0000189UL
#define WHISKY_NT_STATUS_SECTION_NOT_IMAGE 0xc0000049UL
#define WHISKY_NT_STATUS_INVALID_PAGE_PROTECTION 0xc0000045UL
#define WHISKY_NT_STATUS_SECTION_PROTECTION 0xc000004eUL
#define WHISKY_NT_STATUS_CONFLICTING_ADDRESSES 0xc0000018UL
#define WHISKY_NT_NTCREATE_DIRECTORY_OBJECT 0xa7UL
#define WHISKY_NT_NTCREATE_SYMBOLIC_LINK_OBJECT 0xc1UL
#define WHISKY_NT_NTCREATE_SECTION 0x4aUL
#define WHISKY_NT_NTCREATE_EVENT 0x48UL
#define WHISKY_NT_NTWAIT_FOR_SINGLE_OBJECT 0x04UL
#define WHISKY_NT_NTNOTIFY_CHANGE_KEY 0x11aUL
#define WHISKY_NT_NTNOTIFY_CHANGE_MULTIPLE_KEYS 0x11bUL
#define WHISKY_NT_NTMAP_VIEW_OF_SECTION 0x28UL
#define WHISKY_NT_NTUNMAP_VIEW_OF_SECTION 0x2aUL
#define WHISKY_NT_OBJECT_DIRECTORY 1U
#define WHISKY_NT_OBJECT_SYMBOLIC_LINK 2U
#define WHISKY_NT_OBJECT_SECTION 3U
#define WHISKY_NT_OBJECT_DRIVER 4U
#define WHISKY_NT_OBJECT_DEVICE 5U
#define WHISKY_NT_OBJECT_KEY 6U
#define WHISKY_NT_OBJECT_TOKEN 7U
#define WHISKY_NT_OBJECT_FILE 8U
#define WHISKY_NT_OBJECT_EVENT 9U
#define WHISKY_NT_OBJECT_THREAD 10U
#define WHISKY_NT_EVENT_QUERY_STATE 0x0001U
#define WHISKY_NT_EVENT_MODIFY_STATE 0x0002U
#define WHISKY_NT_EVENT_SYNCHRONIZE 0x00100000U
#define WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE 0x8000U
#define WHISKY_NT_SECURITY_DESCRIPTOR_REVISION 1U
#define WHISKY_NT_SE_PRIVILEGE_SECURITY_LUID 8U
#define WHISKY_NT_SE_PRIVILEGE_TAKE_OWNERSHIP_LUID 9U
#define WHISKY_NT_SE_PRIVILEGE_CREATE_PERMANENT_LUID 16U
#define WHISKY_NT_SE_PRIVILEGE_RELABEL_LUID 32U
#define WHISKY_NT_SE_PRIVILEGE_CREATE_PERMANENT \
    BIT_ULL(WHISKY_NT_SE_PRIVILEGE_CREATE_PERMANENT_LUID)
#define WHISKY_NT_PRIVILEGE_USED_FOR_ACCESS 0x80000000U
#define WHISKY_NT_PRIVILEGE_ENABLED_BY_DEFAULT 0x1U
#define WHISKY_NT_PRIVILEGE_ENABLED 0x2U
#define WHISKY_NT_PRIVILEGE_REMOVED 0x4U
#define WHISKY_NT_TOKEN_QUERY 0x0008U
#define WHISKY_NT_TOKEN_ADJUST_PRIVILEGES 0x0020U
#define WHISKY_NT_TOKEN_ALL_ACCESS 0x000f01ffU
#define WHISKY_NT_REG_NONE 0U
#define WHISKY_NT_REG_SZ 1U
#define WHISKY_NT_REG_EXPAND_SZ 2U
#define WHISKY_NT_REG_BINARY 3U
#define WHISKY_NT_REG_DWORD 4U
#define WHISKY_NT_REG_DWORD_BIG_ENDIAN 5U
#define WHISKY_NT_REG_LINK 6U
#define WHISKY_NT_REG_MULTI_SZ 7U
#define WHISKY_NT_REG_RESOURCE_LIST 8U
#define WHISKY_NT_REG_FULL_RESOURCE_DESCRIPTOR 9U
#define WHISKY_NT_REG_RESOURCE_REQUIREMENTS_LIST 10U
#define WHISKY_NT_REG_QWORD 11U
#define WHISKY_NT_RTL_REGISTRY_SERVICES 1U
#define WHISKY_NT_RTL_REGISTRY_CONTROL 2U
#define WHISKY_NT_RTL_REGISTRY_WINDOWS_NT 3U
#define WHISKY_NT_RTL_REGISTRY_DEVICEMAP 4U
#define WHISKY_NT_RTL_REGISTRY_USER 5U
#define WHISKY_NT_RTL_REGISTRY_MAXIMUM 6U
#define WHISKY_NT_RTL_REGISTRY_HANDLE 0x40000000U
#define WHISKY_NT_RTL_REGISTRY_OPTIONAL 0x80000000U
#define WHISKY_NT_RTL_QUERY_SUBKEY 0x00000001U
#define WHISKY_NT_RTL_QUERY_TOPKEY 0x00000002U
#define WHISKY_NT_RTL_QUERY_REQUIRED 0x00000004U
#define WHISKY_NT_RTL_QUERY_NOVALUE 0x00000008U
#define WHISKY_NT_RTL_QUERY_NOEXPAND 0x00000010U
#define WHISKY_NT_RTL_QUERY_DIRECT 0x00000020U
#define WHISKY_NT_RTL_QUERY_DELETE 0x00000040U
#define WHISKY_NT_RTL_QUERY_TYPECHECK 0x00000100U
#define WHISKY_NT_OBJ_INHERIT 0x00000002U
#define WHISKY_NT_OBJ_PERMANENT 0x00000010U
#define WHISKY_NT_OBJ_CASE_INSENSITIVE 0x00000040U
#define WHISKY_NT_OBJ_OPENIF 0x00000080U
#define WHISKY_NT_OBJ_KERNEL_HANDLE 0x00000200U
#define WHISKY_NT_OBJ_FORCE_ACCESS_CHECK 0x00000400U
#define WHISKY_NT_KEY_ALL_ACCESS 0x000f003fU
#define WHISKY_NT_KEY_QUERY_VALUE 0x00000001U
#define WHISKY_NT_KEY_SET_VALUE 0x00000002U
#define WHISKY_NT_KEY_WOW64_VIEW_MASK 0x00000300U
#define WHISKY_NT_MAX_PATH_COMPONENTS 128U
#define WHISKY_NT_PAGE_READONLY 0x02UL
#define WHISKY_NT_PAGE_READWRITE 0x04UL
#define WHISKY_NT_PAGE_WRITECOPY 0x08UL
#define WHISKY_NT_PAGE_EXECUTE 0x10UL
#define WHISKY_NT_PAGE_EXECUTE_READ 0x20UL
#define WHISKY_NT_PAGE_EXECUTE_READWRITE 0x40UL
#define WHISKY_NT_PAGE_EXECUTE_WRITECOPY 0x80UL
#define WHISKY_NT_SEC_COMMIT 0x08000000UL
#define WHISKY_NT_SEC_NO_CHANGE 0x00400000UL
#define WHISKY_NT_SEC_RESERVE 0x04000000UL
#define WHISKY_NT_SEC_IMAGE 0x01000000UL
#define WHISKY_NT_MEM_COMMIT 0x00001000UL
#define WHISKY_NT_MEM_RESERVE 0x00002000UL
#define WHISKY_NT_VIEW_UNMAP 2UL
#define WHISKY_NTMM_PE_MAX_SIZE (256UL * 1024UL * 1024UL)
#define WHISKY_NTMM_PE_MAX_SECTIONS 96U
#define WHISKY_NTMM_PE_DIRECTORY_COUNT 16U
#define WHISKY_NTMM_PE_LOAD_CONFIG_DIRECTORY 10U
#define WHISKY_NTMM_PE_GUARD_SECURITY_COOKIE_UNUSED 0x00000800U
#define WHISKY_NTMM_PE_DEFAULT_SECURITY_COOKIE 0x00002b992ddfa232ULL
#define WHISKY_NTMM_PE_SECURITY_COOKIE_MASK 0x0000ffffffffffffULL
#define WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_CHECK 0x70U
#define WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_DISPATCH 0x78U
#define WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_TABLE 0x80U
#define WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_COUNT 0x88U
#define WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_FLAGS 0x90U
#define WHISKY_NTMM_PE_GUARD_CF_TABLE_STRIDE_MASK 0xf0000000U
#define WHISKY_NTMM_PE_GUARD_CF_INSTRUMENTED 0x00000100U
#define WHISKY_NTMM_PE_GUARD_CF_TABLE_PRESENT 0x00000400U
#define WHISKY_NTMM_PE_GUARD_CF_FUNCTION_EXECUTE 0x20000000U
#define WHISKY_NTMM_PE_SECTION_EXECUTE 0x20000000U
#define WHISKY_NTMM_PE_IMPORT_DIRECTORY 1U
#define WHISKY_NTMM_PE_EXPORT_DIRECTORY 0U
#define WHISKY_NTMM_PE_EXCEPTION_DIRECTORY 3U
#define WHISKY_NTMM_PE_BASERELOC_DIRECTORY 5U
#define WHISKY_NTMM_PE_REL_BASED_ABSOLUTE 0U
#define WHISKY_NTMM_PE_REL_BASED_DIR64 10U

/* MiFlags bit 0 is DisablePagingExecutive in the target ntoskrnl.  The
 * remaining memory-manager policy bits are intentionally kept in this
 * representation so their registry mappings can be added without changing
 * the driver-facing policy API. */
#define WHISKY_MI_FLAG_DISABLE_PAGING_EXECUTIVE BIT(0)
static u32 whisky_mi_flags;
static DEFINE_MUTEX(whisky_memory_policy_lock);
static bool whisky_memory_policy_initialized;

#define WHISKY_NT_POOL_PAGED 1U
#define WHISKY_NT_POOL_RAISE_IF_FAILURE 0x10U
#define WHISKY_NT_POOL_NX 0x200U
#define WHISKY_NT_POOL_CACHE_ALIGNED 4U
#define WHISKY_NT_POOL_COLD_ALLOCATION 0x100U
#define WHISKY_NT_POOL_SESSION 0x20U
#define WHISKY_NT_POOL_MAGIC 0x594b4f50U
#define WHISKY_NT_POOL_TAG_STRING 0x67727453U
static bool whisky_pool_diagnostics;
static bool whisky_device_diagnostics;
module_param_named(device_diagnostics, whisky_device_diagnostics, bool, 0644);
static struct workqueue_struct *whisky_nt_object_wq;
static atomic_t whisky_nt_deferred_image_frees = ATOMIC_INIT(0);
static u64 whisky_ki_bugcheck_data[5];
static u8 whisky_kd_debugger_enabled;
static u8 whisky_kd_hv_com_port_in_use;
static u8 whisky_kd_com_port_in_use;
static u32 whisky_init_safe_boot_mode;
struct whisky_nt_hal_dispatch_table {
    u32 version;
    u32 padding;
    void *routines[64];
};
static struct whisky_nt_hal_dispatch_table whisky_nt_hal_dispatch = {
    .version = 4,
};
#define WHISKY_NT_HAL_INIT_PNP_SLOT 12U
struct whisky_nt_hal_acpi_interface {
    u32 signature;
    u32 version;
    void *callbacks[4];
};

struct whisky_nt_hal_acpi_dispatch {
    u32 signature;
    u32 version;
    void *routines[17];
};

static_assert(offsetof(struct whisky_nt_hal_acpi_dispatch, routines[0]) == 8);
static_assert(offsetof(struct whisky_nt_hal_acpi_dispatch, routines[10]) == 0x58);

static struct whisky_nt_hal_acpi_dispatch whisky_nt_hal_acpi_dispatch = {
    .signature = 0x204c4148,
    .version = 4,
};
struct whisky_nt_hal_acpi_client {
    struct list_head node;
    struct whisky_nt_image *owner_image;
    struct whisky_nt_hal_acpi_interface interface;
    struct whisky_nt_image *callback_images[4];
};

struct whisky_nt_hal_acpi_table {
    struct list_head node;
    struct acpi_table_header *table;
    void *mapping;
    size_t mapping_length;
    bool acpi_reference;
    bool mapping_ram;
};

static DEFINE_MUTEX(whisky_nt_hal_lock);
static bool whisky_nt_hal_boot_initialized;
static LIST_HEAD(whisky_nt_hal_acpi_clients);
static LIST_HEAD(whisky_nt_hal_acpi_tables);
static DEFINE_MUTEX(whisky_nt_hal_acpi_table_lock);
static u32 whisky_nt_hal_run_boot_phase(u32 phase);
static void whisky_nt_hal_cleanup_image(struct whisky_nt_image *image);
static void whisky_nt_hal_cleanup(void);
static u64 whisky_nt_hal_private_dispatch[150] = { [0] = 0x33 };
static void whisky_nt_xstate_suspend(void);
static void whisky_nt_xstate_resume(void);
static unsigned int whisky_nt_callback_enter(void);
static void whisky_nt_callback_leave(unsigned int depth);
struct whisky_task_context;
static u32 WHISKY_NT_MS_ABI whisky_nt_HalInitPnpDriver(
    const struct whisky_nt_hal_acpi_interface *interface,
    struct whisky_nt_hal_acpi_dispatch **dispatch_out);
static u32 WHISKY_NT_MS_ABI whisky_nt_HalQuerySystemInformation(
    u32 information_class, u32 buffer_size, void *buffer,
    u32 *returned_length);
static void *WHISKY_NT_MS_ABI whisky_nt_HalGetAcpiTable(
    u32 signature, const char *oem_id, const char *oem_table_id);
static __noreturn void WHISKY_NT_MS_ABI whisky_nt_KeBugCheckEx(
    u32 code, unsigned long parameter1, unsigned long parameter2,
    unsigned long parameter3, unsigned long parameter4);
static u8 WHISKY_NT_MS_ABI whisky_nt_VslGetSecurePciEnabled(void);
static u8 WHISKY_NT_MS_ABI
whisky_nt_VslGetSecurePciDeviceAlternateFunctionNumberForVtl0Dma(
    u32 segment, u8 bus, u8 device, u8 function);
static void WHISKY_NT_MS_ABI whisky_nt_VslQuerySecureDevice(
    const void *device_id, void *query_result);
static struct whisky_task_context *whisky_find_task_context_rcu(
    struct task_struct *task);
static struct whisky_nt_object *whisky_reference_native_body(
    void *body, unsigned int expected_type);

enum whisky_nt_pool_backend {
    WHISKY_NT_POOL_KMALLOC,
    WHISKY_NT_POOL_VMALLOC,
    WHISKY_NT_POOL_PAGES,
    WHISKY_NT_POOL_EXECUTABLE,
    WHISKY_NT_POOL_EXECUTABLE_ARENA,
};

#define WHISKY_NT_POOL_ARENA_SIZE (1UL << 20)
#define WHISKY_NT_POOL_ARENA_UNIT 16U

struct whisky_nt_pool_arena {
    struct list_head node;
    void *mapping;
    struct page **pages;
    unsigned long *bitmap;
    unsigned int page_count;
    unsigned long unit_count;
};

static LIST_HEAD(whisky_nt_pool_arenas);
static DEFINE_SPINLOCK(whisky_nt_pool_arena_lock);
static void whisky_tlb_callback(void *unused);

struct whisky_nt_pool_allocation {
    struct work_struct release_work;
    u32 magic;
    u32 pool_type;
    u32 tag;
    u32 backend;
    size_t requested_size;
    size_t mapped_size;
    size_t backing_size;
    unsigned int page_count;
    unsigned int page_order;
    struct page *allocation_page;
    void *base;
    void *user_pointer;
    size_t user_offset;
    unsigned long index;
    struct page **pages;
    struct whisky_nt_pool_arena *arena;
    unsigned long arena_start;
    unsigned long arena_units;
};

struct whisky_nt_pool_mapping_context {
    void *mapping;
    struct page **pages;
    unsigned int page_count;
    pgprot_t protection;
};

#define WHISKY_NT_POOL_DATA_OFFSET \
    ALIGN(sizeof(struct whisky_nt_pool_allocation), 16)

static int whisky_nt_pool_mapping_pte(pte_t *pte, unsigned long address,
                                      void *data)
{
    struct whisky_nt_pool_mapping_context *context = data;
    unsigned long page_index =
        (address - (unsigned long)context->mapping) >> PAGE_SHIFT;

    if (page_index >= context->page_count)
        return -EINVAL;
    set_pte(pte, mk_pte(context->pages[page_index], context->protection));
    return 0;
}

static int whisky_nt_pool_make_executable(
    void *mapping, struct page **pages, unsigned int page_count,
    size_t mapped_size)
{
    struct whisky_nt_pool_mapping_context context = {
        .mapping = mapping,
        .pages = pages,
        .page_count = page_count,
        .protection = PAGE_KERNEL_EXEC,
    };
    int result;

    result = apply_to_page_range(current->active_mm,
                                 (unsigned long)mapping, mapped_size,
                                 whisky_nt_pool_mapping_pte, &context);
    if (result)
        return result;
    flush_icache_range((unsigned long)mapping,
                       (unsigned long)mapping + mapped_size);
    on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                          cpu_online_mask);
    return 0;
}

static void *whisky_nt_pool_arena_allocate(
    struct whisky_nt_pool_allocation *allocation, size_t size,
    size_t alignment)
{
    struct whisky_nt_pool_arena *arena;
    unsigned long flags;
    unsigned long requested_units =
        DIV_ROUND_UP(size, WHISKY_NT_POOL_ARENA_UNIT);
    unsigned long align_units = max_t(
        unsigned long, DIV_ROUND_UP(alignment, WHISKY_NT_POOL_ARENA_UNIT), 1);
    void *pointer = NULL;

    spin_lock_irqsave(&whisky_nt_pool_arena_lock, flags);
    list_for_each_entry(arena, &whisky_nt_pool_arenas, node) {
        unsigned long start = bitmap_find_next_zero_area(
            arena->bitmap, arena->unit_count, 0, requested_units,
            align_units - 1);

        if (start >= arena->unit_count ||
            requested_units > arena->unit_count - start)
            continue;
        bitmap_set(arena->bitmap, start, requested_units);
        allocation->arena = arena;
        allocation->arena_start = start;
        allocation->arena_units = requested_units;
        allocation->backend = WHISKY_NT_POOL_EXECUTABLE_ARENA;
        pointer = (u8 *)arena->mapping +
                  start * WHISKY_NT_POOL_ARENA_UNIT;
        break;
    }
    spin_unlock_irqrestore(&whisky_nt_pool_arena_lock, flags);
    return pointer;
}

static int whisky_nt_pool_arena_create(void)
{
    struct whisky_nt_pool_arena *arena;
    unsigned int allocated = 0;

    arena = kzalloc(sizeof(*arena), GFP_KERNEL);
    if (!arena)
        return -ENOMEM;
    arena->page_count = WHISKY_NT_POOL_ARENA_SIZE >> PAGE_SHIFT;
    arena->unit_count = WHISKY_NT_POOL_ARENA_SIZE /
                        WHISKY_NT_POOL_ARENA_UNIT;
    arena->pages = kcalloc(arena->page_count, sizeof(*arena->pages),
                           GFP_KERNEL);
    arena->bitmap = bitmap_zalloc(arena->unit_count, GFP_KERNEL);
    if (!arena->pages || !arena->bitmap)
        goto fail;
    for (; allocated < arena->page_count; ++allocated) {
        arena->pages[allocated] = alloc_page(GFP_KERNEL | __GFP_ZERO);
        if (!arena->pages[allocated])
            goto fail;
    }
    arena->mapping = vmap(arena->pages, arena->page_count, VM_MAP,
                          PAGE_KERNEL_EXEC);
    if (!arena->mapping)
        goto fail;
    if (whisky_nt_pool_make_executable(
            arena->mapping, arena->pages, arena->page_count,
            WHISKY_NT_POOL_ARENA_SIZE))
        goto fail;
    INIT_LIST_HEAD(&arena->node);
    list_add_tail(&arena->node, &whisky_nt_pool_arenas);
    return 0;
fail:
    if (arena->mapping)
        vunmap(arena->mapping);
    while (allocated)
        __free_page(arena->pages[--allocated]);
    bitmap_free(arena->bitmap);
    kfree(arena->pages);
    kfree(arena);
    return -ENOMEM;
}

static void whisky_nt_pool_arena_destroy(void)
{
    struct whisky_nt_pool_arena *arena;
    struct whisky_nt_pool_arena *next;

    list_for_each_entry_safe(arena, next, &whisky_nt_pool_arenas, node) {
        list_del(&arena->node);
        vunmap(arena->mapping);
        for (unsigned int index = 0; index < arena->page_count; ++index)
            __free_page(arena->pages[index]);
        bitmap_free(arena->bitmap);
        kfree(arena->pages);
        kfree(arena);
    }
}

static DEFINE_XARRAY(whisky_nt_pool_allocations);
static DEFINE_SPINLOCK(whisky_nt_pool_lock);
static void whisky_nt_dispatch_forget_range(void *base, size_t size);
static __noreturn void whisky_nt_bugcheck(u32 code, unsigned long parameter);
static struct whisky_nt_image *whisky_find_image_containing_get(
    unsigned long address);
extern void whisky_call_nt_system_thread_start(void *target, void *context);
extern void whisky_call_nt_dpc(void *target, void *dpc, void *context,
                               void *system_argument1,
                               void *system_argument2);
static void whisky_image_put(struct whisky_nt_image *image);
static bool whisky_image_get(struct whisky_nt_image *image);
static bool whisky_module_name_equal(const char *left, const u8 *right,
                                    size_t right_length);
static bool whisky_image_claim_callback(const void *callback,
                                        struct whisky_nt_image **owner);
static void whisky_image_release_callback(struct whisky_nt_image *owner);
extern long whisky_copy_to_kernel_nofault(void *destination,
                                           const void *source,
                                           size_t length);
static void whisky_nt_log_pool_free_miss(void *pointer, u32 tag, bool tagged,
                                         unsigned long return_address);
static u8 whisky_nt_pool_current_irql(void);

static bool whisky_nt_pool_is_paged(u32 pool_type)
{
    u32 base = pool_type & 0x0fU;

    return base == WHISKY_NT_POOL_PAGED || base == 5U;
}

static bool whisky_nt_pool_is_valid_type(u32 pool_type)
{
    u32 base = pool_type & 0x0fU;
    bool valid_base = (base == 0U || base == 1U || base == 2U ||
                       base == 4U || base == 5U || base == 6U) &&
                      base < 7U;

    return valid_base &&
           !(pool_type & ~(0x0fU | WHISKY_NT_POOL_RAISE_IF_FAILURE |
                           WHISKY_NT_POOL_SESSION | WHISKY_NT_POOL_NX |
                           WHISKY_NT_POOL_COLD_ALLOCATION));
}

static bool whisky_nt_pool_is_executable(u32 pool_type)
{
    return !whisky_nt_pool_is_paged(pool_type) &&
           !(pool_type & WHISKY_NT_POOL_NX);
}

static void whisky_nt_pool_release_backing(
    struct whisky_nt_pool_allocation *allocation)
{
    if (allocation->backend == WHISKY_NT_POOL_EXECUTABLE_ARENA) {
        unsigned long flags;

        spin_lock_irqsave(&whisky_nt_pool_arena_lock, flags);
        bitmap_clear(allocation->arena->bitmap, allocation->arena_start,
                     allocation->arena_units);
        spin_unlock_irqrestore(&whisky_nt_pool_arena_lock, flags);
    } else if (allocation->backend == WHISKY_NT_POOL_EXECUTABLE) {
        vunmap(allocation->base);
        vm_unmap_aliases();
        for (unsigned int index = 0; index < allocation->page_count; ++index)
            if (allocation->pages[index])
                __free_page(allocation->pages[index]);
        kfree(allocation->pages);
    } else if (allocation->backend == WHISKY_NT_POOL_PAGES) {
        __free_pages(allocation->allocation_page, allocation->page_order);
    } else if (allocation->backend == WHISKY_NT_POOL_VMALLOC) {
        vfree(allocation->base);
    } else {
        kfree(allocation->base);
    }
    kfree(allocation);
}

static void whisky_nt_pool_release_work(struct work_struct *work)
{
    struct whisky_nt_pool_allocation *allocation =
        container_of(work, struct whisky_nt_pool_allocation, release_work);

    whisky_nt_pool_release_backing(allocation);
}

static void whisky_nt_pool_release(struct whisky_nt_pool_allocation *allocation)
{
    if ((allocation->backend == WHISKY_NT_POOL_EXECUTABLE ||
         allocation->backend == WHISKY_NT_POOL_VMALLOC) &&
        (in_atomic() || irqs_disabled())) {
        INIT_WORK(&allocation->release_work, whisky_nt_pool_release_work);
        queue_work(whisky_nt_object_wq, &allocation->release_work);
        return;
    }
    whisky_nt_pool_release_backing(allocation);
}

static void *whisky_nt_pool_allocate(u32 pool_type, size_t size, u32 tag)
{
    struct whisky_nt_pool_allocation *allocation;
    unsigned long flags;
    gfp_t gfp;
    size_t total_size;
    size_t alignment;
    bool force_vmalloc;
    u8 nt_irql;
    void *base;

    if (!size || !whisky_nt_pool_is_valid_type(pool_type))
        return NULL;
    nt_irql = whisky_nt_pool_current_irql();
    if (whisky_nt_pool_is_paged(pool_type) &&
        (nt_irql > 1 || in_atomic() || irqs_disabled())) {
        pr_emerg("whisky_ntmm: paged pool at invalid state irql=%u atomic=%u irqs_disabled=%u caller=%px caller2=%px\n",
                 nt_irql, in_atomic(), irqs_disabled(),
                 __builtin_return_address(0), __builtin_return_address(1));
        whisky_nt_bugcheck(0xA, pool_type);
        return NULL;
    }
    if (nt_irql >= 2 || in_atomic() || irqs_disabled())
        gfp = GFP_ATOMIC;
    else
        gfp = GFP_KERNEL;
    alignment = (pool_type & WHISKY_NT_POOL_CACHE_ALIGNED) ?
                SMP_CACHE_BYTES : 16;
    if (size >= PAGE_SIZE)
        alignment = PAGE_SIZE;
    force_vmalloc = alignment > 16;
    if (size > SIZE_MAX - WHISKY_NT_POOL_DATA_OFFSET ||
        size + WHISKY_NT_POOL_DATA_OFFSET >
            SIZE_MAX - (alignment - 1)) {
        return NULL;
    }
    total_size = size + WHISKY_NT_POOL_DATA_OFFSET + alignment - 1;
    allocation = kzalloc(sizeof(*allocation), gfp);
    if (!allocation) {
        return NULL;
    }
    if (whisky_nt_pool_is_executable(pool_type) &&
        (in_atomic() || irqs_disabled())) {
        base = whisky_nt_pool_arena_allocate(allocation, total_size,
                                             alignment);
        if (!base)
            goto fail;
    } else if (whisky_nt_pool_is_executable(pool_type)) {
        allocation->mapped_size = PAGE_ALIGN(total_size);
        allocation->page_count = allocation->mapped_size >> PAGE_SHIFT;
        allocation->pages = kcalloc(allocation->page_count,
                                    sizeof(*allocation->pages), gfp);
        if (!allocation->pages)
            goto fail;
        for (unsigned int index = 0; index < allocation->page_count; ++index) {
            allocation->pages[index] = alloc_page(gfp);
            if (!allocation->pages[index])
                goto fail;
        }
        base = vmap(allocation->pages, allocation->page_count, VM_MAP,
                    PAGE_KERNEL_EXEC);
        if (!base)
            goto fail;
        allocation->backend = WHISKY_NT_POOL_EXECUTABLE;
        if (whisky_nt_pool_make_executable(
                base, allocation->pages, allocation->page_count,
                allocation->mapped_size)) {
            vunmap(base);
            allocation->backend = WHISKY_NT_POOL_KMALLOC;
            goto fail;
        }
    } else if (!whisky_nt_pool_is_paged(pool_type) &&
               (in_atomic() || irqs_disabled()) && force_vmalloc) {
        unsigned int order = get_order(total_size);
        struct page *page = alloc_pages(gfp, order);

        if (!page)
            goto fail;
        base = page_address(page);
        if (!base) {
            __free_pages(page, order);
            goto fail;
        }
        allocation->backend = WHISKY_NT_POOL_PAGES;
        allocation->allocation_page = page;
        allocation->page_order = order;
    } else if (!force_vmalloc && !whisky_nt_pool_is_paged(pool_type) &&
               total_size <= KMALLOC_MAX_SIZE) {
        base = kmalloc(total_size, gfp);
        if (!base)
            goto fail;
        allocation->backend = WHISKY_NT_POOL_KMALLOC;
    } else {
        base = __vmalloc(total_size, gfp);
        if (!base)
            goto fail;
        allocation->backend = WHISKY_NT_POOL_VMALLOC;
    }
    allocation->magic = WHISKY_NT_POOL_MAGIC;
    allocation->pool_type = pool_type;
    allocation->tag = tag;
    allocation->requested_size = size;
    allocation->base = base;
    allocation->backing_size = total_size;
    allocation->user_pointer = PTR_ALIGN(
        (u8 *)base + WHISKY_NT_POOL_DATA_OFFSET, alignment);
    allocation->user_offset = (u8 *)allocation->user_pointer - (u8 *)base;
    allocation->index = (unsigned long)allocation->user_pointer >> 4;
    spin_lock_irqsave(&whisky_nt_pool_lock, flags);
    if (xa_err(xa_store(&whisky_nt_pool_allocations, allocation->index,
                        allocation, GFP_ATOMIC))) {
        spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
        whisky_nt_pool_release(allocation);
        return NULL;
    }
    spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: NT pool allocate pointer=%px size=%zu type=%08x tag=%08x\n",
                allocation->user_pointer, size, pool_type, tag);
    return allocation->user_pointer;
fail:
    if (allocation->pages) {
        for (unsigned int index = 0; index < allocation->page_count; ++index)
            if (allocation->pages[index])
                __free_page(allocation->pages[index]);
        kfree(allocation->pages);
    }
    kfree(allocation);
    return NULL;
}

static void whisky_nt_pool_free(void *pointer, u32 tag, bool tagged,
                                unsigned long return_address)
{
    struct whisky_nt_pool_allocation *allocation;
    unsigned long flags;
    unsigned long index;

    if (!pointer)
        return;
    index = (unsigned long)pointer >> 4;
    spin_lock_irqsave(&whisky_nt_pool_lock, flags);
    allocation = xa_load(&whisky_nt_pool_allocations, index);
    if (allocation && allocation->user_pointer == pointer) {
        xa_erase(&whisky_nt_pool_allocations, index);
        spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
        if (tagged && allocation->tag != tag) {
            whisky_nt_bugcheck(0xC2,
                               ((unsigned long)tag << 32) | allocation->tag);
        }
        if (whisky_nt_pool_is_paged(allocation->pool_type) &&
            (whisky_nt_pool_current_irql() > 1 || in_atomic() ||
             irqs_disabled())) {
            whisky_nt_bugcheck(0xA, allocation->pool_type);
        }
        allocation->magic = 0;
        whisky_nt_dispatch_forget_range(
            allocation->user_pointer,
            allocation->requested_size);
        whisky_nt_pool_release(allocation);
        return;
    }
    spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
    whisky_nt_log_pool_free_miss(pointer, tag, tagged, return_address);
    whisky_nt_bugcheck(0xC2, (unsigned long)pointer);
}

static void whisky_nt_pool_cleanup(void)
{
    struct whisky_nt_pool_allocation *allocation;
    unsigned long index;
    unsigned long flags;

    for (;;) {
        index = 0;
        spin_lock_irqsave(&whisky_nt_pool_lock, flags);
        allocation = xa_find(&whisky_nt_pool_allocations, &index,
                             ULONG_MAX, XA_PRESENT);
        if (allocation)
            xa_erase(&whisky_nt_pool_allocations, index);
        spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
        if (!allocation)
            break;
        allocation->magic = 0;
        whisky_nt_dispatch_forget_range(allocation->user_pointer,
                                        allocation->requested_size);
        whisky_nt_pool_release(allocation);
    }
}

static bool whisky_mi_flag_enabled(u32 flag)
{
    return (READ_ONCE(whisky_mi_flags) & flag) != 0;
}

/* Runtime policy inputs.  A value of -1 leaves user-image CFG at the PE
 * default until the native Registry/process policy exists. */
static bool whisky_cfg_kernel_enabled = true;
module_param_named(kernel_cfg, whisky_cfg_kernel_enabled, bool, 0644);
MODULE_PARM_DESC(kernel_cfg,
                 "Enable CFG enforcement for Whisky kernel images (default 1)");
static int whisky_cfg_user_override = -1;
static int whisky_param_set_user_cfg_override(const char *value,
                                              const struct kernel_param *parameter)
{
    int parsed;
    int result = kstrtoint(value, 0, &parsed);

    if (result)
        return result;
    if (parsed < -1 || parsed > 1)
        return -EINVAL;
    WRITE_ONCE(*(int *)parameter->arg, parsed);
    return 0;
}

static const struct kernel_param_ops whisky_user_cfg_override_ops = {
    .set = whisky_param_set_user_cfg_override,
    .get = param_get_int,
};
module_param_cb(user_cfg_override, &whisky_user_cfg_override_ops,
                &whisky_cfg_user_override, 0644);
MODULE_PARM_DESC(user_cfg_override,
                 "User-image CFG override: -1=PE/Windows policy, 0=off, 1=on");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
#define WHISKY_SHMEM_EMPTY_FLAGS EMPTY_VMA_FLAGS
#else
#define WHISKY_SHMEM_EMPTY_FLAGS 0UL
#endif

struct whisky_nt_image;
struct whisky_nt_rtl_query_registry_table;
struct whisky_nt_kernel_unicode_string;
struct whisky_nt_object_attributes_header;
struct whisky_nt_process;
static struct whisky_task_context *whisky_find_task_context_get(
    struct task_struct *task);
static void whisky_context_put(struct whisky_task_context *context);

struct whisky_nt_sid {
    u8 revision;
    u8 subauthority_count;
    u8 identifier_authority[6];
    __le32 subauthority[15];
} __packed;

struct whisky_nt_token {
    struct whisky_nt_object *object;
    struct rw_semaphore security_lock;
    struct whisky_nt_sid user;
    struct whisky_nt_sid groups[8];
    u32 group_attributes[8];
    unsigned int group_count;
    u64 present_privileges;
    u64 enabled_privileges;
    u64 default_privileges;
    u8 impersonation_level;
    bool primary;
};

struct whisky_nt_security_subject_context {
    struct whisky_nt_token *client_token;
    s32 impersonation_level;
    u32 padding;
    struct whisky_nt_token *primary_token;
    void *process_audit_id;
};

struct whisky_nt_type_info {
    u32 object_size;
    u32 pool_type;
    u32 default_paged_quota;
    u32 generic_read;
    u32 generic_write;
    u32 generic_execute;
    u32 generic_all;
    u32 valid_access;
    u8 security_required;
    u8 maintain_handle_count;
    u8 type_index;
    u8 reserved1;
    u32 pool_tag;
    u8 prefix[0x10];
    void *open_procedure;
    void *close_procedure;
    void *delete_procedure;
    void *parse_procedure;
    void *security_procedure;
    void *query_name_procedure;
    void *okay_to_close_procedure;
    u8 reserved3[8];
};

struct whisky_nt_type_descriptor {
    struct list_head type_list;
    struct {
        u16 length;
        u16 maximum_length;
        u32 padding;
        u16 *buffer;
    } name;
    void *default_object;
    u8 index;
    u8 reserved0[3];
    u32 total_objects;
    u32 total_handles;
    u32 high_water_objects;
    u32 high_water_handles;
    struct whisky_nt_type_info type_info;
    u64 type_lock;
    void *key;
    struct list_head callback_list;
};

#define WHISKY_NT_TYPE_NAME(name) { .length = sizeof(name) - sizeof(u16), .maximum_length = sizeof(name) - sizeof(u16), .padding = 0, .buffer = (u16 *)(name) }
static const u16 whisky_type_name_directory[] = u"Directory";
static const u16 whisky_type_name_symbolic_link[] = u"SymbolicLink";
static const u16 whisky_type_name_section[] = u"Section";
static const u16 whisky_type_name_device[] = u"Device";
static const u16 whisky_type_name_key[] = u"Key";
static const u16 whisky_type_name_token[] = u"Token";
static const u16 whisky_type_name_file[] = u"File";
static const u16 whisky_type_name_event[] = u"Event";
static const u16 whisky_type_name_thread[] = u"Thread";

static struct whisky_nt_type_descriptor whisky_type_directory = {
    .type_list = LIST_HEAD_INIT(whisky_type_directory.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_directory.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_directory),
    .index = WHISKY_NT_OBJECT_DIRECTORY,
    .type_info = {.generic_read = 0x20003, .generic_write = 0x2000c,
                  .generic_execute = 0x20003, .generic_all = 0xf000f,
                  .valid_access = 0xf000f, .type_index = WHISKY_NT_OBJECT_DIRECTORY},
};
static struct whisky_nt_type_descriptor whisky_type_symbolic_link = {
    .type_list = LIST_HEAD_INIT(whisky_type_symbolic_link.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_symbolic_link.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_symbolic_link),
    .index = WHISKY_NT_OBJECT_SYMBOLIC_LINK,
    .type_info = {.generic_read = 0x20001, .generic_write = 0x20000,
                  .generic_execute = 0x20001, .generic_all = 0xf0001,
                  .valid_access = 0xf0001,
                  .type_index = WHISKY_NT_OBJECT_SYMBOLIC_LINK},
};
static struct whisky_nt_type_descriptor whisky_type_section = {
    .type_list = LIST_HEAD_INIT(whisky_type_section.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_section.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_section),
    .index = WHISKY_NT_OBJECT_SECTION,
    .type_info = {.generic_read = 0x20005, .generic_write = 0x20002,
                  .generic_execute = 0x20008, .generic_all = 0xf001f,
                  .valid_access = 0xf001f,
                  .type_index = WHISKY_NT_OBJECT_SECTION},
};
static struct whisky_nt_type_descriptor whisky_type_device = {
    .type_list = LIST_HEAD_INIT(whisky_type_device.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_device.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_device),
    .index = WHISKY_NT_OBJECT_DEVICE,
    .type_info = {.generic_read = 0x20089, .generic_write = 0x20116,
                  .generic_execute = 0x200a0, .generic_all = 0x1f01ff,
                  .valid_access = 0x1f01ff,
                  .type_index = WHISKY_NT_OBJECT_DEVICE},
};
static struct whisky_nt_type_descriptor whisky_type_key = {
    .type_list = LIST_HEAD_INIT(whisky_type_key.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_key.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_key),
    .index = WHISKY_NT_OBJECT_KEY,
    .type_info = {.generic_read = 0x20019, .generic_write = 0x20006,
                  .generic_execute = 0x20039,
                  .generic_all = WHISKY_NT_KEY_ALL_ACCESS,
                  .valid_access = WHISKY_NT_KEY_ALL_ACCESS,
                  .type_index = WHISKY_NT_OBJECT_KEY},
};
static struct whisky_nt_type_descriptor whisky_type_token = {
    .type_list = LIST_HEAD_INIT(whisky_type_token.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_token.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_token),
    .index = WHISKY_NT_OBJECT_TOKEN,
    .type_info = {.generic_read = 0x20008, .generic_write = 0x200e0,
                  .generic_execute = 0x20000,
                  .generic_all = WHISKY_NT_TOKEN_ALL_ACCESS,
                  .valid_access = WHISKY_NT_TOKEN_ALL_ACCESS,
                  .type_index = WHISKY_NT_OBJECT_TOKEN},
};
static struct whisky_nt_type_descriptor whisky_type_file = {
    .type_list = LIST_HEAD_INIT(whisky_type_file.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_file.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_file),
    .index = 8,
    .type_info = {.generic_read = 0x120089, .generic_write = 0x120116,
                  .generic_execute = 0x1200a0, .generic_all = 0x1f01ff,
                  .valid_access = 0x1f01ff, .type_index = 8},
};
static struct whisky_nt_type_descriptor whisky_type_event = {
    .type_list = LIST_HEAD_INIT(whisky_type_event.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_event.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_event),
    .index = WHISKY_NT_OBJECT_EVENT,
    .type_info = {.generic_read = WHISKY_NT_EVENT_QUERY_STATE,
                  .generic_write = WHISKY_NT_EVENT_MODIFY_STATE,
                  .generic_execute = WHISKY_NT_EVENT_SYNCHRONIZE,
                  .generic_all = 0x001f0003U,
                  .valid_access = 0x001f0003U,
                  .type_index = WHISKY_NT_OBJECT_EVENT},
};
static struct whisky_nt_type_descriptor whisky_type_thread = {
    .type_list = LIST_HEAD_INIT(whisky_type_thread.type_list),
    .callback_list = LIST_HEAD_INIT(whisky_type_thread.callback_list),
    .name = WHISKY_NT_TYPE_NAME(whisky_type_name_thread),
    .index = WHISKY_NT_OBJECT_THREAD,
    .type_info = {.generic_read = 0x20008, .generic_write = 0x20002,
                  .generic_execute = 0x20000, .generic_all = 0x1f03ff,
                  .valid_access = 0x1f03ff,
                  .type_index = WHISKY_NT_OBJECT_THREAD},
};
static struct whisky_nt_type_descriptor *whisky_io_file_object_type =
    &whisky_type_file;
static struct whisky_nt_type_descriptor *whisky_io_device_object_type =
    &whisky_type_device;
static_assert(offsetof(struct whisky_nt_type_info, generic_read) == 0x0c);
static_assert(offsetof(struct whisky_nt_type_info, valid_access) == 0x1c);
static_assert(offsetof(struct whisky_nt_type_info, open_procedure) == 0x38);
static_assert(sizeof(struct whisky_nt_type_info) == 0x78);
static_assert(offsetof(struct whisky_nt_type_descriptor, index) == 0x28);
static_assert(offsetof(struct whisky_nt_type_descriptor, type_info) == 0x40);
static_assert(sizeof(struct whisky_nt_type_descriptor) == 0xd8);

static void WHISKY_NT_MS_ABI whisky_nt_SeLockSubjectContext(void *value);
static void WHISKY_NT_MS_ABI whisky_nt_SeUnlockSubjectContext(void *value);
static void WHISKY_NT_MS_ABI whisky_nt_KeEnterCriticalRegion(void);
static void WHISKY_NT_MS_ABI whisky_nt_KeLeaveCriticalRegion(void);

static void whisky_nt_SeLockSubjectContext_impl(void *value)
{
    struct whisky_nt_security_subject_context *subject = value;

    if (!subject)
        return;
    if (subject->primary_token) {
        whisky_nt_KeEnterCriticalRegion();
        down_read(&subject->primary_token->security_lock);
    }
    if (subject->client_token) {
        whisky_nt_KeEnterCriticalRegion();
        down_read(&subject->client_token->security_lock);
    }
}

static void whisky_nt_SeUnlockSubjectContext_impl(void *value)
{
    struct whisky_nt_security_subject_context *subject = value;

    if (!subject)
        return;
    if (subject->primary_token) {
        up_read(&subject->primary_token->security_lock);
        whisky_nt_KeLeaveCriticalRegion();
    }
    if (subject->client_token) {
        up_read(&subject->client_token->security_lock);
        whisky_nt_KeLeaveCriticalRegion();
    }
}

struct whisky_nt_object {
    refcount_t refs;
    atomic_t handles;
    struct work_struct destroy_work;
    void (*destroy)(struct whisky_nt_object *object);
    unsigned int type;
    struct whisky_nt_type_descriptor *type_descriptor;
    struct whisky_registry_value_table *registry_values;
    struct list_head namespace_node;
    struct list_head children;
    struct list_head native_owner_node;
    struct list_head native_children;
    struct list_head teardown_node;
    struct whisky_nt_object *parent;
    u16 *name;
    u16 name_length;
    u16 *target;
    u16 target_length;
    struct file *section_file;
    u64 section_size;
    unsigned int section_protection;
    unsigned long section_allocation_attributes;
    bool section_no_change;
    void *native_body;
    size_t native_body_size;
    bool native_body_embedded;
    struct whisky_nt_object *native_owner;
    struct whisky_nt_object *file_device_ref;
    bool file_cleanup_complete;
    bool file_create_succeeded;
    bool native_module_ref;
    struct list_head file_teardown_node;
    struct completion file_teardown_done;
    bool file_teardown_queued;
    u8 file_teardown_major;
    u32 file_teardown_flags;
    struct whisky_nt_object *device_upper;
    struct whisky_nt_object *device_lower;
    struct whisky_nt_object *teardown_parent;
    struct list_head native_node;
    struct hlist_node native_body_node;
    struct rcu_head native_body_rcu;
    struct list_head permanent_node;
    void (*native_destroy)(struct whisky_nt_object *object);
    struct whisky_nt_image *native_image;
    struct whisky_nt_vpb *initial_vpb;
    bool namespace_published;
    bool permanent;
    bool permanent_reference;
    bool native_initializing;
    bool native_unloading;
    bool native_delete_pending;
    bool native_creation_reference;
    bool device_detach_notifying;
    unsigned int pnp_link_users;
    atomic_t pnp_active_callbacks;
    spinlock_t dispatch_lock;
    atomic_t active_dispatches;
    atomic_t outstanding_dispatch_irps;
    atomic_t registered_irp_completions;
    void *security_descriptor;
    u32 security_descriptor_length;
};

struct whisky_nt_handle_entry {
    struct list_head pending_node;
    struct whisky_nt_object *object;
    unsigned long granted_access;
    u32 attributes;
};

struct whisky_nt_object_handle_information {
    u32 attributes;
    u32 granted_access;
};

#define WHISKY_NT_HANDLE_KERNEL_MASK 0xffffffff80000000UL
#define WHISKY_NT_HANDLE_INDEX_MAX ((1U << 29) - 1U)

struct whisky_nt_object;
struct whisky_task_context;
struct whisky_nt_path_component {
    const u16 *data;
    u16 length;
};
static void whisky_object_put(struct whisky_nt_object *object);
static struct whisky_nt_object *whisky_object_get(
    struct whisky_nt_object *object);
static struct whisky_nt_object *whisky_registry_namespace_key(
    const u16 *path, u16 path_length, bool create);
static struct whisky_nt_object *whisky_registry_namespace_key_from(
    struct whisky_nt_object *root, const u16 *path, u16 path_length,
    bool create);
static struct whisky_nt_object *whisky_alloc_native_object(
    unsigned int type, void *body, size_t body_size,
    struct whisky_nt_object *owner);
static struct whisky_task_context *whisky_alloc_task_context(void);
static void whisky_nt_system_thread_destroy(struct whisky_nt_object *object);
static struct whisky_nt_object *whisky_namespace_find_child_locked(
    struct whisky_nt_object *parent, const u16 *name, u16 name_length,
    bool case_insensitive);
static struct whisky_nt_object *whisky_registry_resolve_relative_key(
    struct whisky_nt_object *root, const u16 *path, u16 path_length);
static void whisky_namespace_publish_locked(struct whisky_nt_object *object,
                                            struct whisky_nt_object *parent,
                                            u16 *name, u16 name_length,
                                            bool permanent);
static bool whisky_object_set_permanent_locked(
    struct whisky_nt_object *object, bool permanent);
static void whisky_prune_namespace_chain(struct whisky_nt_object *object);
static struct whisky_nt_object *whisky_namespace_unpublish_locked(
    struct whisky_nt_object *object);
static int whisky_copy_kernel_unicode_string(
    const struct whisky_nt_kernel_unicode_string *source,
    u16 **buffer, u16 *length);
static int whisky_resolve_parent(
    struct whisky_nt_process *process,
    const struct whisky_nt_object_attributes_header *attributes,
    const u16 *path, u16 path_length, bool case_insensitive,
    struct whisky_nt_object **parent, u16 **leaf, u16 *leaf_length);
static int whisky_split_path(const u16 *path, u16 path_length,
                             struct whisky_nt_path_component *components,
                             unsigned int *count, bool *absolute);
static struct whisky_nt_object *whisky_resolve_path_locked(
    struct whisky_nt_object *start,
    const struct whisky_nt_path_component *components,
    unsigned int count, bool case_insensitive, bool follow_final,
    unsigned int depth);
static struct whisky_nt_object *whisky_lookup_path_locked(
    struct whisky_nt_object *start,
    const struct whisky_nt_path_component *components,
    unsigned int count, bool case_insensitive, bool follow_final,
    unsigned int depth);
static int whisky_resolve_named(
    struct whisky_nt_process *process,
    const struct whisky_nt_object_attributes_header *attributes,
    const u16 *path, u16 path_length, bool case_insensitive,
    struct whisky_nt_object **object);

struct whisky_nt_handle_table {
    struct xarray entries;
    struct mutex lock;
    u32 next_index;
};

static struct whisky_nt_handle_table whisky_kernel_handles;
static DEFINE_HASHTABLE(whisky_nt_processes, WHISKY_NTMM_TASK_HASH_BITS);
static DEFINE_SPINLOCK(whisky_nt_process_lock);
static unsigned long whisky_nt_last_process_id;
static DEFINE_MUTEX(whisky_nt_namespace_lock);
static struct whisky_nt_object *whisky_nt_root;
static struct whisky_nt_object *whisky_nt_device_directory;
static struct whisky_nt_object *whisky_nt_driver_directory;
static struct whisky_nt_object *whisky_nt_dos_directory;
static struct whisky_nt_object *whisky_nt_dos_devices_alias;
static struct whisky_nt_object *whisky_registry_root_key;
static LIST_HEAD(whisky_registry_keys);
static LIST_HEAD(whisky_nt_native_objects);
static DEFINE_HASHTABLE(whisky_nt_native_bodies, 8);
static DEFINE_SPINLOCK(whisky_nt_native_body_lock);
static DEFINE_MUTEX(whisky_nt_native_lock);
static DEFINE_SPINLOCK(whisky_nt_device_lock);
static LIST_HEAD(whisky_nt_permanent_objects);

struct whisky_nt_process {
    struct hlist_node node;
    refcount_t refs;
    struct task_struct *leader;
    unsigned long id;
    struct whisky_nt_handle_table handles;
    struct whisky_nt_token *primary_token;
    bool linked;
};

/* The public IRP layout is supplied by the Windows binary.  The metadata is
 * Whisky-owned and never overlaps that ABI-visible storage. */
#define WHISKY_NT_IRP_HEADER_SIZE 0xd0U
#define WHISKY_NT_IRP_MDL_ADDRESS_OFFSET 0x08U
#define WHISKY_NT_IRP_FLAGS_OFFSET 0x10U
#define WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET 0x18U
#define WHISKY_NT_IRP_PAGING_IO 0x02U
#define WHISKY_NT_IRP_SYNCHRONOUS_PAGING_IO 0x40U
#define WHISKY_NT_IRP_CREATE_OPERATION 0x80U
#define WHISKY_NT_IRP_CLOSE_OPERATION 0x400U
#define WHISKY_NT_IRP_DEFER_IO_COMPLETION 0x800U
#define WHISKY_NT_MDL_MAPPING_NO_WRITE 0x80000000U
#define WHISKY_NT_MDL_MAPPING_NO_EXECUTE 0x40000000U
#define WHISKY_NT_IRP_STACK_SIZE  0x48U
#define WHISKY_NT_IRP_HASH_BITS   8U

struct whisky_nt_irp_completion_scope {
    struct task_struct *task;
};

struct whisky_nt_apc_entry {
    struct list_head node;
    void *apc;
    struct whisky_nt_image *kernel_image;
    struct whisky_nt_image *rundown_image;
    struct whisky_nt_image *normal_image;
    struct whisky_nt_irp_meta *completion_irp;
};

enum whisky_nt_irp_state {
    WHISKY_IRP_ACTIVE,
    WHISKY_IRP_COMPLETING,
    WHISKY_IRP_COMPLETE,
    WHISKY_IRP_FREED,
    WHISKY_IRP_DEFERRED,
    WHISKY_IRP_RESETTING,
};

struct whisky_nt_irp_meta {
    struct hlist_node node;
    void *irp;
    size_t allocation_size;
    u8 stack_count;
    refcount_t refs;
    spinlock_t lock;
    enum whisky_nt_irp_state state;
    const struct whisky_nt_irp_completion_scope *completion_scope;
    bool owned_allocation;
    bool pending;
    bool associated;
    bool completion_deferred;
    u8 deferred_priority_boost;
    void *system_buffer;
    void *user_buffer;
    u32 buffer_length;
    bool buffered_io;
    bool fsd_request;
    struct whisky_task_context *requestor;
    struct list_head requestor_node;
    bool requestor_cancel_issued;
    bool requestor_disassociated;
    bool finalizing;
    bool fsd_module_ref;
    struct mm_struct *requestor_mm;
    struct whisky_nt_apc_entry completion_apc;
    struct whisky_nt_file_object_layout *completion_file;
    void *completion_auxiliary;
    struct whisky_nt_image *page_write_image;
    u8 completion_increment;
    struct whisky_nt_irp_meta *master_meta;
    atomic_t associated_count;
    struct list_head device_references;
    struct list_head completions;
};

struct whisky_nt_irp_device_reference {
    struct list_head node;
    struct whisky_nt_object *object;
    struct whisky_nt_image *completion_image;
};

struct whisky_nt_irp_completion {
    struct list_head node;
    struct whisky_nt_object *device;
    struct whisky_nt_image *image;
    u8 *stack;
    void *routine;
    void *context;
    u8 invoke_flags;
};

static DEFINE_HASHTABLE(whisky_nt_irps, WHISKY_NT_IRP_HASH_BITS);
static DEFINE_SPINLOCK(whisky_nt_irp_lock);
static atomic_t whisky_nt_irp_completion_timeout = ATOMIC_INIT(0);
static DEFINE_SPINLOCK(whisky_nt_cancel_lock);
static DEFINE_PER_CPU(unsigned long, whisky_nt_cancel_irq_flags);
static DEFINE_PER_CPU(bool, whisky_nt_cancel_lock_held);

struct whisky_nt_image_export;
struct whisky_nt_import_record;

struct whisky_nt_kernel_unicode_string {
    u16 length;
    u16 maximum_length;
    u32 padding;
    u16 *buffer;
};

struct whisky_nt_image {
    struct list_head node;
    struct rcu_head deferred_free_rcu;
    struct work_struct deferred_free_work;
    refcount_t refs;
    atomic_t callback_users;
    atomic_t execution_users;
    bool published;
    u64 id;
    struct page **pages;
    unsigned long *executable_pages;
    unsigned int page_count;
    void *mapping;
    size_t mapped_size;
    u32 image_size;
    u64 preferred_base;
    u32 entry_rva;
    u32 exception_rva;
    u32 exception_size;
    bool exception_registered;
    u32 machine;
    u32 import_count;
    u32 unresolved_imports;
    u32 resolved_imports;
    u32 guard_cf_count;
    u32 guard_cf_stride;
    u64 guard_cf_table_rva;
    u32 guard_cf_flags;
    bool executable;
    bool security_cookie_initialized;
    bool guard_cf_table_validated;
    bool guard_cf_targets_installed;
    bool kernel_image;
    bool pageable;
    bool entry_executable;
    char *module_name;
    char *image_path;
    bool export_provider;
    struct whisky_nt_image_export *exports;
    u32 export_count;
    struct whisky_nt_import_record *imports;
    u32 import_record_count;
    struct whisky_nt_image **dependencies;
    u32 dependency_count;
    struct page **thunk_pages;
    unsigned int thunk_page_count;
    void *thunk_mapping;
    size_t thunk_mapped_size;
    u32 thunk_count;
};

struct whisky_nt_image_export {
    char *name;
    char *forward_target;
    u32 ordinal;
    u32 rva;
    bool function;
    bool forwarder;
};

struct whisky_nt_import_record {
    struct whisky_nt_image *owner;
    u32 iat_rva;
    char *module_name;
    char *symbol_name;
    u16 ordinal;
    bool by_ordinal;
    bool implemented;
};

#define WHISKY_NT_DRIVER_MAJOR_FUNCTIONS 28U
#define WHISKY_NT_DRIVER_OBJECT_SIZE 0x150U
#define WHISKY_NT_DEVICE_OBJECT_SIZE 0x150U
#define WHISKY_NT_DO_EXCLUSIVE 0x00000008U
#define WHISKY_NT_DO_DEVICE_INITIALIZING 0x00000080U
#define WHISKY_NT_DO_ATTACHMENT_INHERITED 0x08000000U
#define WHISKY_NT_DOE_UNLOAD_PENDING 0x00000001U
#define WHISKY_NT_DOE_DELETE_PENDING 0x00000002U
#define WHISKY_NT_DOE_REMOVE_PENDING 0x00000004U
#define WHISKY_NT_DOE_REMOVE_PROCESSED 0x00000008U
#define WHISKY_NT_DOE_START_PENDING 0x00000010U
#define WHISKY_NT_DOE_ATTACH_BLOCKED 0x0000000fU
#define WHISKY_NT_FILE_AUTOGENERATED_DEVICE_NAME 0x80U
#define WHISKY_NT_DRIVER_ALLOCATION_SIZE 0x1a0U

struct whisky_nt_driver_object_layout {
    u16 type;
    u16 size;
    u32 padding0;
    void *device_object;
    u32 flags;
    u32 padding1;
    void *driver_start;
    u32 driver_size;
    u32 padding2;
    void *driver_section;
    void *driver_extension;
    struct whisky_nt_kernel_unicode_string driver_name;
    void *hardware_database;
    void *fast_io_dispatch;
    void *driver_init;
    void *driver_start_io;
    void *driver_unload;
    void *major_function[WHISKY_NT_DRIVER_MAJOR_FUNCTIONS];
};

struct whisky_nt_driver_extension_layout {
    void *driver_object;
    void *add_device;
    u32 count;
    u32 padding;
    struct whisky_nt_kernel_unicode_string service_key_name;
    u8 reserved[0x28];
};

struct whisky_nt_driver_reinitialization {
    struct list_head node;
    struct whisky_nt_object *driver_object;
    void *routine;
    void *context;
};
static_assert(offsetof(struct whisky_nt_driver_reinitialization,
                       driver_object) == 0x10);
static_assert(offsetof(struct whisky_nt_driver_reinitialization, routine) ==
              0x18);
static_assert(offsetof(struct whisky_nt_driver_reinitialization, context) ==
              0x20);
static_assert(sizeof(struct whisky_nt_driver_reinitialization) == 0x28);

static LIST_HEAD(whisky_nt_driver_reinitializations);
static LIST_HEAD(whisky_nt_boot_reinitializations);
static DEFINE_SPINLOCK(whisky_nt_driver_reinitialization_lock);

struct whisky_nt_device_object_extension_layout {
    u32 type;
    u32 padding0;
    void *device_object;
    u32 flags;
    u32 padding1;
    u64 power_extension;
    u32 extension_flags;
    u32 padding2;
    void *device_node;
    void *attached_to;
    u8 reserved38[0x38];
};

struct whisky_nt_device_queue {
    u16 type;
    u16 size;
    struct list_head entries;
    u64 lock;
    u64 busy;
};

struct whisky_nt_vpb {
    u16 type;
    u16 size;
    u16 flags;
    u16 volume_label_length;
    void *volume_device;
    void *real_device;
    u32 serial_number;
    u32 reference_count;
    u16 volume_label[32];
};

struct whisky_nt_file_extension_layout {
    u8 reserved[0x10];
    struct whisky_nt_device_object_layout **target_device;
};

struct whisky_nt_file_object_layout {
    u16 type;
    u16 size;
    u32 padding;
    struct whisky_nt_device_object_layout *device;
    struct whisky_nt_vpb *vpb;
    void *fs_context;
    void *fs_context2;
    void *section_object_pointer;
    void *private_cache_map;
    u32 final_status;
    u32 padding2;
    struct whisky_nt_file_object_layout *related_file;
    u8 lock_operation;
    u8 delete_pending;
    u8 read_access;
    u8 write_access;
    u8 delete_access;
    u8 shared_read;
    u8 shared_write;
    u8 shared_delete;
    u32 flags;
    u32 padding3;
    struct whisky_nt_kernel_unicode_string file_name;
    s64 current_byte_offset;
    u32 waiters;
    u32 busy;
    void *last_lock;
    u8 lock[0x18];
    u8 event[0x18];
    void *completion_context;
    u64 irp_list_lock;
    struct list_head irp_list;
    struct whisky_nt_file_extension_layout *extension;
};

struct whisky_nt_device_object_layout {
    u16 type;
    u16 size;
    u32 reference_count;
    void *driver_object;
    void *next_device;
    void *attached_device;
    void *current_irp;
    void *timer;
    u32 flags;
    u32 characteristics;
    struct whisky_nt_vpb *vpb;
    void *device_extension;
    u32 device_type;
    u8 stack_size;
    union {
        struct list_head wait_queue;
        u8 wait_context_block[0x48];
    } queue;
    u32 alignment_requirement;
    u32 padding9c;
    struct whisky_nt_device_queue device_queue;
    u8 dpc[0x40];
    u32 active_thread_count;
    u32 padding10c;
    void *security_descriptor;
    u8 device_lock[0x18];
    u16 sector_size;
    u16 spare1;
    u32 padding134;
    void *device_object_extension;
    u8 reserved140[0x10];
};

static_assert(offsetof(struct whisky_nt_driver_object_layout, device_object) == 0x8);
static_assert(offsetof(struct whisky_nt_driver_object_layout, driver_start) == 0x18);
static_assert(offsetof(struct whisky_nt_driver_object_layout, driver_extension) == 0x30);
static_assert(offsetof(struct whisky_nt_driver_object_layout, driver_name) == 0x38);
static_assert(offsetof(struct whisky_nt_driver_object_layout, driver_init) == 0x58);
static_assert(offsetof(struct whisky_nt_driver_object_layout, driver_unload) == 0x68);
static_assert(offsetof(struct whisky_nt_driver_object_layout, major_function) == 0x70);
static_assert(sizeof(struct whisky_nt_driver_object_layout) == WHISKY_NT_DRIVER_OBJECT_SIZE);
static_assert(offsetof(struct whisky_nt_driver_extension_layout,
                       service_key_name) == 0x18);
static_assert(sizeof(struct whisky_nt_driver_extension_layout) == 0x50);
static_assert(offsetof(struct whisky_nt_device_object_layout, driver_object) == 0x8);
static_assert(offsetof(struct whisky_nt_device_object_layout, attached_device) == 0x18);
static_assert(offsetof(struct whisky_nt_device_object_layout, flags) == 0x30);
static_assert(offsetof(struct whisky_nt_device_object_layout, device_extension) == 0x40);
static_assert(offsetof(struct whisky_nt_device_object_layout, device_type) == 0x48);
static_assert(offsetof(struct whisky_nt_device_object_layout, stack_size) == 0x4c);
static_assert(offsetof(struct whisky_nt_device_object_layout, queue) == 0x50);
static_assert(offsetof(struct whisky_nt_device_object_layout, alignment_requirement) == 0x98);
static_assert(offsetof(struct whisky_nt_device_object_layout, device_queue) == 0xa0);
static_assert(offsetof(struct whisky_nt_device_object_layout, device_lock) == 0x118);
static_assert(offsetof(struct whisky_nt_device_object_layout, sector_size) == 0x130);
static_assert(offsetof(struct whisky_nt_device_object_layout, spare1) == 0x132);
static_assert(offsetof(struct whisky_nt_device_object_layout, device_object_extension) == 0x138);
static_assert(sizeof(struct whisky_nt_device_object_layout) == WHISKY_NT_DEVICE_OBJECT_SIZE);
static_assert(offsetof(struct whisky_nt_device_object_extension_layout,
                        device_object) == 0x8);
static_assert(sizeof(struct whisky_nt_device_object_extension_layout) == 0x70);
static_assert(offsetof(struct whisky_nt_device_object_extension_layout, device_node) == 0x28);
static_assert(offsetof(struct whisky_nt_device_object_extension_layout, attached_to) == 0x30);
static_assert(sizeof(struct whisky_nt_device_queue) == 0x28);
static_assert(sizeof(struct whisky_nt_vpb) == 0x60);
static_assert(sizeof(struct whisky_nt_file_object_layout) == 0xd8);
static_assert(offsetof(struct whisky_nt_file_object_layout, flags) == 0x50);
static_assert(offsetof(struct whisky_nt_file_object_layout, event) == 0x98);
static_assert(offsetof(struct whisky_nt_file_object_layout, extension) == 0xd0);

static LIST_HEAD(whisky_nt_images);
static DEFINE_MUTEX(whisky_nt_image_lock);
static DEFINE_SPINLOCK(whisky_nt_image_callback_lock);
static atomic64_t whisky_nt_image_id = ATOMIC64_INIT(1);
static atomic_t whisky_nt_driver_object_number = ATOMIC_INIT(0);
static atomic_t whisky_nt_device_object_number = ATOMIC_INIT(0);


static u32 whisky_map_generic_mask(u32 access, const u32 mapping[4])
{
    for (unsigned int index = 0; index < 4; ++index) {
        if (access & BIT(31 - index))
            access |= mapping[index];
    }
    return access & 0x0fffffffU;
}

struct whisky_nt_security_descriptor_relative {
    u8 revision;
    u8 sbz1;
    u16 control;
    u32 owner;
    u32 group;
    u32 sacl;
    u32 dacl;
} __packed;

struct whisky_nt_security_descriptor_absolute {
    u8 revision;
    u8 sbz1;
    u16 control;
    u32 padding;
    u64 owner;
    u64 group;
    u64 sacl;
    u64 dacl;
};

static_assert(offsetof(struct whisky_nt_security_descriptor_absolute, owner) == 0x08);
static_assert(offsetof(struct whisky_nt_security_descriptor_absolute, dacl) == 0x20);
static_assert(sizeof(struct whisky_nt_security_descriptor_absolute) == 0x28);

#define WHISKY_NT_SD_DACL_PRESENT 0x0004U
#define WHISKY_NT_ACE_INHERIT_ONLY 0x08U
#define WHISKY_NT_OWNER_IMPLICIT_ACCESS 0x00060000U
#define WHISKY_NT_WRITE_OWNER 0x00080000U
#define WHISKY_NT_ACCESS_SYSTEM_SECURITY 0x01000000U
#define WHISKY_NT_MAXIMUM_ALLOWED 0x02000000U
#define WHISKY_NT_STANDARD_RIGHTS_MASK 0x001f0000U
#define WHISKY_NT_GROUP_ENABLED 0x00000004U
#define WHISKY_NT_GROUP_USE_FOR_DENY_ONLY 0x00000010U

struct whisky_nt_acl_header {
    u8 revision;
    u8 sbz1;
    u16 size;
    u16 ace_count;
    u16 sbz2;
} __packed;

struct whisky_nt_ace_header {
    u8 type;
    u8 flags;
    u16 size;
    u32 mask;
} __packed;

static bool whisky_nt_ace_sid(const u8 *ace, u16 ace_size, const u8 **sid,
                              u32 *sid_length)
{
    u32 offset = sizeof(struct whisky_nt_ace_header);
    u8 type = ace[0];

    if (type == 5 || type == 6 || type == 7 || type == 8 ||
        type == 11 || type == 12) {
        u32 object_flags;

        if (ace_size < offset + sizeof(object_flags))
            return false;
        object_flags = get_unaligned_le32(ace + offset);
        offset += sizeof(object_flags);
        if (object_flags & 1)
            offset += 16;
        if (object_flags & 2)
            offset += 16;
    }
    if (offset + 8 > ace_size)
        return false;
    *sid = ace + offset;
    if ((*sid)[0] != 1 || (*sid)[1] > 15)
        return false;
    *sid_length = 8 + (*sid)[1] * sizeof(__le32);
    return offset + *sid_length <= ace_size;
}

static bool whisky_nt_acl_valid(const struct whisky_nt_acl_header *acl,
                                u32 length)
{
    const u8 *cursor = (const u8 *)acl + sizeof(*acl);
    u32 remaining;

    if (length < sizeof(*acl) || acl->size < sizeof(*acl) ||
        acl->size > length || (acl->revision != 2 && acl->revision != 4))
        return false;
    remaining = acl->size - sizeof(*acl);
    for (u16 index = 0; index < acl->ace_count; ++index) {
        const struct whisky_nt_ace_header *ace = (const void *)cursor;
        const u8 *sid;
        u32 sid_length;

        if (remaining < sizeof(*ace) || ace->size > remaining ||
            ace->size < sizeof(*ace) + 8 ||
            !whisky_nt_ace_sid(cursor, ace->size, &sid, &sid_length))
            return false;
        cursor += ace->size;
        remaining -= ace->size;
    }
    return true;
}

static bool whisky_nt_security_descriptor_valid(const void *descriptor,
                                                 u32 length)
{
    const struct whisky_nt_security_descriptor_relative *sd = descriptor;

    if (!descriptor || length < sizeof(*sd) ||
        sd->revision != WHISKY_NT_SECURITY_DESCRIPTOR_REVISION ||
        !(sd->control & WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE))
        return false;
    for (unsigned int index = 0; index < 4; ++index) {
        u32 offset = index == 0 ? sd->owner : index == 1 ? sd->group :
                     index == 2 ? sd->sacl : sd->dacl;

        if (offset && (offset < sizeof(*sd) || offset >= length))
            return false;
        if (offset && index < 2) {
            const u8 *sid = (const u8 *)descriptor + offset;
            u32 sid_length;

            if (length - offset < 8 || sid[0] != 1 || sid[1] > 15)
                return false;
            sid_length = 8 + sid[1] * sizeof(__le32);
            if (sid_length > length || offset > length - sid_length)
                return false;
        }
    }
    for (unsigned int index = 0; index < 2; ++index) {
        u32 offset = index ? sd->dacl : sd->sacl;

        if (offset) {
            const struct whisky_nt_acl_header *acl =
                (const void *)((const u8 *)descriptor + offset);

            if (!whisky_nt_acl_valid(acl, length - offset))
                return false;
        }
    }
    return true;
}

static int whisky_nt_security_descriptor_size(const void *descriptor,
                                               u32 *length_out)
{
    struct whisky_nt_security_descriptor_relative sd;
    u32 length = sizeof(sd);

    if (!descriptor || !length_out ||
        copy_from_kernel_nofault(&sd, descriptor, sizeof(sd)) ||
        sd.revision != WHISKY_NT_SECURITY_DESCRIPTOR_REVISION ||
        !(sd.control & WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE))
        return -EINVAL;
    for (unsigned int index = 0; index < 4; ++index) {
        u32 offset = index == 0 ? sd.owner : index == 1 ? sd.group :
                     index == 2 ? sd.sacl : sd.dacl;

        if (offset < sizeof(sd) && offset)
            return -EINVAL;
        if (offset && index < 2) {
            u8 sid_header[8];
            u32 sid_length;

            if (copy_from_kernel_nofault(sid_header,
                    (const u8 *)descriptor + offset, sizeof(sid_header)) ||
                sid_header[0] != 1 || sid_header[1] > 15)
                return -EINVAL;
            sid_length = 8 + sid_header[1] * sizeof(__le32);
            if (offset > U32_MAX - sid_length)
                return -EINVAL;
            length = max(length, offset + sid_length);
        }
    }
    for (unsigned int index = 0; index < 2; ++index) {
        u32 offset = index ? sd.dacl : sd.sacl;
        struct whisky_nt_acl_header acl;

        if (!offset)
            continue;
        if (offset < sizeof(sd) ||
            copy_from_kernel_nofault(&acl, (const u8 *)descriptor + offset,
                                     sizeof(acl)) ||
            (acl.revision != 2 && acl.revision != 4) ||
            acl.size < sizeof(acl) || acl.size > 0x10000 ||
            offset > U32_MAX - acl.size)
            return -EINVAL;
        length = max(length, offset + acl.size);
    }
    if (length > 0x10000)
        return -EINVAL;
    *length_out = length;
    return 0;
}

static int whisky_nt_capture_security_descriptor(u64 source, void **copy_out,
                                                  u32 *length_out)
{
    struct whisky_nt_security_descriptor_absolute absolute;
    struct whisky_nt_security_descriptor_relative relative;
    void *copy;
    u8 *output;
    u32 length = sizeof(relative);
    u64 pointers[4];
    u32 offsets[4] = {};
    u32 component_lengths[4] = {};

    *copy_out = NULL;
    *length_out = 0;
    if (!source)
        return 0;
    if (copy_from_user(&relative, (void __user *)(uintptr_t)source,
                       sizeof(relative)))
        return -EFAULT;
    if (relative.revision != WHISKY_NT_SECURITY_DESCRIPTOR_REVISION)
        return -EINVAL;
    if (relative.control & WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE) {
        struct whisky_nt_security_descriptor_relative header = relative;
        u32 component_offsets[4];

        component_offsets[0] = header.owner;
        component_offsets[1] = header.group;
        component_offsets[2] = header.sacl;
        component_offsets[3] = header.dacl;
        for (unsigned int index = 0; index < ARRAY_SIZE(component_offsets);
             ++index) {
            u32 offset = component_offsets[index];

            if (!offset)
                continue;
            if (offset < sizeof(header) || offset >= 0x10000)
                return -EINVAL;
            if (index < 2) {
                u8 sid_header[8];

                if (copy_from_user(sid_header,
                        (void __user *)(uintptr_t)(source + offset),
                        sizeof(sid_header)) || sid_header[0] != 1 ||
                    sid_header[1] > 15)
                    return -EINVAL;
                length = max_t(u32, length, offset + 8 +
                               sid_header[1] * sizeof(__le32));
            } else {
                struct whisky_nt_acl_header acl;

                if (copy_from_user(&acl,
                        (void __user *)(uintptr_t)(source + offset),
                        sizeof(acl)) || acl.size < sizeof(acl) ||
                    acl.size > 0x10000 || offset > U32_MAX - acl.size)
                    return -EINVAL;
                length = max_t(u32, length, offset + acl.size);
            }
        }
        if (length > 0x10000)
            return -EINVAL;
        copy = memdup_user((void __user *)(uintptr_t)source, length);
        if (IS_ERR(copy))
            return PTR_ERR(copy);
        if (!whisky_nt_security_descriptor_valid(copy, length)) {
            kfree(copy);
            return -EINVAL;
        }
        *copy_out = copy;
        *length_out = length;
        return 0;
    }
    if (copy_from_user(&absolute, (void __user *)(uintptr_t)source,
                       sizeof(absolute)))
        return -EFAULT;
    if (absolute.revision != WHISKY_NT_SECURITY_DESCRIPTOR_REVISION ||
        (absolute.control & WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE))
        return -EINVAL;
    pointers[0] = absolute.owner;
    pointers[1] = absolute.group;
    pointers[2] = absolute.sacl;
    pointers[3] = absolute.dacl;
    for (unsigned int index = 0; index < ARRAY_SIZE(pointers); ++index) {
        if (!pointers[index])
            continue;
        if (index < 2) {
            u8 sid_header[8];

            if (copy_from_user(sid_header,
                    (void __user *)(uintptr_t)pointers[index],
                    sizeof(sid_header)) || sid_header[0] != 1 ||
                sid_header[1] > 15)
                return -EINVAL;
            component_lengths[index] = 8 + sid_header[1] * sizeof(__le32);
        } else {
            struct whisky_nt_acl_header acl;

            if (copy_from_user(&acl,
                    (void __user *)(uintptr_t)pointers[index], sizeof(acl)) ||
                acl.size < sizeof(acl) || acl.size > 0x10000)
                return -EINVAL;
            component_lengths[index] = acl.size;
        }
        offsets[index] = ALIGN(length, 4);
        if (offsets[index] > U32_MAX - component_lengths[index])
            return -EINVAL;
        length = offsets[index] + component_lengths[index];
    }
    copy = kzalloc(length, GFP_KERNEL);
    if (!copy)
        return -ENOMEM;
    output = copy;
    relative.revision = absolute.revision;
    relative.sbz1 = absolute.sbz1;
    relative.control = absolute.control | WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE;
    relative.owner = offsets[0];
    relative.group = offsets[1];
    relative.sacl = offsets[2];
    relative.dacl = offsets[3];
    memcpy(output, &relative, sizeof(relative));
    for (unsigned int index = 0; index < ARRAY_SIZE(pointers); ++index) {
        if (component_lengths[index] &&
            copy_from_user(output + offsets[index],
                (void __user *)(uintptr_t)pointers[index],
                component_lengths[index])) {
            kfree(copy);
            return -EFAULT;
        }
    }
    if (!whisky_nt_security_descriptor_valid(copy, length)) {
        kfree(copy);
        return -EINVAL;
    }
    *copy_out = copy;
    *length_out = length;
    return 0;
}

static bool whisky_nt_token_sid_state(const struct whisky_nt_token *token,
                                      const u8 *sid, u32 sid_length,
                                      bool *deny_only)
{
    if (deny_only)
        *deny_only = false;
    if (!token)
        return false;
    if (sid_length == 8 + token->user.subauthority_count * sizeof(__le32) &&
        !memcmp(sid, &token->user, sid_length))
        return true;
    for (unsigned int index = 0; index < token->group_count; ++index)
        if (sid_length == 8 + token->groups[index].subauthority_count *
                                     sizeof(__le32) &&
            !memcmp(sid, &token->groups[index], sid_length)) {
            u32 attributes = token->group_attributes[index];

            if (attributes & WHISKY_NT_GROUP_USE_FOR_DENY_ONLY) {
                if (deny_only)
                    *deny_only = true;
                return true;
            }
            return !!(attributes & WHISKY_NT_GROUP_ENABLED);
        }
    return false;
}

static bool whisky_nt_owner_rights_sid(const u8 *sid, u32 length)
{
    static const u8 owner_rights[] = {1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0};

    return length == sizeof(owner_rights) && !memcmp(sid, owner_rights, length);
}

static bool whisky_nt_dacl_has_owner_rights(const struct whisky_nt_acl_header *acl)
{
    const u8 *cursor = (const u8 *)(acl + 1);

    for (u16 index = 0; index < acl->ace_count; ++index) {
        const struct whisky_nt_ace_header *ace = (const void *)cursor;
        const u8 *sid;
        u32 length;

        if (!(ace->flags & WHISKY_NT_ACE_INHERIT_ONLY) &&
            whisky_nt_ace_sid(cursor, ace->size, &sid, &length) &&
            whisky_nt_owner_rights_sid(sid, length))
            return true;
        cursor += ace->size;
    }
    return false;
}

struct whisky_nt_luid_and_attributes {
    u32 low_part;
    s32 high_part;
    u32 attributes;
};

struct whisky_nt_privilege_set {
    u32 privilege_count;
    u32 control;
    struct whisky_nt_luid_and_attributes privileges[];
};

struct whisky_nt_token_privileges {
    u32 count;
    struct whisky_nt_luid_and_attributes entries[];
};

struct whisky_nt_access_privileges {
    bool security;
    u32 ownership_luid;
};

static bool whisky_nt_token_privilege_enabled(
    const struct whisky_nt_token *token, u32 low_part, s32 high_part)
{
    return !high_part && low_part < 64 &&
           (token->enabled_privileges & BIT_ULL(low_part));
}

static bool whisky_nt_grant_system_security(
    const struct whisky_nt_token *token, u32 *desired, u32 *granted,
    struct whisky_nt_access_privileges *used)
{
    if (!(*desired & WHISKY_NT_ACCESS_SYSTEM_SECURITY))
        return true;
    if (!whisky_nt_token_privilege_enabled(
            token, WHISKY_NT_SE_PRIVILEGE_SECURITY_LUID, 0))
        return false;
    *desired &= ~WHISKY_NT_ACCESS_SYSTEM_SECURITY;
    *granted |= WHISKY_NT_ACCESS_SYSTEM_SECURITY;
    used->security = true;
    return true;
}

static bool whisky_nt_dacl_access_check(const struct whisky_nt_acl_header *acl,
                                        const u8 *owner,
                                        const struct whisky_nt_token *token,
                                        u32 desired, u32 maximum_mask,
                                        u32 previously_granted, u32 *granted,
                                        struct whisky_nt_access_privileges *used)
{
    const u8 *cursor;
    u32 required = desired & ~WHISKY_NT_MAXIMUM_ALLOWED;
    u32 granted_mask = previously_granted;
    u32 remaining;
    bool maximum_allowed = !!(desired & WHISKY_NT_MAXIMUM_ALLOWED);
    bool deny_only_owner = false;
    bool is_owner;

    if (!acl) {
        *granted = granted_mask | required |
                   (maximum_allowed ?
                    maximum_mask & ~WHISKY_NT_ACCESS_SYSTEM_SECURITY : 0);
        return true;
    }
    if ((required & WHISKY_NT_WRITE_OWNER) &&
        !(granted_mask & WHISKY_NT_WRITE_OWNER)) {
        if (whisky_nt_token_privilege_enabled(
                token, WHISKY_NT_SE_PRIVILEGE_TAKE_OWNERSHIP_LUID, 0))
            used->ownership_luid = WHISKY_NT_SE_PRIVILEGE_TAKE_OWNERSHIP_LUID;
        else if (whisky_nt_token_privilege_enabled(
                     token, WHISKY_NT_SE_PRIVILEGE_RELABEL_LUID, 0))
            used->ownership_luid = WHISKY_NT_SE_PRIVILEGE_RELABEL_LUID;
        if (used->ownership_luid)
            granted_mask |= WHISKY_NT_WRITE_OWNER;
    }
    is_owner = owner && whisky_nt_token_sid_state(
        token, owner, 8 + owner[1] * sizeof(__le32), &deny_only_owner) &&
        !deny_only_owner;
    if (is_owner && (maximum_allowed ||
                     (required & WHISKY_NT_OWNER_IMPLICIT_ACCESS)) &&
        !whisky_nt_dacl_has_owner_rights(acl))
        granted_mask |= WHISKY_NT_OWNER_IMPLICIT_ACCESS &
                        (maximum_allowed ? U32_MAX : required);
    required &= ~granted_mask;
    remaining = maximum_allowed ?
                ~(granted_mask | WHISKY_NT_ACCESS_SYSTEM_SECURITY) : required;
    cursor = (const u8 *)acl + sizeof(*acl);
    for (u16 index = 0; index < acl->ace_count; ++index) {
        const struct whisky_nt_ace_header *ace = (const void *)cursor;
        const u8 *sid;
        u32 sid_length;

        if (ace->size < sizeof(*ace) + 8 ||
            cursor + ace->size > (const u8 *)acl + acl->size)
            return false;
        if (ace->flags & WHISKY_NT_ACE_INHERIT_ONLY)
            goto next_ace;
        if (!whisky_nt_ace_sid(cursor, ace->size, &sid, &sid_length))
            return false;
        {
            bool deny_only = false;

            if (whisky_nt_owner_rights_sid(sid, sid_length) ? !is_owner :
                !whisky_nt_token_sid_state(token, sid, sid_length, &deny_only))
                goto next_ace;
            if (ace->type == 1) {
                u32 denied = ace->mask & remaining;

                if (denied & required)
                    return false;
                remaining &= ~denied;
            } else if (ace->type == 0 && !deny_only) {
                u32 newly_granted = ace->mask & remaining;

                granted_mask |= newly_granted;
                remaining &= ~newly_granted;
                required &= ~newly_granted;
            }
        }
next_ace:
        cursor += ace->size;
    }
    if (required || (maximum_allowed && !granted_mask))
        return false;
    *granted = granted_mask;
    return true;
}

static bool whisky_nt_security_access_check(const void *descriptor, u32 length,
                                            const struct whisky_nt_token *token,
                                            u32 desired, u32 maximum_mask,
                                            u32 previously_granted,
                                            u32 *granted,
                                            struct whisky_nt_access_privileges *used)
{
    const struct whisky_nt_security_descriptor_relative *sd = descriptor;
    const struct whisky_nt_acl_header *acl = NULL;
    const u8 *owner = NULL;

    if (!whisky_nt_security_descriptor_valid(descriptor, length))
        return false;
    if ((sd->control & WHISKY_NT_SD_DACL_PRESENT) && sd->dacl)
        acl = (const void *)((const u8 *)descriptor + sd->dacl);
    if (sd->owner)
        owner = (const u8 *)descriptor + sd->owner;
    return whisky_nt_dacl_access_check(acl, owner, token, desired, maximum_mask,
                                       previously_granted, granted, used);
}

static bool whisky_nt_kernel_security_access_check(
    const void *descriptor, const struct whisky_nt_token *token, u32 desired,
    u32 maximum_mask, u32 previously_granted, u32 *granted,
    struct whisky_nt_access_privileges *used)
{
    struct whisky_nt_security_descriptor_absolute absolute;
    const struct whisky_nt_acl_header *acl = NULL;
    struct whisky_nt_acl_header header;
    u8 owner_sid[sizeof(struct whisky_nt_sid)];
    const u8 *owner = NULL;
    u32 length;

    if (copy_from_kernel_nofault(&absolute, descriptor, 4) ||
        absolute.revision != WHISKY_NT_SECURITY_DESCRIPTOR_REVISION)
        return false;
    if (absolute.control & WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE) {
        if (whisky_nt_security_descriptor_size(descriptor, &length))
            return false;
        return whisky_nt_security_access_check(descriptor, length, token,
                                                desired, maximum_mask,
                                                previously_granted, granted,
                                                used);
    }
    if (absolute.control & WHISKY_NT_SD_DACL_PRESENT) {
        if (copy_from_kernel_nofault(&absolute.dacl,
                (const u8 *)descriptor + offsetof(typeof(absolute), dacl),
                sizeof(absolute.dacl)))
            return false;
        acl = (const void *)(uintptr_t)absolute.dacl;
        if (acl && (copy_from_kernel_nofault(&header, acl, sizeof(header)) ||
                    !whisky_nt_acl_valid(acl, header.size)))
            return false;
    }
    if (copy_from_kernel_nofault(&absolute.owner,
            (const u8 *)descriptor + offsetof(typeof(absolute), owner),
            sizeof(absolute.owner)))
        return false;
    if (absolute.owner) {
        const void *source = (const void *)(uintptr_t)absolute.owner;
        u8 sid_header[8];

        if (copy_from_kernel_nofault(sid_header, source, sizeof(sid_header)) ||
            sid_header[0] != 1 || sid_header[1] > 15)
            return false;
        if (copy_from_kernel_nofault(owner_sid, source,
                         sizeof(sid_header) + sid_header[1] * sizeof(__le32)))
            return false;
        if (memcmp(owner_sid, sid_header, sizeof(sid_header)))
            return false;
        owner = owner_sid;
    }
    return whisky_nt_dacl_access_check(acl, owner, token, desired, maximum_mask,
                                       previously_granted, granted, used);
}

static struct whisky_nt_privilege_set *whisky_nt_used_privilege_set(
    const struct whisky_nt_access_privileges *used)
{
    struct whisky_nt_privilege_set *set;
    u32 count = used->security + !!used->ownership_luid;

    set = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                  struct_size(set, privileges, count),
                                  0x72506553U);
    if (!set)
        return NULL;
    set->privilege_count = 0;
    set->control = 0;
    if (used->security)
        set->privileges[set->privilege_count++] =
            (struct whisky_nt_luid_and_attributes){
                .low_part = WHISKY_NT_SE_PRIVILEGE_SECURITY_LUID,
                .attributes = WHISKY_NT_PRIVILEGE_USED_FOR_ACCESS,
            };
    if (used->ownership_luid)
        set->privileges[set->privilege_count++] =
            (struct whisky_nt_luid_and_attributes){
                .low_part = used->ownership_luid,
                .attributes = WHISKY_NT_PRIVILEGE_USED_FOR_ACCESS,
            };
    return set;
}

static u8 whisky_nt_SeAccessCheck_impl(
    void *security_descriptor, void *subject_context, u8 subject_context_locked,
    u32 desired_access, u32 previously_granted_access,
    struct whisky_nt_privilege_set **privileges,
    const u32 *generic_mapping, u8 access_mode, u32 *granted_access,
    u32 *access_status)
{
    struct whisky_nt_security_subject_context *subject = subject_context;
    struct whisky_nt_token *token;
    struct whisky_nt_access_privileges used = {};
    u32 desired = desired_access;
    u32 maximum_mask = generic_mapping ? generic_mapping[3] : 0;
    bool allowed = false;
    bool locked_here = false;

    if (privileges)
        *privileges = NULL;
    if (!granted_access || !access_status)
        return 0;
    *granted_access = 0;
    *access_status = WHISKY_NT_STATUS_ACCESS_DENIED;
    if (!access_mode) {
        u32 granted = desired_access;

        if (desired_access & WHISKY_NT_MAXIMUM_ALLOWED) {
            granted = generic_mapping ? generic_mapping[3] : 0;
            granted |= desired_access & ~WHISKY_NT_MAXIMUM_ALLOWED;
        }
        *granted_access = granted | previously_granted_access;
        *access_status = WHISKY_NT_STATUS_SUCCESS;
        return 1;
    }
    if (!security_descriptor || !subject)
        return 0;
    if (subject->client_token && subject->impersonation_level < 2) {
        *access_status = WHISKY_NT_STATUS_BAD_IMPERSONATION_LEVEL;
        return 0;
    }
    token = subject->client_token ? subject->client_token :
            subject->primary_token;
    if (!token || (!desired_access && !previously_granted_access))
        return 0;
    if (!subject_context_locked) {
        whisky_nt_SeLockSubjectContext_impl(subject_context);
        locked_here = true;
        token = subject->client_token ? subject->client_token :
                subject->primary_token;
    }
    if (generic_mapping)
        desired = whisky_map_generic_mask(desired, generic_mapping);
    if (generic_mapping)
        maximum_mask = whisky_map_generic_mask(maximum_mask, generic_mapping);
    desired &= ~previously_granted_access;
    if (!whisky_nt_grant_system_security(token, &desired,
                                         &previously_granted_access, &used)) {
        *access_status = WHISKY_NT_STATUS_PRIVILEGE_NOT_HELD;
        goto unlock;
    }
    if (!desired) {
        *granted_access = previously_granted_access;
        allowed = true;
    } else {
        allowed = whisky_nt_kernel_security_access_check(
            security_descriptor, token, desired, maximum_mask,
            previously_granted_access, granted_access, &used);
    }
    *access_status = allowed ? WHISKY_NT_STATUS_SUCCESS :
                   WHISKY_NT_STATUS_ACCESS_DENIED;
    if (allowed && privileges && (used.security || used.ownership_luid)) {
        *privileges = whisky_nt_used_privilege_set(&used);
        if (!*privileges) {
            *access_status = WHISKY_NT_STATUS_NO_MEMORY;
            *granted_access = 0;
            allowed = false;
        }
    }
unlock:
    if (locked_here)
        whisky_nt_SeUnlockSubjectContext_impl(subject_context);
    return allowed;
}

static void WHISKY_NT_MS_ABI whisky_nt_SeLockSubjectContext(void *value)
{
    whisky_nt_xstate_suspend();
    whisky_nt_SeLockSubjectContext_impl(value);
    whisky_nt_xstate_resume();
}

static void WHISKY_NT_MS_ABI whisky_nt_SeUnlockSubjectContext(void *value)
{
    whisky_nt_SeUnlockSubjectContext_impl(value);
}

static u8 WHISKY_NT_MS_ABI whisky_nt_SeAccessCheck(
    void *security_descriptor, void *subject_context, u8 subject_context_locked,
    u32 desired_access, u32 previously_granted_access,
    struct whisky_nt_privilege_set **privileges,
    const u32 *generic_mapping, u8 access_mode, u32 *granted_access,
    u32 *access_status)
{
    u8 result;

    whisky_nt_xstate_suspend();
    result = whisky_nt_SeAccessCheck_impl(
        security_descriptor, subject_context, subject_context_locked,
        desired_access, previously_granted_access, privileges,
        generic_mapping, access_mode, granted_access, access_status);
    whisky_nt_xstate_resume();
    return result;
}

static void WHISKY_NT_MS_ABI whisky_nt_SeFreePrivileges(
    struct whisky_nt_privilege_set *privileges)
{
    whisky_nt_xstate_suspend();
    whisky_nt_pool_free(privileges, 0, false, 0);
    whisky_nt_xstate_resume();
}

static void WHISKY_NT_MS_ABI whisky_nt_SeCaptureSubjectContext(void *output);
static void WHISKY_NT_MS_ABI whisky_nt_SeReleaseSubjectContext(void *value);

static u8 whisky_nt_SePrivilegeCheck_impl(
    struct whisky_nt_privilege_set *required,
    struct whisky_nt_security_subject_context *subject, u8 access_mode)
{
    struct whisky_nt_token *token;
    u32 matched = 0;

    if (!access_mode)
        return 1;
    if (!required || !subject)
        return 0;
    token = subject->client_token ? subject->client_token :
            subject->primary_token;
    if (!token)
        return 0;
    if (subject->client_token && subject->impersonation_level < 2)
        return 0;
    down_read(&token->security_lock);
    for (u32 index = 0; index < required->privilege_count; ++index) {
        struct whisky_nt_luid_and_attributes *entry =
            &required->privileges[index];
        entry->attributes &= ~WHISKY_NT_PRIVILEGE_USED_FOR_ACCESS;
        if (whisky_nt_token_privilege_enabled(token, entry->low_part,
                                              entry->high_part)) {
            ++matched;
            entry->attributes |= WHISKY_NT_PRIVILEGE_USED_FOR_ACCESS;
        }
    }
    up_read(&token->security_lock);
    if (required->control & 1U)
        return matched == required->privilege_count;
    return matched != 0;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_SePrivilegeCheck(
    struct whisky_nt_privilege_set *required,
    struct whisky_nt_security_subject_context *subject, u8 access_mode)
{
    u8 result;

    whisky_nt_xstate_suspend();
    result = whisky_nt_SePrivilegeCheck_impl(required, subject, access_mode);
    whisky_nt_xstate_resume();
    return result;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_SeSinglePrivilegeCheck(
    u64 privilege_value, u8 access_mode)
{
    struct whisky_nt_security_subject_context subject;
    struct {
        u32 privilege_count;
        u32 control;
        struct whisky_nt_luid_and_attributes privilege;
    } required = {
        .privilege_count = 1,
        .control = 1,
    };
    u8 result;

    required.privilege.low_part = (u32)privilege_value;
    required.privilege.high_part = (s32)(privilege_value >> 32);
    required.privilege.attributes = 2;
    whisky_nt_xstate_suspend();
    whisky_nt_SeCaptureSubjectContext(&subject);
    result = whisky_nt_SePrivilegeCheck(
        (struct whisky_nt_privilege_set *)&required, &subject, access_mode);
    whisky_nt_SeReleaseSubjectContext(&subject);
    whisky_nt_xstate_resume();
    return result;
}

static void WHISKY_NT_MS_ABI whisky_nt_SeCaptureSubjectContext(void *output);
static void WHISKY_NT_MS_ABI whisky_nt_SeReleaseSubjectContext(void *value);

static void WHISKY_NT_MS_ABI whisky_nt_RtlMapGenericMask(
    u32 *access, const u32 mapping[4])
{
    *access = whisky_map_generic_mask(*access, mapping);
}


static void WHISKY_NT_MS_ABI whisky_nt_RtlInitUnicodeString(
    void *destination, const u16 *source)
{
    struct whisky_nt_kernel_unicode_string *string = destination;
    size_t length = 0;

    string->length = 0;
    string->maximum_length = 0;
    string->padding = 0;
    string->buffer = (u16 *)source;
    if (source) {
        while (length < 0x7fff && source[length])
            ++length;
        string->length = length >= 0x7fff
                             ? 0xfffc
                             : (u16)(length * sizeof(u16));
        string->maximum_length = string->length + sizeof(u16);
    }
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlCopyUnicodeString(
    struct whisky_nt_kernel_unicode_string *destination,
    const struct whisky_nt_kernel_unicode_string *source)
{
    struct whisky_nt_kernel_unicode_string source_copy;
    struct whisky_nt_kernel_unicode_string destination_copy;
    u16 copy_length;
    u16 terminator = 0;

    if (!destination)
        return;
    if (!source) {
        if (whisky_copy_to_kernel_nofault(&destination->length, &terminator,
                                          sizeof(terminator)))
            whisky_nt_bugcheck(0xA, (unsigned long)destination);
        return;
    }
    if (copy_from_kernel_nofault(&source_copy, source, sizeof(source_copy)) ||
        copy_from_kernel_nofault(&destination_copy, destination,
                                 sizeof(destination_copy)))
        whisky_nt_bugcheck(0xA, (unsigned long)source);
    copy_length = min(source_copy.length, destination_copy.maximum_length);
    if (whisky_copy_to_kernel_nofault(&destination_copy.length, &copy_length,
                                      sizeof(copy_length)) ||
        (copy_length && (!destination_copy.buffer || !source_copy.buffer ||
         whisky_copy_to_kernel_nofault(destination_copy.buffer,
                                       source_copy.buffer, copy_length))))
        whisky_nt_bugcheck(0xA, (unsigned long)destination_copy.buffer);
    if ((u32)copy_length + sizeof(u16) <= destination_copy.maximum_length &&
        destination_copy.buffer && whisky_copy_to_kernel_nofault(
            (u8 *)destination_copy.buffer + copy_length, &terminator,
            sizeof(terminator)))
        whisky_nt_bugcheck(0xA, (unsigned long)destination_copy.buffer);
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlInitAnsiString(
    struct whisky_nt_kernel_unicode_string *string, const char *source)
{
    size_t length = 0;

    if (!string)
        return;
    string->length = 0;
    string->maximum_length = 0;
    string->padding = 0;
    string->buffer = (u16 *)source;
    if (!source)
        return;
    while (length < 0xffff && source[length])
        ++length;
    length = min_t(size_t, length, 0xfffe);
    string->length = length;
    string->maximum_length = length + 1;
}

static u32 whisky_nt_RtlAnsiStringToUnicodeString_impl(
    struct whisky_nt_kernel_unicode_string *destination,
    const struct whisky_nt_kernel_unicode_string *source,
    u8 allocate_destination)
{
    /* The active SYSTEM hive selects Windows code page 1250. Its 0x80-0xff
     * translation table is the same NLS mapping used by
     * RtlMultiByteToUnicodeN on this target. */
    static const u16 windows_cp1250_high[128] = {
        0x20ac, 0x0081, 0x201a, 0x0083, 0x201e, 0x2026, 0x2020, 0x2021,
        0x0088, 0x2030, 0x0160, 0x2039, 0x015a, 0x0164, 0x017d, 0x0179,
        0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
        0x0098, 0x2122, 0x0161, 0x203a, 0x015b, 0x0165, 0x017e, 0x017a,
        0x00a0, 0x02c7, 0x02d8, 0x0141, 0x00a4, 0x0104, 0x00a6, 0x00a7,
        0x00a8, 0x00a9, 0x015e, 0x00ab, 0x00ac, 0x00ad, 0x00ae, 0x017b,
        0x00b0, 0x00b1, 0x02db, 0x0142, 0x00b4, 0x00b5, 0x00b6, 0x00b7,
        0x00b8, 0x0105, 0x015f, 0x00bb, 0x013d, 0x02dd, 0x013e, 0x017c,
        0x0154, 0x00c1, 0x00c2, 0x0102, 0x00c4, 0x0139, 0x0106, 0x00c7,
        0x010c, 0x00c9, 0x0118, 0x00cb, 0x011a, 0x00cd, 0x00ce, 0x010e,
        0x0110, 0x0143, 0x0147, 0x00d3, 0x00d4, 0x0150, 0x00d6, 0x00d7,
        0x0158, 0x016e, 0x00da, 0x0170, 0x00dc, 0x00dd, 0x0162, 0x00df,
        0x0155, 0x00e1, 0x00e2, 0x0103, 0x00e4, 0x013a, 0x0107, 0x00e7,
        0x010d, 0x00e9, 0x0119, 0x00eb, 0x011b, 0x00ed, 0x00ee, 0x010f,
        0x0111, 0x0144, 0x0148, 0x00f3, 0x00f4, 0x0151, 0x00f6, 0x00f7,
        0x0159, 0x016f, 0x00fa, 0x0171, 0x00fc, 0x00fd, 0x0163, 0x02d9,
    };
    struct whisky_nt_kernel_unicode_string source_copy;
    struct whisky_nt_kernel_unicode_string destination_copy;
    u16 *converted = NULL;
    u16 *allocated = NULL;
    u16 source_length;
    u16 converted_length;
    u16 converted_maximum;
    u32 unicode_size;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    if (!destination || !source || copy_from_kernel_nofault(
            &source_copy, source, sizeof(source_copy)) ||
        copy_from_kernel_nofault(&destination_copy, destination,
                                 sizeof(destination_copy)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    source_length = source_copy.length;
    unicode_size = (u32)source_length * sizeof(u16) + sizeof(u16);
    if (unicode_size >= 0xffff)
        return 0xc00000f0; /* STATUS_NAME_TOO_LONG */
    converted_length = unicode_size - sizeof(u16);
    if (!allocate_destination &&
        (destination_copy.maximum_length < unicode_size || unicode_size < 2))
        return WHISKY_NT_STATUS_BUFFER_OVERFLOW;
    converted_maximum = allocate_destination ? unicode_size :
                                                destination_copy.maximum_length;
    if (allocate_destination) {
        allocated = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                             unicode_size,
                                             WHISKY_NT_POOL_TAG_STRING);
        if (!allocated)
            return WHISKY_NT_STATUS_NO_MEMORY;
        destination_copy.buffer = allocated;
    }
    if (!source_copy.buffer && source_length) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto conversion_failed;
    }
    converted = kmalloc(unicode_size, GFP_KERNEL);
    if (!converted) {
        status = WHISKY_NT_STATUS_NO_MEMORY;
        goto conversion_failed;
    }
    for (u32 index = 0; index < source_length; ++index) {
        u8 character;

        if (copy_from_kernel_nofault(&character,
                (const u8 *)source_copy.buffer + index, sizeof(character))) {
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            goto conversion_failed;
        }
        converted[index] = character < 0x80 ? character :
                            windows_cp1250_high[character - 0x80];
    }
    converted[source_length] = 0;
    if (!destination_copy.buffer ||
        whisky_copy_to_kernel_nofault(destination_copy.buffer, converted,
                                      unicode_size)) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto conversion_failed;
    }
    destination_copy.length = converted_length;
    destination_copy.maximum_length = converted_maximum;
    if (whisky_copy_to_kernel_nofault(destination, &destination_copy,
                                      sizeof(destination_copy)))
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    kfree(converted);
    return status;

conversion_failed:
    kfree(converted);
    if (allocated) {
        whisky_nt_pool_free(allocated, 0, false,
                            (unsigned long)__builtin_return_address(0));
        destination_copy.buffer = NULL;
        destination_copy.maximum_length = 0;
        destination_copy.padding = 0;
        whisky_copy_to_kernel_nofault(destination, &destination_copy,
                                      sizeof(destination_copy));
    }
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlAnsiStringToUnicodeString(
    struct whisky_nt_kernel_unicode_string *destination,
    const struct whisky_nt_kernel_unicode_string *source,
    u8 allocate_destination)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_RtlAnsiStringToUnicodeString_impl(
        destination, source, allocate_destination);
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlDuplicateUnicodeString(
    u32 flags, const struct whisky_nt_kernel_unicode_string *source,
    struct whisky_nt_kernel_unicode_string *destination)
{
    u16 length = source ? source->length : 0;
    u16 allocation_length;
    u16 *buffer = NULL;

    if (flags & ~3U || !destination || ((flags & 2U) && !(flags & 1U)))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (source && (source->length & 1 || source->length > source->maximum_length))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if ((flags & 1U) && length == 0xfffe)
        return WHISKY_NT_STATUS_NAME_TOO_LONG;
    if (length && !source->buffer)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    allocation_length = length + ((flags & 1U) ? sizeof(u16) : 0);
    if (allocation_length) {
        whisky_nt_xstate_suspend();
        buffer = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                         allocation_length,
                                         WHISKY_NT_POOL_TAG_STRING);
        whisky_nt_xstate_resume();
        if (!buffer)
            return WHISKY_NT_STATUS_NO_MEMORY;
        if (source && length)
            memcpy(buffer, source->buffer, length);
        if (flags & 1U)
            buffer[length / sizeof(u16)] = 0;
    }
    destination->length = length;
    destination->maximum_length = allocation_length;
    destination->padding = 0;
    destination->buffer = buffer;
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: RtlDuplicateUnicodeString flags=%08x source=%px length=%u buffer=%px max=%u\n",
                flags, source, length, buffer, allocation_length);
    return WHISKY_NT_STATUS_SUCCESS;
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlFreeUnicodeString(
    struct whisky_nt_kernel_unicode_string *string)
{
    if (!string)
        return;
    whisky_nt_xstate_suspend();
    whisky_nt_pool_free(string->buffer, 0, false,
                        (unsigned long)__builtin_return_address(0));
    whisky_nt_xstate_resume();
    string->length = 0;
    string->maximum_length = 0;
    string->padding = 0;
    string->buffer = NULL;
}

struct whisky_registry_value {
    struct list_head node;
    struct rb_node index_node;
    u16 *value_name;
    u16 value_name_length;
    u32 type;
    u8 *data;
    u32 data_length;
};

struct whisky_registry_value_table {
    struct mutex lock;
    struct rb_root index;
    struct list_head values;
    struct list_head change_waiters;
    u64 value_generation;
    u64 last_write_time_100ns;
};

struct whisky_registry_change_waiter {
    struct list_head node;
    struct whisky_nt_object *key;
    struct whisky_nt_object *event;
    unsigned long long *iosb;
    u32 filter;
    bool watch_tree;
};

struct whisky_registry_callback {
    struct list_head node;
    refcount_t refs;
    atomic_t active;
    wait_queue_head_t rundown;
    bool removed;
    u64 cookie;
    u16 *altitude;
    u16 altitude_length;
    struct whisky_nt_object *driver_object;
    void *callback;
    void *context;
    struct whisky_nt_image *callback_image;
};

struct whisky_registry_callback_scope {
    struct list_head node;
    struct task_struct *task;
    struct whisky_registry_callback *callback;
};

struct whisky_registry_set_value_information {
    struct whisky_nt_object *object;
    struct whisky_nt_kernel_unicode_string *value_name;
    u32 title_index;
    u32 type;
    u32 data_size;
    void *data;
    void *call_context;
    void *object_context;
    void *reserved;
};

struct whisky_registry_delete_value_information {
    struct whisky_nt_object *object;
    struct whisky_nt_kernel_unicode_string *value_name;
    void *call_context;
    void *object_context;
    void *reserved;
};

struct whisky_registry_post_operation_information {
    struct whisky_nt_object *object;
    u32 status;
    void *pre_information;
    u32 return_status;
    void *call_context;
    void *object_context;
    void *reserved;
};

static LIST_HEAD(whisky_registry_callbacks);
static LIST_HEAD(whisky_registry_callback_scopes);
static DEFINE_MUTEX(whisky_registry_callback_lock);
static atomic64_t whisky_registry_callback_sequence = ATOMIC64_INIT(0);

struct whisky_nt_pnp_notification {
    struct list_head node;
    refcount_t refs;
    atomic_t callbacks;
    wait_queue_head_t rundown;
    bool removed;
    bool replaying;
    u64 registration_sequence;
    u64 delivered_sequence;
    u64 deferred_sequence;
    u32 event_category;
    u32 event_flags;
    void *category_data;
    u8 interface_class[16];
    void *callback;
    struct whisky_nt_image *callback_image;
    void *context;
    struct whisky_nt_object *driver_object;
};

struct whisky_nt_pnp_callback_scope {
    struct list_head node;
    struct task_struct *task;
    struct whisky_nt_pnp_notification *notification;
};

struct whisky_nt_pnp_delivery_cursor {
    struct list_head node;
    struct list_head *next;
    struct list_head *last;
};

struct whisky_nt_pnp_device_node;
struct whisky_nt_pnp_interface;

struct whisky_nt_pnp_event {
    struct list_head node;
    struct whisky_nt_pnp_interface *interface;
    struct whisky_nt_kernel_unicode_string symbolic_name;
    u64 sequence;
    bool arrival;
};

struct whisky_nt_pnp_interface {
    struct list_head node;
    struct list_head device_node;
    refcount_t refs;
    struct whisky_nt_pnp_device_node *device;
    u8 interface_class[16];
    u16 *reference_string;
    u16 reference_length;
    u16 *symbolic_name;
    u16 symbolic_length;
    struct whisky_nt_object *link_object;
    struct whisky_nt_object *registry_key;
    struct whisky_nt_pnp_event teardown_event;
    bool enabled;
    bool removed;
};

struct whisky_nt_pnp_device_node {
    struct list_head node;
    refcount_t refs;
    struct whisky_nt_object *device_object;
    struct whisky_nt_object *registry_key;
    u16 *instance_id;
    u16 instance_length;
    struct list_head interfaces;
    u32 legacy_bus_type;
    u32 bus_number;
    u32 slot_number;
    bool resource_assigned;
    bool is_pdo;
    bool removed;
};

static LIST_HEAD(whisky_nt_pnp_notifications);
static LIST_HEAD(whisky_nt_pnp_callback_scopes);
static LIST_HEAD(whisky_nt_pnp_delivery_cursors);
static DEFINE_MUTEX(whisky_nt_pnp_lock);
static LIST_HEAD(whisky_nt_pnp_interfaces);
static LIST_HEAD(whisky_nt_pnp_nodes);
static LIST_HEAD(whisky_nt_pnp_events);
static DECLARE_WAIT_QUEUE_HEAD(whisky_nt_pnp_event_wait);
static DECLARE_WAIT_QUEUE_HEAD(whisky_nt_driver_rundown);
static DECLARE_COMPLETION(whisky_nt_pnp_worker_ready);
static struct task_struct *whisky_nt_pnp_worker;
static LIST_HEAD(whisky_nt_file_teardown_queue);
static DEFINE_SPINLOCK(whisky_nt_file_teardown_lock);
static bool whisky_irp_diagnostics;
module_param_named(irp_diagnostics, whisky_irp_diagnostics, bool, 0444);
static int whisky_nt_pnp_worker_status;
static u64 whisky_nt_pnp_event_sequence;
static atomic64_t whisky_nt_pnp_queue_generation = ATOMIC64_INIT(0);
static struct whisky_nt_object *whisky_nt_pnp_driver_object;

extern u32 whisky_call_nt_notification(void *target, void *notification,
                                        void *context);
extern u32 whisky_call_nt_registry_callback(void *target, u32 notify_class,
                                            void *argument, void *context);
static bool whisky_nt_guid_equal(const u8 left[16], const u8 right[16]);
static u32 WHISKY_NT_MS_ABI whisky_nt_EmProviderRegister(
    void *provider_owner, const void *provider_descriptors,
    u32 provider_descriptor_count, const void *interface_descriptors,
    u32 interface_descriptor_count, void **registration_out);
static void WHISKY_NT_MS_ABI whisky_nt_EmProviderDeregister(
    void *registration);
static bool whisky_name_equal(const u16 *left, u16 left_length,
                              const u16 *right, u16 right_length);
static void whisky_nt_pnp_node_put(struct whisky_nt_pnp_device_node *node);
static void whisky_nt_pnp_interface_put(
    struct whisky_nt_pnp_interface *entry);
static void whisky_nt_pnp_queue_event_locked(
    struct whisky_nt_pnp_interface *entry, struct whisky_nt_pnp_event *event,
    bool arrival);

static void whisky_nt_pnp_wake_worker(void)
{
    atomic64_inc(&whisky_nt_pnp_queue_generation);
    wake_up(&whisky_nt_pnp_event_wait);
}
static int whisky_registry_set_value(const u16 *key_path,
                                     u16 key_path_length,
                                     const u16 *value_name,
                                     u16 value_name_length, u32 type,
                                     const void *data, u32 data_length,
                                     struct whisky_nt_object **key_out);
#define WHISKY_NT_PNP_EVENT_HARDWARE_PROFILE 1U
#define WHISKY_NT_PNP_EVENT_DEVICE_INTERFACE 2U
#define WHISKY_NT_PNP_EVENT_TARGET_DEVICE 3U
#define WHISKY_NT_PNP_EVENT_SOFT_RESTART 4U
#define WHISKY_NT_PNP_INCLUDE_EXISTING_INTERFACES 1U
#define WHISKY_NT_DEVICE_INTERFACE_INCLUDE_NONACTIVE 1U
#define WHISKY_NT_STATUS_INVALID_PARAMETER_1 0xc00000efUL
#define WHISKY_NT_STATUS_INVALID_PARAMETER_2 0xc00000f0UL
#define WHISKY_NT_STATUS_INVALID_PARAMETER_3 0xc00000f1UL
#define WHISKY_NT_STATUS_INVALID_PARAMETER_4 0xc00000f2UL
#define WHISKY_NT_STATUS_INVALID_PARAMETER_5 0xc00000f3UL
#define WHISKY_NT_STATUS_INVALID_PARAMETER_6 0xc00000f4UL
#define WHISKY_NT_STATUS_INVALID_PARAMETER_8 0xc00000f6UL
#define WHISKY_NT_STATUS_NO_SUCH_DEVICE 0xc000000eUL

static void whisky_nt_pnp_notification_put(
    struct whisky_nt_pnp_notification *notification)
{
    if (!refcount_dec_and_test(&notification->refs))
        return;
    whisky_image_release_callback(notification->callback_image);
    whisky_object_put(notification->driver_object);
    kfree(notification);
}

static void whisky_nt_pnp_release_image_locked(
    struct whisky_nt_pnp_notification *notification)
{
    lockdep_assert_held(&whisky_nt_pnp_lock);
    whisky_image_release_callback(notification->callback_image);
    notification->callback_image = NULL;
}

static bool whisky_nt_pnp_callback_self_unregister(
    struct whisky_nt_pnp_notification *notification)
{
    struct whisky_nt_pnp_callback_scope *scope;
    bool found = false;

    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(scope, &whisky_nt_pnp_callback_scopes, node) {
        if (scope->task == current && scope->notification == notification) {
            found = true;
            break;
        }
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    return found;
}

struct whisky_nt_pnp_interface_change {
    u16 version;
    u16 size;
    u8 event_guid[16];
    u8 interface_class[16];
    struct whisky_nt_kernel_unicode_string *symbolic_link_name;
};

static_assert(offsetof(struct whisky_nt_pnp_interface_change, event_guid) ==
              0x4);
static_assert(offsetof(struct whisky_nt_pnp_interface_change,
                       interface_class) == 0x14);
static_assert(offsetof(struct whisky_nt_pnp_interface_change,
                       symbolic_link_name) == 0x28);
static_assert(sizeof(struct whisky_nt_pnp_interface_change) == 0x30);

/* The caller holds a reference to the registration. Count an invocation
 * only once it has claimed the callback under the registration lock. */
static void whisky_nt_pnp_invoke(
    struct whisky_nt_pnp_notification *notification,
    struct whisky_nt_pnp_interface_change *change)
{
    struct whisky_nt_pnp_callback_scope scope = {
        .task = current,
        .notification = notification,
    };
    struct whisky_nt_object *driver = notification->driver_object;
    unsigned int depth;

    mutex_lock(&whisky_nt_native_lock);
    mutex_lock(&whisky_nt_pnp_lock);
    if (notification->removed || driver->native_unloading ||
        driver->native_delete_pending) {
        mutex_unlock(&whisky_nt_pnp_lock);
        mutex_unlock(&whisky_nt_native_lock);
        return;
    }
    atomic_inc(&notification->callbacks);
    atomic_inc(&driver->pnp_active_callbacks);
    list_add(&scope.node, &whisky_nt_pnp_callback_scopes);
    mutex_unlock(&whisky_nt_pnp_lock);
    mutex_unlock(&whisky_nt_native_lock);

    depth = whisky_nt_callback_enter();
    whisky_call_nt_notification(notification->callback, change,
                                notification->context);
    whisky_nt_callback_leave(depth);

    mutex_lock(&whisky_nt_pnp_lock);
    list_del(&scope.node);
    if (notification->removed && atomic_read(&notification->callbacks) == 1)
        whisky_nt_pnp_release_image_locked(notification);
    if (atomic_dec_and_test(&notification->callbacks))
        wake_up_all(&notification->rundown);
    mutex_unlock(&whisky_nt_pnp_lock);
    if (atomic_dec_and_test(&driver->pnp_active_callbacks))
        wake_up_all(&whisky_nt_driver_rundown);
}

struct whisky_registry_key {
    struct list_head node;
    struct whisky_nt_object *object;
    struct whisky_nt_object *parent;
};

static LIST_HEAD(whisky_registry_key_objects);

static unsigned int whisky_registry_current_control_set;
module_param_named(current_control_set, whisky_registry_current_control_set,
                   uint, 0444);
MODULE_PARM_DESC(current_control_set,
                 "Selected Windows SYSTEM control set number (default 1)");
static bool whisky_soft_boot;
module_param_named(soft_boot, whisky_soft_boot, bool, 0444);
MODULE_PARM_DESC(soft_boot, "Expose Windows ExIsSoftBoot state (default 0)");
static unsigned int whisky_boot_initialization_phase = 1;
static bool whisky_boot_reinitialization_complete;
module_param_named(boot_initialization_phase, whisky_boot_initialization_phase,
                   uint, 0444);
MODULE_PARM_DESC(boot_initialization_phase,
                 "NT initialization phase used by boot-driver exports (default 1)");
static unsigned int whisky_boot_disk_number;
module_param_named(boot_disk_number, whisky_boot_disk_number, uint, 0444);
MODULE_PARM_DESC(boot_disk_number, "NT boot disk number exposed to drivers (default 0)");
static unsigned int whisky_boot_partition_number = 1;
module_param_named(boot_partition_number, whisky_boot_partition_number, uint, 0444);
MODULE_PARM_DESC(boot_partition_number,
                 "NT boot partition number exposed to drivers (default 1)");
static unsigned int whisky_boot_disk_signature;
static unsigned int whisky_boot_partition_signature;
static unsigned int whisky_boot_linux_major;
static unsigned int whisky_boot_linux_minor;
static bool whisky_boot_volume_configured;
static DEFINE_MUTEX(whisky_boot_context_lock);
module_param_named(pool_diagnostics, whisky_pool_diagnostics, bool, 0644);
MODULE_PARM_DESC(pool_diagnostics,
                 "Log successful NT pool allocations and frees (default 0)");

#define WHISKY_NT_EVENT_WAIT_BITS 6
#define WHISKY_NT_EVENT_WAIT_COUNT (1U << WHISKY_NT_EVENT_WAIT_BITS)

struct whisky_nt_dispatch_event {
    u8 type;
    u8 absolute;
    u16 size;
    s32 signal_state;
    struct list_head waiters;
    struct list_head mutant_list;
    struct task_struct *owner;
    u8 mutant_flags;
    u8 apc_disable;
    u8 reserved[6];
};

struct whisky_nt_system_thread {
    struct whisky_nt_dispatch_event dispatcher;
    struct list_head exit_node;
    struct whisky_nt_object *object;
    struct task_struct *task;
    struct whisky_task_context *context;
    struct whisky_nt_image *image;
    struct whisky_nt_image *callback_image;
    void *start_routine;
    void *start_context;
    u32 exit_status;
    u32 start_status;
    struct completion started_completion;
    bool image_execution_user;
    bool running_reference;
    bool started;
};
static_assert(offsetof(struct whisky_nt_system_thread, dispatcher) == 0);

static DEFINE_SPINLOCK(whisky_nt_dispatch_lock);
static DEFINE_SPINLOCK(whisky_nt_system_thread_lock);
static LIST_HEAD(whisky_nt_system_threads);
static LIST_HEAD(whisky_nt_owned_mutants);
static wait_queue_head_t whisky_nt_event_waiters[WHISKY_NT_EVENT_WAIT_COUNT];
static struct tracepoint *whisky_sched_process_exit_tracepoint;

struct whisky_nt_resource_holder {
    struct list_head node;
    struct task_struct *task;
    u32 shared_count;
    u32 exclusive_count;
};

struct whisky_nt_resource_state {
    struct list_head node;
    struct list_head holders;
    struct rw_semaphore semaphore;
    struct mutex owner_lock;
    void *resource;
    struct whisky_nt_image *owner_image;
    u32 active_readers;
    u32 active_entries;
    u32 contention_count;
    bool exclusive;
    bool stopping;
};

struct whisky_nt_em_definition {
    struct list_head node;
    u8 guid[16];
    char *name;
    struct whisky_nt_em_provider *provider;
};

struct whisky_nt_em_provider {
    struct list_head node;
    refcount_t refs;
    struct whisky_nt_object *owner;
    u8 provider_guid[16];
    u32 descriptor_count;
    struct list_head interfaces;
};

struct whisky_nt_em_interface {
    struct list_head node;
    u8 guid[16];
    void *callback;
    void *context;
    struct whisky_nt_image *callback_image;
};

static LIST_HEAD(whisky_nt_em_entry_types);
static LIST_HEAD(whisky_nt_em_callbacks);
static LIST_HEAD(whisky_nt_em_rule_types);
static LIST_HEAD(whisky_nt_em_providers);
static DEFINE_MUTEX(whisky_nt_em_lock);
static bool whisky_nt_em_database_loaded;
static void *whisky_nt_em_kernel_registration;

static LIST_HEAD(whisky_nt_resources);
static DEFINE_MUTEX(whisky_nt_resource_lock);
static void whisky_nt_xstate_suspend(void);
static void whisky_nt_xstate_resume(void);

static wait_queue_head_t *whisky_nt_event_wait_queue(
    struct whisky_nt_dispatch_event *event)
{
    return &whisky_nt_event_waiters[
        hash_long((unsigned long)event, WHISKY_NT_EVENT_WAIT_BITS)];
}

static bool whisky_nt_dispatch_consume_handoff(void);
static void whisky_nt_dispatch_prepare_handoff(void);
static bool whisky_nt_deliver_apc(struct whisky_task_context *context,
                                  u8 mode);
static void whisky_nt_apc_rundown_context(struct whisky_task_context *context);
static void whisky_nt_finish_host_exit(struct task_struct *task);
static void whisky_context_put(struct whisky_task_context *context);
static struct whisky_task_context *whisky_find_task_context_get(
    struct task_struct *task);
static bool whisky_nt_adjust_apc_disable(s16 adjustment, bool special);
static void whisky_nt_maybe_deliver_apcs(void);

static bool whisky_nt_dispatch_try_acquire(
    struct whisky_nt_dispatch_event *event, bool *abandoned)
{
    unsigned long flags;
    bool satisfied;

    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    satisfied = READ_ONCE(event->signal_state) > 0;
    if (event->type == 2) {
        struct task_struct *owner = READ_ONCE(event->owner);

        if (owner == current) {
            WRITE_ONCE(event->signal_state,
                       READ_ONCE(event->signal_state) - 1);
            satisfied = true;
        } else if (!READ_ONCE(event->owner) && satisfied) {
            get_task_struct(current);
            WRITE_ONCE(event->owner, current);
            WRITE_ONCE(event->signal_state,
                       READ_ONCE(event->signal_state) - 1);
            whisky_nt_adjust_apc_disable(
                -(s16)READ_ONCE(event->apc_disable), false);
            if (list_empty(&event->mutant_list))
                list_add_tail(&event->mutant_list,
                              &whisky_nt_owned_mutants);
        }
        if (satisfied && (READ_ONCE(event->mutant_flags) & 1)) {
            WRITE_ONCE(event->mutant_flags,
                       READ_ONCE(event->mutant_flags) & ~1U);
            *abandoned = true;
        }
    } else if (satisfied && event->type == 1) {
        WRITE_ONCE(event->signal_state, 0);
    }
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    return satisfied;
}

static void whisky_nt_abandon_mutants(struct task_struct *task)
{
    struct whisky_nt_dispatch_event *event;
    struct task_struct *released_owner;
    wait_queue_head_t *queue;
    unsigned long flags;

    for (;;) {
        released_owner = NULL;
        queue = NULL;
        spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
        list_for_each_entry(event, &whisky_nt_owned_mutants, mutant_list) {
            if (READ_ONCE(event->owner) != task)
                continue;
            released_owner = event->owner;
            whisky_nt_adjust_apc_disable(
                (s16)READ_ONCE(event->apc_disable), false);
            queue = whisky_nt_event_wait_queue(event);
            WRITE_ONCE(event->owner, NULL);
            WRITE_ONCE(event->signal_state, 1);
            WRITE_ONCE(event->mutant_flags,
                       READ_ONCE(event->mutant_flags) | 1U);
            list_del_init(&event->mutant_list);
            break;
        }
        spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
        if (!released_owner)
            break;
        put_task_struct(released_owner);
        wake_up_all(queue);
    }
}

static void whisky_nt_dispatch_owner_exit(void *unused,
                                           struct task_struct *task)
{
    struct whisky_nt_system_thread *thread, *matched = NULL;
    unsigned long flags;

    whisky_nt_abandon_mutants(task);
    whisky_nt_finish_host_exit(task);
    spin_lock_irqsave(&whisky_nt_system_thread_lock, flags);
    list_for_each_entry(thread, &whisky_nt_system_threads, exit_node) {
        if (thread->task != task || !thread->running_reference)
            continue;
        thread->running_reference = false;
        thread->task = NULL;
        matched = thread;
        break;
    }
    spin_unlock_irqrestore(&whisky_nt_system_thread_lock, flags);
    if (matched) {
        pr_emerg("whisky_ntmm: system thread host exit drops body=%px refs=%d\n",
                 matched, refcount_read(&matched->object->refs));
        whisky_object_put(matched->object);
    }
}

static void whisky_nt_find_process_exit_tracepoint(struct tracepoint *tracepoint,
                                                    void *unused)
{
    (void)unused;
    if (!strcmp(tracepoint->name, "sched_process_exit"))
        whisky_sched_process_exit_tracepoint = tracepoint;
}

static int whisky_nt_dispatch_register_owner_exit(void)
{
    for_each_kernel_tracepoint(whisky_nt_find_process_exit_tracepoint, NULL);
    if (!whisky_sched_process_exit_tracepoint)
        return -ENOENT;
    return tracepoint_probe_register(whisky_sched_process_exit_tracepoint,
                                     whisky_nt_dispatch_owner_exit, NULL);
}

static void whisky_nt_dispatch_unregister_owner_exit(void)
{
    if (!whisky_sched_process_exit_tracepoint)
        return;
    tracepoint_probe_unregister(whisky_sched_process_exit_tracepoint,
                                whisky_nt_dispatch_owner_exit, NULL);
    tracepoint_synchronize_unregister();
    whisky_sched_process_exit_tracepoint = NULL;
}

static void whisky_nt_dispatch_forget_range(void *base, size_t size)
{
    struct whisky_nt_dispatch_event *event;
    struct whisky_nt_dispatch_event *next;
    unsigned long start = (unsigned long)base;
    unsigned long end = size > ULONG_MAX - start ? ULONG_MAX : start + size;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    list_for_each_entry_safe(event, next, &whisky_nt_owned_mutants,
                             mutant_list) {
        unsigned long address = (unsigned long)event;

        if (address < start || address >= end)
            continue;
        if (event->owner)
            put_task_struct(event->owner);
        event->owner = NULL;
        event->signal_state = 1;
        event->mutant_flags |= 1U;
        list_del_init(&event->mutant_list);
    }
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
}

struct whisky_nt_dispatch_wait_state {
    struct whisky_nt_dispatch_event *event;
    struct task_struct *task;
    struct whisky_task_context *thread_context;
    wait_queue_entry_t wait_entry;
    s32 status;
    s32 increment;
    s32 original_nice;
    s32 wait_reason;
    u8 wait_mode;
    bool alertable;
    bool priority_boosted;
    struct list_head node;
};

static LIST_HEAD(whisky_nt_dispatch_waiters);

static bool whisky_nt_dispatch_alert_pending(
    struct whisky_task_context *context, u8 mode, bool consume);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeTestAlertThread(u8 mode);
static void *WHISKY_NT_MS_ABI whisky_nt_KeGetCurrentThread(void);
static u32 WHISKY_NT_MS_ABI whisky_nt_KeQueryActiveProcessorCount(void);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeAlertThread(void *thread, u8 mode);
static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeApc(
    void *apc, void *thread, u8 environment, void *kernel_routine,
    void *rundown_routine, void *normal_routine, u8 mode,
    void *normal_context);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeInsertQueueApc(
    void *apc, void *system_argument1, void *system_argument2,
    s32 increment);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeRemoveQueueApc(void *apc);

static bool whisky_nt_dispatch_wait_satisfied(void *argument)
{
    struct whisky_nt_dispatch_wait_state *state = argument;
    bool abandoned = false;

    if (state->status != WHISKY_NT_STATUS_PENDING)
        return true;
    if (!whisky_nt_dispatch_try_acquire(state->event, &abandoned))
        return false;
    state->status = abandoned ? WHISKY_NT_STATUS_ABANDONED_WAIT_0 :
                                WHISKY_NT_STATUS_SUCCESS;
    return true;
}

static int whisky_nt_dispatch_wake(wait_queue_entry_t *entry,
                                   unsigned int mode, int wake_flags,
                                   void *key)
{
    struct whisky_nt_dispatch_wait_state *state =
        container_of(entry, struct whisky_nt_dispatch_wait_state, wait_entry);

    if (READ_ONCE(state->status) != WHISKY_NT_STATUS_PENDING ||
        READ_ONCE(state->event->signal_state) <= 0)
        return 0;
    if (state->increment > 0 &&
        (state->task->policy == SCHED_NORMAL ||
         state->task->policy == SCHED_BATCH)) {
        set_user_nice(state->task,
                      max(-20, state->original_nice - state->increment));
        state->priority_boosted = true;
    }
    /* Keep the entry linked until the waiter has rechecked and acquired the
     * object. Another waiter may consume the signal before this task runs. */
    return default_wake_function(entry, mode, wake_flags, key);
}

static ktime_t whisky_nt_wait_deadline(s64 timeout, clockid_t *clock)
{
    const u64 nt_to_unix_epoch_100ns = 116444736000000000ULL;
    u64 units;
    ktime_t value;

    if (timeout <= 0) {
        *clock = CLOCK_MONOTONIC;
        units = 0ULL - (u64)timeout;
    } else {
        *clock = CLOCK_REALTIME;
        if ((u64)timeout <= nt_to_unix_epoch_100ns)
            return 0;
        units = timeout - nt_to_unix_epoch_100ns;
    }
    value = min_t(u64, units, KTIME_MAX / 100) * 100;
    return timeout <= 0 ? ktime_add_safe(ktime_get(), value) : value;
}

static bool whisky_nt_wait_expired(ktime_t deadline, clockid_t clock)
{
    return deadline <= (clock == CLOCK_REALTIME ? ktime_get_real() : ktime_get());
}

static void *WHISKY_NT_MS_ABI whisky_nt_KeInitializeEvent(
    struct whisky_nt_dispatch_event *event, u8 type, u8 initial_state)
{
    unsigned long flags;

    if (!event)
        whisky_nt_bugcheck(0x139, 0);
    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    WRITE_ONCE(event->type, type);
    WRITE_ONCE(event->absolute, 0);
    WRITE_ONCE(event->size, 0x600);
    WRITE_ONCE(event->signal_state, !!initial_state);
    INIT_LIST_HEAD(&event->waiters);
    if (type == 2) {
        INIT_LIST_HEAD(&event->mutant_list);
        WRITE_ONCE(event->owner, NULL);
        WRITE_ONCE(event->mutant_flags, 0);
        WRITE_ONCE(event->apc_disable, 1);
    }
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    return &event->waiters;
}

static s32 WHISKY_NT_MS_ABI whisky_nt_KeSetEvent(
    struct whisky_nt_dispatch_event *event, s32 increment, u8 wait)
{
    unsigned long flags;
    s32 previous;
    struct whisky_nt_dispatch_wait_state *waiter;

    whisky_nt_xstate_suspend();
    if (wait)
        preempt_disable();
    if (!event)
        whisky_nt_bugcheck(0x139, 0);
    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    previous = READ_ONCE(event->signal_state);
    WRITE_ONCE(event->signal_state, 1);
    list_for_each_entry(waiter, &whisky_nt_dispatch_waiters, node)
        if (waiter->event == event)
            waiter->increment = increment;
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    if (event->type & 0x7fU)
        wake_up(whisky_nt_event_wait_queue(event));
    else
        wake_up_all(whisky_nt_event_wait_queue(event));
    if (wait) {
        whisky_nt_dispatch_prepare_handoff();
    } else
        whisky_nt_xstate_resume();
    return previous;
}

static s32 WHISKY_NT_MS_ABI whisky_nt_KeClearEvent(
    struct whisky_nt_dispatch_event *event)
{
    unsigned long flags;
    s32 previous;

    if (!event)
        whisky_nt_bugcheck(0x139, 0);
    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    previous = READ_ONCE(event->signal_state);
    WRITE_ONCE(event->signal_state, 0);
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    return previous;
}

static s32 WHISKY_NT_MS_ABI whisky_nt_KeReleaseMutex(
    struct whisky_nt_dispatch_event *mutex, u8 wait)
{
    unsigned long flags;
    s32 previous;
    s32 state;
    bool apcs_reenabled = false;
    struct task_struct *released_owner = NULL;

    whisky_nt_xstate_suspend();
    if (wait)
        preempt_disable();
    if (!mutex)
        whisky_nt_bugcheck(0x139, 0);
    if (mutex->type != 2)
    {
        if (wait)
            preempt_enable();
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_MUTANT_NOT_OWNED;
    }
    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    if (READ_ONCE(mutex->owner) != current) {
        spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
        if (wait)
            preempt_enable();
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_MUTANT_NOT_OWNED;
    }
    previous = READ_ONCE(mutex->signal_state);
    state = previous + 1;
    WRITE_ONCE(mutex->signal_state, state);
    if (state == 1) {
        released_owner = READ_ONCE(mutex->owner);
        apcs_reenabled = whisky_nt_adjust_apc_disable(
            (s16)READ_ONCE(mutex->apc_disable), false);
        if (!list_empty(&mutex->mutant_list))
            list_del_init(&mutex->mutant_list);
        WRITE_ONCE(mutex->owner, NULL);
    }
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    if (released_owner)
        put_task_struct(released_owner);
    if (state == 1)
        wake_up_all(whisky_nt_event_wait_queue(mutex));
    if (apcs_reenabled && !wait)
        whisky_nt_maybe_deliver_apcs();
    if (wait) {
        whisky_nt_dispatch_prepare_handoff();
    } else
        whisky_nt_xstate_resume();
    return previous;
}

static s32 WHISKY_NT_MS_ABI whisky_nt_KeWaitForSingleObject(
    struct whisky_nt_dispatch_event *event, s32 wait_reason, u8 wait_mode,
    u8 alertable, const s64 *timeout)
{
    struct whisky_nt_dispatch_wait_state state = {
        .event = event,
        .task = current,
        .thread_context = NULL,
        .status = WHISKY_NT_STATUS_PENDING,
        .increment = 0,
        .original_nice = task_nice(current),
        .wait_reason = wait_reason,
        .wait_mode = wait_mode,
        .alertable = !!alertable,
        .priority_boosted = false,
    };
    wait_queue_head_t *queue;
    bool handed_off;
    clockid_t clock = CLOCK_MONOTONIC;
    ktime_t deadline = 0;
    unsigned long flags;

    /* The target accepts the full internal KWAIT_REASON domain.  Recent
     * builds pass values above the public enum range (for example 0x22),
     * and the reason is scheduling metadata rather than an object contract.
     */
    rcu_read_lock();
    state.thread_context = whisky_find_task_context_rcu(current);
    rcu_read_unlock();
    if (!event || wait_mode > 1 || !state.thread_context) {
        if (whisky_nt_dispatch_consume_handoff())
            whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    handed_off = whisky_nt_dispatch_consume_handoff();
    if (!handed_off)
        whisky_nt_xstate_suspend();
    if (timeout)
        deadline = whisky_nt_wait_deadline(READ_ONCE(*timeout), &clock);
    while (whisky_nt_deliver_apc(state.thread_context, 0))
        ;
    if (whisky_nt_dispatch_wait_satisfied(&state)) {
        whisky_nt_xstate_resume();
        return state.status;
    }
    if (timeout && whisky_nt_wait_expired(deadline, clock)) {
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_TIMEOUT;
    }
    INIT_LIST_HEAD(&state.node);
    queue = whisky_nt_event_wait_queue(event);
    init_waitqueue_entry(&state.wait_entry, current);
    if (event->type & 0x7fU)
        state.wait_entry.flags |= WQ_FLAG_EXCLUSIVE;
    state.wait_entry.func = whisky_nt_dispatch_wake;
    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    list_add_tail(&state.node, &whisky_nt_dispatch_waiters);
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    add_wait_queue(queue, &state.wait_entry);
    for (;;) {
        do {
            set_current_state(TASK_UNINTERRUPTIBLE);
        } while (whisky_nt_deliver_apc(state.thread_context, 0));
        if (whisky_nt_dispatch_wait_satisfied(&state))
            break;
        if (alertable && whisky_nt_dispatch_alert_pending(
                              state.thread_context, wait_mode, true)) {
            state.status = WHISKY_NT_STATUS_ALERTED;
            break;
        }
        if (timeout) {
            if (whisky_nt_wait_expired(deadline, clock))
                break;
            schedule_hrtimeout_range_clock(&deadline, 0, HRTIMER_MODE_ABS,
                                            clock);
        } else {
            schedule();
        }
    }
    __set_current_state(TASK_RUNNING);
    remove_wait_queue(queue, &state.wait_entry);
    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    if (!list_empty(&state.node))
        list_del_init(&state.node);
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    if (state.priority_boosted) {
        set_user_nice(current, state.original_nice);
    }
    if (state.status == WHISKY_NT_STATUS_ALERTED) {
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_ALERTED;
    }
    if (state.status != WHISKY_NT_STATUS_PENDING) {
        whisky_nt_xstate_resume();
        return state.status;
    }
    if (whisky_nt_dispatch_wait_satisfied(&state)) {
        whisky_nt_xstate_resume();
        return state.status;
    }
    whisky_nt_xstate_resume();
    return WHISKY_NT_STATUS_TIMEOUT;
}

struct whisky_nt_multiple_wait_state;

struct whisky_nt_multiple_wait_entry {
    wait_queue_entry_t wait_entry;
    struct whisky_nt_multiple_wait_state *state;
};

struct whisky_nt_multiple_wait_state {
    struct whisky_nt_dispatch_event *events[64];
    struct task_struct *task;
    struct whisky_task_context *thread_context;
    struct whisky_nt_multiple_wait_entry entries[64];
    wait_queue_head_t *queues[64];
    u32 count;
    u32 wait_type;
    s32 status;
    s32 wait_reason;
    s32 original_nice;
    u8 wait_mode;
    bool alertable;
    bool priority_boosted;
};

static s32 whisky_nt_dispatch_try_acquire_multiple(
    struct whisky_nt_multiple_wait_state *state)
{
    unsigned long flags;
    s32 result = WHISKY_NT_STATUS_PENDING;
    u32 index;

    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    if (state->wait_type == 1) {
        for (index = 0; index < state->count; ++index) {
            struct whisky_nt_dispatch_event *event = state->events[index];
            bool abandoned = false;
            bool satisfied;
            struct task_struct *owner;

            satisfied = READ_ONCE(event->signal_state) > 0;
            if (event->type == 2) {
                owner = READ_ONCE(event->owner);
                if (owner == current) {
                    WRITE_ONCE(event->signal_state,
                               READ_ONCE(event->signal_state) - 1);
                    satisfied = true;
                } else if (!owner && satisfied) {
                    get_task_struct(current);
                    WRITE_ONCE(event->owner, current);
                    WRITE_ONCE(event->signal_state,
                               READ_ONCE(event->signal_state) - 1);
                    whisky_nt_adjust_apc_disable(
                        -(s16)READ_ONCE(event->apc_disable), false);
                    if (list_empty(&event->mutant_list))
                        list_add_tail(&event->mutant_list,
                                      &whisky_nt_owned_mutants);
                }
                abandoned = !!(READ_ONCE(event->mutant_flags) & 1);
                if (satisfied && abandoned)
                    WRITE_ONCE(event->mutant_flags,
                               READ_ONCE(event->mutant_flags) & ~1U);
            } else if (satisfied && event->type == 1) {
                WRITE_ONCE(event->signal_state, 0);
            }
            if (satisfied) {
                result = (abandoned ? WHISKY_NT_STATUS_ABANDONED_WAIT_0 : 0) |
                         index;
                break;
            }
        }
    } else {
        bool all_satisfied = true;

        for (index = 0; index < state->count; ++index) {
            struct whisky_nt_dispatch_event *event = state->events[index];

            if (event->type == 2) {
                struct task_struct *owner = READ_ONCE(event->owner);

                if (owner != current &&
                    (owner || READ_ONCE(event->signal_state) <= 0)) {
                    all_satisfied = false;
                    break;
                }
            } else if (READ_ONCE(event->signal_state) <= 0) {
                all_satisfied = false;
                break;
            }
        }
        if (all_satisfied) {
            for (index = 0; index < state->count; ++index) {
                struct whisky_nt_dispatch_event *event = state->events[index];
                bool abandoned = false;

                if (event->type == 2) {
                    if (!READ_ONCE(event->owner)) {
                        get_task_struct(current);
                        WRITE_ONCE(event->owner, current);
                        WRITE_ONCE(event->signal_state,
                                   READ_ONCE(event->signal_state) - 1);
                        whisky_nt_adjust_apc_disable(
                            -(s16)READ_ONCE(event->apc_disable), false);
                        if (list_empty(&event->mutant_list))
                            list_add_tail(&event->mutant_list,
                                          &whisky_nt_owned_mutants);
                    }
                    abandoned = !!(READ_ONCE(event->mutant_flags) & 1);
                    if (abandoned) {
                        WRITE_ONCE(event->mutant_flags,
                                   READ_ONCE(event->mutant_flags) & ~1U);
                        if (result == WHISKY_NT_STATUS_PENDING)
                            result = WHISKY_NT_STATUS_ABANDONED_WAIT_0 + index;
                    }
                } else if (event->type == 1) {
                    WRITE_ONCE(event->signal_state, 0);
                }
            }
            if (result == WHISKY_NT_STATUS_PENDING)
                result = WHISKY_NT_STATUS_SUCCESS;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    return result;
}

static int whisky_nt_multiple_wait_wake(wait_queue_entry_t *entry,
                                        unsigned int mode,
                                        int wake_flags, void *key)
{
    struct whisky_nt_multiple_wait_entry *wait_entry =
        container_of(entry, struct whisky_nt_multiple_wait_entry, wait_entry);
    struct whisky_nt_multiple_wait_state *state = wait_entry->state;

    if (READ_ONCE(state->status) != WHISKY_NT_STATUS_PENDING)
        return 0;
    return default_wake_function(entry, mode, wake_flags, key);
}

static s32 WHISKY_NT_MS_ABI whisky_nt_KeWaitForMultipleObjects(
    u32 count, void **objects, u32 wait_type, s32 wait_reason,
    u8 wait_mode, u8 alertable, const s64 *timeout, void *wait_block_array)
{
    struct whisky_nt_multiple_wait_state *state;
    clockid_t clock = CLOCK_MONOTONIC;
    ktime_t deadline = 0;
    u32 queue_count = 0;
    u32 index;
    bool handed_off;
    s32 status;

    (void)wait_block_array;
    if (!count || count > 64 || !objects ||
        wait_type > 1 || wait_mode > 1 ||
        count > SIZE_MAX / sizeof(state->events[0]))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    state = kzalloc(sizeof(*state), GFP_KERNEL);
    if (!state)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    state->task = current;
    state->count = count;
    state->wait_type = wait_type;
    state->status = WHISKY_NT_STATUS_PENDING;
    state->wait_reason = wait_reason;
    state->original_nice = task_nice(current);
    state->wait_mode = wait_mode;
    state->alertable = !!alertable;
    if (copy_from_kernel_nofault(state->events, objects,
                                 count * sizeof(state->events[0]))) {
        kfree(state);
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }

    rcu_read_lock();
    state->thread_context = whisky_find_task_context_rcu(current);
    rcu_read_unlock();
    if (!state->thread_context) {
        kfree(state);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < count; ++index) {
        u32 prior;

        if (!state->events[index]) {
            kfree(state);
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
        for (prior = 0; prior < index; ++prior)
            if (state->events[prior] == state->events[index]) {
                kfree(state);
                return WHISKY_NT_STATUS_INVALID_PARAMETER;
            }
        state->queues[index] =
            whisky_nt_event_wait_queue(state->events[index]);
        for (prior = 0; prior < queue_count; ++prior)
            if (state->queues[prior] == state->queues[index])
                break;
        if (prior == queue_count)
            state->queues[queue_count++] = state->queues[index];
    }

    handed_off = whisky_nt_dispatch_consume_handoff();
    if (!handed_off)
        whisky_nt_xstate_suspend();
    if (timeout)
        deadline = whisky_nt_wait_deadline(READ_ONCE(*timeout), &clock);
    while (whisky_nt_deliver_apc(state->thread_context, 0))
        ;
    status = whisky_nt_dispatch_try_acquire_multiple(state);
    if (status != WHISKY_NT_STATUS_PENDING) {
        whisky_nt_xstate_resume();
        kfree(state);
        return status;
    }
    if (timeout && whisky_nt_wait_expired(deadline, clock)) {
        whisky_nt_xstate_resume();
        kfree(state);
        return WHISKY_NT_STATUS_TIMEOUT;
    }

    for (index = 0; index < queue_count; ++index) {
        state->entries[index].state = state;
        init_waitqueue_entry(&state->entries[index].wait_entry, current);
        state->entries[index].wait_entry.flags &= ~WQ_FLAG_EXCLUSIVE;
        state->entries[index].wait_entry.func = whisky_nt_multiple_wait_wake;
        add_wait_queue(state->queues[index], &state->entries[index].wait_entry);
    }

    for (;;) {
        set_current_state(TASK_UNINTERRUPTIBLE);
        while (whisky_nt_deliver_apc(state->thread_context, 0))
            set_current_state(TASK_UNINTERRUPTIBLE);
        status = whisky_nt_dispatch_try_acquire_multiple(state);
        if (status != WHISKY_NT_STATUS_PENDING)
            break;
        if (alertable && whisky_nt_dispatch_alert_pending(
                              state->thread_context, wait_mode, true)) {
            status = WHISKY_NT_STATUS_ALERTED;
            break;
        }
        if (timeout) {
            if (whisky_nt_wait_expired(deadline, clock)) {
                status = WHISKY_NT_STATUS_TIMEOUT;
                break;
            }
            schedule_hrtimeout_range_clock(&deadline, 0, HRTIMER_MODE_ABS,
                                            clock);
        } else {
            schedule();
        }
    }
    __set_current_state(TASK_RUNNING);
    for (index = 0; index < queue_count; ++index)
        remove_wait_queue(state->queues[index],
                          &state->entries[index].wait_entry);
    if (state->priority_boosted)
        set_user_nice(current, state->original_nice);
    whisky_nt_xstate_resume();
    kfree(state);
    return status;
}

static struct whisky_nt_resource_state *whisky_nt_resource_find_locked(
    void *resource)
{
    struct whisky_nt_resource_state *state;

    list_for_each_entry(state, &whisky_nt_resources, node)
        if (state->resource == resource)
            return state;
    return NULL;
}

static struct whisky_nt_resource_state *whisky_nt_resource_find(void *resource)
{
    struct whisky_nt_resource_state *state;

    mutex_lock(&whisky_nt_resource_lock);
    state = whisky_nt_resource_find_locked(resource);
    mutex_unlock(&whisky_nt_resource_lock);
    return state;
}

static struct whisky_nt_resource_holder *whisky_nt_resource_holder_find(
    struct whisky_nt_resource_state *state, struct task_struct *task)
{
    struct whisky_nt_resource_holder *holder;

    list_for_each_entry(holder, &state->holders, node)
        if (holder->task == task)
            return holder;
    return NULL;
}

static u8 whisky_nt_ExAcquireResourceLite(void *resource, u8 exclusive,
                                          u8 wait)
{
    struct whisky_nt_resource_state *state =
        whisky_nt_resource_find(resource);
    struct whisky_nt_resource_holder *holder;
    struct task_struct *nt_thread;
    bool acquired;

    if (!state || !resource)
        return 0;
    mutex_lock(&state->owner_lock);
    if (state->stopping) {
        mutex_unlock(&state->owner_lock);
        return 0;
    }
    holder = whisky_nt_resource_holder_find(state, current);
    if (holder) {
        if (exclusive)
            ++holder->exclusive_count;
        else
            ++holder->shared_count;
        ++state->active_entries;
        WRITE_ONCE(*(u32 *)((u8 *)resource + 0x40), state->active_entries);
        if (holder->exclusive_count)
            WRITE_ONCE(*(s16 *)((u8 *)resource + 0x18), -1);
        else
            WRITE_ONCE(*(s16 *)((u8 *)resource + 0x18),
                       min_t(u32, state->active_readers + 1, S16_MAX));
        mutex_unlock(&state->owner_lock);
        return 1;
    }
    holder = kzalloc(sizeof(*holder), wait ? GFP_KERNEL : GFP_ATOMIC);
    if (!holder) {
        mutex_unlock(&state->owner_lock);
        return 0;
    }
    mutex_unlock(&state->owner_lock);

    if (wait) {
        whisky_nt_xstate_suspend();
        if (exclusive)
            down_write(&state->semaphore);
        else
            down_read(&state->semaphore);
        whisky_nt_xstate_resume();
        acquired = true;
    } else {
        acquired = exclusive ? down_write_trylock(&state->semaphore) :
                               down_read_trylock(&state->semaphore);
    }
    mutex_lock(&state->owner_lock);
    if (!acquired || state->stopping) {
        if (acquired) {
            mutex_unlock(&state->owner_lock);
            if (exclusive)
                up_write(&state->semaphore);
            else
                up_read(&state->semaphore);
            mutex_lock(&state->owner_lock);
        }
        ++state->contention_count;
        WRITE_ONCE(*(u32 *)((u8 *)resource + 0x44), state->contention_count);
        mutex_unlock(&state->owner_lock);
        kfree(holder);
        return 0;
    }
    holder->task = current;
    if (exclusive) {
        holder->exclusive_count = 1;
        state->exclusive = true;
        WRITE_ONCE(*(s16 *)((u8 *)resource + 0x18), -1);
        WRITE_ONCE(*(u64 *)((u8 *)resource + 0x30),
                   (u64)(unsigned long)whisky_nt_KeGetCurrentThread());
        WRITE_ONCE(*(u32 *)((u8 *)resource + 0x38),
                   (READ_ONCE(*(u32 *)((u8 *)resource + 0x38)) & 7) | 8);
    } else {
        holder->shared_count = 1;
        ++state->active_readers;
        WRITE_ONCE(*(s16 *)((u8 *)resource + 0x18),
                   min_t(u32, state->active_readers, S16_MAX));
    }
    ++state->active_entries;
    get_task_struct(current);
    list_add_tail(&holder->node, &state->holders);
    WRITE_ONCE(*(u32 *)((u8 *)resource + 0x40), state->active_entries);
    nt_thread = whisky_nt_KeGetCurrentThread();
    WRITE_ONCE(*(u64 *)((u8 *)resource + 0x30),
               exclusive ? (u64)(unsigned long)nt_thread :
                           READ_ONCE(*(u64 *)((u8 *)resource + 0x30)));
    mutex_unlock(&state->owner_lock);
    return 1;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_ExAcquireResourceSharedLite(
    void *resource, u8 wait)
{
    return whisky_nt_ExAcquireResourceLite(resource, 0, wait);
}

static u8 WHISKY_NT_MS_ABI whisky_nt_ExAcquireResourceExclusiveLite(
    void *resource, u8 wait)
{
    return whisky_nt_ExAcquireResourceLite(resource, 1, wait);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ExInitializeResourceLite(void *resource)
{
    struct whisky_nt_resource_state *state;
    u64 *wait_list;

    if (!resource || ((unsigned long)resource & 7))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    state = kzalloc(sizeof(*state), GFP_KERNEL);
    if (!state)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    mutex_init(&state->owner_lock);
    init_rwsem(&state->semaphore);
    INIT_LIST_HEAD(&state->holders);
    state->resource = resource;
    state->owner_image = whisky_find_image_containing_get(
        (unsigned long)__builtin_return_address(0));

    memset(resource, 0, 0x68);
    wait_list = resource;
    WRITE_ONCE(wait_list[0], (u64)(unsigned long)wait_list);
    WRITE_ONCE(wait_list[1], (u64)(unsigned long)wait_list);
    mutex_lock(&whisky_nt_resource_lock);
    if (whisky_nt_resource_find_locked(resource)) {
        mutex_unlock(&whisky_nt_resource_lock);
        whisky_image_put(state->owner_image);
        kfree(state);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    list_add_tail(&state->node, &whisky_nt_resources);
    mutex_unlock(&whisky_nt_resource_lock);
    return WHISKY_NT_STATUS_SUCCESS;
}

static void WHISKY_NT_MS_ABI whisky_nt_ExReleaseResourceLite(void *resource)
{
    struct whisky_nt_resource_state *state =
        whisky_nt_resource_find(resource);
    struct whisky_nt_resource_holder *holder;
    bool release_exclusive;
    bool release_shared;

    if (!state || !resource)
        whisky_nt_bugcheck(0xc2, (unsigned long)resource);
    mutex_lock(&state->owner_lock);
    holder = whisky_nt_resource_holder_find(state, current);
    if (!holder || (!holder->shared_count && !holder->exclusive_count)) {
        mutex_unlock(&state->owner_lock);
        whisky_nt_bugcheck(0xc2, (unsigned long)resource);
    }
    release_exclusive = holder->exclusive_count != 0;
    release_shared = !release_exclusive;
    if (release_exclusive) {
        --holder->exclusive_count;
        state->exclusive = holder->exclusive_count != 0;
    } else {
        --holder->shared_count;
        --state->active_readers;
    }
    --state->active_entries;
    WRITE_ONCE(*(u32 *)((u8 *)resource + 0x40), state->active_entries);
    WRITE_ONCE(*(s16 *)((u8 *)resource + 0x18), state->exclusive ? -1 :
               min_t(u32, state->active_readers, S16_MAX));
    if (state->exclusive) {
        WRITE_ONCE(*(u64 *)((u8 *)resource + 0x30),
                   (u64)(unsigned long)whisky_nt_KeGetCurrentThread());
    } else {
        WRITE_ONCE(*(u64 *)((u8 *)resource + 0x30), 0);
        WRITE_ONCE(*(u32 *)((u8 *)resource + 0x38),
                   READ_ONCE(*(u32 *)((u8 *)resource + 0x38)) & 7);
    }
    if (!holder->shared_count && !holder->exclusive_count) {
        list_del_init(&holder->node);
        put_task_struct(holder->task);
        kfree(holder);
    }
    mutex_unlock(&state->owner_lock);
    if (release_exclusive)
        up_write(&state->semaphore);
    else if (release_shared)
        up_read(&state->semaphore);
}

static void whisky_nt_resource_destroy_state(
    struct whisky_nt_resource_state *state)
{
    whisky_image_put(state->owner_image);
    kfree(state);
}

static void whisky_nt_resource_cleanup_image(struct whisky_nt_image *image)
{
    struct whisky_nt_resource_state *state, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_nt_resource_lock);
    list_for_each_entry_safe(state, next, &whisky_nt_resources, node) {
        if (image && state->owner_image != image)
            continue;
        mutex_lock(&state->owner_lock);
        state->stopping = true;
        if (!list_empty(&state->holders)) {
            mutex_unlock(&state->owner_lock);
            mutex_unlock(&whisky_nt_resource_lock);
            whisky_nt_bugcheck(0xc4, (unsigned long)state->resource);
        }
        mutex_unlock(&state->owner_lock);
        list_move_tail(&state->node, &retired);
    }
    mutex_unlock(&whisky_nt_resource_lock);
    list_for_each_entry_safe(state, next, &retired, node) {
        list_del_init(&state->node);
        whisky_nt_resource_destroy_state(state);
    }
}

static char *whisky_nls_case_path;
static __le16 *whisky_nls_upcase;
module_param_named(nls_case_path, whisky_nls_case_path, charp, 0444);
MODULE_PARM_DESC(nls_case_path, "Path to the Windows installation's l_intl.nls");

static int whisky_nls_load_case_table(void)
{
    struct file *file;
    __le16 header[2], *table;
    loff_t position = 0;
    unsigned int count;
    size_t size;
    ssize_t result;

    if (!whisky_nls_case_path || !*whisky_nls_case_path)
        return 0;
    file = filp_open(whisky_nls_case_path, O_RDONLY, 0);
    if (IS_ERR(file))
        return PTR_ERR(file);
    result = kernel_read(file, header, sizeof(header), &position);
    if (result != sizeof(header)) {
        if (result >= 0)
            result = -EINVAL;
        goto close;
    }
    count = le16_to_cpu(header[1]);
    if (le16_to_cpu(header[0]) != 1 || count <= 256) {
        result = -EINVAL;
        goto close;
    }
    /* The uppercase offset starts at word 2. The next length word is
     * included in header[1] and is not part of the uppercase table. */
    --count;
    size = count * sizeof(*table);
    table = kmalloc(size, GFP_KERNEL);
    if (!table) {
        result = -ENOMEM;
        goto close;
    }
    result = kernel_read(file, table, size, &position);
    if (result != size) {
        if (result >= 0)
            result = -EINVAL;
        goto free;
    }
    for (unsigned int high = 0; high < 256; ++high) {
        unsigned int middle = le16_to_cpu(table[high]);

        if (middle > count - 16)
            goto invalid;
        for (unsigned int nibble = 0; nibble < 16; ++nibble)
            if (le16_to_cpu(table[middle + nibble]) > count - 16)
                goto invalid;
    }
    whisky_nls_upcase = table;
    result = 0;
    goto close;

invalid:
    result = -EINVAL;
free:
    kfree(table);
close:
    fput(file);
    return result;
}

static u16 whisky_nt_upcase_character(u16 character)
{
    const __le16 *table = whisky_nls_upcase;
    unsigned int middle, low;

    if (character >= 'a' && character <= 'z')
        return character - ('a' - 'A');
    if (character < 0xc0 || !table)
        return character;
    middle = le16_to_cpu(table[character >> 8]);
    low = le16_to_cpu(table[middle + ((character >> 4) & 0xf)]);
    return character + le16_to_cpu(table[low + (character & 0xf)]);
}

static int whisky_nt_compare_names(const u16 *left, u16 left_length,
                                   const u16 *right, u16 right_length)
{
    u16 index;

    for (index = 0; index < min(left_length, right_length) / sizeof(u16);
         ++index) {
        u16 a = whisky_nt_upcase_character(left[index]);
        u16 b = whisky_nt_upcase_character(right[index]);
        if (a != b)
            return (int)a - (int)b;
    }
    return (int)left_length - (int)right_length;
}

static bool whisky_registry_unicode_equal(const u16 *left, u16 left_length,
                                          const u16 *right, u16 right_length)
{
    return !whisky_nt_compare_names(left, left_length, right, right_length);
}

static size_t whisky_nt_unicode_length(const u16 *string)
{
    size_t length = 0;

    if (!string)
        return 0;
    while (length < 0x7fff && string[length])
        ++length;
    return length;
}

static int whisky_registry_publish_current_control_set(unsigned int number)
{
    static const u16 system_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m'
    };
    static const u16 link_name[] = {
        'C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t'
    };
    u16 target[64];
    char target_ascii[64];
    int target_length;
    struct whisky_nt_object *parent;
    struct whisky_nt_object *target_key;
    struct whisky_nt_object *link;
    struct whisky_registry_key *link_record;
    u16 *link_target;
    u16 *published_name;

    if (!number || number > 999)
        return -EINVAL;
    target_length = scnprintf(target_ascii, sizeof(target_ascii),
                              "\\Registry\\Machine\\System\\ControlSet%03u",
                              number);
    for (int index = 0; index < target_length; ++index)
        target[index] = target_ascii[index];
    target_key = whisky_registry_namespace_key(target,
                                                target_length * sizeof(u16),
                                                true);
    if (!target_key)
        return -ENOMEM;
    parent = whisky_registry_namespace_key(system_path, sizeof(system_path),
                                           true);
    if (!parent) {
        whisky_object_put(target_key);
        return -ENOMEM;
    }
    link = whisky_alloc_native_object(WHISKY_NT_OBJECT_SYMBOLIC_LINK,
                                      NULL, 0, NULL);
    link_record = kzalloc(sizeof(*link_record), GFP_KERNEL);
    link_target = kmemdup(target, target_length * sizeof(u16), GFP_KERNEL);
    published_name = kmemdup(link_name, sizeof(link_name), GFP_KERNEL);
    if (!link || !link_record || !link_target || !published_name) {
        if (link)
            whisky_object_put(link);
        kfree(link_record);
        kfree(link_target);
        kfree(published_name);
        whisky_object_put(parent);
        whisky_object_put(target_key);
        return -ENOMEM;
    }
    link->target = link_target;
    link->target_length = target_length * sizeof(u16);
    mutex_lock(&whisky_nt_namespace_lock);
    {
        struct whisky_nt_object *existing =
            whisky_namespace_find_child_locked(parent, link_name,
                                               sizeof(link_name), true);

        if (existing && existing->type == WHISKY_NT_OBJECT_SYMBOLIC_LINK) {
            u16 *old_target = existing->target;

            existing->target = link_target;
            existing->target_length = target_length * sizeof(u16);
            link->target = NULL;
            link->target_length = 0;
            mutex_unlock(&whisky_nt_namespace_lock);
            kfree(old_target);
            kfree(link_record);
            kfree(published_name);
            whisky_object_put(link);
            whisky_object_put(parent);
            whisky_object_put(target_key);
            return 0;
        }
        if (existing) {
            mutex_unlock(&whisky_nt_namespace_lock);
            kfree(published_name);
            whisky_object_put(link);
            whisky_object_put(parent);
            whisky_object_put(target_key);
            return -EEXIST;
        }
    }
    whisky_namespace_publish_locked(link, parent, published_name,
                                    sizeof(link_name), true);
    link_record->object = link;
    list_add_tail(&link_record->node, &whisky_registry_key_objects);
    mutex_unlock(&whisky_nt_namespace_lock);
    whisky_object_put(parent);
    whisky_object_put(target_key);
    return 0;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_ExIsSoftBoot(void)
{
    pr_info("whisky_ntmm: ExIsSoftBoot value=%u\n",
            READ_ONCE(whisky_soft_boot));
    return READ_ONCE(whisky_soft_boot);
}

/* This is the executive-owned result array consumed by the storage boot
 * drivers.  Windows allocates a count followed by 0x1c-byte records from its
 * loader block.  Whisky exposes the configured C: system disk as one record
 * backed by the host's single presented storage device. */
static u32 WHISKY_NT_MS_ABI whisky_nt_IoGetBootDiskInformationLite(
    void **information)
{
    u8 *result;
    u32 disk_number;
    u32 partition_number;
    u32 phase;

    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoGetBootDiskInformationLite information=%px\n",
                information);

    if (!information)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    mutex_lock(&whisky_boot_context_lock);
    phase = whisky_boot_initialization_phase;
    disk_number = whisky_boot_disk_number;
    partition_number = whisky_boot_partition_number;
    if (!whisky_boot_volume_configured) {
        mutex_unlock(&whisky_boot_context_lock);
        return WHISKY_NT_STATUS_DEVICE_NOT_READY;
    }
    mutex_unlock(&whisky_boot_context_lock);
    if (phase >= 2)
        return WHISKY_NT_STATUS_DEVICE_NOT_READY;
    result = whisky_nt_pool_allocate(WHISKY_NT_POOL_NX, 4 + 0x1c,
                                    0x49626f44);
    if (!result)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    put_unaligned_le32(1, result);
    put_unaligned_le32(0, result + 4);
    put_unaligned_le32(partition_number, result + 8);
    put_unaligned_le32(disk_number, result + 12);
    put_unaligned_le32(0, result + 16);
    put_unaligned_le32(0, result + 20);
    put_unaligned_le32(0, result + 24);
    put_unaligned_le32(0x20000100, result + 28);
    *information = result;
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoGetBootDiskInformationLite_trace(
    void **information)
{
    pr_info("whisky_ntmm: IoGetBootDiskInformationLite enter information=%px\n",
            information);
    u32 status = whisky_nt_IoGetBootDiskInformationLite(information);

    pr_info("whisky_ntmm: IoGetBootDiskInformationLite status=%08x out=%px value=%px\n",
            status, information, information ? *information : NULL);
    return status;
}

static void WHISKY_NT_MS_ABI whisky_nt_ExFreePool(void *allocation)
{
    whisky_nt_xstate_suspend();
    whisky_nt_pool_free(allocation, 0, false,
                        (unsigned long)__builtin_return_address(0));
    whisky_nt_xstate_resume();
}

void *WHISKY_NT_MS_ABI whisky_nt_ExAllocatePoolWithTag_normal(
    u32 pool_type, size_t size, u32 tag);
void *WHISKY_NT_MS_ABI whisky_nt_ExAllocatePoolWithTag_raise(
    u32 pool_type, size_t size, u32 tag,
    struct whisky_seh_context *context);

void *WHISKY_NT_MS_ABI whisky_nt_ExAllocatePoolWithTag_normal(
    u32 pool_type, size_t size, u32 tag)
{
    void *allocation;

    /* ExAllocatePoolWithTag returns the target status value in the pointer
     * register for an invalid pool type.  Zero-size requests are the only
     * ordinary NULL result before allocation failure handling. */
    if (!whisky_nt_pool_is_valid_type(pool_type))
        return (void *)(unsigned long)(u32)WHISKY_NT_STATUS_INVALID_PARAMETER;

    whisky_nt_xstate_suspend();
    allocation = whisky_nt_pool_allocate(pool_type, size, tag);
    whisky_nt_xstate_resume();
    if (!allocation && size &&
        (pool_type & WHISKY_NT_POOL_RAISE_IF_FAILURE))
        panic("raise-on-failure pool allocation used the non-raising frontend");
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: NT pool allocate caller=%px pointer=%px size=%zu type=%08x tag=%08x\n",
                __builtin_return_address(0), allocation, size, pool_type, tag);
    return allocation;
}

void *WHISKY_NT_MS_ABI whisky_nt_ExAllocatePoolWithTag_raise(
    u32 pool_type, size_t size, u32 tag,
    struct whisky_seh_context *context)
{
    void *allocation;

    if (!whisky_nt_pool_is_valid_type(pool_type))
        return (void *)(unsigned long)(u32)WHISKY_NT_STATUS_INVALID_PARAMETER;
    whisky_nt_xstate_suspend();
    allocation = whisky_nt_pool_allocate(pool_type, size, tag);
    whisky_nt_xstate_resume();
    if (allocation || !size)
        return allocation;
    if (!(pool_type & WHISKY_NT_POOL_RAISE_IF_FAILURE))
        return NULL;
    if (!context || !whisky_seh_raise_status_context(
                        WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES, context))
        panic("Whisky pool allocation exception lost");
    whisky_seh_RtlRestoreContext(context, NULL);
    __builtin_trap();
}

extern void *WHISKY_NT_MS_ABI whisky_nt_ExAllocatePoolWithTag(
    u32 pool_type, size_t size, u32 tag);

static void WHISKY_NT_MS_ABI whisky_nt_ExFreePoolWithTag(
    void *allocation, u32 tag)
{
    (void)tag;
    whisky_nt_xstate_suspend();
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: NT pool free caller=%px pointer=%px tag=%08x\n",
                __builtin_return_address(0), allocation, tag);
    /* The supplied ntoskrnl wrapper at RVA 0x9b4140 only adjusts RSP and
     * tail-calls its pointer-only free worker. The second argument is ignored
     * by this target revision. */
    whisky_nt_pool_free(allocation, 0, false,
                        (unsigned long)__builtin_return_address(0));
    whisky_nt_xstate_resume();
}

static u64 WHISKY_NT_MS_ABI whisky_nt_KeQueryPerformanceCounter(
    u64 *performance_frequency)
{
    if (performance_frequency)
        WRITE_ONCE(*performance_frequency, NSEC_PER_SEC);
    return ktime_get_ns();
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCreateSymbolicLink_impl(
    struct whisky_nt_kernel_unicode_string *link_name,
    struct whisky_nt_kernel_unicode_string *target_name)
{
    struct whisky_nt_object *parent = NULL;
    struct whisky_nt_object *object = NULL;
    u16 *link_buffer = NULL;
    u16 *target_buffer = NULL;
    u16 *leaf = NULL;
    u16 link_length = 0;
    u16 target_length = 0;
    u16 leaf_length = 0;
    int result;

    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoCreateSymbolicLink link=%px target=%px\n",
                link_name, target_name);

    if (!link_name || !target_name)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    result = whisky_copy_kernel_unicode_string(link_name, &link_buffer,
                                               &link_length);
    if (result)
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_INVALID_PARAMETER;
    result = whisky_copy_kernel_unicode_string(target_name, &target_buffer,
                                               &target_length);
    if (result) {
        kfree(link_buffer);
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoCreateSymbolicLink copied link_len=%u target_len=%u\n",
                link_length, target_length);
    result = whisky_resolve_parent(NULL, NULL, link_buffer, link_length, true,
                                   &parent, &leaf, &leaf_length);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoCreateSymbolicLink parent_result=%d leaf_len=%u parent=%px\n",
                result, leaf_length, parent);
    if (result) {
        kfree(link_buffer);
        kfree(target_buffer);
        if (result == -EXDEV)
            return WHISKY_NT_STATUS_OBJECT_PATH_SYNTAX_BAD;
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND;
    }
    object = whisky_alloc_native_object(WHISKY_NT_OBJECT_SYMBOLIC_LINK,
                                        NULL, 0, NULL);
    if (!object) {
        whisky_object_put(parent);
        kfree(leaf);
        kfree(link_buffer);
        kfree(target_buffer);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    object->target = target_buffer;
    object->target_length = target_length;
    mutex_lock(&whisky_nt_namespace_lock);
    if (whisky_namespace_find_child_locked(parent, leaf, leaf_length, true)) {
        mutex_unlock(&whisky_nt_namespace_lock);
        whisky_object_put(object);
        whisky_object_put(parent);
        kfree(leaf);
        kfree(link_buffer);
        return WHISKY_NT_STATUS_OBJECT_NAME_COLLISION;
    }
    whisky_namespace_publish_locked(object, parent, leaf, leaf_length, true);
    mutex_unlock(&whisky_nt_namespace_lock);
    whisky_object_put(object);
    whisky_object_put(parent);
    kfree(link_buffer);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCreateSymbolicLink(
    struct whisky_nt_kernel_unicode_string *link_name,
    struct whisky_nt_kernel_unicode_string *target_name)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_IoCreateSymbolicLink_impl(link_name, target_name);
    whisky_nt_xstate_resume();

    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoCreateSymbolicLink status=%08x link=%px target=%px\n",
                status, link_name, target_name);
    return status;
}

static u32 whisky_nt_delete_symbolic_link(
    struct whisky_nt_kernel_unicode_string *link_name)
{
    struct whisky_nt_object *object = NULL;
    struct whisky_nt_object *parent = NULL;
    bool drop_permanent_reference;
    u16 *name = NULL;
    u16 *leaf = NULL;
    u16 name_length = 0;
    u16 leaf_length = 0;
    int result;

    if (!link_name)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    result = whisky_copy_kernel_unicode_string(link_name, &name,
                                               &name_length);
    if (result)
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_INVALID_PARAMETER;
    result = whisky_resolve_parent(NULL, NULL, name, name_length, true,
                                   &parent, &leaf, &leaf_length);
    kfree(name);
    if (result || !parent) {
        kfree(leaf);
        if (result == -EXDEV)
            return WHISKY_NT_STATUS_OBJECT_PATH_SYNTAX_BAD;
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    object = whisky_object_get(whisky_namespace_find_child_locked(
        parent, leaf, leaf_length, true));
    kfree(leaf);
    if (!object || object->type != WHISKY_NT_OBJECT_SYMBOLIC_LINK) {
        mutex_unlock(&whisky_nt_namespace_lock);
        whisky_object_put(parent);
        if (object)
            whisky_object_put(object);
        return object ? WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH :
                        WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    drop_permanent_reference =
        whisky_object_set_permanent_locked(object, false);
    mutex_unlock(&whisky_nt_namespace_lock);
    whisky_object_put(parent);
    if (drop_permanent_reference)
        whisky_object_put(object);
    whisky_prune_namespace_chain(object);
    whisky_object_put(object);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoDeleteSymbolicLink(
    struct whisky_nt_kernel_unicode_string *link_name)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_delete_symbolic_link(link_name);
    whisky_nt_xstate_resume();
    return status;
}

static u32 whisky_nt_register_pnp_notification(
    u32 event_category, u32 event_flags, void *category_data,
    void *driver_object, void *callback, void *context,
    void **notification_entry)
{
    struct whisky_nt_pnp_notification *notification;
    struct whisky_nt_object *driver_ref;
    struct whisky_nt_pnp_interface **existing = NULL;
    size_t category_data_size = 0;
    unsigned int existing_count = 0;
    unsigned int existing_index = 0;

    if (notification_entry)
        WRITE_ONCE(*notification_entry, NULL);

    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoRegisterPlugPlayNotification enter category=%u flags=%08x data=%px driver=%px callback=%px context=%px out=%px\n",
                event_category, event_flags, category_data, driver_object,
                callback, context, notification_entry);
    if (!notification_entry || !callback || !driver_object ||
        event_category < WHISKY_NT_PNP_EVENT_HARDWARE_PROFILE ||
        event_category > WHISKY_NT_PNP_EVENT_SOFT_RESTART)
        return event_category < WHISKY_NT_PNP_EVENT_HARDWARE_PROFILE ||
                       event_category > WHISKY_NT_PNP_EVENT_SOFT_RESTART
                   ? WHISKY_NT_STATUS_INVALID_PARAMETER_1
                   : WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (event_category == WHISKY_NT_PNP_EVENT_DEVICE_INTERFACE) {
        if (!category_data)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        category_data_size = sizeof(notification->interface_class);
    } else if (event_category == WHISKY_NT_PNP_EVENT_TARGET_DEVICE) {
        if (!category_data)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        /* PnpGetRelatedTargetDevice sends IRP_MN_QUERY_DEVICE_RELATIONS and
         * returns STATUS_NO_SUCH_DEVICE when no PDO relation exists. The
         * current executive has no device-node/relation implementation, so
         * retaining this caller pointer would violate target lifetime rules. */
        return WHISKY_NT_STATUS_NO_SUCH_DEVICE;
    }
    driver_ref = whisky_reference_native_body(driver_object,
                                               WHISKY_NT_OBJECT_DRIVER);
    if (!driver_ref)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    notification = kzalloc(sizeof(*notification), GFP_KERNEL);
    if (!notification) {
        whisky_object_put(driver_ref);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    INIT_LIST_HEAD(&notification->node);
    refcount_set(&notification->refs, 1);
    atomic_set(&notification->callbacks, 0);
    init_waitqueue_head(&notification->rundown);
    notification->event_category = event_category;
    notification->event_flags = event_flags;
    if (category_data_size)
        memcpy(notification->interface_class, category_data,
               category_data_size);
    notification->category_data = category_data_size
        ? notification->interface_class : category_data;
    notification->callback = callback;
    notification->context = context;
    notification->driver_object = driver_ref;
    if (!whisky_image_claim_callback(callback, &notification->callback_image)) {
        whisky_nt_pnp_notification_put(notification);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    mutex_lock(&whisky_nt_native_lock);
    if (driver_ref->native_delete_pending || driver_ref->native_unloading) {
        mutex_unlock(&whisky_nt_native_lock);
        whisky_nt_pnp_notification_put(notification);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    mutex_lock(&whisky_nt_pnp_lock);
    if (event_category == WHISKY_NT_PNP_EVENT_DEVICE_INTERFACE &&
        (event_flags & WHISKY_NT_PNP_INCLUDE_EXISTING_INTERFACES)) {
        struct whisky_nt_pnp_interface *interface;

        list_for_each_entry(interface, &whisky_nt_pnp_interfaces, node)
            if (interface->enabled && !interface->removed &&
                whisky_nt_guid_equal(interface->interface_class,
                                     notification->interface_class))
                ++existing_count;
        if (existing_count) {
            existing = kcalloc(existing_count, sizeof(*existing), GFP_KERNEL);
            if (!existing) {
                mutex_unlock(&whisky_nt_pnp_lock);
                mutex_unlock(&whisky_nt_native_lock);
                whisky_nt_pnp_notification_put(notification);
                return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            }
            list_for_each_entry(interface, &whisky_nt_pnp_interfaces, node) {
                if (!interface->enabled || interface->removed ||
                    !whisky_nt_guid_equal(interface->interface_class,
                                          notification->interface_class))
                    continue;
                refcount_inc(&interface->refs);
                existing[existing_index++] = interface;
            }
            refcount_inc(&notification->refs);
        }
    }
    notification->registration_sequence = whisky_nt_pnp_event_sequence;
    notification->replaying = existing_index != 0;
    list_add_tail(&notification->node, &whisky_nt_pnp_notifications);
    *notification_entry = notification;
    mutex_unlock(&whisky_nt_pnp_lock);
    mutex_unlock(&whisky_nt_native_lock);
    for (unsigned int index = 0; index < existing_index; ++index) {
        struct whisky_nt_pnp_interface *interface = existing[index];
        struct whisky_nt_kernel_unicode_string name = {
            .length = interface->symbolic_length,
            .maximum_length = interface->symbolic_length + sizeof(u16),
            .buffer = interface->symbolic_name,
        };
        struct whisky_nt_pnp_interface_change change = {0};
        static const u8 arrival_guid[16] = {
            0x04, 0x40, 0x3a, 0xcb, 0xf0, 0x46, 0xd0, 0x11,
            0xb0, 0x8f, 0x00, 0xaa, 0x00, 0x38, 0x3e, 0x1f
        };
        change.version = 1;
        change.size = sizeof(change);
        memcpy(change.event_guid, arrival_guid, sizeof(arrival_guid));
        memcpy(change.interface_class, interface->interface_class,
               sizeof(change.interface_class));
        change.symbolic_link_name = &name;
        whisky_nt_pnp_invoke(notification, &change);
        whisky_nt_pnp_interface_put(interface);
    }
    if (existing_index) {
        mutex_lock(&whisky_nt_pnp_lock);
        notification->replaying = false;
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_wake_worker();
        whisky_nt_pnp_notification_put(notification);
    }
    kfree(existing);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoRegisterPlugPlayNotification category=%u flags=%08x callback=%px driver=%px entry=%px status=success\n",
                event_category, event_flags, callback, driver_object,
                notification);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoRegisterPlugPlayNotification(
    u32 event_category, u32 event_flags, void *category_data,
    void *driver_object, void *callback, void *context,
    void **notification_entry)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_register_pnp_notification(
        event_category, event_flags, category_data, driver_object, callback,
        context, notification_entry);
    whisky_nt_xstate_resume();
    return status;
}

static void whisky_nt_pnp_unlink_notification_locked(
    struct whisky_nt_pnp_notification *notification)
{
    struct whisky_nt_pnp_delivery_cursor *cursor;
    struct list_head *node = &notification->node;

    list_for_each_entry(cursor, &whisky_nt_pnp_delivery_cursors, node) {
        if (!cursor->next)
            continue;
        if (cursor->last == node) {
            if (cursor->next == node)
                cursor->next = NULL;
            cursor->last = node->prev;
        } else if (cursor->next == node) {
            cursor->next = node->next;
        }
    }
    notification->removed = true;
    list_del_init(node);
    if (!atomic_read(&notification->callbacks))
        whisky_nt_pnp_release_image_locked(notification);
    whisky_nt_pnp_wake_worker();
}

static u32 whisky_nt_unregister_pnp_notification(
    void *notification_entry)
{
    struct whisky_nt_pnp_notification *notification;
    bool found = false;

    if (!notification_entry)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(notification, &whisky_nt_pnp_notifications, node) {
        if (notification != notification_entry)
            continue;
        whisky_nt_pnp_unlink_notification_locked(notification);
        found = true;
        break;
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    if (!found)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (!whisky_nt_pnp_callback_self_unregister(notification))
        wait_event(notification->rundown,
                   atomic_read(&notification->callbacks) == 0);
    whisky_nt_pnp_notification_put(notification);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoUnregisterPlugPlayNotification(
    void *notification_entry)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_unregister_pnp_notification(notification_entry);
    whisky_nt_xstate_resume();
    return status;
}

static void whisky_nt_pnp_cleanup(struct whisky_nt_object *driver)
{
    struct whisky_nt_pnp_notification *notification, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry_safe(notification, next,
                             &whisky_nt_pnp_notifications, node) {
        if (!driver || notification->driver_object == driver) {
            whisky_nt_pnp_unlink_notification_locked(notification);
            list_add_tail(&notification->node, &retired);
        }
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    list_for_each_entry_safe(notification, next, &retired, node) {
        list_del_init(&notification->node);
        if (!whisky_nt_pnp_callback_self_unregister(notification))
            wait_event(notification->rundown,
                       atomic_read(&notification->callbacks) == 0);
        whisky_nt_pnp_notification_put(notification);
    }
}

struct whisky_nt_guid_parts {
    u32 data1;
    u16 data2;
    u16 data3;
    u8 data4[8];
};

static unsigned int whisky_nt_ascii_to_utf16(u16 *destination,
                                             unsigned int offset,
                                             const char *source)
{
    while (*source)
        destination[offset++] = (u8)*source++;
    return offset;
}

static int whisky_nt_guid_ascii(const u8 guid[16], char output[40])
{
    const struct whisky_nt_guid_parts *parts =
        (const struct whisky_nt_guid_parts *)guid;

    return scnprintf(output, 40,
                     "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
                     le32_to_cpu(parts->data1), le16_to_cpu(parts->data2),
                     le16_to_cpu(parts->data3), parts->data4[0],
                     parts->data4[1], parts->data4[2], parts->data4[3],
                     parts->data4[4], parts->data4[5], parts->data4[6],
                     parts->data4[7]);
}

static int whisky_nt_pnp_build_interface_name(
    const u8 interface_class[16], const u16 *instance_id,
    u16 instance_length, const u16 *reference, u16 reference_length,
    u16 **name, u16 *name_length)
{
    char guid[40];
    unsigned int guid_length;
    unsigned int chars;
    unsigned int offset = 0;
    u16 *buffer;

    if (!instance_id || (instance_length & 1) ||
        (reference_length & 1) ||
        whisky_nt_guid_ascii(interface_class, guid) < 0)
        return -EINVAL;
    guid_length = strlen(guid);
    chars = 4 + instance_length / sizeof(u16) + 1 + guid_length +
            (reference_length ? 1 + reference_length / sizeof(u16) : 0);
    if (chars > 0x7ffe / sizeof(u16))
        return -ENAMETOOLONG;
    buffer = kmalloc((chars + 1) * sizeof(*buffer), GFP_KERNEL);
    if (!buffer)
        return -ENOMEM;
    offset = whisky_nt_ascii_to_utf16(buffer, offset, "\\??\\");
    for (unsigned int index = 0; index < instance_length / sizeof(u16);
         ++index) {
        u16 character = instance_id[index];

        buffer[offset++] = character == '\\' || character == '/' ?
                               '#' : character;
    }
    buffer[offset++] = '#';
    for (unsigned int index = 0; index < guid_length; ++index)
        buffer[offset++] = guid[index];
    if (reference_length) {
        buffer[offset++] = '\\';
        memcpy(buffer + offset, reference, reference_length);
        offset += reference_length / sizeof(u16);
    }
    buffer[offset] = 0;
    *name = buffer;
    *name_length = offset * sizeof(u16);
    return 0;
}

static struct whisky_nt_object *whisky_nt_pnp_build_interface_registry_key(
    const struct whisky_nt_pnp_interface *entry)
{
    static const u16 value_name[] = {
        'S', 'y', 'm', 'b', 'o', 'l', 'i', 'c', 'L', 'i', 'n', 'k'
    };
    char guid[40];
    static const char prefix[] =
        "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\";
    u16 *path;
    unsigned int guid_length;
    unsigned int prefix_length;
    unsigned int tail_length;
    unsigned int reference_chars;
    unsigned int path_chars;
    unsigned int offset;
    struct whisky_nt_object *key;
    int result;

    if (!entry || !entry->symbolic_name || entry->symbolic_length < 8 ||
        whisky_nt_guid_ascii(entry->interface_class, guid) < 0)
        return NULL;
    prefix_length = sizeof(prefix) - 1;
    guid_length = strlen(guid);
    tail_length = entry->symbolic_length / sizeof(u16) - 4;
    reference_chars = entry->reference_length / sizeof(u16);
    if (reference_chars)
        tail_length -= 1 + reference_chars;
    path_chars = prefix_length + guid_length + 1 + 4 + tail_length +
                 2 + reference_chars;
    if (path_chars > 0x7ffe / sizeof(u16))
        return NULL;
    path = kmalloc((path_chars + 1) * sizeof(*path), GFP_KERNEL);
    if (!path)
        return NULL;
    offset = whisky_nt_ascii_to_utf16(path, 0, prefix);
    for (unsigned int index = 0; index < guid_length; ++index)
        path[offset++] = guid[index];
    path[offset++] = '\\';
    path[offset++] = '#';
    path[offset++] = '#';
    path[offset++] = '?';
    path[offset++] = '#';
    memcpy(path + offset, entry->symbolic_name + 4,
           tail_length * sizeof(*path));
    offset += tail_length;
    path[offset++] = '\\';
    path[offset++] = '#';
    if (reference_chars) {
        memcpy(path + offset, entry->reference_string,
               entry->reference_length);
        offset += reference_chars;
    }
    path[offset] = 0;
    result = whisky_registry_set_value(path, offset * sizeof(u16),
                                       value_name, sizeof(value_name),
                                       WHISKY_NT_REG_SZ,
                                       entry->symbolic_name,
                                       entry->symbolic_length + sizeof(u16),
                                       &key);
    kfree(path);
    return result ? NULL : key;
}

static struct whisky_nt_pnp_device_node *whisky_nt_pnp_node_get(
    struct whisky_nt_pnp_device_node *node)
{
    if (node && refcount_inc_not_zero(&node->refs))
        return node;
    return NULL;
}

static struct whisky_nt_pnp_device_node *whisky_nt_pnp_node_from_device(
    void *device_body)
{
    struct whisky_nt_device_object_layout *device = device_body;
    struct whisky_nt_device_object_extension_layout *extension;
    struct whisky_nt_pnp_device_node *node = NULL;

    if (!device || !device->device_object_extension)
        return NULL;
    extension = device->device_object_extension;
    mutex_lock(&whisky_nt_pnp_lock);
    node = extension->device_node;
    if (node && node->removed)
        node = NULL;
    else
        node = whisky_nt_pnp_node_get(node);
    mutex_unlock(&whisky_nt_pnp_lock);
    return node;
}

#define WHISKY_NT_PNP_RESOURCE_MAX_SIZE (1024U * 1024U)

static int whisky_nt_pnp_resource_list_size(const void *resource_list,
                                             u32 maximum_size, u32 *size_out)
{
    const u8 *bytes = resource_list;
    u32 full_count;
    u32 total = sizeof(full_count);

    if (maximum_size < sizeof(full_count))
        return -EINVAL;
    if (copy_from_kernel_nofault(&full_count, bytes, sizeof(full_count)))
        return -EFAULT;
    for (u32 index = 0; index < full_count; ++index) {
        u32 partial_count;

        if (maximum_size - total < 16)
            return -EINVAL;
        if (copy_from_kernel_nofault(&partial_count, bytes + total + 12,
                                     sizeof(partial_count)))
            return -EFAULT;
        total += 16;
        if (partial_count > (maximum_size - total) / 20)
            return -EINVAL;
        for (u32 partial = 0; partial < partial_count; ++partial) {
            u8 descriptor[20];
            u32 extra = 0;

            if (maximum_size - total < sizeof(descriptor))
                return -EINVAL;
            if (copy_from_kernel_nofault(descriptor, bytes + total,
                                         sizeof(descriptor)))
                return -EFAULT;
            total += sizeof(descriptor);
            if (descriptor[0] == 5) /* CmResourceTypeDeviceSpecific */
                extra = get_unaligned_le32(descriptor + 4);
            if (extra > maximum_size - total)
                return -EINVAL;
            total += extra;
        }
    }
    *size_out = total;
    return 0;
}

static int whisky_nt_pnp_copy_resource_blob(const void *source, u32 size,
                                             void **copy_out)
{
    void *copy;

    *copy_out = NULL;
    if (!source)
        return 0;
    copy = kmalloc(size, GFP_KERNEL);
    if (!copy)
        return -ENOMEM;
    if (copy_from_kernel_nofault(copy, source, size)) {
        kfree(copy);
        return -EFAULT;
    }
    *copy_out = copy;
    return 0;
}

static int whisky_nt_pnp_copy_requirements(const void *source, void **copy_out,
                                           u32 *size_out)
{
    const u8 *bytes;
    u32 offset = 32;
    u32 alternatives;
    u32 size;
    int result;

    *copy_out = NULL;
    *size_out = 0;
    if (!source)
        return 0;
    if (copy_from_kernel_nofault(&size, source, sizeof(size)))
        return -EFAULT;
    if (size < offset || size > WHISKY_NT_PNP_RESOURCE_MAX_SIZE)
        return -EINVAL;
    result = whisky_nt_pnp_copy_resource_blob(source, size, copy_out);
    if (result)
        return result;
    bytes = *copy_out;
    if (get_unaligned_le32(bytes) != size)
        goto invalid;
    alternatives = get_unaligned_le32(bytes + 28);
    for (u32 index = 0; index < alternatives; ++index) {
        u32 count;

        if (size - offset < 8)
            goto invalid;
        count = get_unaligned_le32(bytes + offset + 4);
        offset += 8;
        if (count > (size - offset) / 32)
            goto invalid;
        offset += count * 32;
    }
    *size_out = size;
    return 0;

invalid:
    kfree(*copy_out);
    *copy_out = NULL;
    return -EINVAL;
}

static void whisky_nt_pnp_interface_unpublish(
    struct whisky_nt_pnp_interface *entry)
{
    struct whisky_nt_object *link = entry->link_object;
    bool last;

    lockdep_assert_held(&whisky_nt_pnp_lock);
    if (WARN_ON_ONCE(!link->pnp_link_users))
        return;
    mutex_lock(&whisky_nt_namespace_lock);
    last = --link->pnp_link_users == 0;
    mutex_unlock(&whisky_nt_namespace_lock);
    if (last)
        whisky_prune_namespace_chain(link);
}

static void whisky_nt_pnp_interface_put(struct whisky_nt_pnp_interface *entry)
{
    if (!entry || !refcount_dec_and_test(&entry->refs))
        return;
    whisky_object_put(entry->link_object);
    whisky_object_put(entry->registry_key);
    whisky_nt_pnp_node_put(entry->device);
    kfree(entry->reference_string);
    kfree(entry->symbolic_name);
    kfree(entry);
}

static void whisky_nt_pnp_node_put(struct whisky_nt_pnp_device_node *node)
{
    if (!node || !refcount_dec_and_test(&node->refs))
        return;
    whisky_object_put(node->registry_key);
    kfree(node->instance_id);
    kfree(node);
}

static void whisky_nt_pnp_node_remove(struct whisky_nt_pnp_device_node *node)
{
    LIST_HEAD(retired);
    struct whisky_nt_pnp_interface *entry, *next;

    if (!node)
        return;
    mutex_lock(&whisky_nt_pnp_lock);
    if (node->removed) {
        mutex_unlock(&whisky_nt_pnp_lock);
        return;
    }
    node->removed = true;
    node->device_object = NULL;
    if (!list_empty(&node->node))
        list_del_init(&node->node);
    list_for_each_entry_safe(entry, next, &node->interfaces, device_node) {
        entry->removed = true;
        if (entry->enabled) {
            whisky_nt_pnp_interface_unpublish(entry);
            entry->enabled = false;
            entry->teardown_event.symbolic_name =
                (struct whisky_nt_kernel_unicode_string){
                    .length = entry->symbolic_length,
                    .maximum_length = entry->symbolic_length + sizeof(u16),
                    .buffer = entry->symbolic_name,
                };
            whisky_nt_pnp_queue_event_locked(entry, &entry->teardown_event,
                                             false);
        }
        list_del_init(&entry->device_node);
        if (!list_empty(&entry->node))
            list_del_init(&entry->node);
        list_add_tail(&entry->node, &retired);
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    list_for_each_entry_safe(entry, next, &retired, node) {
        list_del_init(&entry->node);
        whisky_nt_pnp_interface_put(entry);
    }
    whisky_nt_pnp_node_put(node);
}

static int whisky_nt_pnp_create_link_object(
    struct whisky_nt_pnp_interface *entry)
{
    struct whisky_nt_pnp_device_node *node = entry->device;
    struct whisky_nt_object *link;
    struct whisky_nt_pnp_interface *candidate;
    struct whisky_nt_object *device;
    u16 *target;
    u16 *leaf;
    unsigned int target_chars;
    unsigned int leaf_chars;
    unsigned int offset;

    if (!node || !node->device_object || node->removed)
        return -ENODEV;
    device = node->device_object;
    if (!device->name)
        return -ENODEV;
    list_for_each_entry(candidate, &node->interfaces, device_node) {
        if (whisky_nt_guid_equal(candidate->interface_class,
                                 entry->interface_class)) {
            entry->link_object = whisky_object_get(candidate->link_object);
            return 0;
        }
    }
    if (entry->symbolic_length <= 8 ||
        (entry->symbolic_name[0] != '\\' ||
         entry->symbolic_name[1] != '?' ||
         entry->symbolic_name[2] != '?' ||
         entry->symbolic_name[3] != '\\'))
        return -EINVAL;
    leaf_chars = entry->symbolic_length / sizeof(u16) - 4;
    if (entry->reference_length)
        leaf_chars -= 1 + entry->reference_length / sizeof(u16);
    leaf = kmemdup(entry->symbolic_name + 4,
                   leaf_chars * sizeof(u16), GFP_KERNEL);
    if (!leaf)
        return -ENOMEM;
    target_chars = 8 + device->name_length / sizeof(u16);
    target = kmalloc((target_chars + 1) * sizeof(*target), GFP_KERNEL);
    if (!target) {
        kfree(leaf);
        return -ENOMEM;
    }
    offset = whisky_nt_ascii_to_utf16(target, 0, "\\Device\\");
    memcpy(target + offset, device->name, device->name_length);
    offset += device->name_length / sizeof(u16);
    target[offset] = 0;
    link = whisky_alloc_native_object(WHISKY_NT_OBJECT_SYMBOLIC_LINK,
                                      NULL, 0, NULL);
    if (!link) {
        kfree(target);
        kfree(leaf);
        return -ENOMEM;
    }
    link->target = target;
    link->target_length = offset * sizeof(u16);
    link->name = leaf;
    link->name_length = leaf_chars * sizeof(u16);
    entry->link_object = link;
    return 0;
}

static bool whisky_nt_pnp_reference_equal(const u16 *left, u16 left_length,
                                          const u16 *right, u16 right_length)
{
    return left_length == right_length &&
           (!left_length || whisky_name_equal(left, left_length,
                                              right, right_length));
}

static u32 whisky_nt_IoRegisterDeviceInterface_impl(
    void *physical_device, const u8 *interface_class,
    struct whisky_nt_kernel_unicode_string *reference_string,
    struct whisky_nt_kernel_unicode_string *symbolic_link_name)
{
    struct whisky_nt_object *device_object;
    struct whisky_nt_pnp_device_node *node;
    struct whisky_nt_pnp_interface *entry;
    u16 *reference = NULL;
    u16 reference_length = 0;
    u16 *output;
    int result;

    if (symbolic_link_name)
        memset(symbolic_link_name, 0, sizeof(*symbolic_link_name));
    if (!physical_device || !interface_class || !symbolic_link_name)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    device_object = whisky_reference_native_body(
        physical_device, WHISKY_NT_OBJECT_DEVICE);
    if (!device_object)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    node = whisky_nt_pnp_node_from_device(physical_device);
    if (!node || !node->is_pdo) {
        if (node)
            whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
    }
    if (reference_string) {
        if (!reference_string->buffer || (reference_string->length & 1) ||
            reference_string->length > reference_string->maximum_length ||
            reference_string->length > 0x7ffe) {
            whisky_nt_pnp_node_put(node);
            whisky_object_put(device_object);
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
        reference_length = reference_string->length;
        for (u16 index = 0; index < reference_length / sizeof(u16); ++index)
            if (reference_string->buffer[index] == '\\' ||
                reference_string->buffer[index] == '/') {
                whisky_object_put(device_object);
                whisky_nt_pnp_node_put(node);
                return WHISKY_NT_STATUS_INVALID_PARAMETER;
            }
        if (reference_length) {
            reference = kmemdup(reference_string->buffer, reference_length,
                                GFP_KERNEL);
            if (!reference) {
                whisky_nt_pnp_node_put(node);
                whisky_object_put(device_object);
                return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            }
        }
    }

    mutex_lock(&whisky_nt_pnp_lock);
    if (node->removed) {
        mutex_unlock(&whisky_nt_pnp_lock);
        kfree(reference);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
    }
    list_for_each_entry(entry, &node->interfaces, device_node) {
        if (whisky_nt_guid_equal(entry->interface_class, interface_class) &&
            whisky_nt_pnp_reference_equal(entry->reference_string,
                                           entry->reference_length,
                                           reference, reference_length)) {
            output = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                              entry->symbolic_length +
                                                  sizeof(u16),
                                              WHISKY_NT_POOL_TAG_STRING);
            if (!output) {
                mutex_unlock(&whisky_nt_pnp_lock);
                kfree(reference);
                whisky_nt_pnp_node_put(node);
                whisky_object_put(device_object);
                return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            }
            memcpy(output, entry->symbolic_name, entry->symbolic_length);
            output[entry->symbolic_length / sizeof(u16)] = 0;
            symbolic_link_name->length = entry->symbolic_length;
            symbolic_link_name->maximum_length = entry->symbolic_length +
                                                  sizeof(u16);
            symbolic_link_name->buffer = output;
            mutex_unlock(&whisky_nt_pnp_lock);
            kfree(reference);
            whisky_nt_pnp_node_put(node);
            whisky_object_put(device_object);
            return WHISKY_NT_STATUS_SUCCESS;
        }
    }
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        mutex_unlock(&whisky_nt_pnp_lock);
        kfree(reference);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    INIT_LIST_HEAD(&entry->node);
    INIT_LIST_HEAD(&entry->device_node);
    refcount_set(&entry->refs, 1);
    entry->device = whisky_nt_pnp_node_get(node);
    if (!entry->device) {
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_interface_put(entry);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    entry->reference_string = reference;
    entry->reference_length = reference_length;
    memcpy(entry->interface_class, interface_class, 16);
    result = whisky_nt_pnp_build_interface_name(
        interface_class, node->instance_id, node->instance_length,
        reference, reference_length, &entry->symbolic_name,
        &entry->symbolic_length);
    if (result) {
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_interface_put(entry);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
               WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    result = whisky_nt_pnp_create_link_object(entry);
    if (result) {
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_interface_put(entry);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
               WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    output = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                     entry->symbolic_length + sizeof(u16),
                                     WHISKY_NT_POOL_TAG_STRING);
    if (!output) {
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_interface_put(entry);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    entry->registry_key = whisky_nt_pnp_build_interface_registry_key(entry);
    if (!entry->registry_key) {
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pool_free(output, WHISKY_NT_POOL_TAG_STRING, true, 0);
        whisky_nt_pnp_interface_put(entry);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    list_add_tail(&entry->node, &whisky_nt_pnp_interfaces);
    list_add_tail(&entry->device_node, &node->interfaces);
    memcpy(output, entry->symbolic_name, entry->symbolic_length);
    output[entry->symbolic_length / sizeof(u16)] = 0;
    symbolic_link_name->length = entry->symbolic_length;
    symbolic_link_name->maximum_length = entry->symbolic_length + sizeof(u16);
    symbolic_link_name->buffer = output;
    mutex_unlock(&whisky_nt_pnp_lock);
    whisky_nt_pnp_node_put(node);
    whisky_object_put(device_object);
    return WHISKY_NT_STATUS_SUCCESS;
}

static bool whisky_nt_pnp_valid_interface_name(const u16 *name, u16 length,
                                                u16 *lookup_length)
{
    unsigned int characters = length / sizeof(u16);
    unsigned int end = 4;
    const u16 *guid;

    if (characters < 48 || name[0] != '\\' || name[2] != '?' ||
        name[3] != '\\' || (name[1] != '?' && name[1] != '\\'))
        return false;
    while (end < characters && name[end] && name[end] != '\\')
        ++end;
    if (end < 48)
        return false;
    guid = name + end - 38;
    if (guid[0] != '{' || guid[37] != '}')
        return false;
    for (unsigned int i = 1; i < 37; ++i) {
        u16 ch = guid[i];

        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (ch != '-')
                return false;
        } else if (ch > U8_MAX || hex_to_bin(ch) < 0) {
            return false;
        }
    }
    if (end < characters && name[end] == '\\') {
        ++end;
        while (end < characters && name[end]) {
            if (name[end] == '\\')
                return false;
            ++end;
        }
    }
    *lookup_length = end * sizeof(u16);
    return true;
}

static u32 whisky_nt_IoSetDeviceInterfaceState_impl(
    struct whisky_nt_kernel_unicode_string *symbolic_link_name, u8 enable)
{
    struct whisky_nt_pnp_interface *entry = NULL;
    struct whisky_nt_pnp_interface *candidate;
    struct whisky_nt_pnp_event *event;
    u16 lookup_length;

    if (!symbolic_link_name || !symbolic_link_name->buffer ||
        !symbolic_link_name->length ||
        (symbolic_link_name->length & 1) ||
        symbolic_link_name->length > U16_MAX - sizeof(u16) ||
        symbolic_link_name->length > symbolic_link_name->maximum_length)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (!whisky_nt_pnp_valid_interface_name(symbolic_link_name->buffer,
                                           symbolic_link_name->length,
                                           &lookup_length))
        return WHISKY_NT_STATUS_OBJECT_NAME_INVALID;
    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(candidate, &whisky_nt_pnp_interfaces, node) {
        const unsigned int prefix = 4 * sizeof(u16);

        if (whisky_name_equal(candidate->symbolic_name + 4,
                              candidate->symbolic_length - prefix,
                              symbolic_link_name->buffer + 4,
                              lookup_length - prefix)) {
            entry = candidate;
            break;
        }
    }
    if (!entry || entry->removed) {
        mutex_unlock(&whisky_nt_pnp_lock);
        return WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (!!enable == entry->enabled) {
        mutex_unlock(&whisky_nt_pnp_lock);
        return enable ? WHISKY_NT_STATUS_OBJECT_NAME_EXISTS :
                        WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    event = kmalloc(sizeof(*event) + symbolic_link_name->length + sizeof(u16),
                    GFP_KERNEL);
    if (!event) {
        mutex_unlock(&whisky_nt_pnp_lock);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    event->symbolic_name.length = symbolic_link_name->length;
    event->symbolic_name.maximum_length = symbolic_link_name->length + sizeof(u16);
    event->symbolic_name.buffer = (u16 *)(event + 1);
    memcpy(event->symbolic_name.buffer, symbolic_link_name->buffer,
           symbolic_link_name->length);
    event->symbolic_name.buffer[symbolic_link_name->length / sizeof(u16)] = 0;
    if (enable) {
        struct whisky_nt_object *link = entry->link_object;

        mutex_lock(&whisky_nt_namespace_lock);
        if (!link->namespace_published) {
            if (whisky_namespace_find_child_locked(
                    whisky_nt_dos_directory, link->name,
                    link->name_length, true)) {
                mutex_unlock(&whisky_nt_namespace_lock);
                mutex_unlock(&whisky_nt_pnp_lock);
                kfree(event);
                return WHISKY_NT_STATUS_OBJECT_NAME_COLLISION;
            }
            whisky_namespace_publish_locked(link, whisky_nt_dos_directory,
                                            link->name, link->name_length,
                                            false);
        }
        ++link->pnp_link_users;
        mutex_unlock(&whisky_nt_namespace_lock);
    } else {
        whisky_nt_pnp_interface_unpublish(entry);
    }
    entry->enabled = !!enable;
    whisky_nt_pnp_queue_event_locked(entry, event, !!enable);
    mutex_unlock(&whisky_nt_pnp_lock);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_IoGetDeviceInterfaces_impl(
    const u8 *interface_class, void *physical_device, u32 flags,
    u16 **symbolic_link_list)
{
    struct whisky_nt_object *device_object = NULL;
    struct whisky_nt_pnp_device_node *node = NULL;
    struct whisky_nt_pnp_interface *entry;
    size_t required_chars = 1;
    bool include_inactive =
        !!(flags & WHISKY_NT_DEVICE_INTERFACE_INCLUDE_NONACTIVE);
    u16 *output;
    size_t offset = 0;

    if (!symbolic_link_list)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    *symbolic_link_list = NULL;
    if (!interface_class)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (physical_device) {
        device_object = whisky_reference_native_body(
            physical_device, WHISKY_NT_OBJECT_DEVICE);
        if (!device_object) {
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
        node = whisky_nt_pnp_node_from_device(physical_device);
        if (!node || !node->is_pdo) {
            if (node)
                whisky_nt_pnp_node_put(node);
            whisky_object_put(device_object);
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
    }
    mutex_lock(&whisky_nt_pnp_lock);
    if (node && node->removed) {
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    list_for_each_entry(entry, &whisky_nt_pnp_interfaces, node) {
        if (!whisky_nt_guid_equal(entry->interface_class, interface_class) ||
            entry->removed || (!entry->enabled && !include_inactive) ||
            (node && entry->device != node))
            continue;
        required_chars = size_add(required_chars,
                                  entry->symbolic_length / sizeof(u16) + 1);
    }
    output = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                     array_size(required_chars, sizeof(u16)),
                                     WHISKY_NT_POOL_TAG_STRING);
    if (!output) {
        mutex_unlock(&whisky_nt_pnp_lock);
        if (node)
            whisky_nt_pnp_node_put(node);
        if (device_object)
            whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    list_for_each_entry(entry, &whisky_nt_pnp_interfaces, node) {
        if (!whisky_nt_guid_equal(entry->interface_class, interface_class) ||
            entry->removed || (!entry->enabled && !include_inactive) ||
            (node && entry->device != node))
            continue;
        memcpy(output + offset, entry->symbolic_name,
               entry->symbolic_length);
        offset += entry->symbolic_length / sizeof(u16);
        output[offset++] = 0;
    }
    output[offset] = 0;
    *symbolic_link_list = output;
    mutex_unlock(&whisky_nt_pnp_lock);
    if (node)
        whisky_nt_pnp_node_put(node);
    if (device_object)
        whisky_object_put(device_object);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoRegisterDeviceInterface(
    void *physical_device, const u8 *interface_class,
    struct whisky_nt_kernel_unicode_string *reference_string,
    struct whisky_nt_kernel_unicode_string *symbolic_link_name)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_IoRegisterDeviceInterface_impl(
        physical_device, interface_class, reference_string,
        symbolic_link_name);
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoSetDeviceInterfaceState(
    struct whisky_nt_kernel_unicode_string *symbolic_link_name, u8 enable)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_IoSetDeviceInterfaceState_impl(symbolic_link_name,
                                                     enable);
    whisky_nt_xstate_resume();
    if (!enable && (s32)status < 0)
        return WHISKY_NT_STATUS_SUCCESS;
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoGetDeviceInterfaces(
    const u8 *interface_class, void *physical_device, u32 flags,
    u16 **symbolic_link_list)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_IoGetDeviceInterfaces_impl(
        interface_class, physical_device, flags, symbolic_link_list);
    whisky_nt_xstate_resume();
    return status;
}

static bool whisky_nt_guid_equal(const u8 left[16], const u8 right[16])
{
    return !memcmp(left, right, 16);
}

static struct whisky_nt_em_definition *whisky_nt_em_find_definition_locked(
    struct list_head *definitions, const u8 guid[16])
{
    struct whisky_nt_em_definition *definition;

    list_for_each_entry(definition, definitions, node)
        if (whisky_nt_guid_equal(definition->guid, guid))
            return definition;
    return NULL;
}

static int whisky_nt_em_guid_parse(const char *text, size_t length, u8 guid[16])
{
    u8 bytes[16];
    unsigned int output = 0;
    int high = -1;
    size_t index;

    if (length < 36 || text[0] != '{' || text[length - 1] != '}')
        return -EINVAL;
    for (index = 1; index + 1 < length; ++index) {
        unsigned int nibble;
        char character = text[index];

        if (character == '-')
            continue;
        if (character >= '0' && character <= '9')
            nibble = character - '0';
        else if (character >= 'a' && character <= 'f')
            nibble = character - 'a' + 10;
        else if (character >= 'A' && character <= 'F')
            nibble = character - 'A' + 10;
        else
            return -EINVAL;
        if (high < 0) {
            high = nibble;
        } else {
            if (output >= sizeof(bytes))
                return -EINVAL;
            bytes[output++] = (high << 4) | nibble;
            high = -1;
        }
    }
    if (output != sizeof(bytes) || high >= 0)
        return -EINVAL;
    guid[0] = bytes[3]; guid[1] = bytes[2];
    guid[2] = bytes[1]; guid[3] = bytes[0];
    guid[4] = bytes[5]; guid[5] = bytes[4];
    guid[6] = bytes[7]; guid[7] = bytes[6];
    memcpy(guid + 8, bytes + 8, 8);
    return 0;
}

static void whisky_nt_em_free_definitions(struct list_head *definitions)
{
    struct whisky_nt_em_definition *definition, *next;

    list_for_each_entry_safe(definition, next, definitions, node) {
        list_del(&definition->node);
        kfree(definition->name);
        kfree(definition);
    }
}

static unsigned int whisky_nt_em_definition_count(struct list_head *definitions)
{
    struct whisky_nt_em_definition *definition;
    unsigned int count = 0;

    list_for_each_entry(definition, definitions, node)
        ++count;
    return count;
}

static int whisky_nt_em_parse_definition_section(
    struct list_head *definitions, const char *data, size_t length,
    const char *section_name)
{
    char current_section[64] = {};
    char *logical_line = kmalloc(4096, GFP_KERNEL);
    size_t logical_length = 0;
    size_t cursor = 0;
    int result = 0;

    if (!logical_line)
        return -ENOMEM;
    while (cursor < length) {
        size_t line_start = cursor;
        size_t line_length;
        size_t end;
        bool continued;

        while (cursor < length && data[cursor] != '\n')
            ++cursor;
        line_length = cursor - line_start;
        if (cursor < length)
            ++cursor;
        while (line_length && (data[line_start + line_length - 1] == '\r' ||
                               data[line_start + line_length - 1] == ' ' ||
                               data[line_start + line_length - 1] == '\t'))
            --line_length;
        if (!logical_length && line_length >= 2 &&
            data[line_start] == '[' && data[line_start + line_length - 1] == ']') {
            size_t name_length = line_length - 2;

            if (name_length >= sizeof(current_section)) {
                result = -EINVAL;
                break;
            }
            memcpy(current_section, data + line_start + 1, name_length);
            current_section[name_length] = 0;
            continue;
        }
        if (strcasecmp(current_section, section_name)) {
            logical_length = 0;
            continue;
        }
        continued = line_length && data[line_start + line_length - 1] == '\\';
        if (continued)
            --line_length;
        if (line_length > 4096 - logical_length) {
            result = -E2BIG;
            break;
        }
        memcpy(logical_line + logical_length, data + line_start, line_length);
        logical_length += line_length;
        if (continued)
            continue;
        logical_line[logical_length] = 0;
        end = logical_length;
        logical_length = 0;
        while (end && (logical_line[end - 1] == ' ' ||
                       logical_line[end - 1] == '\t'))
            logical_line[--end] = 0;
        char *line = logical_line;
        while (*line == ' ' || *line == '\t')
            ++line;
        char *comment = strchr(line, ';');
        if (comment)
            *comment = 0;
        end = strlen(line);
        while (end && (line[end - 1] == ' ' || line[end - 1] == '\t'))
            line[--end] = 0;
        if (!end)
            continue;
        if (line[0] == '[' && line[end - 1] == ']') {
            size_t name_length = end - 2;

            if (name_length >= sizeof(current_section)) {
                result = -EINVAL;
                break;
            }
            memcpy(current_section, line + 1, name_length);
            current_section[name_length] = 0;
            continue;
        }
        if (strcasecmp(current_section, section_name))
            continue;
        char *equals = strchr(line, '=');
        if (!equals)
            continue;
        *equals++ = 0;
        char *name_end = line + strlen(line);
        while (name_end > line && (name_end[-1] == ' ' || name_end[-1] == '\t'))
            *--name_end = 0;
        while (*equals == ' ' || *equals == '\t')
            ++equals;
        char *guid_end = strchr(equals, '}');
        if (!guid_end || equals[0] != '{')
            continue;
        ++guid_end;
        struct whisky_nt_em_definition *definition =
            kzalloc(sizeof(*definition), GFP_KERNEL);
        if (!definition) {
            result = -ENOMEM;
            break;
        }
        result = whisky_nt_em_guid_parse(equals, guid_end - equals,
                                          definition->guid);
        if (result) {
            kfree(definition);
            break;
        }
        definition->name = kstrdup(line, GFP_KERNEL);
        if (!definition->name) {
            kfree(definition);
            result = -ENOMEM;
            break;
        }
        INIT_LIST_HEAD(&definition->node);
        list_add_tail(&definition->node, definitions);
    }
    kfree(logical_line);
    return result;
}

static u32 whisky_nt_em_load_database(const void *data, u32 length)
{
    LIST_HEAD(entry_types);
    LIST_HEAD(callbacks);
    LIST_HEAD(rule_types);
    int result;

    if (!data || !length || length > 4 * 1024 * 1024)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    result = whisky_nt_em_parse_definition_section(
        &entry_types, data, length, "EntryTypeGuidDef");
    pr_info("whisky_ntmm: EM INF EntryTypeGuidDef status=%d count=%u\n",
            result, whisky_nt_em_definition_count(&entry_types));
    if (!result)
        result = whisky_nt_em_parse_definition_section(
            &callbacks, data, length, "CallbackGuidDef");
    pr_info("whisky_ntmm: EM INF CallbackGuidDef status=%d count=%u\n",
            result, whisky_nt_em_definition_count(&callbacks));
    if (!result)
        result = whisky_nt_em_parse_definition_section(
            &rule_types, data, length, "RuleNameGuidDef");
    pr_info("whisky_ntmm: EM INF RuleNameGuidDef status=%d count=%u\n",
            result, whisky_nt_em_definition_count(&rule_types));
    if (result || list_empty(&entry_types) || list_empty(&callbacks)) {
        whisky_nt_em_free_definitions(&entry_types);
        whisky_nt_em_free_definitions(&callbacks);
        whisky_nt_em_free_definitions(&rule_types);
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    mutex_lock(&whisky_nt_em_lock);
    if (whisky_nt_em_database_loaded) {
        mutex_unlock(&whisky_nt_em_lock);
        whisky_nt_em_free_definitions(&entry_types);
        whisky_nt_em_free_definitions(&callbacks);
        whisky_nt_em_free_definitions(&rule_types);
        return WHISKY_NT_STATUS_ALREADY_REGISTERED;
    }
    list_splice_tail_init(&entry_types, &whisky_nt_em_entry_types);
    list_splice_tail_init(&callbacks, &whisky_nt_em_callbacks);
    list_splice_tail_init(&rule_types, &whisky_nt_em_rule_types);
    whisky_nt_em_database_loaded = true;
    mutex_unlock(&whisky_nt_em_lock);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_em_reset_database(void)
{
    struct whisky_nt_em_provider *provider, *provider_next;
    struct whisky_nt_em_definition *definition;
    LIST_HEAD(retired_providers);
    LIST_HEAD(retired_entry_types);
    LIST_HEAD(retired_callbacks);
    LIST_HEAD(retired_rules);
    void *kernel_registration;

    mutex_lock(&whisky_nt_em_lock);
    kernel_registration = whisky_nt_em_kernel_registration;
    whisky_nt_em_kernel_registration = NULL;
    mutex_unlock(&whisky_nt_em_lock);
    if (kernel_registration)
        whisky_nt_EmProviderDeregister(kernel_registration);

    mutex_lock(&whisky_nt_em_lock);
    list_for_each_entry_safe(provider, provider_next, &whisky_nt_em_providers,
                             node) {
        list_del_init(&provider->node);
        list_add_tail(&provider->node, &retired_providers);
    }
    list_for_each_entry(definition, &whisky_nt_em_entry_types, node)
        definition->provider = NULL;
    list_splice_init(&whisky_nt_em_entry_types, &retired_entry_types);
    list_splice_init(&whisky_nt_em_callbacks, &retired_callbacks);
    list_splice_init(&whisky_nt_em_rule_types, &retired_rules);
    whisky_nt_em_database_loaded = false;
    mutex_unlock(&whisky_nt_em_lock);

    list_for_each_entry_safe(provider, provider_next, &retired_providers,
                             node) {
        struct whisky_nt_em_interface *interface, *interface_next;

        list_del(&provider->node);
        list_for_each_entry_safe(interface, interface_next,
                                 &provider->interfaces, node) {
            list_del(&interface->node);
            whisky_image_release_callback(interface->callback_image);
            kfree(interface);
        }
        whisky_object_put(provider->owner);
        kfree(provider);
    }
    whisky_nt_em_free_definitions(&retired_entry_types);
    whisky_nt_em_free_definitions(&retired_callbacks);
    whisky_nt_em_free_definitions(&retired_rules);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_em_initialize_kernel_provider(void)
{
    struct whisky_nt_image *kernel_image = NULL;
    const void *interface_descriptors;
    void *registration = NULL;
    u32 status;

    mutex_lock(&whisky_nt_image_lock);
    list_for_each_entry(kernel_image, &whisky_nt_images, node) {
        if (kernel_image->module_name &&
            whisky_module_name_equal("ntoskrnl.exe",
                                     (const u8 *)kernel_image->module_name,
                                     strlen(kernel_image->module_name)) &&
            whisky_image_get(kernel_image))
            break;
    }
    if (&kernel_image->node == &whisky_nt_images)
        kernel_image = NULL;
    mutex_unlock(&whisky_nt_image_lock);
    if (!kernel_image)
        return WHISKY_NT_STATUS_DEVICE_NOT_READY;
    if (kernel_image->image_size < 0x2d10 + 6 * 0x18) {
        whisky_image_put(kernel_image);
        return WHISKY_NT_STATUS_INVALID_IMAGE_FORMAT;
    }
    interface_descriptors = (u8 *)kernel_image->mapping + 0x2d10;
    status = whisky_nt_EmProviderRegister(NULL, NULL, 0,
                                           interface_descriptors, 6,
                                           &registration);
    mutex_lock(&whisky_nt_em_lock);
    if ((s32)status >= 0)
        whisky_nt_em_kernel_registration = registration;
    mutex_unlock(&whisky_nt_em_lock);
    whisky_nt_xstate_resume();
    whisky_image_put(kernel_image);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_EmProviderRegister_impl(
    void *provider_owner, const void *provider_descriptors,
    u32 provider_descriptor_count, const void *interface_descriptors,
    u32 interface_descriptor_count, void **registration_out)
{
    struct whisky_nt_em_provider *provider;
    struct whisky_nt_object *owner = NULL;
    u8 provider_guid[16];
    u32 index;
    u32 status = WHISKY_NT_STATUS_INVALID_PARAMETER;
    void *null_registration = NULL;
    bool have_provider_guid = false;

    if (!registration_out ||
        (provider_descriptor_count && !provider_descriptors) ||
        (interface_descriptor_count && !interface_descriptors) ||
        provider_descriptor_count > 256 || interface_descriptor_count > 256)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (whisky_copy_to_kernel_nofault(registration_out,
                                      &null_registration,
                                      sizeof(null_registration)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (provider_owner) {
        owner = whisky_reference_native_body(provider_owner,
                                              WHISKY_NT_OBJECT_DRIVER);
        if (!owner) {
            kfree(provider);
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
    }
    provider = kzalloc(sizeof(*provider), GFP_KERNEL);
    if (!provider) {
        whisky_object_put(owner);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    INIT_LIST_HEAD(&provider->node);
    INIT_LIST_HEAD(&provider->interfaces);
    refcount_set(&provider->refs, 1);
    provider->owner = owner;
    provider->descriptor_count = provider_descriptor_count;

    mutex_lock(&whisky_nt_em_lock);
    if (!whisky_nt_em_database_loaded) {
        status = WHISKY_NT_STATUS_DEVICE_NOT_READY;
        goto fail_locked;
    }
    for (index = 0; index < provider_descriptor_count; ++index) {
        struct { const u8 *guid; u64 reserved0; u64 reserved1; } descriptor;
        struct whisky_nt_em_definition *definition;

        if (copy_from_kernel_nofault(
                &descriptor,
                (const u8 *)provider_descriptors + index * sizeof(descriptor),
                sizeof(descriptor)) || !descriptor.guid ||
            copy_from_kernel_nofault(provider_guid, descriptor.guid,
                                     sizeof(provider_guid))) {
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            goto fail_locked;
        }
        definition = whisky_nt_em_find_definition_locked(
            &whisky_nt_em_entry_types, provider_guid);
        if (!definition) {
            status = WHISKY_NT_STATUS_NOT_FOUND;
            goto fail_locked;
        }
        if (definition->provider && definition->provider != provider) {
            status = WHISKY_NT_STATUS_OBJECT_NAME_COLLISION;
            goto fail_locked;
        }
        if (!have_provider_guid) {
            memcpy(provider->provider_guid, provider_guid, sizeof(provider_guid));
            have_provider_guid = true;
        }
        definition->provider = provider;
    }
    for (index = 0; index < interface_descriptor_count; ++index) {
        struct {
            const u8 *guid;
            void *callback;
            void *context;
        } descriptor;
        struct whisky_nt_em_definition *definition;
        struct whisky_nt_em_interface *interface;
        struct whisky_nt_image *callback_image = NULL;

        if (copy_from_kernel_nofault(
                &descriptor,
                (const u8 *)interface_descriptors + index * sizeof(descriptor),
                sizeof(descriptor)) || !descriptor.guid || !descriptor.callback ||
            copy_from_kernel_nofault(provider_guid, descriptor.guid,
                                     sizeof(provider_guid))) {
            pr_info("whisky_ntmm: EM interface descriptor access failure index=%u descriptors=%px guid=%px callback=%px\n",
                    index, interface_descriptors, descriptor.guid,
                    descriptor.callback);
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            goto fail_locked;
        }
        definition = whisky_nt_em_find_definition_locked(
            &whisky_nt_em_callbacks, provider_guid);
        if (!definition) {
            status = WHISKY_NT_STATUS_NOT_FOUND;
            goto fail_locked;
        }
        if (!whisky_image_claim_callback(descriptor.callback, &callback_image)) {
            pr_info("whisky_ntmm: EM callback is not owned index=%u guid=%pUb callback=%px\n",
                    index, provider_guid, descriptor.callback);
            status = WHISKY_NT_STATUS_PROCEDURE_NOT_FOUND;
            goto fail_locked;
        }
        interface = kzalloc(sizeof(*interface), GFP_KERNEL);
        if (!interface) {
            whisky_image_release_callback(callback_image);
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            goto fail_locked;
        }
        INIT_LIST_HEAD(&interface->node);
        memcpy(interface->guid, provider_guid, sizeof(interface->guid));
        interface->callback = descriptor.callback;
        interface->context = descriptor.context;
        interface->callback_image = callback_image;
        list_add_tail(&interface->node, &provider->interfaces);
    }
    list_add_tail(&provider->node, &whisky_nt_em_providers);
    mutex_unlock(&whisky_nt_em_lock);
    if (whisky_copy_to_kernel_nofault(registration_out, &provider,
                                      sizeof(provider))) {
        whisky_nt_EmProviderDeregister(provider);
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
    return WHISKY_NT_STATUS_SUCCESS;

fail_locked:
    {
        struct whisky_nt_em_definition *definition;
        struct whisky_nt_em_interface *interface, *next;

        list_for_each_entry(definition, &whisky_nt_em_entry_types, node)
            if (definition->provider == provider)
                definition->provider = NULL;
        list_for_each_entry_safe(interface, next, &provider->interfaces, node) {
            list_del(&interface->node);
            whisky_image_release_callback(interface->callback_image);
            kfree(interface);
        }
    }
    mutex_unlock(&whisky_nt_em_lock);
    whisky_object_put(owner);
    kfree(provider);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_EmProviderRegister(
    void *provider_owner, const void *provider_descriptors,
    u32 provider_descriptor_count, const void *interface_descriptors,
    u32 interface_descriptor_count, void **registration_out)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_EmProviderRegister_impl(
        provider_owner, provider_descriptors, provider_descriptor_count,
        interface_descriptors, interface_descriptor_count, registration_out);
    whisky_nt_xstate_resume();
    return status;
}

static void WHISKY_NT_MS_ABI whisky_nt_EmProviderDeregister(void *registration)
{
    struct whisky_nt_em_provider *provider = registration;
    struct whisky_nt_em_definition *definition;
    struct whisky_nt_em_interface *interface, *next;
    LIST_HEAD(retired_interfaces);

    if (!provider)
        return;
    mutex_lock(&whisky_nt_em_lock);
    if (list_empty(&provider->node)) {
        mutex_unlock(&whisky_nt_em_lock);
        return;
    }
    list_del_init(&provider->node);
    list_for_each_entry(definition, &whisky_nt_em_entry_types, node)
        if (definition->provider == provider)
            definition->provider = NULL;
    list_splice_init(&provider->interfaces, &retired_interfaces);
    mutex_unlock(&whisky_nt_em_lock);
    list_for_each_entry_safe(interface, next, &retired_interfaces, node) {
        list_del(&interface->node);
        whisky_image_release_callback(interface->callback_image);
        kfree(interface);
    }
    whisky_object_put(provider->owner);
    kfree(provider);
}

/* PnP callbacks own a reference across invocation. Unregister removes the
 * record immediately, while driver teardown waits for callback rundown before
 * the image can be released. */
static void whisky_nt_pnp_queue_event_locked(
    struct whisky_nt_pnp_interface *entry, struct whisky_nt_pnp_event *event,
    bool arrival)
{
    lockdep_assert_held(&whisky_nt_pnp_lock);
    refcount_inc(&entry->refs);
    event->interface = entry;
    event->arrival = arrival;
    event->sequence = ++whisky_nt_pnp_event_sequence;
    list_add_tail(&event->node, &whisky_nt_pnp_events);
    whisky_nt_pnp_wake_worker();
}

static bool whisky_nt_pnp_deliver_interface_change(
    const struct whisky_nt_pnp_event *event)
{
    struct whisky_nt_pnp_interface *entry = event->interface;
    struct whisky_nt_pnp_delivery_cursor cursor;
    struct whisky_nt_pnp_notification *notification;
    struct whisky_nt_pnp_interface_change change = {0};
    struct whisky_nt_kernel_unicode_string name = event->symbolic_name;
    bool deferred = false;

    static const u8 arrival_guid[16] = {
        0x04, 0x40, 0x3a, 0xcb, 0xf0, 0x46, 0xd0, 0x11,
        0xb0, 0x8f, 0x00, 0xaa, 0x00, 0x38, 0x3e, 0x1f
    };
    static const u8 removal_guid[16] = {
        0x05, 0x40, 0x3a, 0xcb, 0xf0, 0x46, 0xd0, 0x11,
        0xb0, 0x8f, 0x00, 0xaa, 0x00, 0x38, 0x3e, 0x1f
    };
    memcpy(change.event_guid, event->arrival ? arrival_guid : removal_guid,
           sizeof(change.event_guid));
    memcpy(change.interface_class, entry->interface_class,
           sizeof(change.interface_class));
    change.version = 1;
    change.size = sizeof(change);
    change.symbolic_link_name = &name;

    lockdep_assert_held(&whisky_nt_pnp_lock);
    if (list_empty(&whisky_nt_pnp_notifications))
        return false;
    /* Keep the original tail as the cutoff. Unlink repairs each active
     * traversal before removing an entry, including during nested delivery. */
    cursor.next = whisky_nt_pnp_notifications.next;
    cursor.last = whisky_nt_pnp_notifications.prev;
    list_add(&cursor.node, &whisky_nt_pnp_delivery_cursors);
    while (cursor.next) {
        struct list_head *node = cursor.next;

        cursor.next = node == cursor.last ? NULL : node->next;
        notification = list_entry(node, struct whisky_nt_pnp_notification,
                                  node);
        if (notification->event_category !=
                WHISKY_NT_PNP_EVENT_DEVICE_INTERFACE ||
            notification->registration_sequence >= event->sequence ||
            notification->delivered_sequence >= event->sequence ||
            !whisky_nt_guid_equal(notification->interface_class,
                                  entry->interface_class))
            continue;
        if (notification->replaying ||
            (notification->deferred_sequence &&
             notification->deferred_sequence != event->sequence)) {
            if (!notification->deferred_sequence)
                notification->deferred_sequence = event->sequence;
            deferred = true;
            continue;
        }
        notification->deferred_sequence = 0;
        notification->delivered_sequence = event->sequence;
        refcount_inc(&notification->refs);
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_invoke(notification, &change);
        whisky_nt_pnp_notification_put(notification);
        mutex_lock(&whisky_nt_pnp_lock);
    }
    list_del(&cursor.node);
    return deferred;
}

static void whisky_nt_pnp_dispatch_events(bool stopping)
{
    struct whisky_nt_pnp_event *event, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry_safe(event, next, &whisky_nt_pnp_events, node) {
        if (!stopping && whisky_nt_pnp_deliver_interface_change(event))
            continue;
        list_move_tail(&event->node, &retired);
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    list_for_each_entry_safe(event, next, &retired, node) {
        struct whisky_nt_pnp_interface *entry = event->interface;

        list_del(&event->node);
        if (event != &entry->teardown_event)
            kfree(event);
        whisky_nt_pnp_interface_put(entry);
    }
}

static int whisky_registry_compare_value(const void *key,
                                         const struct rb_node *node)
{
    const struct whisky_registry_value *left = key;
    const struct whisky_registry_value *right =
        rb_entry(node, struct whisky_registry_value, index_node);

    return whisky_nt_compare_names(left->value_name,
        left->value_name_length, right->value_name, right->value_name_length);
}

static int whisky_registry_compare_value_nodes(struct rb_node *left,
                                               const struct rb_node *right)
{
    return whisky_registry_compare_value(
        rb_entry(left, struct whisky_registry_value, index_node), right);
}

static struct whisky_registry_value *whisky_registry_find_value_locked(
    struct whisky_registry_value_table *table, const u16 *value_name,
    u16 value_name_length)
{
    const struct whisky_registry_value key = {
        .value_name = (u16 *)value_name,
        .value_name_length = value_name_length,
    };
    struct rb_node *node;

    lockdep_assert_held(&table->lock);
    node = rb_find(&key, &table->index, whisky_registry_compare_value);
    return rb_entry_safe(node, struct whisky_registry_value, index_node);
}

static void whisky_registry_value_put(struct whisky_registry_value *value)
{
    if (!value)
        return;
    kfree(value->value_name);
    kvfree(value->data);
    kfree(value);
}

static u64 whisky_registry_current_time_100ns(void)
{
    return div_u64(ktime_get_real_ns(), 100) +
           116444736000000000ULL;
}

static bool whisky_registry_delete_value(
    struct whisky_registry_value_table *table, const u16 *name, u16 length)
{
    struct whisky_registry_value *value;
    bool deleted;

    mutex_lock(&table->lock);
    value = whisky_registry_find_value_locked(table, name, length);
    deleted = value != NULL;
    if (deleted) {
        rb_erase(&value->index_node, &table->index);
        list_del(&value->node);
        ++table->value_generation;
        table->last_write_time_100ns = whisky_registry_current_time_100ns();
    }
    mutex_unlock(&table->lock);
    whisky_registry_value_put(value);
    return deleted;
}

/* All allocation and capture precedes replacing any value in the key. */
static void whisky_registry_replace_values(
    struct whisky_nt_object *key, struct whisky_registry_value **values,
    size_t count)
{
    struct whisky_registry_value_table *table = key->registry_values;

    mutex_lock(&table->lock);
    ++table->value_generation;
    table->last_write_time_100ns = whisky_registry_current_time_100ns();
    for (size_t i = 0; i < count; ++i) {
        struct whisky_registry_value *value = values[i];
        struct rb_node *existing = rb_find_add(
            &value->index_node, &table->index,
            whisky_registry_compare_value_nodes);
        struct whisky_registry_value *old = rb_entry_safe(
            existing, struct whisky_registry_value, index_node);

        if (old) {
            rb_replace_node(existing, &value->index_node, &table->index);
            list_replace(&old->node, &value->node);
        } else {
            list_add_tail(&value->node, &table->values);
        }
        values[i] = old;
    }
    mutex_unlock(&table->lock);
    for (size_t i = 0; i < count; ++i)
        whisky_registry_value_put(values[i]);
}

static struct whisky_registry_value *whisky_registry_new_value(
    const u16 *name, u16 name_length, u32 type)
{
    struct whisky_registry_value *value = kzalloc(sizeof(*value), GFP_KERNEL);

    if (!value)
        return NULL;
    if (name_length) {
        value->value_name = kmemdup(name, name_length, GFP_KERNEL);
        if (!value->value_name) {
            kfree(value);
            return NULL;
        }
    }
    value->value_name_length = name_length;
    value->type = type;
    return value;
}

static struct whisky_nt_object *whisky_registry_resolve_relative_key(
    struct whisky_nt_object *root, const u16 *path, u16 path_length)
{
    struct whisky_nt_path_component *components;
    struct whisky_nt_object *object;
    unsigned int count = 0;
    bool absolute = false;
    int result;

    if (!root || !path || !path_length)
        return NULL;
    components = kmalloc_array(WHISKY_NT_MAX_PATH_COMPONENTS,
                               sizeof(*components), GFP_KERNEL);
    if (!components)
        return NULL;
    result = whisky_split_path(path, path_length, components, &count,
                               &absolute);
    if (result || absolute || !count) {
        kfree(components);
        return NULL;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    object = whisky_resolve_path_locked(root, components, count, true, true, 0);
    mutex_unlock(&whisky_nt_namespace_lock);
    kfree(components);
    if (object && object->type != WHISKY_NT_OBJECT_KEY) {
        whisky_object_put(object);
        object = NULL;
    }
    return object;
}

static int whisky_registry_maybe_publish_current_control_set(
    const u16 *key_path, u16 key_path_length, const u16 *value_name,
    u16 value_name_length, u32 type, const void *data, u32 data_length)
{
    static const u16 select_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','S','e','l','e','c','t'
    };
    static const u16 current_name[] = { 'C','u','r','r','e','n','t' };
    unsigned int selected;

    if (!whisky_registry_unicode_equal(key_path, key_path_length,
                                       select_path, sizeof(select_path)) ||
        !whisky_registry_unicode_equal(value_name, value_name_length,
                                       current_name, sizeof(current_name)))
        return 0;
    if (type != WHISKY_NT_REG_DWORD || data_length != sizeof(u32))
        return -EINVAL;
    selected = whisky_registry_current_control_set ?
        whisky_registry_current_control_set : get_unaligned_le32(data);
    return whisky_registry_publish_current_control_set(selected);
}

static bool whisky_object_is_directory(const struct whisky_nt_object *object)
{
    return object && (object->type == WHISKY_NT_OBJECT_DIRECTORY ||
                      object->type == WHISKY_NT_OBJECT_KEY);
}

static int whisky_registry_set_value(const u16 *key_path, u16 key_path_length,
                                     const u16 *value_name,
                                     u16 value_name_length, u32 type,
                                     const void *data, u32 data_length,
                                     struct whisky_nt_object **key_out)
{
    struct whisky_registry_value *value;
    struct whisky_nt_object *key_object;

    if (!key_path || !key_path_length || (key_path_length & 1) ||
        value_name_length & 1 || value_name_length > 0xfffe ||
        key_path_length > 0xfffe || data_length > 16 * 1024 * 1024 ||
        (data_length && !data))
        return -EINVAL;
    value = whisky_registry_new_value(value_name, value_name_length, type);
    if (!value)
        return -ENOMEM;
    if (data_length) {
        value->data = kmemdup(data, data_length, GFP_KERNEL);
        if (!value->data) {
            whisky_registry_value_put(value);
            return -ENOMEM;
        }
    }
    value->data_length = data_length;
    key_object = whisky_registry_namespace_key(key_path, key_path_length, true);
    if (!key_object) {
        whisky_registry_value_put(value);
        return -ENOMEM;
    }
    whisky_registry_replace_values(key_object, &value, 1);
    if (key_out)
        *key_out = key_object;
    else
        whisky_object_put(key_object);
    return whisky_registry_maybe_publish_current_control_set(
        key_path, key_path_length, value_name, value_name_length,
        type, data, data_length);
}

static void whisky_registry_destroy_value_table(
    struct whisky_registry_value_table *table)
{
    struct whisky_registry_value *value, *next;

    if (!table)
        return;
    list_for_each_entry_safe(value, next, &table->values, node) {
        list_del(&value->node);
        whisky_registry_value_put(value);
    }
    kfree(table);
}

struct whisky_nt_rtl_query_registry_table {
    void *query_routine;
    u32 flags;
    u32 padding0;
    u16 *name;
    void *entry_context;
    u32 default_type;
    u32 padding1;
    void *default_data;
    u32 default_length;
    u32 padding2;
};

extern u32 whisky_call_nt_registry_query(void *target, const u16 *name,
                                         u32 type, void *data, u32 length,
                                         void *context, void *entry_context);

static u32 whisky_registry_invoke_callback(
    void *target, const u16 *name, u32 type, void *data, u32 length,
    void *context, void *entry_context)
{
    unsigned int depth = whisky_nt_callback_enter();
    u32 status = whisky_call_nt_registry_query(target, name, type, data,
                                              length, context, entry_context);

    whisky_nt_callback_leave(depth);
    return status;
}

static int whisky_registry_query_path(u32 relative_to, const u16 *path,
                                      u16 path_length, u16 **result,
                                      u16 *result_length)
{
    static const u16 services_prefix[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c',
        'h', 'i', 'n', 'e', '\\', 'S', 'y', 's', 't', 'e', 'm', '\\',
        'C', 'u', 'r', 'r', 'e', 'n', 't', 'C', 'o', 'n', 't', 'r', 'o', 'l',
        'S', 'e', 't', '\\', 'S', 'e', 'r', 'v', 'i', 'c', 'e', 's', '\\'
    };
    static const u16 control_prefix[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c',
        'h', 'i', 'n', 'e', '\\', 'S', 'y', 's', 't', 'e', 'm', '\\',
        'C', 'u', 'r', 'r', 'e', 'n', 't', 'C', 'o', 'n', 't', 'r', 'o', 'l',
        'S', 'e', 't', '\\', 'C', 'o', 'n', 't', 'r', 'o', 'l', '\\'
    };
    static const u16 windows_nt_prefix[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c',
        'h', 'i', 'n', 'e', '\\', 'S', 'o', 'f', 't', 'w', 'a', 'r', 'e', '\\',
        'M', 'i', 'c', 'r', 'o', 's', 'o', 'f', 't', '\\', 'W', 'i', 'n', 'd',
        'o', 'w', 's', ' ', 'N', 'T', '\\', 'C', 'u', 'r', 'r', 'e', 'n', 't',
        'V', 'e', 'r', 's', 'i', 'o', 'n', '\\'
    };
    static const u16 devicemap_prefix[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c',
        'h', 'i', 'n', 'e', '\\', 'H', 'a', 'r', 'd', 'w', 'a', 'r', 'e', '\\',
        'D', 'e', 'v', 'i', 'c', 'e', 'M', 'a', 'p', '\\'
    };
    static const u16 user_prefix[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'U', 's', 'e', 'r',
        '\\', '.', 'D', 'e', 'f', 'a', 'u', 'l', 't', '\\'
    };
    const u16 *prefix = NULL;
    u16 prefix_length;
    u16 length;
    u16 *buffer;
    u32 base;

    if (relative_to & WHISKY_NT_RTL_REGISTRY_HANDLE)
        return -EOPNOTSUPP;
    base = relative_to & ~WHISKY_NT_RTL_REGISTRY_OPTIONAL;
    if (base >= WHISKY_NT_RTL_REGISTRY_MAXIMUM)
        return -EINVAL;
    if (!path)
        path_length = 0;
    if (path_length > 0xfffe || (path_length & 1))
        return -EINVAL;
    switch (base) {
    case WHISKY_NT_RTL_REGISTRY_SERVICES:
        prefix = services_prefix;
        break;
    case WHISKY_NT_RTL_REGISTRY_CONTROL:
        prefix = control_prefix;
        break;
    case WHISKY_NT_RTL_REGISTRY_WINDOWS_NT:
        prefix = windows_nt_prefix;
        break;
    case WHISKY_NT_RTL_REGISTRY_DEVICEMAP:
        prefix = devicemap_prefix;
        break;
    case WHISKY_NT_RTL_REGISTRY_USER:
        prefix = user_prefix;
        break;
    case 0:
        break;
    default:
        return -EINVAL;
    }
    if (prefix) {
        prefix_length = ARRAY_SIZE(services_prefix);
        if (prefix == control_prefix)
            prefix_length = ARRAY_SIZE(control_prefix);
        else if (prefix == windows_nt_prefix)
            prefix_length = ARRAY_SIZE(windows_nt_prefix);
        else if (prefix == devicemap_prefix)
            prefix_length = ARRAY_SIZE(devicemap_prefix);
        else if (prefix == user_prefix)
            prefix_length = ARRAY_SIZE(user_prefix);
        if ((u32)prefix_length + path_length / 2 > 0xfffe / 2)
            return -ENAMETOOLONG;
        length = prefix_length * 2 + path_length;
        buffer = kmalloc(length, GFP_KERNEL);
        if (!buffer)
            return -ENOMEM;
        memcpy(buffer, prefix, prefix_length * sizeof(u16));
        memcpy(buffer + prefix_length, path, path_length);
    } else {
        length = path_length;
        buffer = kmemdup(path, path_length, GFP_KERNEL);
        if (!buffer && length)
            return -ENOMEM;
        length = path_length;
    }
    *result = buffer;
    *result_length = length;
    return 0;
}

static struct whisky_nt_process *whisky_process_get_current(void);
static void whisky_process_put(struct whisky_nt_process *process);
static struct whisky_nt_object *whisky_reference_process_handle(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type);
static struct whisky_nt_object *whisky_reference_process_handle_access(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type, unsigned long desired_access, u32 *status);
static struct whisky_nt_object *whisky_reference_handle(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type, unsigned long desired_access,
    bool kernel_mode, u32 *status);
static struct whisky_nt_object *whisky_reference_handle_ex(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type, unsigned long desired_access,
    bool kernel_mode, u32 *status, u32 *attributes, u32 *granted_access);
static struct whisky_nt_object *whisky_registry_reference_key_handle(
    unsigned long handle, u32 *status);

static int whisky_registry_query_object(
    u32 relative_to, const u16 *path, u16 path_length,
    struct whisky_nt_object **result)
{
    u16 *key_path = NULL;
    u16 key_path_length = 0;
    int status;

    *result = NULL;
    status = whisky_registry_query_path(relative_to, path, path_length,
                                        &key_path, &key_path_length);
    if (status)
        return status;
    *result = whisky_registry_namespace_key(key_path, key_path_length, false);
    kfree(key_path);
    return *result ? 0 : -ENOENT;
}

struct whisky_registry_query_snapshot {
    u16 *name;
    u16 name_length;
    u32 type;
    u32 data_length;
    u8 *data;
};

static u32 whisky_registry_query_direct(u32 type, const void *data,
                                         u32 data_length, void *destination)
{
    if (type == WHISKY_NT_REG_SZ || type == WHISKY_NT_REG_EXPAND_SZ ||
        type == WHISKY_NT_REG_MULTI_SZ) {
        struct whisky_nt_kernel_unicode_string *string = destination;
        u16 *buffer;

        if (!string)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        if (data_length > 0xfffe)
            data_length = 0xfffe;
        if (string->buffer && data_length > string->maximum_length) {
            return WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
        }
        if (!string->buffer) {
            buffer = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                              data_length,
                                              WHISKY_NT_POOL_TAG_STRING);
            if (!buffer)
                return WHISKY_NT_STATUS_NO_MEMORY;
            string->buffer = buffer;
            string->maximum_length = data_length;
        } else {
            buffer = string->buffer;
        }
        if (data_length)
            memcpy(buffer, data, data_length);
        /* The target stores this subtraction in UNICODE_STRING.Length, a
         * USHORT. Preserve its 16-bit result for malformed zero-length data
         * instead of leaking a 32-bit underflow into adjacent state. */
        string->length = (u16)(data_length - sizeof(u16));
        return WHISKY_NT_STATUS_SUCCESS;
    }
    /* RtlpQueryRegistryDirect treats values up to four bytes as an
     * unstructured scalar.  Larger values use either the typed {Length,
     * Type,Data} form (non-negative capacity) or a raw buffer whose signed
     * length encodes its capacity. */
    if (data_length > 4) {
        u32 capacity;

        if (!destination)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        capacity = READ_ONCE(*(u32 *)destination);
        if ((s32)capacity >= 0) {
            if (data_length > U32_MAX - 8 || capacity < data_length + 8)
                return WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
            WRITE_ONCE(*(u32 *)destination, data_length);
            WRITE_ONCE(*(u32 *)((u8 *)destination + 4), type);
            memcpy((u8 *)destination + 8, data, data_length);
        } else {
            if (0U - capacity < data_length)
                return WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
            memcpy(destination, data, data_length);
        }
    } else if (destination && destination != data && data_length) {
        memcpy(destination, data, data_length);
    }
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_registry_query_callback(
    struct whisky_nt_rtl_query_registry_table *entry, const u16 *name,
    u32 type, const void *data, u32 data_length, void *context)
{
    if (!entry->query_routine &&
        !(entry->flags & WHISKY_NT_RTL_QUERY_DIRECT))
        return WHISKY_NT_STATUS_SUCCESS;
    if (type == WHISKY_NT_REG_MULTI_SZ && data &&
        !(entry->flags & WHISKY_NT_RTL_QUERY_NOEXPAND)) {
        const u16 *cursor = data;
        const u16 *end = (const u16 *)((const u8 *)data + data_length);
        unsigned int string_index = 0;

        while (cursor < end && *cursor) {
            const u16 *terminator = cursor;

            while (terminator < end && *terminator)
                ++terminator;
            if (terminator == end)
                return WHISKY_NT_STATUS_INVALID_PARAMETER;
            {
                u32 element_length =
                    (terminator - cursor + 1) * sizeof(u16);
                u32 status;

                if (entry->flags & WHISKY_NT_RTL_QUERY_DIRECT) {
                    void *destination = entry->entry_context ?
                        (u8 *)entry->entry_context +
                        string_index * sizeof(struct whisky_nt_kernel_unicode_string) :
                        NULL;

                    if (!destination)
                        return WHISKY_NT_STATUS_INVALID_PARAMETER;

                    status = whisky_registry_query_direct(
                        WHISKY_NT_REG_SZ, cursor, element_length, destination);
                } else if (entry->query_routine) {
                    status = whisky_registry_invoke_callback(
                        entry->query_routine, name, WHISKY_NT_REG_SZ,
                        (void *)cursor, element_length, context,
                        entry->entry_context);
                } else {
                    status = WHISKY_NT_STATUS_SUCCESS;
                }

                if ((s32)status < 0 &&
                    status != WHISKY_NT_STATUS_BUFFER_TOO_SMALL)
                    return status;
            }
            cursor = terminator + 1;
            ++string_index;
        }
        return WHISKY_NT_STATUS_SUCCESS;
    }
    if (entry->flags & WHISKY_NT_RTL_QUERY_DIRECT)
        return whisky_registry_query_direct(type, data, data_length,
                                            entry->entry_context);
    if (!entry->query_routine)
        return WHISKY_NT_STATUS_SUCCESS;
    {
        u32 status = whisky_registry_invoke_callback(
            entry->query_routine, name, type, (void *)data, data_length,
            context, entry->entry_context);

        return status == WHISKY_NT_STATUS_BUFFER_TOO_SMALL ?
               WHISKY_NT_STATUS_SUCCESS : status;
    }
}

static u32 whisky_registry_expand_environment_string(
    const void *source, u32 source_length, u8 **expanded_out,
    u32 *expanded_length_out)
{
    static const u16 environment_path[] = {
        'S','e','s','s','i','o','n',' ','M','a','n','a','g','e','r','\\',
        'E','n','v','i','r','o','n','m','e','n','t'
    };
    const u16 *input = source;
    struct whisky_nt_object *environment_key = NULL;
    struct whisky_registry_value_table *values;
    u16 *output;
    u32 input_characters;
    u32 output_characters = 0;
    u32 character = 0;
    int result;

    *expanded_out = NULL;
    *expanded_length_out = 0;
    if (!source || (source_length & 1) || source_length > 0xfffc)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;

    result = whisky_registry_query_object(
        WHISKY_NT_RTL_REGISTRY_CONTROL, environment_path,
        sizeof(environment_path), &environment_key);
    if (result == -ENOMEM)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    if (result)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;

    input_characters = source_length / sizeof(u16);
    if (input_characters && !input[input_characters - 1])
        --input_characters;
    output = kmalloc(0xfffe, GFP_KERNEL);
    if (!output) {
        whisky_object_put(environment_key);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    values = environment_key->registry_values;

    while (character < input_characters) {
        u32 variable_end;
        struct whisky_registry_value *value;
        u16 *variable_data = NULL;
        u32 variable_length = 0;

        if (input[character] != '%') {
            if (output_characters >= 0x7ffe)
                goto output_too_long;
            output[output_characters++] = input[character++];
            continue;
        }
        variable_end = character + 1;
        while (variable_end < input_characters &&
               input[variable_end] != '%')
            ++variable_end;
        if (variable_end == input_characters || variable_end == character + 1) {
            if (variable_end == input_characters)
                goto invalid_environment_reference;
            if (output_characters + 2 > 0x7ffe)
                goto output_too_long;
            output[output_characters++] = '%';
            output[output_characters++] = '%';
            character = variable_end + 1;
            continue;
        }

        mutex_lock(&values->lock);
        value = whisky_registry_find_value_locked(
            values, input + character + 1,
            (variable_end - character - 1) * sizeof(u16));
        if (value && (value->type == WHISKY_NT_REG_SZ ||
                      value->type == WHISKY_NT_REG_EXPAND_SZ) &&
            !(value->data_length & 1) &&
            (!value->data_length || value->data)) {
            variable_length = value->data_length;
            if (variable_length >= sizeof(u16) &&
                !((u16 *)value->data)[variable_length / sizeof(u16) - 1])
                variable_length -= sizeof(u16);
            variable_data = variable_length ?
                kmemdup(value->data, variable_length, GFP_KERNEL) :
                ZERO_SIZE_PTR;
        }
        mutex_unlock(&values->lock);
        if (!value || (!variable_data && variable_length)) {
            kfree(variable_data);
            goto invalid_environment_reference;
        }
        variable_length /= sizeof(u16);
        if (variable_length > 0x7ffe - output_characters) {
            kfree(variable_data);
            goto output_too_long;
        }
        memcpy(output + output_characters, variable_data,
               variable_length * sizeof(u16));
        output_characters += variable_length;
        kfree(variable_data);
        character = variable_end + 1;
    }

    output[output_characters] = 0;
    *expanded_out = (u8 *)output;
    *expanded_length_out = (output_characters + 1) * sizeof(u16);
    whisky_object_put(environment_key);
    return WHISKY_NT_STATUS_SUCCESS;

invalid_environment_reference:
    kfree(output);
    whisky_object_put(environment_key);
    return WHISKY_NT_STATUS_INVALID_PARAMETER;
output_too_long:
    kfree(output);
    whisky_object_put(environment_key);
    return WHISKY_NT_STATUS_NAME_TOO_LONG;
}

static u32 whisky_registry_apply_value(
    struct whisky_nt_rtl_query_registry_table *entry,
    const u16 *name, u32 type, const void *data, u32 data_length,
    void *context)
{
    u8 *expanded = NULL;
    u32 expanded_length = 0;
    u32 expected_type = entry->default_type >> 24;
    u32 status;

    if ((entry->flags & (WHISKY_NT_RTL_QUERY_DIRECT |
                        WHISKY_NT_RTL_QUERY_TYPECHECK)) ==
                       (WHISKY_NT_RTL_QUERY_DIRECT |
                        WHISKY_NT_RTL_QUERY_TYPECHECK) &&
        type != expected_type)
        return WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    if (type == WHISKY_NT_REG_EXPAND_SZ && data &&
        !(entry->flags & WHISKY_NT_RTL_QUERY_NOEXPAND)) {
        status = whisky_registry_expand_environment_string(
            data, data_length, &expanded, &expanded_length);
        if (status)
            return status;
        data = expanded;
        data_length = expanded_length;
        type = WHISKY_NT_REG_SZ;
    }
    status = whisky_registry_query_callback(entry, name, type, data,
                                             data_length, context);
    kfree(expanded);
    return status;
}

static u32 whisky_registry_query_all_values(
    struct whisky_nt_object *key_object,
    unsigned long borrowed_handle,
    struct whisky_nt_rtl_query_registry_table *entry,
    void *context)
{
    struct whisky_nt_object *cursor_key = NULL;
    struct list_head *next = NULL;
    u64 generation = 0;
    unsigned int index = 0;
    unsigned int next_index = 0;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    for (;;) {
        struct whisky_registry_query_snapshot snapshot;
        struct whisky_registry_value_table *table;
        struct whisky_registry_value *value;
        struct whisky_nt_object *key;
        struct list_head *node;
        unsigned int position;
        bool deleted = false;

        key = key_object ? whisky_object_get(key_object) :
              whisky_registry_reference_key_handle(borrowed_handle, &status);
        if (!key)
            break;
        if (key != cursor_key)
            next = NULL;
        whisky_object_put(cursor_key);
        cursor_key = key;
        table = cursor_key->registry_values;
        mutex_lock(&table->lock);
        if (next && next_index == index &&
            generation == table->value_generation) {
            node = next;
        } else {
            node = table->values.next;
            for (position = 0; node != &table->values && position < index;
                 ++position)
                node = node->next;
        }
        if (node == &table->values) {
            mutex_unlock(&table->lock);
            status = !index && (entry->flags & WHISKY_NT_RTL_QUERY_REQUIRED) ?
                     WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND :
                     WHISKY_NT_STATUS_SUCCESS;
            break;
        }
        next = node->next;
        next_index = index + 1;
        generation = table->value_generation;
        value = list_entry(node, struct whisky_registry_value, node);
        snapshot.name_length = value->value_name_length;
        snapshot.type = value->type;
        snapshot.data_length = value->data_length;
        snapshot.name = kmalloc(snapshot.name_length + sizeof(u16), GFP_KERNEL);
        snapshot.data = kmemdup(value->data, snapshot.data_length, GFP_KERNEL);
        if (snapshot.name) {
            if (snapshot.name_length)
                memcpy(snapshot.name, value->value_name, snapshot.name_length);
            snapshot.name[snapshot.name_length / sizeof(u16)] = 0;
        }
        mutex_unlock(&table->lock);
        if (!snapshot.name || (!snapshot.data && snapshot.data_length)) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        } else {
            status = whisky_registry_apply_value(
                entry, snapshot.name, snapshot.type, snapshot.data,
                snapshot.data_length, context);
            if ((s32)status >= 0 &&
                (entry->flags & WHISKY_NT_RTL_QUERY_DELETE)) {
                u32 delete_status;
                struct whisky_nt_object *delete_key = key_object ?
                    whisky_object_get(key_object) :
                    whisky_registry_reference_key_handle(borrowed_handle,
                                                         &delete_status);

                if (delete_key) {
                    deleted = whisky_registry_delete_value(
                        delete_key->registry_values, snapshot.name,
                        snapshot.name_length);
                    whisky_object_put(delete_key);
                }
            }
        }
        kfree(snapshot.name);
        kfree(snapshot.data);
        if ((s32)status < 0)
            break;
        if (!deleted)
            ++index;
    }
    whisky_object_put(cursor_key);
    return status;
}

static u32 whisky_registry_default_length(
    const struct whisky_nt_rtl_query_registry_table *entry, u32 type,
    u32 *length)
{
    const u16 *text = entry->default_data;
    size_t characters;

    *length = entry->default_length;
    if (*length)
        return text ? WHISKY_NT_STATUS_SUCCESS : WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (type != WHISKY_NT_REG_SZ && type != WHISKY_NT_REG_EXPAND_SZ &&
        type != WHISKY_NT_REG_MULTI_SZ)
        return WHISKY_NT_STATUS_SUCCESS;
    if (!text)
        return WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    for (characters = 0; characters < 0x7fff; ++characters) {
        if (text[characters])
            continue;
        if (type == WHISKY_NT_REG_MULTI_SZ && characters) {
            if (text[characters - 1])
                continue;
        }
        *length = (characters + 1) * sizeof(*text);
        return WHISKY_NT_STATUS_SUCCESS;
    }
    return WHISKY_NT_STATUS_NAME_TOO_LONG;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlQueryRegistryValuesEx_impl(
    u32 relative_to, const u16 *path,
    struct whisky_nt_rtl_query_registry_table *table, void *context)
{
    struct whisky_nt_rtl_query_registry_table *entry;
    struct whisky_nt_object *key_object = NULL;
    struct whisky_nt_object *current_key = NULL;
    bool borrowed = relative_to & WHISKY_NT_RTL_REGISTRY_HANDLE;
    unsigned long borrowed_handle = borrowed ? (unsigned long)path : 0;
    size_t path_characters;
    size_t entries = 0;
    u32 final_status = WHISKY_NT_STATUS_SUCCESS;

    /* ntoskrnl 10.0.19041.6456 preserves its public Environment argument at
     * the ABI boundary but never reads it in the shared query worker. */
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: RtlQueryRegistryValuesEx relative=%08x path=%px table=%px\n",
                relative_to, path, table);

    /* RTL_REGISTRY_HANDLE overloads Path with the handle itself. */
    if (!borrowed) {
        int result;

        path_characters = whisky_nt_unicode_length(path);
        if (path_characters == 0x7fff)
            return WHISKY_NT_STATUS_NAME_TOO_LONG;
        result = whisky_registry_query_object(relative_to, path,
                                              path_characters * sizeof(u16),
                                              &key_object);
        if (result == -ENOMEM)
            return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        if (result == -ENOENT)
            return (relative_to & WHISKY_NT_RTL_REGISTRY_OPTIONAL) ?
                   WHISKY_NT_STATUS_SUCCESS :
                   WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
        if (result)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    for (entry = table; entry &&
         (entry->query_routine || (entry->flags & (WHISKY_NT_RTL_QUERY_SUBKEY |
                                                   WHISKY_NT_RTL_QUERY_DIRECT)));
         ++entry, ++entries) {
        u16 name_length = entry->name ? (u16)(whisky_nt_unicode_length(entry->name) * 2) : 0;
        struct whisky_nt_object *query_key;
        struct whisky_registry_value_table *values;
        struct whisky_registry_value *value;
        u32 default_type = entry->default_type & 0xffU;
        void *data = NULL;
        u32 data_length = 0;
        u32 type = WHISKY_NT_REG_NONE;
        bool value_found = false;
        bool value_present;

        if (READ_ONCE(whisky_pool_diagnostics))
            pr_info("whisky_ntmm: registry query entry=%zu name=%px flags=%08x default_type=%08x default_length=%u context=%px routine=%px\n",
                    entries, entry->name, entry->flags, entry->default_type,
                    entry->default_length, entry->entry_context,
                    entry->query_routine);

        if (entry->flags & ~(WHISKY_NT_RTL_QUERY_SUBKEY |
                             WHISKY_NT_RTL_QUERY_TOPKEY |
                             WHISKY_NT_RTL_QUERY_REQUIRED |
                             WHISKY_NT_RTL_QUERY_NOVALUE |
                             WHISKY_NT_RTL_QUERY_NOEXPAND |
                             WHISKY_NT_RTL_QUERY_DIRECT |
                             WHISKY_NT_RTL_QUERY_DELETE |
                             WHISKY_NT_RTL_QUERY_TYPECHECK)) {
            final_status = WHISKY_NT_STATUS_INVALID_PARAMETER;
            goto query_done;
        }
        if ((entry->flags & WHISKY_NT_RTL_QUERY_DIRECT) &&
            (!entry->name || entry->query_routine ||
             (entry->flags & WHISKY_NT_RTL_QUERY_SUBKEY))) {
            final_status = WHISKY_NT_STATUS_INVALID_PARAMETER;
            goto query_done;
        }
        if (entry->flags & (WHISKY_NT_RTL_QUERY_SUBKEY |
                            WHISKY_NT_RTL_QUERY_TOPKEY)) {
            whisky_object_put(current_key);
            current_key = NULL;
        }
        if (entry->flags & WHISKY_NT_RTL_QUERY_SUBKEY) {
            struct whisky_nt_object *root = key_object ?
                whisky_object_get(key_object) :
                whisky_registry_reference_key_handle(borrowed_handle,
                                                     &final_status);

            if (!root)
                goto query_done;
            current_key = whisky_registry_resolve_relative_key(
                root, entry->name, name_length);
            whisky_object_put(root);
            if (!current_key) {
                final_status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
                goto query_done;
            }
        }
        query_key = current_key ?: key_object;
        if (entry->flags & WHISKY_NT_RTL_QUERY_SUBKEY) {
            if (entry->query_routine ||
                (entry->flags & WHISKY_NT_RTL_QUERY_DIRECT)) {
                u32 callback_status = whisky_registry_query_all_values(
                    query_key, borrowed_handle, entry, context);

                if ((s32)callback_status < 0) {
                    final_status = callback_status;
                    goto query_done;
                }
            }
            continue;
        }
        if (!entry->name && (entry->flags & WHISKY_NT_RTL_QUERY_NOVALUE)) {
            if (entry->query_routine) {
                u32 callback_status =
                    whisky_registry_invoke_callback(
                        entry->query_routine, NULL, WHISKY_NT_REG_NONE,
                        NULL, 0, context, entry->entry_context);

                if ((s32)callback_status < 0) {
                    final_status = callback_status;
                    goto query_done;
                }
            }
            continue;
        }
        if (!entry->name) {
            final_status = whisky_registry_query_all_values(
                query_key, borrowed_handle, entry, context);
            if ((s32)final_status < 0)
                goto query_done;
            continue;
        }
        if (query_key)
            whisky_object_get(query_key);
        else
            query_key = whisky_registry_reference_key_handle(
                borrowed_handle, &final_status);
        if (!query_key)
            goto query_done;
        values = query_key->registry_values;
        mutex_lock(&values->lock);
        value = whisky_registry_find_value_locked(values, entry->name,
                                                  name_length);
        value_present = value != NULL;
        if (value && value->type &&
            (value->data_length || value->type != default_type)) {
            value_found = true;
            data = kmemdup(value->data, value->data_length, GFP_KERNEL);
            data_length = value->data_length;
            type = value->type;
            if (data_length && !data) {
                mutex_unlock(&values->lock);
                whisky_object_put(query_key);
                final_status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                goto query_done;
            }
        }
        mutex_unlock(&values->lock);
        whisky_object_put(query_key);
        if (!value_found) {
            if (!default_type) {
                if (entry->flags & WHISKY_NT_RTL_QUERY_REQUIRED) {
                    final_status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
                    goto query_done;
                }
                continue;
            }
            final_status = whisky_registry_default_length(entry, default_type,
                                                           &data_length);
            if (final_status)
                goto query_done;
            type = default_type;
            if (data_length) {
                data = kmemdup(entry->default_data, data_length, GFP_KERNEL);
                if (!data) {
                    final_status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                    goto query_done;
                }
            }
        }
        final_status = whisky_registry_apply_value(
            entry, entry->name, type, data, data_length, context);
        if ((s32)final_status < 0 &&
            final_status != WHISKY_NT_STATUS_BUFFER_TOO_SMALL) {
            kfree(data);
            goto query_done;
        }
        /* The target query loop uses STATUS_BUFFER_TOO_SMALL as its sizing
         * signal, grows its scratch buffer, and reports success after the
         * callback/direct operation has completed.  A caller-visible direct
         * destination therefore never receives the internal sizing status. */
        if (final_status == WHISKY_NT_STATUS_BUFFER_TOO_SMALL &&
            !(entry->flags & WHISKY_NT_RTL_QUERY_DIRECT))
            final_status = WHISKY_NT_STATUS_SUCCESS;
        if (value_present && final_status == WHISKY_NT_STATUS_SUCCESS &&
            (entry->flags & WHISKY_NT_RTL_QUERY_DELETE)) {
            u32 delete_status;

            query_key = current_key ?: key_object;
            query_key = query_key ? whisky_object_get(query_key) :
                whisky_registry_reference_key_handle(borrowed_handle,
                                                     &delete_status);
            if (query_key) {
                whisky_registry_delete_value(query_key->registry_values,
                                              entry->name, name_length);
                whisky_object_put(query_key);
            }
        }
        kfree(data);
    }
query_done:
    whisky_object_put(current_key);
    whisky_object_put(key_object);
    return final_status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlQueryRegistryValuesEx(
    u32 relative_to, const u16 *path,
    struct whisky_nt_rtl_query_registry_table *table, void *context)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_RtlQueryRegistryValuesEx_impl(
        relative_to, path, table, context);
    whisky_nt_xstate_resume();

    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: RtlQueryRegistryValuesEx status=%08x relative=%08x path=%px table=%px\n",
                status, relative_to, path, table);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlCheckRegistryKey(
    u32 relative_to, const u16 *path)
{
    struct whisky_nt_object *key_object;
    size_t path_characters;
    int result;

    if (relative_to & WHISKY_NT_RTL_REGISTRY_HANDLE)
        return WHISKY_NT_STATUS_SUCCESS;
    whisky_nt_xstate_suspend();
    path_characters = whisky_nt_unicode_length(path);
    if (path_characters == 0x7fff) {
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_NAME_TOO_LONG;
    }
    result = whisky_registry_query_object(relative_to, path,
                                          path_characters * sizeof(u16),
                                          &key_object);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: RtlCheckRegistryKey actual relative=%08x path_chars=%zu result=%d\n",
                relative_to, path_characters, result);
    if (result == -ENOMEM) {
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    if (result == -ENOENT) {
        if (READ_ONCE(whisky_pool_diagnostics))
            pr_info("whisky_ntmm: RtlCheckRegistryKey return=%08x\n",
                    (u32)WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND);
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (result) {
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    whisky_object_put(key_object);
    whisky_nt_xstate_resume();
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlDuplicateUnicodeString(
    u32 flags, const struct whisky_nt_kernel_unicode_string *source,
    struct whisky_nt_kernel_unicode_string *destination);
static void WHISKY_NT_MS_ABI whisky_nt_RtlFreeUnicodeString(
    struct whisky_nt_kernel_unicode_string *string);

static void *WHISKY_NT_MS_ABI whisky_nt_MmPageEntireDriver(void *address)
{
    struct whisky_nt_image *image;
    void *base = NULL;
    unsigned long target = (unsigned long)address;

    rcu_read_lock();
    list_for_each_entry_rcu(image, &whisky_nt_images, node) {
        unsigned long image_base = (unsigned long)image->mapping;

        if (!image->kernel_image || target < image_base ||
            target - image_base >= image->mapped_size)
            continue;
        if (!whisky_mi_flag_enabled(WHISKY_MI_FLAG_DISABLE_PAGING_EXECUTIVE))
            WRITE_ONCE(image->pageable, true);
        base = image->mapping;
        break;
    }
    rcu_read_unlock();
    return base;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCreateDevice(
    void *driver_object, u32 device_extension_size,
    struct whisky_nt_kernel_unicode_string *device_name,
    u32 device_type, u32 device_characteristics, u8 exclusive,
    struct whisky_nt_device_object_layout **device_object);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoReportDetectedDevice(
    void *driver_object, u32 legacy_bus_type, u32 bus_number, u32 slot_number,
    void *resource_list, void *resource_requirements, u8 resource_assigned,
    struct whisky_nt_device_object_layout **device_object);
static void WHISKY_NT_MS_ABI whisky_nt_IoDeleteDevice(void *device_body);
static void *WHISKY_NT_MS_ABI whisky_nt_IoAttachDeviceToDeviceStack(
    void *source, void *target);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoAttachDeviceToDeviceStackSafe(
    void *source, void *target, void **attached_to);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoAttachDeviceByPointer(
    void *source, void *target);
static void WHISKY_NT_MS_ABI whisky_nt_IoDetachDevice(void *target);
static void *WHISKY_NT_MS_ABI whisky_nt_IoGetAttachedDevice(void *device);
static void *WHISKY_NT_MS_ABI whisky_nt_IoGetRelatedDeviceObject(
    struct whisky_nt_file_object_layout *file);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoGetDeviceObjectPointer(
    struct whisky_nt_kernel_unicode_string *name, u32 desired_access,
    struct whisky_nt_file_object_layout **file_out,
    struct whisky_nt_device_object_layout **device_out);
static void *WHISKY_NT_MS_ABI whisky_nt_IoGetAttachedDeviceReference(void *device);
static void *WHISKY_NT_MS_ABI whisky_nt_IoGetLowerDeviceObject(void *device);
static void *WHISKY_NT_MS_ABI whisky_nt_IoGetDeviceAttachmentBaseRef(void *device);
static long WHISKY_NT_MS_ABI whisky_nt_ObfDereferenceObject(void *body);
static long WHISKY_NT_MS_ABI whisky_nt_ObfDereferenceObjectWithTag(
    void *body, u32 tag);
static long WHISKY_NT_MS_ABI whisky_nt_ObfReferenceObject(void *body);
static long WHISKY_NT_MS_ABI whisky_nt_ObfReferenceObjectWithTag(
    void *body, u32 tag);
static void WHISKY_NT_MS_ABI whisky_nt_IofCompleteRequest(void *irp,
                                                          u8 priority_boost);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoSetCompletionRoutineEx(
    void *device, void *irp, void *routine, void *context,
    u8 on_success, u8 on_error, u8 on_cancel);
static void *whisky_nt_build_fsd_request(
    u32 major, void *device_body, void *buffer, u32 length, s64 *offset,
    void *event, void *iosb, bool synchronous);
static void *WHISKY_NT_MS_ABI whisky_nt_IoAllocateIrp(u8 stack_size,
                                                       u8 charge_quota);
static void *WHISKY_NT_MS_ABI whisky_nt_IoMakeAssociatedIrp(
    void *master_irp, u8 stack_size);
static void WHISKY_NT_MS_ABI whisky_nt_IoFreeIrp(void *irp);
static void WHISKY_NT_MS_ABI whisky_nt_IoInitializeIrp(void *irp,
                                                        u16 packet_size,
                                                        u8 stack_size);
static void WHISKY_NT_MS_ABI whisky_nt_IoReuseIrp(void *irp, u32 status);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoCallDriver(void *device, void *irp);
static u32 whisky_nt_IoCallDriver_impl(void *device, void *irp);
static u32 whisky_file_dispatch_irp(struct whisky_nt_object *file_object,
                                    u8 major, u32 irp_flags,
                                    u32 desired_access, u32 share_access,
                                    u32 create_options);
static u8 WHISKY_NT_MS_ABI whisky_nt_IoCancelIrp(void *irp);
static void *WHISKY_NT_MS_ABI whisky_nt_IoAllocateMdl(
    void *virtual_address, u32 length, u8 secondary_buffer,
    u8 charge_quota, void *irp);
static void *WHISKY_NT_MS_ABI whisky_nt_IoAllocateMdl_impl(
    void *virtual_address, u32 length, u8 secondary_buffer,
    u8 charge_quota, void *irp);
static void WHISKY_NT_MS_ABI whisky_nt_IoFreeMdl(void *mdl);
static void WHISKY_NT_MS_ABI whisky_nt_MmProbeAndLockPages(
    void *mdl, u8 access_mode, u32 operation);
static void WHISKY_NT_MS_ABI whisky_nt_MmProbeAndLockPages_impl(
    void *mdl, u8 access_mode, u32 operation);
static void WHISKY_NT_MS_ABI whisky_nt_MmUnlockPages(void *mdl);
static void WHISKY_NT_MS_ABI whisky_nt_MmBuildMdlForNonPagedPool(void *mdl);
static void *WHISKY_NT_MS_ABI whisky_nt_MmGetSystemAddressForMdlSafe(
    void *mdl, u32 priority);
static void WHISKY_NT_MS_ABI whisky_nt_IoMarkIrpPending(void *irp);
static void *WHISKY_NT_MS_ABI whisky_nt_IoSetCancelRoutine(void *irp,
                                                            void *routine);
static void WHISKY_NT_MS_ABI whisky_nt_IoAcquireCancelSpinLock(u8 *old_irql);
static void WHISKY_NT_MS_ABI whisky_nt_IoReleaseCancelSpinLock(u8 old_irql);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeGetCurrentIrql(void);
static void WHISKY_NT_MS_ABI whisky_nt_KeRaiseIrql(u8 new_irql,
                                                   u8 *old_irql);
static void WHISKY_NT_MS_ABI whisky_nt_KeLowerIrql(u8 new_irql);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeRaiseIrqlToDpcLevel(void);
static void *whisky_nt_IoBuildSynchronousFsdRequest_impl(
    u32 major, void *device, void *buffer, u32 length, s64 *offset,
    void *event, void *iosb);
static void *whisky_nt_IoBuildAsynchronousFsdRequest_impl(
    u32 major, void *device, void *buffer, u32 length, s64 *offset,
    void *iosb);
static void *WHISKY_NT_MS_ABI whisky_nt_IoBuildSynchronousFsdRequest(
    u32 major, void *device, void *buffer, u32 length, s64 *offset,
    void *event, void *iosb);
static void *WHISKY_NT_MS_ABI whisky_nt_IoBuildAsynchronousFsdRequest(
    u32 major, void *device, void *buffer, u32 length, s64 *offset,
    void *iosb);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoCreateDriver(
    struct whisky_nt_kernel_unicode_string *driver_name, void *initializer);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoRegisterPlugPlayNotification(
    u32 event_category, u32 event_flags, void *category_data,
    void *driver_object, void *callback, void *context,
    void **notification_entry);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoUnregisterPlugPlayNotification(
    void *notification_entry);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoRegisterDeviceInterface(
    void *physical_device, const u8 *interface_class,
    struct whisky_nt_kernel_unicode_string *reference_string,
    struct whisky_nt_kernel_unicode_string *symbolic_link_name);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoSetDeviceInterfaceState(
    struct whisky_nt_kernel_unicode_string *symbolic_link_name, u8 enable);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoGetDeviceInterfaces(
    const u8 *interface_class, void *physical_device, u32 flags,
    u16 **symbolic_link_list);
typedef void (WHISKY_NT_MS_ABI *whisky_etw_enable_callback)(
    const void *source_id, u32 is_enabled, u8 level,
    u64 match_any_keyword, u64 match_all_keyword,
    const void *filter_data, void *callback_context);
static u32 WHISKY_NT_MS_ABI whisky_nt_EtwRegister(
    const void *provider_id, whisky_etw_enable_callback callback,
    void *callback_context,
    u64 *registration_handle);
static u32 WHISKY_NT_MS_ABI whisky_nt_EtwUnregister(u64 registration_handle);
static void whisky_etw_cleanup_image(struct whisky_nt_image *image);
static u32 WHISKY_NT_MS_ABI whisky_nt_EtwSetInformation(
    u64 registration_handle, u32 information_class, const void *information,
    u32 information_length);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoWMIRegistrationControl(
    void *device_object, u32 action);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwQuerySystemInformation(
    u32 information_class, void *buffer, u32 buffer_length,
    u32 *return_length);
static u32 WHISKY_NT_MS_ABI whisky_nt_KeQueryActiveProcessorCountEx(
    u16 group_number);
static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeTimer2(
    void *timer, void *routine, void *context, u32 flags);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeSetTimer2(
    void *timer, s64 due_time, u64 period, const void *time_limit);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeCancelTimer2(void *timer);
static u32 WHISKY_NT_MS_ABI whisky_nt_PsCreateSystemThread(
    unsigned long *thread_handle, u32 desired_access,
    const struct whisky_nt_object_attributes_header *object_attributes,
    unsigned long process_handle, void *client_id, void *start_routine,
    void *start_context);
static __noreturn void WHISKY_NT_MS_ABI whisky_nt_PsTerminateSystemThread(
    u32 exit_status);
static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeDpc(
    void *dpc, void *deferred_routine, void *deferred_context);
static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeTimer(void *timer);
static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeTimer2(
    void *timer, void *routine, void *context, u32 flags);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeSetTimer2(
    void *timer, s64 due_time, u64 period, const void *time_limit);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeCancelTimer2(void *timer);
static void whisky_nt_timer2_cleanup_image(struct whisky_nt_image *image);
static u32 WHISKY_NT_MS_ABI whisky_nt_EmClientQueryRuleState(
    const u8 *rule_id, u32 *state);
struct whisky_nt_bugcheck_reason_callback_record {
    struct list_head list;
    void *routine;
    void *component;
    uintptr_t component_end;
    u32 reason;
    u8 registered;
    u8 reserved[3];
};

static_assert(sizeof(struct whisky_nt_bugcheck_reason_callback_record) == 0x30);

static LIST_HEAD(whisky_bugcheck_callbacks);
static LIST_HEAD(whisky_bugcheck_triage_callbacks);
static DEFINE_SPINLOCK(whisky_bugcheck_callback_lock);

static struct whisky_nt_image *whisky_bugcheck_callback_image(void *routine);
static void whisky_bugcheck_record_remove_locked(
    struct whisky_nt_bugcheck_reason_callback_record *record);

static u8 WHISKY_NT_MS_ABI whisky_nt_KeRegisterBugCheckReasonCallback(
    void *record, void *routine, u32 reason, void *component);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeDeregisterBugCheckReasonCallback(
    void *record);
static void WHISKY_NT_MS_ABI whisky_nt_RtlInitAnsiString(
    struct whisky_nt_kernel_unicode_string *string, const char *source);
static void WHISKY_NT_MS_ABI whisky_nt_RtlCopyUnicodeString(
    struct whisky_nt_kernel_unicode_string *destination,
    const struct whisky_nt_kernel_unicode_string *source);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlAnsiStringToUnicodeString(
    struct whisky_nt_kernel_unicode_string *destination,
    const struct whisky_nt_kernel_unicode_string *source,
    u8 allocate_destination);
static void WHISKY_NT_MS_ABI whisky_nt_InitializeSListHead(void *list_head);
static void *WHISKY_NT_MS_ABI whisky_nt_ExpInterlockedPushEntrySList(
    void *list_head, void *entry);
static void *WHISKY_NT_MS_ABI whisky_nt_ExpInterlockedPopEntrySList(
    void *list_head);
static u16 WHISKY_NT_MS_ABI whisky_nt_ExQueryDepthSList(void *list_head);
static void WHISKY_NT_MS_ABI whisky_nt_ExInitializeNPagedLookasideList(
    void *list, void *allocate, void *free, u32 flags, size_t size,
    u32 tag, u16 depth);
static void WHISKY_NT_MS_ABI whisky_nt_ExDeleteNPagedLookasideList(void *list);
static void *WHISKY_NT_MS_ABI whisky_nt_ExAllocateFromNPagedLookasideList(
    void *list);
static void WHISKY_NT_MS_ABI whisky_nt_ExFreeToNPagedLookasideList(
    void *list, void *entry);
static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeMutex(void *mutex,
                                                          u32 level);
static void *WHISKY_NT_MS_ABI whisky_nt_KeGetCurrentThread(void);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeAlertThread(void *thread, u8 mode);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeTestAlertThread(u8 mode);
static void WHISKY_NT_MS_ABI whisky_nt_KeEnterCriticalRegion(void);
static void WHISKY_NT_MS_ABI whisky_nt_KeLeaveCriticalRegion(void);
static void WHISKY_NT_MS_ABI whisky_nt_KeEnterGuardedRegion(void);
static void WHISKY_NT_MS_ABI whisky_nt_KeLeaveGuardedRegion(void);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeAreApcsDisabled(void);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeAreAllApcsDisabled(void);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlQueryRegistryValuesEx(
    u32 relative_to, const u16 *path,
    struct whisky_nt_rtl_query_registry_table *table, void *context);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoGetBootDiskInformationLite(
    void **information);
static void WHISKY_NT_MS_ABI whisky_nt_ExFreePool(void *allocation);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoCreateSymbolicLink(
    struct whisky_nt_kernel_unicode_string *link_name,
    struct whisky_nt_kernel_unicode_string *target_name);
static u32 WHISKY_NT_MS_ABI whisky_nt_IoDeleteSymbolicLink(
    struct whisky_nt_kernel_unicode_string *link_name);
static u64 WHISKY_NT_MS_ABI whisky_nt_KeQueryPerformanceCounter(
    u64 *performance_frequency);
static u64 WHISKY_NT_MS_ABI
whisky_nt_RtlQueryFeatureConfigurationChangeStamp(void);
typedef int (WHISKY_NT_MS_ABI *whisky_rtl_compare)(void *, const void *,
                                                    const void *);
typedef void *(WHISKY_NT_MS_ABI *whisky_rtl_allocate)(void *, size_t);
typedef void (WHISKY_NT_MS_ABI *whisky_rtl_free)(void *, void *);
static void WHISKY_NT_MS_ABI whisky_nt_RtlInitializeGenericTableAvl(
    void *table, whisky_rtl_compare compare, whisky_rtl_allocate allocate,
    whisky_rtl_free free, void *context);
static void *WHISKY_NT_MS_ABI whisky_nt_RtlInsertElementGenericTableAvl(
    void *table, const void *buffer, size_t buffer_size, u8 *new_element);
static void *WHISKY_NT_MS_ABI whisky_nt_RtlLookupElementGenericTableAvl(
    void *table, const void *buffer);
static u8 WHISKY_NT_MS_ABI whisky_nt_RtlDeleteElementGenericTableAvl(
    void *table, const void *buffer);
static void *WHISKY_NT_MS_ABI
whisky_nt_RtlEnumerateGenericTableWithoutSplayingAvl(void *table,
                                                      void **restart_key);
static void *WHISKY_NT_MS_ABI
whisky_nt_RtlEnumerateGenericTableAvl(void *table, u8 restart);

struct whisky_nt_share_access {
    u32 opens;
    u32 readers;
    u32 writers;
    u32 deleters;
    u32 shared_read;
    u32 shared_write;
    u32 shared_delete;
};

struct whisky_nt_link_share_access {
    u32 opens;
    u32 deleters;
    u32 shared_delete;
};

struct whisky_nt_file_share_fields {
    u8 prefix[0x4a];
    u8 read_access;
    u8 write_access;
    u8 delete_access;
    u8 shared_read;
    u8 shared_write;
    u8 shared_delete;
    u8 reserved[0xd0 - 0x50];
    const u32 *extension_flags;
};

static_assert(sizeof(struct whisky_nt_share_access) == 0x1c);
static_assert(sizeof(struct whisky_nt_link_share_access) == 0xc);
static_assert(offsetof(struct whisky_nt_file_share_fields, extension_flags) == 0xd0);

#define WHISKY_NT_SHARE_UPDATE 0x01U
#define WHISKY_NT_SHARE_PRESERVE_FILE_FIELDS 0x02U
#define WHISKY_NT_SHARE_SKIP_READ 0x04U
#define WHISKY_NT_SHARE_SKIP_WRITE 0x08U
#define WHISKY_NT_SHARE_SKIP_DELETE 0x10U
#define WHISKY_NT_SHARE_CHECK_METADATA 0x20U
#define WHISKY_NT_SHARE_USE_FILE_DELETE 0x40U
#define WHISKY_NT_SHARE_OMIT_LINK_DELETER 0x80U
#define WHISKY_NT_SHARE_FORCE_READ 0x80000000U

static bool whisky_nt_file_ignores_sharing(
    const struct whisky_nt_file_share_fields *file)
{
    return file && file->extension_flags && (*file->extension_flags & 1);
}

/* The file system serializes access to its share record. */
static void whisky_nt_change_share_access(
    struct whisky_nt_share_access *share, struct whisky_nt_link_share_access *link,
    u8 read, u8 write, u8 delete, u8 share_read, u8 share_write, u8 share_delete,
    u32 flags, int delta)
{
    share->opens += delta;
    share->readers += delta * read;
    share->writers += delta * write;
    share->deleters += delta * delete;
    share->shared_read += delta * share_read;
    share->shared_write += delta * share_write;
    share->shared_delete += delta * share_delete;
    if (link) {
        link->opens += delta;
        if (!(flags & WHISKY_NT_SHARE_OMIT_LINK_DELETER))
            link->deleters += delta * delete;
        link->shared_delete += delta * share_delete;
    }
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCheckLinkShareAccess(
    u32 access, u32 sharing, struct whisky_nt_file_share_fields *file,
    struct whisky_nt_share_access *share, struct whisky_nt_link_share_access *link,
    u32 flags)
{
    bool read = access & 0x21, write = access & 6, delete = access & 0x10000;
    bool share_read = (sharing & 1) || (flags & WHISKY_NT_SHARE_FORCE_READ);
    bool share_write = sharing & 2, share_delete = sharing & 4;
    const u32 skip_data = WHISKY_NT_SHARE_SKIP_READ | WHISKY_NT_SHARE_SKIP_WRITE;

    if (!share && ((flags & skip_data) != skip_data ||
        (!(flags & WHISKY_NT_SHARE_SKIP_DELETE) &&
         (!link || (flags & WHISKY_NT_SHARE_USE_FILE_DELETE)))))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (!(flags & WHISKY_NT_SHARE_PRESERVE_FILE_FIELDS)) {
        file->read_access = read;
        file->write_access = write;
        file->delete_access = delete;
    }
    if (!read && !write && !delete && !(flags & WHISKY_NT_SHARE_CHECK_METADATA))
        return WHISKY_NT_STATUS_SUCCESS;
    if (!(flags & WHISKY_NT_SHARE_PRESERVE_FILE_FIELDS)) {
        file->shared_read = share_read;
        file->shared_write = share_write;
        file->shared_delete = share_delete;
    }
    if (whisky_nt_file_ignores_sharing(file))
        return WHISKY_NT_STATUS_SUCCESS;
    if (!(flags & WHISKY_NT_SHARE_SKIP_READ) &&
        ((read && share->shared_read < share->opens) || (!share_read && share->readers)))
        return WHISKY_NT_STATUS_SHARING_VIOLATION;
    if (!(flags & WHISKY_NT_SHARE_SKIP_WRITE) &&
        ((write && share->shared_write < share->opens) || (!share_write && share->writers)))
        return WHISKY_NT_STATUS_SHARING_VIOLATION;
    if (!(flags & WHISKY_NT_SHARE_SKIP_DELETE)) {
        u32 opens, deleters, shared_delete;

        if (link && !(flags & WHISKY_NT_SHARE_USE_FILE_DELETE)) {
            opens = link->opens;
            deleters = link->deleters;
            shared_delete = link->shared_delete;
        } else {
            opens = share->opens;
            deleters = share->deleters;
            shared_delete = share->shared_delete;
        }
        if ((delete && shared_delete < opens) || (!share_delete && deleters))
            return WHISKY_NT_STATUS_SHARING_VIOLATION;
    }
    if (flags & WHISKY_NT_SHARE_UPDATE)
        whisky_nt_change_share_access(share, link, read, write, delete,
                                       share_read, share_write, share_delete,
                                       flags, 1);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCheckShareAccess(
    u32 access, u32 sharing, struct whisky_nt_file_share_fields *file,
    struct whisky_nt_share_access *share, u8 update)
{
    return whisky_nt_IoCheckLinkShareAccess(access, sharing, file, share, NULL,
                                           update ? WHISKY_NT_SHARE_UPDATE : 0);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCheckShareAccessEx(
    u32 access, u32 sharing, struct whisky_nt_file_share_fields *file,
    struct whisky_nt_share_access *share, u8 update, const u8 *write_access)
{
    u32 flags = update;

    if (write_access && !*write_access)
        flags |= WHISKY_NT_SHARE_FORCE_READ;
    return whisky_nt_IoCheckLinkShareAccess(access, sharing, file, share, NULL, flags);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoSetLinkShareAccess(
    u32 access, u32 sharing, struct whisky_nt_file_share_fields *file,
    struct whisky_nt_share_access *share, struct whisky_nt_link_share_access *link,
    u32 flags)
{
    file->read_access = !!(access & 0x21);
    file->write_access = !!(access & 6);
    file->delete_access = !!(access & 0x10000);
    memset(share, 0, sizeof(*share));
    if (!file->read_access && !file->write_access && !file->delete_access)
        return;
    file->shared_read = !!((sharing & 1) || (flags & WHISKY_NT_SHARE_FORCE_READ));
    file->shared_write = !!(sharing & 2);
    file->shared_delete = !!(sharing & 4);
    if (!whisky_nt_file_ignores_sharing(file))
        whisky_nt_change_share_access(share, link, file->read_access,
            file->write_access, file->delete_access, file->shared_read,
            file->shared_write, file->shared_delete, flags, 1);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoSetShareAccess(
    u32 access, u32 sharing, struct whisky_nt_file_share_fields *file,
    struct whisky_nt_share_access *share)
{
    whisky_nt_IoSetLinkShareAccess(access, sharing, file, share, NULL, 0);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoSetShareAccessEx(
    u32 access, u32 sharing, struct whisky_nt_file_share_fields *file,
    struct whisky_nt_share_access *share, const u8 *write_access)
{
    whisky_nt_IoSetLinkShareAccess(access, sharing, file, share, NULL,
        write_access && !*write_access ? WHISKY_NT_SHARE_FORCE_READ : 0);
}

static void whisky_nt_adjust_file_share_access(
    const struct whisky_nt_file_share_fields *file, struct whisky_nt_share_access *share,
    struct whisky_nt_link_share_access *link, u8 flags, int delta)
{
    if (whisky_nt_file_ignores_sharing(file) ||
        (!file->read_access && !file->write_access && !file->delete_access))
        return;
    whisky_nt_change_share_access(share, link,
        delta < 0 ? !!file->read_access : file->read_access,
        delta < 0 ? !!file->write_access : file->write_access,
        delta < 0 ? !!file->delete_access : file->delete_access,
        delta < 0 ? !!file->shared_read : file->shared_read,
        delta < 0 ? !!file->shared_write : file->shared_write,
        delta < 0 ? !!file->shared_delete : file->shared_delete, flags, delta);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoUpdateLinkShareAccessEx(
    const struct whisky_nt_file_share_fields *file, struct whisky_nt_share_access *share,
    struct whisky_nt_link_share_access *link, u8 flags)
{
    whisky_nt_adjust_file_share_access(file, share, link, flags, 1);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoRemoveLinkShareAccessEx(
    const struct whisky_nt_file_share_fields *file, struct whisky_nt_share_access *share,
    struct whisky_nt_link_share_access *link, u8 flags)
{
    whisky_nt_adjust_file_share_access(file, share, link, flags, -1);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoUpdateLinkShareAccess(
    const struct whisky_nt_file_share_fields *file, struct whisky_nt_share_access *share,
    struct whisky_nt_link_share_access *link)
{
    whisky_nt_adjust_file_share_access(file, share, link, 0, 1);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoRemoveLinkShareAccess(
    const struct whisky_nt_file_share_fields *file, struct whisky_nt_share_access *share,
    struct whisky_nt_link_share_access *link)
{
    whisky_nt_adjust_file_share_access(file, share, link, 0, -1);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoUpdateShareAccess(
    const struct whisky_nt_file_share_fields *file, struct whisky_nt_share_access *share)
{
    whisky_nt_adjust_file_share_access(file, share, NULL, 0, 1);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoRemoveShareAccess(
    const struct whisky_nt_file_share_fields *file, struct whisky_nt_share_access *share)
{
    whisky_nt_adjust_file_share_access(file, share, NULL, 0, -1);
}

struct whisky_nt_export {
    const char *name;
    void *address;
};

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwOpenKey(
    unsigned long *handle, u32 access,
    const struct whisky_nt_object_attributes_header *attributes);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwQueryKey(
    unsigned long handle, u32 information_class, void *information,
    u32 length, u32 *result_length);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwEnumerateValueKey(
    unsigned long handle, u32 index, u32 information_class,
    void *information, u32 length, u32 *result_length);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwClose(unsigned long handle);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwQueryValueKey(
    unsigned long handle, const struct whisky_nt_kernel_unicode_string *name,
    u32 information_class, void *buffer, u32 length, u32 *result_length);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwSetValueKey(
    unsigned long handle, const struct whisky_nt_kernel_unicode_string *name,
    u32 title_index, u32 type, const void *data, u32 data_length);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwDeleteValueKey(
    unsigned long handle,
    const struct whisky_nt_kernel_unicode_string *name);
static u32 WHISKY_NT_MS_ABI whisky_nt_CmRegisterCallbackEx(
    void *callback, const struct whisky_nt_kernel_unicode_string *altitude,
    void *driver_object, void *context, u64 *cookie, void *reserved);
static u32 WHISKY_NT_MS_ABI whisky_nt_CmUnRegisterCallback(u64 cookie);
static void WHISKY_NT_MS_ABI whisky_nt_IoRegisterDriverReinitialization(
    struct whisky_nt_driver_object_layout *driver, void *routine,
    void *context);
static void WHISKY_NT_MS_ABI whisky_nt_IoRegisterBootDriverReinitialization(
    struct whisky_nt_driver_object_layout *driver, void *routine,
    void *context);
static void *WHISKY_NT_MS_ABI whisky_nt_MmGetSystemRoutineAddress(
    const struct whisky_nt_kernel_unicode_string *routine_name);
static u8 WHISKY_NT_MS_ABI whisky_nt_PsGetVersion(
    u32 *major_version, u32 *minor_version, u32 *build_number,
    struct whisky_nt_kernel_unicode_string *service_pack);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlGetVersion(void *version_information);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlQueryRegistryValues(
    u32 relative_to, const u16 *path,
    struct whisky_nt_rtl_query_registry_table *table, void *context,
    void *environment);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlStringFromGUID(
    const u8 *guid, struct whisky_nt_kernel_unicode_string *string);
static u32 WHISKY_NT_MS_ABI whisky_nt_EmProviderRegister(
    void *provider_owner, const void *provider_descriptors,
    u32 provider_descriptor_count, const void *interface_descriptors,
    u32 interface_descriptor_count, void **registration_out);
static void WHISKY_NT_MS_ABI whisky_nt_EmProviderDeregister(
    void *registration);
static u32 whisky_nt_em_load_database(const void *data, u32 length);
static u32 whisky_nt_em_initialize_kernel_provider(void);
static u32 whisky_nt_em_reset_database(void);
static void WHISKY_NT_MS_ABI whisky_nt_RtlInitializeBitMap(
    void *bitmap_header, u32 *bitmap_buffer, u32 size_of_bitmap);
static void WHISKY_NT_MS_ABI whisky_nt_RtlClearAllBits(void *bitmap_header);
static void WHISKY_NT_MS_ABI whisky_nt_RtlSetBits(
    void *bitmap_header, u32 starting_index, u32 number_to_set);
static u8 WHISKY_NT_MS_ABI whisky_nt_RtlAreBitsClear(
    void *bitmap_header, u32 starting_index, u32 length);
static void WHISKY_NT_MS_ABI whisky_nt_RtlClearBits(
    void *bitmap_header, u32 starting_index, u32 number_to_clear);
static void WHISKY_NT_MS_ABI whisky_nt_RtlSetBit(void *bitmap_header,
                                                  u32 bit_number);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlFindSetBits(
    void *bitmap_header, u32 number_to_find, u32 hint_index);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlNumberOfClearBits(
    void *bitmap_header);
static void WHISKY_NT_MS_ABI whisky_nt_RtlSetAllBits(void *bitmap_header);
static void WHISKY_NT_MS_ABI whisky_nt_RtlCopyBitMap(
    void *source_header, void *destination_header, u32 destination_index);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlFindLeastSignificantBit(u64 value);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlFindMostSignificantBit(u64 value);
static u32 WHISKY_NT_MS_ABI whisky_nt_RtlNumberOfSetBitsUlongPtr(
    uintptr_t value);
static u8 WHISKY_NT_MS_ABI whisky_nt_RtlTestBit(void *bitmap_header,
                                                u32 bit_number);
static void WHISKY_NT_MS_ABI whisky_nt_RtlClearBit(void *bitmap_header,
                                                   u32 bit_number);
static u8 WHISKY_NT_MS_ABI whisky_nt_MmIsDriverVerifying(void *driver_object);
static u32 WHISKY_NT_MS_ABI whisky_nt_KeQueryTimeIncrement(void);
static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeSpinLock(u64 *spin_lock);
static u8 WHISKY_NT_MS_ABI whisky_nt_KeAcquireSpinLockRaiseToDpc(u64 *spin_lock);
static void WHISKY_NT_MS_ABI whisky_nt_KeAcquireSpinLockAtDpcLevel(u64 *spin_lock);
static void WHISKY_NT_MS_ABI whisky_nt_KeReleaseSpinLock(u64 *spin_lock,
                                                         u8 old_irql);
static void WHISKY_NT_MS_ABI whisky_nt_KeReleaseSpinLockFromDpcLevel(
    u64 *spin_lock);
static int WHISKY_NT_MS_ABI whisky_nt__stricmp(const char *left,
                                               const char *right);
static char *WHISKY_NT_MS_ABI whisky_nt_strrchr(const char *string, int character);
static char *WHISKY_NT_MS_ABI whisky_nt_strstr(const char *string,
                                               const char *substring);
static size_t WHISKY_NT_MS_ABI whisky_nt_strnlen(const char *string,
                                                 size_t maximum_length);
static u16 *WHISKY_NT_MS_ABI whisky_nt_wcsstr(const u16 *string,
                                               const u16 *substring);
static u32 WHISKY_NT_MS_ABI whisky_nt_KsrGetFirmwareInformation(void *information);
static u32 WHISKY_NT_MS_ABI whisky_nt_KsrEnumeratePersistedMemory(
    const void *guid, void *callback, void *context);
static u32 WHISKY_NT_MS_ABI whisky_nt_KsrQueryMetadata(
    const void *guid, u32 type, void *buffer, u32 buffer_length,
    u32 *required_length, u32 flags);
static u32 WHISKY_NT_MS_ABI whisky_nt_KsrPersistMetadata(
    const void *guid, u32 type, const void *buffer, u32 buffer_length,
    u32 flags);
static u32 WHISKY_NT_MS_ABI whisky_nt_KsrClaimPersistedMemory(
    const void *guid, const void *claim, void *memory, u32 flags,
    u32 option, u32 *required_length);
static u32 WHISKY_NT_MS_ABI whisky_nt_KsrMdlToMemoryRuns(
    void *mdl, void *runs, u32 run_capacity, u32 *required_runs);
static u32 WHISKY_NT_MS_ABI whisky_nt_KsrPersistMemory(
    const void *guid, const void *runs, u32 run_count, void *metadata);
static void WHISKY_NT_MS_ABI whisky_nt_KsrFreePersistedMemoryBlock(
    const void *guid, void *address, u32 flags);
static void WHISKY_NT_MS_ABI whisky_nt_KsrFreePersistedMemory(
    const void *guid, void *address);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwOpenProcessToken(
    unsigned long process, u32 access, unsigned long *handle);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwOpenProcessTokenEx(
    unsigned long process, u32 access, u32 attributes, unsigned long *handle);
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwAdjustPrivilegesToken(
    unsigned long handle, u8 disable_all, const void *new_state,
    u32 length, void *previous_state, u32 *required);
static u32 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectByHandle(
    unsigned long handle, u32 desired_access, void *object_type,
    u8 access_mode, void **object, void *handle_information);
static u32 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectByHandleWithTag(
    unsigned long handle, u32 desired_access, void *object_type,
    u8 access_mode, u32 tag, void **object, void *handle_information);
static void *WHISKY_NT_MS_ABI whisky_nt_ObGetObjectType(void *body);
static u32 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectByPointer(
    void *body, u32 desired_access, void *object_type, u8 access_mode);
static u8 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectSafe(void *body);

static bool WHISKY_NT_MS_ABI whisky_nt_RtlDeleteFunctionTable(
    struct whisky_seh_runtime_function *table)
{
    bool deleted;

    whisky_nt_xstate_suspend();
    deleted = whisky_seh_RtlDeleteFunctionTable(table);
    whisky_nt_xstate_resume();
    return deleted;
}

static struct whisky_seh_runtime_function *WHISKY_NT_MS_ABI
whisky_nt_RtlLookupFunctionEntry(
    u64 control_pc, u64 *image_base,
    struct whisky_seh_unwind_history_table *history)
{
    struct whisky_seh_runtime_function *entry;

    whisky_nt_xstate_suspend();
    entry = whisky_seh_RtlLookupFunctionEntry(control_pc, image_base, history);
    whisky_nt_xstate_resume();
    return entry;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_C_specific_handler(
    struct whisky_seh_exception_record *record, u64 establisher_frame,
    struct whisky_seh_context *context, void *dispatcher_context)
{
    return whisky_seh_C_specific_handler(
        record, establisher_frame, context, dispatcher_context);
}

static const struct whisky_nt_export whisky_nt_exports[] = {
    { "KeBugCheckEx", whisky_nt_KeBugCheckEx },
    { "VslGetSecurePciEnabled", whisky_nt_VslGetSecurePciEnabled },
    { "VslGetSecurePciDeviceAlternateFunctionNumberForVtl0Dma",
      whisky_nt_VslGetSecurePciDeviceAlternateFunctionNumberForVtl0Dma },
    { "VslQuerySecureDevice", whisky_nt_VslQuerySecureDevice },
    { "__C_specific_handler", whisky_nt_C_specific_handler },
    { "RtlInitUnicodeString", whisky_nt_RtlInitUnicodeString },
    { "MmGetSystemRoutineAddress", whisky_nt_MmGetSystemRoutineAddress },
    { "PsGetVersion", whisky_nt_PsGetVersion },
    { "RtlGetVersion", whisky_nt_RtlGetVersion },
    { "RtlQueryRegistryValues", whisky_nt_RtlQueryRegistryValues },
    { "RtlStringFromGUID", whisky_nt_RtlStringFromGUID },
    { "EmProviderRegister", whisky_nt_EmProviderRegister },
    { "EmProviderDeregister", whisky_nt_EmProviderDeregister },
    { "RtlInitializeBitMap", whisky_nt_RtlInitializeBitMap },
    { "RtlClearAllBits", whisky_nt_RtlClearAllBits },
    { "RtlSetBits", whisky_nt_RtlSetBits },
    { "RtlAreBitsClear", whisky_nt_RtlAreBitsClear },
    { "RtlClearBits", whisky_nt_RtlClearBits },
    { "RtlSetBit", whisky_nt_RtlSetBit },
    { "RtlFindSetBits", whisky_nt_RtlFindSetBits },
    { "RtlNumberOfClearBits", whisky_nt_RtlNumberOfClearBits },
    { "RtlSetAllBits", whisky_nt_RtlSetAllBits },
    { "RtlCopyBitMap", whisky_nt_RtlCopyBitMap },
    { "RtlFindLeastSignificantBit", whisky_nt_RtlFindLeastSignificantBit },
    { "RtlFindMostSignificantBit", whisky_nt_RtlFindMostSignificantBit },
    { "RtlNumberOfSetBitsUlongPtr",
      whisky_nt_RtlNumberOfSetBitsUlongPtr },
    { "RtlTestBit", whisky_nt_RtlTestBit },
    { "RtlClearBit", whisky_nt_RtlClearBit },
    { "MmIsDriverVerifying", whisky_nt_MmIsDriverVerifying },
    { "KeQueryTimeIncrement", whisky_nt_KeQueryTimeIncrement },
    { "KeInitializeSpinLock", whisky_nt_KeInitializeSpinLock },
    { "KeAcquireSpinLockRaiseToDpc", whisky_nt_KeAcquireSpinLockRaiseToDpc },
    { "KeAcquireSpinLockAtDpcLevel", whisky_nt_KeAcquireSpinLockAtDpcLevel },
    { "KeReleaseSpinLock", whisky_nt_KeReleaseSpinLock },
    { "KeReleaseSpinLockFromDpcLevel", whisky_nt_KeReleaseSpinLockFromDpcLevel },
    { "_stricmp", whisky_nt__stricmp },
    { "strrchr", whisky_nt_strrchr },
    { "strstr", whisky_nt_strstr },
    { "strnlen", whisky_nt_strnlen },
    { "wcsstr", whisky_nt_wcsstr },
    { "RtlLookupFunctionEntry", whisky_nt_RtlLookupFunctionEntry },
    { "RtlAddFunctionTable", whisky_seh_RtlAddFunctionTable },
    { "RtlDeleteFunctionTable", whisky_nt_RtlDeleteFunctionTable },
    { "RtlInstallFunctionTableCallback",
      whisky_seh_RtlInstallFunctionTableCallback },
    { "RtlVirtualUnwind", whisky_seh_RtlVirtualUnwind },
    { "RtlCaptureContext", whisky_seh_RtlCaptureContext },
    { "RtlRestoreContext", whisky_seh_RtlRestoreContext },
    { "RtlDispatchException", whisky_seh_RtlDispatchException },
    { "RtlUnwindEx", whisky_seh_RtlUnwindEx },
    { "ExRaiseStatus", whisky_seh_ExRaiseStatus },
    { "ExRaiseException", whisky_seh_ExRaiseException },
    { "RtlMapGenericMask", whisky_nt_RtlMapGenericMask },
    { "SeAccessCheck", whisky_nt_SeAccessCheck },
    { "SeFreePrivileges", whisky_nt_SeFreePrivileges },
    { "SePrivilegeCheck", whisky_nt_SePrivilegeCheck },
    { "SeSinglePrivilegeCheck", whisky_nt_SeSinglePrivilegeCheck },
    { "SeLockSubjectContext", whisky_nt_SeLockSubjectContext },
    { "SeUnlockSubjectContext", whisky_nt_SeUnlockSubjectContext },
    { "SeCaptureSubjectContext", whisky_nt_SeCaptureSubjectContext },
    { "SeReleaseSubjectContext", whisky_nt_SeReleaseSubjectContext },
    { "RtlDuplicateUnicodeString", whisky_nt_RtlDuplicateUnicodeString },
    { "RtlFreeUnicodeString", whisky_nt_RtlFreeUnicodeString },
    { "RtlQueryRegistryValuesEx", whisky_nt_RtlQueryRegistryValuesEx },
    { "RtlCheckRegistryKey", whisky_nt_RtlCheckRegistryKey },
    { "ZwOpenKey", whisky_nt_ZwOpenKey },
    { "ZwQueryKey", whisky_nt_ZwQueryKey },
    { "ZwEnumerateValueKey", whisky_nt_ZwEnumerateValueKey },
    { "ZwClose", whisky_nt_ZwClose },
    { "ZwQueryValueKey", whisky_nt_ZwQueryValueKey },
    { "ZwSetValueKey", whisky_nt_ZwSetValueKey },
    { "ZwDeleteValueKey", whisky_nt_ZwDeleteValueKey },
    { "CmRegisterCallbackEx", whisky_nt_CmRegisterCallbackEx },
    { "CmUnRegisterCallback", whisky_nt_CmUnRegisterCallback },
    { "ZwOpenProcessToken", whisky_nt_ZwOpenProcessToken },
    { "ZwOpenProcessTokenEx", whisky_nt_ZwOpenProcessTokenEx },
    { "ZwAdjustPrivilegesToken", whisky_nt_ZwAdjustPrivilegesToken },
    { "ExIsSoftBoot", whisky_nt_ExIsSoftBoot },
    { "IoGetBootDiskInformationLite", whisky_nt_IoGetBootDiskInformationLite_trace },
    { "ExFreePool", whisky_nt_ExFreePool },
    { "ExAllocatePoolWithTag", whisky_nt_ExAllocatePoolWithTag },
    { "ExFreePoolWithTag", whisky_nt_ExFreePoolWithTag },
    { "KeQueryPerformanceCounter", whisky_nt_KeQueryPerformanceCounter },
    { "IoCreateSymbolicLink", whisky_nt_IoCreateSymbolicLink },
    { "IoDeleteSymbolicLink", whisky_nt_IoDeleteSymbolicLink },
    { "IoRegisterPlugPlayNotification", whisky_nt_IoRegisterPlugPlayNotification },
    { "IoUnregisterPlugPlayNotification", whisky_nt_IoUnregisterPlugPlayNotification },
    { "IoRegisterDeviceInterface", whisky_nt_IoRegisterDeviceInterface },
    { "IoSetDeviceInterfaceState", whisky_nt_IoSetDeviceInterfaceState },
    { "IoGetDeviceInterfaces", whisky_nt_IoGetDeviceInterfaces },
    { "IoRegisterDriverReinitialization",
      whisky_nt_IoRegisterDriverReinitialization },
    { "IoRegisterBootDriverReinitialization",
      whisky_nt_IoRegisterBootDriverReinitialization },
    { "MmPageEntireDriver", whisky_nt_MmPageEntireDriver },
    { "IoCreateDevice", whisky_nt_IoCreateDevice },
    { "IoReportDetectedDevice", whisky_nt_IoReportDetectedDevice },
    { "IoDeleteDevice", whisky_nt_IoDeleteDevice },
    { "IoAttachDeviceToDeviceStack", whisky_nt_IoAttachDeviceToDeviceStack },
    { "IoAttachDeviceToDeviceStackSafe", whisky_nt_IoAttachDeviceToDeviceStackSafe },
    { "IoAttachDeviceByPointer", whisky_nt_IoAttachDeviceByPointer },
    { "IoDetachDevice", whisky_nt_IoDetachDevice },
    { "IoGetAttachedDevice", whisky_nt_IoGetAttachedDevice },
    { "IoGetRelatedDeviceObject", whisky_nt_IoGetRelatedDeviceObject },
    { "IoGetDeviceObjectPointer", whisky_nt_IoGetDeviceObjectPointer },
    { "IoGetAttachedDeviceReference", whisky_nt_IoGetAttachedDeviceReference },
    { "IoWMIRegistrationControl", whisky_nt_IoWMIRegistrationControl },
    { "ZwQuerySystemInformation", whisky_nt_ZwQuerySystemInformation },
    { "KeQueryActiveProcessorCountEx",
      whisky_nt_KeQueryActiveProcessorCountEx },
    { "KeQueryActiveProcessorCount", whisky_nt_KeQueryActiveProcessorCount },
    { "PsCreateSystemThread", whisky_nt_PsCreateSystemThread },
    { "PsTerminateSystemThread", whisky_nt_PsTerminateSystemThread },
    { "KeInitializeDpc", whisky_nt_KeInitializeDpc },
    { "KeInitializeTimer", whisky_nt_KeInitializeTimer },
    { "KeInitializeTimer2", whisky_nt_KeInitializeTimer2 },
    { "KeSetTimer2", whisky_nt_KeSetTimer2 },
    { "KeCancelTimer2", whisky_nt_KeCancelTimer2 },
    { "EmClientQueryRuleState", whisky_nt_EmClientQueryRuleState },
    { "RtlInitAnsiString", whisky_nt_RtlInitAnsiString },
    { "RtlCopyUnicodeString", whisky_nt_RtlCopyUnicodeString },
    { "InitializeSListHead", whisky_nt_InitializeSListHead },
    { "ExpInterlockedPushEntrySList", whisky_nt_ExpInterlockedPushEntrySList },
    { "ExpInterlockedPopEntrySList", whisky_nt_ExpInterlockedPopEntrySList },
    { "ExQueryDepthSList", whisky_nt_ExQueryDepthSList },
    { "ExInitializeNPagedLookasideList",
      whisky_nt_ExInitializeNPagedLookasideList },
    { "ExDeleteNPagedLookasideList",
      whisky_nt_ExDeleteNPagedLookasideList },
    { "ExAllocateFromNPagedLookasideList",
      whisky_nt_ExAllocateFromNPagedLookasideList },
    { "ExFreeToNPagedLookasideList",
      whisky_nt_ExFreeToNPagedLookasideList },
    { "RtlAnsiStringToUnicodeString",
      whisky_nt_RtlAnsiStringToUnicodeString },
    { "KeRegisterBugCheckReasonCallback",
      whisky_nt_KeRegisterBugCheckReasonCallback },
    { "KeDeregisterBugCheckReasonCallback",
      whisky_nt_KeDeregisterBugCheckReasonCallback },
    { "IoGetLowerDeviceObject", whisky_nt_IoGetLowerDeviceObject },
    { "IoGetDeviceAttachmentBaseRef", whisky_nt_IoGetDeviceAttachmentBaseRef },
    { "ObDereferenceObject", whisky_nt_ObfDereferenceObject },
    { "ObfDereferenceObject", whisky_nt_ObfDereferenceObject },
    { "ObfDereferenceObjectWithTag", whisky_nt_ObfDereferenceObjectWithTag },
    { "ObfReferenceObject", whisky_nt_ObfReferenceObject },
    { "ObfReferenceObjectWithTag", whisky_nt_ObfReferenceObjectWithTag },
    { "ObReferenceObjectByHandle", whisky_nt_ObReferenceObjectByHandle },
    { "ObReferenceObjectByHandleWithTag",
      whisky_nt_ObReferenceObjectByHandleWithTag },
    { "ObGetObjectType", whisky_nt_ObGetObjectType },
    { "ObReferenceObjectByPointer", whisky_nt_ObReferenceObjectByPointer },
    { "ObReferenceObjectSafe", whisky_nt_ObReferenceObjectSafe },
    { "IofCompleteRequest", whisky_nt_IofCompleteRequest },
    { "IoSetCompletionRoutineEx", whisky_nt_IoSetCompletionRoutineEx },
    { "IoAllocateIrp", whisky_nt_IoAllocateIrp },
    { "IoMakeAssociatedIrp", whisky_nt_IoMakeAssociatedIrp },
    { "IoFreeIrp", whisky_nt_IoFreeIrp },
    { "IoInitializeIrp", whisky_nt_IoInitializeIrp },
    { "IoReuseIrp", whisky_nt_IoReuseIrp },
    { "IoCallDriver", whisky_nt_IoCallDriver },
    { "IoCheckShareAccess", whisky_nt_IoCheckShareAccess },
    { "IoCheckShareAccessEx", whisky_nt_IoCheckShareAccessEx },
    { "IoCheckLinkShareAccess", whisky_nt_IoCheckLinkShareAccess },
    { "IoSetShareAccess", whisky_nt_IoSetShareAccess },
    { "IoSetShareAccessEx", whisky_nt_IoSetShareAccessEx },
    { "IoSetLinkShareAccess", whisky_nt_IoSetLinkShareAccess },
    { "IoUpdateShareAccess", whisky_nt_IoUpdateShareAccess },
    { "IoUpdateLinkShareAccess", whisky_nt_IoUpdateLinkShareAccess },
    { "IoUpdateLinkShareAccessEx", whisky_nt_IoUpdateLinkShareAccessEx },
    { "IoRemoveShareAccess", whisky_nt_IoRemoveShareAccess },
    { "IoRemoveLinkShareAccess", whisky_nt_IoRemoveLinkShareAccess },
    { "IoRemoveLinkShareAccessEx", whisky_nt_IoRemoveLinkShareAccessEx },
    { "IoCancelIrp", whisky_nt_IoCancelIrp },
    { "IoMarkIrpPending", whisky_nt_IoMarkIrpPending },
    { "IoSetCancelRoutine", whisky_nt_IoSetCancelRoutine },
    { "IoAcquireCancelSpinLock", whisky_nt_IoAcquireCancelSpinLock },
    { "IoReleaseCancelSpinLock", whisky_nt_IoReleaseCancelSpinLock },
    { "KeGetCurrentIrql", whisky_nt_KeGetCurrentIrql },
    { "KeRaiseIrql", whisky_nt_KeRaiseIrql },
    { "KeRaiseIrqlToDpcLevel", whisky_nt_KeRaiseIrqlToDpcLevel },
    { "KeLowerIrql", whisky_nt_KeLowerIrql },
    { "IoAllocateMdl", whisky_nt_IoAllocateMdl },
    { "IoFreeMdl", whisky_nt_IoFreeMdl },
    { "MmProbeAndLockPages", whisky_nt_MmProbeAndLockPages },
    { "MmUnlockPages", whisky_nt_MmUnlockPages },
    { "MmBuildMdlForNonPagedPool", whisky_nt_MmBuildMdlForNonPagedPool },
    { "MmGetSystemAddressForMdlSafe", whisky_nt_MmGetSystemAddressForMdlSafe },
    { "IoBuildSynchronousFsdRequest", whisky_nt_IoBuildSynchronousFsdRequest },
    { "IoBuildAsynchronousFsdRequest", whisky_nt_IoBuildAsynchronousFsdRequest },
    { "IoCreateDriver", whisky_nt_IoCreateDriver },
    { "EtwRegister", whisky_nt_EtwRegister },
    { "EtwUnregister", whisky_nt_EtwUnregister },
    { "EtwSetInformation", whisky_nt_EtwSetInformation },
    { "RtlQueryFeatureConfigurationChangeStamp", whisky_nt_RtlQueryFeatureConfigurationChangeStamp },
    { "KeInitializeMutex", whisky_nt_KeInitializeMutex },
    { "KeGetCurrentThread", whisky_nt_KeGetCurrentThread },
    { "KeAlertThread", whisky_nt_KeAlertThread },
    { "KeTestAlertThread", whisky_nt_KeTestAlertThread },
    { "KeEnterCriticalRegion", whisky_nt_KeEnterCriticalRegion },
    { "KeLeaveCriticalRegion", whisky_nt_KeLeaveCriticalRegion },
    { "KeEnterGuardedRegion", whisky_nt_KeEnterGuardedRegion },
    { "KeLeaveGuardedRegion", whisky_nt_KeLeaveGuardedRegion },
    { "KeAreApcsDisabled", whisky_nt_KeAreApcsDisabled },
    { "KeAreAllApcsDisabled", whisky_nt_KeAreAllApcsDisabled },
    { "KeInitializeApc", whisky_nt_KeInitializeApc },
    { "KeInsertQueueApc", whisky_nt_KeInsertQueueApc },
    { "KeRemoveQueueApc", whisky_nt_KeRemoveQueueApc },
    { "KeInitializeEvent", whisky_nt_KeInitializeEvent },
    { "KeSetEvent", whisky_nt_KeSetEvent },
    { "KeClearEvent", whisky_nt_KeClearEvent },
    { "KeWaitForSingleObject", whisky_nt_KeWaitForSingleObject },
    { "KeWaitForMultipleObjects", whisky_nt_KeWaitForMultipleObjects },
    { "ExInitializeResourceLite", whisky_nt_ExInitializeResourceLite },
    { "ExAcquireResourceSharedLite", whisky_nt_ExAcquireResourceSharedLite },
    { "ExAcquireResourceExclusiveLite", whisky_nt_ExAcquireResourceExclusiveLite },
    { "ExReleaseResourceLite", whisky_nt_ExReleaseResourceLite },
    { "KeReleaseMutex", whisky_nt_KeReleaseMutex },
    { "RtlInitializeGenericTableAvl", whisky_nt_RtlInitializeGenericTableAvl },
    { "RtlInsertElementGenericTableAvl", whisky_nt_RtlInsertElementGenericTableAvl },
    { "RtlLookupElementGenericTableAvl", whisky_nt_RtlLookupElementGenericTableAvl },
    { "RtlDeleteElementGenericTableAvl", whisky_nt_RtlDeleteElementGenericTableAvl },
    { "RtlEnumerateGenericTableWithoutSplayingAvl", whisky_nt_RtlEnumerateGenericTableWithoutSplayingAvl },
    { "RtlEnumerateGenericTableAvl", whisky_nt_RtlEnumerateGenericTableAvl },
};


struct whisky_nt_section_view {
    struct list_head node;
    struct mmu_notifier notifier;
    struct work_struct release_work;
    refcount_t refs;
    struct mm_struct *mm;
    unsigned long address;
    unsigned long size;
    struct whisky_nt_object *section;
    bool linked;
};

static LIST_HEAD(whisky_nt_section_views);
static DEFINE_MUTEX(whisky_nt_section_view_lock);

void whisky_guard_check_icall(void);
noinline void whisky_guard_validate_icall(void *target,
                                           unsigned long guest_return_address);
extern void whisky_guard_dispatch_icall(void);
extern void whisky_xstate_load_ymm6(const void *value);
extern void whisky_xstate_store_ymm6(void *value);
extern void whisky_xstate_save(const void *buffer);
extern void whisky_xstate_restore(const void *buffer);
extern void whisky_xstate_save_mask(const void *buffer, u64 mask);
extern void whisky_xstate_restore_mask(const void *buffer, u64 mask);
extern u32 whisky_call_nt_driver_entry(void *target, void *driver,
                                       void *registry_path);
extern void whisky_call_nt_driver_reinitialization(
    void *target, void *driver, void *context, u32 count);
extern void whisky_call_nt_apc_kernel(void *target, void *apc,
                                      void **normal_routine,
                                      void **normal_context,
                                      void **system_argument1,
                                      void **system_argument2);
extern void whisky_call_nt_apc_normal(void *target, void *normal_context,
                                      void *system_argument1,
                                      void *system_argument2);
extern void whisky_call_nt_apc_rundown(void *target, void *apc);
extern u32 whisky_call_nt_completion(void *target, void *device,
                                     void *irp, void *context);
extern u32 whisky_call_nt_notification(void *target, void *notification,
                                       void *context);
extern u32 whisky_call_nt_registry_callback(void *target, u32 notify_class,
                                            void *argument, void *context);
extern u32 whisky_call_nt_registry_query(void *target, const u16 *name,
                                         u32 type, void *data, u32 length,
                                         void *context, void *entry_context);
extern u32 whisky_call_nt_dispatch(void *target, void *device, void *irp);
extern void whisky_call_nt_cancel(void *target, void *device, void *irp);
extern int whisky_call_nt_avl_compare(void *target, void *table,
                                      const void *search,
                                      const void *element);
extern void *whisky_call_nt_avl_allocate(void *target, void *table,
                                         size_t size);
extern void whisky_call_nt_avl_free(void *target, void *table, void *buffer);

static __noreturn void whisky_nt_bugcheck(u32 code, unsigned long parameter)
{
    WRITE_ONCE(whisky_ki_bugcheck_data[0], code);
    WRITE_ONCE(whisky_ki_bugcheck_data[1], parameter);
    WRITE_ONCE(whisky_ki_bugcheck_data[2], 0);
    WRITE_ONCE(whisky_ki_bugcheck_data[3], 0);
    WRITE_ONCE(whisky_ki_bugcheck_data[4], 0);
    pr_emerg("whisky_ntmm: NT bugcheck 0x%x parameter=%px\n", code,
             (void *)parameter);
#if WHISKY_NTMM_BUGCHECK_PANIC
    panic("Whisky NT bugcheck");
#else
    for (;;)
        cpu_relax();
#endif
}

static u8 WHISKY_NT_MS_ABI whisky_nt_VslGetSecurePciEnabled(void)
{
    return 0;
}

static u8 WHISKY_NT_MS_ABI
whisky_nt_VslGetSecurePciDeviceAlternateFunctionNumberForVtl0Dma(
    u32 segment, u8 bus, u8 device, u8 function)
{
    (void)segment;
    (void)bus;
    (void)device;
    (void)function;
    return 0xff;
}

static void WHISKY_NT_MS_ABI whisky_nt_VslQuerySecureDevice(
    const void *device_id, void *query_result)
{
    u8 result[16] = {};

    if (!device_id || !query_result)
        return;
    whisky_copy_to_kernel_nofault(query_result, result, sizeof(result));
}

static __noreturn void WHISKY_NT_MS_ABI whisky_nt_KeBugCheckEx(
    u32 code, unsigned long parameter1, unsigned long parameter2,
    unsigned long parameter3, unsigned long parameter4)
{
    WRITE_ONCE(whisky_ki_bugcheck_data[0], code);
    WRITE_ONCE(whisky_ki_bugcheck_data[1], parameter1);
    WRITE_ONCE(whisky_ki_bugcheck_data[2], parameter2);
    WRITE_ONCE(whisky_ki_bugcheck_data[3], parameter3);
    WRITE_ONCE(whisky_ki_bugcheck_data[4], parameter4);
    pr_emerg("whisky_ntmm: NT KeBugCheckEx 0x%x parameters=%px,%px,%px,%px\n",
             code, (void *)parameter1, (void *)parameter2,
             (void *)parameter3, (void *)parameter4);
#if WHISKY_NTMM_BUGCHECK_PANIC
    panic("Whisky NT bugcheck 0x%x", code);
#else
    for (;;)
        cpu_relax();
#endif
}

static bool whisky_guard_export_allowed(void *target)
{
    unsigned int index;

    if (target == (void *)whisky_guard_check_icall ||
        target == (void *)whisky_guard_dispatch_icall)
        return true;
    for (index = 0; index < ARRAY_SIZE(whisky_nt_exports); ++index)
        if (target == whisky_nt_exports[index].address)
            return true;
    if (target == whisky_nt_HalInitPnpDriver ||
        target == whisky_nt_HalQuerySystemInformation ||
        target == whisky_nt_HalGetAcpiTable)
        return true;
    return false;
}

noinline void whisky_guard_validate_icall(void *target,
                                           unsigned long guest_return_address)
{
    struct whisky_nt_image *image;
    bool allowed = whisky_guard_export_allowed(target);

    rcu_read_lock();
    list_for_each_entry_rcu(image, &whisky_nt_images, node) {
        if (!image->guard_cf_table_validated ||
            (u8 *)target < (u8 *)image->mapping ||
            (u8 *)target >= (u8 *)image->mapping + image->mapped_size)
            continue;
        {
            u32 low = 0;
            u32 high = image->guard_cf_count;
            u32 target_rva = (u8 *)target - (u8 *)image->mapping;

            while (low < high) {
                u32 middle = low + (high - low) / 2;
                u32 rva = get_unaligned_le32(
                    (u8 *)image->mapping + image->guard_cf_table_rva +
                    middle * image->guard_cf_stride) & ~0xfU;

                if (rva == target_rva) {
                    allowed = true;
                    break;
                }
                if (rva < target_rva)
                    low = middle + 1;
                else
                    high = middle;
            }
        }
        if (allowed)
            break;
    }
    rcu_read_unlock();
    if (!allowed) {
        unsigned long caller = guest_return_address;

        rcu_read_lock();
        list_for_each_entry_rcu(image, &whisky_nt_images, node) {
            unsigned long base = (unsigned long)image->mapping;

            if (caller < base || caller - base >= image->mapped_size)
                continue;
            pr_emerg("whisky_ntmm: CFG rejected target=%px caller=%s+0x%lx\n",
                     target, image->module_name ?: "<unnamed>", caller - base);
            break;
        }
        rcu_read_unlock();
        whisky_nt_bugcheck(0x139, (unsigned long)target);
    }
}

static void whisky_nt_section_view_put(struct whisky_nt_section_view *view);

struct whisky_nt_object_attributes_header {
    __u32 length;
    __u32 padding;
    __u64 root_directory;
    __u64 object_name;
    __u32 attributes;
    __u32 padding2;
    __u64 security_descriptor;
    __u64 security_quality_of_service;
};


struct whisky_nt_unicode_string {
    __u16 length;
    __u16 maximum_length;
    __u32 padding;
    __u64 buffer;
};

struct whisky_nt_xstate_frame {
    void *allocation;
    void *area;
    size_t size;
    u64 mask;
    struct whisky_nt_xstate_frame *parent;
    unsigned int suspend_depth;
    bool active;
    bool suspended;
};

struct whisky_task_context {
    struct hlist_node node;
    struct work_struct unregister_work;
    struct work_struct destroy_work;
    struct mutex setup_lock;
    wait_queue_head_t rundown_wait;
    atomic_t in_flight;
    refcount_t refs;
    struct whisky_nt_process *process;
    struct whisky_nt_object *thread_object;
    struct whisky_nt_token *impersonation_token;
    struct task_struct *task;
    unsigned long selector;
    unsigned long gateway_start;
    unsigned long gateway_end;
    struct mm_struct *gateway_mm;
    struct whisky_nt_xstate_frame *driver_xstate;
    bool dispatch_handoff;
    u8 nt_irql;
    bool linked;
    bool accepting;
    bool host_exit_in_flight;
    bool user_registration;
    bool authorized;
    spinlock_t alert_lock;
    bool alert_kernel;
    bool alert_user;
    spinlock_t apc_lock;
    struct list_head apc_queue;
    struct list_head apc_entries;
    u8 apc_state_index;
    s16 kernel_apc_disable;
    s16 special_apc_disable;
    bool normal_apc_in_progress;
    bool apc_rundown;
    struct list_head pending_irps;
    struct list_head pending_irp_links;
    wait_queue_head_t io_rundown_wait;
    atomic_t io_completion_apcs;
    bool io_rundown;
};

static DEFINE_SPINLOCK(whisky_task_context_lock);

static bool whisky_nt_capture_subject(
    struct whisky_nt_security_subject_context *subject)
{
    struct whisky_task_context *context;
    unsigned long flags;

    memset(subject, 0, sizeof(*subject));
    rcu_read_lock();
    spin_lock_irqsave(&whisky_task_context_lock, flags);
    context = whisky_find_task_context_rcu(current);
    if (!context || !context->process || !context->process->primary_token) {
        spin_unlock_irqrestore(&whisky_task_context_lock, flags);
        rcu_read_unlock();
        return false;
    }
    subject->primary_token = context->process->primary_token;
    subject->client_token = context->impersonation_token;
    whisky_object_get(subject->primary_token->object);
    if (subject->client_token) {
        whisky_object_get(subject->client_token->object);
        subject->impersonation_level = subject->client_token->impersonation_level;
    }
    subject->process_audit_id = (void *)context->process->id;
    spin_unlock_irqrestore(&whisky_task_context_lock, flags);
    rcu_read_unlock();
    return true;
}

static void WHISKY_NT_MS_ABI whisky_nt_SeCaptureSubjectContext(void *output)
{
    if (!output || !whisky_nt_capture_subject(output))
        whisky_nt_bugcheck(0xA, (unsigned long)current);
}

static void WHISKY_NT_MS_ABI whisky_nt_SeReleaseSubjectContext(void *value)
{
    struct whisky_nt_security_subject_context *subject = value;
    struct whisky_nt_token *primary;
    struct whisky_nt_token *client;

    if (!subject)
        return;
    primary = subject->primary_token;
    client = subject->client_token;
    subject->primary_token = NULL;
    subject->client_token = NULL;
    if (client)
        whisky_object_put(client->object);
    if (primary)
        whisky_object_put(primary->object);
}

static bool whisky_nt_adjust_apc_disable(s16 adjustment, bool special)
{
    struct whisky_task_context *context;
    s16 old_value;
    s16 new_value;
    bool reenabled;

    context = whisky_find_task_context_get(current);
    if (!context)
        whisky_nt_bugcheck(0xA, (unsigned long)current);
    if (special) {
        old_value = READ_ONCE(context->special_apc_disable);
        new_value = (s16)(old_value + adjustment);
        WRITE_ONCE(context->special_apc_disable, new_value);
    } else {
        old_value = READ_ONCE(context->kernel_apc_disable);
        new_value = (s16)(old_value + adjustment);
        WRITE_ONCE(context->kernel_apc_disable, new_value);
    }
    reenabled = old_value == -1 && new_value == 0;
    whisky_context_put(context);
    return reenabled;
}

static void whisky_nt_maybe_deliver_apcs(void)
{
    struct whisky_task_context *context;

    context = whisky_find_task_context_get(current);
    if (!context || READ_ONCE(context->nt_irql) || irqs_disabled() ||
        READ_ONCE(context->special_apc_disable)) {
        if (context)
            whisky_context_put(context);
        return;
    }
    whisky_nt_xstate_suspend();
    while (!in_atomic() && whisky_nt_deliver_apc(context, 0))
        cond_resched();
    whisky_nt_xstate_resume();
    whisky_context_put(context);
}

static bool whisky_nt_dispatch_consume_handoff(void)
{
    struct whisky_task_context *context;
    bool pending = false;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context && READ_ONCE(context->dispatch_handoff)) {
        WRITE_ONCE(context->dispatch_handoff, false);
        pending = true;
    }
    rcu_read_unlock();
    if (!pending)
        return false;
    preempt_enable();
    return true;
}

static void whisky_nt_dispatch_prepare_handoff(void)
{
    struct whisky_task_context *context;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (!context || READ_ONCE(context->dispatch_handoff)) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0x139, (unsigned long)current);
    }
    WRITE_ONCE(context->dispatch_handoff, true);
    rcu_read_unlock();
}

static void whisky_destroy_handles(struct whisky_nt_handle_table *table);
static void whisky_process_put(struct whisky_nt_process *process);
static struct whisky_nt_process *whisky_process_get_current(void);
static void whisky_object_put(struct whisky_nt_object *object);
static struct whisky_nt_object *whisky_object_get(
    struct whisky_nt_object *object);
static void whisky_free_nt_image(struct whisky_nt_image *image);
static void whisky_image_put(struct whisky_nt_image *image);
static bool whisky_image_get(struct whisky_nt_image *image);
static struct whisky_nt_image *whisky_find_image_containing_get(
    unsigned long address);
static void whisky_namespace_publish_locked(struct whisky_nt_object *object,
                                            struct whisky_nt_object *parent,
                                            u16 *name, u16 name_length,
                                            bool permanent);
static int whisky_split_path(const u16 *path, u16 path_length,
                             struct whisky_nt_path_component *components,
                             unsigned int *count, bool *absolute);
static struct whisky_nt_object *whisky_registry_namespace_key(
    const u16 *path, u16 path_length, bool create);
static int whisky_registry_publish_current_control_set(unsigned int number);
static void whisky_registry_namespace_cleanup(void);
static int whisky_initialize_kernel_namespace(void);
static void whisky_destroy_kernel_namespace(void);
static void whisky_finish_driver_device_initialization(
    struct whisky_nt_object *driver_object);
static struct whisky_task_context *whisky_find_task_context_rcu(
    struct task_struct *task);
static int whisky_copy_unicode_string_ex(unsigned long user_string,
                                         u16 **buffer, u16 *length,
                                         bool allow_empty);
static void whisky_nt_IoDeleteDevice_impl(void *device_body);
static void whisky_discard_driver_attachment_edges(struct whisky_nt_object *driver);
static u32 whisky_nt_IoCreateDevice_impl(
    void *driver_object, u32 device_extension_size,
    struct whisky_nt_kernel_unicode_string *device_name,
    u32 device_type, u32 device_characteristics, u8 exclusive,
    struct whisky_nt_device_object_layout **device_object);

static void whisky_nt_xstate_suspend(void)
{
    struct whisky_task_context *context;
    struct whisky_nt_xstate_frame *frame = NULL;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context)
        frame = READ_ONCE(context->driver_xstate);
    if (frame && frame->active) {
        if (frame->suspend_depth == UINT_MAX) {
            rcu_read_unlock();
            whisky_nt_bugcheck(0x139, (unsigned long)frame);
        }
        frame->suspend_depth++;
        if (!frame->suspended) {
            whisky_xstate_save_mask(frame->area, frame->mask);
            frame->suspended = true;
        } else {
            frame = NULL;
        }
    } else {
        frame = NULL;
    }
    rcu_read_unlock();
    if (frame)
        kernel_fpu_end();
}

static void whisky_nt_xstate_resume(void)
{
    struct whisky_task_context *context;
    struct whisky_nt_xstate_frame *frame = NULL;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context)
        frame = READ_ONCE(context->driver_xstate);
    if (!frame || !frame->active || !frame->suspended ||
        !frame->suspend_depth)
        frame = NULL;
    else if (--frame->suspend_depth)
        frame = NULL;
    rcu_read_unlock();
    if (frame) {
        kernel_fpu_begin_mask(KFPU_MXCSR);
        whisky_xstate_restore_mask(frame->area, frame->mask);
        frame->suspended = false;
    }
}

/* Native callbacks may call imports even when their caller has suspended
 * more than one Linux helper. Give the callback its own suspension depth. */
static unsigned int whisky_nt_callback_enter(void)
{
    struct whisky_task_context *context;
    struct whisky_nt_xstate_frame *frame;
    unsigned int depth = 0;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    frame = context ? READ_ONCE(context->driver_xstate) : NULL;
    if (frame && frame->active && frame->suspended) {
        depth = frame->suspend_depth;
        frame->suspend_depth = 1;
    }
    rcu_read_unlock();
    if (depth)
        whisky_nt_xstate_resume();
    return depth;
}

static void whisky_nt_callback_leave(unsigned int depth)
{
    struct whisky_task_context *context;
    struct whisky_nt_xstate_frame *frame = NULL;

    if (!depth)
        return;
    whisky_nt_xstate_suspend();
    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context)
        frame = READ_ONCE(context->driver_xstate);
    if (!frame || !frame->active) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0x139, (unsigned long)current);
    }
    WRITE_ONCE(frame->suspend_depth, depth);
    rcu_read_unlock();
}

static __maybe_unused int whisky_nt_xstate_frame_begin(
    struct whisky_task_context *context, struct whisky_nt_xstate_frame *frame)
{
    struct whisky_nt_xstate_frame *parent =
        READ_ONCE(context->driver_xstate);
    u32 eax;
    u32 ebx;
    u32 ecx;
    u32 edx;
    u32 size;

    if (!boot_cpu_has(X86_FEATURE_XSAVE))
        return -EOPNOTSUPP;
    asm volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    frame->mask = ((u64)edx << 32) | eax;
    eax = 0x0d;
    ecx = 0;
    asm volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    size = ebx;
    if (!size || size > 64U * 1024U)
        return -EOPNOTSUPP;
    frame->allocation = kmalloc(size + 63, GFP_KERNEL);
    if (!frame->allocation)
        return -ENOMEM;
    frame->area = PTR_ALIGN(frame->allocation, 64);
    frame->size = size;
    memset(frame->area, 0, size);
    frame->parent = parent;
    frame->active = true;
    frame->suspended = false;
    if (parent && parent->active && !parent->suspended)
        whisky_nt_xstate_suspend();
    WRITE_ONCE(context->driver_xstate, frame);
    kernel_fpu_begin_mask(KFPU_MXCSR);
    whisky_xstate_restore_mask(frame->area, frame->mask);
    return 0;
}

static __maybe_unused void whisky_nt_xstate_frame_end(
    struct whisky_task_context *context, struct whisky_nt_xstate_frame *frame)
{
    struct whisky_nt_xstate_frame *parent = frame->parent;

    if (!frame->active)
        return;
    if (!frame->suspended)
        kernel_fpu_end();
    WRITE_ONCE(context->driver_xstate, parent);
    frame->active = false;
    kfree(frame->allocation);
    frame->allocation = NULL;
    frame->area = NULL;
    if (parent && parent->active && parent->suspended)
        whisky_nt_xstate_resume();
}

static void whisky_context_destroy_work(struct work_struct *work)
{
    struct whisky_task_context *context =
        container_of(work, struct whisky_task_context, destroy_work);

    whisky_process_put(context->process);
    kfree(context);
}

static void whisky_context_put(struct whisky_task_context *context)
{
    if (!refcount_dec_and_test(&context->refs))
        return;
    if (in_atomic() || irqs_disabled())
        queue_work(whisky_nt_object_wq, &context->destroy_work);
    else
        whisky_context_destroy_work(&context->destroy_work);
}

static void whisky_object_destroy_work(struct work_struct *work)
{
    struct whisky_nt_object *object =
        container_of(work, struct whisky_nt_object, destroy_work);
    bool indexed;

    if (object->native_destroy)
        object->native_destroy(object);
    if (object->destroy)
        object->destroy(object);
    whisky_registry_destroy_value_table(object->registry_values);
    mutex_lock(&whisky_nt_native_lock);
    indexed = !hlist_unhashed(&object->native_body_node);
    if (indexed) {
        unsigned long flags;

        spin_lock_irqsave(&whisky_nt_native_body_lock, flags);
        hash_del_rcu(&object->native_body_node);
        spin_unlock_irqrestore(&whisky_nt_native_body_lock, flags);
    }
    if (!list_empty(&object->native_node))
        list_del_init(&object->native_node);
    if (!list_empty(&object->native_owner_node))
        list_del_init(&object->native_owner_node);
    mutex_unlock(&whisky_nt_native_lock);
    if (object->native_owner)
        whisky_object_put(object->native_owner);
    whisky_image_put(object->native_image);
    if (!object->native_body_embedded)
        kfree(object->native_body);
    kfree(object->name);
    kfree(object->target);
    kfree(object->security_descriptor);
    if (indexed)
        kfree_rcu(object, native_body_rcu);
    else
        kfree(object);
}

static struct whisky_nt_object *whisky_alloc_native_object(
    unsigned int type, void *body, size_t body_size,
    struct whisky_nt_object *owner)
{
    struct whisky_nt_object *object = kzalloc(sizeof(*object), GFP_KERNEL);

    if (!object)
        return NULL;
    if (type == WHISKY_NT_OBJECT_KEY) {
        struct whisky_registry_value_table *table =
            kzalloc(sizeof(*table), GFP_KERNEL);

        if (!table) {
            kfree(object);
            return NULL;
        }
        mutex_init(&table->lock);
        table->index = RB_ROOT;
        INIT_LIST_HEAD(&table->values);
        table->last_write_time_100ns = whisky_registry_current_time_100ns();
        object->registry_values = table;
    }
    refcount_set(&object->refs, 1);
    atomic_set(&object->handles, 0);
    atomic_set(&object->pnp_active_callbacks, 0);
    spin_lock_init(&object->dispatch_lock);
    atomic_set(&object->active_dispatches, 0);
    atomic_set(&object->outstanding_dispatch_irps, 0);
    atomic_set(&object->registered_irp_completions, 0);
    INIT_WORK(&object->destroy_work, whisky_object_destroy_work);
    INIT_LIST_HEAD(&object->namespace_node);
    INIT_LIST_HEAD(&object->children);
    INIT_LIST_HEAD(&object->native_owner_node);
    INIT_LIST_HEAD(&object->native_children);
    INIT_LIST_HEAD(&object->teardown_node);
    INIT_LIST_HEAD(&object->native_node);
    INIT_LIST_HEAD(&object->permanent_node);
    INIT_LIST_HEAD(&object->file_teardown_node);
    init_completion(&object->file_teardown_done);
    INIT_HLIST_NODE(&object->native_body_node);
    object->type = type;
    switch (type) {
    case WHISKY_NT_OBJECT_DIRECTORY:
        object->type_descriptor = &whisky_type_directory;
        break;
    case WHISKY_NT_OBJECT_SYMBOLIC_LINK:
        object->type_descriptor = &whisky_type_symbolic_link;
        break;
    case WHISKY_NT_OBJECT_SECTION:
        object->type_descriptor = &whisky_type_section;
        break;
    case WHISKY_NT_OBJECT_DEVICE:
        object->type_descriptor = &whisky_type_device;
        break;
    case WHISKY_NT_OBJECT_KEY:
        object->type_descriptor = &whisky_type_key;
        break;
    case WHISKY_NT_OBJECT_TOKEN:
        object->type_descriptor = &whisky_type_token;
        break;
    case WHISKY_NT_OBJECT_THREAD:
        object->type_descriptor = &whisky_type_thread;
        break;
    case WHISKY_NT_OBJECT_FILE:
        object->type_descriptor = &whisky_type_file;
        break;
    default:
        object->type_descriptor = NULL;
        break;
    }
    object->native_body = body;
    object->native_body_size = body_size;
    if (!body && type >= WHISKY_NT_OBJECT_DIRECTORY &&
        type <= WHISKY_NT_OBJECT_THREAD) {
        object->native_body = object;
        object->native_body_size = sizeof(*object);
        object->native_body_embedded = true;
    }
    object->native_owner = owner;
    if (owner)
        refcount_inc(&owner->refs);
    if (object->native_body_embedded) {
        unsigned long flags;

        spin_lock_irqsave(&whisky_nt_native_body_lock, flags);
        hash_add_rcu(whisky_nt_native_bodies, &object->native_body_node,
                     (unsigned long)object->native_body);
        spin_unlock_irqrestore(&whisky_nt_native_body_lock, flags);
    }
    return object;
}

static void whisky_publish_native_object_locked(struct whisky_nt_object *object)
{
    lockdep_assert_held(&whisky_nt_native_lock);
    if (object->native_owner)
        list_add_tail(&object->native_owner_node,
                      &object->native_owner->native_children);
    list_add_tail(&object->native_node, &whisky_nt_native_objects);
    if (hlist_unhashed(&object->native_body_node))
        hash_add_rcu(whisky_nt_native_bodies, &object->native_body_node,
                     (unsigned long)object->native_body);
}

static struct whisky_nt_object *whisky_find_native_body_rcu(
    void *body, unsigned int expected_type)
{
    struct whisky_nt_object *object;

    hash_for_each_possible_rcu(whisky_nt_native_bodies, object, native_body_node,
                               (unsigned long)body) {
        if (object->native_body == body &&
            (!expected_type || object->type == expected_type))
            return object;
    }
    return NULL;
}

static struct whisky_nt_object *whisky_reference_native_body_state(
    void *body, unsigned int expected_type, bool allow_delete_pending)
{
    struct whisky_nt_object *object;

    if (!body)
        return NULL;
    rcu_read_lock();
    object = whisky_find_native_body_rcu(body, expected_type);
    if (object && !allow_delete_pending &&
        READ_ONCE(object->native_delete_pending))
        object = NULL;
    object = whisky_object_get(object);
    rcu_read_unlock();
    return object;
}

static struct whisky_nt_object *whisky_reference_native_body(
    void *body, unsigned int expected_type)
{
    return whisky_reference_native_body_state(body, expected_type, false);
}

static void whisky_destroy_section_object(struct whisky_nt_object *object)
{
    if (object->section_file)
        fput(object->section_file);
    object->section_file = NULL;
}

static void whisky_schedule_object_destroy(struct whisky_nt_object *object)
{
    if (WARN_ON_ONCE(!whisky_nt_object_wq) ||
        !queue_work(whisky_nt_object_wq, &object->destroy_work))
        pr_warn("whisky_ntmm: object destruction queue unavailable\n");
}

static void whisky_object_put(struct whisky_nt_object *object)
{
    if (object && object->type == WHISKY_NT_OBJECT_THREAD)
        pr_emerg("whisky_ntmm: thread object put body=%px refs-before=%d caller=%pS\n",
                 object->native_body, refcount_read(&object->refs),
                 __builtin_return_address(0));
    if (object && refcount_dec_and_test(&object->refs))
        whisky_schedule_object_destroy(object);
}

static bool whisky_name_equal(const u16 *left, u16 left_length,
                              const u16 *right, u16 right_length)
{
    return left_length == right_length &&
           !whisky_nt_compare_names(left, left_length, right, right_length);
}

static struct whisky_nt_object *whisky_object_get(
    struct whisky_nt_object *object)
{
    if (object && refcount_inc_not_zero(&object->refs)) {
        if (object->type == WHISKY_NT_OBJECT_THREAD)
            pr_emerg("whisky_ntmm: thread object get body=%px refs=%d caller=%pS\n",
                     object->native_body, refcount_read(&object->refs),
                     __builtin_return_address(0));
        return object;
    }
    return NULL;
}

/* NT returns the count from the reference operation itself. */
static long whisky_change_native_object_reference(void *body, int change)
{
    struct whisky_nt_object *object;
    int count;

    rcu_read_lock();
    object = whisky_find_native_body_rcu(body, 0);
    if (!object) {
        struct whisky_nt_object *listed;

        rcu_read_unlock();
        mutex_lock(&whisky_nt_native_lock);
        list_for_each_entry(listed, &whisky_nt_native_objects, native_node) {
            if (listed->native_body == body) {
                pr_emerg("whisky_ntmm: object reference fallback list body=%px type=%u refs=%d indexed=%u\n",
                         body, listed->type, refcount_read(&listed->refs),
                         !hlist_unhashed(&listed->native_body_node));
                break;
            }
        }
        mutex_unlock(&whisky_nt_native_lock);
        struct whisky_nt_image *caller_image =
            whisky_find_image_containing_get(
                (unsigned long)__builtin_return_address(0));
        pr_emerg("whisky_ntmm: object reference change=%d missing body=%px current=%px caller=%s+0x%lx ntcaller=%pS\n",
                 change, body, current,
                 caller_image ? caller_image->module_name : "<host>",
                 caller_image ?
                     (unsigned long)__builtin_return_address(0) -
                         (unsigned long)caller_image->mapping : 0UL,
                 __builtin_return_address(1));
        whisky_image_put(caller_image);
        whisky_nt_bugcheck(0x18, (unsigned long)body);
    }
    if (object->type_descriptor == &whisky_type_thread)
        pr_info("whisky_ntmm: thread object ref body=%px change=%d refs=%d caller=%pS\n",
                body, change, refcount_read(&object->refs),
                __builtin_return_address(0));
    count = refcount_read(&object->refs);
    do {
        if (count < 1 || count == INT_MAX)
            whisky_nt_bugcheck(0x18, (unsigned long)body);
    } while (!atomic_try_cmpxchg(&object->refs.refs, &count, count + change));
    count += change;
    if (!count) {
        if (atomic_read(&object->handles))
            whisky_nt_bugcheck(0x18, (unsigned long)body);
        whisky_schedule_object_destroy(object);
    }
    rcu_read_unlock();
    return count;
}

static long WHISKY_NT_MS_ABI whisky_nt_ObfDereferenceObject(void *body)
{
    return whisky_change_native_object_reference(body, -1);
}

static long WHISKY_NT_MS_ABI whisky_nt_ObfDereferenceObjectWithTag(
    void *body, u32 tag)
{
    return whisky_change_native_object_reference(body, -1);
}

static long WHISKY_NT_MS_ABI whisky_nt_ObfReferenceObject(void *body)
{
    return whisky_change_native_object_reference(body, 1);
}

static u32 whisky_ob_reference_handle(
    unsigned long handle, u32 desired_access, u32 expected_type,
    struct whisky_nt_type_descriptor *requested_type, u8 access_mode,
    void **object_out, void *handle_information, u32 tag)
{
    struct whisky_task_context *context;
    struct whisky_nt_object *object;
    u32 status = WHISKY_NT_STATUS_INVALID_HANDLE;
    struct whisky_nt_object_handle_information info;
    u32 attributes = 0, granted_access = 0;

    (void)requested_type;
    (void)tag;
    if (!object_out)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    *object_out = NULL;
    context = whisky_find_task_context_get(current);
    object = whisky_reference_handle_ex(context ? context->process : NULL,
                                        handle, expected_type, desired_access,
                                        access_mode == 0, &status,
                                        &attributes, &granted_access);
    if (object) {
        info.attributes = attributes;
        info.granted_access = granted_access;
        *object_out = object->native_body;
        if (object->type_descriptor == &whisky_type_thread)
        pr_emerg("whisky_ntmm: thread handle ref body=%px refs=%d handles=%d handle=%lx\n",
                    object->native_body, refcount_read(&object->refs),
                    atomic_read(&object->handles), handle);
        if (handle_information)
            memcpy(handle_information, &info, sizeof(info));
        status = WHISKY_NT_STATUS_SUCCESS;
    }
    if (context)
        whisky_context_put(context);
    return status;
}

static struct whisky_nt_type_descriptor *whisky_resolve_type_token(
    void *object_type)
{
    if (!object_type)
        return NULL;
    if (object_type == &whisky_type_directory)
        return &whisky_type_directory;
    if (object_type == &whisky_type_symbolic_link)
        return &whisky_type_symbolic_link;
    if (object_type == &whisky_type_section)
        return &whisky_type_section;
    if (object_type == whisky_io_device_object_type)
        return &whisky_type_device;
    if (object_type == &whisky_type_key)
        return &whisky_type_key;
    if (object_type == &whisky_type_token)
        return &whisky_type_token;
    if (object_type == &whisky_type_thread)
        return &whisky_type_thread;
    if (object_type == whisky_io_file_object_type)
        return &whisky_type_file;
    return NULL;
}

static void *WHISKY_NT_MS_ABI whisky_nt_ObGetObjectType(void *body)
{
    struct whisky_nt_object *object;
    void *result = NULL;

    rcu_read_lock();
    object = whisky_find_native_body_rcu(body, 0);
    if (object)
        result = object->type_descriptor;
    rcu_read_unlock();
    return result;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectByPointer(
    void *body, u32 desired_access, void *object_type, u8 access_mode)
{
    struct whisky_nt_type_descriptor *requested =
        whisky_resolve_type_token(object_type);
    struct whisky_nt_object *object;

    if (object_type && !requested)
        return WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    if (!requested && access_mode != 0)
        return WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    object = whisky_reference_native_body_state(body, 0, true);
    if (!object)
        return WHISKY_NT_STATUS_INVALID_HANDLE;
    if (requested && object->type_descriptor != requested) {
        whisky_object_put(object);
        return WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    }
    (void)desired_access;
    return WHISKY_NT_STATUS_SUCCESS;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectSafe(void *body)
{
    struct whisky_nt_object *object;
    u8 success = 0;

    rcu_read_lock();
    object = whisky_find_native_body_rcu(body, 0);
    if (object && refcount_inc_not_zero(&object->refs))
        success = 1;
    rcu_read_unlock();
    return success;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectByHandle(
    unsigned long handle, u32 desired_access, void *object_type,
    u8 access_mode, void **object, void *handle_information)
{
    struct whisky_nt_type_descriptor *requested = NULL;

    if (object_type == &whisky_type_directory)
        requested = &whisky_type_directory;
    else if (object_type == &whisky_type_symbolic_link)
        requested = &whisky_type_symbolic_link;
    else if (object_type == &whisky_type_section)
        requested = &whisky_type_section;
    else if (object_type == whisky_io_device_object_type)
        requested = &whisky_type_device;
    else if (object_type == &whisky_type_key)
        requested = &whisky_type_key;
    else if (object_type == &whisky_type_token)
        requested = &whisky_type_token;
    else if (object_type == &whisky_type_thread)
        requested = &whisky_type_thread;
    else if (object_type == whisky_io_file_object_type)
        requested = &whisky_type_file;
    else if (object_type)
        return WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    if (object_type == NULL)
        pr_emerg("whisky_ntmm: ObReferenceObjectByHandle NULL-type handle=%lx access=%x mode=%u\n",
                handle, desired_access, access_mode);
    return whisky_ob_reference_handle(handle, desired_access,
                                      requested ? requested->index : 0, requested,
                                      access_mode, object, handle_information, 0);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ObReferenceObjectByHandleWithTag(
    unsigned long handle, u32 desired_access, void *object_type,
    u8 access_mode, u32 tag, void **object, void *handle_information)
{
    u32 status = whisky_nt_ObReferenceObjectByHandle(
        handle, desired_access, object_type, access_mode,
        object, handle_information);
    (void)tag;
    return status;
}

static long WHISKY_NT_MS_ABI whisky_nt_ObfReferenceObjectWithTag(
    void *body, u32 tag)
{
    return whisky_change_native_object_reference(body, 1);
}

struct whisky_pe_section_view {
    u32 virtual_address;
    u32 virtual_size;
    u32 raw_size;
    u32 raw_offset;
    u32 characteristics;
};

struct whisky_pe_permission_context {
    struct whisky_nt_image *image;
    pgprot_t protection;
};

struct whisky_pe_thunk_permission_context {
    struct whisky_nt_image *image;
    pgprot_t protection;
};

static void whisky_tlb_callback(void *unused);

static __noreturn void whisky_nt_unimplemented_import_fail(
    const struct whisky_nt_image *image,
    const struct whisky_nt_import_record *record,
    unsigned long return_address)
{
    pr_emerg("whisky_ntmm: unimplemented %s!%s imported by %s at %px\n",
             record->module_name ?: "<unknown>",
             record->symbol_name ?: "<ordinal>",
             image->module_name ?: "<unnamed>", (void *)return_address);
    whisky_nt_bugcheck(0x139, return_address);
}

static __noreturn void whisky_nt_unimplemented_import(void)
{
    unsigned long return_address = (unsigned long)__builtin_return_address(0);
    struct whisky_nt_image *image;
    u8 call_instruction[6];
    unsigned long slot = 0;
    bool has_iat_slot = false;

    if (return_address >= sizeof(call_instruction) &&
        !copy_from_kernel_nofault(call_instruction,
                                  (void *)(return_address -
                                           sizeof(call_instruction)),
                                  sizeof(call_instruction)) &&
        call_instruction[0] == 0xff && call_instruction[1] == 0x15) {
        s32 displacement = get_unaligned_le32(call_instruction + 2);

        slot = return_address + displacement;
        has_iat_slot = true;
    }

    rcu_read_lock();
    list_for_each_entry_rcu(image, &whisky_nt_images, node) {
        unsigned long base = (unsigned long)image->mapping;
        u32 index;

        if (return_address < base || return_address - base >= image->mapped_size)
            continue;
        for (index = 0; has_iat_slot &&
             index < image->import_record_count; ++index) {
            struct whisky_nt_import_record *record = &image->imports[index];

            if (base + record->iat_rva == slot) {
                whisky_nt_unimplemented_import_fail(image, record,
                                                    return_address);
            }
        }
        pr_emerg("whisky_ntmm: unimplemented import thunk called at %px, IAT callsite was not directly decodable\n",
                 (void *)return_address);
        break;
    }
    rcu_read_unlock();
    whisky_nt_bugcheck(0x139, return_address);
}

static int whisky_pe_permission_pte(pte_t *pte, unsigned long address,
                                    void *data)
{
    struct whisky_pe_permission_context *context = data;
    unsigned long offset = address - (unsigned long)context->image->mapping;
    unsigned long page_index = offset >> PAGE_SHIFT;

    if (page_index >= context->image->page_count)
        return -EINVAL;
    set_pte(pte, mk_pte(context->image->pages[page_index],
                       context->protection));
    return 0;
}

static int whisky_pe_thunk_permission_pte(pte_t *pte,
                                          unsigned long address, void *data)
{
    struct whisky_pe_thunk_permission_context *context = data;
    unsigned long offset = address -
                           (unsigned long)context->image->thunk_mapping;
    unsigned long page_index = offset >> PAGE_SHIFT;

    if (page_index >= context->image->thunk_page_count)
        return -EINVAL;
    set_pte(pte, mk_pte(context->image->thunk_pages[page_index],
                       context->protection));
    return 0;
}

static int whisky_pe_apply_thunk_permissions(struct whisky_nt_image *image)
{
    struct whisky_pe_thunk_permission_context context = {
        .image = image,
        .protection = PAGE_KERNEL_ROX,
    };
    int result;

    if (!image->thunk_mapping)
        return 0;
    result = apply_to_page_range(current->active_mm,
                                 (unsigned long)image->thunk_mapping,
                                 image->thunk_mapped_size,
                                 whisky_pe_thunk_permission_pte, &context);
    if (result)
        return result;
    flush_icache_range((unsigned long)image->thunk_mapping,
                       (unsigned long)image->thunk_mapping +
                           image->thunk_mapped_size);
    on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                          cpu_online_mask);
    return 0;
}

static int whisky_pe_apply_permissions(
    struct whisky_nt_image *image,
    const struct whisky_pe_section_view *sections, unsigned int section_count)
{
    unsigned int index;
    int result;

    image->executable_pages = bitmap_zalloc(image->page_count, GFP_KERNEL);
    if (!image->executable_pages)
        return -ENOMEM;
    for (index = 0; index < section_count; ++index) {
        unsigned long start;
        unsigned long length;
        struct whisky_pe_permission_context context = {
            .image = image,
            .protection = PAGE_KERNEL_ROX,
        };

        if (!(sections[index].characteristics & WHISKY_NTMM_PE_SECTION_EXECUTE))
            continue;
        start = round_down((unsigned long)image->mapping +
                           sections[index].virtual_address, PAGE_SIZE);
        length = PAGE_ALIGN(max(sections[index].virtual_size,
                                sections[index].raw_size) +
                           (sections[index].virtual_address & ~PAGE_MASK));
        if (!length || start < (unsigned long)image->mapping ||
            start - (unsigned long)image->mapping > image->mapped_size ||
            length > image->mapped_size - (start -
                                           (unsigned long)image->mapping))
            return -EINVAL;
        /* The kernel vmalloc half is shared by the active address space. */
        result = apply_to_page_range(current->active_mm, start, length,
                                     whisky_pe_permission_pte, &context);
        if (result)
            return result;
        bitmap_set(image->executable_pages,
                   (start - (unsigned long)image->mapping) >> PAGE_SHIFT,
                   length >> PAGE_SHIFT);
        flush_icache_range(start, start + length);
    }
    on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                          cpu_online_mask);
    return 0;
}

static bool whisky_pe_entry_is_executable(
    u32 entry_rva, const struct whisky_pe_section_view *sections,
    unsigned int section_count)
{
    unsigned int index;

    for (index = 0; index < section_count; ++index) {
        u32 span = max(sections[index].virtual_size,
                       sections[index].raw_size);

        if (entry_rva >= sections[index].virtual_address &&
            entry_rva - sections[index].virtual_address < span)
            return !!(sections[index].characteristics &
                      WHISKY_NTMM_PE_SECTION_EXECUTE);
    }
    return false;
}

static bool whisky_pe_range_ok(size_t offset, size_t length, size_t size)
{
    return offset <= size && length <= size - offset;
}

static int whisky_pe_rva_to_file(const u8 *raw, size_t raw_size,
                                 const struct whisky_pe_section_view *sections,
                                 unsigned int section_count, u32 rva,
                                 size_t length, size_t *offset)
{
    unsigned int index;

    if ((u64)rva + length <= 0x1000 &&
        whisky_pe_range_ok(rva, length, raw_size)) {
        *offset = rva;
        return 0;
    }
    for (index = 0; index < section_count; ++index) {
        const struct whisky_pe_section_view *section = &sections[index];
        u32 span = max(section->virtual_size, section->raw_size);

        if (rva < section->virtual_address ||
            rva - section->virtual_address > span ||
            length > span - (rva - section->virtual_address))
            continue;
        if (rva - section->virtual_address > section->raw_size ||
            length > section->raw_size -
                         (rva - section->virtual_address))
            return -EINVAL;
        *offset = section->raw_offset + (rva - section->virtual_address);
        return whisky_pe_range_ok(*offset, length, raw_size) ? 0 : -EINVAL;
    }
    return -EINVAL;
}

static int whisky_pe_rva_to_image(u32 rva, size_t length, size_t image_size,
                                  void **address)
{
    if (!whisky_pe_range_ok(rva, length, image_size))
        return -EINVAL;
    *address = NULL;
    return 0;
}

static void whisky_free_nt_image(struct whisky_nt_image *image)
{
    unsigned int index;

    if (!image)
        return;
    if (image->exception_registered) {
        whisky_seh_image_unregister(image->mapping);
        image->exception_registered = false;
    }
    if (image->mapping)
        vunmap(image->mapping);
    if (image->thunk_mapping)
        vunmap(image->thunk_mapping);
    for (index = 0; index < image->page_count; ++index)
        if (image->pages[index])
            __free_page(image->pages[index]);
    for (index = 0; index < image->thunk_page_count; ++index)
        if (image->thunk_pages[index])
            __free_page(image->thunk_pages[index]);
    for (index = 0; index < image->export_count; ++index) {
        kfree(image->exports[index].name);
        kfree(image->exports[index].forward_target);
    }
    for (index = 0; index < image->import_record_count; ++index) {
        kfree(image->imports[index].module_name);
        kfree(image->imports[index].symbol_name);
    }
    for (index = 0; index < image->dependency_count; ++index) {
        atomic_dec(&image->dependencies[index]->execution_users);
        whisky_image_put(image->dependencies[index]);
    }
    kfree(image->dependencies);
    kfree(image->imports);
    kfree(image->exports);
    kfree(image->module_name);
    kfree(image->image_path);
    bitmap_free(image->executable_pages);
    kfree(image->pages);
    kfree(image->thunk_pages);
    kfree(image);
}

static void whisky_deferred_free_nt_image(struct work_struct *work)
{
    struct whisky_nt_image *image =
        container_of(work, struct whisky_nt_image, deferred_free_work);

    whisky_free_nt_image(image);
    if (atomic_dec_and_test(&whisky_nt_deferred_image_frees))
        wake_up_all(&whisky_nt_driver_rundown);
}

static void whisky_queue_free_nt_image(struct rcu_head *head)
{
    struct whisky_nt_image *image =
        container_of(head, struct whisky_nt_image, deferred_free_rcu);

    queue_work(whisky_nt_object_wq, &image->deferred_free_work);
}

static void whisky_image_put(struct whisky_nt_image *image)
{
    if (image && refcount_dec_and_test(&image->refs)) {
        atomic_inc(&whisky_nt_deferred_image_frees);
        call_rcu(&image->deferred_free_rcu, whisky_queue_free_nt_image);
    }
}

static bool whisky_image_get(struct whisky_nt_image *image)
{
    return image && refcount_inc_not_zero(&image->refs);
}

static bool whisky_image_claim_callback(const void *callback,
                                        struct whisky_nt_image **owner)
{
    unsigned long address = (unsigned long)callback;
    struct whisky_nt_image *image;
    unsigned long flags;

    *owner = NULL;
    if (!callback || within_module_mem_type(address, THIS_MODULE, MOD_TEXT))
        return true;
    spin_lock_irqsave(&whisky_nt_image_callback_lock, flags);
    list_for_each_entry(image, &whisky_nt_images, node) {
        unsigned long base = (unsigned long)image->mapping;

        if (address >= base && address - base < image->mapped_size &&
            image->executable_pages &&
            test_bit((address - base) >> PAGE_SHIFT, image->executable_pages)) {
            atomic_inc(&image->callback_users);
            *owner = image;
            pr_emerg("whisky_ntmm: callback claim target=%s+0x%lx caller=%px users=%d\n",
                     image->module_name, address - base,
                     __builtin_return_address(0),
                     atomic_read(&image->callback_users));
            break;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_image_callback_lock, flags);
    return *owner != NULL;
}

static void whisky_image_release_callback(struct whisky_nt_image *owner)
{
    if (owner) {
        pr_emerg("whisky_ntmm: callback release owner=%s users=%d\n",
                 owner->module_name, atomic_read(&owner->callback_users));
        atomic_dec(&owner->callback_users);
    }
}

bool whisky_seh_callback_image_claim(void *callback, void **image)
{
    return whisky_image_claim_callback(callback,
                                       (struct whisky_nt_image **)image);
}

void whisky_seh_callback_image_release(void *image)
{
    whisky_image_release_callback(image);
}

static int whisky_pe_apply_relocations(void *mapping, size_t image_size,
                                       const u8 *raw, size_t raw_size,
                                       const struct whisky_pe_section_view *sections,
                                       unsigned int section_count, u32 reloc_rva,
                                       u32 reloc_size, u64 preferred_base)
{
    size_t reloc_offset;
    size_t cursor;
    s64 delta;

    if (!reloc_size)
        return (u64)(unsigned long)mapping == preferred_base ? 0 : -ENOEXEC;
    if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              reloc_rva, reloc_size, &reloc_offset))
        return -EINVAL;
    delta = (s64)(unsigned long)mapping - (s64)preferred_base;
    cursor = reloc_offset;
    while (cursor < reloc_offset + reloc_size) {
        u32 page_rva;
        u32 block_size;
        u32 entry_count;
        u32 index;

        if (!whisky_pe_range_ok(cursor, 8, raw_size))
            return -EINVAL;
        page_rva = get_unaligned_le32(raw + cursor);
        block_size = get_unaligned_le32(raw + cursor + 4);
        if (block_size < 8 || block_size > reloc_offset + reloc_size - cursor ||
            ((block_size - 8) & 1))
            return -EINVAL;
        entry_count = (block_size - 8) / sizeof(u16);
        for (index = 0; index < entry_count; ++index) {
            u16 entry = get_unaligned_le16(raw + cursor + 8 + index * 2);
            u16 type = entry >> 12;
            u32 rva = page_rva + (entry & 0x0fff);
            u64 *slot;

            if (type == WHISKY_NTMM_PE_REL_BASED_ABSOLUTE)
                continue;
            if (type != WHISKY_NTMM_PE_REL_BASED_DIR64 ||
                whisky_pe_rva_to_image(rva, sizeof(*slot), image_size,
                                       (void **)&slot))
                return -EINVAL;
            slot = (u64 *)((u8 *)mapping + rva);
            *slot += delta;
        }
        cursor += block_size;
    }
    return 0;
}

static int whisky_pe_initialize_security_cookie(
    void *mapping, size_t image_size, const u8 *raw, size_t raw_size,
    const struct whisky_pe_section_view *sections, unsigned int section_count,
    const u8 *optional_header, u64 preferred_base,
    bool *initialized)
{
    u32 load_config_rva;
    u32 load_config_size;
    u32 load_config_structure_size;
    u32 guard_flags = 0;
    size_t load_config_offset;
    u64 cookie_address;
    u64 cookie_rva;
    u64 cookie;
    u64 *cookie_slot;

    *initialized = false;
    load_config_rva = get_unaligned_le32(
        optional_header + 112 + WHISKY_NTMM_PE_LOAD_CONFIG_DIRECTORY * 8);
    load_config_size = get_unaligned_le32(
        optional_header + 112 + WHISKY_NTMM_PE_LOAD_CONFIG_DIRECTORY * 8 + 4);
    if (!load_config_rva || !load_config_size)
        return 0;
    if (load_config_size < 4 ||
        whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              load_config_rva, min_t(u32, load_config_size, 0x94),
                              &load_config_offset))
        return -EINVAL;
    load_config_structure_size = get_unaligned_le32(raw + load_config_offset);
    if (load_config_structure_size != load_config_size)
        return 0;
    if (load_config_structure_size < 0x70)
        return 0;
    if (load_config_structure_size >= 0x94 && load_config_size >= 0x94)
        guard_flags = get_unaligned_le32(raw + load_config_offset + 0x90);
    if (guard_flags & WHISKY_NTMM_PE_GUARD_SECURITY_COOKIE_UNUSED)
        return 0;
    cookie_address = get_unaligned_le64(raw + load_config_offset + 0x58);
    if (image_size < sizeof(*cookie_slot) || cookie_address < preferred_base ||
        cookie_address - preferred_base > image_size - sizeof(*cookie_slot))
        return -EINVAL;
    cookie_rva = cookie_address - preferred_base;
    cookie_slot = (u64 *)((u8 *)mapping + cookie_rva);
    cookie = READ_ONCE(*cookie_slot);
    if (cookie == WHISKY_NTMM_PE_DEFAULT_SECURITY_COOKIE) {
        cookie = get_random_u64() & WHISKY_NTMM_PE_SECURITY_COOKIE_MASK;
        if (!cookie || cookie == WHISKY_NTMM_PE_DEFAULT_SECURITY_COOKIE)
            cookie = WHISKY_NTMM_PE_DEFAULT_SECURITY_COOKIE + 1;
        WRITE_ONCE(*cookie_slot, cookie);
        *initialized = true;
    }
    return 0;
}

static int whisky_pe_validate_guard_cf(
    size_t image_size, const u8 *raw, size_t raw_size,
    const struct whisky_pe_section_view *sections, unsigned int section_count,
    const u8 *optional_header, u64 preferred_base, u32 *function_count,
    u64 *table_rva_result, u32 *stride_result, u32 *guard_flags_result,
    bool *validated)
{
    u32 load_config_rva;
    u32 load_config_size;
    u32 structure_size;
    u32 guard_flags;
    u64 table_address;
    u64 table_rva;
    u64 count;
    u64 table_bytes;
    u32 previous_rva = 0;
    u32 stride;
    size_t load_config_offset;
    size_t table_offset;
    u64 index;

    *function_count = 0;
    *table_rva_result = 0;
    *stride_result = sizeof(u32);
    *guard_flags_result = 0;
    *validated = false;
    load_config_rva = get_unaligned_le32(
        optional_header + 112 + WHISKY_NTMM_PE_LOAD_CONFIG_DIRECTORY * 8);
    load_config_size = get_unaligned_le32(
        optional_header + 112 + WHISKY_NTMM_PE_LOAD_CONFIG_DIRECTORY * 8 + 4);
    if (!load_config_rva || !load_config_size)
        return 0;
    if (load_config_size < 4 ||
        whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              load_config_rva, min_t(u32, load_config_size,
                                  WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_FLAGS + 4),
                              &load_config_offset))
        return -EINVAL;
    structure_size = get_unaligned_le32(raw + load_config_offset);
    if (structure_size != load_config_size)
        return -EINVAL;
    *validated = true;
    if (structure_size < 0x70)
        return 0;
    if (structure_size < WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_COUNT + 8)
        return 0;
    guard_flags = structure_size >= WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_FLAGS + 4
        ? get_unaligned_le32(raw + load_config_offset +
                             WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_FLAGS)
        : 0;
    *guard_flags_result = guard_flags;
    table_address = get_unaligned_le64(raw + load_config_offset +
                                       WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_TABLE);
    count = get_unaligned_le64(raw + load_config_offset +
                               WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_COUNT);
    if (!!table_address != !!count)
        return -EINVAL;
    if (!table_address)
        return 0;
    if (!(guard_flags & WHISKY_NTMM_PE_GUARD_CF_TABLE_PRESENT))
        return -EINVAL;
    stride = sizeof(u32) +
             ((guard_flags & WHISKY_NTMM_PE_GUARD_CF_TABLE_STRIDE_MASK) >> 28);
    *stride_result = stride;
    if (table_address < preferred_base ||
        table_address - preferred_base > image_size)
        return -EINVAL;
    table_rva = table_address - preferred_base;
    if (count > (U64_MAX / stride))
        return -EINVAL;
    table_bytes = count * stride;
    if (table_bytes > image_size - table_rva || table_bytes > SIZE_MAX ||
        count > U32_MAX)
        return -EINVAL;
    if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              table_rva, (size_t)table_bytes,
                              &table_offset))
        return -EINVAL;
    for (index = 0; index < count; ++index) {
        u32 function_rva = get_unaligned_le32(raw + table_offset +
                                              index * stride) & ~0xfU;
        bool executable_target = false;
        unsigned int section_index;

        if (function_rva >= image_size ||
            (index && function_rva <= previous_rva))
            return -EINVAL;
        for (section_index = 0; section_index < section_count;
             ++section_index) {
            const struct whisky_pe_section_view *section =
                &sections[section_index];
            u32 section_span = max(section->virtual_size, section->raw_size);

            if ((section->characteristics & WHISKY_NTMM_PE_GUARD_CF_FUNCTION_EXECUTE) &&
                function_rva >= section->virtual_address &&
                function_rva - section->virtual_address < section_span) {
                executable_target = true;
                break;
            }
        }
        if (!executable_target)
            return -EINVAL;
        previous_rva = function_rva;
    }
    *function_count = (u32)count;
    *table_rva_result = table_rva;
    return 0;
}

static int whisky_pe_install_guard_cf_targets(
    void *mapping, size_t image_size, const u8 *raw, size_t raw_size,
    const struct whisky_pe_section_view *sections, unsigned int section_count,
    const u8 *optional_header, u64 preferred_base, u32 guard_flags,
    bool policy_enabled,
    bool *installed)
{
    u32 load_config_rva;
    u32 load_config_size;
    size_t load_config_offset;
    u64 *check_slot;
    u64 *dispatch_slot;
    u64 check_slot_address;
    u64 dispatch_slot_address;
    u64 check_slot_rva;
    u64 dispatch_slot_rva;

    *installed = false;
    if (!policy_enabled)
        return 0;
    if ((guard_flags & (WHISKY_NTMM_PE_GUARD_CF_INSTRUMENTED |
                        WHISKY_NTMM_PE_GUARD_CF_TABLE_PRESENT)) !=
        (WHISKY_NTMM_PE_GUARD_CF_INSTRUMENTED |
         WHISKY_NTMM_PE_GUARD_CF_TABLE_PRESENT))
        return 0;
    load_config_rva = get_unaligned_le32(
        optional_header + 112 + WHISKY_NTMM_PE_LOAD_CONFIG_DIRECTORY * 8);
    load_config_size = get_unaligned_le32(
        optional_header + 112 + WHISKY_NTMM_PE_LOAD_CONFIG_DIRECTORY * 8 + 4);
    if (!load_config_rva || load_config_size <
            WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_DISPATCH + sizeof(u64) ||
        whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              load_config_rva,
                              min_t(u32, load_config_size,
                                    WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_DISPATCH +
                                    sizeof(u64)),
                              &load_config_offset))
        return -EINVAL;
    if (!whisky_pe_range_ok(load_config_rva,
                            WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_DISPATCH +
                            sizeof(u64), image_size))
        return -EINVAL;
    /* These load-config fields hold VAs of pointer globals. Update the
     * globals those VAs identify, rather than overwriting the metadata
     * fields themselves. */
    check_slot_address = get_unaligned_le64(
        raw + load_config_offset + WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_CHECK);
    dispatch_slot_address = get_unaligned_le64(
        raw + load_config_offset + WHISKY_NTMM_PE_LOAD_CONFIG_GUARD_CF_DISPATCH);
    if (check_slot_address) {
        if (check_slot_address < preferred_base)
            return -EINVAL;
        check_slot_rva = check_slot_address - preferred_base;
        if (check_slot_rva > image_size ||
            sizeof(*check_slot) > image_size - check_slot_rva)
            return -EINVAL;
        check_slot = (u64 *)((u8 *)mapping + check_slot_rva);
        WRITE_ONCE(*check_slot,
                   (u64)(unsigned long)whisky_guard_check_icall);
        *installed = true;
    }
    if (dispatch_slot_address) {
        if (dispatch_slot_address < preferred_base)
            return -EINVAL;
        dispatch_slot_rva = dispatch_slot_address - preferred_base;
        if (dispatch_slot_rva > image_size ||
            sizeof(*dispatch_slot) > image_size - dispatch_slot_rva)
            return -EINVAL;
        dispatch_slot = (u64 *)((u8 *)mapping + dispatch_slot_rva);
        WRITE_ONCE(*dispatch_slot,
                   (u64)(unsigned long)whisky_guard_dispatch_icall);
        *installed = true;
    }
    return 0;
}

static bool whisky_pe_cfg_policy_enabled(u32 request_flags, u32 guard_flags)
{
    bool pe_enabled = (guard_flags & (WHISKY_NTMM_PE_GUARD_CF_INSTRUMENTED |
                                      WHISKY_NTMM_PE_GUARD_CF_TABLE_PRESENT)) ==
                       (WHISKY_NTMM_PE_GUARD_CF_INSTRUMENTED |
                        WHISKY_NTMM_PE_GUARD_CF_TABLE_PRESENT);

    if (request_flags & WHISKY_NTMM_PE_USER_IMAGE) {
        int override = READ_ONCE(whisky_cfg_user_override);

        if (override == 0)
            return false;
        if (override == 1)
            return true;
    }
    if (request_flags & WHISKY_NTMM_PE_KERNEL_IMAGE)
        return READ_ONCE(whisky_cfg_kernel_enabled) && pe_enabled;
    return pe_enabled;
}

static int whisky_pe_count_imports(const u8 *raw, size_t raw_size,
                                   const struct whisky_pe_section_view *sections,
                                   unsigned int section_count, u32 import_rva,
                                   u32 import_size, u32 image_size,
                                   u32 *count)
{
    size_t descriptor_offset;
    unsigned int descriptor_index;

    *count = 0;
    if (!import_size)
        return 0;
    if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              import_rva, import_size, &descriptor_offset))
        return -EINVAL;
    for (descriptor_index = 0; descriptor_index < import_size / 20;
         ++descriptor_index) {
        u32 lookup_rva = get_unaligned_le32(raw + descriptor_offset +
                                            descriptor_index * 20);
        u32 name_rva = get_unaligned_le32(raw + descriptor_offset +
                                          descriptor_index * 20 + 12);
        u32 address_rva = get_unaligned_le32(raw + descriptor_offset +
                                             descriptor_index * 20 + 16);
        size_t lookup_offset;
        unsigned int thunk_index;

        if (!lookup_rva && !name_rva && !address_rva)
            return 0;
        if (!lookup_rva)
            lookup_rva = address_rva;
        if (!lookup_rva || name_rva >= image_size)
            return -EINVAL;
        if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                                  lookup_rva, sizeof(u64), &lookup_offset))
            return -EINVAL;
        for (thunk_index = 0; thunk_index < image_size / sizeof(u64);
             ++thunk_index) {
            u64 thunk;

            if (!whisky_pe_range_ok(lookup_offset + thunk_index * sizeof(u64),
                                    sizeof(thunk), raw_size))
                return -EINVAL;
            thunk = get_unaligned_le64(raw + lookup_offset +
                                       thunk_index * sizeof(u64));
            if (!thunk)
                break;
            if (*count == U32_MAX)
                return -EOVERFLOW;
            ++*count;
        }
        if (thunk_index == image_size / sizeof(u64))
            return -EINVAL;
    }
    return -EINVAL;
}

static int whisky_pe_string_from_rva(
    const u8 *raw, size_t raw_size,
    const struct whisky_pe_section_view *sections,
    unsigned int section_count, u32 rva, const u8 **string,
    size_t *length)
{
    unsigned int index;
    size_t offset;
    size_t available;
    const u8 *terminator;

    if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              rva, 1, &offset))
        return -EINVAL;
    available = raw_size - offset;
    if ((u64)rva < 0x1000)
        available = min_t(size_t, available, 0x1000 - rva);
    else {
        for (index = 0; index < section_count; ++index) {
            const struct whisky_pe_section_view *section = &sections[index];
            u32 delta;

            if (rva < section->virtual_address)
                continue;
            delta = rva - section->virtual_address;
            if (delta >= section->raw_size)
                continue;
            available = min_t(size_t, available,
                              section->raw_size - delta);
            break;
        }
    }
    terminator = memchr(raw + offset, 0, available);
    if (!terminator)
        return -EINVAL;
    *string = raw + offset;
    *length = terminator - *string;
    return 0;
}

static bool whisky_pe_ascii_equal(const u8 *left, size_t left_length,
                                  const char *right)
{
    size_t index;

    for (index = 0; right[index]; ++index) {
        u8 value;

        if (index >= left_length)
            return false;
        value = left[index];

        if (!value)
            return false;
        if (value >= 'a' && value <= 'z')
            value -= 'a' - 'A';
        if (right[index] >= 'a' && right[index] <= 'z') {
            if (value != right[index] - ('a' - 'A'))
                return false;
        } else if (value != right[index]) {
            return false;
        }
    }
    return index == left_length;
}

static void *whisky_pe_find_provider_export_locked(
    struct whisky_nt_image *image, const u8 *module_name,
    size_t module_length, const u8 *symbol_name, size_t symbol_length,
    u16 ordinal, bool by_ordinal, unsigned int depth);

static void *whisky_pe_find_export(const u8 *name, size_t name_length)
{
    unsigned int index;

    /*if (whisky_pe_ascii_equal(name, name_length, "MmPageEntireDriver") &&
        !whisky_mi_flag_enabled(WHISKY_MI_FLAG_DISABLE_PAGING_EXECUTIVE))
        return NULL;*/ // not needed. remove. pointless complication.
    for (index = 0; index < ARRAY_SIZE(whisky_nt_exports); ++index) {
        if (whisky_pe_ascii_equal(name, name_length,
                                  whisky_nt_exports[index].name))
            return whisky_nt_exports[index].address;
    }
    return NULL;
}

static void *WHISKY_NT_MS_ABI whisky_nt_MmGetSystemRoutineAddress(
    const struct whisky_nt_kernel_unicode_string *routine_name)
{
    struct whisky_nt_kernel_unicode_string captured;
    u16 name_buffer[128];
    unsigned int name_length;
    void *result = NULL;
    struct whisky_nt_image *owner = NULL;

    whisky_nt_xstate_suspend();
    if (!routine_name ||
        copy_from_kernel_nofault(&captured, routine_name, sizeof(captured)) ||
        (captured.length & 1U) || captured.length > captured.maximum_length ||
        captured.length > sizeof(name_buffer) - sizeof(u16) ||
        (captured.length && !captured.buffer) ||
        (captured.length && ((unsigned long)captured.buffer & 1U)))
        goto out;

    name_length = captured.length / sizeof(u16);
    if (name_length && copy_from_kernel_nofault(
            name_buffer, captured.buffer, captured.length))
        goto out;
    for (unsigned int index = 0; index < name_length; ++index) {
        if (!name_buffer[index] || name_buffer[index] > 0x7f)
            goto out;
    }
    name_buffer[name_length] = 0;

    for (unsigned int index = 0; index < ARRAY_SIZE(whisky_nt_exports); ++index) {
        const char *export_name = whisky_nt_exports[index].name;
        unsigned int character;

        for (character = 0; export_name[character] &&
                             character < name_length; ++character) {
            if (name_buffer[character] != (u8)export_name[character])
                break;
        }
        if (character == name_length && !export_name[character]) {
            result = whisky_nt_exports[index].address;
            break;
        }
    }
    if (!result) {
        unsigned long return_address =
            (unsigned long)__builtin_return_address(0);

        owner = whisky_find_image_containing_get(return_address);
        if (owner) {
            mutex_lock(&whisky_nt_image_lock);
            result = whisky_pe_find_provider_export_locked(
                owner, (const u8 *)"hal.dll", strlen("hal.dll"),
                (const u8 *)name_buffer, name_length, 0, false, 0);
            mutex_unlock(&whisky_nt_image_lock);
            whisky_image_put(owner);
        }
    }
out:
    whisky_nt_xstate_resume();
    return result;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_PsGetVersion(
    u32 *major_version, u32 *minor_version, u32 *build_number,
    struct whisky_nt_kernel_unicode_string *service_pack)
{
    const u32 target_nt_build_number = 0xf0004a61;

    if (major_version)
        WRITE_ONCE(*major_version, 10);
    if (minor_version)
        WRITE_ONCE(*minor_version, 0);
    if (build_number)
        WRITE_ONCE(*build_number, target_nt_build_number & 0xffff);
    if (service_pack) {
        WRITE_ONCE(service_pack->length, 0);
        WRITE_ONCE(service_pack->maximum_length, 0);
        WRITE_ONCE(service_pack->padding, 0);
        WRITE_ONCE(service_pack->buffer, NULL);
    }
    return (target_nt_build_number & 0xf0000000) == 0xc0000000;
}

struct whisky_nt_rtl_osversioninfoexw {
    u32 size;
    u32 major_version;
    u32 minor_version;
    u32 build_number;
    u32 platform_id;
    u16 service_pack[128];
    u16 service_pack_major;
    u16 service_pack_minor;
    u16 suite_mask;
    u8 product_type;
    u8 reserved;
};
static_assert(sizeof(struct whisky_nt_rtl_osversioninfoexw) == 0x11c);

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlGetVersion(void *version_information)
{
    struct whisky_nt_rtl_osversioninfoexw info;

    if (!version_information || copy_from_kernel_nofault(
            &info, version_information, offsetof(
                struct whisky_nt_rtl_osversioninfoexw, service_pack)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (info.size < offsetof(struct whisky_nt_rtl_osversioninfoexw,
                             service_pack))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    info.major_version = 10;
    info.minor_version = 0;
    info.build_number = 19041;
    info.platform_id = 2;
    if (info.size >= sizeof(info)) {
        memset(info.service_pack, 0, sizeof(info.service_pack));
        info.service_pack_major = 0;
        info.service_pack_minor = 0;
        info.suite_mask = 0;
        info.product_type = 1;
        info.reserved = 0;
    }
    return whisky_copy_to_kernel_nofault(version_information, &info,
                                          min_t(u32, info.size, sizeof(info)))
               ? WHISKY_NT_STATUS_ACCESS_VIOLATION
               : WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlQueryRegistryValues(
    u32 relative_to, const u16 *path,
    struct whisky_nt_rtl_query_registry_table *table, void *context,
    void *environment)
{
    /* The matching ntoskrnl worker never reads its public Environment
     * argument. Keep the ABI slot and document the target-observed behavior. */
    (void)environment;
    return whisky_nt_RtlQueryRegistryValuesEx(relative_to, path, table, context);
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlInitializeBitMap(
    void *bitmap_header, u32 *bitmap_buffer, u32 size_of_bitmap)
{
    struct {
        u32 size_of_bitmap;
        u32 alignment;
        u32 *buffer;
    } *header = bitmap_header;

    header->size_of_bitmap = size_of_bitmap;
    header->buffer = bitmap_buffer;
}

struct whisky_nt_rtl_bitmap {
    u32 size_of_bitmap;
    u32 alignment;
    u32 *buffer;
};
static_assert(sizeof(struct whisky_nt_rtl_bitmap) == 16);

static u8 *whisky_nt_bitmap_bytes(void *bitmap_header)
{
    struct whisky_nt_rtl_bitmap *bitmap = bitmap_header;

    return (u8 *)bitmap->buffer;
}

static bool whisky_nt_bitmap_test(const u8 *buffer, u32 bit_number)
{
    return !!(buffer[bit_number >> 3] & BIT(bit_number & 7));
}

static void whisky_nt_bitmap_write(u8 *buffer, u32 bit_number, bool value)
{
    u8 mask = BIT(bit_number & 7);

    if (value)
        buffer[bit_number >> 3] |= mask;
    else
        buffer[bit_number >> 3] &= ~mask;
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlClearAllBits(void *bitmap_header)
{
    struct whisky_nt_rtl_bitmap *bitmap = bitmap_header;
    size_t bytes = DIV_ROUND_UP(bitmap->size_of_bitmap, 32) * sizeof(u32);

    memset(bitmap->buffer, 0, bytes);
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlSetBits(
    void *bitmap_header, u32 starting_index, u32 number_to_set)
{
    u8 *buffer = whisky_nt_bitmap_bytes(bitmap_header);
    u32 bit_number;

    for (bit_number = starting_index;
         bit_number < starting_index + number_to_set; ++bit_number)
        whisky_nt_bitmap_write(buffer, bit_number, true);
}

static u8 WHISKY_NT_MS_ABI whisky_nt_RtlAreBitsClear(
    void *bitmap_header, u32 starting_index, u32 length)
{
    struct whisky_nt_rtl_bitmap *bitmap = bitmap_header;
    u8 *buffer = whisky_nt_bitmap_bytes(bitmap_header);
    u32 bit_number;

    if (!length || starting_index >= bitmap->size_of_bitmap ||
        length > bitmap->size_of_bitmap - starting_index)
        return 0;
    for (bit_number = starting_index;
         bit_number < starting_index + length; ++bit_number) {
        if (whisky_nt_bitmap_test(buffer, bit_number))
            return 0;
    }
    return 1;
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlClearBits(
    void *bitmap_header, u32 starting_index, u32 number_to_clear)
{
    u8 *buffer = whisky_nt_bitmap_bytes(bitmap_header);
    u32 bit_number;

    for (bit_number = starting_index;
         bit_number < starting_index + number_to_clear; ++bit_number)
        whisky_nt_bitmap_write(buffer, bit_number, false);
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlSetBit(void *bitmap_header,
                                                  u32 bit_number)
{
    whisky_nt_bitmap_write(whisky_nt_bitmap_bytes(bitmap_header), bit_number,
                           true);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlFindSetBits(
    void *bitmap_header, u32 number_to_find, u32 hint_index)
{
    struct whisky_nt_rtl_bitmap *bitmap = bitmap_header;
    u8 *buffer = whisky_nt_bitmap_bytes(bitmap_header);
    u32 first = hint_index < bitmap->size_of_bitmap ? hint_index : 0;
    u32 limit = bitmap->size_of_bitmap;
    u32 run_start;
    u32 run_length = 0;
    u32 bit_number;

    if (!number_to_find)
        return first & ~7U;
    for (bit_number = first; bit_number < limit; ++bit_number) {
        if (whisky_nt_bitmap_test(buffer, bit_number)) {
            if (!run_length)
                run_start = bit_number;
            if (++run_length == number_to_find)
                return run_start;
        } else {
            run_length = 0;
        }
    }
    run_length = 0;
    for (bit_number = 0; bit_number < first; ++bit_number) {
        if (whisky_nt_bitmap_test(buffer, bit_number)) {
            if (!run_length)
                run_start = bit_number;
            if (++run_length == number_to_find)
                return run_start;
        } else {
            run_length = 0;
        }
    }
    return bitmap->size_of_bitmap;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlNumberOfClearBits(
    void *bitmap_header)
{
    struct whisky_nt_rtl_bitmap *bitmap = bitmap_header;
    u32 clear_bits = 0;
    u32 bit_number;

    for (bit_number = 0; bit_number < bitmap->size_of_bitmap; ++bit_number)
        clear_bits += !whisky_nt_bitmap_test(
            (const u8 *)bitmap->buffer, bit_number);
    return clear_bits;
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlSetAllBits(void *bitmap_header)
{
    struct whisky_nt_rtl_bitmap *bitmap = bitmap_header;
    size_t bytes = DIV_ROUND_UP(bitmap->size_of_bitmap, 32) * sizeof(u32);

    memset(bitmap->buffer, 0xff, bytes);
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlCopyBitMap(
    void *source_header, void *destination_header, u32 destination_index)
{
    struct whisky_nt_rtl_bitmap *source = source_header;
    struct whisky_nt_rtl_bitmap *destination = destination_header;
    u8 *source_buffer = (u8 *)source->buffer;
    u8 *destination_buffer = (u8 *)destination->buffer;
    u32 bit_count;
    u32 offset;

    if (destination_index >= destination->size_of_bitmap)
        return;
    bit_count = min(source->size_of_bitmap,
                    destination->size_of_bitmap - destination_index);
    if (source_buffer == destination_buffer && destination_index)
        for (offset = bit_count; offset > 0; --offset)
            whisky_nt_bitmap_write(destination_buffer,
                                   destination_index + offset - 1,
                                   whisky_nt_bitmap_test(source_buffer,
                                                         offset - 1));
    else
        for (offset = 0; offset < bit_count; ++offset)
            whisky_nt_bitmap_write(destination_buffer,
                                   destination_index + offset,
                                   whisky_nt_bitmap_test(source_buffer, offset));
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlFindLeastSignificantBit(u64 value)
{
    return value ? __ffs64(value) : U32_MAX;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlFindMostSignificantBit(u64 value)
{
    return value ? fls64(value) - 1 : U32_MAX;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlNumberOfSetBitsUlongPtr(
    uintptr_t value)
{
    return hweight_long(value);
}

static u8 WHISKY_NT_MS_ABI whisky_nt_RtlTestBit(void *bitmap_header,
                                                u32 bit_number)
{
    return whisky_nt_bitmap_test(whisky_nt_bitmap_bytes(bitmap_header),
                                 bit_number);
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlClearBit(void *bitmap_header,
                                                   u32 bit_number)
{
    whisky_nt_bitmap_write(whisky_nt_bitmap_bytes(bitmap_header), bit_number,
                           false);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_RtlStringFromGUID(
    const u8 *guid, struct whisky_nt_kernel_unicode_string *string)
{
    char ascii[40];
    struct whisky_nt_kernel_unicode_string captured;
    u16 *buffer;
    int characters;
    u32 status;

    whisky_nt_xstate_suspend();
    if (!guid || !string || copy_from_kernel_nofault(
            &captured, string, sizeof(captured))) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto out;
    }
    characters = whisky_nt_guid_ascii(guid, ascii);
    if (characters != 38) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    buffer = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                     40 * sizeof(u16), 0x67725547U);
    if (!buffer) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    for (int index = 0; index < characters; ++index)
        buffer[index] = ascii[index];
    buffer[characters] = 0;
    captured.length = characters * sizeof(u16);
    captured.maximum_length = (characters + 1) * sizeof(u16);
    captured.padding = 0;
    captured.buffer = buffer;
    if (whisky_copy_to_kernel_nofault(string, &captured, sizeof(captured))) {
        whisky_nt_pool_free(buffer, 0, false,
                            (unsigned long)__builtin_return_address(0));
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto out;
    }
    status = WHISKY_NT_STATUS_SUCCESS;
out:
    whisky_nt_xstate_resume();
    return status;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_MmIsDriverVerifying(void *driver_object)
{
    void *driver_section = NULL;
    u32 flags = 0;

    if (!driver_object || copy_from_kernel_nofault(
            &driver_section, (u8 *)driver_object + 0x28,
            sizeof(driver_section)) || !driver_section ||
        copy_from_kernel_nofault(&flags, (u8 *)driver_section + 0x68,
                                 sizeof(flags)))
        return 0;
    return !!(flags & BIT(25));
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KeQueryTimeIncrement(void)
{
    return 156250;
}

static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeSpinLock(u64 *spin_lock)
{
    if (!spin_lock)
        whisky_nt_bugcheck(0x139, 0);
    WRITE_ONCE(*spin_lock, 0);
}

static void whisky_nt_spin_lock_at_dpc(u64 *spin_lock)
{
    if (!spin_lock || whisky_nt_KeGetCurrentIrql() < 2)
        whisky_nt_bugcheck(0xA, (unsigned long)spin_lock);
    while (cmpxchg((unsigned long *)spin_lock, 0UL, 1UL) != 0)
        cpu_relax();
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeAcquireSpinLockRaiseToDpc(u64 *spin_lock)
{
    u8 old_irql = whisky_nt_KeRaiseIrqlToDpcLevel();

    whisky_nt_spin_lock_at_dpc(spin_lock);
    return old_irql;
}

static void WHISKY_NT_MS_ABI whisky_nt_KeAcquireSpinLockAtDpcLevel(u64 *spin_lock)
{
    whisky_nt_spin_lock_at_dpc(spin_lock);
}

static void WHISKY_NT_MS_ABI whisky_nt_KeReleaseSpinLockFromDpcLevel(
    u64 *spin_lock)
{
    if (!spin_lock || whisky_nt_KeGetCurrentIrql() < 2 ||
        cmpxchg((unsigned long *)spin_lock, 1UL, 0UL) != 1UL)
        whisky_nt_bugcheck(0xA, (unsigned long)spin_lock);
}

static void WHISKY_NT_MS_ABI whisky_nt_KeReleaseSpinLock(u64 *spin_lock,
                                                         u8 old_irql)
{
    whisky_nt_KeReleaseSpinLockFromDpcLevel(spin_lock);
    whisky_nt_KeLowerIrql(old_irql);
}

static int WHISKY_NT_MS_ABI whisky_nt__stricmp(const char *left,
                                               const char *right)
{
    if (!left || !right)
        return left == right ? 0 : left ? 1 : -1;
    while (*left && *right) {
        u8 left_character = *left++;
        u8 right_character = *right++;

        if (left_character >= 'A' && left_character <= 'Z')
            left_character += 'a' - 'A';
        if (right_character >= 'A' && right_character <= 'Z')
            right_character += 'a' - 'A';
        if (left_character != right_character)
            return (int)left_character - (int)right_character;
    }
    return (int)(u8)*left - (int)(u8)*right;
}

static char *WHISKY_NT_MS_ABI whisky_nt_strrchr(const char *string,
                                                 int character)
{
    const char *last = NULL;

    if (!string)
        return NULL;
    do {
        if ((u8)*string == (u8)character)
            last = string;
    } while (*string++);
    return (char *)last;
}

static char *WHISKY_NT_MS_ABI whisky_nt_strstr(const char *string,
                                               const char *substring)
{
    size_t length;

    if (!string || !substring)
        return NULL;
    if (!*substring)
        return (char *)string;
    length = strlen(substring);
    for (; *string; ++string)
        if (!strncmp(string, substring, length))
            return (char *)string;
    return NULL;
}

static size_t WHISKY_NT_MS_ABI whisky_nt_strnlen(const char *string,
                                                 size_t maximum_length)
{
    size_t length = 0;

    if (!string)
        return 0;
    while (length < maximum_length && string[length])
        ++length;
    return length;
}

static u16 *WHISKY_NT_MS_ABI whisky_nt_wcsstr(const u16 *string,
                                               const u16 *substring)
{
    size_t length = 0;

    if (!string || !substring)
        return NULL;
    if (!*substring)
        return (u16 *)string;
    while (substring[length])
        ++length;
    for (; *string; ++string)
        if (!memcmp(string, substring, length * sizeof(u16)))
            return (u16 *)string;
    return NULL;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KsrGetFirmwareInformation(
    void *information)
{
    (void)information;
    return WHISKY_NT_STATUS_NOT_SUPPORTED;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KsrEnumeratePersistedMemory(
    const void *guid, void *callback, void *context)
{
    (void)guid;
    (void)callback;
    (void)context;
    return WHISKY_NT_STATUS_NOT_SUPPORTED;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KsrQueryMetadata(
    const void *guid, u32 type, void *buffer, u32 buffer_length,
    u32 *required_length, u32 flags)
{
    (void)guid;
    (void)type;
    (void)buffer;
    (void)buffer_length;
    (void)required_length;
    (void)flags;
    return WHISKY_NT_STATUS_NOT_SUPPORTED;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KsrPersistMetadata(
    const void *guid, u32 type, const void *buffer, u32 buffer_length,
    u32 flags)
{
    (void)guid;
    (void)type;
    (void)buffer;
    (void)buffer_length;
    (void)flags;
    return WHISKY_NT_STATUS_NOT_SUPPORTED;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KsrClaimPersistedMemory(
    const void *guid, const void *claim, void *memory, u32 flags,
    u32 option, u32 *required_length)
{
    (void)guid;
    (void)claim;
    (void)memory;
    (void)flags;
    (void)option;
    (void)required_length;
    return WHISKY_NT_STATUS_NOT_SUPPORTED;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KsrMdlToMemoryRuns(
    void *mdl, void *runs, u32 run_capacity, u32 *required_runs)
{
    (void)mdl;
    (void)runs;
    (void)run_capacity;
    (void)required_runs;
    return WHISKY_NT_STATUS_NOT_SUPPORTED;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KsrPersistMemory(
    const void *guid, const void *runs, u32 run_count, void *metadata)
{
    (void)guid;
    (void)runs;
    (void)run_count;
    (void)metadata;
    return WHISKY_NT_STATUS_NOT_SUPPORTED;
}

static void WHISKY_NT_MS_ABI whisky_nt_KsrFreePersistedMemoryBlock(
    const void *guid, void *address, u32 flags)
{
    (void)guid;
    (void)address;
    (void)flags;
}

static void WHISKY_NT_MS_ABI whisky_nt_KsrFreePersistedMemory(
    const void *guid, void *address)
{
    (void)guid;
    (void)address;
}

static void *whisky_pe_find_ksr_export(const u8 *symbol_name,
                                      size_t symbol_length,
                                      u16 ordinal, bool by_ordinal)
{
    if (by_ordinal) {
        switch (ordinal) {
        case 0: return whisky_nt_KsrClaimPersistedMemory;
        case 3: return whisky_nt_KsrEnumeratePersistedMemory;
        case 5: return whisky_nt_KsrFreePersistedMemory;
        case 6: return whisky_nt_KsrFreePersistedMemoryBlock;
        case 7: return whisky_nt_KsrGetFirmwareInformation;
        case 11: return whisky_nt_KsrMdlToMemoryRuns;
        case 17: return whisky_nt_KsrPersistMemory;
        case 20: return whisky_nt_KsrPersistMetadata;
        case 21: return whisky_nt_KsrQueryMetadata;
        default: return NULL;
        }
    }
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrEnumeratePersistedMemory"))
        return whisky_nt_KsrEnumeratePersistedMemory;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrFreePersistedMemory"))
        return whisky_nt_KsrFreePersistedMemory;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrFreePersistedMemoryBlock"))
        return whisky_nt_KsrFreePersistedMemoryBlock;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrGetFirmwareInformation"))
        return whisky_nt_KsrGetFirmwareInformation;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrClaimPersistedMemory"))
        return whisky_nt_KsrClaimPersistedMemory;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrMdlToMemoryRuns"))
        return whisky_nt_KsrMdlToMemoryRuns;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrPersistMemory"))
        return whisky_nt_KsrPersistMemory;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrPersistMetadata"))
        return whisky_nt_KsrPersistMetadata;
    if (whisky_pe_ascii_equal(symbol_name, symbol_length,
                              "KsrQueryMetadata"))
        return whisky_nt_KsrQueryMetadata;
    return NULL;
}

static void *whisky_pe_data_export_address(const u8 *name, size_t name_length);

static void *whisky_pe_find_data_export(const u8 *name, size_t name_length)
{
    return whisky_pe_data_export_address(name, name_length);
}

static bool whisky_pe_known_data_export(const u8 *name, size_t length)
{
    static const char *const data_exports[] = {
        "SeExports", "PsJobType", "IoFileObjectType", "IoDeviceObjectType",
        "KiBugCheckData",
        "HalDispatchTable", "HalPrivateDispatchTable", "KdDebuggerEnabled",
        "InitSafeBootMode", "KdHvComPortInUse", "KdComPortInUse"
    };
    unsigned int index;

    for (index = 0; index < ARRAY_SIZE(data_exports); ++index)
        if (whisky_pe_ascii_equal(name, length, data_exports[index]))
            return true;
    return false;
}

/* The replaced ntoskrnl exports SeExports as a pointer to this record.  The
 * layout below is the target's x64 layout recovered from SepVariableInitialization
 * and the partmgr references.  Keep the pointer indirection: PE data imports
 * receive the address of the exported variable, not the record itself. */
struct whisky_se_exports {
    u64 value[0x230 / sizeof(u64)];
};

static struct whisky_se_exports whisky_se_exports;
static struct whisky_se_exports *whisky_se_exports_pointer =
    &whisky_se_exports;
static struct whisky_nt_sid whisky_se_sids[35];

static bool whisky_nt_hal_provider_staged(const char *module_name)
{
    struct whisky_nt_image *image;
    bool found = false;

    mutex_lock(&whisky_nt_image_lock);
    list_for_each_entry(image, &whisky_nt_images, node) {
        if (image->export_provider &&
            !strcasecmp(image->module_name, module_name)) {
            found = true;
            break;
        }
    }
    mutex_unlock(&whisky_nt_image_lock);
    return found;
}

static struct acpi_table_header *whisky_nt_hal_reference_acpi_table(
    const char signature[5], const char *oem_id, const char *oem_table_id)
{
    struct whisky_nt_hal_acpi_table *entry;
    char oem_id_copy[6];
    char oem_table_id_copy[8];
    bool match_oem_id = oem_id != NULL;
    bool match_oem_table_id = oem_table_id != NULL;
    u32 instance;

    if ((match_oem_id && copy_from_kernel_nofault(
             oem_id_copy, oem_id, sizeof(oem_id_copy))) ||
        (match_oem_table_id && copy_from_kernel_nofault(
             oem_table_id_copy, oem_table_id, sizeof(oem_table_id_copy))))
        return NULL;

    mutex_lock(&whisky_nt_hal_acpi_table_lock);
    for (instance = 1; instance <= 256; ++instance) {
        struct acpi_table_header *table = NULL;
        acpi_status status = acpi_get_table((acpi_string)signature,
                                            instance, &table);

        if (ACPI_FAILURE(status))
            break;
        if (!table)
            continue;
        if ((match_oem_id && memcmp(table->oem_id, oem_id_copy, 6)) ||
            (match_oem_table_id &&
             memcmp(table->oem_table_id, oem_table_id_copy, 8))) {
            acpi_put_table(table);
            continue;
        }
        list_for_each_entry(entry, &whisky_nt_hal_acpi_tables, node) {
            if (entry->table == table) {
                acpi_put_table(table);
                mutex_unlock(&whisky_nt_hal_acpi_table_lock);
                return entry->table;
            }
        }
        entry = kzalloc(sizeof(*entry), GFP_KERNEL);
        if (!entry) {
            acpi_put_table(table);
            mutex_unlock(&whisky_nt_hal_acpi_table_lock);
            return NULL;
        }
        entry->table = table;
        entry->acpi_reference = true;
        list_add_tail(&entry->node, &whisky_nt_hal_acpi_tables);
        mutex_unlock(&whisky_nt_hal_acpi_table_lock);
        return table;
    }
    mutex_unlock(&whisky_nt_hal_acpi_table_lock);
    return NULL;
}

static bool whisky_nt_hal_rsdp_checksum_valid(const u8 *rsdp, size_t length)
{
    u8 checksum = 0;
    size_t index;

    for (index = 0; index < length; ++index)
        checksum += rsdp[index];
    return checksum == 0;
}

static bool whisky_nt_hal_scan_rsdp_range(phys_addr_t start, size_t length,
                                          acpi_physical_address *physical)
{
    phys_addr_t aligned_start = round_down(start, (phys_addr_t)PAGE_SIZE);
    size_t offset = start - aligned_start;
    size_t mapping_length = PAGE_ALIGN(offset + length);
    u8 *mapping = ioremap(aligned_start, mapping_length);
    size_t index;

    if (!mapping)
        return false;
    for (index = offset;
         index + ACPI_RSDP_CHECKSUM_LENGTH <= offset + length;
         index += 16) {
        u8 *candidate = mapping + index;
        u32 rsdp_length;

        if (memcmp(candidate, "RSD PTR ", 8) ||
            !whisky_nt_hal_rsdp_checksum_valid(
                candidate, ACPI_RSDP_CHECKSUM_LENGTH))
            continue;
        if (candidate[15] >= 2) {
            if (index + sizeof(struct acpi_table_rsdp) > offset + length)
                continue;
            rsdp_length = get_unaligned_le32(candidate + 20);
            if (rsdp_length < sizeof(struct acpi_table_rsdp) ||
                rsdp_length > 4096 || index + rsdp_length > offset + length ||
                !whisky_nt_hal_rsdp_checksum_valid(candidate, rsdp_length))
                continue;
        }
        *physical = aligned_start + index;
        iounmap(mapping);
        return true;
    }
    iounmap(mapping);
    return false;
}

static unsigned long whisky_nt_lookup_kernel_symbol(const char *name)
{
    struct kprobe probe = { .symbol_name = "kallsyms_lookup_name" };
    unsigned long (*lookup)(const char *);

    if (register_kprobe(&probe))
        return 0;
    lookup = (void *)probe.addr;
    unregister_kprobe(&probe);
    return lookup ? lookup(name) : 0;
}

static bool whisky_nt_hal_find_root_pointer(
    acpi_physical_address *physical_address)
{
    u16 ebda_segment = 0;
    phys_addr_t ebda;
    void *mapping = ioremap(0x40e, sizeof(ebda_segment));

    if (mapping) {
        ebda_segment = readw(mapping);
        iounmap(mapping);
    }
    ebda = (phys_addr_t)ebda_segment << 4;
    if (ebda >= 0x400 && ebda < 0xa0000 &&
        whisky_nt_hal_scan_rsdp_range(ebda, 1024, physical_address))
        return true;
    if (whisky_nt_hal_scan_rsdp_range(0xe0000, 0x20000, physical_address))
        return true;
    {
        unsigned long rsdp_symbol =
            whisky_nt_lookup_kernel_symbol("acpi_rsdp");
        acpi_physical_address rsdp = 0;
        int rsdp_status = rsdp_symbol ? copy_from_kernel_nofault(
            &rsdp, (void *)rsdp_symbol, sizeof(rsdp)) : -ENOENT;

        pr_info("whisky_ntmm: HAL root lookup acpi_rsdp symbol=%px status=%d value=%llx\n",
                (void *)rsdp_symbol, rsdp_status,
                (unsigned long long)rsdp);
        if (rsdp_symbol && !rsdp_status && rsdp) {
            *physical_address = rsdp;
            return true;
        }
    }
    {
        struct kprobe probe = { .symbol_name = "acpi_find_root_pointer" };
        acpi_status (*find_root_pointer)(acpi_physical_address *);
        int result = register_kprobe(&probe);

        if (result) {
            pr_info("whisky_ntmm: HAL root lookup acpi_find_root_pointer unavailable status=%d\n",
                    result);
            return false;
        }
        find_root_pointer = (void *)probe.addr;
        unregister_kprobe(&probe);
        if (find_root_pointer) {
            acpi_status status = find_root_pointer(physical_address);

            pr_info("whisky_ntmm: HAL root lookup ACPICA status=%x rsdp=%llx\n",
                    status, (unsigned long long)*physical_address);
            return status == AE_OK && *physical_address != 0;
        }
        return false;
    }
}

static struct acpi_table_header *whisky_nt_hal_map_root_table(
    u64 physical_address, const char expected_signature[4])
{
    struct whisky_nt_hal_acpi_table *entry;
    struct acpi_table_header *header;
    phys_addr_t aligned_physical;
    size_t table_offset;
    size_t mapping_length;
    void *mapping;

    mutex_lock(&whisky_nt_hal_acpi_table_lock);
    list_for_each_entry(entry, &whisky_nt_hal_acpi_tables, node) {
        if (!entry->acpi_reference && entry->table &&
            !memcmp(entry->table->signature, expected_signature, 4)) {
            mutex_unlock(&whisky_nt_hal_acpi_table_lock);
            return entry->table;
        }
    }
    mutex_unlock(&whisky_nt_hal_acpi_table_lock);

    aligned_physical = round_down((phys_addr_t)physical_address,
                                  (phys_addr_t)PAGE_SIZE);
    table_offset = physical_address - aligned_physical;
    mapping_length = PAGE_ALIGN(table_offset + sizeof(*header));
    mapping = memremap(aligned_physical, mapping_length, MEMREMAP_WB);
    if (!mapping)
        return NULL;
    header = (struct acpi_table_header *)((u8 *)mapping + table_offset);
    if (memcmp(header->signature, expected_signature, 4) ||
        header->length < sizeof(*header) || header->length > SZ_16M) {
        memunmap(mapping);
        return NULL;
    }
    if (PAGE_ALIGN(table_offset + header->length) > mapping_length) {
        size_t full_mapping_length =
            PAGE_ALIGN(table_offset + header->length);
        void *full_mapping = memremap(aligned_physical,
                                      full_mapping_length, MEMREMAP_WB);

        memunmap(mapping);
        if (!full_mapping)
            return NULL;
        mapping = full_mapping;
        mapping_length = full_mapping_length;
        header = (struct acpi_table_header *)((u8 *)mapping + table_offset);
    }
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        memunmap(mapping);
        return NULL;
    }
    entry->table = header;
    entry->mapping = mapping;
    entry->mapping_length = mapping_length;
    entry->mapping_ram = true;
    mutex_lock(&whisky_nt_hal_acpi_table_lock);
    list_add_tail(&entry->node, &whisky_nt_hal_acpi_tables);
    mutex_unlock(&whisky_nt_hal_acpi_table_lock);
    return header;
}

static bool whisky_nt_hal_acpi_checksum_valid(const void *data, size_t length)
{
    const u8 *bytes = data;
    u8 checksum = 0;
    size_t index;

    for (index = 0; index < length; ++index)
        checksum += bytes[index];
    return checksum == 0;
}

static struct acpi_table_header *whisky_nt_hal_root_table(
    const char signature[4])
{
    acpi_physical_address rsdp_physical = 0;
    struct acpi_table_rsdp *rsdp;
    phys_addr_t aligned_physical;
    size_t table_offset;
    size_t mapping_length;
    void *mapping;
    u64 root_physical;
    struct acpi_table_header *table;

    if (!whisky_nt_hal_find_root_pointer(&rsdp_physical) || !rsdp_physical) {
        pr_info("whisky_ntmm: HAL root table %4.4s no RSDP found\n",
                signature);
        return NULL;
    }
    aligned_physical = round_down((phys_addr_t)rsdp_physical,
                                  (phys_addr_t)PAGE_SIZE);
    table_offset = rsdp_physical - aligned_physical;
    mapping_length = PAGE_ALIGN(table_offset + sizeof(*rsdp));
    mapping = ioremap(aligned_physical, mapping_length);
    if (!mapping) {
        pr_info("whisky_ntmm: HAL root table %4.4s RSDP map failed at %llx\n",
                signature, (unsigned long long)rsdp_physical);
        return NULL;
    }
    rsdp = (struct acpi_table_rsdp *)((u8 *)mapping + table_offset);
    if (memcmp(rsdp->signature, "RSD PTR ", 8)) {
        iounmap(mapping);
        return NULL;
    }
    if (!whisky_nt_hal_rsdp_checksum_valid((u8 *)rsdp,
                                          ACPI_RSDP_CHECKSUM_LENGTH) ||
        (rsdp->revision >= 2 &&
         (!rsdp->length || rsdp->length > sizeof(*rsdp) ||
          !whisky_nt_hal_rsdp_checksum_valid((u8 *)rsdp, rsdp->length)))) {
        iounmap(mapping);
        return NULL;
    }
    if (!memcmp(signature, "XSDT", 4) && rsdp->revision >= 2 &&
        rsdp->xsdt_physical_address)
        root_physical = rsdp->xsdt_physical_address;
    else if (!memcmp(signature, "RSDT", 4))
        root_physical = rsdp->rsdt_physical_address;
    else {
        iounmap(mapping);
        return NULL;
    }
    iounmap(mapping);
    if (!root_physical)
        return NULL;
    table = whisky_nt_hal_map_root_table(root_physical, signature);
    if (!table) {
        pr_info("whisky_ntmm: HAL root table %4.4s root map failed phys=%llx\n",
                signature, (unsigned long long)root_physical);
        return NULL;
    }
    if (!whisky_nt_hal_acpi_checksum_valid(table, table->length)) {
        pr_info("whisky_ntmm: HAL root table %4.4s checksum failed phys=%llx length=%u\n",
                signature, (unsigned long long)root_physical, table->length);
        return NULL;
    }
    pr_info("whisky_ntmm: HAL root table %4.4s phys=%llx entries=%u\n",
            signature, (unsigned long long)root_physical,
            (u32)((table->length - sizeof(*table)) /
                 (memcmp(signature, "XSDT", 4) ? 4 : 8)));
    return table;
}

static void *WHISKY_NT_MS_ABI whisky_nt_HalGetAcpiTable(
    u32 signature, const char *oem_id, const char *oem_table_id)
{
    char signature_string[5];

    signature_string[0] = signature & 0xff;
    signature_string[1] = (signature >> 8) & 0xff;
    signature_string[2] = (signature >> 16) & 0xff;
    signature_string[3] = (signature >> 24) & 0xff;
    signature_string[4] = '\0';
    pr_info("whisky_ntmm: HalGetAcpiTable %4.4s oem=%px table=%px\n",
            signature_string, oem_id, oem_table_id);
    if (!memcmp(signature_string, "RSDT", 4) ||
        !memcmp(signature_string, "XSDT", 4))
        return whisky_nt_hal_root_table(signature_string);
    return whisky_nt_hal_reference_acpi_table(signature_string,
                                               oem_id, oem_table_id);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_HalQuerySystemInformation(
    u32 information_class, u32 buffer_size, void *buffer,
    u32 *returned_length)
{
    struct whisky_nt_hal_acpi_record {
        u32 type;
        u32 size;
        u32 name_length;
        u16 name[6];
    } __packed;
    u8 signatures[256][4];
    u32 table_count = 0;
    u32 required_length;
    u32 index;
    u8 *result;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    if (information_class != 0x21)
        return WHISKY_NT_STATUS_NOT_SUPPORTED;

    for (index = 0; index < ARRAY_SIZE(signatures); ++index) {
        struct acpi_table_header *table = NULL;
        acpi_status acpi_result = acpi_get_table_by_index(index, &table);

        if (ACPI_FAILURE(acpi_result))
            break;
        if (table && table->length >= sizeof(*table) &&
            memcmp(table->signature, "FACS", 4)) {
            memcpy(signatures[table_count++], table->signature, 4);
        }
        if (table)
            acpi_put_table(table);
    }

    required_length = sizeof(u32) + table_count *
        sizeof(struct whisky_nt_hal_acpi_record);
    if (returned_length && whisky_copy_to_kernel_nofault(
            returned_length, &required_length, sizeof(required_length)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (buffer_size < required_length)
        return WHISKY_NT_STATUS_BUFFER_OVERFLOW;
    if (!buffer)
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;

    result = kzalloc(required_length, GFP_KERNEL);
    if (!result)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    *(u32 *)result = table_count;
    for (index = 0; index < table_count; ++index) {
        struct whisky_nt_hal_acpi_record *record =
            (struct whisky_nt_hal_acpi_record *)(result + sizeof(u32)) + index;
        unsigned int character;

        record->type = 1;
        record->size = sizeof(*record);
        record->name_length = 8;
        for (character = 0; character < 4; ++character)
            record->name[character] = signatures[index][character];
    }
    if (whisky_copy_to_kernel_nofault(buffer, result, required_length))
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    kfree(result);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: HalQuerySystemInformation class=%u size=%u required=%u status=%08x\n",
                information_class, buffer_size, required_length, status);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_HalInitPnpDriver(
    const struct whisky_nt_hal_acpi_interface *interface,
    struct whisky_nt_hal_acpi_dispatch **dispatch_out)
{
    struct whisky_nt_hal_acpi_client *client;
    struct whisky_nt_hal_acpi_interface captured;
    struct whisky_nt_image *owner;
    struct whisky_nt_hal_acpi_dispatch *dispatch =
        &whisky_nt_hal_acpi_dispatch;
    unsigned int index;

    if (!interface || !dispatch_out || !whisky_nt_hal_boot_initialized ||
        copy_from_kernel_nofault(&captured, interface, sizeof(captured)))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (captured.signature != 0x41435049 || captured.version != 2)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    owner = whisky_find_image_containing_get(
        (unsigned long)__builtin_return_address(0));
    pr_emerg("whisky_ntmm: HAL ACPI client callsite=%px owner=%s callbacks=%px,%px,%px,%px\n",
             __builtin_return_address(0),
             owner ? owner->module_name : "<none>",
             captured.callbacks[0], captured.callbacks[1],
             captured.callbacks[2], captured.callbacks[3]);
    if (!owner)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    client = kzalloc(sizeof(*client), GFP_KERNEL);
    if (!client) {
        whisky_image_put(owner);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    client->owner_image = owner;
    client->interface = captured;
    for (index = 0; index < ARRAY_SIZE(captured.callbacks); ++index) {
        if (captured.callbacks[index])
            whisky_image_claim_callback(captured.callbacks[index],
                                        &client->callback_images[index]);
        pr_emerg("whisky_ntmm: HAL ACPI callback index=%u target=%px owner=%px users=%d\n",
                 index, captured.callbacks[index], client->callback_images[index],
                 client->callback_images[index] ?
                     atomic_read(&client->callback_images[index]->callback_users) : 0);
    }
    if (whisky_copy_to_kernel_nofault(dispatch_out, &dispatch,
                                      sizeof(dispatch))) {
        for (index = 0; index < ARRAY_SIZE(client->callback_images); ++index)
            whisky_image_release_callback(client->callback_images[index]);
        whisky_image_put(owner);
        kfree(client);
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
    mutex_lock(&whisky_nt_hal_lock);
    list_add_tail(&client->node, &whisky_nt_hal_acpi_clients);
    mutex_unlock(&whisky_nt_hal_lock);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_hal_run_boot_phase(u32 phase)
{
    struct acpi_table_header *fadt;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    if (phase != 7)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    mutex_lock(&whisky_nt_hal_lock);
    if (whisky_nt_hal_boot_initialized) {
        mutex_unlock(&whisky_nt_hal_lock);
        return WHISKY_NT_STATUS_SUCCESS;
    }
    if (!whisky_nt_hal_provider_staged("ntoskrnl.exe") ||
        !whisky_nt_hal_provider_staged("hal.dll")) {
        mutex_unlock(&whisky_nt_hal_lock);
        return WHISKY_NT_STATUS_INVALID_DEVICE_STATE;
    }
    fadt = whisky_nt_hal_reference_acpi_table("FACP", NULL, NULL);
    if (!fadt) {
        mutex_unlock(&whisky_nt_hal_lock);
        return WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }

    whisky_nt_hal_acpi_dispatch.routines[0] =
        whisky_nt_HalQuerySystemInformation;
    whisky_nt_hal_acpi_dispatch.routines[10] = whisky_nt_HalGetAcpiTable;
    WRITE_ONCE(whisky_nt_hal_dispatch.routines[0],
               whisky_nt_HalQuerySystemInformation);
    WRITE_ONCE(whisky_nt_hal_dispatch.routines[
                   WHISKY_NT_HAL_INIT_PNP_SLOT],
               whisky_nt_HalInitPnpDriver);
    WRITE_ONCE(whisky_nt_hal_boot_initialized, true);
    mutex_unlock(&whisky_nt_hal_lock);
    return status;
}

static void whisky_nt_hal_cleanup_image(struct whisky_nt_image *image)
{
    struct whisky_nt_hal_acpi_client *client, *next;
    LIST_HEAD(retired);

    pr_emerg("whisky_ntmm: HAL ACPI cleanup image=%s ptr=%px\n",
             image ? image->module_name : "<all>", image);

    mutex_lock(&whisky_nt_hal_lock);
    list_for_each_entry_safe(client, next, &whisky_nt_hal_acpi_clients, node) {
        if (client->owner_image != image)
            continue;
        pr_emerg("whisky_ntmm: HAL ACPI retire client owner=%px\n",
                 client->owner_image);
        list_move_tail(&client->node, &retired);
    }
    mutex_unlock(&whisky_nt_hal_lock);
    list_for_each_entry_safe(client, next, &retired, node) {
        unsigned int index;

        list_del_init(&client->node);
        for (index = 0; index < ARRAY_SIZE(client->callback_images); ++index) {
            if (client->callback_images[index])
                pr_emerg("whisky_ntmm: HAL ACPI release callback index=%u owner=%px users=%d\n",
                         index, client->callback_images[index],
                         atomic_read(&client->callback_images[index]->callback_users));
            whisky_image_release_callback(client->callback_images[index]);
        }
        whisky_image_put(client->owner_image);
        kfree(client);
    }
}

static void whisky_nt_hal_cleanup(void)
{
    struct whisky_nt_hal_acpi_client *client, *client_next;
    struct whisky_nt_hal_acpi_table *table, *table_next;
    LIST_HEAD(retired_clients);
    LIST_HEAD(retired_tables);

    mutex_lock(&whisky_nt_hal_lock);
    list_splice_init(&whisky_nt_hal_acpi_clients, &retired_clients);
    whisky_nt_hal_boot_initialized = false;
    WRITE_ONCE(whisky_nt_hal_dispatch.routines[0], NULL);
    WRITE_ONCE(whisky_nt_hal_dispatch.routines[
                   WHISKY_NT_HAL_INIT_PNP_SLOT], NULL);
    mutex_unlock(&whisky_nt_hal_lock);
    list_for_each_entry_safe(client, client_next, &retired_clients, node) {
        unsigned int index;

        list_del_init(&client->node);
        for (index = 0; index < ARRAY_SIZE(client->callback_images); ++index)
            whisky_image_release_callback(client->callback_images[index]);
        whisky_image_put(client->owner_image);
        kfree(client);
    }
    mutex_lock(&whisky_nt_hal_acpi_table_lock);
    list_splice_init(&whisky_nt_hal_acpi_tables, &retired_tables);
    mutex_unlock(&whisky_nt_hal_acpi_table_lock);
    list_for_each_entry_safe(table, table_next, &retired_tables, node) {
        list_del_init(&table->node);
        if (table->acpi_reference)
            acpi_put_table(table->table);
        else if (table->mapping) {
            if (table->mapping_ram)
                memunmap(table->mapping);
            else
                iounmap(table->mapping);
        }
        kfree(table);
    }
}

static void *whisky_pe_data_export_address(const u8 *name, size_t name_length)
{
    if (whisky_pe_ascii_equal(name, name_length, "SeExports"))
        return &whisky_se_exports_pointer;
    if (whisky_pe_ascii_equal(name, name_length, "IoFileObjectType"))
        return &whisky_io_file_object_type;
    if (whisky_pe_ascii_equal(name, name_length, "IoDeviceObjectType"))
        return &whisky_io_device_object_type;
    if (whisky_pe_ascii_equal(name, name_length, "KiBugCheckData"))
        return whisky_ki_bugcheck_data;
    if (whisky_pe_ascii_equal(name, name_length, "HalDispatchTable"))
        return &whisky_nt_hal_dispatch;
    if (whisky_pe_ascii_equal(name, name_length, "HalPrivateDispatchTable"))
        return whisky_nt_hal_private_dispatch;
    if (whisky_pe_ascii_equal(name, name_length, "KdDebuggerEnabled"))
        return &whisky_kd_debugger_enabled;
    if (whisky_pe_ascii_equal(name, name_length, "InitSafeBootMode"))
        return &whisky_init_safe_boot_mode;
    if (whisky_pe_ascii_equal(name, name_length, "KdHvComPortInUse"))
        return &whisky_kd_hv_com_port_in_use;
    if (whisky_pe_ascii_equal(name, name_length, "KdComPortInUse"))
        return &whisky_kd_com_port_in_use;
    return NULL;
}

struct whisky_etw_provider {
    struct list_head node;
    refcount_t refs;
    u64 handle;
    u8 provider_id[16];
    whisky_etw_enable_callback callback;
    struct whisky_nt_image *callback_image;
    void *callback_context;
    void *traits;
    u32 traits_length;
    u16 registration_flags;
};

#define WHISKY_NT_ETW_REGISTRATION_FLAG_CLASS_3 0x0200U

static LIST_HEAD(whisky_etw_providers);
static DEFINE_MUTEX(whisky_etw_lock);
static atomic64_t whisky_etw_handle = ATOMIC64_INIT(1);

struct whisky_wmi_registration {
    struct list_head node;
    struct whisky_nt_object *device_object;
    struct whisky_nt_object *attached_device;
    void *device_body;
    u32 registration_flags;
    u64 notification_generation;
    bool stopping;
};

static LIST_HEAD(whisky_wmi_registrations);
static DEFINE_MUTEX(whisky_wmi_lock);
static bool whisky_wmi_registration_ready;
static u8 whisky_wmi_stack_size;

struct whisky_nt_slist_header {
    u64 sequence_and_depth;
    u64 next_entry;
} __aligned(16);

struct whisky_nt_lookaside_layout {
    struct whisky_nt_slist_header list_head;
    u16 depth;
    u16 maximum_depth;
    u32 counters[4];
    u32 flags;
    u32 tag;
    u32 size;
    void *allocate;
    void *free;
    struct list_head global_entry;
    u32 last_total_allocates;
    u32 last_allocate_misses;
    u64 reserved;
};

static_assert(offsetof(struct whisky_nt_lookaside_layout, flags) == 0x24);
static_assert(offsetof(struct whisky_nt_lookaside_layout, tag) == 0x28);
static_assert(offsetof(struct whisky_nt_lookaside_layout, size) == 0x2c);
static_assert(offsetof(struct whisky_nt_lookaside_layout, allocate) == 0x30);
static_assert(offsetof(struct whisky_nt_lookaside_layout, free) == 0x38);
static_assert(offsetof(struct whisky_nt_lookaside_layout, global_entry) == 0x40);
static_assert(sizeof(struct whisky_nt_lookaside_layout) == 0x60);

static LIST_HEAD(whisky_nt_npaged_lookaside_lists);
static DEFINE_SPINLOCK(whisky_nt_npaged_lookaside_lock);
static DEFINE_SPINLOCK(whisky_nt_slist_lock);

struct whisky_nt_timer2_state {
    struct list_head node;
    spinlock_t lock;
    struct hrtimer host_timer;
    struct work_struct callback_work;
    void *timer_object;
    void *routine;
    void *context;
    struct whisky_nt_image *owner_image;
    struct whisky_nt_image *callback_image;
    u64 period_100ns;
    u64 range_100ns;
    u64 due_time_100ns;
    u32 flags;
    bool image_execution_user;
    bool armed;
    bool stopping;
};

static LIST_HEAD(whisky_nt_timer2_states);
static DEFINE_MUTEX(whisky_nt_timer2_lock);
static void whisky_nt_timer2_run_callback(struct whisky_nt_timer2_state *state);

static u64 whisky_nt_timer2_ns_from_100ns(u64 value)
{
    return value > U64_MAX / 100 ? U64_MAX : value * 100;
}

static void whisky_nt_timer2_start_relative_locked(
    struct whisky_nt_timer2_state *state, u64 delay_100ns)
{
    u64 delay_ns = whisky_nt_timer2_ns_from_100ns(delay_100ns);
    u64 range_ns = whisky_nt_timer2_ns_from_100ns(state->range_100ns);

    hrtimer_start_range_ns(&state->host_timer,
                           ns_to_ktime(max_t(u64, delay_ns, 1)),
                           range_ns, HRTIMER_MODE_REL_PINNED);
}

static u64 whisky_nt_timer2_due_delay_100ns(s64 due_time)
{
    const u64 nt_to_unix_epoch_100ns = 116444736000000000ULL;
    u64 current_time_100ns;

    if (due_time <= 0)
        return 0ULL - (u64)due_time;
    if ((u64)due_time <= nt_to_unix_epoch_100ns)
        return 0;

    current_time_100ns = ktime_get_real_ns() / 100;
    if ((u64)due_time - nt_to_unix_epoch_100ns <= current_time_100ns)
        return 0;
    return (u64)due_time - nt_to_unix_epoch_100ns - current_time_100ns;
}

static void whisky_wmi_registration_put(
    struct whisky_wmi_registration *registration)
{
    if (!registration)
        return;
    whisky_object_put(registration->attached_device);
    whisky_object_put(registration->device_object);
    kfree(registration);
}

static void whisky_etw_provider_put(struct whisky_etw_provider *provider)
{
    if (!provider || !refcount_dec_and_test(&provider->refs))
        return;
    whisky_image_release_callback(provider->callback_image);
    kfree(provider->traits);
    kfree(provider);
}

static void whisky_etw_cleanup_image(struct whisky_nt_image *image)
{
    struct whisky_etw_provider *provider, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_etw_lock);
    list_for_each_entry_safe(provider, next, &whisky_etw_providers, node) {
        if (provider->callback_image != image)
            continue;
        list_move_tail(&provider->node, &retired);
    }
    mutex_unlock(&whisky_etw_lock);
    list_for_each_entry_safe(provider, next, &retired, node) {
        list_del_init(&provider->node);
        whisky_etw_provider_put(provider);
    }
}

static u32 whisky_nt_EtwRegister_impl(
    const void *provider_id, whisky_etw_enable_callback callback,
    void *callback_context, u64 *registration_handle)
{
    struct whisky_etw_provider *provider;

    if (!provider_id || !registration_handle)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    provider = kzalloc(sizeof(*provider), GFP_KERNEL);
    if (!provider)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    refcount_set(&provider->refs, 1);
    memcpy(provider->provider_id, provider_id, sizeof(provider->provider_id));
    provider->callback = callback;
    if (!whisky_image_claim_callback(callback, &provider->callback_image)) {
        kfree(provider);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    provider->callback_context = callback_context;
    provider->handle = atomic64_inc_return(&whisky_etw_handle);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: EtwRegister provider=%px callback=%px context=%px handle=%llu\n",
                provider_id, callback, callback_context,
                (unsigned long long)provider->handle);
    mutex_lock(&whisky_etw_lock);
    list_add_tail(&provider->node, &whisky_etw_providers);
    *registration_handle = provider->handle;
    mutex_unlock(&whisky_etw_lock);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_EtwRegister(
    const void *provider_id, whisky_etw_enable_callback callback,
    void *callback_context, u64 *registration_handle)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_EtwRegister_impl(provider_id, callback,
                                         callback_context, registration_handle);
    whisky_nt_xstate_resume();
    return status;
}

static void whisky_etw_cleanup(void)
{
    struct whisky_etw_provider *provider, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_etw_lock);
    list_splice_init(&whisky_etw_providers, &retired);
    mutex_unlock(&whisky_etw_lock);
    list_for_each_entry_safe(provider, next, &retired, node) {
        list_del(&provider->node);
        whisky_etw_provider_put(provider);
    }
}

static atomic64_t whisky_feature_configuration_change_stamp = ATOMIC64_INIT(0);

static u64 WHISKY_NT_MS_ABI
whisky_nt_RtlQueryFeatureConfigurationChangeStamp(void)
{
    return atomic64_read(&whisky_feature_configuration_change_stamp);
}

enum whisky_rtl_generic_compare {
    WHISKY_RTL_GENERIC_LESS = 0,
    WHISKY_RTL_GENERIC_GREATER = 1,
    WHISKY_RTL_GENERIC_EQUAL = 2,
};
struct whisky_avl_node {
    struct whisky_avl_node *parent;
    struct whisky_avl_node *left;
    struct whisky_avl_node *right;
    s8 balance;
    u8 reserved[7];
};

static struct whisky_avl_node *whisky_avl_root(void *table)
{
    return READ_ONCE(*(struct whisky_avl_node **)((u8 *)table + 0x10));
}

static void whisky_avl_set_root(void *table, struct whisky_avl_node *root)
{
    WRITE_ONCE(*(struct whisky_avl_node **)((u8 *)table + 0x10), root);
    if (root) {
        root->parent = (struct whisky_avl_node *)table;
        WRITE_ONCE(*(s8 *)((u8 *)table + 0x18), -1);
    } else {
        WRITE_ONCE(*(s8 *)((u8 *)table + 0x18), 0);
    }
}

static int whisky_avl_compare(void *table, const void *buffer,
                              const struct whisky_avl_node *node)
{
    whisky_rtl_compare compare =
        READ_ONCE(*(whisky_rtl_compare *)((u8 *)table + 0x48));

    return whisky_call_nt_avl_compare(
        (void *)compare, table, buffer, (const u8 *)node + sizeof(*node));
}

static unsigned int whisky_avl_height(const struct whisky_avl_node *node)
{
    unsigned int left;
    unsigned int right;

    if (!node)
        return 0;
    left = whisky_avl_height(node->left);
    right = whisky_avl_height(node->right);
    return 1 + max(left, right);
}

static void whisky_avl_update_balance(struct whisky_avl_node *node)
{
    if (node)
        node->balance = (s8)whisky_avl_height(node->right) -
                        (s8)whisky_avl_height(node->left);
}

static struct whisky_avl_node *whisky_avl_rotate_left(
    struct whisky_avl_node *node)
{
    struct whisky_avl_node *right = node->right;

    node->right = right->left;
    if (right->left)
        right->left->parent = node;
    right->parent = node->parent;
    right->left = node;
    node->parent = right;
    whisky_avl_update_balance(node);
    whisky_avl_update_balance(right);
    return right;
}

static struct whisky_avl_node *whisky_avl_rotate_right(
    struct whisky_avl_node *node)
{
    struct whisky_avl_node *left = node->left;

    node->left = left->right;
    if (left->right)
        left->right->parent = node;
    left->parent = node->parent;
    left->right = node;
    node->parent = left;
    whisky_avl_update_balance(node);
    whisky_avl_update_balance(left);
    return left;
}

static struct whisky_avl_node *whisky_avl_rebalance(
    struct whisky_avl_node *node)
{
    whisky_avl_update_balance(node);
    if (node->balance < -1) {
        whisky_avl_update_balance(node->left);
        if (node->left && node->left->balance > 0)
            node->left = whisky_avl_rotate_left(node->left);
        return whisky_avl_rotate_right(node);
    }
    if (node->balance > 1) {
        whisky_avl_update_balance(node->right);
        if (node->right && node->right->balance < 0)
            node->right = whisky_avl_rotate_right(node->right);
        return whisky_avl_rotate_left(node);
    }
    return node;
}

static struct whisky_avl_node *whisky_avl_insert_node(
    void *table, struct whisky_avl_node *root,
    struct whisky_avl_node *node, const void *buffer, bool *duplicate)
{
    int order;

    if (!root) {
        *duplicate = false;
        return node;
    }
    order = whisky_avl_compare(table, buffer, root);
    if (order == WHISKY_RTL_GENERIC_EQUAL) {
        *duplicate = true;
        return root;
    }
    if (order == WHISKY_RTL_GENERIC_LESS) {
        root->left = whisky_avl_insert_node(table, root->left, node,
                                            buffer, duplicate);
        if (!*duplicate)
            root->left->parent = root;
    } else {
        root->right = whisky_avl_insert_node(table, root->right, node,
                                             buffer, duplicate);
        if (!*duplicate)
            root->right->parent = root;
    }
    return *duplicate ? root : whisky_avl_rebalance(root);
}

static struct whisky_avl_node *whisky_avl_find(
    void *table, const void *buffer)
{
    struct whisky_avl_node *node = whisky_avl_root(table);

    while (node) {
        int order = whisky_avl_compare(table, buffer, node);
        if (order == WHISKY_RTL_GENERIC_EQUAL)
            return node;
        node = order == WHISKY_RTL_GENERIC_LESS ? node->left : node->right;
    }
    return NULL;
}

static struct whisky_avl_node *whisky_avl_detach_min(
    struct whisky_avl_node *root, struct whisky_avl_node **minimum)
{
    struct whisky_avl_node *replacement;

    if (!root->left) {
        *minimum = root;
        replacement = root->right;
        if (replacement)
            replacement->parent = root->parent;
        return replacement;
    }
    root->left = whisky_avl_detach_min(root->left, minimum);
    if (root->left)
        root->left->parent = root;
    return whisky_avl_rebalance(root);
}

static struct whisky_avl_node *whisky_avl_delete_node(
    void *table, struct whisky_avl_node *root,
    const void *buffer, struct whisky_avl_node **deleted)
{
    struct whisky_avl_node *successor;
    struct whisky_avl_node *new_right;
    int order;

    if (!root)
        return NULL;
    order = whisky_avl_compare(table, buffer, root);
    if (order == WHISKY_RTL_GENERIC_LESS) {
        root->left = whisky_avl_delete_node(table, root->left, buffer,
                                            deleted);
        if (root->left)
            root->left->parent = root;
        return *deleted ? whisky_avl_rebalance(root) : root;
    }
    if (order != WHISKY_RTL_GENERIC_EQUAL) {
        root->right = whisky_avl_delete_node(table, root->right, buffer,
                                             deleted);
        if (root->right)
            root->right->parent = root;
        return *deleted ? whisky_avl_rebalance(root) : root;
    }
    *deleted = root;
    if (!root->left || !root->right) {
        struct whisky_avl_node *replacement = root->left ? root->left :
                                                           root->right;

        if (replacement)
            replacement->parent = root->parent;
        return replacement;
    }
    new_right = whisky_avl_detach_min(root->right, &successor);
    successor->left = root->left;
    successor->left->parent = successor;
    successor->right = new_right;
    if (successor->right)
        successor->right->parent = successor;
    successor->parent = root->parent;
    return whisky_avl_rebalance(successor);
}

static void WHISKY_NT_MS_ABI whisky_nt_RtlInitializeGenericTableAvl(
    void *table, whisky_rtl_compare compare, whisky_rtl_allocate allocate,
    whisky_rtl_free free, void *context)
{
    if (!table)
        return;
    memset(table, 0, 0x68);
    *(void **)table = table;
    WRITE_ONCE(*(whisky_rtl_allocate *)((u8 *)table + 0x50), allocate);
    WRITE_ONCE(*(whisky_rtl_free *)((u8 *)table + 0x58), free);
    WRITE_ONCE(*(void **)((u8 *)table + 0x60), context);
    WRITE_ONCE(*(whisky_rtl_compare *)((u8 *)table + 0x48), compare);
}

static void *WHISKY_NT_MS_ABI whisky_nt_RtlInsertElementGenericTableAvl(
    void *table, const void *buffer, size_t buffer_size, u8 *new_element)
{
    struct whisky_avl_node *node;
    struct whisky_avl_node *existing;
    void *copy;
    whisky_rtl_allocate allocate;
    whisky_rtl_free free_routine;
    bool duplicate;

    if (!table || !buffer)
        return NULL;
    if (buffer_size > SIZE_MAX - sizeof(*node))
        return NULL;
    existing = whisky_avl_find(table, buffer);
    if (existing) {
        if (new_element)
            *new_element = 0;
        return (u8 *)existing + 0x20;
    }
    allocate = READ_ONCE(*(whisky_rtl_allocate *)((u8 *)table + 0x50));
    free_routine = READ_ONCE(*(whisky_rtl_free *)((u8 *)table + 0x58));
    if (!allocate || !free_routine ||
        !READ_ONCE(*(whisky_rtl_compare *)((u8 *)table + 0x48))) {
        if (new_element)
            *new_element = 0;
        return NULL;
    }
    copy = whisky_call_nt_avl_allocate((void *)allocate, table,
                                       buffer_size + sizeof(*node));
    if (!copy) {
        if (new_element)
            *new_element = 0;
        return NULL;
    }
    node = copy;
    memset(copy, 0, sizeof(*node));
    memcpy((u8 *)copy + 0x20, buffer, buffer_size);
    existing = whisky_avl_find(table, buffer);
    if (existing) {
        if (free_routine)
            whisky_call_nt_avl_free((void *)free_routine, table, copy);
        if (new_element)
            *new_element = 0;
        return (u8 *)existing + 0x20;
    }
    duplicate = false;
    whisky_avl_set_root(table,
                        whisky_avl_insert_node(table, whisky_avl_root(table),
                                               node, buffer, &duplicate));
    (*(u32 *)((u8 *)table + 0x2c))++;
    WRITE_ONCE(*(u32 *)((u8 *)table + 0x30),
               whisky_avl_height(whisky_avl_root(table)));
    if (new_element)
        *new_element = 1;
    return (u8 *)copy + 0x20;
}

static void *WHISKY_NT_MS_ABI whisky_nt_RtlLookupElementGenericTableAvl(
    void *table, const void *buffer)
{
    struct whisky_avl_node *node;

    if (!table || !buffer)
        return NULL;
    node = whisky_avl_find(table, buffer);
    return node ? (u8 *)node + 0x20 : NULL;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_RtlDeleteElementGenericTableAvl(
    void *table, const void *buffer)
{
    struct whisky_avl_node *node;
    struct whisky_avl_node *restart_key;
    whisky_rtl_free free_routine;

    if (!table || !buffer)
        return 0;
    node = whisky_avl_find(table, buffer);
    if (!node)
        return 0;
    free_routine = READ_ONCE(*(whisky_rtl_free *)((u8 *)table + 0x58));
    if (!free_routine)
        return 0;
    restart_key = READ_ONCE(*(struct whisky_avl_node **)((u8 *)table + 0x38));
    if (restart_key == node) {
        struct whisky_avl_node *predecessor;
        struct whisky_avl_node *cursor;

        if (node->left) {
            predecessor = node->left;
            while (predecessor->right)
                predecessor = predecessor->right;
        } else {
            struct whisky_avl_node *parent = node->parent;

            cursor = node;
            predecessor = NULL;
            while (parent && (void *)parent != table) {
                if (cursor == parent->right) {
                    predecessor = parent;
                    break;
                }
                cursor = parent;
                parent = parent->parent;
            }
        }
        WRITE_ONCE(*(struct whisky_avl_node **)((u8 *)table + 0x38),
                   predecessor);
    }
    {
        struct whisky_avl_node *deleted = NULL;

        whisky_avl_set_root(table, whisky_avl_delete_node(
            table, whisky_avl_root(table), buffer, &deleted));
        if (deleted != node) {
            return 0;
        }
    }
    (*(u32 *)((u8 *)table + 0x2c))--;
    (*(u32 *)((u8 *)table + 0x40))++;
    WRITE_ONCE(*(u32 *)((u8 *)table + 0x30),
               whisky_avl_height(whisky_avl_root(table)));
    WRITE_ONCE(*(u32 *)((u8 *)table + 0x28), 0);
    WRITE_ONCE(*(void **)((u8 *)table + 0x20), NULL);
    if (free_routine)
        whisky_call_nt_avl_free((void *)free_routine, table, node);
    return 1;
}

static struct whisky_avl_node *whisky_avl_successor(void *table,
                                                    struct whisky_avl_node *node)
{
    struct whisky_avl_node *parent;

    if (node->right) {
        node = node->right;
        while (node->left)
            node = node->left;
        return node;
    }
    parent = node->parent;
    while (parent && (void *)parent != table && node == parent->right) {
        node = parent;
        parent = parent->parent;
    }
    return (parent && (void *)parent != table) ? parent : NULL;
}

static void *WHISKY_NT_MS_ABI
whisky_nt_RtlEnumerateGenericTableWithoutSplayingAvl(void *table,
                                                      void **restart_key)
{
    struct whisky_avl_node *node;

    if (!table || !restart_key || !*(u32 *)((u8 *)table + 0x2c))
        return NULL;
    node = *restart_key;
    if (!node) {
        node = whisky_avl_root(table);
        if (!node)
            return NULL;
        while (node->left)
            node = node->left;
    } else {
        node = whisky_avl_successor(table, node);
        if (!node)
            return NULL;
    }
    *restart_key = node;
    return (u8 *)node + sizeof(*node);
}

static void *WHISKY_NT_MS_ABI
whisky_nt_RtlEnumerateGenericTableAvl(void *table, u8 restart)
{
    if (!table)
        return NULL;
    if (restart)
        WRITE_ONCE(*(void **)((u8 *)table + 0x38), NULL);
    return whisky_nt_RtlEnumerateGenericTableWithoutSplayingAvl(
        table, (void **)((u8 *)table + 0x38));
}

static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeMutex(void *mutex,
                                                          u32 level)
{
    struct list_head *wait_list;

    if (!mutex)
        whisky_nt_bugcheck(0x139, 0);
    memset(mutex, 0, 0x38);
    ((u8 *)mutex)[0] = 2;
    WRITE_ONCE(*(s32 *)((u8 *)mutex + 4), 1);
    wait_list = (struct list_head *)((u8 *)mutex + 8);
    INIT_LIST_HEAD(wait_list);
    ((u8 *)mutex)[0x30] &= 0xfe;
    ((u8 *)mutex)[0x31] = 1;
    INIT_LIST_HEAD((struct list_head *)((u8 *)mutex + 0x18));
    WRITE_ONCE(*(struct task_struct **)((u8 *)mutex + 0x28), NULL);
    (void)level;
}

static u32 whisky_nt_EtwUnregister_impl(u64 registration_handle)
{
    struct whisky_etw_provider *provider;

    if (!registration_handle)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    mutex_lock(&whisky_etw_lock);
    list_for_each_entry(provider, &whisky_etw_providers, node) {
        if (provider->handle != registration_handle)
            continue;
        list_del(&provider->node);
        mutex_unlock(&whisky_etw_lock);
        whisky_etw_provider_put(provider);
        return WHISKY_NT_STATUS_SUCCESS;
    }
    mutex_unlock(&whisky_etw_lock);
    return WHISKY_NT_STATUS_INVALID_PARAMETER;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_EtwUnregister(u64 registration_handle)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_EtwUnregister_impl(registration_handle);
    whisky_nt_xstate_resume();
    return status;
}

static bool whisky_etw_traits_valid(const u8 *traits, u32 length)
{
    u32 offset;

    if (length < 3 || get_unaligned_le16(traits) != length)
        return false;
    for (offset = 2; offset < length && traits[offset]; ++offset)
        ;
    if (offset == length)
        return false;
    offset++;
    while (offset < length) {
        u16 trait_length;

        if (length - offset < sizeof(u16))
            return false;
        trait_length = get_unaligned_le16(traits + offset);
        if (trait_length < sizeof(u16) || trait_length > length - offset)
            return false;
        offset += trait_length;
    }
    return offset == length;
}

static u32 whisky_nt_EtwSetInformation_impl(
    u64 registration_handle, u32 information_class, const void *information,
    u32 information_length)
{
    struct whisky_etw_provider *provider;
    bool found = false;
    void *traits;

    if (!registration_handle)
        return WHISKY_NT_STATUS_INVALID_HANDLE;
    if (information_class == 3) {
        u8 enabled_value;

        if (!information || information_length != 1)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        enabled_value = *(const u8 *)information;
        if (enabled_value > 1)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        mutex_lock(&whisky_etw_lock);
        list_for_each_entry(provider, &whisky_etw_providers, node) {
            if (provider->handle != registration_handle)
                continue;
            if (enabled_value)
                provider->registration_flags |= WHISKY_NT_ETW_REGISTRATION_FLAG_CLASS_3;
            else
                provider->registration_flags &= ~WHISKY_NT_ETW_REGISTRATION_FLAG_CLASS_3;
            mutex_unlock(&whisky_etw_lock);
            return WHISKY_NT_STATUS_SUCCESS;
        }
        mutex_unlock(&whisky_etw_lock);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    if (information_class != 2)
        return WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
    if (!information || information_length < 3 ||
        information_length > 0x7fff)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (!whisky_etw_traits_valid(information, information_length))
        return WHISKY_NT_STATUS_FILE_CORRUPT_ERROR;
    traits = kmemdup(information, information_length, GFP_KERNEL);
    if (!traits)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    mutex_lock(&whisky_etw_lock);
    list_for_each_entry(provider, &whisky_etw_providers, node) {
        if (provider->handle == registration_handle) {
            found = true;
            if (provider->traits) {
                mutex_unlock(&whisky_etw_lock);
                kfree(traits);
                return WHISKY_NT_STATUS_UNSUCCESSFUL;
            }
            provider->traits = traits;
            provider->traits_length = information_length;
            break;
        }
    }
    if (!found) {
        mutex_unlock(&whisky_etw_lock);
        kfree(traits);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    mutex_unlock(&whisky_etw_lock);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_EtwSetInformation(
    u64 registration_handle, u32 information_class, const void *information,
    u32 information_length)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_EtwSetInformation_impl(
        registration_handle, information_class, information, information_length);
    whisky_nt_xstate_resume();
    return status;
}

static struct whisky_wmi_registration *whisky_wmi_find_registration_locked(
    void *device_body)
{
    struct whisky_wmi_registration *registration;

    list_for_each_entry(registration, &whisky_wmi_registrations, node)
        if (registration->device_body == device_body)
            return registration;
    return NULL;
}

static u32 whisky_wmi_register_device(void *device_body, u32 registration_flags)
{
    struct whisky_wmi_registration *registration;
    struct whisky_nt_object *device_object;
    struct whisky_nt_object *attached_device;
    struct whisky_nt_device_object_layout *attached_body;
    u32 status = WHISKY_NT_STATUS_INVALID_PARAMETER;

    device_object = whisky_reference_native_body(
        device_body, WHISKY_NT_OBJECT_DEVICE);
    if (!device_object)
        return status;
    attached_body = whisky_nt_IoGetAttachedDeviceReference(device_body);
    if (!attached_body) {
        whisky_object_put(device_object);
        return status;
    }
    attached_device = whisky_reference_native_body(
        attached_body, WHISKY_NT_OBJECT_DEVICE);
    whisky_nt_ObfDereferenceObject(attached_body);
    if (!attached_device) {
        whisky_object_put(device_object);
        return status;
    }

    registration = kzalloc(sizeof(*registration), GFP_KERNEL);
    if (!registration) {
        whisky_object_put(attached_device);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    registration->device_object = device_object;
    registration->attached_device = attached_device;
    registration->device_body = device_body;
    registration->registration_flags = registration_flags;
    INIT_LIST_HEAD(&registration->node);

    mutex_lock(&whisky_wmi_lock);
    if (whisky_wmi_find_registration_locked(device_body)) {
        mutex_unlock(&whisky_wmi_lock);
        whisky_wmi_registration_put(registration);
        return 0x40000000U; /* STATUS_OBJECT_NAME_EXISTS */
    }
    list_add_tail(&registration->node, &whisky_wmi_registrations);
    if (((struct whisky_nt_device_object_layout *)attached_body)->stack_size >=
        whisky_wmi_stack_size)
        whisky_wmi_stack_size =
            ((struct whisky_nt_device_object_layout *)attached_body)->stack_size + 1;
    mutex_unlock(&whisky_wmi_lock);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_wmi_deregister_device(void *device_body)
{
    struct whisky_wmi_registration *registration;

    mutex_lock(&whisky_wmi_lock);
    registration = whisky_wmi_find_registration_locked(device_body);
    if (registration)
        list_del_init(&registration->node);
    mutex_unlock(&whisky_wmi_lock);
    if (!registration)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    registration->stopping = true;
    whisky_wmi_registration_put(registration);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_WMIRegistrationControl_impl(void *device_body,
                                                 u32 action)
{
    struct whisky_wmi_registration *registration;
    u32 normalized_action = action;
    u32 registration_flags = 0;
    u32 additional_flags;
    u32 status;

    if (!READ_ONCE(whisky_wmi_registration_ready))
        return WHISKY_NT_STATUS_UNSUCCESSFUL;

    if ((s32)action < 0) {
        registration_flags = 0x80000000U;
        normalized_action &= 0x7fffffffU;
    }
    if (normalized_action & 0x10000U) {
        additional_flags = normalized_action & 0x00f00000U;
        normalized_action &= 0xff0effffU;
        registration_flags |= additional_flags | 0x10000U;
    }

    switch (normalized_action) {
    case 1:
        return whisky_wmi_register_device(device_body, registration_flags);
    case 2:
        return whisky_wmi_deregister_device(device_body);
    case 3:
        status = whisky_wmi_deregister_device(device_body);
        return (s32)status < 0 ? status :
               whisky_wmi_register_device(device_body, registration_flags);
    case 4:
        mutex_lock(&whisky_wmi_lock);
        registration = whisky_wmi_find_registration_locked(device_body);
        if (registration)
            registration->notification_generation++;
        mutex_unlock(&whisky_wmi_lock);
        return registration ? WHISKY_NT_STATUS_SUCCESS :
                              WHISKY_NT_STATUS_INVALID_PARAMETER;
    case 5:
        mutex_lock(&whisky_wmi_lock);
        registration = whisky_wmi_find_registration_locked(device_body);
        if (registration)
            registration->stopping = true;
        mutex_unlock(&whisky_wmi_lock);
        return registration ? WHISKY_NT_STATUS_SUCCESS :
                              WHISKY_NT_STATUS_INVALID_PARAMETER;
    default:
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoWMIRegistrationControl(
    void *device_body, u32 action)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_WMIRegistrationControl_impl(device_body, action);
    whisky_nt_xstate_resume();
    return status;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeRegisterBugCheckReasonCallback(
    void *record_body, void *routine, u32 reason, void *component)
{
    struct whisky_nt_bugcheck_reason_callback_record *record = record_body;
    struct whisky_nt_bugcheck_reason_callback_record *cursor;
    struct whisky_nt_image *owner = NULL;
    struct list_head *target_list;
    unsigned long flags;
    bool duplicate = false;

    if (!record || !routine || !component ||
        !whisky_image_claim_callback(routine, &owner))
        return 0;
    target_list = (reason == 4 || reason == 6) ?
        &whisky_bugcheck_triage_callbacks : &whisky_bugcheck_callbacks;
    spin_lock_irqsave(&whisky_bugcheck_callback_lock, flags);
    if (READ_ONCE(record->registered)) {
        duplicate = true;
    } else {
        list_for_each_entry(cursor, &whisky_bugcheck_callbacks, list)
            if (cursor == record) {
                duplicate = true;
                break;
            }
        if (!duplicate)
            list_for_each_entry(cursor, &whisky_bugcheck_triage_callbacks,
                                list)
                if (cursor == record) {
                    duplicate = true;
                    break;
                }
    }
    if (!duplicate) {
        INIT_LIST_HEAD(&record->list);
        record->routine = routine;
        record->component = component;
        /* The target stores this derived record field as an integrity value. */
        record->component_end = (uintptr_t)routine + reason +
                                (uintptr_t)component;
        record->reason = reason;
        record->registered = 1;
        list_add_tail(&record->list, target_list);
    }
    spin_unlock_irqrestore(&whisky_bugcheck_callback_lock, flags);
    if (duplicate)
        whisky_image_release_callback(owner);
    return !duplicate;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeDeregisterBugCheckReasonCallback(
    void *record_body)
{
    struct whisky_nt_bugcheck_reason_callback_record *record = record_body;
    unsigned long flags;
    void *routine = NULL;
    bool removed = false;

    if (!record)
        return 0;
    spin_lock_irqsave(&whisky_bugcheck_callback_lock, flags);
    if (READ_ONCE(record->registered)) {
        routine = record->routine;
        whisky_bugcheck_record_remove_locked(record);
        removed = true;
    }
    spin_unlock_irqrestore(&whisky_bugcheck_callback_lock, flags);
    if (removed) {
        struct whisky_nt_image *owner = whisky_bugcheck_callback_image(routine);

        whisky_image_release_callback(owner);
    }
    return removed;
}

static void whisky_wmi_registration_cleanup(void)
{
    struct whisky_wmi_registration *registration, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_wmi_lock);
    WRITE_ONCE(whisky_wmi_registration_ready, false);
    list_splice_init(&whisky_wmi_registrations, &retired);
    mutex_unlock(&whisky_wmi_lock);
    list_for_each_entry_safe(registration, next, &retired, node) {
        list_del_init(&registration->node);
        registration->stopping = true;
        whisky_wmi_registration_put(registration);
    }
}

static struct whisky_nt_image *whisky_bugcheck_callback_image(void *routine)
{
    struct whisky_nt_image *image;
    unsigned long address = (unsigned long)routine;
    struct whisky_nt_image *owner = NULL;

    rcu_read_lock();
    list_for_each_entry_rcu(image, &whisky_nt_images, node) {
        unsigned long base = (unsigned long)image->mapping;

        if (address >= base && address - base < image->mapped_size &&
            image->executable_pages &&
            test_bit((address - base) >> PAGE_SHIFT,
                     image->executable_pages)) {
            owner = image;
            break;
        }
    }
    rcu_read_unlock();
    return owner;
}

static void whisky_bugcheck_record_remove_locked(
    struct whisky_nt_bugcheck_reason_callback_record *record)
{
    list_del_init(&record->list);
    WRITE_ONCE(record->registered, 0);
}

static void whisky_bugcheck_callback_unregister_image(
    struct whisky_nt_image *owner)
{
    struct whisky_nt_bugcheck_reason_callback_record *record, *next;
    LIST_HEAD(retired);
    unsigned long flags;

    spin_lock_irqsave(&whisky_bugcheck_callback_lock, flags);
    list_for_each_entry_safe(record, next, &whisky_bugcheck_callbacks, list)
        if (!owner || whisky_bugcheck_callback_image(record->routine) == owner) {
            whisky_bugcheck_record_remove_locked(record);
            list_add_tail(&record->list, &retired);
        }
    list_for_each_entry_safe(record, next, &whisky_bugcheck_triage_callbacks,
                             list)
        if (!owner || whisky_bugcheck_callback_image(record->routine) == owner) {
            whisky_bugcheck_record_remove_locked(record);
            list_add_tail(&record->list, &retired);
        }
    spin_unlock_irqrestore(&whisky_bugcheck_callback_lock, flags);
    list_for_each_entry_safe(record, next, &retired, list) {
        struct whisky_nt_image *callback_image;

        list_del_init(&record->list);
        callback_image = whisky_bugcheck_callback_image(record->routine);
        whisky_image_release_callback(callback_image);
    }
}

static void *WHISKY_NT_MS_ABI whisky_nt_lookaside_allocate(
    u32 pool_type, size_t size, u32 tag)
{
    return whisky_nt_ExAllocatePoolWithTag(pool_type, size, tag);
}

static void WHISKY_NT_MS_ABI whisky_nt_lookaside_free(void *buffer)
{
    whisky_nt_ExFreePool(buffer);
}

static void *whisky_nt_lookaside_call_allocate(
    struct whisky_nt_lookaside_layout *lookaside)
{
    extern void *whisky_call_nt_lookaside_allocate(
        void *target, u32 pool_type, size_t size, u32 tag);
    void *routine = lookaside->allocate ?: whisky_nt_lookaside_allocate;
    struct whisky_nt_image *owner = NULL;
    void *buffer;
    unsigned int depth;

    if (routine == (void *)whisky_nt_lookaside_allocate)
        return whisky_nt_lookaside_allocate(lookaside->flags, lookaside->size,
                                            lookaside->tag);
    if (!whisky_image_claim_callback(routine, &owner))
        return NULL;
    depth = whisky_nt_callback_enter();
    buffer = whisky_call_nt_lookaside_allocate(
        routine, lookaside->flags, lookaside->size, lookaside->tag);
    whisky_nt_callback_leave(depth);
    whisky_image_release_callback(owner);
    return buffer;
}

static void whisky_nt_lookaside_call_free(
    struct whisky_nt_lookaside_layout *lookaside, void *buffer)
{
    void *routine = lookaside->free ?: whisky_nt_lookaside_free;
    struct whisky_nt_image *owner = NULL;
    unsigned int depth;

    if (routine == (void *)whisky_nt_lookaside_free) {
        whisky_nt_lookaside_free(buffer);
        return;
    }
    if (!whisky_image_claim_callback(routine, &owner))
        whisky_nt_bugcheck(0x139, (unsigned long)routine);
    depth = whisky_nt_callback_enter();
    whisky_call_nt_apc_rundown(routine, buffer);
    whisky_nt_callback_leave(depth);
    whisky_image_release_callback(owner);
}

static void whisky_nt_initialize_slist_head_impl(struct whisky_nt_slist_header *head)
{
    if (!head || ((unsigned long)head & 0xf))
        whisky_nt_bugcheck(0xA, (unsigned long)head);
    WRITE_ONCE(head->sequence_and_depth, 0);
    WRITE_ONCE(head->next_entry, 0);
}

static void WHISKY_NT_MS_ABI whisky_nt_InitializeSListHead(void *list_head)
{
    whisky_nt_initialize_slist_head_impl(list_head);
}

static void *WHISKY_NT_MS_ABI whisky_nt_ExpInterlockedPushEntrySList(
    void *list_head, void *entry)
{
    struct whisky_nt_slist_header *head = list_head;
    unsigned long flags;
    void *previous;
    u64 header;
    u16 depth;

    if (!head || !entry || ((unsigned long)head & 0xf) ||
        ((unsigned long)entry & 0xf))
        whisky_nt_bugcheck(0xA, (unsigned long)head);
    spin_lock_irqsave(&whisky_nt_slist_lock, flags);
    header = READ_ONCE(head->sequence_and_depth);
    depth = header & 0xffff;
    previous = (void *)(READ_ONCE(head->next_entry) & ~0xfULL);
    WRITE_ONCE(*(void **)entry, previous);
    WRITE_ONCE(head->next_entry, (u64)(unsigned long)entry);
    WRITE_ONCE(head->sequence_and_depth,
               (header & ~0xffffULL) | (u16)(depth + 1));
    spin_unlock_irqrestore(&whisky_nt_slist_lock, flags);
    return previous;
}

static void *WHISKY_NT_MS_ABI whisky_nt_ExpInterlockedPopEntrySList(
    void *list_head)
{
    struct whisky_nt_slist_header *head = list_head;
    unsigned long flags;
    void *entry;
    u64 header;
    u16 depth;

    if (!head || ((unsigned long)head & 0xf))
        whisky_nt_bugcheck(0xA, (unsigned long)head);
    spin_lock_irqsave(&whisky_nt_slist_lock, flags);
    header = READ_ONCE(head->sequence_and_depth);
    depth = header & 0xffff;
    entry = (void *)(READ_ONCE(head->next_entry) & ~0xfULL);
    if (entry) {
        WRITE_ONCE(head->next_entry, (u64)(unsigned long)*(void **)entry);
        WRITE_ONCE(head->sequence_and_depth,
                   (header & ~0xffffULL) | (u16)(depth - 1));
    }
    spin_unlock_irqrestore(&whisky_nt_slist_lock, flags);
    return entry;
}

static u16 WHISKY_NT_MS_ABI whisky_nt_ExQueryDepthSList(void *list_head)
{
    return list_head ? READ_ONCE(((struct whisky_nt_slist_header *)list_head)->
                                 sequence_and_depth) & 0xffff : 0;
}

static void WHISKY_NT_MS_ABI whisky_nt_ExInitializeNPagedLookasideList(
    void *list, void *allocate, void *free, u32 flags, size_t size, u32 tag,
    u16 depth)
{
    struct whisky_nt_lookaside_layout *lookaside = list;
    unsigned long irq_flags;

    if (!lookaside || ((unsigned long)lookaside & 0xf) || size < sizeof(void *))
        whisky_nt_bugcheck(0xA, (unsigned long)list);
    memset(lookaside, 0, sizeof(*lookaside));
    whisky_nt_initialize_slist_head_impl(&lookaside->list_head);
    /* The target boot default is Depth=0, MaximumDepth=0xffff. The legacy
     * Depth argument is ignored when the private extended-mode flag is zero. */
    (void)depth;
    lookaside->depth = 0;
    lookaside->maximum_depth = 0xffff;
    lookaside->flags = flags;
    lookaside->tag = tag;
    lookaside->size = size;
    lookaside->allocate = allocate;
    lookaside->free = free;
    INIT_LIST_HEAD(&lookaside->global_entry);

    spin_lock_irqsave(&whisky_nt_npaged_lookaside_lock, irq_flags);
    list_add_tail(&lookaside->global_entry, &whisky_nt_npaged_lookaside_lists);
    spin_unlock_irqrestore(&whisky_nt_npaged_lookaside_lock, irq_flags);
}

static void WHISKY_NT_MS_ABI whisky_nt_ExDeleteNPagedLookasideList(void *list)
{
    struct whisky_nt_lookaside_layout *lookaside = list;
    unsigned long flags;
    void *entry;

    if (!lookaside)
        return;
    spin_lock_irqsave(&whisky_nt_npaged_lookaside_lock, flags);
    if (!list_empty(&lookaside->global_entry))
        list_del_init(&lookaside->global_entry);
    WRITE_ONCE(lookaside->depth, 0);
    WRITE_ONCE(lookaside->global_entry.next, (void *)~0x0fUL);
    spin_unlock_irqrestore(&whisky_nt_npaged_lookaside_lock, flags);
    while ((entry = whisky_nt_ExpInterlockedPopEntrySList(
                &lookaside->list_head)) != NULL)
        whisky_nt_lookaside_call_free(lookaside, entry);
}

static void *WHISKY_NT_MS_ABI whisky_nt_ExAllocateFromNPagedLookasideList(
    void *list)
{
    struct whisky_nt_lookaside_layout *lookaside = list;
    void *entry;

    if (!lookaside)
        return NULL;
    atomic_inc((atomic_t *)&lookaside->counters[0]);
    entry = whisky_nt_ExpInterlockedPopEntrySList(&lookaside->list_head);
    if (entry)
        return entry;
    atomic_inc((atomic_t *)&lookaside->counters[1]);
    return whisky_nt_lookaside_call_allocate(lookaside);
}

static void WHISKY_NT_MS_ABI whisky_nt_ExFreeToNPagedLookasideList(
    void *list, void *entry)
{
    struct whisky_nt_lookaside_layout *lookaside = list;
    bool cached = false;
    unsigned long flags;

    if (!lookaside || !entry)
        return;
    atomic_inc((atomic_t *)&lookaside->counters[2]);
    spin_lock_irqsave(&whisky_nt_slist_lock, flags);
    if ((u16)READ_ONCE(lookaside->list_head.sequence_and_depth) <
        READ_ONCE(lookaside->maximum_depth)) {
        u64 header = READ_ONCE(lookaside->list_head.sequence_and_depth);
        u16 current_depth = header & 0xffff;
        void *head = (void *)(READ_ONCE(lookaside->list_head.next_entry) &
                              ~0xfULL);

        WRITE_ONCE(*(void **)entry, head);
        WRITE_ONCE(lookaside->list_head.next_entry,
                   (u64)(unsigned long)entry);
        WRITE_ONCE(lookaside->list_head.sequence_and_depth,
                   (header & ~0xffffULL) | (u16)(current_depth + 1));
        cached = true;
    }
    spin_unlock_irqrestore(&whisky_nt_slist_lock, flags);
    if (!cached) {
        atomic_inc((atomic_t *)&lookaside->counters[3]);
        whisky_nt_lookaside_call_free(lookaside, entry);
    }
}

struct whisky_nt_system_module_information {
    u32 number_of_modules;
    u32 padding;
    u8 modules[];
};

struct whisky_nt_system_module_entry {
    u64 reserved[2];
    void *image_base;
    u32 image_size;
    u32 flags;
    u16 load_order_index;
    u16 init_order_index;
    u16 load_count;
    u16 offset_to_file_name;
    char full_path_name[256];
};

static_assert(sizeof(struct whisky_nt_system_module_information) == 8);
static_assert(sizeof(struct whisky_nt_system_module_entry) == 0x128);

static u32 whisky_nt_query_system_module_information(
    void *buffer, u32 buffer_length, u32 *return_length)
{
    struct whisky_nt_image *image;
    u32 module_count = 0;
    u32 required_length;
    u32 load_order = 0;
    bool buffer_too_small;

    mutex_lock(&whisky_nt_image_lock);
    list_for_each_entry(image, &whisky_nt_images, node)
        if (READ_ONCE(image->published))
            module_count++;
    if (module_count > (U32_MAX - sizeof(struct whisky_nt_system_module_information)) /
                       sizeof(struct whisky_nt_system_module_entry)) {
        mutex_unlock(&whisky_nt_image_lock);
        return 0xc0000095; /* STATUS_INTEGER_OVERFLOW */
    }
    required_length = sizeof(struct whisky_nt_system_module_information) +
                      module_count * sizeof(struct whisky_nt_system_module_entry);
    if (return_length)
        WRITE_ONCE(*return_length, required_length);
    if (!buffer && buffer_length) {
        mutex_unlock(&whisky_nt_image_lock);
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
    if (buffer_length >= sizeof(struct whisky_nt_system_module_information)) {
        struct whisky_nt_system_module_information *information = buffer;

        information->number_of_modules = 0;
        information->padding = 0;
    }
    buffer_too_small = buffer_length < required_length;
    list_for_each_entry(image, &whisky_nt_images, node) {
        struct whisky_nt_system_module_entry *entry;
        size_t path_length;
        size_t index;
        u32 entry_end;

        if (!READ_ONCE(image->published))
            continue;
        entry_end = sizeof(struct whisky_nt_system_module_information) +
                    (load_order + 1) * sizeof(*entry);
        if (buffer && entry_end <= buffer_length) {
            const char *path = image->image_path ?: image->module_name;

            entry = (void *)((u8 *)buffer +
                             sizeof(struct whisky_nt_system_module_information) +
                             load_order * sizeof(*entry));
            memset(entry, 0, sizeof(*entry));
            entry->image_base = image->mapping;
            entry->image_size = image->image_size;
            entry->load_order_index = load_order;
            entry->init_order_index = load_order;
            entry->load_count = 1;
            path_length = strnlen(path ?: "", sizeof(entry->full_path_name) - 1);
            memcpy(entry->full_path_name, path, path_length);
            entry->full_path_name[path_length] = '\0';
            entry->offset_to_file_name = 0;
            for (index = 0; index < path_length; ++index)
                if (entry->full_path_name[index] == '\\' ||
                    entry->full_path_name[index] == '/')
                    entry->offset_to_file_name = index + 1;
        }
        load_order++;
    }
    if (buffer && buffer_length >= sizeof(struct whisky_nt_system_module_information))
        ((struct whisky_nt_system_module_information *)buffer)->number_of_modules =
            module_count;
    mutex_unlock(&whisky_nt_image_lock);
    return buffer_too_small ? WHISKY_NT_STATUS_BUFFER_TOO_SMALL :
                              WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwQuerySystemInformation(
    u32 information_class, void *buffer, u32 buffer_length,
    u32 *return_length)
{
    u32 status;

    whisky_nt_xstate_suspend();
    if (information_class == 11)
        status = whisky_nt_query_system_module_information(
            buffer, buffer_length, return_length);
    else
        status = 0xc0000003; /* STATUS_INVALID_INFO_CLASS */
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KeQueryActiveProcessorCountEx(
    u16 group_number)
{
    unsigned int active_processors = num_online_cpus();

    if (group_number == 0xffff)
        return active_processors;
    if (group_number == 0)
        return min(active_processors, 64U);
    if (group_number > 0 &&
        (unsigned int)group_number < DIV_ROUND_UP(active_processors, 64U))
        return min(active_processors - (unsigned int)group_number * 64U,
                   64U);
    return 0;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_KeQueryActiveProcessorCount(void)
{
    return num_online_cpus();
}

static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeDpc(
    void *dpc, void *deferred_routine, void *deferred_context)
{
    if (!dpc)
        whisky_nt_bugcheck(0x139, 0);
    WRITE_ONCE(*(u32 *)dpc, 0x113);
    WRITE_ONCE(*(void **)((u8 *)dpc + 0x10), NULL);
    WRITE_ONCE(*(void **)((u8 *)dpc + 0x18), deferred_routine);
    WRITE_ONCE(*(void **)((u8 *)dpc + 0x20), deferred_context);
    WRITE_ONCE(*(void **)((u8 *)dpc + 0x38), NULL);
}

static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeTimer(void *timer)
{
    u64 *wait_list = (u64 *)((u8 *)timer + 8);

    WRITE_ONCE(*(u64 *)timer, 0);
    WRITE_ONCE(*(u8 *)timer, 8);
    WRITE_ONCE(wait_list[0], (u64)(unsigned long)wait_list);
    WRITE_ONCE(wait_list[1], (u64)(unsigned long)wait_list);
    WRITE_ONCE(*(u64 *)((u8 *)timer + 0x18), 0);
    WRITE_ONCE(*(u16 *)((u8 *)timer + 0x38), 0);
    WRITE_ONCE(*(u32 *)((u8 *)timer + 0x3c), 0);
}

static void whisky_nt_timer2_work(struct work_struct *work)
{
    struct whisky_nt_timer2_state *state =
        container_of(work, struct whisky_nt_timer2_state, callback_work);

    whisky_nt_timer2_run_callback(state);

    spin_lock_bh(&state->lock);
    if (!state->stopping && state->period_100ns) {
        state->armed = true;
        whisky_nt_timer2_start_relative_locked(state, state->period_100ns);
    }
    spin_unlock_bh(&state->lock);
}

static enum hrtimer_restart whisky_nt_timer2_expired(struct hrtimer *timer)
{
    struct whisky_nt_timer2_state *state =
        container_of(timer, struct whisky_nt_timer2_state, host_timer);

    spin_lock(&state->lock);
    state->armed = false;
    if (!state->stopping)
        schedule_work(&state->callback_work);
    spin_unlock(&state->lock);
    return HRTIMER_NORESTART;
}

static struct whisky_nt_timer2_state *whisky_nt_timer2_find_locked(void *timer)
{
    struct whisky_nt_timer2_state *state;

    list_for_each_entry(state, &whisky_nt_timer2_states, node)
        if (state->timer_object == timer)
            return state;
    return NULL;
}

static u8 whisky_nt_timer2_scheduler_state(u32 flags)
{
    static const u8 accepted[] = { 0, 2, 4, 8, 0x10 };
    u8 state = flags & 0x0e;

    if (!state && !irqs_disabled() && !in_interrupt())
        state = 0x10;
    for (unsigned int index = 0; index < ARRAY_SIZE(accepted); ++index)
        if (accepted[index] == state)
            return state;
    whisky_nt_bugcheck(0xA, flags);
}

static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeTimer2(
    void *timer, void *routine, void *context, u32 flags)
{
    static const u8 scheduler_table[5][3] = {
        {0x00, 0x00, 0x00}, {0x02, 0x15, 0x03}, {0x04, 0x10, 0x15},
        {0x08, 0x02, 0x04}, {0x10, 0x01, 0x23},
    };
    struct whisky_nt_timer2_state *state, *old;
    struct whisky_nt_image *owner_image, *callback_image = NULL;
    unsigned long flags_irq;
    u8 scheduler_state;
    unsigned int index;

    if (!timer || !routine || (flags & ~0x0fU))
        whisky_nt_bugcheck(0xA, (unsigned long)timer);
    scheduler_state = whisky_nt_timer2_scheduler_state(flags);
    for (index = 0; index < ARRAY_SIZE(scheduler_table); ++index)
        if (scheduler_table[index][0] == scheduler_state)
            break;
    if (index == ARRAY_SIZE(scheduler_table))
        whisky_nt_bugcheck(0xA, flags);
    owner_image = whisky_find_image_containing_get((unsigned long)timer);
    if (!owner_image)
        whisky_nt_bugcheck(0xA, (unsigned long)timer);
    if (!whisky_image_claim_callback(routine, &callback_image)) {
        whisky_image_put(owner_image);
        whisky_nt_bugcheck(0xA, (unsigned long)routine);
    }

    mutex_lock(&whisky_nt_timer2_lock);
    old = whisky_nt_timer2_find_locked(timer);
    if (old) {
        list_del_init(&old->node);
        spin_lock_irqsave(&old->lock, flags_irq);
        old->stopping = true;
        spin_unlock_irqrestore(&old->lock, flags_irq);
    }
    mutex_unlock(&whisky_nt_timer2_lock);
    if (old) {
        hrtimer_cancel(&old->host_timer);
        cancel_work_sync(&old->callback_work);
        whisky_image_release_callback(old->callback_image);
        if (old->image_execution_user)
            atomic_dec(&old->owner_image->execution_users);
        whisky_image_put(old->owner_image);
        kfree(old);
    }

    state = kzalloc(sizeof(*state), GFP_KERNEL);
    if (!state) {
        whisky_image_release_callback(callback_image);
        whisky_image_put(owner_image);
        return;
    }
    INIT_LIST_HEAD(&state->node);
    spin_lock_init(&state->lock);
    hrtimer_setup(&state->host_timer, whisky_nt_timer2_expired,
                  CLOCK_MONOTONIC, HRTIMER_MODE_REL_PINNED);
    INIT_WORK(&state->callback_work, whisky_nt_timer2_work);
    state->timer_object = timer;
    state->routine = routine;
    state->context = context;
    state->owner_image = owner_image;
    state->callback_image = callback_image;
    state->flags = flags;
    atomic_inc(&owner_image->execution_users);
    state->image_execution_user = true;

    memset(timer, 0, 0x84);
    WRITE_ONCE(*(u16 *)((u8 *)timer + 2), 0);
    WRITE_ONCE(*(u8 *)timer, 0x18 + ((s32)flags >= 0));
    INIT_LIST_HEAD((struct list_head *)((u8 *)timer + 8));
    ((u8 *)timer)[0x81] = scheduler_state;
    ((u8 *)timer)[0x82] = scheduler_table[index][1];
    ((u8 *)timer)[0x83] = scheduler_table[index][2];

    mutex_lock(&whisky_nt_timer2_lock);
    list_add_tail(&state->node, &whisky_nt_timer2_states);
    mutex_unlock(&whisky_nt_timer2_lock);
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeSetTimer2(
    void *timer, s64 due_time, u64 period, const void *time_limit)
{
    struct whisky_nt_timer2_state *state;
    bool was_armed;
    u64 delay_100ns;
    s64 maximum_delay_100ns = 0;

    if (time_limit)
        maximum_delay_100ns = READ_ONCE(
            *(const s64 *)((const u8 *)time_limit + 8));

    mutex_lock(&whisky_nt_timer2_lock);
    state = whisky_nt_timer2_find_locked(timer);
    if (!state) {
        mutex_unlock(&whisky_nt_timer2_lock);
        return 0;
    }
    spin_lock_bh(&state->lock);
    was_armed = state->armed;
    state->due_time_100ns = due_time;
    state->period_100ns = period;
    state->range_100ns = maximum_delay_100ns == -1 ? U64_MAX :
        max_t(s64, maximum_delay_100ns, 0);
    delay_100ns = whisky_nt_timer2_due_delay_100ns(due_time);
    state->armed = true;
    whisky_nt_timer2_start_relative_locked(state, delay_100ns);
    spin_unlock_bh(&state->lock);
    mutex_unlock(&whisky_nt_timer2_lock);
    return was_armed;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeCancelTimer2(void *timer)
{
    struct whisky_nt_timer2_state *state;
    bool was_armed;

    mutex_lock(&whisky_nt_timer2_lock);
    state = whisky_nt_timer2_find_locked(timer);
    if (!state) {
        mutex_unlock(&whisky_nt_timer2_lock);
        return 0;
    }
    spin_lock_bh(&state->lock);
    was_armed = state->armed;
    state->armed = false;
    state->period_100ns = 0;
    spin_unlock_bh(&state->lock);
    mutex_unlock(&whisky_nt_timer2_lock);
    hrtimer_cancel(&state->host_timer);
    cancel_work_sync(&state->callback_work);
    return was_armed;
}

static void whisky_nt_timer2_cleanup_image(struct whisky_nt_image *image)
{
    struct whisky_nt_timer2_state *state, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_nt_timer2_lock);
    list_for_each_entry_safe(state, next, &whisky_nt_timer2_states, node) {
        if (image && state->owner_image != image)
            continue;
        list_del_init(&state->node);
        spin_lock_bh(&state->lock);
        state->stopping = true;
        state->armed = false;
        spin_unlock_bh(&state->lock);
        list_add_tail(&state->node, &retired);
    }
    mutex_unlock(&whisky_nt_timer2_lock);
    list_for_each_entry_safe(state, next, &retired, node) {
        list_del_init(&state->node);
        hrtimer_cancel(&state->host_timer);
        cancel_work_sync(&state->callback_work);
        whisky_image_release_callback(state->callback_image);
        if (state->image_execution_user)
            atomic_dec(&state->owner_image->execution_users);
        whisky_image_put(state->owner_image);
        kfree(state);
    }
}

static u32 WHISKY_NT_MS_ABI whisky_nt_EmClientQueryRuleState(
    const u8 *rule_id, u32 *state)
{
    u32 default_state = 1;

    if (!rule_id || !state)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    /* Target initializes the output before testing Em subsystem readiness.
     * Whisky has no Energy Metering client manager registered in this boot
     * state, so its own readiness check returns STATUS_ACCESS_VIOLATION. */
    if (whisky_copy_to_kernel_nofault(state, &default_state,
                                      sizeof(default_state)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    return WHISKY_NT_STATUS_ACCESS_VIOLATION;
}

static void whisky_se_sid(unsigned int index, u64 authority,
                          unsigned int count, const u32 *subauthority)
{
    unsigned int n;

    memset(&whisky_se_sids[index], 0, sizeof(whisky_se_sids[index]));
    whisky_se_sids[index].revision = 1;
    whisky_se_sids[index].subauthority_count = count;
    for (n = 0; n != 6; ++n)
        whisky_se_sids[index].identifier_authority[5 - n] = authority >> (n * 8);
    for (n = 0; n != count; ++n)
        whisky_se_sids[index].subauthority[n] = cpu_to_le32(subauthority[n]);
}

static int whisky_initialize_security_exports(void)
{
    static const u32 one[] = { 0 };
    static const u32 creator_group[] = { 1 };
    static const u32 local_system[] = { 18 };
    static const u32 builtin_admins[] = { 32, 544 };
    static const u32 builtin_users[] = { 32, 545 };
    static const u32 builtin_guests[] = { 32, 546 };
    static const u32 builtin_power_users[] = { 32, 547 };
    static const u32 builtin_account_ops[] = { 32, 548 };
    static const u32 builtin_system_ops[] = { 32, 549 };
    static const u32 builtin_print_ops[] = { 32, 550 };
    static const u32 builtin_backup_ops[] = { 32, 551 };
    static const u32 authenticated_users[] = { 11 };
    static const u32 restricted[] = { 12 };
    static const u32 local_service[] = { 19 };
    static const u32 network_service[] = { 20 };
    static const u32 iuser[] = { 17 };
    static const u32 mandatory_untrusted[] = { 0 };
    static const u32 mandatory_low[] = { 4096 };
    static const u32 mandatory_medium[] = { 8192 };
    static const u32 mandatory_high[] = { 12288 };
    static const u32 mandatory_system[] = { 16384 };
    static const u32 all_app_packages[] = { 2, 1 };
    static const u32 owner_rights[] = { 4 };
    static const u32 user_mode_drivers[] = { 84, 0, 0, 0, 0, 0 };
    static const u32 proc_trust_win_tcb[] = { 512 };
    static const u32 trusted_installer[] = { 80, 956008885, 3418522649,
                                             1831038044, 1853292631,
                                             2271478464 };
    unsigned int i;

    memset(&whisky_se_exports, 0, sizeof(whisky_se_exports));
    whisky_se_sid(0, 0, 1, one);                    /* S-1-0-0 */
    whisky_se_sid(1, 1, 1, one);                    /* S-1-1-0 */
    whisky_se_sid(2, 2, 1, one);                    /* S-1-2-0 */
    whisky_se_sid(3, 3, 1, one);                    /* S-1-3-0 */
    whisky_se_sid(4, 3, 1, creator_group);          /* S-1-3-1 */
    whisky_se_sid(5, 5, 0, NULL);                   /* S-1-5 */
    whisky_se_sid(6, 5, 1, (const u32[]){ 1 });
    whisky_se_sid(7, 5, 1, (const u32[]){ 2 });
    whisky_se_sid(8, 5, 1, (const u32[]){ 3 });
    whisky_se_sid(9, 5, 1, (const u32[]){ 4 });
    whisky_se_sid(10, 5, 1, local_system);
    whisky_se_sid(11, 5, 2, builtin_admins);
    whisky_se_sid(12, 5, 2, builtin_users);
    whisky_se_sid(13, 5, 2, builtin_guests);
    whisky_se_sid(14, 5, 2, builtin_power_users);
    whisky_se_sid(15, 5, 2, builtin_account_ops);
    whisky_se_sid(16, 5, 2, builtin_system_ops);
    whisky_se_sid(17, 5, 2, builtin_print_ops);
    whisky_se_sid(18, 5, 2, builtin_backup_ops);
    whisky_se_sid(19, 5, 1, authenticated_users);
    whisky_se_sid(20, 5, 1, restricted);
    whisky_se_sid(21, 5, 1, (const u32[]){ 7 });
    whisky_se_sid(22, 5, 1, local_service);
    whisky_se_sid(23, 5, 1, network_service);
    whisky_se_sid(24, 5, 1, iuser);
    whisky_se_sid(25, 16, 1, mandatory_untrusted);
    whisky_se_sid(26, 16, 1, mandatory_low);
    whisky_se_sid(27, 16, 1, mandatory_medium);
    whisky_se_sid(28, 16, 1, mandatory_high);
    whisky_se_sid(29, 16, 1, mandatory_system);
    whisky_se_sid(30, 3, 1, owner_rights);
    whisky_se_sid(31, 15, 2, all_app_packages);
    whisky_se_sid(32, 5, 6, user_mode_drivers);
    whisky_se_sid(33, 19, 1, proc_trust_win_tcb);
    whisky_se_sid(34, 5, 6, trusted_installer);
    for (i = 0; i != ARRAY_SIZE(whisky_se_exports.value); ++i)
        whisky_se_exports.value[i] = 0;

    whisky_se_exports.value[0x00 / 8] = 2;
    whisky_se_exports.value[0x08 / 8] = 3;
    whisky_se_exports.value[0x10 / 8] = 4;
    whisky_se_exports.value[0x18 / 8] = 5;
    whisky_se_exports.value[0x20 / 8] = 6;
    whisky_se_exports.value[0x28 / 8] = 7;
    whisky_se_exports.value[0x30 / 8] = 8;
    whisky_se_exports.value[0x38 / 8] = 9;
    whisky_se_exports.value[0x40 / 8] = 10;
    whisky_se_exports.value[0x48 / 8] = 11;
    whisky_se_exports.value[0x50 / 8] = 14;
    whisky_se_exports.value[0x58 / 8] = 15;
    whisky_se_exports.value[0x60 / 8] = 12;
    whisky_se_exports.value[0x68 / 8] = 13;
    whisky_se_exports.value[0x70 / 8] = 16;
    whisky_se_exports.value[0x78 / 8] = 17;
    whisky_se_exports.value[0x80 / 8] = 18;
    whisky_se_exports.value[0x88 / 8] = 19;
    whisky_se_exports.value[0x90 / 8] = 20;
    whisky_se_exports.value[0x98 / 8] = 21;
    whisky_se_exports.value[0xa0 / 8] = 22;
    whisky_se_exports.value[0xa8 / 8] = 23;
    whisky_se_exports.value[0xb0 / 8] = 24;
    whisky_se_exports.value[0xb8 / 8] = (u64)&whisky_se_sids[0];
    whisky_se_exports.value[0xc0 / 8] = (u64)&whisky_se_sids[1];
    whisky_se_exports.value[0xc8 / 8] = (u64)&whisky_se_sids[2];
    whisky_se_exports.value[0xd0 / 8] = (u64)&whisky_se_sids[3];
    whisky_se_exports.value[0xd8 / 8] = (u64)&whisky_se_sids[4];
    whisky_se_exports.value[0xe0 / 8] = (u64)&whisky_se_sids[5];
    whisky_se_exports.value[0xe8 / 8] = (u64)&whisky_se_sids[6];
    whisky_se_exports.value[0xf0 / 8] = (u64)&whisky_se_sids[7];
    whisky_se_exports.value[0xf8 / 8] = (u64)&whisky_se_sids[8];
    whisky_se_exports.value[0x100 / 8] = (u64)&whisky_se_sids[9];
    whisky_se_exports.value[0x108 / 8] = (u64)&whisky_se_sids[10];
    whisky_se_exports.value[0x110 / 8] = (u64)&whisky_se_sids[11];
    whisky_se_exports.value[0x118 / 8] = (u64)&whisky_se_sids[12];
    whisky_se_exports.value[0x120 / 8] = (u64)&whisky_se_sids[13];
    whisky_se_exports.value[0x128 / 8] = (u64)&whisky_se_sids[14];
    whisky_se_exports.value[0x130 / 8] = (u64)&whisky_se_sids[15];
    whisky_se_exports.value[0x138 / 8] = (u64)&whisky_se_sids[16];
    whisky_se_exports.value[0x140 / 8] = (u64)&whisky_se_sids[17];
    whisky_se_exports.value[0x148 / 8] = (u64)&whisky_se_sids[18];
    whisky_se_exports.value[0x150 / 8] = (u64)&whisky_se_sids[19];
    whisky_se_exports.value[0x158 / 8] = (u64)&whisky_se_sids[20];
    whisky_se_exports.value[0x160 / 8] = (u64)&whisky_se_sids[21];
    whisky_se_exports.value[0x180 / 8] = (u64)&whisky_se_sids[22];
    whisky_se_exports.value[0x188 / 8] = (u64)&whisky_se_sids[23];
    whisky_se_exports.value[0x1d0 / 8] = (u64)&whisky_se_sids[24];
    whisky_se_exports.value[0x1d8 / 8] = (u64)&whisky_se_sids[25];
    whisky_se_exports.value[0x1e0 / 8] = (u64)&whisky_se_sids[26];
    whisky_se_exports.value[0x1e8 / 8] = (u64)&whisky_se_sids[27];
    whisky_se_exports.value[0x1f0 / 8] = (u64)&whisky_se_sids[28];
    whisky_se_exports.value[0x1f8 / 8] = (u64)&whisky_se_sids[29];
    whisky_se_exports.value[0x200 / 8] = (u64)&whisky_se_sids[30];
    whisky_se_exports.value[0x208 / 8] = (u64)&whisky_se_sids[31];
    whisky_se_exports.value[0x210 / 8] = (u64)&whisky_se_sids[32];
    whisky_se_exports.value[0x218 / 8] = (u64)&whisky_se_sids[33];
    whisky_se_exports.value[0x220 / 8] = (u64)&whisky_se_sids[34];
    return 0;
}

static bool whisky_pe_rva_is_executable(u32 rva,
                                        const struct whisky_pe_section_view *sections,
                                        unsigned int section_count)
{
    unsigned int index;

    for (index = 0; index < section_count; ++index) {
        const struct whisky_pe_section_view *section = &sections[index];
        u32 span = max(section->virtual_size, section->raw_size);

        if (rva >= section->virtual_address &&
            rva - section->virtual_address < span)
            return !!(section->characteristics & WHISKY_NTMM_PE_SECTION_EXECUTE);
    }
    return false;
}

static int whisky_pe_parse_exports(
    struct whisky_nt_image *image, const u8 *raw, size_t raw_size,
    const struct whisky_pe_section_view *sections, unsigned int section_count,
    u32 export_rva, u32 export_size, u32 image_size)
{
    size_t directory_offset;
    u32 ordinal_base;
    u32 function_count;
    u32 name_count;
    u32 functions_rva;
    u32 names_rva;
    u32 ordinals_rva;
    u32 index;

    if (!export_rva || !export_size)
        return 0;
    if (export_size < 40 ||
        whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              export_rva, export_size, &directory_offset))
        return -EINVAL;
    ordinal_base = get_unaligned_le32(raw + directory_offset + 16);
    function_count = get_unaligned_le32(raw + directory_offset + 20);
    name_count = get_unaligned_le32(raw + directory_offset + 24);
    functions_rva = get_unaligned_le32(raw + directory_offset + 28);
    names_rva = get_unaligned_le32(raw + directory_offset + 32);
    ordinals_rva = get_unaligned_le32(raw + directory_offset + 36);
    if (!function_count || function_count > 32768 || name_count > function_count ||
        (u64)ordinal_base + function_count > U32_MAX ||
        whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              functions_rva, (size_t)function_count * 4,
                              &directory_offset))
        return -EINVAL;
    image->exports = kcalloc(function_count, sizeof(*image->exports), GFP_KERNEL);
    if (!image->exports)
        return -ENOMEM;
    image->export_count = function_count;
    for (index = 0; index < function_count; ++index) {
        u32 rva = get_unaligned_le32(raw + directory_offset + index * 4);
        struct whisky_nt_image_export *entry = &image->exports[index];

        if (!rva || rva >= image_size)
            continue;
        entry->ordinal = ordinal_base + index;
        entry->rva = rva;
        entry->forwarder = rva >= export_rva && rva < export_rva + export_size;
        entry->function = !entry->forwarder &&
                          whisky_pe_rva_is_executable(rva, sections, section_count);
        if (entry->forwarder) {
            const u8 *target;
            size_t target_length;

            if (whisky_pe_string_from_rva(raw, raw_size, sections, section_count,
                                          rva, &target, &target_length))
                return -EINVAL;
            entry->forward_target = kmemdup_nul(target, target_length, GFP_KERNEL);
            if (!entry->forward_target)
                return -ENOMEM;
        }
    }
    if (name_count) {
        size_t names_offset;
        size_t ordinals_offset;

        if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                                  names_rva, (size_t)name_count * 4,
                                  &names_offset) ||
            whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                                  ordinals_rva, (size_t)name_count * 2,
                                  &ordinals_offset))
            return -EINVAL;
        for (index = 0; index < name_count; ++index) {
            const u8 *name;
            size_t name_length;
            u32 name_rva = get_unaligned_le32(raw + names_offset + index * 4);
            u16 ordinal_index = get_unaligned_le16(raw + ordinals_offset + index * 2);

            if (ordinal_index >= function_count ||
                whisky_pe_string_from_rva(raw, raw_size, sections, section_count,
                                          name_rva, &name, &name_length))
                return -EINVAL;
            image->exports[ordinal_index].name = kmemdup_nul(name, name_length,
                                                              GFP_KERNEL);
            if (!image->exports[ordinal_index].name)
                return -ENOMEM;
        }
    }
    return 0;
}

static int whisky_pe_record_import(struct whisky_nt_image *image,
                                   u32 iat_rva, const u8 *module_name,
                                   size_t module_length, const u8 *symbol_name,
                                   size_t symbol_length, u16 ordinal,
                                   bool by_ordinal)
{
    struct whisky_nt_import_record *record;

    if (image->import_record_count >= image->import_count)
        return -EOVERFLOW;
    record = &image->imports[image->import_record_count++];
    record->owner = image;
    record->iat_rva = iat_rva;
    record->module_name = kmemdup_nul(module_name, module_length, GFP_KERNEL);
    if (!record->module_name)
        return -ENOMEM;
    if (symbol_name) {
        record->symbol_name = kmemdup_nul(symbol_name, symbol_length,
                                          GFP_KERNEL);
        if (!record->symbol_name)
            return -ENOMEM;
    }
    record->ordinal = ordinal;
    record->by_ordinal = by_ordinal;
    return 0;
}

static bool whisky_module_name_equal(const char *left, const u8 *right,
                                     size_t right_length)
{
    size_t index;
    size_t left_length;

    if (!left)
        return false;
    left_length = strlen(left);
    if (left_length == right_length + 4 &&
        !strcasecmp(left + right_length, ".exe"))
        left_length = right_length;
    for (index = 0; index < left_length; ++index) {
        u8 value;

        if (index >= right_length)
            return false;
        value = right[index];
        if (value >= 'a' && value <= 'z')
            value -= 'a' - 'A';
        if (left[index] >= 'a' && left[index] <= 'z') {
            if (value != left[index] - ('a' - 'A'))
                return false;
        } else if (value != left[index]) {
            return false;
        }
    }
    return index == right_length;
}

static struct whisky_nt_image_export *whisky_image_find_export(
    struct whisky_nt_image *image, const u8 *name, size_t length,
    u16 ordinal, bool by_ordinal)
{
    u32 index;

    if (!image)
        return NULL;
    if (by_ordinal) {
        for (index = 0; index < image->export_count; ++index)
            if (image->exports[index].ordinal == ordinal)
                return image->exports + index;
        return NULL;
    }
    for (index = 0; index < image->export_count; ++index) {
        struct whisky_nt_image_export *entry = &image->exports[index];

        if (entry->name && whisky_module_name_equal(entry->name, name, length))
            return entry;
    }
    return NULL;
}

static int whisky_image_add_dependency(struct whisky_nt_image *image,
                                       struct whisky_nt_image *provider)
{
    struct whisky_nt_image **dependencies;
    u32 index;

    for (index = 0; index < image->dependency_count; ++index)
        if (image->dependencies[index] == provider)
            return 0;
    dependencies = krealloc_array(image->dependencies,
                                  image->dependency_count + 1,
                                  sizeof(*dependencies), GFP_KERNEL);
    if (!dependencies)
        return -ENOMEM;
    if (!whisky_image_get(provider))
        return -ENOENT;
    atomic_inc(&provider->execution_users);
    image->dependencies = dependencies;
    image->dependencies[image->dependency_count++] = provider;
    return 0;
}

static void *whisky_pe_find_provider_export_locked(
    struct whisky_nt_image *image, const u8 *module_name,
    size_t module_length, const u8 *symbol_name, size_t symbol_length,
    u16 ordinal, bool by_ordinal, unsigned int depth)
{
    struct whisky_nt_image *provider;
    struct whisky_nt_image_export *entry;
    void *target = NULL;
    if (depth > 8)
        return NULL;
    if (whisky_module_name_equal("ext-ms-win-ntos-ksr-l1-1-3.dll",
                                 module_name, module_length))
        return whisky_pe_find_ksr_export(symbol_name, symbol_length,
                                         ordinal, by_ordinal);
    if (whisky_module_name_equal("ext-ms-win-ntos-ksr-l1-1-3",
                                 module_name, module_length))
        return whisky_pe_find_ksr_export(symbol_name, symbol_length,
                                         ordinal, by_ordinal);
    list_for_each_entry(provider, &whisky_nt_images, node) {
        if (!provider->module_name ||
            !whisky_module_name_equal(provider->module_name, module_name,
                                      module_length))
            continue;
        entry = whisky_image_find_export(provider, symbol_name, symbol_length,
                                         ordinal, by_ordinal);
        if (!entry || !entry->rva)
            break;
        if (whisky_image_add_dependency(image, provider))
            break;
        if (entry->forwarder) {
            const char *separator = strchr(entry->forward_target, '.');

            if (!separator)
                break;
            target = whisky_pe_find_provider_export_locked(
                image, (const u8 *)entry->forward_target,
                separator - entry->forward_target,
                (const u8 *)separator + 1,
                strlen(separator + 1), 0, false, depth + 1);
        } else if (provider->export_provider && provider->module_name &&
                   !strcmp(provider->module_name, "ntoskrnl.exe")) {
            if (entry->function && entry->name)
                target = whisky_pe_find_export(
                    (const u8 *)entry->name, strlen(entry->name));
            if (!target && entry->function)
                target = whisky_nt_unimplemented_import;
            else if (!entry->function && entry->name)
                target = whisky_pe_find_data_export(
                    (const u8 *)entry->name, strlen(entry->name));
        } else if (provider->executable) {
            target = (u8 *)provider->mapping + entry->rva;
        }
        break;
    }
    return target;
}

static void *whisky_pe_find_provider_export(struct whisky_nt_image *image,
                                            const u8 *module_name,
                                            size_t module_length,
                                            const u8 *symbol_name,
                                            size_t symbol_length,
                                            u16 ordinal, bool by_ordinal)
{
    void *target;

    mutex_lock(&whisky_nt_image_lock);
    target = whisky_pe_find_provider_export_locked(
        image, module_name, module_length, symbol_name, symbol_length,
        ordinal, by_ordinal, 0);
    mutex_unlock(&whisky_nt_image_lock);
    return target;
}

static bool whisky_pe_target_is_executable_image(void *target)
{
    struct whisky_nt_image *provider;
    bool found = false;
    unsigned long address = (unsigned long)target;

    rcu_read_lock();
    list_for_each_entry_rcu(provider, &whisky_nt_images, node) {
        unsigned long base = (unsigned long)provider->mapping;

        if (!provider->executable || address < base ||
            address - base >= provider->mapped_size)
            continue;
        found = true;
        break;
    }
    rcu_read_unlock();
    return found;
}

static int whisky_pe_create_import_thunk(struct whisky_nt_image *image,
                                         void *target, void **thunk_out)
{
    static const u8 thunk_prefix[] = {
        0xf3, 0x0f, 0x1e, 0xfa, /* ENDBR64 */
        0x48, 0xb8,             /* movabs target, %rax */
    };
    size_t capacity;
    size_t offset;
    unsigned int index;
    u8 *code;
    int result;

    if (!target || !image->import_count ||
        image->import_count > (SIZE_MAX / 16))
        return -EINVAL;
    if (!image->thunk_mapping) {
        capacity = (size_t)image->import_count * 16;
        image->thunk_mapped_size = PAGE_ALIGN(capacity);
        image->thunk_page_count = image->thunk_mapped_size >> PAGE_SHIFT;
        image->thunk_pages = kcalloc(image->thunk_page_count,
                                     sizeof(*image->thunk_pages), GFP_KERNEL);
        if (!image->thunk_pages)
            return -ENOMEM;
        for (index = 0; index < image->thunk_page_count; ++index) {
            image->thunk_pages[index] = alloc_page(GFP_KERNEL | __GFP_ZERO);
            if (!image->thunk_pages[index])
                return -ENOMEM;
        }
        image->thunk_mapping = vmap(image->thunk_pages,
                                    image->thunk_page_count, VM_MAP,
                                    PAGE_KERNEL);
        if (!image->thunk_mapping)
            return -ENOMEM;
    }
    if (image->thunk_count >= image->import_count)
        return -EOVERFLOW;
    offset = (size_t)image->thunk_count++ * 16;
    code = (u8 *)image->thunk_mapping + offset;
    memcpy(code, thunk_prefix, sizeof(thunk_prefix));
    put_unaligned((u64)(unsigned long)target, (u64 *)(code + 6));
    code[14] = 0x50; /* push %rax */
    code[15] = 0xc3; /* ret */
    *thunk_out = code;
    result = 0;
    return result;
}

static int whisky_pe_bind_imports(struct whisky_nt_image *image,
                                  const u8 *raw, size_t raw_size,
                                  const struct whisky_pe_section_view *sections,
                                  unsigned int section_count, u32 import_rva,
                                  u32 import_size, u32 image_size)
{
    size_t descriptor_offset;
    unsigned int descriptor_index;

    image->resolved_imports = 0;
    image->unresolved_imports = 0;
    if (!import_size)
        return 0;
    if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                              import_rva, import_size, &descriptor_offset))
        return -EINVAL;
    for (descriptor_index = 0; descriptor_index < import_size / 20;
         ++descriptor_index) {
        u32 lookup_rva = get_unaligned_le32(raw + descriptor_offset +
                                            descriptor_index * 20);
        u32 name_rva = get_unaligned_le32(raw + descriptor_offset +
                                          descriptor_index * 20 + 12);
        u32 address_rva = get_unaligned_le32(raw + descriptor_offset +
                                             descriptor_index * 20 + 16);
        size_t lookup_offset;
        size_t module_name_length;
        const u8 *module_name;
        unsigned int thunk_index;

        if (!lookup_rva && !name_rva && !address_rva)
            return 0;
        if (!lookup_rva)
            lookup_rva = address_rva;
        if (!lookup_rva || !name_rva)
            return -EINVAL;
        if (whisky_pe_string_from_rva(raw, raw_size, sections, section_count,
                                      name_rva, &module_name,
                                      &module_name_length))
            return -EINVAL;
        if (whisky_pe_rva_to_file(raw, raw_size, sections, section_count,
                                  lookup_rva, sizeof(u64), &lookup_offset))
            return -EINVAL;
        if (!address_rva)
            address_rva = lookup_rva;
        for (thunk_index = 0; thunk_index < image_size / sizeof(u64);
             ++thunk_index) {
            u64 thunk;
            u32 name_entry_rva;
            size_t thunk_offset = lookup_offset + thunk_index * sizeof(u64);
            size_t iat_rva = address_rva + thunk_index * sizeof(u64);
            size_t import_name_length = 0;
            const u8 *import_name = NULL;
            void *target = NULL;
            bool data_import = false;
            bool by_ordinal = false;
            u16 ordinal = 0;

            if (!whisky_pe_range_ok(thunk_offset, sizeof(thunk), raw_size))
                return -EINVAL;
            thunk = get_unaligned_le64(raw + thunk_offset);
            if (!thunk)
                break;
            if (thunk & BIT_ULL(63)) {
                by_ordinal = true;
                ordinal = thunk & 0xffff;
                if (whisky_pe_record_import(image, iat_rva, module_name,
                                            module_name_length, NULL, 0,
                                            ordinal, true))
                    return -ENOMEM;
            } else {
                if (thunk > U32_MAX - 2)
                    return -EINVAL;
                name_entry_rva = (u32)thunk;
                if (whisky_pe_string_from_rva(raw, raw_size, sections,
                                              section_count, name_entry_rva + 2,
                                              &import_name,
                                              &import_name_length))
                    return -EINVAL;
                if (whisky_pe_record_import(image, iat_rva, module_name,
                                            module_name_length, import_name,
                                            import_name_length, 0, false))
                    return -ENOMEM;
            }
            if (whisky_module_name_equal("ntoskrnl.exe", module_name,
                                         module_name_length)) {
                if (!by_ordinal && image->kernel_image) {
                    data_import = whisky_pe_known_data_export(import_name,
                                                               import_name_length);
                    target = data_import ?
                        whisky_pe_find_data_export(import_name, import_name_length) :
                        whisky_pe_find_export(import_name, import_name_length);
                }
                if (!target) {
                    struct whisky_nt_image *kernel_exports;
                    struct whisky_nt_image_export *entry = NULL;

                    mutex_lock(&whisky_nt_image_lock);
                    list_for_each_entry(kernel_exports, &whisky_nt_images,
                                        node) {
                        if (!kernel_exports->export_provider ||
                            !whisky_module_name_equal(kernel_exports->module_name,
                                                      module_name,
                                                      module_name_length))
                            continue;
                        entry = whisky_image_find_export(
                            kernel_exports, import_name, import_name_length,
                            ordinal, by_ordinal);
                        break;
                    }
                    if (entry && entry->function) {
                        if (entry->name)
                            target = whisky_pe_find_export(
                                (const u8 *)entry->name,
                                strlen(entry->name));
                        if (!target)
                            target = whisky_nt_unimplemented_import;
                    } else if (entry && !entry->function) {
                        data_import = true;
                        if (entry->name)
                            target = whisky_pe_find_data_export(
                                (const u8 *)entry->name, strlen(entry->name));
                    }
                    mutex_unlock(&whisky_nt_image_lock);
                }
            } else {
                target = whisky_pe_find_provider_export(
                    image, module_name, module_name_length,
                    by_ordinal ? NULL : import_name,
                    by_ordinal ? 0 : import_name_length,
                    ordinal, by_ordinal);
            }
            if (!target) {
                ++image->unresolved_imports;
                if (READ_ONCE(whisky_pool_diagnostics))
                    pr_info("whisky_ntmm: unresolved PE import %.*s!%.*s in %s\n",
                            (int)module_name_length, module_name,
                            (int)import_name_length,
                            import_name ? import_name : (const u8 *)"",
                            image->module_name ?: "<unnamed>");
                continue;
            }
            if (!data_import && whisky_pe_target_is_executable_image(target)) {
                void *call_thunk;

                if (whisky_pe_create_import_thunk(image, target,
                                                  &call_thunk))
                    return -ENOMEM;
                target = call_thunk;
            }
            if (image->kernel_image && !by_ordinal &&
                READ_ONCE(whisky_pool_diagnostics) &&
                (whisky_pe_ascii_equal(import_name, import_name_length,
                                       "IoCreateSymbolicLink") ||
                 whisky_pe_ascii_equal(import_name, import_name_length,
                                       "IoGetBootDiskInformationLite")))
                pr_info("whisky_ntmm: bound %.*s target=%px iat_rva=%zx\n",
                        (int)import_name_length, import_name, target, iat_rva);
            if (!whisky_pe_range_ok(iat_rva, sizeof(u64), image_size))
                return -EINVAL;
            WRITE_ONCE(*(u64 *)((u8 *)image->mapping + iat_rva),
                       (u64)(unsigned long)target);
            image->imports[image->import_record_count - 1].implemented =
                target != whisky_nt_unimplemented_import;
            ++image->resolved_imports;
        }
        if (thunk_index == image_size / sizeof(u64))
            return -EINVAL;
    }
    return 0;
}

static int whisky_copy_module_name(const struct whisky_ntmm_pe_load *request,
                                   char **name)
{
    char *copy;

    *name = NULL;
    if (!request->module_name)
        return 0;
    if (!request->module_name_length || request->module_name_length > 255)
        return -EINVAL;
    copy = kmalloc(request->module_name_length + 1, GFP_KERNEL);
    if (!copy)
        return -ENOMEM;
    if (copy_from_user(copy, (void __user *)(unsigned long)request->module_name,
                       request->module_name_length)) {
        kfree(copy);
        return -EFAULT;
    }
    copy[request->module_name_length] = 0;
    if (memchr(copy, '\0', request->module_name_length)) {
        kfree(copy);
        return -EINVAL;
    }
    for (u32 index = 0; index < request->module_name_length; ++index)
        if (copy[index] >= 'A' && copy[index] <= 'Z')
            copy[index] += 'a' - 'A';
    *name = copy;
    return 0;
}

static int whisky_copy_image_path(const struct whisky_ntmm_pe_load *request,
                                  const char *module_name, char **image_path)
{
    char *copy;
    size_t length;

    *image_path = NULL;
    if (!request->image_path) {
        *image_path = kstrdup(module_name ?: "", GFP_KERNEL);
        return *image_path ? 0 : -ENOMEM;
    }
    length = request->image_path_length;
    if (!length || length > 1023)
        return -EINVAL;
    copy = memdup_user_nul((void __user *)(unsigned long)request->image_path,
                           length);
    if (IS_ERR(copy))
        return PTR_ERR(copy);
    if (memchr(copy, '\0', length)) {
        kfree(copy);
        return -EINVAL;
    }
    *image_path = copy;
    return 0;
}

static int whisky_load_nt_image(const struct whisky_ntmm_pe_load *request,
                                struct whisky_ntmm_pe_load *response)
{
    struct whisky_nt_image *image;
    struct whisky_pe_section_view *sections = NULL;
    u8 *raw;
    size_t pe_offset;
    size_t optional_offset;
    size_t section_offset;
    size_t raw_offset;
    u32 image_size;
    u32 headers_size;
    u32 section_alignment;
    u32 file_alignment;
    u32 import_rva;
    u32 import_size;
    u32 export_rva;
    u32 export_size;
    u32 reloc_rva;
    u32 reloc_size;
    u32 exception_rva;
    u32 exception_size;
    u16 optional_size;
    u16 section_count;
    u16 machine;
    u16 magic;
    u32 entry_rva;
    u64 preferred_base;
    unsigned int index;
    int result;

    memset(response, 0, sizeof(*response));
    if (!request->image || !request->size || request->size > WHISKY_NTMM_PE_MAX_SIZE ||
        request->flags & ~(WHISKY_NTMM_PE_ALLOW_UNRESOLVED |
                           WHISKY_NTMM_PE_KERNEL_IMAGE |
                           WHISKY_NTMM_PE_USER_IMAGE |
                           WHISKY_NTMM_PE_EXECUTABLE |
                           WHISKY_NTMM_PE_EXPORT_PROVIDER) ||
        request->reserved4 ||
        (request->image_path && !request->image_path_length) ||
        (!request->image_path && request->image_path_length) ||
        (request->flags & (WHISKY_NTMM_PE_KERNEL_IMAGE |
                           WHISKY_NTMM_PE_USER_IMAGE)) ==
            (WHISKY_NTMM_PE_KERNEL_IMAGE | WHISKY_NTMM_PE_USER_IMAGE) ||
        ((request->flags & WHISKY_NTMM_PE_EXPORT_PROVIDER) &&
         !request->module_name) ||
        READ_ONCE(whisky_cfg_user_override) < -1 ||
        READ_ONCE(whisky_cfg_user_override) > 1)
        return -EINVAL;
    raw = vmalloc(request->size);
    if (!raw)
        return -ENOMEM;
    if (copy_from_user(raw, (void __user *)(unsigned long)request->image,
                       request->size)) {
        vfree(raw);
        return -EFAULT;
    }
    if (request->size < 0x40 || get_unaligned_le16(raw) != 0x5a4d) {
        result = -ENOEXEC;
        goto out_raw;
    }
    pe_offset = get_unaligned_le32(raw + 0x3c);
    if (!whisky_pe_range_ok(pe_offset, 24, request->size) ||
        get_unaligned_le32(raw + pe_offset) != 0x00004550) {
        result = -ENOEXEC;
        goto out_raw;
    }
    machine = get_unaligned_le16(raw + pe_offset + 4);
    section_count = get_unaligned_le16(raw + pe_offset + 6);
    optional_size = get_unaligned_le16(raw + pe_offset + 20);
    optional_offset = pe_offset + 24;
    if (machine != 0x8664 || !section_count ||
        section_count > WHISKY_NTMM_PE_MAX_SECTIONS || optional_size < 240 ||
        !whisky_pe_range_ok(optional_offset, optional_size, request->size)) {
        result = -ENOEXEC;
        goto out_raw;
    }
    sections = kcalloc(section_count, sizeof(*sections), GFP_KERNEL);
    if (!sections) {
        result = -ENOMEM;
        goto out_raw;
    }
    magic = get_unaligned_le16(raw + optional_offset);
    if (magic != 0x20b || get_unaligned_le32(raw + optional_offset + 108) <
                                WHISKY_NTMM_PE_DIRECTORY_COUNT) {
        result = -ENOEXEC;
        goto out_raw;
    }
    entry_rva = get_unaligned_le32(raw + optional_offset + 16);
    preferred_base = get_unaligned_le64(raw + optional_offset + 24);
    image_size = get_unaligned_le32(raw + optional_offset + 56);
    headers_size = get_unaligned_le32(raw + optional_offset + 60);
    section_alignment = get_unaligned_le32(raw + optional_offset + 32);
    file_alignment = get_unaligned_le32(raw + optional_offset + 36);
    if (!image_size || image_size > WHISKY_NTMM_PE_MAX_SIZE ||
        image_size > UINT_MAX - PAGE_SIZE || headers_size > image_size ||
        !section_alignment || !file_alignment ||
        (section_alignment & (section_alignment - 1)) ||
        (file_alignment & (file_alignment - 1)) ||
        file_alignment > section_alignment ||
        !whisky_pe_range_ok(0, headers_size, request->size)) {
        result = -ENOEXEC;
        goto out_raw;
    }
    import_rva = get_unaligned_le32(raw + optional_offset + 112 +
                                    WHISKY_NTMM_PE_IMPORT_DIRECTORY * 8);
    import_size = get_unaligned_le32(raw + optional_offset + 112 +
                                     WHISKY_NTMM_PE_IMPORT_DIRECTORY * 8 + 4);
    export_rva = get_unaligned_le32(raw + optional_offset + 112 +
                                    WHISKY_NTMM_PE_EXPORT_DIRECTORY * 8);
    export_size = get_unaligned_le32(raw + optional_offset + 112 +
                                     WHISKY_NTMM_PE_EXPORT_DIRECTORY * 8 + 4);
    reloc_rva = get_unaligned_le32(raw + optional_offset + 112 +
                                   WHISKY_NTMM_PE_BASERELOC_DIRECTORY * 8);
    reloc_size = get_unaligned_le32(raw + optional_offset + 112 +
                                    WHISKY_NTMM_PE_BASERELOC_DIRECTORY * 8 + 4);
    exception_rva = get_unaligned_le32(raw + optional_offset + 112 +
                                       WHISKY_NTMM_PE_EXCEPTION_DIRECTORY * 8);
    exception_size = get_unaligned_le32(raw + optional_offset + 112 +
                                        WHISKY_NTMM_PE_EXCEPTION_DIRECTORY * 8 + 4);
    section_offset = optional_offset + optional_size;
    if (!whisky_pe_range_ok(section_offset,
                            (size_t)section_count * 40, request->size)) {
        result = -ENOEXEC;
        goto out_raw;
    }
    /* Keep this explicit even though kcalloc currently zeroes the array.
     * The section parser is also used by validation helpers that may be
     * changed to reuse storage, so the whole counted allocation is the
     * invariant rather than the pointer size. */
    memset(sections, 0, (size_t)section_count * sizeof(*sections));
    for (index = 0; index < section_count; ++index) {
        size_t section_file_offset = section_offset + index * 40;
        u32 virtual_size = get_unaligned_le32(raw + section_file_offset + 8);
        u32 virtual_address = get_unaligned_le32(raw + section_file_offset + 12);
        u32 raw_size = get_unaligned_le32(raw + section_file_offset + 16);
        u32 raw_pointer = get_unaligned_le32(raw + section_file_offset + 20);

        if ((virtual_address && virtual_address % section_alignment) ||
            (raw_size && raw_pointer % file_alignment) ||
            (raw_size && raw_pointer < headers_size) ||
            (u64)virtual_address + virtual_size > image_size ||
            (u64)virtual_address + raw_size > image_size ||
            (u64)raw_pointer + raw_size > request->size) {
            result = -ENOEXEC;
            goto out_raw;
        }
        if ((u64)virtual_address + max(virtual_size, raw_size) > image_size ||
            !whisky_pe_range_ok(raw_pointer, raw_size, request->size)) {
            result = -ENOEXEC;
            goto out_raw;
        }
        sections[index].virtual_address = virtual_address;
        sections[index].virtual_size = virtual_size;
        sections[index].raw_size = raw_size;
        sections[index].raw_offset = raw_pointer;
        sections[index].characteristics =
            get_unaligned_le32(raw + section_file_offset + 36);
    }
    for (index = 0; index < section_count; ++index) {
        u64 start = sections[index].virtual_address;
        u64 end = start + max(sections[index].virtual_size,
                              sections[index].raw_size);

        if (end <= start)
            continue;
        for (unsigned int other = index + 1; other < section_count; ++other) {
            u64 other_start = sections[other].virtual_address;
            u64 other_end = other_start +
                max(sections[other].virtual_size, sections[other].raw_size);

            if (other_end > other_start && start < other_end &&
                other_start < end) {
                result = -ENOEXEC;
                goto out_raw;
            }
        }
    }
    image = kzalloc(sizeof(*image), GFP_KERNEL);
    if (!image) {
        result = -ENOMEM;
        goto out_raw;
    }
    INIT_WORK(&image->deferred_free_work, whisky_deferred_free_nt_image);
    refcount_set(&image->refs, 1);
    image->export_provider = !!(request->flags & WHISKY_NTMM_PE_EXPORT_PROVIDER);
    result = whisky_copy_module_name(request, &image->module_name);
    if (result)
        goto out_image;
    result = whisky_copy_image_path(request, image->module_name,
                                    &image->image_path);
    if (result)
        goto out_image;
    image->image_size = image_size;
    image->mapped_size = PAGE_ALIGN(image_size);
    image->kernel_image = !!(request->flags & WHISKY_NTMM_PE_KERNEL_IMAGE);
    image->entry_executable = whisky_pe_entry_is_executable(
        entry_rva, sections, section_count);
    image->page_count = image->mapped_size >> PAGE_SHIFT;
    image->pages = kcalloc(image->page_count, sizeof(*image->pages), GFP_KERNEL);
    if (!image->pages) {
        result = -ENOMEM;
        goto out_image;
    }
    for (index = 0; index < image->page_count; ++index) {
        image->pages[index] = alloc_page(GFP_KERNEL | __GFP_ZERO);
        if (!image->pages[index]) {
            result = -ENOMEM;
            goto out_image;
        }
    }
    image->mapping = vmap(image->pages, image->page_count, VM_MAP,
                          PAGE_KERNEL);
    if (!image->mapping) {
        result = -ENOMEM;
        goto out_image;
    }
    memset(image->mapping, 0, image->mapped_size);
    memcpy(image->mapping, raw, headers_size);
    for (index = 0; index < section_count; ++index) {
        if (!sections[index].raw_size)
            continue;
        raw_offset = sections[index].raw_offset;
        memcpy((u8 *)image->mapping + sections[index].virtual_address,
               raw + raw_offset, sections[index].raw_size);
    }
    if (request->flags & WHISKY_NTMM_PE_EXECUTABLE)
        result = whisky_pe_apply_relocations(image->mapping, image_size, raw,
                                             request->size, sections, section_count,
                                             reloc_rva, reloc_size, preferred_base);
    else
        result = 0;
    if (result) {
        pr_warn("whisky_ntmm: PE relocation validation failed: %d\n", result);
        goto out_image;
    }
    if (exception_rva || exception_size) {
        if (!exception_rva || !exception_size ||
            whisky_seh_image_register(image->mapping, image->mapped_size,
                                      exception_rva, exception_size)) {
            result = -ENOEXEC;
            goto out_image;
        }
        image->exception_rva = exception_rva;
        image->exception_size = exception_size;
        image->exception_registered = true;
    }
    result = whisky_pe_initialize_security_cookie(
        image->mapping, image_size, raw, request->size, sections,
        section_count, raw + optional_offset, preferred_base,
        &image->security_cookie_initialized);
    if (result)
        goto out_image;
    result = whisky_pe_validate_guard_cf(
        image_size, raw, request->size, sections, section_count,
        raw + optional_offset, preferred_base, &image->guard_cf_count,
        &image->guard_cf_table_rva, &image->guard_cf_stride,
        &image->guard_cf_flags,
        &image->guard_cf_table_validated);
    if (result)
        goto out_image;
    result = whisky_pe_parse_exports(image, raw, request->size, sections,
                                     section_count, export_rva, export_size,
                                     image_size);
    if (result)
        goto out_image;
    if (image->export_provider &&
        strcmp(image->module_name, "ntoskrnl.exe") &&
        !(request->flags & WHISKY_NTMM_PE_EXECUTABLE)) {
        for (index = 0; index < image->export_count; ++index) {
            if (image->exports[index].rva &&
                image->exports[index].function &&
                !image->exports[index].forwarder) {
                result = -ENOEXEC;
                goto out_image;
            }
        }
    }
    result = whisky_pe_install_guard_cf_targets(
        image->mapping, image_size, raw, request->size, sections,
        section_count, raw + optional_offset, preferred_base,
        image->guard_cf_flags,
        whisky_pe_cfg_policy_enabled(request->flags, image->guard_cf_flags),
        &image->guard_cf_targets_installed);
    if (result)
        goto out_image;
    if (image->export_provider &&
        !strcmp(image->module_name, "ntoskrnl.exe")) {
        image->import_count = 0;
    } else {
        result = whisky_pe_count_imports(raw, request->size, sections,
                                         section_count, import_rva, import_size,
                                         image_size, &image->import_count);
        if (result) {
            pr_warn("whisky_ntmm: PE import validation failed: %d\n", result);
            goto out_image;
        }
    }
    if (image->import_count) {
        image->imports = kcalloc(image->import_count,
                                 sizeof(*image->imports), GFP_KERNEL);
        if (!image->imports) {
            result = -ENOMEM;
            goto out_image;
        }
    }
    if (!(image->export_provider &&
          !strcmp(image->module_name, "ntoskrnl.exe"))) {
        result = whisky_pe_bind_imports(image, raw, request->size, sections,
                                        section_count, import_rva, import_size,
                                        image_size);
        if (result && result != -EOPNOTSUPP) {
            pr_warn("whisky_ntmm: PE import binding failed: %d\n", result);
            goto out_image;
        }
    }
    image->unresolved_imports = image->import_count - image->resolved_imports;
    if ((request->flags & WHISKY_NTMM_PE_EXECUTABLE) &&
        image->unresolved_imports) {
        result = -EOPNOTSUPP;
        goto out_image;
    }
    if (image->unresolved_imports &&
        !(image->export_provider &&
          !strcmp(image->module_name, "ntoskrnl.exe")) &&
        !(request->flags & WHISKY_NTMM_PE_ALLOW_UNRESOLVED)) {
        result = -EOPNOTSUPP;
        goto out_image;
    }
    result = whisky_pe_apply_thunk_permissions(image);
    if (result)
        goto out_image;
    if (request->flags & WHISKY_NTMM_PE_EXECUTABLE) {
        result = whisky_pe_apply_permissions(image, sections, section_count);
        if (result)
            goto out_image;
        image->executable = true;
    }
    image->id = atomic64_inc_return(&whisky_nt_image_id);
    image->preferred_base = preferred_base;
    image->entry_rva = entry_rva;
    image->machine = machine;
    mutex_lock(&whisky_nt_image_lock);
    if (image->export_provider) {
        struct whisky_nt_image *loaded;

        list_for_each_entry(loaded, &whisky_nt_images, node) {
            if (loaded->export_provider && loaded->module_name &&
                whisky_module_name_equal(loaded->module_name,
                                         (const u8 *)image->module_name,
                                         strlen(image->module_name))) {
                mutex_unlock(&whisky_nt_image_lock);
                result = -EEXIST;
                goto out_image;
            }
        }
    }
    spin_lock_irq(&whisky_nt_image_callback_lock);
    image->published = true;
    list_add_tail_rcu(&image->node, &whisky_nt_images);
    spin_unlock_irq(&whisky_nt_image_callback_lock);
    mutex_unlock(&whisky_nt_image_lock);
    response->image_id = image->id;
    response->entry_rva = image->entry_rva;
    response->image_base = (u64)(unsigned long)image->mapping;
    response->mapped_size = image->mapped_size;
    response->import_count = image->import_count;
    response->unresolved_imports = image->unresolved_imports;
    response->resolved_imports = image->resolved_imports;
    response->executable = image->executable;
    response->machine = image->machine;
    response->security_cookie_initialized =
        image->security_cookie_initialized;
    response->guard_cf_count = image->guard_cf_count;
    response->guard_cf_table_rva = image->guard_cf_table_rva;
    response->guard_cf_table_validated = image->guard_cf_table_validated;
    response->guard_cf_targets_installed = image->guard_cf_targets_installed;
    response->export_provider = image->export_provider;
    response->export_count = image->export_count;
    kfree(sections);
    vfree(raw);
    return 0;
out_image:
    whisky_free_nt_image(image);
out_raw:
    kfree(sections);
    vfree(raw);
    return result;
}

static int whisky_unload_nt_image(u64 id)
{
    struct whisky_nt_image *image;

    mutex_lock(&whisky_nt_image_lock);
    list_for_each_entry(image, &whisky_nt_images, node) {
        if (image->id == id) {
            spin_lock_irq(&whisky_nt_image_callback_lock);
            if (atomic_read(&image->callback_users) ||
                atomic_read(&image->execution_users)) {
                pr_err("whisky_ntmm: PE unload busy module=%s callbacks=%d execution=%d refs=%d\n",
                       image->module_name,
                       atomic_read(&image->callback_users),
                       atomic_read(&image->execution_users),
                       refcount_read(&image->refs));
                spin_unlock_irq(&whisky_nt_image_callback_lock);
                mutex_unlock(&whisky_nt_image_lock);
                return -EBUSY;
            }
            image->published = false;
            list_del_rcu(&image->node);
            spin_unlock_irq(&whisky_nt_image_callback_lock);
            mutex_unlock(&whisky_nt_image_lock);
            whisky_image_put(image);
            return 0;
        }
    }
    mutex_unlock(&whisky_nt_image_lock);
    return -ENOENT;
}

static void whisky_unload_all_nt_images(void)
{
    struct whisky_nt_image *image;

    for (;;) {
        mutex_lock(&whisky_nt_image_lock);
        if (list_empty(&whisky_nt_images)) {
            mutex_unlock(&whisky_nt_image_lock);
            return;
        }
        image = list_first_entry(&whisky_nt_images, struct whisky_nt_image,
                                 node);
        spin_lock_irq(&whisky_nt_image_callback_lock);
        WARN_ON_ONCE(atomic_read(&image->callback_users));
        image->published = false;
        list_del_rcu(&image->node);
        spin_unlock_irq(&whisky_nt_image_callback_lock);
        mutex_unlock(&whisky_nt_image_lock);
        whisky_image_put(image);
    }
}

static void whisky_unload_all_nt_section_views(void)
{
    struct whisky_nt_section_view *view;

    for (;;) {
        mutex_lock(&whisky_nt_section_view_lock);
        if (list_empty(&whisky_nt_section_views)) {
            mutex_unlock(&whisky_nt_section_view_lock);
            return;
        }
        view = list_first_entry(&whisky_nt_section_views,
                                struct whisky_nt_section_view, node);
        refcount_inc(&view->refs);
        mutex_unlock(&whisky_nt_section_view_lock);
        mmu_notifier_unregister(&view->notifier, view->mm);
        flush_work(&view->release_work);
        whisky_nt_section_view_put(view);
    }
}

static int whisky_nt_stack_argument(const struct pt_regs *regs,
                                    unsigned int index, unsigned long *value)
{
    unsigned long address;

    if (index < 4)
        return -EINVAL;
    address = regs->sp + 0x28UL + (index - 4) * sizeof(unsigned long);
    return copy_from_user(value, (void __user *)address, sizeof(*value))
               ? -EFAULT : 0;
}

static int whisky_nt_page_protection(unsigned long protection)
{
    switch (protection & 0xffUL) {
    case 0x01UL:
        return PROT_NONE;
    case WHISKY_NT_PAGE_READONLY:
        return PROT_READ;
    case WHISKY_NT_PAGE_READWRITE:
        return PROT_READ | PROT_WRITE;
    case WHISKY_NT_PAGE_WRITECOPY:
        return PROT_READ | PROT_WRITE;
    case WHISKY_NT_PAGE_EXECUTE:
        return PROT_EXEC;
    case WHISKY_NT_PAGE_EXECUTE_READ:
        return PROT_READ | PROT_EXEC;
    case WHISKY_NT_PAGE_EXECUTE_READWRITE:
        return PROT_READ | PROT_WRITE | PROT_EXEC;
    case WHISKY_NT_PAGE_EXECUTE_WRITECOPY:
        return PROT_READ | PROT_WRITE | PROT_EXEC;
    default:
        return -EINVAL;
    }
}

static int whisky_nt_section_required_access(unsigned long protection)
{
    switch (protection & 0xffUL) {
    case 0x01UL:
    case WHISKY_NT_PAGE_READONLY:
        return 0x4; /* SECTION_MAP_READ */
    case WHISKY_NT_PAGE_READWRITE:
        return 0x2; /* SECTION_MAP_WRITE */
    case WHISKY_NT_PAGE_WRITECOPY:
        return 0x4;
    case WHISKY_NT_PAGE_EXECUTE:
        return 0x8; /* SECTION_MAP_EXECUTE */
    case WHISKY_NT_PAGE_EXECUTE_READ:
        return 0xc; /* SECTION_MAP_READ | SECTION_MAP_EXECUTE */
    case WHISKY_NT_PAGE_EXECUTE_READWRITE:
        return 0xa; /* SECTION_MAP_WRITE | SECTION_MAP_EXECUTE */
    case WHISKY_NT_PAGE_EXECUTE_WRITECOPY:
        return 0xc;
    default:
        return -EINVAL;
    }
}

static int whisky_nt_commit_section_range(struct file *file, u64 offset,
                                          u64 size)
{
    int result;

    file_start_write(file);
    result = vfs_fallocate(file, FALLOC_FL_KEEP_SIZE, offset, size);
    file_end_write(file);
    return result;
}

static void whisky_nt_section_view_put(struct whisky_nt_section_view *view)
{
    if (refcount_dec_and_test(&view->refs))
        kfree(view);
}

static void whisky_nt_section_view_release_work(struct work_struct *work)
{
    struct whisky_nt_section_view *view =
        container_of(work, struct whisky_nt_section_view, release_work);

    mmu_notifier_synchronize();
    mmdrop(view->mm);
    whisky_object_put(view->section);
    whisky_nt_section_view_put(view);
    module_put(THIS_MODULE);
}

static void whisky_nt_section_view_release(struct mmu_notifier *notifier,
                                           struct mm_struct *mm)
{
    struct whisky_nt_section_view *view =
        container_of(notifier, struct whisky_nt_section_view, notifier);

    (void)mm;
    mutex_lock(&whisky_nt_section_view_lock);
    if (view->linked) {
        view->linked = false;
        list_del_init(&view->node);
        schedule_work(&view->release_work);
    }
    mutex_unlock(&whisky_nt_section_view_lock);
}

static const struct mmu_notifier_ops whisky_nt_section_view_notifier_ops = {
    .release = whisky_nt_section_view_release,
};

static unsigned long whisky_nt_unmap_view(unsigned long address)
{
    struct whisky_nt_section_view *view;
    int result;

    mutex_lock(&whisky_nt_section_view_lock);
    list_for_each_entry(view, &whisky_nt_section_views, node) {
        if (view->mm == current->mm && view->address == address) {
            refcount_inc(&view->refs);
            mutex_unlock(&whisky_nt_section_view_lock);
            result = vm_munmap(view->address, view->size);
            if (!result)
                mmu_notifier_unregister(&view->notifier, view->mm);
            whisky_nt_section_view_put(view);
            return result ? WHISKY_NT_STATUS_INVALID_PARAMETER :
                WHISKY_NT_STATUS_SUCCESS;
        }
    }
    mutex_unlock(&whisky_nt_section_view_lock);
    return WHISKY_NT_STATUS_INVALID_PARAMETER;
}

static int whisky_initialize_namespace(void)
{
    whisky_nt_root = kzalloc(sizeof(*whisky_nt_root), GFP_KERNEL);
    if (!whisky_nt_root)
        return -ENOMEM;
    refcount_set(&whisky_nt_root->refs, 1);
    atomic_set(&whisky_nt_root->handles, 0);
    INIT_WORK(&whisky_nt_root->destroy_work, whisky_object_destroy_work);
    whisky_nt_root->destroy = NULL;
    whisky_nt_root->type = WHISKY_NT_OBJECT_DIRECTORY;
    whisky_nt_root->permanent = true;
    INIT_LIST_HEAD(&whisky_nt_root->namespace_node);
    INIT_LIST_HEAD(&whisky_nt_root->children);
    INIT_LIST_HEAD(&whisky_nt_root->native_owner_node);
    INIT_LIST_HEAD(&whisky_nt_root->native_children);
    INIT_LIST_HEAD(&whisky_nt_root->teardown_node);
    INIT_LIST_HEAD(&whisky_nt_root->native_node);
    INIT_LIST_HEAD(&whisky_nt_root->permanent_node);
    return 0;
}

static struct whisky_nt_object *whisky_namespace_find_child_locked(
    struct whisky_nt_object *parent, const u16 *name, u16 name_length,
    bool case_insensitive)
{
    struct whisky_nt_object *object;

    if (!whisky_object_is_directory(parent))
        return NULL;
    list_for_each_entry(object, &parent->children, namespace_node) {
        if (case_insensitive
                ? whisky_name_equal(object->name, object->name_length,
                                    name, name_length)
                : object->name_length == name_length &&
                  !memcmp(object->name, name, name_length))
            return object;
    }
    return NULL;
}

static struct whisky_nt_object *whisky_namespace_unpublish_locked(
    struct whisky_nt_object *object)
{
    struct whisky_nt_object *parent;

    if (!object->namespace_published)
        return NULL;
    parent = object->parent;
    object->namespace_published = false;
    object->parent = NULL;
    list_del_init(&object->namespace_node);
    return parent;
}

/* Drop temporary, empty namespace ancestors without releasing under lock. */
static void whisky_prune_namespace_chain(struct whisky_nt_object *object)
{
    struct whisky_nt_object *cursor = whisky_object_get(object);

    while (cursor) {
        struct whisky_nt_object *parent = NULL;

        mutex_lock(&whisky_nt_namespace_lock);
        if (cursor != whisky_nt_root && cursor->namespace_published &&
            !cursor->permanent && atomic_read(&cursor->handles) == 0 &&
            !cursor->pnp_link_users &&
            list_empty(&cursor->children)) {
            parent = whisky_namespace_unpublish_locked(cursor);
            if (parent)
                refcount_inc(&parent->refs);
        }
        mutex_unlock(&whisky_nt_namespace_lock);

        if (!parent) {
            whisky_object_put(cursor);
            break;
        }
        whisky_object_put(cursor); /* namespace reference */
        whisky_object_put(parent); /* child structural reference */
        whisky_object_put(cursor); /* this traversal's reference */
        cursor = parent; /* traversal reference acquired under the lock */
    }
}

static void whisky_release_object_handle(struct whisky_nt_object *object)
{
    bool prune;
    bool last_handle;

    mutex_lock(&whisky_nt_namespace_lock);
    last_handle = atomic_dec_and_test(&object->handles);
    prune = last_handle && !object->permanent;
    mutex_unlock(&whisky_nt_namespace_lock);
    if (last_handle && object->type == WHISKY_NT_OBJECT_FILE &&
        object->file_create_succeeded && !object->file_cleanup_complete) {
        whisky_file_dispatch_irp(object, 0x12, 0x404, 0, 0, 0);
        object->file_cleanup_complete = true;
    }
    if (prune)
        whisky_prune_namespace_chain(object);
    whisky_object_put(object);
}

static void whisky_namespace_publish_locked(struct whisky_nt_object *object,
                                            struct whisky_nt_object *parent,
                                            u16 *name, u16 name_length,
                                            bool permanent)
{
    object->name = name;
    object->name_length = name_length;
    object->parent = parent;
    whisky_object_set_permanent_locked(object, permanent);
    list_add_tail(&object->namespace_node, &parent->children);
    object->namespace_published = true;
    refcount_inc(&object->refs);
    refcount_inc(&parent->refs);
}

/* The permanence reference keeps unnamed permanent objects alive too. */
static bool whisky_object_set_permanent_locked(
    struct whisky_nt_object *object, bool permanent)
{
    if (object->permanent == permanent)
        return false;
    object->permanent = permanent;
    if (permanent) {
        refcount_inc(&object->refs);
        list_add_tail(&object->permanent_node, &whisky_nt_permanent_objects);
        object->permanent_reference = true;
        return false;
    }
    if (object->permanent_reference) {
        list_del_init(&object->permanent_node);
        object->permanent_reference = false;
        return true;
    }
    return false;
}

static struct whisky_nt_object *whisky_registry_namespace_key_from(
    struct whisky_nt_object *root, const u16 *path, u16 path_length,
    bool create)
{
    struct whisky_nt_path_component *components;
    struct whisky_nt_object *cursor = root ? root : whisky_nt_root;
    unsigned int count;
    bool absolute;
    int result;

    components = kmalloc_array(WHISKY_NT_MAX_PATH_COMPONENTS,
                               sizeof(*components), GFP_KERNEL);
    if (!components)
        return NULL;
    result = whisky_split_path(path, path_length, components, &count,
                               &absolute);
    if (result || absolute == !!root || !count) {
        kfree(components);
        return NULL;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    for (unsigned int index = 0; index < count; ++index) {
        struct whisky_nt_path_component component = components[index];
        struct whisky_nt_object *child = whisky_namespace_find_child_locked(
            cursor, component.data, component.length, true);

        if (child && child->type == WHISKY_NT_OBJECT_SYMBOLIC_LINK) {
            child = whisky_lookup_path_locked(cursor, &components[index],
                                              1, true, true, 0);
            if (!child)
                goto fail;
        }

        if (!child && create) {
            struct whisky_registry_key *key;
            struct whisky_nt_object *object;
            u16 *name = kmemdup(component.data, component.length, GFP_KERNEL);

            if (!name)
                goto fail;
            key = kzalloc(sizeof(*key), GFP_KERNEL);
            object = whisky_alloc_native_object(WHISKY_NT_OBJECT_KEY,
                                                NULL, 0, NULL);
            if (!key || !object) {
                kfree(key);
                kfree(name);
                if (object)
                    whisky_object_put(object);
                goto fail;
            }
            whisky_namespace_publish_locked(object, cursor, name,
                                             component.length, true);
            key->object = object;
            list_add_tail(&key->node, &whisky_registry_key_objects);
            child = object;
        }
        if (!whisky_object_is_directory(child))
            goto fail;
        cursor = child;
    }
    if (cursor->type != WHISKY_NT_OBJECT_KEY)
        goto fail;
    whisky_object_get(cursor);
    mutex_unlock(&whisky_nt_namespace_lock);
    kfree(components);
    return cursor;
fail:
    mutex_unlock(&whisky_nt_namespace_lock);
    kfree(components);
    return NULL;
}

static struct whisky_nt_object *whisky_registry_namespace_key(
    const u16 *path, u16 path_length, bool create)
{
    return whisky_registry_namespace_key_from(NULL, path, path_length, create);
}

static void whisky_registry_namespace_cleanup(void)
{
    struct whisky_registry_key *key, *next;
    LIST_HEAD(retired);

    mutex_lock(&whisky_nt_namespace_lock);
    list_for_each_entry_safe_reverse(key, next, &whisky_registry_key_objects,
                                     node) {
        struct whisky_nt_object *object = key->object;
        key->parent = whisky_namespace_unpublish_locked(object);

        list_del(&key->node);
        list_add_tail(&key->node, &retired);
    }
    mutex_unlock(&whisky_nt_namespace_lock);
    list_for_each_entry_safe(key, next, &retired, node) {
        list_del(&key->node);
        if (key->parent)
            whisky_object_put(key->parent);
        whisky_object_put(key->object);
        whisky_object_put(key->object);
        kfree(key);
    }
    whisky_registry_root_key = NULL;
}

static struct whisky_nt_object *whisky_create_kernel_directory(
    const u16 *name, u16 name_length)
{
    struct whisky_nt_object *object;
    u16 *name_copy;

    name_copy = kmemdup(name, name_length, GFP_KERNEL);
    if (!name_copy)
        return NULL;
    object = whisky_alloc_native_object(WHISKY_NT_OBJECT_DIRECTORY, NULL, 0,
                                        NULL);
    if (!object) {
        kfree(name_copy);
        return NULL;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    if (whisky_namespace_find_child_locked(whisky_nt_root, name, name_length,
                                           true)) {
        mutex_unlock(&whisky_nt_namespace_lock);
        whisky_object_put(object);
        kfree(name_copy);
        return NULL;
    }
    whisky_namespace_publish_locked(object, whisky_nt_root, name_copy,
                                    name_length, true);
    mutex_unlock(&whisky_nt_namespace_lock);
    return object;
}

static struct whisky_nt_object *whisky_create_kernel_namespace_link(
    const u16 *name, u16 name_length, const u16 *target, u16 target_length)
{
    struct whisky_nt_object *object;
    u16 *name_copy = kmemdup(name, name_length, GFP_KERNEL);
    u16 *target_copy = kmemdup(target, target_length, GFP_KERNEL);

    if (!name_copy || !target_copy) {
        kfree(name_copy);
        kfree(target_copy);
        return NULL;
    }
    object = whisky_alloc_native_object(WHISKY_NT_OBJECT_SYMBOLIC_LINK,
                                        NULL, 0, NULL);
    if (!object) {
        kfree(name_copy);
        kfree(target_copy);
        return NULL;
    }
    object->target = target_copy;
    object->target_length = target_length;
    mutex_lock(&whisky_nt_namespace_lock);
    if (whisky_namespace_find_child_locked(whisky_nt_root, name, name_length,
                                           true)) {
        mutex_unlock(&whisky_nt_namespace_lock);
        whisky_object_put(object);
        kfree(name_copy);
        return NULL;
    }
    whisky_namespace_publish_locked(object, whisky_nt_root, name_copy,
                                    name_length, true);
    mutex_unlock(&whisky_nt_namespace_lock);
    return object;
}

static int whisky_initialize_kernel_namespace(void)
{
    static const u16 device_name[] = { 'D', 'e', 'v', 'i', 'c', 'e' };
    static const u16 driver_name[] = { 'D', 'r', 'i', 'v', 'e', 'r' };
    static const u16 dos_name[] = { '?', '?' };
    static const u16 dos_devices_name[] = {
        'D', 'o', 's', 'D', 'e', 'v', 'i', 'c', 'e', 's'
    };
    static const u16 dos_target[] = { '\\', '?', '?' };
    struct whisky_nt_driver_object_layout *pnp_driver;
    struct whisky_nt_driver_extension_layout *pnp_extension;
    struct whisky_nt_object *pnp_object;

    whisky_nt_device_directory = whisky_create_kernel_directory(
        device_name, sizeof(device_name));
    if (!whisky_nt_device_directory)
        return -ENOMEM;
    whisky_nt_driver_directory = whisky_create_kernel_directory(
        driver_name, sizeof(driver_name));
    if (!whisky_nt_driver_directory)
        goto fail_namespace;
    whisky_nt_dos_directory = whisky_create_kernel_directory(
        dos_name, sizeof(dos_name));
    if (!whisky_nt_dos_directory)
        goto fail_namespace;
    whisky_nt_dos_devices_alias = whisky_create_kernel_namespace_link(
        dos_devices_name, sizeof(dos_devices_name), dos_target,
        sizeof(dos_target));
    if (!whisky_nt_dos_devices_alias)
        goto fail_namespace;
    pnp_driver = kzalloc(WHISKY_NT_DRIVER_ALLOCATION_SIZE, GFP_KERNEL);
    if (!pnp_driver)
        goto fail_namespace;
    pnp_driver->type = 4;
    pnp_driver->size = WHISKY_NT_DRIVER_OBJECT_SIZE;
    pnp_driver->flags = 4;
    pnp_driver->driver_extension = (u8 *)pnp_driver +
                                   WHISKY_NT_DRIVER_OBJECT_SIZE;
    pnp_extension = pnp_driver->driver_extension;
    pnp_extension->driver_object = pnp_driver;
    pnp_object = whisky_alloc_native_object(WHISKY_NT_OBJECT_DRIVER,
                                            pnp_driver,
                                            WHISKY_NT_DRIVER_ALLOCATION_SIZE,
                                            NULL);
    if (!pnp_object) {
        kfree(pnp_driver);
        goto fail_namespace;
    }
    pnp_object->native_creation_reference = true;
    mutex_lock(&whisky_nt_native_lock);
    whisky_publish_native_object_locked(pnp_object);
    mutex_unlock(&whisky_nt_native_lock);
    whisky_nt_pnp_driver_object = pnp_object;
    return 0;

fail_namespace:
    whisky_destroy_kernel_namespace();
    return -ENOMEM;
}

static void whisky_destroy_kernel_namespace(void)
{
    struct whisky_nt_object *directories[] = {
        whisky_nt_device_directory, whisky_nt_driver_directory,
        whisky_nt_dos_directory
    };

    if (whisky_nt_dos_devices_alias) {
        struct whisky_nt_object *parent;
        bool drop_permanent_reference;

        mutex_lock(&whisky_nt_namespace_lock);
        parent = whisky_namespace_unpublish_locked(
            whisky_nt_dos_devices_alias);
        drop_permanent_reference = whisky_object_set_permanent_locked(
            whisky_nt_dos_devices_alias, false);
        mutex_unlock(&whisky_nt_namespace_lock);
        if (parent) {
            whisky_object_put(parent);
            whisky_object_put(whisky_nt_dos_devices_alias);
        }
        if (drop_permanent_reference)
            whisky_object_put(whisky_nt_dos_devices_alias);
        whisky_object_put(whisky_nt_dos_devices_alias);
        whisky_nt_dos_devices_alias = NULL;
    }

    if (whisky_nt_pnp_driver_object) {
        struct whisky_nt_object *pnp_driver = whisky_nt_pnp_driver_object;

        for (;;) {
            struct whisky_nt_object *device;

            mutex_lock(&whisky_nt_native_lock);
            if (list_empty(&pnp_driver->native_children)) {
                mutex_unlock(&whisky_nt_native_lock);
                break;
            }
            device = list_first_entry(&pnp_driver->native_children,
                                      struct whisky_nt_object,
                                      native_owner_node);
            whisky_object_get(device);
            mutex_unlock(&whisky_nt_native_lock);
            whisky_nt_IoDeleteDevice_impl(device->native_body);
            whisky_object_put(device);
        }
        mutex_lock(&whisky_nt_native_lock);
        WRITE_ONCE(pnp_driver->native_delete_pending, true);
        pnp_driver->native_creation_reference = false;
        if (!list_empty(&pnp_driver->native_node))
            list_del_init(&pnp_driver->native_node);
        mutex_unlock(&whisky_nt_native_lock);
        whisky_object_put(pnp_driver);
        whisky_nt_pnp_driver_object = NULL;
    }

    for (unsigned int index = 0; index < ARRAY_SIZE(directories); ++index) {
        struct whisky_nt_object *directory = directories[index];
        struct whisky_nt_object *parent;
        bool drop_permanent_reference;

        if (!directory)
            continue;
        mutex_lock(&whisky_nt_namespace_lock);
        if (!list_empty(&directory->children))
            pr_warn("whisky_ntmm: refusing namespace teardown with live children\n");
        parent = whisky_namespace_unpublish_locked(directory);
        drop_permanent_reference =
            whisky_object_set_permanent_locked(directory, false);
        mutex_unlock(&whisky_nt_namespace_lock);
        if (parent) {
            whisky_object_put(parent);
            whisky_object_put(directory);
        }
        if (drop_permanent_reference)
            whisky_object_put(directory);
        whisky_object_put(directory);
    }
    whisky_nt_device_directory = NULL;
    whisky_nt_driver_directory = NULL;
    whisky_nt_dos_directory = NULL;
}


static int whisky_copy_unicode_string_ex(unsigned long user_string,
                                         u16 **buffer, u16 *length,
                                         bool allow_empty)
{
    struct whisky_nt_unicode_string string;
    u16 *copy;

    if (!user_string || copy_from_user(&string,
                                      (void __user *)user_string,
                                      sizeof(string)))
        return -EFAULT;
    if ((!allow_empty && !string.length) || (string.length & 1) ||
        string.length > string.maximum_length || string.length > 0x7ffe ||
        (!string.buffer && string.length))
        return -EINVAL;
    copy = kmalloc(string.length + sizeof(u16), GFP_KERNEL);
    if (!copy)
        return -ENOMEM;
    if (string.length && copy_from_user(copy,
                       (void __user *)(unsigned long)string.buffer,
                       string.length)) {
        kfree(copy);
        return -EFAULT;
    }
    copy[string.length / sizeof(u16)] = 0;
    *buffer = copy;
    *length = string.length;
    return 0;
}

static int whisky_copy_unicode_string(unsigned long user_string,
                                      u16 **buffer, u16 *length)
{
    return whisky_copy_unicode_string_ex(user_string, buffer, length, false);
}

static int whisky_copy_kernel_unicode_string(
    const struct whisky_nt_kernel_unicode_string *source,
    u16 **buffer, u16 *length)
{
    u16 *copy;

    if (!source || (!source->buffer && source->length) ||
        (source->length & 1) || source->length > source->maximum_length ||
        source->length > 0x7ffe)
        return -EINVAL;
    copy = kmalloc(source->length + sizeof(u16), GFP_KERNEL);
    if (!copy)
        return -ENOMEM;
    if (source->length)
        memcpy(copy, source->buffer, source->length);
    copy[source->length / sizeof(u16)] = 0;
    *buffer = copy;
    *length = source->length;
    return 0;
}

static void whisky_registry_callback_put(
    struct whisky_registry_callback *callback)
{
    if (!refcount_dec_and_test(&callback->refs))
        return;
    whisky_image_release_callback(callback->callback_image);
    whisky_object_put(callback->driver_object);
    kfree(callback->altitude);
    kfree(callback);
}

static int whisky_registry_compare_altitude(
    const u16 *left, u16 left_length, const u16 *right, u16 right_length)
{
    u16 left_index = 0, right_index = 0;

    while (left_index < left_length && right_index < right_length) {
        u16 left_end = left_index, right_end = right_index;
        bool left_numeric = left[left_index] >= '0' && left[left_index] <= '9';
        bool right_numeric = right[right_index] >= '0' &&
                             right[right_index] <= '9';

        if (left_numeric && right_numeric) {
            u16 left_significant, right_significant;

            while (left_end < left_length && left[left_end] >= '0' &&
                   left[left_end] <= '9')
                ++left_end;
            while (right_end < right_length && right[right_end] >= '0' &&
                   right[right_end] <= '9')
                ++right_end;
            left_significant = left_index;
            right_significant = right_index;
            while (left_significant < left_end - 1 &&
                   left[left_significant] == '0')
                ++left_significant;
            while (right_significant < right_end - 1 &&
                   right[right_significant] == '0')
                ++right_significant;
            if (left_end - left_significant != right_end - right_significant)
                return left_end - left_significant <
                       right_end - right_significant ? -1 : 1;
            for (u16 digit = 0; digit < left_end - left_significant; ++digit) {
                u16 left_digit = left[left_significant + digit];
                u16 right_digit = right[right_significant + digit];

                if (left_digit != right_digit)
                    return left_digit < right_digit ? -1 : 1;
            }
        } else if (left[left_index] != right[right_index]) {
            return left[left_index] < right[right_index] ? -1 : 1;
        } else {
            left_end = left_index + 1;
            right_end = right_index + 1;
        }
        left_index = left_end;
        right_index = right_end;
    }
    if (left_index == left_length && right_index == right_length)
        return 0;
    return left_index == left_length ? -1 : 1;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_CmRegisterCallbackEx(
    void *routine, const struct whisky_nt_kernel_unicode_string *altitude_arg,
    void *driver_body, void *context, u64 *cookie_output, void *reserved)
{
    struct whisky_registry_callback *callback, *existing;
    struct whisky_nt_object *driver;
    u64 cookie;
    int result;

    if (!routine)
        return WHISKY_NT_STATUS_INVALID_PARAMETER_1;
    if (!altitude_arg)
        return WHISKY_NT_STATUS_INVALID_PARAMETER_2;
    if (!cookie_output)
        return WHISKY_NT_STATUS_INVALID_PARAMETER_5;
    if (reserved)
        return WHISKY_NT_STATUS_INVALID_PARAMETER_6;
    if (whisky_copy_to_kernel_nofault(cookie_output, &(u64){0}, sizeof(u64)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    callback = kzalloc(sizeof(*callback), GFP_KERNEL);
    if (!callback)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    result = whisky_copy_kernel_unicode_string(altitude_arg,
                                                &callback->altitude,
                                                &callback->altitude_length);
    if (result || !callback->altitude_length) {
        kfree(callback->altitude);
        kfree(callback);
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_INVALID_PARAMETER_2;
    }
    driver = whisky_reference_native_body(driver_body,
                                         WHISKY_NT_OBJECT_DRIVER);
    if (!driver) {
        kfree(callback->altitude);
        kfree(callback);
        return WHISKY_NT_STATUS_INVALID_PARAMETER_3;
    }
    INIT_LIST_HEAD(&callback->node);
    refcount_set(&callback->refs, 1);
    atomic_set(&callback->active, 0);
    init_waitqueue_head(&callback->rundown);
    callback->driver_object = driver;
    callback->callback = routine;
    callback->context = context;
    if (!whisky_image_claim_callback(routine, &callback->callback_image)) {
        whisky_registry_callback_put(callback);
        return WHISKY_NT_STATUS_INVALID_PARAMETER_4;
    }
    mutex_lock(&whisky_nt_native_lock);
    if (driver->native_unloading || driver->native_delete_pending) {
        mutex_unlock(&whisky_nt_native_lock);
        whisky_registry_callback_put(callback);
        return WHISKY_NT_STATUS_INVALID_PARAMETER_3;
    }
    mutex_lock(&whisky_registry_callback_lock);
    list_for_each_entry(existing, &whisky_registry_callbacks, node) {
        int compare = whisky_registry_compare_altitude(
            existing->altitude, existing->altitude_length,
            callback->altitude, callback->altitude_length);

        if (!compare) {
            mutex_unlock(&whisky_registry_callback_lock);
            mutex_unlock(&whisky_nt_native_lock);
            whisky_registry_callback_put(callback);
            return 0xc01c0011U;
        }
        if (compare > 0) {
            list_add_tail(&callback->node, &existing->node);
            goto inserted;
        }
    }
    list_add_tail(&callback->node, &whisky_registry_callbacks);
inserted:
    cookie = atomic64_inc_return(&whisky_registry_callback_sequence);
    if (!cookie)
        cookie = atomic64_inc_return(&whisky_registry_callback_sequence);
    callback->cookie = cookie;
    mutex_unlock(&whisky_registry_callback_lock);
    mutex_unlock(&whisky_nt_native_lock);
    if (whisky_copy_to_kernel_nofault(cookie_output, &cookie,
                                      sizeof(cookie))) {
        mutex_lock(&whisky_registry_callback_lock);
        callback->removed = true;
        list_del_init(&callback->node);
        mutex_unlock(&whisky_registry_callback_lock);
        whisky_registry_callback_put(callback);
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_CmUnRegisterCallback(u64 cookie)
{
    struct whisky_registry_callback *callback;
    struct whisky_registry_callback_scope *scope;
    bool self_unregister = false;

    mutex_lock(&whisky_registry_callback_lock);
    list_for_each_entry(callback, &whisky_registry_callbacks, node) {
        if (callback->cookie != cookie)
            continue;
        callback->removed = true;
        list_del_init(&callback->node);
        list_for_each_entry(scope, &whisky_registry_callback_scopes, node) {
            if (scope->task == current && scope->callback == callback) {
                self_unregister = true;
                break;
            }
        }
        mutex_unlock(&whisky_registry_callback_lock);
        if (!self_unregister)
            wait_event(callback->rundown,
                       !atomic_read(&callback->active));
        whisky_registry_callback_put(callback);
        return WHISKY_NT_STATUS_SUCCESS;
    }
    mutex_unlock(&whisky_registry_callback_lock);
    return WHISKY_NT_STATUS_INVALID_PARAMETER;
}

static u32 whisky_registry_notify_callbacks(u32 notify_class,
                                            void *argument)
{
    struct whisky_registry_callback **snapshot = NULL;
    struct whisky_registry_callback *callback;
    unsigned int count = 0, index = 0;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    mutex_lock(&whisky_registry_callback_lock);
    list_for_each_entry(callback, &whisky_registry_callbacks, node)
        ++count;
    if (count)
        snapshot = kcalloc(count, sizeof(*snapshot), GFP_KERNEL);
    if (count && !snapshot) {
        mutex_unlock(&whisky_registry_callback_lock);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    list_for_each_entry(callback, &whisky_registry_callbacks, node) {
        refcount_inc(&callback->refs);
        atomic_inc(&callback->active);
        snapshot[index++] = callback;
    }
    mutex_unlock(&whisky_registry_callback_lock);

    for (unsigned int i = 0; i < index; ++i) {
        struct whisky_registry_callback_scope scope = {
            .task = current,
            .callback = snapshot[i],
        };

        callback = snapshot[i];
        mutex_lock(&whisky_registry_callback_lock);
        list_add(&scope.node, &whisky_registry_callback_scopes);
        mutex_unlock(&whisky_registry_callback_lock);
        status = whisky_call_nt_registry_callback(callback->callback,
                                                   notify_class, argument,
                                                   callback->context);
        mutex_lock(&whisky_registry_callback_lock);
        list_del(&scope.node);
        mutex_unlock(&whisky_registry_callback_lock);
        if (atomic_dec_and_test(&callback->active))
            wake_up_all(&callback->rundown);
        whisky_registry_callback_put(callback);
        snapshot[i] = NULL;
        if (notify_class < 15 && status != WHISKY_NT_STATUS_SUCCESS)
            break;
        status = WHISKY_NT_STATUS_SUCCESS;
    }
    for (unsigned int i = 0; i < index; ++i) {
        if (!snapshot[i])
            continue;
        if (atomic_dec_and_test(&snapshot[i]->active))
            wake_up_all(&snapshot[i]->rundown);
        whisky_registry_callback_put(snapshot[i]);
    }
    kfree(snapshot);
    return status;
}

static void whisky_registry_unregister_driver_callbacks(
    struct whisky_nt_object *driver)
{
    for (;;) {
        struct whisky_registry_callback *callback, *matched = NULL;

        mutex_lock(&whisky_registry_callback_lock);
        list_for_each_entry(callback, &whisky_registry_callbacks, node) {
            if (callback->driver_object != driver)
                continue;
            callback->removed = true;
            list_del_init(&callback->node);
            matched = callback;
            break;
        }
        mutex_unlock(&whisky_registry_callback_lock);
        if (!matched)
            return;
        wait_event(matched->rundown, !atomic_read(&matched->active));
        whisky_registry_callback_put(matched);
    }
}

static u32 WHISKY_NT_MS_ABI whisky_nt_invalid_device_request(void *device,
                                                              void *irp)
{
    (void)device;
    WRITE_ONCE(*(u32 *)((u8 *)irp + 0x30),
               WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST);
    whisky_nt_IofCompleteRequest(irp, 0);
    return WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
}

static void whisky_destroy_native_driver(struct whisky_nt_object *object)
{
    struct whisky_nt_driver_object_layout *driver = object->native_body;
    struct whisky_nt_driver_extension_layout *extension;

    whisky_registry_unregister_driver_callbacks(object);

    if (driver) {
        extension = driver->driver_extension;
        if (extension)
            kfree(extension->service_key_name.buffer);
        kfree(driver->driver_name.buffer);
    }
}

static struct whisky_nt_image *whisky_find_image_get(u64 image_id)
{
    struct whisky_nt_image *image;

    mutex_lock(&whisky_nt_image_lock);
    list_for_each_entry(image, &whisky_nt_images, node) {
        if (image->id == image_id && whisky_image_get(image)) {
            mutex_unlock(&whisky_nt_image_lock);
            return image;
        }
    }
    mutex_unlock(&whisky_nt_image_lock);
    return NULL;
}

static struct whisky_nt_image *whisky_find_image_containing_get(
    unsigned long address)
{
    struct whisky_nt_image *image;

    mutex_lock(&whisky_nt_image_lock);
    list_for_each_entry(image, &whisky_nt_images, node) {
        unsigned long base = (unsigned long)image->mapping;

        if (address >= base && address - base < image->mapped_size &&
            whisky_image_get(image)) {
            mutex_unlock(&whisky_nt_image_lock);
            return image;
        }
    }
    mutex_unlock(&whisky_nt_image_lock);
    return NULL;
}

static struct whisky_nt_image *whisky_nt_get_kernel_image_for_ip(
    unsigned long address)
{
    struct whisky_nt_image *image;
    struct whisky_nt_image *found = NULL;

    rcu_read_lock();
    list_for_each_entry_rcu(image, &whisky_nt_images, node) {
        unsigned long base = (unsigned long)image->mapping;

        if (READ_ONCE(image->published) && READ_ONCE(image->kernel_image) &&
            READ_ONCE(image->executable) && address >= base &&
            address - base < READ_ONCE(image->mapped_size) &&
            whisky_image_get(image)) {
            found = image;
            break;
        }
    }
    rcu_read_unlock();
    return found;
}

static u32 whisky_nt_float_exception_status(u32 pending, bool xmm)
{
    if (pending & 0x01)
        return 0xc0000090; /* STATUS_FLOAT_INVALID_OPERATION */
    if (pending & 0x04)
        return 0xc000008e; /* STATUS_FLOAT_DIVIDE_BY_ZERO */
    if (!xmm && (pending & 0x40))
        return 0xc0000092; /* STATUS_FLOAT_STACK_CHECK */
    if (pending & 0x02)
        return 0xc0000090;
    if (pending & 0x08)
        return 0xc0000091; /* STATUS_FLOAT_OVERFLOW */
    if (pending & 0x10)
        return 0xc0000093; /* STATUS_FLOAT_UNDERFLOW */
    if (pending & 0x20)
        return 0xc000008f; /* STATUS_FLOAT_INEXACT_RESULT */
    return 0;
}

static void whisky_nt_set_register_value(struct pt_regs *regs,
                                        unsigned int index, u64 value)
{
    switch (index) {
    case 0: regs->ax = value; break;
    case 1: regs->cx = value; break;
    case 2: regs->dx = value; break;
    case 3: regs->bx = value; break;
    case 4: regs->sp = value; break;
    case 5: regs->bp = value; break;
    case 6: regs->si = value; break;
    case 7: regs->di = value; break;
    case 8: regs->r8 = value; break;
    case 9: regs->r9 = value; break;
    case 10: regs->r10 = value; break;
    case 11: regs->r11 = value; break;
    case 12: regs->r12 = value; break;
    case 13: regs->r13 = value; break;
    case 14: regs->r14 = value; break;
    case 15: regs->r15 = value; break;
    }
}

static bool whisky_nt_emulate_kpcr_current_thread_load(
    struct pt_regs *regs, unsigned long fault_address)
{
    struct whisky_task_context *task_context;
    struct whisky_nt_object *thread_object;
    u8 instruction[9];
    unsigned int reg;
    u64 thread_body;
    unsigned long gs_base;
    bool handled = false;

    if (copy_from_kernel_nofault(instruction, (void *)instruction_pointer(regs),
                                 sizeof(instruction))) {
        pr_info("whisky_ntmm: cannot read GS fault instruction rip=%px\n",
                (void *)instruction_pointer(regs));
        return false;
    }
    pr_emerg("whisky_ntmm: GS fault decode rip=%px address=%px bytes=%*phN\n",
            (void *)instruction_pointer(regs), (void *)fault_address,
            (int)sizeof(instruction), instruction);
    if (instruction[0] != 0x65 || (instruction[1] & 0xf8) != 0x48 ||
        !(instruction[1] & 0x08) || instruction[2] != 0x8b ||
        instruction[3] != 0x04 || instruction[4] != 0x25 ||
        get_unaligned_le32(instruction + 5) != 0x188) {
        pr_emerg("whisky_ntmm: GS page-fault instruction mismatch %*phN\n",
                (int)sizeof(instruction), instruction);
        return false;
    }

    reg = ((instruction[3] >> 3) & 7) | ((instruction[1] & 4) ? 8 : 0);
    if (reg == 4)
        return false;
    rdmsrq(MSR_GS_BASE, gs_base);
    if (fault_address != gs_base + 0x188)
        return false;

    rcu_read_lock();
    task_context = whisky_find_task_context_rcu(current);
    thread_object = task_context ? READ_ONCE(task_context->thread_object) : NULL;
    thread_body = thread_object ? (unsigned long)thread_object->native_body : 0;
    rcu_read_unlock();
    pr_emerg("whisky_ntmm: GS fault context=%px thread_object=%px body=%px task=%px\n",
            task_context, thread_object, (void *)thread_body, current);
    if (!thread_body) {
        pr_info("whisky_ntmm: KPCR.CurrentThread context=%px thread_object=%px body=%px task=%px\n",
                task_context, thread_object,
                thread_object ? thread_object->native_body : NULL, current);
        return false;
    }

    pr_info("whisky_ntmm: emulating KPCR.CurrentThread task=%px body=%px\n",
            current, (void *)thread_body);

    whisky_nt_set_register_value(regs, reg, thread_body);
    instruction_pointer_set(regs, instruction_pointer(regs) + sizeof(instruction));
    pr_emerg("whisky_ntmm: KPCR.CurrentThread emulated body=%px register=%u next=%px\n",
            (void *)thread_body, reg,
            (void *)instruction_pointer(regs));
    handled = true;
    return handled;
}

static int whisky_nt_die_notifier(struct notifier_block *block,
                                  unsigned long event, void *data)
{
    struct die_args *args = data;
    struct whisky_seh_context *context;
    struct whisky_seh_exception_record record = {};
    struct whisky_nt_image *image;
    struct whisky_task_context *task_context;
    struct whisky_nt_xstate_frame *xstate_frame = NULL;
    struct pt_regs *regs;
    void *context_allocation;
    struct whisky_seh_context_ex *context_ex;
    u8 *xstate_chunk;
    size_t context_allocation_size;
    size_t xstate_length = 0;
    u8 *xstate_area = NULL;
    unsigned long fault_address = 0;
    u32 exception_code;
    bool xmm_exception = false;
    u32 live_mxcsr = 0;
    u16 live_fp_control = 0;
    u16 live_fp_status = 0;
    u64 xstate_mask = 0;

    (void)block;
    if (!args || !args->regs || user_mode(args->regs))
        return NOTIFY_DONE;
    regs = args->regs;
    if (event == DIE_DEBUG) {
        exception_code = WHISKY_NT_STATUS_SINGLE_STEP;
    } else if (event == DIE_PAGE_FAULT || event == DIE_GPF ||
               event == DIE_OOPS) {
        exception_code = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        fault_address = (event == DIE_PAGE_FAULT || event == DIE_OOPS)
                            ? read_cr2() : 0;
        record.parameter_count = 2;
        record.information[0] = event == DIE_PAGE_FAULT
                                    ? (args->err & 0x10) ? 8 :
                                      (args->err & 0x2) ? 1 : 0
                                    : 0;
        record.information[1] = fault_address;
    } else switch (args->trapnr) {
    case 0: /* #DE */
        exception_code = WHISKY_NT_STATUS_INTEGER_DIVIDE_BY_ZERO;
        break;
    case 1: /* #DB */
        exception_code = WHISKY_NT_STATUS_SINGLE_STEP;
        break;
    case 3: /* #BP */
        exception_code = WHISKY_NT_STATUS_BREAKPOINT;
        break;
    case 4: /* #OF */
        exception_code = 0xc0000095; /* STATUS_INTEGER_OVERFLOW */
        break;
    case 5: /* #BR */
        exception_code = 0xc000008c; /* STATUS_ARRAY_BOUNDS_EXCEEDED */
        break;
    case 6: /* #UD */
        exception_code = WHISKY_NT_STATUS_ILLEGAL_INSTRUCTION;
        break;
    case 17: /* #AC */
        exception_code = WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT;
        break;
    case 16: /* #MF */
        exception_code = 0;
        break;
    case 19: /* #XM */
        exception_code = 0;
        xmm_exception = true;
        break;
    case 21: /* #CP */
        exception_code = 0x80000033; /* STATUS_CONTROL_PROTECTION_VIOLATION */
        break;
    default:
        return NOTIFY_DONE;
    }

    if (args->trapnr == 16 || args->trapnr == 19) {
        asm volatile("stmxcsr %0" : "=m"(live_mxcsr));
        asm volatile("fnstcw %0" : "=m"(live_fp_control));
        asm volatile("fnstsw %0" : "=m"(live_fp_status));
    }

    image = whisky_nt_get_kernel_image_for_ip(instruction_pointer(regs));
    if (!image)
        return NOTIFY_DONE;
    if (event == DIE_PAGE_FAULT) {
        unsigned long gs_base;
        unsigned long kernel_gs_base;
        unsigned long gs_value = 0;
        struct page *gs_page;
        int gs_probe_status;

        rdmsrq(MSR_GS_BASE, gs_base);
        rdmsrq(MSR_KERNEL_GS_BASE, kernel_gs_base);
        gs_page = vmalloc_to_page((void *)gs_base);
        gs_probe_status = copy_from_kernel_nofault(
            &gs_value, (void *)(gs_base + 0x188), sizeof(gs_value));
        pr_emerg("whisky_ntmm: NT image page fault image=%s+0x%lx cr2=%px error=%lx gs=%px pid=%d\n",
                 image->module_name,
                 instruction_pointer(regs) - (unsigned long)image->mapping,
                 (void *)fault_address, args->err, (void *)gs_base,
                 task_pid_nr(current));
        pr_emerg("whisky_ntmm: GS probe current=%px gs_value=%px probe_status=%d gs_page=%px vmalloc=%u kernel_gs=%px cpu_current=%px\n",
                 current, (void *)gs_value, gs_probe_status, gs_page,
                 is_vmalloc_addr((void *)gs_base),
                 (void *)kernel_gs_base,
                 (void *)this_cpu_read(current_task));
        if (whisky_nt_emulate_kpcr_current_thread_load(regs,
                                                       fault_address)) {
            whisky_image_put(image);
            return NOTIFY_STOP;
        }
    }

    rcu_read_lock();
    task_context = whisky_find_task_context_rcu(current);
    if (task_context)
        xstate_frame = READ_ONCE(task_context->driver_xstate);
    if (xstate_frame && xstate_frame->active && !xstate_frame->suspended &&
        xstate_frame->size >= 576 && xstate_frame->area) {
        xstate_mask = xstate_frame->mask;
        xstate_area = xstate_frame->area;
        xstate_length = xstate_frame->size - 512;
    } else {
        xstate_frame = NULL;
    }
    rcu_read_unlock();

    if (!exception_code) {
        u32 pending = xmm_exception
                          ? live_mxcsr & ~((live_mxcsr >> 7) & 0x3f)
                          : live_fp_status & ~(live_fp_control & 0x3f);

        exception_code = whisky_nt_float_exception_status(
            pending & 0x7f, xmm_exception);
        if (!exception_code) {
            whisky_image_put(image);
            return NOTIFY_DONE;
        }
        record.parameter_count = 1;
    }

    context_allocation_size = sizeof(*context);
    if (xstate_frame)
        context_allocation_size += 0x80 + xstate_length;
    context_allocation = kmalloc(context_allocation_size + 63, GFP_ATOMIC);
    if (!context_allocation) {
        whisky_image_put(image);
        return NOTIFY_DONE;
    }
    context = PTR_ALIGN(context_allocation, 64);
    memset(context, 0, context_allocation_size);
    context->context_flags = xstate_frame ? 0x0010004f : 0x0010000f;
    context->eflags = regs->flags;
    context->cs = regs->cs;
    context->ss = regs->ss;
    context->r15 = regs->r15;
    context->r14 = regs->r14;
    context->r13 = regs->r13;
    context->r12 = regs->r12;
    context->rbp = regs->bp;
    context->rbx = regs->bx;
    context->r11 = regs->r11;
    context->r10 = regs->r10;
    context->r9 = regs->r9;
    context->r8 = regs->r8;
    context->rax = regs->ax;
    context->rcx = regs->cx;
    context->rdx = regs->dx;
    context->rsi = regs->si;
    context->rdi = regs->di;
    context->rsp = regs->sp;
    context->rip = regs->ip;
    asm volatile("stmxcsr %0" : "=m"(context->mxcsr));
    if (xstate_frame) {
        whisky_xstate_save_mask(xstate_area, xstate_mask);
        memcpy(context->floating_save, xstate_area,
               sizeof(context->floating_save));
        context_ex = (void *)((u8 *)context + sizeof(*context));
        context_ex->all.offset = -(s32)sizeof(*context);
        context_ex->all.length = sizeof(*context) + 0x80 + xstate_length;
        context_ex->legacy.offset = -(s32)sizeof(*context);
        context_ex->legacy.length = sizeof(*context);
        context_ex->xstate.offset = 0x80;
        context_ex->xstate.length = xstate_length;
        xstate_chunk = (u8 *)context_ex + context_ex->xstate.offset;
        memcpy(xstate_chunk, xstate_area + 512, xstate_length);
    } else {
        context_ex = NULL;
        xstate_chunk = NULL;
        asm volatile("fxsave64 %0" : "=m"(context->floating_save));
    }

    record.code = exception_code;
    record.address = (void *)instruction_pointer(regs);
    if (!whisky_seh_RtlDispatchException(&record, context)) {
        kfree(context_allocation);
        whisky_image_put(image);
        return NOTIFY_DONE;
    }
    regs->r15 = context->r15;
    regs->r14 = context->r14;
    regs->r13 = context->r13;
    regs->r12 = context->r12;
    regs->bp = context->rbp;
    regs->bx = context->rbx;
    regs->r11 = context->r11;
    regs->r10 = context->r10;
    regs->r9 = context->r9;
    regs->r8 = context->r8;
    regs->ax = context->rax;
    regs->cx = context->rcx;
    regs->dx = context->rdx;
    regs->si = context->rsi;
    regs->di = context->rdi;
    regs->sp = context->rsp;
    regs->ip = context->rip;
    regs->flags = context->eflags;
    regs->cs = context->cs;
    regs->ss = context->ss;
    if (xstate_frame && (context->context_flags & 0x40)) {
        memcpy(xstate_area, context->floating_save,
               sizeof(context->floating_save));
        memcpy(xstate_area + 24, &context->mxcsr, sizeof(context->mxcsr));
        memcpy(xstate_area + 512, xstate_chunk, xstate_length);
        whisky_xstate_restore_mask(xstate_area, xstate_mask);
    } else {
        asm volatile("fxrstor64 %0" : : "m"(context->floating_save)
                     : "memory");
    }
    kfree(context_allocation);
    whisky_image_put(image);
    return NOTIFY_STOP;
}

static struct notifier_block whisky_nt_die_notifier_block = {
    .notifier_call = whisky_nt_die_notifier,
};
static unsigned long whisky_page_fault_oops_target;
static struct ftrace_ops whisky_page_fault_oops_ops;
static unsigned long whisky_math_error_target;
static struct ftrace_ops whisky_math_error_ops;

static void notrace whisky_page_fault_oops_replacement(
    struct pt_regs *regs, unsigned long error_code, unsigned long address)
{
    struct die_args args = {
        .regs = regs,
        .err = error_code,
        .trapnr = 14,
    };
    int result;

    result = whisky_nt_die_notifier(&whisky_nt_die_notifier_block,
                                    DIE_PAGE_FAULT, &args);
    if (result == NOTIFY_STOP)
        return;
    whisky_nt_bugcheck(0x7e, instruction_pointer(regs));
}

static void notrace whisky_math_error_replacement(struct pt_regs *regs,
                                                   int trapnr)
{
    struct die_args args = {
        .regs = regs,
        .trapnr = trapnr,
    };

    if (whisky_nt_die_notifier(&whisky_nt_die_notifier_block, DIE_TRAP,
                                &args) != NOTIFY_STOP)
        whisky_nt_bugcheck(0x7e, instruction_pointer(regs));
}

static void whisky_page_fault_oops_ipmodify(unsigned long ip,
                                            unsigned long parent_ip,
                                            struct ftrace_ops *ops,
                                            struct ftrace_regs *fregs)
{
    struct pt_regs *entry_regs;
    struct pt_regs *fault_regs;
    struct whisky_nt_image *image;

    (void)ops;
    if (ip != whisky_page_fault_oops_target ||
        within_module(parent_ip, THIS_MODULE))
        return;
    entry_regs = ftrace_get_regs(fregs);
    if (!entry_regs)
        return;
    fault_regs = (struct pt_regs *)entry_regs->di;
    if (!fault_regs)
        return;
    image = whisky_nt_get_kernel_image_for_ip(
        instruction_pointer(fault_regs));
    if (!image)
        return;
    whisky_image_put(image);
    ftrace_regs_set_instruction_pointer(
        fregs, (unsigned long)whisky_page_fault_oops_replacement);
}

static void whisky_math_error_ipmodify(unsigned long ip,
                                       unsigned long parent_ip,
                                       struct ftrace_ops *ops,
                                       struct ftrace_regs *fregs)
{
    struct pt_regs *entry_regs;
    struct pt_regs *fault_regs;
    struct whisky_nt_image *image;

    (void)ops;
    if (ip != whisky_math_error_target ||
        within_module(parent_ip, THIS_MODULE))
        return;
    entry_regs = ftrace_get_regs(fregs);
    if (!entry_regs || ((int)entry_regs->si != 16 &&
                        (int)entry_regs->si != 19))
        return;
    fault_regs = (struct pt_regs *)entry_regs->di;
    if (!fault_regs)
        return;
    image = whisky_nt_get_kernel_image_for_ip(
        instruction_pointer(fault_regs));
    if (!image)
        return;
    whisky_image_put(image);
    ftrace_regs_set_instruction_pointer(
        fregs, (unsigned long)whisky_math_error_replacement);
}

static int whisky_register_page_fault_oops_hook(void)
{
    static unsigned char function[] = "page_fault_oops";
    struct kprobe probe = { .symbol_name = "page_fault_oops" };
    struct kprobe math_probe = { .symbol_name = "math_error" };
    int result = register_kprobe(&probe);

    if (result)
        return result;
    whisky_page_fault_oops_target = (unsigned long)probe.addr;
    unregister_kprobe(&probe);
    if (!whisky_page_fault_oops_target)
        return -ENOENT;
    whisky_page_fault_oops_ops.func = whisky_page_fault_oops_ipmodify;
    whisky_page_fault_oops_ops.flags = FTRACE_OPS_FL_SAVE_REGS |
                                       FTRACE_OPS_FL_RECURSION |
                                       FTRACE_OPS_FL_IPMODIFY;
    result = ftrace_set_filter(&whisky_page_fault_oops_ops, function,
                               sizeof(function) - 1, 1);
    if (result)
        return result;
    result = register_ftrace_function(&whisky_page_fault_oops_ops);
    if (result) {
        ftrace_free_filter(&whisky_page_fault_oops_ops);
        return result;
    }
    result = register_kprobe(&math_probe);
    if (result)
        goto unregister_page_fault_hook;
    whisky_math_error_target = (unsigned long)math_probe.addr;
    unregister_kprobe(&math_probe);
    if (!whisky_math_error_target) {
        result = -ENOENT;
        goto unregister_page_fault_hook;
    }
    whisky_math_error_ops.func = whisky_math_error_ipmodify;
    whisky_math_error_ops.flags = FTRACE_OPS_FL_SAVE_REGS |
                                  FTRACE_OPS_FL_RECURSION |
                                  FTRACE_OPS_FL_IPMODIFY;
    result = ftrace_set_filter(&whisky_math_error_ops, "math_error",
                               sizeof("math_error") - 1, 1);
    if (result)
        goto unregister_page_fault_hook;
    result = register_ftrace_function(&whisky_math_error_ops);
    if (result) {
        ftrace_free_filter(&whisky_math_error_ops);
        goto unregister_page_fault_hook;
    }
    return 0;

    unregister_ftrace_function(&whisky_math_error_ops);
    ftrace_free_filter(&whisky_math_error_ops);
    whisky_math_error_target = 0;
unregister_page_fault_hook:
    unregister_ftrace_function(&whisky_page_fault_oops_ops);
    ftrace_free_filter(&whisky_page_fault_oops_ops);
    whisky_page_fault_oops_target = 0;
    return result;
}

static void whisky_unregister_page_fault_oops_hook(void)
{
    unregister_ftrace_function(&whisky_math_error_ops);
    ftrace_free_filter(&whisky_math_error_ops);
    whisky_math_error_target = 0;
    unregister_ftrace_function(&whisky_page_fault_oops_ops);
    ftrace_free_filter(&whisky_page_fault_oops_ops);
    whisky_page_fault_oops_target = 0;
}

static void whisky_nt_log_pool_free_miss(void *pointer, u32 tag, bool tagged,
                                         unsigned long return_address)
{
    struct whisky_nt_image *image;

    rcu_read_lock();
    list_for_each_entry_rcu(image, &whisky_nt_images, node) {
        unsigned long base = (unsigned long)image->mapping;

        if (return_address < base || return_address - base >= image->mapped_size)
            continue;
        pr_err("whisky_ntmm: NT pool free missed pointer=%px tag=%08x tagged=%u caller=%s+0x%lx\n",
               pointer, tag, tagged, image->module_name,
               return_address - base);
        rcu_read_unlock();
        return;
    }
    rcu_read_unlock();
    pr_err("whisky_ntmm: NT pool free missed pointer=%px tag=%08x tagged=%u caller=%px\n",
           pointer, tag, tagged, (void *)return_address);
}

static void whisky_drain_object_namespace(void)
{
    for (;;) {
        struct whisky_nt_object *object = whisky_nt_root;
        struct whisky_nt_object *parent;
        bool drop_permanent_reference;

        mutex_lock(&whisky_nt_namespace_lock);
        while (object && object != whisky_nt_root) {
            if (list_empty(&object->children))
                break;
            object = list_first_entry(&object->children,
                                      struct whisky_nt_object,
                                      namespace_node);
        }
        if (!object || object == whisky_nt_root) {
            mutex_unlock(&whisky_nt_namespace_lock);
            break;
        }
        parent = whisky_namespace_unpublish_locked(object);
        drop_permanent_reference =
            whisky_object_set_permanent_locked(object, false);
        mutex_unlock(&whisky_nt_namespace_lock);

        whisky_object_put(object); /* namespace reference */
        if (parent)
            whisky_object_put(parent); /* child structural reference */
        if (drop_permanent_reference)
            whisky_object_put(object);
    }

    for (;;) {
        struct whisky_nt_object *object;
        struct whisky_nt_object *parent = NULL;
        bool drop_permanent_reference;

        mutex_lock(&whisky_nt_namespace_lock);
        if (list_empty(&whisky_nt_permanent_objects)) {
            mutex_unlock(&whisky_nt_namespace_lock);
            break;
        }
        object = list_first_entry(&whisky_nt_permanent_objects,
                                  struct whisky_nt_object, permanent_node);
        refcount_inc(&object->refs);
        if (object->namespace_published)
            parent = whisky_namespace_unpublish_locked(object);
        drop_permanent_reference =
            whisky_object_set_permanent_locked(object, false);
        mutex_unlock(&whisky_nt_namespace_lock);
        if (parent)
            whisky_object_put(parent);
        if (parent)
            whisky_object_put(object);
        if (drop_permanent_reference)
            whisky_object_put(object);
        whisky_object_put(object);
    }
}

static u32 whisky_create_driver_object(struct whisky_nt_image *image,
                                       u16 *full_name, u16 name_length,
                                       void *initializer,
                                       struct whisky_nt_driver_object_layout **out,
                                       struct whisky_nt_object **out_object)
{
    struct whisky_nt_driver_object_layout *driver;
    struct whisky_nt_driver_extension_layout *extension;
    struct whisky_nt_object *object;
    struct whisky_nt_object *parent;
    u16 *leaf;
    u16 *driver_name_copy;
    u16 *service_key_name_copy;
    u16 leaf_length;
    static const u16 driver_prefix[] = {
        '\\', 'D', 'R', 'I', 'V', 'E', 'R', '\\'
    };
    unsigned int index;

    if (!image || !full_name || !name_length || !out || !out_object)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (name_length <= sizeof(driver_prefix) || (name_length & 1))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    for (index = 0; index < ARRAY_SIZE(driver_prefix); ++index) {
        u16 character = full_name[index];

        if (character >= 'a' && character <= 'z')
            character -= 'a' - 'A';
        if (character != driver_prefix[index])
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    for (index = ARRAY_SIZE(driver_prefix);
         index < name_length / sizeof(u16); ++index)
        if (full_name[index] == '\\')
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
    for (index = name_length / sizeof(u16); index != 0; --index)
        if (full_name[index - 1] == '\\')
            break;
    if (!index || index == name_length / sizeof(u16))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    leaf = kmemdup(full_name + index, name_length - index * sizeof(u16),
                   GFP_KERNEL);
    if (!leaf)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    leaf_length = name_length - index * sizeof(u16);
    driver_name_copy = kmemdup(full_name, name_length + sizeof(u16),
                               GFP_KERNEL);
    if (!driver_name_copy) {
        kfree(leaf);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    service_key_name_copy = kmemdup(full_name, name_length + sizeof(u16),
                                     GFP_KERNEL);
    if (!service_key_name_copy) {
        kfree(leaf);
        kfree(driver_name_copy);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    driver = kzalloc(WHISKY_NT_DRIVER_ALLOCATION_SIZE, GFP_KERNEL);
    if (!driver) {
        kfree(leaf);
        kfree(driver_name_copy);
        kfree(service_key_name_copy);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    driver->type = 4;
    driver->size = WHISKY_NT_DRIVER_OBJECT_SIZE;
    driver->flags = 4;
    driver->driver_start = image->mapping;
    driver->driver_size = image->image_size;
    driver->driver_extension = (u8 *)driver + WHISKY_NT_DRIVER_OBJECT_SIZE;
    extension = driver->driver_extension;
    extension->driver_object = driver;
    extension->service_key_name.length = name_length;
    extension->service_key_name.maximum_length = name_length + sizeof(u16);
    extension->service_key_name.buffer = service_key_name_copy;
    driver->driver_name.length = name_length;
    driver->driver_name.maximum_length = name_length + sizeof(u16);
    driver->driver_name.buffer = driver_name_copy;
    driver->driver_init = initializer;
    for (index = 0; index < WHISKY_NT_DRIVER_MAJOR_FUNCTIONS; ++index)
        driver->major_function[index] = whisky_nt_invalid_device_request;

    object = whisky_alloc_native_object(WHISKY_NT_OBJECT_DRIVER, driver,
                                        WHISKY_NT_DRIVER_ALLOCATION_SIZE, NULL);
    if (!object) {
        kfree(driver->driver_name.buffer);
        kfree(extension->service_key_name.buffer);
        kfree(driver);
        kfree(leaf);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    object->native_destroy = whisky_destroy_native_driver;
    object->native_creation_reference = true;
    object->native_initializing = true;
    parent = whisky_object_get(whisky_nt_driver_directory);
    mutex_lock(&whisky_nt_native_lock);
    mutex_lock(&whisky_nt_namespace_lock);
    if (!parent || whisky_namespace_find_child_locked(parent, leaf, leaf_length,
                                                      true)) {
        mutex_unlock(&whisky_nt_namespace_lock);
        mutex_unlock(&whisky_nt_native_lock);
        if (parent)
            whisky_object_put(parent);
        kfree(leaf);
        whisky_object_put(object);
        return WHISKY_NT_STATUS_OBJECT_NAME_COLLISION;
    }
    spin_lock_irq(&whisky_nt_image_callback_lock);
    if (!image->published) {
        spin_unlock_irq(&whisky_nt_image_callback_lock);
        mutex_unlock(&whisky_nt_namespace_lock);
        mutex_unlock(&whisky_nt_native_lock);
        whisky_object_put(parent);
        kfree(leaf);
        whisky_object_put(object);
        return WHISKY_NT_STATUS_DELETE_PENDING;
    }
    atomic_inc(&image->execution_users);
    spin_unlock_irq(&whisky_nt_image_callback_lock);
    object->native_image = image;
    whisky_namespace_publish_locked(object, parent, leaf, leaf_length, true);
    whisky_publish_native_object_locked(object);
    mutex_unlock(&whisky_nt_namespace_lock);
    mutex_unlock(&whisky_nt_native_lock);
    whisky_object_put(parent);
    *out = driver;
    *out_object = object;
    return WHISKY_NT_STATUS_SUCCESS;
}

static void whisky_nt_register_driver_reinitialization(
    struct whisky_nt_driver_object_layout *driver, void *routine,
    void *context, bool boot)
{
    struct whisky_nt_driver_reinitialization *entry;
    struct whisky_nt_object *object;
    unsigned long flags;

    whisky_nt_xstate_suspend();
    if (boot) {
        bool complete;

        mutex_lock(&whisky_boot_context_lock);
        complete = whisky_boot_reinitialization_complete;
        mutex_unlock(&whisky_boot_context_lock);
        if (complete)
            goto out;
    }
    object = whisky_reference_native_body(driver, WHISKY_NT_OBJECT_DRIVER);
    if (!object)
        goto out;
    if (READ_ONCE(object->native_unloading) ||
        READ_ONCE(object->native_delete_pending)) {
        whisky_object_put(object);
        goto out;
    }

    entry = whisky_nt_pool_allocate(WHISKY_NT_POOL_NX, sizeof(*entry),
                                    0x69526f49U);
    if (!entry) {
        whisky_object_put(object);
        goto out;
    }
    INIT_LIST_HEAD(&entry->node);
    entry->driver_object = object;
    entry->routine = routine;
    entry->context = context;
    WRITE_ONCE(driver->flags, READ_ONCE(driver->flags) | (boot ? 0x20U : 0x8U));
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: registered driver reinitialization driver=%px routine=%px context=%px\n",
                driver, routine, context);

    spin_lock_irqsave(&whisky_nt_driver_reinitialization_lock, flags);
    list_add_tail(&entry->node, boot ? &whisky_nt_boot_reinitializations :
                  &whisky_nt_driver_reinitializations);
    spin_unlock_irqrestore(&whisky_nt_driver_reinitialization_lock, flags);
out:
    whisky_nt_xstate_resume();
}

static void WHISKY_NT_MS_ABI whisky_nt_IoRegisterDriverReinitialization(
    struct whisky_nt_driver_object_layout *driver, void *routine,
    void *context)
{
    whisky_nt_register_driver_reinitialization(driver, routine, context, false);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoRegisterBootDriverReinitialization(
    struct whisky_nt_driver_object_layout *driver, void *routine,
    void *context)
{
    whisky_nt_register_driver_reinitialization(driver, routine, context, true);
}

static void whisky_nt_remove_driver_reinitializations(
    struct whisky_nt_object *driver_object)
{
    struct whisky_nt_driver_reinitialization *entry, *next;
    LIST_HEAD(retired);
    unsigned long flags;

    whisky_nt_xstate_suspend();
    spin_lock_irqsave(&whisky_nt_driver_reinitialization_lock, flags);
    list_for_each_entry_safe(entry, next,
                             &whisky_nt_driver_reinitializations, node) {
        if (entry->driver_object != driver_object)
            continue;
        list_move_tail(&entry->node, &retired);
    }
    list_for_each_entry_safe(entry, next,
                             &whisky_nt_boot_reinitializations, node) {
        if (entry->driver_object != driver_object)
            continue;
        list_move_tail(&entry->node, &retired);
    }
    spin_unlock_irqrestore(&whisky_nt_driver_reinitialization_lock, flags);

    list_for_each_entry_safe(entry, next, &retired, node) {
        list_del_init(&entry->node);
        whisky_nt_pool_free(entry, 0, false,
                            (unsigned long)__builtin_return_address(0));
        whisky_object_put(driver_object);
    }
    whisky_nt_xstate_resume();
}

static void whisky_nt_run_driver_reinitializations(bool boot)
{
    struct whisky_nt_driver_reinitialization *entry;
    struct list_head *queue;
    struct whisky_nt_driver_object_layout *driver;
    struct whisky_nt_driver_extension_layout *extension;
    struct whisky_nt_object *driver_object;
    unsigned int callback_depth;
    unsigned long flags;

    whisky_nt_xstate_suspend();
    for (;;) {
        spin_lock_irqsave(&whisky_nt_driver_reinitialization_lock, flags);
        queue = boot ? &whisky_nt_boot_reinitializations :
                       &whisky_nt_driver_reinitializations;
        if (list_empty(queue)) {
            spin_unlock_irqrestore(&whisky_nt_driver_reinitialization_lock,
                                   flags);
            break;
        }
        entry = list_first_entry(queue,
                                 struct whisky_nt_driver_reinitialization,
                                 node);
        list_del_init(&entry->node);
        spin_unlock_irqrestore(&whisky_nt_driver_reinitialization_lock,
                               flags);

        driver_object = entry->driver_object;
        driver = driver_object->native_body;
        extension = driver->driver_extension;
        extension->count++;
        WRITE_ONCE(driver->flags, READ_ONCE(driver->flags) &
                   ~(boot ? 0x20U : 0x8U));
        if (READ_ONCE(whisky_pool_diagnostics))
            pr_info("whisky_ntmm: invoking driver reinitialization driver=%px count=%u context=%px\n",
                    driver, extension->count, entry->context);
        callback_depth = whisky_nt_callback_enter();
        whisky_call_nt_driver_reinitialization(
            entry->routine, driver, entry->context, extension->count);
        whisky_nt_callback_leave(callback_depth);
        whisky_nt_pool_free(entry, 0, false,
                            (unsigned long)__builtin_return_address(0));
        whisky_object_put(driver_object);
    }
    whisky_nt_xstate_resume();
}

static void whisky_discard_driver_object(struct whisky_nt_object *object,
                                         struct whisky_nt_driver_object_layout *driver,
                                         bool drop_lookup_reference)
{
    struct whisky_nt_object *device_object;
    struct whisky_nt_object *parent = NULL;
    bool drop_permanent_reference;
    unsigned long flags;

    whisky_registry_unregister_driver_callbacks(object);
    mutex_lock(&whisky_nt_native_lock);
    spin_lock_irqsave(&object->dispatch_lock, flags);
    spin_lock(&whisky_nt_device_lock);
    WRITE_ONCE(object->native_delete_pending, true);
    spin_unlock(&whisky_nt_device_lock);
    spin_unlock_irqrestore(&object->dispatch_lock, flags);
    object->native_creation_reference = false;
    mutex_unlock(&whisky_nt_native_lock);
    whisky_nt_remove_driver_reinitializations(object);
    whisky_nt_pnp_cleanup(object);
    wait_event(whisky_nt_driver_rundown,
               !atomic_read(&object->pnp_active_callbacks) &&
               !atomic_read(&object->active_dispatches));
    if (object->native_image) {
        whisky_nt_hal_cleanup_image(object->native_image);
        whisky_nt_resource_cleanup_image(object->native_image);
        whisky_nt_timer2_cleanup_image(object->native_image);
        whisky_bugcheck_callback_unregister_image(object->native_image);
        whisky_etw_cleanup_image(object->native_image);
    }
    whisky_discard_driver_attachment_edges(object);
    while (driver) {
        mutex_lock(&whisky_nt_native_lock);
        if (list_empty(&object->native_children)) {
            mutex_unlock(&whisky_nt_native_lock);
            break;
        }
        device_object = list_first_entry(&object->native_children,
                                         struct whisky_nt_object,
                                         native_owner_node);
        whisky_object_get(device_object);
        mutex_unlock(&whisky_nt_native_lock);
        whisky_nt_IoDeleteDevice_impl(device_object->native_body);
        whisky_object_put(device_object);
    }
    mutex_lock(&whisky_nt_namespace_lock);
    if (object->namespace_published) {
        parent = whisky_namespace_unpublish_locked(object);
    }
    drop_permanent_reference =
        whisky_object_set_permanent_locked(object, false);
    mutex_unlock(&whisky_nt_namespace_lock);
    if (object->native_image)
        atomic_dec(&object->native_image->execution_users);
    if (parent) {
        whisky_object_put(parent);
        whisky_object_put(object);
    }
    whisky_object_put(object);
    if (drop_permanent_reference)
        whisky_object_put(object);
    if (drop_lookup_reference)
        whisky_object_put(object);
}

static void whisky_discard_all_driver_objects(void)
{
    for (;;) {
        struct whisky_nt_object *object = NULL;
        struct whisky_nt_driver_object_layout *driver;
        bool found = false;

        mutex_lock(&whisky_nt_native_lock);
        list_for_each_entry(object, &whisky_nt_native_objects, native_node) {
            if (object->type != WHISKY_NT_OBJECT_DRIVER ||
                object == whisky_nt_pnp_driver_object ||
                object->native_delete_pending || !object->native_body)
                continue;
            if (!whisky_object_get(object)) {
                object = NULL;
                break;
            }
            found = true;
            break;
        }
        mutex_unlock(&whisky_nt_native_lock);
        if (!found || !object)
            return;
        driver = object->native_body;
        whisky_discard_driver_object(object, driver, true);
    }
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCreateDriver(
    struct whisky_nt_kernel_unicode_string *driver_name, void *initializer)
{
    struct whisky_task_context *context;
    struct whisky_nt_image *image = NULL;
    struct whisky_nt_object *object = NULL;
    struct whisky_nt_driver_object_layout *driver = NULL;
    char generated_ascii[32];
    u16 generated[32];
    u16 *name_buffer = NULL;
    u16 name_length = 0;
    unsigned int number;
    int result;
    u32 status;

    whisky_nt_xstate_suspend();
    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    result = context && context->authorized && context->driver_xstate &&
             context->driver_xstate->active;
    rcu_read_unlock();
    if (!result || !initializer) {
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    image = whisky_find_image_containing_get((unsigned long)initializer);
    if (!image || !image->kernel_image || !image->executable) {
        if (image)
            whisky_image_put(image);
        whisky_nt_xstate_resume();
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    if (driver_name) {
        result = whisky_copy_kernel_unicode_string(driver_name,
                                                   &name_buffer,
                                                   &name_length);
    } else {
        number = (unsigned int)atomic_inc_return(&whisky_nt_driver_object_number);
        result = scnprintf(generated_ascii, sizeof(generated_ascii),
                           "\\Driver\\%08u", number) > 0 ? 0 : -EINVAL;
        if (!result) {
            unsigned int index;
            size_t length = strlen(generated_ascii);

            for (index = 0; index < length; ++index)
                generated[index] = generated_ascii[index];
            generated[length] = 0;
            name_buffer = kmemdup(generated,
                                  (length + 1) * sizeof(u16), GFP_KERNEL);
            if (!name_buffer)
                result = -ENOMEM;
            else
                name_length = length * sizeof(u16);
        }
    }
    if (result) {
        kfree(name_buffer);
        whisky_image_put(image);
        whisky_nt_xstate_resume();
        return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    status = whisky_create_driver_object(image, name_buffer, name_length,
                                         initializer, &driver, &object);
    kfree(name_buffer);
    if (status != WHISKY_NT_STATUS_SUCCESS) {
        whisky_image_put(image);
        whisky_nt_xstate_resume();
        return status;
    }
    image = NULL;
    whisky_nt_xstate_resume();
    result = (s32)whisky_call_nt_driver_entry(driver->driver_init, driver,
                                              NULL);
    whisky_nt_xstate_suspend();
    if (result < 0)
        whisky_discard_driver_object(object, driver, false);
    else {
        whisky_nt_run_driver_reinitializations(false);
        whisky_finish_driver_device_initialization(object);
        mutex_lock(&whisky_nt_native_lock);
        object->native_initializing = false;
        mutex_unlock(&whisky_nt_native_lock);
        atomic64_inc(&whisky_nt_pnp_queue_generation);
        wake_up(&whisky_nt_pnp_event_wait);
    }
    whisky_nt_xstate_resume();
    return (u32)result;
}

static int whisky_object_name_from_attributes(
    const struct whisky_nt_object_attributes_header *attributes,
    u16 **name, u16 *name_length)
{
    int result;

    if (!attributes->object_name)
        return 0;
    result = whisky_copy_unicode_string(attributes->object_name,
                                        name, name_length);
    if (result)
        return result;
    return 0;
}

static int whisky_split_path(const u16 *path, u16 path_length,
                             struct whisky_nt_path_component *components,
                             unsigned int *count, bool *absolute)
{
    unsigned int chars = path_length / sizeof(u16);
    unsigned int position = 0;
    unsigned int component_count = 0;

    if (path_length & 1)
        return -EINVAL;
    *absolute = chars && path[0] == '\\';
    while (position < chars) {
        unsigned int start;

        while (position < chars && path[position] == '\\')
            ++position;
        if (position == chars)
            break;
        start = position;
        while (position < chars && path[position] != '\\')
            ++position;
        if (component_count == WHISKY_NT_MAX_PATH_COMPONENTS)
            return -E2BIG;
        components[component_count].data = path + start;
        components[component_count].length =
            (position - start) * sizeof(u16);
        ++component_count;
    }
    *count = component_count;
    return 0;
}

static struct whisky_nt_object *whisky_reference_process_handle(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type)
{
    return whisky_reference_process_handle_access(
        process, handle, expected_type, 0, NULL);
}

static struct whisky_nt_object *whisky_reference_process_handle_access(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type, unsigned long desired_access, u32 *status)
{
    return whisky_reference_handle(process, handle, expected_type,
                                    desired_access, false, status);
}

static struct whisky_nt_handle_table *whisky_decode_handle(
    struct whisky_nt_process *process, unsigned long handle,
    bool kernel_mode, unsigned long *index)
{
    struct whisky_nt_handle_table *table = process ? &process->handles : NULL;

    if ((handle & WHISKY_NT_HANDLE_KERNEL_MASK) == WHISKY_NT_HANDLE_KERNEL_MASK) {
        if (!kernel_mode || handle > (unsigned long)-3)
            return NULL;
        table = &whisky_kernel_handles;
        handle ^= WHISKY_NT_HANDLE_KERNEL_MASK;
    }
    *index = handle >> 2;
    return *index && *index <= WHISKY_NT_HANDLE_INDEX_MAX ? table : NULL;
}

static struct whisky_nt_object *whisky_reference_handle(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type, unsigned long desired_access,
    bool kernel_mode, u32 *status)
{
    return whisky_reference_handle_ex(process, handle, expected_type,
                                      desired_access, kernel_mode, status,
                                      NULL, NULL);
}

static struct whisky_nt_object *whisky_reference_handle_ex(
    struct whisky_nt_process *process, unsigned long handle,
    unsigned int expected_type, unsigned long desired_access,
    bool kernel_mode, u32 *status, u32 *attributes, u32 *granted_access)
{
    struct whisky_nt_handle_entry *entry;
    struct whisky_nt_handle_table *table;
    struct whisky_nt_object *object = NULL;
    unsigned long index;
    u32 result = WHISKY_NT_STATUS_INVALID_HANDLE;

    table = whisky_decode_handle(process, handle, kernel_mode, &index);
    if (!table) {
        if (status)
            *status = result;
        return NULL;
    }
    mutex_lock(&table->lock);
    entry = xa_load(&table->entries, index);
    if (entry && entry->object) {
        if (expected_type && entry->object->type != expected_type) {
            result = WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
        } else if (!kernel_mode &&
                   (desired_access & ~entry->granted_access)) {
            result = WHISKY_NT_STATUS_ACCESS_DENIED;
        } else {
            object = whisky_object_get(entry->object);
            result = object ? WHISKY_NT_STATUS_SUCCESS :
                              WHISKY_NT_STATUS_INVALID_HANDLE;
            if (object) {
                if (attributes)
                    *attributes = entry->attributes;
                if (granted_access)
                    *granted_access = entry->granted_access;
            }
        }
    }
    mutex_unlock(&table->lock);
    if (status)
        *status = result;
    return object;
}

static struct whisky_nt_object *whisky_registry_reference_key_handle(
    unsigned long handle, u32 *status)
{
    struct whisky_task_context *context = whisky_find_task_context_get(current);
    struct whisky_nt_object *key;

    key = whisky_reference_handle(context ? context->process : NULL,
                                  handle, WHISKY_NT_OBJECT_KEY,
                                  0, true, status);
    if (context)
        whisky_context_put(context);
    return key;
}

/* Borrowed namespace pointers remain valid while the namespace lock is held. */
static struct whisky_nt_object *whisky_lookup_path_locked(
    struct whisky_nt_object *start,
    const struct whisky_nt_path_component *components,
    unsigned int count, bool case_insensitive, bool follow_final,
    unsigned int depth)
{
    struct whisky_nt_object *cursor = start;
    unsigned int index;

    if (!whisky_object_is_directory(cursor) ||
        depth > 16)
        return NULL;
    for (index = 0; index < count; ++index) {
        struct whisky_nt_object *child =
            whisky_namespace_find_child_locked(cursor,
                                               components[index].data,
                                               components[index].length,
                                               case_insensitive);
        if (!child)
            return NULL;
        if (child->type == WHISKY_NT_OBJECT_SYMBOLIC_LINK &&
            (follow_final || index + 1 < count)) {
            struct whisky_nt_path_component *target_components;
            struct whisky_nt_path_component *combined;
            unsigned int target_count;
            unsigned int combined_count = 0;
            bool target_absolute;
            struct whisky_nt_object *target_start;
            struct whisky_nt_object *resolved;
            int result;

            target_components = kmalloc_array(WHISKY_NT_MAX_PATH_COMPONENTS,
                                               sizeof(*target_components),
                                               GFP_KERNEL);
            combined = kmalloc_array(WHISKY_NT_MAX_PATH_COMPONENTS,
                                     sizeof(*combined), GFP_KERNEL);
            if (!target_components || !combined) {
                kfree(target_components);
                kfree(combined);
                return NULL;
            }
            result = whisky_split_path(child->target, child->target_length,
                                       target_components, &target_count,
                                       &target_absolute);
            if (result ||
                target_count > WHISKY_NT_MAX_PATH_COMPONENTS - (count - index - 1)) {
                kfree(target_components);
                kfree(combined);
                return NULL;
            }
            for (unsigned int target_index = 0;
                 target_index < target_count; ++target_index)
                combined[combined_count++] = target_components[target_index];
            for (unsigned int rest = index + 1; rest < count; ++rest)
                combined[combined_count++] = components[rest];
            target_start = target_absolute ? whisky_nt_root : cursor;
            resolved = whisky_lookup_path_locked(target_start, combined,
                                                  combined_count,
                                                  case_insensitive, follow_final,
                                                  depth + 1);
            kfree(target_components);
            kfree(combined);
            return resolved;
        }
        if (index + 1 == count)
            return child;
        if (!whisky_object_is_directory(child))
            return NULL;
        cursor = child;
    }
    return cursor;
}

static struct whisky_nt_object *whisky_resolve_path_locked(
    struct whisky_nt_object *start,
    const struct whisky_nt_path_component *components,
    unsigned int count, bool case_insensitive, bool follow_final,
    unsigned int depth)
{
    return whisky_object_get(whisky_lookup_path_locked(
        start, components, count, case_insensitive, follow_final, depth));
}

static int whisky_resolve_parent(
    struct whisky_nt_process *process,
    const struct whisky_nt_object_attributes_header *attributes,
    const u16 *path, u16 path_length, bool case_insensitive,
    struct whisky_nt_object **parent, u16 **leaf, u16 *leaf_length)
{
    struct whisky_nt_path_component *components;
    struct whisky_nt_object *start;
    unsigned int count;
    bool absolute;
    int result;

    if ((!path_length || path[0] != '\\') &&
        (!attributes || !attributes->root_directory))
        return -EXDEV;
    components = kmalloc_array(WHISKY_NT_MAX_PATH_COMPONENTS,
                               sizeof(*components), GFP_KERNEL);
    if (!components)
        return -ENOMEM;
    result = whisky_split_path(path, path_length, components, &count,
                               &absolute);
    if (result || !count) {
        kfree(components);
        return -EINVAL;
    }
    if (absolute) {
        start = whisky_object_get(whisky_nt_root);
    } else {
        start = whisky_reference_process_handle(process,
                                                 attributes->root_directory,
                                                 WHISKY_NT_OBJECT_DIRECTORY);
        if (!start)
        {
            kfree(components);
            return -EINVAL;
        }
    }
    mutex_lock(&whisky_nt_namespace_lock);
    if (count == 1) {
        *parent = start;
    } else {
        *parent = whisky_resolve_path_locked(start, components, count - 1,
                                             case_insensitive, true, 0);
        whisky_object_put(start);
        if (!*parent) {
            mutex_unlock(&whisky_nt_namespace_lock);
            kfree(components);
            return -ENOENT;
        }
    }
    *leaf_length = components[count - 1].length;
    *leaf = kmemdup(components[count - 1].data, *leaf_length, GFP_KERNEL);
    if (!*leaf) {
        whisky_object_put(*parent);
        *parent = NULL;
        mutex_unlock(&whisky_nt_namespace_lock);
        kfree(components);
        return -ENOMEM;
    }
    mutex_unlock(&whisky_nt_namespace_lock);
    kfree(components);
    return 0;
}

static int whisky_resolve_named(
    struct whisky_nt_process *process,
    const struct whisky_nt_object_attributes_header *attributes,
    const u16 *path, u16 path_length, bool case_insensitive,
    struct whisky_nt_object **object)
{
    struct whisky_nt_path_component *components;
    struct whisky_nt_object *start;
    unsigned int count;
    bool absolute;
    int result;

    components = kmalloc_array(WHISKY_NT_MAX_PATH_COMPONENTS,
                               sizeof(*components), GFP_KERNEL);
    if (!components)
        return -ENOMEM;
    result = whisky_split_path(path, path_length, components, &count,
                               &absolute);
    if (result || !count) {
        kfree(components);
        return -EINVAL;
    }
    if (absolute)
        start = whisky_object_get(whisky_nt_root);
    else
        start = whisky_reference_process_handle(process,
                                                 attributes->root_directory,
                                                 WHISKY_NT_OBJECT_DIRECTORY);
    if (!start)
    {
        kfree(components);
        return -EINVAL;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    *object = whisky_resolve_path_locked(start, components, count,
                                         case_insensitive, true, 0);
    if (!*object && count > 1) {
        struct whisky_nt_object *parent = whisky_resolve_path_locked(
            start, components, count - 1, case_insensitive, true, 0);

        if (!parent)
            result = -ENOTDIR;
        else
            whisky_object_put(parent);
    }
    mutex_unlock(&whisky_nt_namespace_lock);
    whisky_object_put(start);
    kfree(components);
    return *object ? 0 : (result == -ENOTDIR ? -ENOTDIR : -ENOENT);
}

static void whisky_destroy_handles(struct whisky_nt_handle_table *table)
{
    LIST_HEAD(released);
    unsigned long index;
    struct whisky_nt_handle_entry *entry;
    struct whisky_nt_handle_entry *next;

    mutex_lock(&table->lock);
    xa_for_each(&table->entries, index, entry) {
        xa_erase(&table->entries, index);
        if (entry)
            list_add_tail(&entry->pending_node, &released);
    }
    mutex_unlock(&table->lock);
    list_for_each_entry_safe(entry, next, &released, pending_node) {
        list_del_init(&entry->pending_node);
        whisky_release_object_handle(entry->object);
        kfree(entry);
    }
    xa_destroy(&table->entries);
}

static void whisky_process_put(struct whisky_nt_process *process)
{
    unsigned long flags;

    if (!process)
        return;
    spin_lock_irqsave(&whisky_nt_process_lock, flags);
    if (!refcount_dec_and_test(&process->refs)) {
        spin_unlock_irqrestore(&whisky_nt_process_lock, flags);
        return;
    }
    if (process->linked) {
        hash_del(&process->node);
        process->linked = false;
    }
    spin_unlock_irqrestore(&whisky_nt_process_lock, flags);
    whisky_destroy_handles(&process->handles);
    whisky_object_put(process->primary_token->object);
    put_task_struct(process->leader);
    kfree(process);
}

static struct whisky_nt_process *whisky_process_get_current(void)
{
    /* S-1-5-32-544, S-1-1-0, S-1-5-11, and S-1-16-16384. */
    static const struct {
        unsigned int sid_index;
        u32 attributes;
    } system_groups[] = {
        {11, 0x0e},
        {1, 0x07},
        {19, 0x07},
        {29, 0x60},
    };
    struct task_struct *leader = current->group_leader;
    struct whisky_nt_process *process;
    struct whisky_nt_process *created;
    struct whisky_nt_object *token_object;
    unsigned long flags;

    created = kzalloc(sizeof(*created), GFP_KERNEL);
    if (!created)
        return NULL;
    xa_init_flags(&created->handles.entries, XA_FLAGS_ALLOC);
    mutex_init(&created->handles.lock);
    created->handles.next_index = 1;
    get_task_struct(leader);
    created->leader = leader;
    created->primary_token = kzalloc(sizeof(*created->primary_token), GFP_KERNEL);
    if (!created->primary_token) {
        put_task_struct(created->leader);
        xa_destroy(&created->handles.entries);
        kfree(created);
        return NULL;
    }
    token_object = whisky_alloc_native_object(
        WHISKY_NT_OBJECT_TOKEN, created->primary_token,
        sizeof(*created->primary_token), NULL);
    if (!token_object) {
        kfree(created->primary_token);
        put_task_struct(created->leader);
        xa_destroy(&created->handles.entries);
        kfree(created);
        return NULL;
    }
    created->primary_token->object = token_object;
    init_rwsem(&created->primary_token->security_lock);
    created->primary_token->user = whisky_se_sids[10];
    for (unsigned int index = 0; index < ARRAY_SIZE(system_groups); ++index) {
        created->primary_token->groups[index] =
            whisky_se_sids[system_groups[index].sid_index];
        created->primary_token->group_attributes[index] =
            system_groups[index].attributes;
    }
    created->primary_token->group_count = ARRAY_SIZE(system_groups);
    /* Enabled-by-default LUIDs from the installed kernel's SYSTEM token. */
    created->primary_token->enabled_privileges =
        BIT_ULL(4) | BIT_ULL(7) | BIT_ULL(11) | BIT_ULL(13) |
        BIT_ULL(14) | BIT_ULL(15) | BIT_ULL(16) | BIT_ULL(20) |
        BIT_ULL(21) | BIT_ULL(23) | BIT_ULL(29) | BIT_ULL(30) |
        BIT_ULL(33) | BIT_ULL(34) | BIT_ULL(35) | BIT_ULL(36);
    created->primary_token->default_privileges =
        created->primary_token->enabled_privileges;
    created->primary_token->present_privileges =
        GENMASK_ULL(36, 2) & ~(BIT_ULL(6) | BIT_ULL(24) | BIT_ULL(26) | BIT_ULL(27));
    created->primary_token->primary = true;
    refcount_set(&created->refs, 1);

    spin_lock_irqsave(&whisky_nt_process_lock, flags);
    hash_for_each_possible(whisky_nt_processes, process, node,
                           (unsigned long)leader) {
        if (process->leader == leader && process->linked) {
            refcount_inc(&process->refs);
            spin_unlock_irqrestore(&whisky_nt_process_lock, flags);
            whisky_object_put(token_object);
            put_task_struct(created->leader);
            xa_destroy(&created->handles.entries);
            kfree(created);
            return process;
        }
    }
    whisky_nt_last_process_id += 4;
    created->id = whisky_nt_last_process_id;
    hash_add(whisky_nt_processes, &created->node, (unsigned long)leader);
    created->linked = true;
    spin_unlock_irqrestore(&whisky_nt_process_lock, flags);
    return created;
}

/*
 * GENERIC_MAPPING values from initialization of the supplied NT object
 * types. Mapping requested generic bits precedes assigning a handle grant.
 */
static struct whisky_nt_type_descriptor *whisky_type_descriptor(unsigned int type)
{
    switch (type) {
    case WHISKY_NT_OBJECT_DIRECTORY: return &whisky_type_directory;
    case WHISKY_NT_OBJECT_SYMBOLIC_LINK: return &whisky_type_symbolic_link;
    case WHISKY_NT_OBJECT_SECTION: return &whisky_type_section;
    case WHISKY_NT_OBJECT_DEVICE: return &whisky_type_device;
    case WHISKY_NT_OBJECT_KEY: return &whisky_type_key;
    case WHISKY_NT_OBJECT_TOKEN: return &whisky_type_token;
    case WHISKY_NT_OBJECT_THREAD: return &whisky_type_thread;
    case WHISKY_NT_OBJECT_FILE: return &whisky_type_file;
    default: return NULL;
    }
}

static u32 whisky_object_map_generic_access(unsigned int type, u32 access)
{
    struct whisky_nt_type_descriptor *descriptor = whisky_type_descriptor(type);
    u32 mapping[4];

    if (!descriptor)
        return access;
    mapping[0] = descriptor->type_info.generic_read;
    mapping[1] = descriptor->type_info.generic_write;
    mapping[2] = descriptor->type_info.generic_execute;
    mapping[3] = descriptor->type_info.generic_all;
    return whisky_map_generic_mask(access, mapping);
}

static u32 whisky_object_maximum_access(unsigned int type)
{
    struct whisky_nt_type_descriptor *descriptor = whisky_type_descriptor(type);

    return descriptor ? descriptor->type_info.valid_access : U32_MAX;
}

static u32 whisky_nt_grant_object_access(
    unsigned int type, unsigned long *access, const void *descriptor,
    u32 descriptor_length, bool check_security)
{
    struct whisky_nt_security_subject_context subject;
    struct whisky_nt_token *token;
    struct whisky_nt_access_privileges used = {};
    u32 requested;
    u32 granted = 0;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    requested = whisky_object_map_generic_access(type, (u32)*access);
    if (!check_security ||
        (!descriptor && !(requested & WHISKY_NT_ACCESS_SYSTEM_SECURITY))) {
        *access = requested & ~WHISKY_NT_MAXIMUM_ALLOWED;
        if (requested & WHISKY_NT_MAXIMUM_ALLOWED)
            *access |= whisky_object_maximum_access(type);
        return WHISKY_NT_STATUS_SUCCESS;
    }
    if (!whisky_nt_capture_subject(&subject))
        return WHISKY_NT_STATUS_ACCESS_DENIED;
    if (subject.client_token && subject.impersonation_level < 2) {
        whisky_nt_SeReleaseSubjectContext(&subject);
        return WHISKY_NT_STATUS_BAD_IMPERSONATION_LEVEL;
    }
    token = subject.client_token ? subject.client_token : subject.primary_token;
    down_read(&token->security_lock);
    if (!whisky_nt_grant_system_security(token, &requested, &granted, &used)) {
        status = WHISKY_NT_STATUS_PRIVILEGE_NOT_HELD;
    } else if (descriptor) {
        if (!whisky_nt_security_access_check(
                descriptor, descriptor_length, token, requested,
                whisky_object_maximum_access(type), granted, &granted, &used))
            status = WHISKY_NT_STATUS_ACCESS_DENIED;
    } else {
        granted |= requested & ~WHISKY_NT_MAXIMUM_ALLOWED;
        if (requested & WHISKY_NT_MAXIMUM_ALLOWED)
            granted |= whisky_object_maximum_access(type) &
                       ~WHISKY_NT_ACCESS_SYSTEM_SECURITY;
    }
    up_read(&token->security_lock);
    if (status == WHISKY_NT_STATUS_SUCCESS)
        *access = granted;
    whisky_nt_SeReleaseSubjectContext(&subject);
    return status;
}

/* Consumes name, target, section_file and the captured descriptor. */
static unsigned long whisky_create_object_handle(
    struct whisky_nt_handle_table *table, unsigned int type,
    unsigned long access, bool kernel_handle, u16 *name, u16 name_length,
    u16 *target, u16 target_length, struct whisky_nt_object *parent,
    bool permanent, bool case_insensitive, struct file *section_file,
    u64 section_size, unsigned int section_protection,
    unsigned long section_allocation_attributes,
    void *security_descriptor, u32 security_descriptor_length,
    unsigned long *status)
{
    struct whisky_nt_object *object;
    struct whisky_nt_handle_entry *entry;
    u32 index;
    int result;

    *status = whisky_nt_grant_object_access(
        type, &access, security_descriptor, security_descriptor_length, true);
    if (*status != WHISKY_NT_STATUS_SUCCESS) {
        kfree(name);
        kfree(target);
        if (section_file)
            fput(section_file);
        kfree(security_descriptor);
        return 0;
    }

    object = kzalloc(sizeof(*object), GFP_KERNEL);
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!object || !entry) {
        kfree(object);
        kfree(entry);
        kfree(name);
        kfree(target);
        if (section_file)
            fput(section_file);
        kfree(security_descriptor);
        *status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        return 0;
    }
    refcount_set(&object->refs, 1);
    atomic_set(&object->handles, 1);
    INIT_WORK(&object->destroy_work, whisky_object_destroy_work);
    object->destroy = NULL;
    object->type = type;
    object->native_body = object;
    object->native_body_embedded = true;
    switch (type) {
    case WHISKY_NT_OBJECT_DIRECTORY:
        object->type_descriptor = &whisky_type_directory;
        break;
    case WHISKY_NT_OBJECT_SYMBOLIC_LINK:
        object->type_descriptor = &whisky_type_symbolic_link;
        break;
    case WHISKY_NT_OBJECT_SECTION:
        object->type_descriptor = &whisky_type_section;
        break;
    case WHISKY_NT_OBJECT_DEVICE:
        object->type_descriptor = &whisky_type_device;
        break;
    case WHISKY_NT_OBJECT_KEY:
        object->type_descriptor = &whisky_type_key;
        break;
    case WHISKY_NT_OBJECT_TOKEN:
        object->type_descriptor = &whisky_type_token;
        break;
    case WHISKY_NT_OBJECT_THREAD:
        object->type_descriptor = &whisky_type_thread;
        break;
    default:
        object->type_descriptor = NULL;
        break;
    }
    INIT_LIST_HEAD(&object->namespace_node);
    INIT_LIST_HEAD(&object->children);
    INIT_LIST_HEAD(&object->native_owner_node);
    INIT_LIST_HEAD(&object->native_children);
    INIT_LIST_HEAD(&object->teardown_node);
    INIT_LIST_HEAD(&object->native_node);
    INIT_LIST_HEAD(&object->permanent_node);
    object->target = target;
    object->target_length = target_length;
    object->section_file = section_file;
    object->section_size = section_size;
    object->section_protection = section_protection;
    object->section_allocation_attributes = section_allocation_attributes;
    object->security_descriptor = security_descriptor;
    object->security_descriptor_length = security_descriptor_length;
    object->section_no_change =
        !!(section_allocation_attributes & WHISKY_NT_SEC_NO_CHANGE);
    if (type == WHISKY_NT_OBJECT_SECTION)
        object->destroy = whisky_destroy_section_object;
    INIT_HLIST_NODE(&object->native_body_node);
    spin_lock(&whisky_nt_native_body_lock);
    hash_add_rcu(whisky_nt_native_bodies, &object->native_body_node,
                 (unsigned long)object->native_body);
    spin_unlock(&whisky_nt_native_body_lock);
    entry->object = object;
    entry->granted_access = access;
    INIT_LIST_HEAD(&entry->pending_node);
    mutex_lock(&table->lock);
    result = xa_alloc_cyclic(&table->entries, &index, entry,
                             XA_LIMIT(1, WHISKY_NT_HANDLE_INDEX_MAX),
                             &table->next_index, GFP_KERNEL);
    if (result < 0) {
        mutex_unlock(&table->lock);
        kfree(name);
        kfree(entry);
        whisky_object_put(object);
        *status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        return 0;
    }
    if (name && parent) {
        mutex_lock(&whisky_nt_namespace_lock);
        if (parent != whisky_nt_root && !parent->namespace_published)
            *status = WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND;
        else if (whisky_namespace_find_child_locked(parent, name, name_length,
                                                    case_insensitive))
            *status = WHISKY_NT_STATUS_OBJECT_NAME_COLLISION;
        else
            *status = WHISKY_NT_STATUS_SUCCESS;
        if (*status != WHISKY_NT_STATUS_SUCCESS) {
            mutex_unlock(&whisky_nt_namespace_lock);
            xa_erase(&table->entries, index);
            mutex_unlock(&table->lock);
            kfree(entry);
            kfree(name);
            whisky_object_put(object);
            return 0;
        }
        whisky_namespace_publish_locked(object, parent, name, name_length,
                                        permanent);
        mutex_unlock(&whisky_nt_namespace_lock);
    } else if (permanent) {
        mutex_lock(&whisky_nt_namespace_lock);
        whisky_object_set_permanent_locked(object, true);
        mutex_unlock(&whisky_nt_namespace_lock);
    }
    mutex_unlock(&table->lock);
    *status = WHISKY_NT_STATUS_SUCCESS;
    return ((unsigned long)index << 2) |
           (kernel_handle ? WHISKY_NT_HANDLE_KERNEL_MASK : 0);
}

static struct whisky_nt_object *whisky_device_top_locked(
    struct whisky_nt_object *device)
{
    lockdep_assert_held(&whisky_nt_device_lock);
    while (device->device_upper)
        device = device->device_upper;
    return device;
}

static struct whisky_nt_device_object_layout *whisky_file_volume_device(
    const struct whisky_nt_file_object_layout *file)
{
    struct whisky_nt_device_object_layout *device = READ_ONCE(file->device);
    struct whisky_nt_vpb *vpb = READ_ONCE(file->vpb);
    struct whisky_nt_device_object_layout *volume =
        vpb ? READ_ONCE(vpb->volume_device) : NULL;

    if (!volume && !(READ_ONCE(file->flags) & 0x800)) {
        vpb = READ_ONCE(device->vpb);
        if (vpb)
            volume = READ_ONCE(vpb->volume_device);
    }
    return volume ?: device;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoGetRelatedDeviceObject(
    struct whisky_nt_file_object_layout *file)
{
    struct whisky_nt_device_object_layout *device, *hint = NULL;
    struct whisky_nt_file_extension_layout *extension;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    device = whisky_file_volume_device(file);
    if (device->attached_device) {
        extension = READ_ONCE(file->extension);
        if (extension) {
            struct whisky_nt_device_object_layout **target =
                READ_ONCE(extension->target_device);

            if (target)
                hint = READ_ONCE(*target);
        }
        while (device != hint && device->attached_device)
            device = device->attached_device;
    }
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    return device;
}

static bool whisky_finish_device_delete_locked(struct whisky_nt_object *object)
{
    struct whisky_nt_device_object_layout *device = object->native_body;
    struct whisky_nt_driver_object_layout *driver =
        object->native_owner->native_body;
    void **link = &driver->device_object;

    lockdep_assert_held(&whisky_nt_device_lock);
    if (!object->native_delete_pending || !object->native_creation_reference ||
        object->device_upper || device->reference_count)
        return false;
    while (*link && *link != device)
        link = &((struct whisky_nt_device_object_layout *)*link)->next_device;
    if (*link)
        WRITE_ONCE(*link, device->next_device);
    object->native_creation_reference = false;
    return true;
}

static void whisky_device_fast_detach(struct whisky_nt_object *lower)
{
    struct whisky_nt_device_object_layout *lower_device = lower->native_body;
    struct whisky_nt_driver_object_layout *driver;
    struct whisky_nt_object *upper;
    struct whisky_nt_object *owner;
    struct whisky_nt_image *callback_image = NULL;
    unsigned long flags;
    void *dispatch;
    void *callback = NULL;
    bool drop_creation_reference;

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    if (!lower->native_delete_pending || !lower->native_creation_reference ||
        lower->device_detach_notifying || lower_device->reference_count ||
        !lower->device_upper) {
        if (READ_ONCE(whisky_device_diagnostics))
            pr_info("whisky_ntmm: fast detach reject lower=%px delete=%u creation=%u notifying=%u refs=%u upper=%px\n",
                    lower_device, lower->native_delete_pending,
                    lower->native_creation_reference,
                    lower->device_detach_notifying,
                    lower_device->reference_count, lower->device_upper);
        spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
        return;
    }
    upper = whisky_object_get(lower->device_upper);
    lower->device_detach_notifying = true;
    lower_device->reference_count++;
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);

    owner = upper->native_owner;
    spin_lock_irqsave(&owner->dispatch_lock, flags);
    spin_lock(&whisky_nt_device_lock);
    if (!owner->native_unloading && !owner->native_delete_pending &&
        lower->device_upper == upper) {
        driver = owner->native_body;
        dispatch = READ_ONCE(driver->fast_io_dispatch);
        if (dispatch && READ_ONCE(*(u32 *)dispatch) > 0x68)
            callback = READ_ONCE(*(void **)((u8 *)dispatch + 0x68));
        if (callback && whisky_image_claim_callback(callback, &callback_image))
            atomic_inc(&owner->active_dispatches);
        else
            callback = NULL;
    }
    if (READ_ONCE(whisky_device_diagnostics))
        pr_info("whisky_ntmm: fast detach owner=%px unloading=%u delete=%u callback=%px image=%px\n",
                owner, owner->native_unloading, owner->native_delete_pending,
                callback, callback_image);
    spin_unlock(&whisky_nt_device_lock);
    spin_unlock_irqrestore(&owner->dispatch_lock, flags);
    if (callback) {
        unsigned int depth = whisky_nt_callback_enter();

        whisky_call_nt_notification(callback, upper->native_body, lower_device);
        whisky_nt_callback_leave(depth);
        whisky_image_release_callback(callback_image);
        if (atomic_dec_and_test(&owner->active_dispatches))
            wake_up_all(&whisky_nt_driver_rundown);
    }

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    lower_device->reference_count--;
    lower->device_detach_notifying = false;
    drop_creation_reference = whisky_finish_device_delete_locked(lower);
    /* A deleted lower device may still be the upper device's list successor
     * when the detach callback performed the edge unlink first. */
    if (upper && !lower->device_upper &&
        ((struct whisky_nt_device_object_layout *)upper->native_body)->next_device ==
            lower_device)
        ((struct whisky_nt_device_object_layout *)upper->native_body)->next_device =
            lower_device->next_device;
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    if (drop_creation_reference)
        whisky_object_put(lower);
    whisky_object_put(upper);
}

static __maybe_unused u32 whisky_device_open_io_reference(
    struct whisky_nt_object *object, bool bypass_exclusive)
{
    struct whisky_nt_device_object_layout *device = object->native_body;
    struct whisky_nt_device_object_extension_layout *extension =
        device->device_object_extension;
    unsigned long flags;
    u32 device_flags;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    device_flags = READ_ONCE(device->flags);
    if (object->native_delete_pending ||
        READ_ONCE(object->native_owner->native_unloading) ||
        READ_ONCE(object->native_owner->native_delete_pending) ||
        (device_flags & WHISKY_NT_DO_DEVICE_INITIALIZING) ||
        (extension->extension_flags & (WHISKY_NT_DOE_ATTACH_BLOCKED |
                                       WHISKY_NT_DOE_START_PENDING))) {
        status = WHISKY_NT_STATUS_NO_SUCH_DEVICE;
    } else if ((device_flags & WHISKY_NT_DO_EXCLUSIVE) &&
               device->reference_count && !bypass_exclusive) {
        status = WHISKY_NT_STATUS_ACCESS_DENIED;
    } else {
        if (device->reference_count >= INT_MAX)
            whisky_nt_bugcheck(0x18, (unsigned long)device);
        whisky_object_get(object);
        WRITE_ONCE(device->reference_count, device->reference_count + 1);
    }
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    return status;
}

static __maybe_unused void whisky_device_close_io_reference(
    struct whisky_nt_object *object)
{
    struct whisky_nt_device_object_layout *device = object->native_body;
    unsigned long flags;
    bool drop_creation_reference;
    bool notify_upper;

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    if (!device->reference_count)
        whisky_nt_bugcheck(0x18, (unsigned long)device);
    WRITE_ONCE(device->reference_count, device->reference_count - 1);
    drop_creation_reference = whisky_finish_device_delete_locked(object);
    notify_upper = !device->reference_count && object->native_delete_pending &&
                   object->device_upper;
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    if (drop_creation_reference)
        whisky_object_put(object);
    if (notify_upper)
        whisky_device_fast_detach(object);
    whisky_object_put(object);
}

struct whisky_nt_io_security_context {
    void *security_qos;
    void *access_state;
    u32 desired_access;
    u32 full_create_options;
};

static u32 whisky_file_dispatch_irp(struct whisky_nt_object *file_object,
                                    u8 major, u32 irp_flags,
                                    u32 desired_access, u32 share_access,
                                    u32 create_options)
{
    struct whisky_nt_file_object_layout *file = file_object->native_body;
    struct whisky_nt_device_object_layout *device =
        whisky_nt_IoGetRelatedDeviceObject(file);
    struct whisky_nt_dispatch_event event = {};
    u64 iosb[2] = { WHISKY_NT_STATUS_PENDING, 0 };
    void *irp;
    u8 *stack;
    u32 status;
    struct whisky_nt_io_security_context security = {
        .desired_access = desired_access,
        .full_create_options = create_options,
    };

    if (!device)
        return WHISKY_NT_STATUS_NO_SUCH_DEVICE;
    whisky_nt_KeInitializeEvent(&event, 0, 0);
    irp = whisky_nt_build_fsd_request(major, device, NULL, 0, NULL,
                                      &event, iosb, true);
    if (!irp)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    /* IoCallDriver consumes the next stack location. The caller populates
     * the slot immediately below CurrentStackLocation. */
    stack = READ_ONCE(*(u8 **)((u8 *)irp + 0xb8)) -
            WHISKY_NT_IRP_STACK_SIZE;
    stack[0] = major;
    WRITE_ONCE(*(u32 *)((u8 *)irp + WHISKY_NT_IRP_FLAGS_OFFSET), irp_flags);
    if (major == 0) {
        WRITE_ONCE(*(void **)(stack + 0x08), &security);
        WRITE_ONCE(*(u32 *)(stack + 0x10), create_options | 0x01000000U);
        WRITE_ONCE(*(u16 *)(stack + 0x1a), share_access);
    }
    WRITE_ONCE(*(void **)((u8 *)irp + 0xc0), file);
    WRITE_ONCE(*(void **)(stack + 0x30), file);
    status = whisky_nt_IoCallDriver_impl(device, irp);
    if (major == 0) {
        if (status == WHISKY_NT_STATUS_PENDING)
            whisky_nt_KeWaitForSingleObject(
                (struct whisky_nt_dispatch_event *)file->event,
                0, 0, 0, NULL);
        status = READ_ONCE(file->final_status);
    } else if (status == WHISKY_NT_STATUS_PENDING) {
        whisky_nt_KeWaitForSingleObject(&event, 0, 0, 0, NULL);
        status = READ_ONCE(*(u32 *)iosb);
    }
    /* This synchronous helper owns the packet, including the CREATE and
     * close-style packets whose completion path leaves ownership with the
     * initiating thread through event publication. */
    whisky_nt_IoFreeIrp(irp);
    return status;
}

static void whisky_destroy_native_file(struct whisky_nt_object *object)
{
    struct whisky_nt_file_object_layout *file = object->native_body;


    if (!file)
        return;
    if (object->file_device_ref) {
        unsigned long flags;

        spin_lock_irqsave(&whisky_nt_file_teardown_lock, flags);
        if (!object->file_teardown_queued) {
            object->file_teardown_queued = true;
            object->file_teardown_major = 2;
            object->file_teardown_flags = 0x404;
            reinit_completion(&object->file_teardown_done);
            list_add_tail(&object->file_teardown_node,
                          &whisky_nt_file_teardown_queue);
            atomic64_inc(&whisky_nt_pnp_queue_generation);
            wake_up(&whisky_nt_pnp_event_wait);
        }
        spin_unlock_irqrestore(&whisky_nt_file_teardown_lock, flags);
        wait_for_completion(&object->file_teardown_done);
    }
    kfree(file->file_name.buffer);
    if (object->native_module_ref)
        module_put(THIS_MODULE);
}

static void whisky_nt_file_teardown_drain(void)
{
    LIST_HEAD(local);
    struct whisky_nt_object *object, *next;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_file_teardown_lock, flags);
    list_for_each_entry(object, &whisky_nt_file_teardown_queue,
                        file_teardown_node) {
        struct whisky_nt_object *device = object->file_device_ref;
        struct whisky_nt_object *driver = device ? device->native_owner : NULL;

        if (driver && READ_ONCE(driver->native_initializing)) {
            spin_unlock_irqrestore(&whisky_nt_file_teardown_lock, flags);
            return;
        }
    }
    list_splice_init(&whisky_nt_file_teardown_queue, &local);
    spin_unlock_irqrestore(&whisky_nt_file_teardown_lock, flags);
    list_for_each_entry_safe(object, next, &local, file_teardown_node) {
        list_del_init(&object->file_teardown_node);
        if (object->file_device_ref) {
            whisky_file_dispatch_irp(object, object->file_teardown_major,
                                     object->file_teardown_flags, 0, 0, 0);
            whisky_device_close_io_reference(object->file_device_ref);
            object->file_device_ref = NULL;
        }
        complete(&object->file_teardown_done);
    }
}

static void whisky_finish_driver_device_initialization(
    struct whisky_nt_object *driver_object)
{
    struct whisky_nt_object *device;
    unsigned long flags;

    mutex_lock(&whisky_nt_native_lock);
    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    list_for_each_entry(device, &driver_object->native_children,
                        native_owner_node) {
        struct whisky_nt_device_object_layout *body = device->native_body;

        WRITE_ONCE(body->flags, READ_ONCE(body->flags) &
                   ~WHISKY_NT_DO_DEVICE_INITIALIZING);
    }
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    mutex_unlock(&whisky_nt_native_lock);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoGetDeviceObjectPointer(
    struct whisky_nt_kernel_unicode_string *name, u32 desired_access,
    struct whisky_nt_file_object_layout **file_out,
    struct whisky_nt_device_object_layout **device_out)
{
    struct whisky_task_context *context;
    struct whisky_nt_object_attributes_header attributes = {
        .length = sizeof(attributes),
        .attributes = WHISKY_NT_OBJ_KERNEL_HANDLE |
                     WHISKY_NT_OBJ_CASE_INSENSITIVE,
    };
    struct whisky_nt_object *device_object;
    struct whisky_nt_object *file_object;
    struct whisky_nt_file_object_layout *file;
    struct whisky_nt_device_object_layout *device;
    u16 *path = NULL;
    u16 path_length;
    u32 status;

    if (!name || !file_out || !device_out)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    *file_out = NULL;
    *device_out = NULL;
    status = whisky_copy_kernel_unicode_string(name, &path, &path_length);
    if (status)
        return status == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                   WHISKY_NT_STATUS_INVALID_PARAMETER;
    context = whisky_find_task_context_get(current);
    device_object = NULL;
    status = whisky_resolve_named(context ? context->process : NULL,
                                  &attributes, path, path_length, true,
                                  &device_object);
    if (context)
        whisky_context_put(context);
    kfree(path);
    if (status || !device_object)
        return status == -ENOENT ? WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND :
               status == -ENOTDIR ? WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND :
               status;
    if (device_object->type != WHISKY_NT_OBJECT_DEVICE) {
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    }
    status = whisky_device_open_io_reference(device_object, false);
    if (status) {
        whisky_object_put(device_object);
        return status;
    }
    file = kzalloc(sizeof(*file), GFP_KERNEL);
    file_object = whisky_alloc_native_object(
        WHISKY_NT_OBJECT_FILE, file, sizeof(*file), NULL);
    if (!file || !file_object) {
        kfree(file);
        whisky_device_close_io_reference(device_object);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    if (!try_module_get(THIS_MODULE)) {
        whisky_object_put(file_object);
        whisky_device_close_io_reference(device_object);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_DELETE_PENDING;
    }
    file_object->native_module_ref = true;
    file->type = 5;
    file->size = sizeof(*file);
    file->device = device_object->native_body;
    file->flags = 0;
    file->file_name.buffer = kmemdup(name->buffer, name->length, GFP_KERNEL);
    if (!file->file_name.buffer) {
        whisky_object_put(file_object);
        whisky_device_close_io_reference(device_object);
        whisky_object_put(device_object);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    file->file_name.length = name->length;
    file->file_name.maximum_length = name->length;
    whisky_nt_KeInitializeEvent(
        (struct whisky_nt_dispatch_event *)file->event, 0, 0);
    file_object->native_destroy = whisky_destroy_native_file;
    file_object->file_device_ref = device_object;
    mutex_lock(&whisky_nt_native_lock);
    whisky_publish_native_object_locked(file_object);
    mutex_unlock(&whisky_nt_native_lock);
    device = whisky_nt_IoGetRelatedDeviceObject(file);
    status = whisky_file_dispatch_irp(file_object, 0, 0x884,
                                      desired_access, 3, 0x40);
    if ((s32)status < 0) {
        whisky_object_put(file_object);
        return status;
    }
    file_object->file_create_succeeded = true;
    whisky_object_put(device_object);
    *file_out = file;
    *device_out = device;
    return WHISKY_NT_STATUS_SUCCESS;
}

static void *whisky_attach_device_stack(void *source_body, void *target_body,
                                       void **attached_to)
{
    struct whisky_nt_object *source = whisky_reference_native_body(
        source_body, WHISKY_NT_OBJECT_DEVICE);
    struct whisky_nt_object *target = whisky_reference_native_body(
        target_body, WHISKY_NT_OBJECT_DEVICE);
    struct whisky_nt_device_object_extension_layout *source_ext;
    struct whisky_nt_device_object_extension_layout *lower_ext;
    struct whisky_nt_device_object_layout *source_device = source_body;
    struct whisky_nt_device_object_layout *lower_device;
    struct whisky_nt_object *lower;
    unsigned long flags;
    void *result = NULL;

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    if (!source || !target || source->device_lower || source->device_upper ||
        source->native_delete_pending || target->native_delete_pending ||
        READ_ONCE(source->native_owner->native_delete_pending) ||
        READ_ONCE(target->native_owner->native_delete_pending) ||
        READ_ONCE(source->native_owner->native_unloading) ||
        READ_ONCE(target->native_owner->native_unloading))
        goto out;
    lower = whisky_device_top_locked(target);
    lower_device = lower->native_body;
    lower_ext = lower_device->device_object_extension;
    if (source == lower || lower->native_delete_pending ||
        READ_ONCE(lower->native_owner->native_delete_pending) ||
        READ_ONCE(lower->native_owner->native_unloading) ||
        (READ_ONCE(lower_device->flags) & WHISKY_NT_DO_DEVICE_INITIALIZING) ||
        (lower_ext->extension_flags & WHISKY_NT_DOE_ATTACH_BLOCKED) ||
        lower_device->stack_size >= 0x7d)
        goto out;
    source_ext = source_device->device_object_extension;
    result = lower_device;
    if (attached_to)
        WRITE_ONCE(*attached_to, result);
    source_device->stack_size = lower_device->stack_size + 1;
    source_device->alignment_requirement = lower_device->alignment_requirement;
    source_device->sector_size = lower_device->sector_size;
    source_ext->extension_flags |= lower_ext->extension_flags &
                                  WHISKY_NT_DOE_START_PENDING;
    source_device->flags |= lower_device->flags & WHISKY_NT_DO_ATTACHMENT_INHERITED;
    /* Each edge holds both endpoints through deletion and detach. */
    lower->device_upper = whisky_object_get(source);
    source->device_lower = whisky_object_get(lower);
    lower_device->spare1++;
    WRITE_ONCE(source_ext->attached_to, lower_device);
    smp_store_release(&lower_device->attached_device, source_device);
out:
    if (attached_to && !result)
        WRITE_ONCE(*attached_to, NULL);
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    whisky_object_put(target);
    whisky_object_put(source);
    return result;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoAttachDeviceToDeviceStack(
    void *source, void *target)
{
    return whisky_attach_device_stack(source, target, NULL);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoAttachDeviceToDeviceStackSafe(
    void *source, void *target, void **attached_to)
{
    return whisky_attach_device_stack(source, target, attached_to) ?
        WHISKY_NT_STATUS_SUCCESS : WHISKY_NT_STATUS_NO_SUCH_DEVICE;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoAttachDeviceByPointer(
    void *source, void *target)
{
    return whisky_nt_IoAttachDeviceToDeviceStackSafe(source, target, NULL);
}

static struct whisky_nt_object *whisky_unlink_upper_device_locked(
    struct whisky_nt_object *target)
{
    struct whisky_nt_object *upper = target->device_upper;
    struct whisky_nt_device_object_layout *upper_device;
    struct whisky_nt_device_object_layout *lower_device = target->native_body;
    struct whisky_nt_device_object_extension_layout *upper_ext;

    lockdep_assert_held(&whisky_nt_device_lock);
    if (!upper)
        return NULL;
    upper_device = upper->native_body;
    upper_ext = upper_device->device_object_extension;
    WRITE_ONCE(upper_ext->attached_to, NULL);
    WRITE_ONCE(lower_device->attached_device, NULL);
    upper->device_lower = NULL;
    target->device_upper = NULL;
    return upper;
}

static void WHISKY_NT_MS_ABI whisky_nt_IoDetachDevice(void *device)
{
    struct whisky_nt_object *target = whisky_reference_native_body_state(
        device, WHISKY_NT_OBJECT_DEVICE, true);
    struct whisky_nt_object *upper;
    unsigned long flags;
    bool drop_creation_reference;

    if (!target)
        return;
    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    upper = whisky_unlink_upper_device_locked(target);
    drop_creation_reference = upper && whisky_finish_device_delete_locked(target);
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    if (drop_creation_reference)
        whisky_object_put(target);
    if (upper) {
        whisky_object_put(upper);
        whisky_object_put(target); /* Attachment's reference to target. */
    }
    whisky_object_put(target);
}

static void whisky_discard_driver_attachment_edges(struct whisky_nt_object *driver)
{
    for (;;) {
        struct whisky_nt_object *device, *upper, *lower = NULL;
        unsigned long flags;
        bool drop_creation_reference = false;

        mutex_lock(&whisky_nt_native_lock);
        spin_lock_irqsave(&whisky_nt_device_lock, flags);
        list_for_each_entry(device, &whisky_nt_native_objects, native_node) {
            if (device->type != WHISKY_NT_OBJECT_DEVICE ||
                device->native_owner != driver)
                continue;
            if (device->device_upper)
                lower = device;
            else
                lower = device->device_lower;
            if (lower)
                break;
        }
        upper = lower ? whisky_unlink_upper_device_locked(lower) : NULL;
        if (upper)
            drop_creation_reference = whisky_finish_device_delete_locked(lower);
        spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
        mutex_unlock(&whisky_nt_native_lock);
        if (!upper)
            return;
        if (drop_creation_reference)
            whisky_object_put(lower);
        whisky_object_put(lower); /* Attachment's reference to lower. */
        whisky_object_put(upper);
    }
}

static bool whisky_driver_devices_busy_locked(struct whisky_nt_object *driver)
{
    struct whisky_nt_object *object;

    lockdep_assert_held(&whisky_nt_native_lock);
    lockdep_assert_held(&whisky_nt_device_lock);
    list_for_each_entry(object, &whisky_nt_native_objects, native_node) {
        struct whisky_nt_device_object_layout *device;

        if (object->type != WHISKY_NT_OBJECT_DEVICE ||
            object->native_owner != driver)
            continue;
        device = object->native_body;
        if (device->reference_count ||
            (object->device_upper && object->device_upper->native_owner != driver) ||
            (object->device_lower && object->device_lower->native_owner != driver))
            return true;
    }
    return false;
}

static void *whisky_get_attached_device(void *body, bool reference)
{
    struct whisky_nt_object *input = whisky_reference_native_body_state(
        body, WHISKY_NT_OBJECT_DEVICE, true);
    struct whisky_nt_object *top;
    unsigned long flags;
    void *result;

    if (!input)
        return NULL;
    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    top = whisky_device_top_locked(input);
    if (reference)
        whisky_object_get(top);
    result = top->native_body;
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    whisky_object_put(input);
    return result;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoGetAttachedDevice(void *device)
{
    return whisky_get_attached_device(device, false);
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoGetAttachedDeviceReference(void *device)
{
    return whisky_get_attached_device(device, true);
}

static void *whisky_get_lower_device(void *body, bool base)
{
    struct whisky_nt_object *input = whisky_reference_native_body_state(
        body, WHISKY_NT_OBJECT_DEVICE, true);
    struct whisky_nt_device_object_layout *device = body;
    struct whisky_nt_device_object_extension_layout *extension;
    struct whisky_nt_object *result = NULL;
    unsigned long flags;

    if (!input)
        return NULL;
    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    if (base) {
        result = input;
        while (result->device_lower)
            result = result->device_lower;
    } else {
        extension = device->device_object_extension;
        if (!(extension->extension_flags & (WHISKY_NT_DOE_DELETE_PENDING |
              WHISKY_NT_DOE_REMOVE_PENDING | WHISKY_NT_DOE_REMOVE_PROCESSED)))
            result = input->device_lower;
    }
    whisky_object_get(result);
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    whisky_object_put(input);
    return result ? result->native_body : NULL;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoGetLowerDeviceObject(void *device)
{
    return whisky_get_lower_device(device, false);
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoGetDeviceAttachmentBaseRef(void *device)
{
    return whisky_get_lower_device(device, true);
}

static void whisky_nt_pnp_detach_device_node(void *device_body)
{
    struct whisky_nt_device_object_layout *device = device_body;
    struct whisky_nt_device_object_extension_layout *extension;
    struct whisky_nt_pnp_device_node *node;

    if (!device || !device->device_object_extension)
        return;
    extension = device->device_object_extension;
    node = xchg(&extension->device_node, NULL);
    if (!node)
        return;
    whisky_nt_pnp_node_remove(node);
    whisky_nt_pnp_node_put(node);
}

static void whisky_nt_pnp_retire_device_node(void *device_body)
{
    struct whisky_nt_device_object_layout *device = device_body;
    struct whisky_nt_device_object_extension_layout *extension;
    struct whisky_nt_pnp_device_node *node;

    if (!device || !device->device_object_extension)
        return;
    extension = device->device_object_extension;
    node = READ_ONCE(extension->device_node);
    if (node)
        whisky_nt_pnp_node_remove(node);
}

static void whisky_destroy_native_device(struct whisky_nt_object *object)
{
    struct whisky_nt_device_object_layout *device = object->native_body;

    if (!device)
        return;
    whisky_nt_pnp_detach_device_node(device);
    if (object->initial_vpb)
        whisky_nt_pool_free(object->initial_vpb, 0x20627056U, true, 0);
}

static void whisky_nt_IoDeleteDevice_impl(void *device_body)
{
    struct whisky_nt_object *object;
    struct whisky_nt_object *parent = NULL;
    bool drop_creation_reference;
    bool drop_permanent_reference;
    unsigned long flags;

    object = whisky_reference_native_body(device_body,
                                          WHISKY_NT_OBJECT_DEVICE);
    if (!object)
        return;
    mutex_lock(&whisky_nt_native_lock);
    if (object->native_delete_pending) {
        mutex_unlock(&whisky_nt_native_lock);
        whisky_object_put(object);
        return;
    }
    spin_lock_irqsave(&object->native_owner->dispatch_lock, flags);
    spin_lock(&whisky_nt_device_lock);
    WRITE_ONCE(object->native_delete_pending, true);
    {
        struct whisky_nt_device_object_layout *device = device_body;
        struct whisky_nt_device_object_extension_layout *extension =
            device->device_object_extension;

        WRITE_ONCE(extension->extension_flags,
                   extension->extension_flags | WHISKY_NT_DOE_DELETE_PENDING);
    }
    drop_creation_reference = whisky_finish_device_delete_locked(object);
    spin_unlock(&whisky_nt_device_lock);
    spin_unlock_irqrestore(&object->native_owner->dispatch_lock, flags);
    if (!list_empty(&object->native_owner_node))
        list_del_init(&object->native_owner_node);
    mutex_unlock(&whisky_nt_native_lock);
    whisky_nt_pnp_retire_device_node(device_body);
    mutex_lock(&whisky_nt_namespace_lock);
    if (object->namespace_published) {
        parent = whisky_namespace_unpublish_locked(object);
    }
    drop_permanent_reference =
        whisky_object_set_permanent_locked(object, false);
    mutex_unlock(&whisky_nt_namespace_lock);
    if (parent) {
        whisky_object_put(parent);
        whisky_object_put(object);
    }
    if (drop_creation_reference)
        whisky_object_put(object);
    else {
        whisky_device_fast_detach(object);
    }
    if (drop_permanent_reference)
        whisky_object_put(object);
    whisky_object_put(object);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoDeleteDevice(void *device_body)
{
    whisky_nt_xstate_suspend();
    whisky_nt_IoDeleteDevice_impl(device_body);
    whisky_nt_xstate_resume();
}

static struct whisky_nt_irp_meta *whisky_irp_meta_get(void *irp)
{
    struct whisky_nt_irp_meta *meta;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    hash_for_each_possible(whisky_nt_irps, meta, node,
                           (unsigned long)irp) {
        if (meta->irp == irp && refcount_inc_not_zero(&meta->refs)) {
            spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
            return meta;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    return NULL;
}

static void whisky_irp_release_devices(struct whisky_nt_irp_meta *meta);
static void whisky_irp_meta_put(struct whisky_nt_irp_meta *meta);
static u8 whisky_irp_cancel(void *irp, struct whisky_nt_irp_meta *meta,
                            struct whisky_task_context *requestor);

static struct whisky_task_context *whisky_irp_unlink_requestor_locked(
    struct whisky_nt_irp_meta *meta)
{
    struct whisky_task_context *context = meta->requestor;

    lockdep_assert_held(&whisky_nt_irp_lock);
    if (!context)
        return NULL;
    if (!list_empty(&meta->requestor_node)) {
        list_del_init(&meta->requestor_node);
        list_del_init((struct list_head *)((u8 *)meta->irp + 0x20));
        wake_up_all(&context->io_rundown_wait);
    }
    meta->requestor = NULL;
    WRITE_ONCE(*(void **)((u8 *)meta->irp + 0x98), NULL);
    return context;
}

static void whisky_irp_retire_requestor(struct whisky_nt_irp_meta *meta)
{
    struct whisky_task_context *context;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    context = whisky_irp_unlink_requestor_locked(meta);
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    if (context)
        whisky_context_put(context);
}

static bool whisky_irp_requestor_drained(struct whisky_task_context *context)
{
    unsigned long flags;
    bool drained;

    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    drained = list_empty(&context->pending_irps);
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    return drained;
}

static void whisky_nt_initialize_io_policy(void)
{
    static const u16 key_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\I/O System";
    static const u16 name[] = u"IoIrpCompletionTimeoutInSeconds";
    struct whisky_nt_object *key;
    struct whisky_registry_value *value;
    u32 seconds = 300;

    if (atomic_read(&whisky_nt_irp_completion_timeout))
        return;
    key = whisky_registry_namespace_key(key_path, sizeof(key_path) - sizeof(u16),
                                        false);
    if (key) {
        mutex_lock(&key->registry_values->lock);
        value = whisky_registry_find_value_locked(
            key->registry_values, name, sizeof(name) - sizeof(u16));
        if (value && value->type == WHISKY_NT_REG_DWORD &&
            value->data_length == sizeof(seconds)) {
            u32 configured = get_unaligned_le32(value->data);

            if (configured >= 2 && configured <= 300)
                seconds = configured;
        }
        mutex_unlock(&key->registry_values->lock);
        whisky_object_put(key);
    }
    atomic_cmpxchg(&whisky_nt_irp_completion_timeout, 0, seconds);
}

static void whisky_nt_initialize_memory_policy(void)
{
    static const u16 key_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
    static const u16 name[] = u"DisablePagingExecutive";
    struct whisky_nt_object *key;
    struct whisky_registry_value *value;
    u32 disable_paging = 0;

    mutex_lock(&whisky_memory_policy_lock);
    if (whisky_memory_policy_initialized) {
        mutex_unlock(&whisky_memory_policy_lock);
        return;
    }

    key = whisky_registry_namespace_key(
        key_path, sizeof(key_path) - sizeof(u16), false);
    if (key) {
        mutex_lock(&key->registry_values->lock);
        value = whisky_registry_find_value_locked(
            key->registry_values, name, sizeof(name) - sizeof(u16));
        if (value && value->type == WHISKY_NT_REG_DWORD &&
            value->data_length == sizeof(disable_paging))
            disable_paging = get_unaligned_le32(value->data) != 0;
        mutex_unlock(&key->registry_values->lock);
        whisky_object_put(key);
    }

    if (disable_paging)
        WRITE_ONCE(whisky_mi_flags,
                   READ_ONCE(whisky_mi_flags) |
                       WHISKY_MI_FLAG_DISABLE_PAGING_EXECUTIVE);
    else
        WRITE_ONCE(whisky_mi_flags,
                   READ_ONCE(whisky_mi_flags) &
                       ~WHISKY_MI_FLAG_DISABLE_PAGING_EXECUTIVE);
    whisky_memory_policy_initialized = true;
    mutex_unlock(&whisky_memory_policy_lock);
}

static void whisky_irp_rundown_requestor(struct whisky_task_context *context)
{
    unsigned long flags;
    struct whisky_nt_irp_meta *entry, *request;
    unsigned long deadline;
    unsigned int seconds;

    for (;;) {
        request = NULL;
        spin_lock_irqsave(&whisky_nt_irp_lock, flags);
        list_for_each_entry(entry, &context->pending_irps, requestor_node) {
            if (entry->requestor_cancel_issued || entry->finalizing)
                continue;
            entry->requestor_cancel_issued = true;
            if (refcount_inc_not_zero(&entry->refs))
                request = entry;
            break;
        }
        spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
        if (!request)
            break;
        whisky_irp_cancel(request->irp, request, context);
        whisky_irp_meta_put(request);
    }

    seconds = atomic_read(&whisky_nt_irp_completion_timeout);
    deadline = jiffies + (seconds ?: 300) * HZ;
    while (!whisky_irp_requestor_drained(context)) {
        unsigned long now;

        while (whisky_nt_deliver_apc(context, 0))
            cond_resched();
        now = jiffies;
        if (time_after_eq(now, deadline))
            break;
        wait_event_timeout(context->io_rundown_wait,
            whisky_irp_requestor_drained(context) ||
            (atomic_read(&context->io_completion_apcs) &&
             !READ_ONCE(context->special_apc_disable)), deadline - now);
    }
    if (whisky_irp_requestor_drained(context))
        return;

    for (;;) {
        struct whisky_task_context *released = NULL;

        spin_lock_irqsave(&whisky_nt_irp_lock, flags);
        list_for_each_entry(entry, &context->pending_irps, requestor_node) {
            entry->requestor_disassociated = true;
            released = whisky_irp_unlink_requestor_locked(entry);
            break;
        }
        spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
        if (!released)
            break;
        whisky_context_put(released);
    }
    WARN_ON_ONCE(!whisky_irp_requestor_drained(context));
}

static bool whisky_irp_bind_requestor(struct whisky_nt_irp_meta *meta, bool queue)
{
    struct whisky_task_context *context = whisky_find_task_context_get(current);
    unsigned long flags;

    if (!context)
        return false;
    if (!try_module_get(THIS_MODULE)) {
        whisky_context_put(context);
        return false;
    }
    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    if (context->io_rundown) {
        spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
        module_put(THIS_MODULE);
        whisky_context_put(context);
        return false;
    }
    meta->fsd_module_ref = true;
    meta->requestor = context;
    meta->requestor_mm = current->mm;
    if (meta->requestor_mm)
        mmgrab(meta->requestor_mm);
    WRITE_ONCE(*(void **)((u8 *)meta->irp + 0x98), context);
    if (queue) {
        list_add_tail(&meta->requestor_node, &context->pending_irps);
        list_add_tail((struct list_head *)((u8 *)meta->irp + 0x20),
                      &context->pending_irp_links);
    }
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    return true;
}

static void whisky_irp_put_completion(struct whisky_nt_irp_completion *entry)
{
    if (!entry)
        return;
    whisky_image_release_callback(entry->image);
    atomic_dec(&entry->device->native_owner->registered_irp_completions);
    whisky_object_put(entry->device);
    kfree(entry);
    module_put(THIS_MODULE);
}

static void whisky_irp_release_completions(struct whisky_nt_irp_meta *meta)
{
    LIST_HEAD(released);
    struct whisky_nt_irp_completion *entry, *next;
    unsigned long flags;

    spin_lock_irqsave(&meta->lock, flags);
    list_splice_init(&meta->completions, &released);
    spin_unlock_irqrestore(&meta->lock, flags);
    list_for_each_entry_safe(entry, next, &released, node) {
        list_del(&entry->node);
        whisky_irp_put_completion(entry);
    }
}

static void whisky_irp_meta_put(struct whisky_nt_irp_meta *meta)
{
    if (meta && refcount_dec_and_test(&meta->refs)) {
        bool module_ref = meta->fsd_module_ref;

        whisky_irp_retire_requestor(meta);
        if (meta->requestor_mm)
            mmdrop(meta->requestor_mm);
        /* The final metadata reference owns any references left after an
         * abnormal teardown. Detach them through the same locked path used
         * by normal completion and reuse before dropping object references. */
        whisky_irp_release_devices(meta);
        whisky_irp_release_completions(meta);
        if (meta->master_meta)
            whisky_irp_meta_put(meta->master_meta);
        if (meta->owned_allocation)
            kfree(meta->irp);
        kfree(meta);
        if (module_ref)
            module_put(THIS_MODULE);
    }
}

static bool whisky_irp_meta_register(struct whisky_nt_irp_meta *meta)
{
    struct whisky_nt_irp_meta *existing;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    hash_for_each_possible(whisky_nt_irps, existing, node,
                           (unsigned long)meta->irp) {
        if (existing->irp == meta->irp) {
            spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
            return false;
        }
    }
    hash_add(whisky_nt_irps, &meta->node, (unsigned long)meta->irp);
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    return true;
}

static void whisky_irp_release_devices(struct whisky_nt_irp_meta *meta)
{
    LIST_HEAD(released);
    struct whisky_nt_irp_device_reference *reference, *next;
    unsigned long flags;

    if (!meta)
        return;

    spin_lock_irqsave(&meta->lock, flags);
    list_splice_init(&meta->device_references, &released);
    spin_unlock_irqrestore(&meta->lock, flags);
    list_for_each_entry_safe(reference, next, &released, node) {
        list_del(&reference->node);
        whisky_image_release_callback(reference->completion_image);
        atomic_dec(&reference->object->native_owner->outstanding_dispatch_irps);
        whisky_object_put(reference->object);
        kfree(reference);
        module_put(THIS_MODULE);
    }
}

static bool whisky_irp_copy_to_user(struct whisky_nt_irp_meta *meta,
                                     void __user *destination,
                                     const void *source, size_t length)
{
    if (meta && meta->fsd_request) {
        if (!meta->requestor_mm || current->mm != meta->requestor_mm)
            return false;
        if (!in_atomic() && !irqs_disabled())
            return !copy_to_user(destination, source, length);
    }
    return !copy_to_user_nofault(destination, source, length);
}

static bool whisky_irp_release_buffer(struct whisky_nt_irp_meta *meta,
                                      void *irp, bool copy_back,
                                      u64 information)
{
    u32 flags;
    u32 status;
    bool copied = true;
    size_t copy_length;

    if (!meta || !meta->buffered_io || !meta->system_buffer)
        return true;
    flags = READ_ONCE(*(u32 *)((u8 *)irp + WHISKY_NT_IRP_FLAGS_OFFSET));
    status = READ_ONCE(*(u32 *)((u8 *)irp + 0x30));
    copy_length = min_t(u64, information, meta->buffer_length);
    if (copy_back && (flags & 0x50) == 0x50 &&
        status != WHISKY_NT_STATUS_VERIFY_REQUIRED && (status >> 30) != 3 &&
        meta->user_buffer && copy_length) {
        if (access_ok((void __user *)meta->user_buffer, copy_length))
            copied = whisky_irp_copy_to_user(
                meta, (void __user *)meta->user_buffer,
                meta->system_buffer, copy_length);
        else
            copied = whisky_copy_to_kernel_nofault(
                         meta->user_buffer, meta->system_buffer,
                         copy_length) == 0;
    }
    whisky_nt_pool_free(meta->system_buffer, 0, false,
                        (unsigned long)__builtin_return_address(0));
    meta->system_buffer = NULL;
    meta->user_buffer = NULL;
    meta->buffer_length = 0;
    meta->buffered_io = false;
    WRITE_ONCE(*(void **)((u8 *)irp + WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET),
               NULL);
    WRITE_ONCE(*(u32 *)((u8 *)irp + WHISKY_NT_IRP_FLAGS_OFFSET),
               flags & ~0x30U);
    return copied;
}

static void whisky_irp_meta_remove(struct whisky_nt_irp_meta *meta)
{
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    if (!hlist_unhashed(&meta->node))
        hlist_del_init(&meta->node);
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
}

struct whisky_nt_mdl_layout {
    void *next;
    s16 size;
    s16 flags;
    void *process;
    void *mapped_system_va;
    void *start_va;
    u32 byte_count;
    u32 byte_offset;
};

struct whisky_nt_mdl_meta {
    struct hlist_node node;
    refcount_t refs;
    spinlock_t lock;
    void *mdl;
    unsigned long page_count;
    struct whisky_nt_mdl_pin *pin;
    bool locking;
    bool retired;
};

struct whisky_nt_mdl_pin {
    struct work_struct release_work;
    struct mm_struct *mm;
    unsigned long mapping_index;
    unsigned long page_count;
    bool write_access;
    struct page *pages[];
};

#define WHISKY_NT_SYSTEM_PTE_COUNT (SZ_64M / PAGE_SIZE)

static DEFINE_SPINLOCK(whisky_nt_system_pte_lock);
static DECLARE_BITMAP(whisky_nt_system_pte_used, WHISKY_NT_SYSTEM_PTE_COUNT);
static pte_t **whisky_nt_system_ptes;
static void *whisky_nt_system_pte_base;
static unsigned long whisky_nt_system_pte_free = WHISKY_NT_SYSTEM_PTE_COUNT;

static void whisky_nt_flush_kernel_tlb(void *unused)
{
    __flush_tlb_global();
}

static int whisky_nt_capture_system_pte(pte_t *pte, unsigned long address,
                                         void *unused)
{
    unsigned long index = (address - (unsigned long)whisky_nt_system_pte_base) >>
                          PAGE_SHIFT;

    whisky_nt_system_ptes[index] = pte;
    set_pte(pte, __pte(0));
    return 0;
}

static int whisky_nt_system_ptes_init(void)
{
    struct page **pages;
    struct page *seed;
    int status = -ENOMEM;

    pages = kvmalloc_array(WHISKY_NT_SYSTEM_PTE_COUNT, sizeof(*pages), GFP_KERNEL);
    if (!pages)
        return status;
    seed = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!seed)
        goto free_pages;
    whisky_nt_system_ptes = kvmalloc_array(WHISKY_NT_SYSTEM_PTE_COUNT,
                                           sizeof(*whisky_nt_system_ptes),
                                           GFP_KERNEL);
    if (!whisky_nt_system_ptes)
        goto free_seed;
    for (unsigned long i = 0; i < WHISKY_NT_SYSTEM_PTE_COUNT; ++i)
        pages[i] = seed;
    whisky_nt_system_pte_base =
        vmap(pages, WHISKY_NT_SYSTEM_PTE_COUNT, VM_MAP, PAGE_KERNEL);
    if (!whisky_nt_system_pte_base)
        goto free_ptes;
    status = apply_to_page_range(current->active_mm,
                                 (unsigned long)whisky_nt_system_pte_base,
                                 SZ_64M, whisky_nt_capture_system_pte, NULL);
    if (!status) {
        on_each_cpu_cond_mask(NULL, whisky_nt_flush_kernel_tlb, NULL, true,
                              cpu_online_mask);
        goto free_seed;
    }
    vunmap(whisky_nt_system_pte_base);
    whisky_nt_system_pte_base = NULL;
free_ptes:
    kvfree(whisky_nt_system_ptes);
    whisky_nt_system_ptes = NULL;
free_seed:
    __free_page(seed);
free_pages:
    kvfree(pages);
    return status;
}

static void whisky_nt_system_ptes_destroy(void)
{
    WARN_ON_ONCE(whisky_nt_system_pte_free != WHISKY_NT_SYSTEM_PTE_COUNT);
    vunmap(whisky_nt_system_pte_base);
    kvfree(whisky_nt_system_ptes);
}

static void *whisky_nt_map_mdl_pin(struct whisky_nt_mdl_pin *pin, u32 priority)
{
    unsigned long flags;
    unsigned long index;
    unsigned long reserve = priority & 0x20U ? 0 :
        (priority & ~(WHISKY_NT_MDL_MAPPING_NO_WRITE |
                      WHISKY_NT_MDL_MAPPING_NO_EXECUTE)) == 0x10U ? 512 : 2048;
    pgprot_t protection = priority & WHISKY_NT_MDL_MAPPING_NO_WRITE ?
        ((priority & WHISKY_NT_MDL_MAPPING_NO_EXECUTE) ?
         PAGE_KERNEL_RO : PAGE_KERNEL_ROX) :
        ((priority & WHISKY_NT_MDL_MAPPING_NO_EXECUTE) ?
         PAGE_KERNEL : PAGE_KERNEL_EXEC);

    spin_lock_irqsave(&whisky_nt_system_pte_lock, flags);
    if (pin->page_count > whisky_nt_system_pte_free ||
        whisky_nt_system_pte_free - pin->page_count < reserve) {
        spin_unlock_irqrestore(&whisky_nt_system_pte_lock, flags);
        return NULL;
    }
    index = bitmap_find_next_zero_area(whisky_nt_system_pte_used,
                                       WHISKY_NT_SYSTEM_PTE_COUNT, 0,
                                       pin->page_count, 0);
    if (index >= WHISKY_NT_SYSTEM_PTE_COUNT) {
        spin_unlock_irqrestore(&whisky_nt_system_pte_lock, flags);
        return NULL;
    }
    bitmap_set(whisky_nt_system_pte_used, index, pin->page_count);
    whisky_nt_system_pte_free -= pin->page_count;
    spin_unlock_irqrestore(&whisky_nt_system_pte_lock, flags);

    for (unsigned long i = 0; i < pin->page_count; ++i)
        set_pte(whisky_nt_system_ptes[index + i],
                mk_pte(pin->pages[i], protection));
    pin->mapping_index = index;
    return (u8 *)whisky_nt_system_pte_base + (index << PAGE_SHIFT);
}

#define WHISKY_NT_MDL_MAPPED_TO_SYSTEM_VA 0x0001U
#define WHISKY_NT_MDL_PAGES_LOCKED 0x0002U
#define WHISKY_NT_MDL_SOURCE_IS_NONPAGED_POOL 0x0004U
#define WHISKY_NT_MDL_WRITE_OPERATION 0x0080U

static DEFINE_HASHTABLE(whisky_nt_mdls, 8);
static DEFINE_SPINLOCK(whisky_nt_mdl_lock);
static bool whisky_mdl_diagnostics;
module_param_named(mdl_diagnostics, whisky_mdl_diagnostics, bool, 0444);

static struct whisky_nt_mdl_meta *whisky_mdl_meta_get(void *mdl)
{
    struct whisky_nt_mdl_meta *meta;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_mdl_lock, flags);
    hash_for_each_possible(whisky_nt_mdls, meta, node, (unsigned long)mdl) {
        if (meta->mdl == mdl && refcount_inc_not_zero(&meta->refs)) {
            spin_unlock_irqrestore(&whisky_nt_mdl_lock, flags);
            return meta;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_mdl_lock, flags);
    return NULL;
}

static void whisky_mdl_meta_add(struct whisky_nt_mdl_meta *meta)
{
    unsigned long flags;

    refcount_set(&meta->refs, 1); /* registry ownership */
    spin_lock_irqsave(&whisky_nt_mdl_lock, flags);
    hash_add(whisky_nt_mdls, &meta->node, (unsigned long)meta->mdl);
    spin_unlock_irqrestore(&whisky_nt_mdl_lock, flags);
}

static bool whisky_mdl_meta_remove(struct whisky_nt_mdl_meta *meta)
{
    unsigned long flags;
    bool removed = false;

    spin_lock_irqsave(&whisky_nt_mdl_lock, flags);
    if (!hlist_unhashed(&meta->node)) {
        hlist_del_init(&meta->node);
        removed = true;
    }
    spin_unlock_irqrestore(&whisky_nt_mdl_lock, flags);
    return removed;
}

static void whisky_mdl_meta_put(struct whisky_nt_mdl_meta *meta)
{
    if (!meta || !refcount_dec_and_test(&meta->refs))
        return;
    kfree(meta->mdl);
    kfree(meta);
}

static void whisky_mdl_release_pin(struct work_struct *work)
{
    struct whisky_nt_mdl_pin *pin =
        container_of(work, struct whisky_nt_mdl_pin, release_work);

    if (pin->mapping_index != ULONG_MAX) {
        unsigned long flags;

        for (unsigned long i = 0; i < pin->page_count; ++i)
            set_pte(whisky_nt_system_ptes[pin->mapping_index + i], __pte(0));
        on_each_cpu_cond_mask(NULL, whisky_nt_flush_kernel_tlb, NULL, true,
                              cpu_online_mask);
        spin_lock_irqsave(&whisky_nt_system_pte_lock, flags);
        bitmap_clear(whisky_nt_system_pte_used, pin->mapping_index,
                     pin->page_count);
        whisky_nt_system_pte_free += pin->page_count;
        spin_unlock_irqrestore(&whisky_nt_system_pte_lock, flags);
    }
    if (pin->mm) {
        unpin_user_pages_dirty_lock(pin->pages, pin->page_count,
                                    pin->write_access);
        account_locked_vm(pin->mm, pin->page_count, false);
        mmdrop(pin->mm);
    } else {
        for (unsigned long index = 0; index < pin->page_count; ++index)
            put_page(pin->pages[index]);
    }
    kfree(pin);
}

static void whisky_irp_set_initial_layout(void *irp, u16 packet_size,
                                           u8 stack_count)
{
    u8 *base = irp;
    void *stack;

    memset(base, 0, packet_size);
    *(u16 *)(base + 0x00) = 6;
    *(u16 *)(base + 0x02) = packet_size;
    *(u32 *)(base + WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET) = 0;
    *(void **)(base + 0x20) = base + 0x20;
    *(void **)(base + 0x28) = base + 0x20;
    *(u8 *)(base + 0x42) = stack_count;
    *(u8 *)(base + 0x43) = stack_count + 1;
    *(u8 *)(base + 0x46) = 0; /* CurrentApcEnvironment */
    stack = base + WHISKY_NT_IRP_HEADER_SIZE +
            (size_t)stack_count * WHISKY_NT_IRP_STACK_SIZE;
    *(void **)(base + 0xb8) = stack;
    *(u8 *)(base + 0x40) = 0; /* KernelMode */
}

static void *whisky_irp_allocate(u8 stack_count, bool charge_quota)
{
    struct whisky_nt_irp_meta *meta;
    size_t size;
    void *irp;
    bool atomic_context = in_atomic() || irqs_disabled();
    gfp_t body_gfp = atomic_context ? GFP_ATOMIC :
                     charge_quota ? GFP_KERNEL_ACCOUNT : GFP_KERNEL;
    gfp_t metadata_gfp = atomic_context ? GFP_ATOMIC : GFP_KERNEL;

    if (!stack_count || stack_count > 0xff ||
        stack_count > (SIZE_MAX - WHISKY_NT_IRP_HEADER_SIZE) /
                       WHISKY_NT_IRP_STACK_SIZE)
        return NULL;
    size = WHISKY_NT_IRP_HEADER_SIZE +
           (size_t)stack_count * WHISKY_NT_IRP_STACK_SIZE;
    irp = kzalloc(size, body_gfp);
    meta = kzalloc(sizeof(*meta), metadata_gfp);
    if (!irp || !meta) {
        kfree(meta);
        kfree(irp);
        return NULL;
    }
    whisky_irp_set_initial_layout(irp, (u16)size, stack_count);
    INIT_HLIST_NODE(&meta->node);
    INIT_LIST_HEAD(&meta->requestor_node);
    meta->irp = irp;
    meta->allocation_size = size;
    meta->stack_count = stack_count;
    refcount_set(&meta->refs, 1); /* hash ownership */
    atomic_set(&meta->associated_count, 0);
    spin_lock_init(&meta->lock);
    INIT_LIST_HEAD(&meta->device_references);
    INIT_LIST_HEAD(&meta->completions);
    meta->state = WHISKY_IRP_ACTIVE;
    meta->owned_allocation = true;
    if (WARN_ON_ONCE(!whisky_irp_meta_register(meta))) {
        kfree(meta);
        kfree(irp);
        return NULL;
    }
    return irp;
}

static struct whisky_nt_irp_meta *whisky_irp_meta_create(void *irp,
                                                          u16 packet_size,
                                                          u8 stack_count,
                                                          bool owned)
{
    struct whisky_nt_irp_meta *meta;

    meta = kzalloc(sizeof(*meta), (in_atomic() || irqs_disabled())
                                      ? GFP_ATOMIC : GFP_KERNEL);
    if (!meta)
        return NULL;
    INIT_HLIST_NODE(&meta->node);
    INIT_LIST_HEAD(&meta->requestor_node);
    meta->irp = irp;
    meta->allocation_size = packet_size;
    meta->stack_count = stack_count;
    meta->owned_allocation = owned;
    atomic_set(&meta->associated_count,
               READ_ONCE(*(u32 *)((u8 *)irp +
                                  WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET)));
    refcount_set(&meta->refs, 1); /* hash ownership */
    spin_lock_init(&meta->lock);
    INIT_LIST_HEAD(&meta->device_references);
    INIT_LIST_HEAD(&meta->completions);
    if (!whisky_irp_meta_register(meta)) {
        kfree(meta);
        return NULL;
    }
    return meta;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_unload_safe_completion(
    void *device, void *irp, void *context)
{
    struct whisky_nt_irp_completion *entry = NULL, *candidate;
    struct whisky_nt_irp_meta *meta;
    unsigned long flags;
    u8 invoke;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    whisky_nt_xstate_suspend();
    meta = whisky_irp_meta_get(irp);
    if (!meta)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    spin_lock_irqsave(&meta->lock, flags);
    list_for_each_entry(candidate, &meta->completions, node) {
        if (candidate == context) {
            entry = candidate;
            list_del(&entry->node);
            break;
        }
    }
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_irp_meta_put(meta);
    if (!entry)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);

    invoke = READ_ONCE(*(s32 *)((u8 *)irp + 0x30)) >= 0 ? 0x40 : 0x80;
    if (READ_ONCE(*((u8 *)irp + 0x44)))
        invoke |= 0x20;
    if (entry->invoke_flags & invoke) {
        unsigned int depth = whisky_nt_callback_enter();

        status = whisky_call_nt_completion(entry->routine, device, irp,
                                            entry->context);
        whisky_nt_callback_leave(depth);
    } else if (READ_ONCE(*((u8 *)irp + 0x41))) {
        u8 *stack = READ_ONCE(*(void **)((u8 *)irp + 0xb8));

        /* There is no upper frame when the topmost stack slot completes. */
        if (READ_ONCE(*((u8 *)irp + 0x43)) <=
            READ_ONCE(*((u8 *)irp + 0x42)))
            WRITE_ONCE(stack[3], READ_ONCE(stack[3]) | 1U);
        status = WHISKY_NT_STATUS_PENDING;
    }
    whisky_irp_put_completion(entry);
    whisky_nt_xstate_resume();
    return status;
}

static u32 whisky_nt_set_completion_routine(
    void *device, void *irp, void *routine, void *context, u8 invoke_flags)
{
    struct whisky_nt_irp_completion *entry, *old = NULL, *candidate;
    struct whisky_nt_object *owner;
    struct whisky_nt_irp_meta *meta;
    unsigned long flags;
    u32 status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    u8 *stack;
    u8 location, stack_count;
    u16 size;

    if (!irp || !routine || !invoke_flags)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    size = READ_ONCE(*(u16 *)((u8 *)irp + 2));
    stack_count = READ_ONCE(*((u8 *)irp + 0x42));
    if (READ_ONCE(*(u16 *)irp) != 6 || !stack_count ||
        size < WHISKY_NT_IRP_HEADER_SIZE + stack_count * WHISKY_NT_IRP_STACK_SIZE)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;

    entry = kmalloc(sizeof(*entry), in_atomic() || irqs_disabled() ?
                    GFP_ATOMIC : GFP_KERNEL);
    if (!entry)
        return status;
    entry->device = whisky_reference_native_body(device, WHISKY_NT_OBJECT_DEVICE);
    if (!entry->device) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto free_entry;
    }
    if (!whisky_image_claim_callback(routine, &entry->image)) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto put_device;
    }
    entry->routine = routine;
    entry->context = context;
    entry->invoke_flags = invoke_flags;
    owner = entry->device->native_owner;

    meta = whisky_irp_meta_get(irp);
    if (!meta) {
        whisky_irp_meta_create(irp, size, stack_count, false);
        meta = whisky_irp_meta_get(irp);
        if (!meta)
            goto put_image;
    }
    spin_lock_irqsave(&meta->lock, flags);
    location = READ_ONCE(*((u8 *)irp + 0x43));
    stack = READ_ONCE(*(void **)((u8 *)irp + 0xb8));
    if ((meta->state != WHISKY_IRP_ACTIVE &&
         !(meta->state == WHISKY_IRP_COMPLETING && meta->completion_scope &&
           meta->completion_scope->task == current)) ||
        location <= 1 || location > meta->stack_count + 1 ||
        stack != (u8 *)irp + WHISKY_NT_IRP_HEADER_SIZE +
                 (location - 1) * WHISKY_NT_IRP_STACK_SIZE) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto unlock;
    }
    spin_lock(&owner->dispatch_lock);
    if (owner->native_unloading || owner->native_delete_pending ||
        READ_ONCE(entry->device->native_delete_pending) ||
        !try_module_get(THIS_MODULE)) {
        spin_unlock(&owner->dispatch_lock);
        status = WHISKY_NT_STATUS_DELETE_PENDING;
        goto unlock;
    }
    atomic_inc(&owner->registered_irp_completions);
    spin_unlock(&owner->dispatch_lock);

    stack -= WHISKY_NT_IRP_STACK_SIZE;
    entry->stack = stack;
    list_for_each_entry(candidate, &meta->completions, node) {
        if (candidate->stack == stack) {
            old = candidate;
            list_del(&old->node);
            break;
        }
    }
    list_add_tail(&entry->node, &meta->completions);
    WRITE_ONCE(*(void **)(stack + 0x38), whisky_nt_unload_safe_completion);
    WRITE_ONCE(*(void **)(stack + 0x40), entry);
    WRITE_ONCE(stack[3], 0xe0);
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_irp_put_completion(old);
    whisky_irp_meta_put(meta);
    return WHISKY_NT_STATUS_SUCCESS;

unlock:
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_irp_meta_put(meta);
put_image:
    whisky_image_release_callback(entry->image);
put_device:
    whisky_object_put(entry->device);
free_entry:
    kfree(entry);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoSetCompletionRoutineEx(
    void *device, void *irp, void *routine, void *context,
    u8 on_success, u8 on_error, u8 on_cancel)
{
    u8 invoke_flags = (on_success ? 0x40 : 0) | (on_error ? 0x80 : 0) |
                      (on_cancel ? 0x20 : 0);
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_set_completion_routine(device, irp, routine, context,
                                               invoke_flags);
    whisky_nt_xstate_resume();
    return status;
}

static void *whisky_nt_IoMakeAssociatedIrp_impl(
    void *master_irp, u8 stack_size)
{
    struct whisky_nt_irp_meta *master;
    struct whisky_nt_irp_meta *child_meta;
    void *child;
    u16 packet_size;
    u32 count;
    unsigned long flags;
    bool can_associate;

    if (!master_irp || !stack_size ||
        READ_ONCE(*(u16 *)master_irp) != 6)
        return NULL;
    master = whisky_irp_meta_get(master_irp);
    if (!master) {
        packet_size = READ_ONCE(*(u16 *)((u8 *)master_irp + 0x02));
        if (packet_size < WHISKY_NT_IRP_HEADER_SIZE ||
            !READ_ONCE(*(u8 *)((u8 *)master_irp + 0x42)))
            return NULL;
        master = whisky_irp_meta_create(
            master_irp, packet_size,
            READ_ONCE(*(u8 *)((u8 *)master_irp + 0x42)), false);
        if (!master)
            return NULL;
        master = whisky_irp_meta_get(master_irp);
        if (!master)
            return NULL;
    }
    child = whisky_irp_allocate(stack_size, false);
    if (!child) {
        whisky_irp_meta_put(master);
        return NULL;
    }
    child_meta = whisky_irp_meta_get(child);
    if (!child_meta) {
        whisky_nt_IoFreeIrp(child);
        whisky_irp_meta_put(master);
        return NULL;
    }
    spin_lock_irqsave(&master->lock, flags);
    can_associate = master->state == 0 && !master->completion_deferred;
    if (can_associate) {
        child_meta->associated = true;
        child_meta->master_meta = master;
        refcount_inc(&master->refs);
        count = (u32)atomic_inc_return(&master->associated_count);
        WRITE_ONCE(*(u32 *)((u8 *)master_irp +
                            WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET), count);
    }
    spin_unlock_irqrestore(&master->lock, flags);
    if (!can_associate) {
        whisky_irp_meta_put(child_meta);
        whisky_nt_IoFreeIrp(child);
        whisky_irp_meta_put(master);
        return NULL;
    }
    if (READ_ONCE(whisky_irp_diagnostics))
        pr_info("whisky_ntmm: IRP associate master=%px meta=%px count=%u public=%u child=%px child_meta=%px\n",
                master_irp, master, count,
                READ_ONCE(*(u32 *)((u8 *)master_irp +
                                   WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET)),
                child, child_meta);
    WRITE_ONCE(*(u32 *)((u8 *)child + WHISKY_NT_IRP_FLAGS_OFFSET), 0x8);
    WRITE_ONCE(*(void **)((u8 *)child +
                          WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET), master_irp);
    whisky_irp_meta_put(child_meta);
    whisky_irp_meta_put(master);
    return child;
}

static void WHISKY_NT_MS_ABI whisky_nt_IoInitializeIrp(void *irp,
                                                        u16 packet_size,
                                                        u8 stack_count)
{
    struct whisky_nt_irp_meta *meta;
    unsigned long flags;

    if (!irp || !stack_count || packet_size < WHISKY_NT_IRP_HEADER_SIZE +
                                           (u16)stack_count *
                                           WHISKY_NT_IRP_STACK_SIZE)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    meta = whisky_irp_meta_get(irp);
    if (meta) {
        spin_lock_irqsave(&meta->lock, flags);
        if ((meta->state != WHISKY_IRP_ACTIVE &&
             meta->state != WHISKY_IRP_COMPLETE) ||
            meta->pending || meta->associated ||
            (meta->owned_allocation && packet_size > meta->allocation_size) ||
            atomic_read(&meta->associated_count)) {
            spin_unlock_irqrestore(&meta->lock, flags);
            whisky_irp_meta_put(meta);
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        }
        meta->state = WHISKY_IRP_RESETTING;
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_retire_requestor(meta);
        whisky_irp_release_completions(meta);
        whisky_irp_release_devices(meta);
    }
    whisky_irp_set_initial_layout(irp, packet_size, stack_count);
    if (meta) {
        spin_lock_irqsave(&meta->lock, flags);
        meta->stack_count = stack_count;
        if (!meta->owned_allocation)
            meta->allocation_size = packet_size;
        meta->pending = false;
        atomic_set(&meta->associated_count, 0);
        meta->completion_deferred = false;
        meta->fsd_request = false;
        meta->state = WHISKY_IRP_ACTIVE;
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_meta_put(meta);
    }
}

static void *whisky_nt_IoAllocateIrp_impl(u8 stack_size, u8 charge_quota)
{
    return whisky_irp_allocate(stack_size, !!charge_quota);
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoAllocateIrp(u8 stack_size,
                                                       u8 charge_quota)
{
    void *irp;

    whisky_nt_xstate_suspend();
    irp = whisky_nt_IoAllocateIrp_impl(stack_size, charge_quota);
    whisky_nt_xstate_resume();
    return irp;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoMakeAssociatedIrp(
    void *master_irp, u8 stack_size)
{
    void *irp;

    whisky_nt_xstate_suspend();
    irp = whisky_nt_IoMakeAssociatedIrp_impl(master_irp, stack_size);
    whisky_nt_xstate_resume();
    return irp;
}

static void whisky_nt_IoFreeIrp_impl(void *irp)
{
    struct whisky_nt_irp_meta *meta;
    struct whisky_nt_irp_meta *master_meta;
    unsigned long flags;

    if (!irp)
        return;
    meta = whisky_irp_meta_get(irp);
    if (!meta)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    spin_lock_irqsave(&meta->lock, flags);
    if (meta->state != WHISKY_IRP_ACTIVE &&
        meta->state != WHISKY_IRP_COMPLETE &&
        !(meta->state == WHISKY_IRP_COMPLETING && meta->completion_scope &&
          meta->completion_scope->task == current)) {
        pr_emerg("whisky_ntmm: IoFreeIrp invalid state irp=%px state=%u associated=%u count=%d master=%px\n",
                 irp, meta->state, meta->associated,
                 atomic_read(&meta->associated_count), meta->master_meta);
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_meta_put(meta);
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    }
    if (meta->associated && meta->state != WHISKY_IRP_COMPLETE) {
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_meta_put(meta);
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    }
    if (!meta->associated &&
        atomic_read(&meta->associated_count) != 0) {
        pr_emerg("whisky_ntmm: IoFreeIrp outstanding children irp=%px state=%u associated=%u count=%d master=%px\n",
                 irp, meta->state, meta->associated,
                 atomic_read(&meta->associated_count), meta->master_meta);
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_meta_put(meta);
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    }
    meta->state = WHISKY_IRP_FREED;
    meta->completion_scope = NULL;
    master_meta = meta->master_meta;
    meta->master_meta = NULL;
    spin_unlock_irqrestore(&meta->lock, flags);
    /* The target invalidates the public packet before returning it to the
     * pool/lookaside path.  External callers can observe this transition. */
    whisky_irp_release_buffer(meta, irp, false, 0);
    whisky_irp_retire_requestor(meta);
    whisky_irp_release_completions(meta);
    WRITE_ONCE(*(u16 *)irp, 0);
    whisky_irp_meta_remove(meta);
    if (master_meta)
        whisky_irp_meta_put(master_meta);
    whisky_irp_release_devices(meta);
    whisky_irp_meta_put(meta); /* lookup reference */
    whisky_irp_meta_put(meta); /* registry reference */
}

static void WHISKY_NT_MS_ABI whisky_nt_IoFreeIrp(void *irp)
{
    whisky_nt_xstate_suspend();
    whisky_nt_IoFreeIrp_impl(irp);
    whisky_nt_xstate_resume();
}

static void whisky_irp_reset_for_reuse(u8 *irp, u16 packet_size, u8 stack_count,
                                        u32 status)
{
    u16 allocation_processor = READ_ONCE(*(u16 *)(irp + 4));
    u8 allocation_flags = READ_ONCE(irp[0x47]) & 0x6d;

    whisky_irp_set_initial_layout(irp, packet_size, stack_count);
    WRITE_ONCE(*(u16 *)(irp + 4), allocation_processor);
    WRITE_ONCE(irp[0x47], allocation_flags);
    WRITE_ONCE(*(u32 *)(irp + 0x30), status);
}

static void whisky_nt_IoReuseIrp_impl(void *irp, u32 status)
{
    struct whisky_nt_irp_meta *meta;
    u8 stack_count;
    u16 packet_size;
    unsigned long flags;
    bool owned_by_callback;

    if (!irp)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    meta = whisky_irp_meta_get(irp);
    if (!meta) {
        stack_count = READ_ONCE(*(u8 *)((u8 *)irp + 0x42));
        packet_size = READ_ONCE(*(u16 *)((u8 *)irp + 0x02));
        if (READ_ONCE(*(u16 *)irp) != 6 || !stack_count ||
            packet_size < WHISKY_NT_IRP_HEADER_SIZE +
                          (u16)stack_count * WHISKY_NT_IRP_STACK_SIZE)
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        whisky_irp_reset_for_reuse(irp, packet_size, stack_count, status);
        return;
    }
    spin_lock_irqsave(&meta->lock, flags);
    owned_by_callback = meta->completion_scope &&
                        meta->completion_scope->task == current;
    if ((!owned_by_callback && (meta->pending ||
         (meta->state != WHISKY_IRP_ACTIVE &&
          meta->state != WHISKY_IRP_COMPLETE))) || meta->associated ||
        atomic_read(&meta->associated_count)) {
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_meta_put(meta);
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    }
    stack_count = meta->stack_count;
    packet_size = READ_ONCE(*(u16 *)((u8 *)irp + 2));
    if (packet_size > meta->allocation_size ||
        packet_size < WHISKY_NT_IRP_HEADER_SIZE +
                      (u16)stack_count * WHISKY_NT_IRP_STACK_SIZE) {
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_meta_put(meta);
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    }
    meta->state = WHISKY_IRP_RESETTING;
    meta->completion_scope = NULL;
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_irp_release_buffer(meta, irp, false, 0);
    whisky_irp_retire_requestor(meta);
    whisky_irp_release_completions(meta);
    whisky_irp_release_devices(meta);
    whisky_irp_reset_for_reuse(irp, packet_size, stack_count, status);
    spin_lock_irqsave(&meta->lock, flags);
    meta->state = WHISKY_IRP_ACTIVE;
    meta->pending = false;
    atomic_set(&meta->associated_count, 0);
    meta->completion_deferred = false;
    meta->fsd_request = false;
    meta->requestor_cancel_issued = false;
    meta->requestor_disassociated = false;
    meta->finalizing = false;
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_irp_meta_put(meta);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoReuseIrp(void *irp, u32 status)
{
    whisky_nt_xstate_suspend();
    whisky_nt_IoReuseIrp_impl(irp, status);
    whisky_nt_xstate_resume();
}

static void *whisky_nt_irp_next_stack(void *irp)
{
    void *stack_pointer = *(void **)((u8 *)irp + 0xb8);

    return (u8 *)stack_pointer - WHISKY_NT_IRP_STACK_SIZE;
}

static void *whisky_nt_build_fsd_request(
    u32 major, void *device_body, void *buffer, u32 length, s64 *offset,
    void *event, void *iosb, bool synchronous)
{
    struct whisky_nt_device_object_layout *device = device_body;
    struct whisky_nt_irp_meta *meta;
    u32 irp_flags;
    void *irp;
    u8 *stack;

    if (!device_body)
        return NULL;
    irp = whisky_irp_allocate(device->stack_size, false);
    if (!irp)
        return NULL;
    stack = whisky_nt_irp_next_stack(irp);
    stack[0] = (u8)major;
    *(void **)((u8 *)irp + 0x48) = iosb;
    *(void **)((u8 *)irp + 0x50) = event;
    meta = whisky_irp_meta_get(irp);
    if (!meta) {
        whisky_nt_IoFreeIrp(irp);
        return NULL;
    }
    meta->fsd_request = true;
    if (!whisky_irp_bind_requestor(meta, synchronous)) {
        whisky_irp_meta_put(meta);
        whisky_nt_IoFreeIrp(irp);
        return NULL;
    }
    /* IRP_MJ_FLUSH_BUFFERS, SHUTDOWN, POWER and PNP carry no FSD buffer. */
    if (major <= 0x1b && (0x08410200U & BIT(major))) {
        whisky_irp_meta_put(meta);
        return irp;
    }
    irp_flags = READ_ONCE(*(u32 *)((u8 *)device_body + 0x30));
    if (irp_flags & 0x4) {
        meta->system_buffer = whisky_nt_pool_allocate(WHISKY_NT_POOL_NX,
                                                     length, 0x42756649);
        if (!meta->system_buffer) {
            whisky_irp_meta_put(meta);
            whisky_nt_IoFreeIrp(irp);
            return NULL;
        }
        meta->buffered_io = true;
        meta->buffer_length = length;
        *(void **)((u8 *)irp + WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET) =
            meta->system_buffer;
        *(u32 *)((u8 *)irp + WHISKY_NT_IRP_FLAGS_OFFSET) =
            major == 4 ? 0x30 : 0x70;
        if (major != 4) {
            meta->user_buffer = buffer;
            *(void **)((u8 *)irp + 0x70) = buffer;
        } else if (length) {
            long copy_result;

            if (access_ok((void __user *)buffer, length))
                copy_result = copy_from_user(meta->system_buffer,
                                             (void __user *)buffer, length);
            else
                copy_result = copy_from_kernel_nofault(meta->system_buffer,
                                                       buffer, length);
            if (copy_result) {
                whisky_irp_meta_put(meta);
                whisky_nt_IoFreeIrp(irp);
                return NULL;
            }
        }
    } else if (irp_flags & 0x10) {
        void *mdl = whisky_nt_IoAllocateMdl_impl(buffer, length, 0, 0, irp);

        if (!mdl) {
            whisky_irp_meta_put(meta);
            whisky_nt_IoFreeIrp(irp);
            return NULL;
        }
        whisky_nt_MmProbeAndLockPages_impl(mdl, 0, major == 3 ? 1 : 0);
    } else {
        *(void **)((u8 *)irp + 0x70) = buffer;
    }
    *(u32 *)(stack + 0x08) = length;
    if (offset)
        memcpy(stack + 0x10, offset, sizeof(*offset));
    whisky_irp_meta_put(meta);
    return irp;
}

static void *whisky_nt_IoBuildSynchronousFsdRequest_impl(
    u32 major, void *device_body, void *buffer, u32 length, s64 *offset,
    void *event, void *iosb)
{
    return whisky_nt_build_fsd_request(major, device_body, buffer, length,
                                       offset, event, iosb, true);
}

static void *whisky_nt_IoBuildAsynchronousFsdRequest_impl(
    u32 major, void *device_body, void *buffer, u32 length, s64 *offset,
    void *iosb)
{
    return whisky_nt_build_fsd_request(major, device_body, buffer, length,
                                       offset, NULL, iosb, false);
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoBuildSynchronousFsdRequest(
    u32 major, void *device_body, void *buffer, u32 length, s64 *offset,
    void *event, void *iosb)
{
    void *irp;

    whisky_nt_xstate_suspend();
    irp = whisky_nt_IoBuildSynchronousFsdRequest_impl(
        major, device_body, buffer, length, offset, event, iosb);
    whisky_nt_xstate_resume();
    return irp;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoBuildAsynchronousFsdRequest(
    u32 major, void *device_body, void *buffer, u32 length, s64 *offset,
    void *iosb)
{
    void *irp;

    whisky_nt_xstate_suspend();
    irp = whisky_nt_IoBuildAsynchronousFsdRequest_impl(
        major, device_body, buffer, length, offset, iosb);
    whisky_nt_xstate_resume();
    return irp;
}

static u32 whisky_nt_IoCallDriver_impl(void *device_body, void *irp)
{
    struct whisky_nt_object *device_ref;
    struct whisky_nt_object *driver_object;
    struct whisky_nt_irp_meta *meta;
    struct whisky_nt_irp_device_reference *device_hold;
    struct whisky_nt_driver_object_layout *driver;
    struct whisky_nt_object *dispatch_ref;
    struct whisky_nt_image *dispatch_image;
    void *stack;
    void *dispatch;
    u8 location;
    u8 major;
    u32 status;
    unsigned long meta_flags;
    bool allow_deleted_file = false;

    if (!device_body || !irp)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    {
        u8 requested_major = READ_ONCE(*(u8 *)
            ((u8 *)READ_ONCE(*(void **)((u8 *)irp + 0xb8)) -
             WHISKY_NT_IRP_STACK_SIZE));
        struct whisky_nt_file_object_layout *file =
            READ_ONCE(*(void **)((u8 *)irp + 0xc0));

        allow_deleted_file = file && file->device == device_body &&
            (requested_major == 2 || requested_major == 0x12);
    }
    device_ref = whisky_reference_native_body_state(
        device_body, WHISKY_NT_OBJECT_DEVICE, allow_deleted_file);
    if (!device_ref)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    /* IoCallDriver keeps a caller-side reference through the dispatch call.
     * The IRP receives the original reference below, and a synchronous
     * completion may release that IRP reference before the callback returns. */
    dispatch_ref = whisky_object_get(device_ref);
    if (!dispatch_ref) {
        whisky_object_put(device_ref);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    driver_object = device_ref->native_owner;
    driver = driver_object->native_body;
    meta = whisky_irp_meta_get(irp);
    if (!meta) {
        u16 packet_size = READ_ONCE(*(u16 *)((u8 *)irp + 0x02));
        u8 stack_count = READ_ONCE(*(u8 *)((u8 *)irp + 0x42));

        if (READ_ONCE(*(u16 *)irp) != 6 || !stack_count ||
            packet_size < WHISKY_NT_IRP_HEADER_SIZE +
                          (u16)stack_count * WHISKY_NT_IRP_STACK_SIZE) {
            whisky_object_put(dispatch_ref);
            whisky_object_put(device_ref);
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
        if (!whisky_irp_meta_create(irp, packet_size, stack_count, false)) {
            whisky_object_put(dispatch_ref);
            whisky_object_put(device_ref);
            return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        }
        meta = whisky_irp_meta_get(irp);
        if (!meta) {
            whisky_object_put(dispatch_ref);
            whisky_object_put(device_ref);
            return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    device_hold = kmalloc(sizeof(*device_hold), GFP_ATOMIC);
    if (!device_hold) {
        whisky_irp_meta_put(meta);
        whisky_object_put(dispatch_ref);
        whisky_object_put(device_ref);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    device_hold->object = device_ref;
    INIT_LIST_HEAD(&device_hold->node);
    spin_lock_irqsave(&meta->lock, meta_flags);
    if (meta->state != WHISKY_IRP_ACTIVE) {
        spin_unlock_irqrestore(&meta->lock, meta_flags);
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    }
    location = READ_ONCE(*(u8 *)((u8 *)irp + 0x43));
    if (location <= 1) {
        spin_unlock_irqrestore(&meta->lock, meta_flags);
        whisky_nt_bugcheck(0x35, (unsigned long)irp);
    }
    location--;
    stack = (u8 *)READ_ONCE(*(void **)((u8 *)irp + 0xb8)) -
            WHISKY_NT_IRP_STACK_SIZE;
    major = *(u8 *)stack;
    dispatch = major < WHISKY_NT_DRIVER_MAJOR_FUNCTIONS
                   ? READ_ONCE(driver->major_function[major]) : NULL;
    status = WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
    if (!dispatch)
        goto reject;
    spin_lock(&driver_object->dispatch_lock);
    if ((driver_object->native_unloading || driver_object->native_delete_pending ||
         (READ_ONCE(device_ref->native_delete_pending) && !allow_deleted_file)) ||
        !try_module_get(THIS_MODULE)) {
        spin_unlock(&driver_object->dispatch_lock);
        status = WHISKY_NT_STATUS_DELETE_PENDING;
        goto reject;
    }
    atomic_inc(&driver_object->active_dispatches);
    atomic_inc(&driver_object->outstanding_dispatch_irps);
    spin_unlock(&driver_object->dispatch_lock);
    whisky_image_claim_callback(dispatch, &dispatch_image);
    device_hold->completion_image = NULL;
    if (READ_ONCE(*((u8 *)stack + 3)) & 0xe0)
        whisky_image_claim_callback(READ_ONCE(*(void **)(stack + 0x38)),
                                    &device_hold->completion_image);
    WRITE_ONCE(*(u8 *)((u8 *)irp + 0x43), location);
    WRITE_ONCE(*(void **)((u8 *)irp + 0xb8), stack);
    WRITE_ONCE(*(void **)(stack + 0x28), device_body);
    list_add_tail(&device_hold->node, &meta->device_references);
    spin_unlock_irqrestore(&meta->lock, meta_flags);
    {
        unsigned int depth = whisky_nt_callback_enter();

        status = whisky_call_nt_dispatch(dispatch, device_body, irp);
        whisky_nt_callback_leave(depth);
    }
    whisky_image_release_callback(dispatch_image);
    if (atomic_dec_and_test(&driver_object->active_dispatches))
        wake_up_all(&whisky_nt_driver_rundown);
    whisky_object_put(dispatch_ref);
    whisky_irp_meta_put(meta);
    return status;

reject:
    spin_unlock_irqrestore(&meta->lock, meta_flags);
    kfree(device_hold);
    whisky_object_put(dispatch_ref);
    whisky_object_put(device_ref);
    whisky_irp_meta_put(meta);
    return status;
}

static u32 whisky_nt_pnp_report_resources(
    struct whisky_nt_pnp_device_node *node, const void *resources,
    const void *requirements, bool assigned)
{
    static const u16 log_conf[] = {'L','o','g','C','o','n','f'};
    static const u16 boot_config[] = {'B','o','o','t','C','o','n','f','i','g'};
    static const u16 basic_config[] = {
        'B','a','s','i','c','C','o','n','f','i','g','V','e','c','t','o','r'
    };
    struct whisky_registry_value *values[2];
    struct whisky_nt_object *key;
    size_t count = 0;
    int result = -ENOMEM;
    void *data;
    u32 size;

    lockdep_assert_held(&whisky_nt_pnp_lock);
    if (resources) {
        u32 captured_size;
        struct whisky_registry_value *value = whisky_registry_new_value(
            boot_config, sizeof(boot_config), WHISKY_NT_REG_RESOURCE_LIST);

        if (!value)
            goto out;
        values[count++] = value;
        result = whisky_nt_pnp_resource_list_size(
            resources, WHISKY_NT_PNP_RESOURCE_MAX_SIZE, &size);
        if (result)
            goto out;
        result = whisky_nt_pnp_copy_resource_blob(resources, size, &data);
        if (result)
            goto out;
        value->data = data;
        value->data_length = size;
        result = whisky_nt_pnp_resource_list_size(data, size, &captured_size);
        if (result)
            goto out;
        if (captured_size != size) {
            result = -EINVAL;
            goto out;
        }
    }
    if (requirements) {
        struct whisky_registry_value *value = whisky_registry_new_value(
            basic_config, sizeof(basic_config),
            WHISKY_NT_REG_RESOURCE_REQUIREMENTS_LIST);

        if (!value) {
            result = -ENOMEM;
            goto out;
        }
        values[count++] = value;
        result = whisky_nt_pnp_copy_requirements(requirements, &data, &size);
        if (result)
            goto out;
        value->data = data;
        value->data_length = size;
    }
    if (count) {
        key = whisky_registry_namespace_key_from(
            node->registry_key, log_conf, sizeof(log_conf), true);
        if (!key) {
            result = -ENOMEM;
            goto out;
        }
        whisky_registry_replace_values(key, values, count);
        whisky_object_put(key);
    }
    node->resource_assigned = assigned;
    return WHISKY_NT_STATUS_SUCCESS;

out:
    while (count)
        whisky_registry_value_put(values[--count]);
    return result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                               WHISKY_NT_STATUS_INVALID_PARAMETER;
}

static u32 whisky_nt_IoReportDetectedDevice_impl(
    void *driver_object, u32 legacy_bus_type, u32 bus_number, u32 slot_number,
    void *resource_list, void *resource_requirements, u8 resource_assigned,
    struct whisky_nt_device_object_layout **device_object)
{
    struct whisky_nt_driver_object_layout *driver = driver_object;
    struct whisky_nt_device_object_layout *pdo = NULL;
    struct whisky_nt_device_object_extension_layout *extension;
    struct whisky_nt_pnp_device_node *node = NULL;
    struct whisky_nt_object *pdo_object = NULL;
    struct whisky_nt_object *reporting_driver;
    u16 *registry_path = NULL;
    u16 *driver_leaf = NULL;
    u16 driver_leaf_length = 0;
    u16 registry_path_length;
    struct whisky_nt_object *registry_key = NULL;
    char instance[16];
    u16 enum_prefix[96];
    u16 *instance_id;
    unsigned int instance_chars;
    unsigned int prefix_chars;
    unsigned int path_chars;
    int result;
    u32 status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;

    if (!driver || !device_object)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    reporting_driver = whisky_reference_native_body(
        driver_object, WHISKY_NT_OBJECT_DRIVER);
    if (!reporting_driver)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    pdo = *device_object;
    if (pdo) {
        pdo_object = whisky_reference_native_body(pdo, WHISKY_NT_OBJECT_DEVICE);
        if (pdo_object)
            node = whisky_nt_pnp_node_from_device(pdo);
        mutex_lock(&whisky_nt_pnp_lock);
        if (!node || !node->is_pdo || node->removed)
            status = WHISKY_NT_STATUS_INVALID_PARAMETER_8;
        else
            status = whisky_nt_pnp_report_resources(
                node, resource_list, resource_requirements, !!resource_assigned);
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_node_put(node);
        whisky_object_put(pdo_object);
        whisky_object_put(reporting_driver);
        return status;
    }
    if (!driver->driver_name.buffer || (driver->driver_name.length & 1) ||
        driver->driver_name.length > 0x7ffe) {
        whisky_object_put(reporting_driver);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    for (u16 index = driver->driver_name.length / sizeof(u16); index; --index)
        if (driver->driver_name.buffer[index - 1] == '\\') {
            driver_leaf = driver->driver_name.buffer + index;
            driver_leaf_length = driver->driver_name.length -
                                 index * sizeof(u16);
            break;
        }
    if (!driver_leaf_length) {
        whisky_object_put(reporting_driver);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    if (!whisky_nt_pnp_driver_object) {
        whisky_object_put(reporting_driver);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }

    result = whisky_nt_IoCreateDevice_impl(
        whisky_nt_pnp_driver_object->native_body, 4, NULL, 4, 0x80, 0,
        &pdo);
    if (result != WHISKY_NT_STATUS_SUCCESS) {
        whisky_object_put(reporting_driver);
        return result;
    }
    pdo_object = whisky_reference_native_body(pdo, WHISKY_NT_OBJECT_DEVICE);
    if (!pdo_object)
        goto fail_device;
    node = kzalloc(sizeof(*node), GFP_KERNEL);
    if (!node)
        goto fail_object;
    INIT_LIST_HEAD(&node->node);
    INIT_LIST_HEAD(&node->interfaces);
    refcount_set(&node->refs, 1);
    node->device_object = pdo_object;
    node->legacy_bus_type = legacy_bus_type;
    node->bus_number = bus_number;
    node->slot_number = slot_number;
    node->is_pdo = true;
    scnprintf(instance, sizeof(instance), "%08x", slot_number);
    instance_chars = strlen(instance);
    prefix_chars = whisky_nt_ascii_to_utf16(
        enum_prefix, 0, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\");
    node->instance_length = (sizeof("ROOT\\") - 1 +
                             driver_leaf_length / sizeof(u16) + 1 +
                             instance_chars) * sizeof(u16);
    node->instance_id = kmalloc(node->instance_length + sizeof(u16),
                                GFP_KERNEL);
    if (!node->instance_id)
        goto fail_node;
    instance_id = node->instance_id;
    path_chars = 0;
    path_chars = whisky_nt_ascii_to_utf16(instance_id, path_chars, "ROOT\\");
    memcpy(instance_id + path_chars, driver_leaf, driver_leaf_length);
    path_chars += driver_leaf_length / sizeof(u16);
    instance_id[path_chars++] = '\\';
    for (unsigned int index = 0; index < instance_chars; ++index)
        instance_id[path_chars++] = instance[index];
    instance_id[path_chars] = 0;
    path_chars = prefix_chars + driver_leaf_length / sizeof(u16) + 1 +
                 instance_chars;
    if (path_chars > 0x7ffe / sizeof(u16))
        goto fail_node;
    registry_path = kmalloc((path_chars + 1) * sizeof(*registry_path), GFP_KERNEL);
    if (!registry_path)
        goto fail_node;
    memcpy(registry_path, enum_prefix, prefix_chars * sizeof(*registry_path));
    memcpy(registry_path + prefix_chars,
           driver_leaf,
           driver_leaf_length);
    registry_path[prefix_chars + driver_leaf_length / sizeof(u16)] = '\\';
    for (unsigned int index = 0; index < instance_chars; ++index)
        registry_path[prefix_chars + driver_leaf_length / sizeof(u16) +
                      1 + index] =
            instance[index];
    registry_path[path_chars] = 0;
    registry_path_length = path_chars * sizeof(*registry_path);
    registry_key = whisky_registry_namespace_key(registry_path,
                                                 registry_path_length, true);
    if (!registry_key) {
        goto fail_path;
    }
    node->registry_key = registry_key;
    mutex_lock(&whisky_nt_pnp_lock);
    status = whisky_nt_pnp_report_resources(
        node, resource_list, resource_requirements, !!resource_assigned);
    if (status) {
        mutex_unlock(&whisky_nt_pnp_lock);
        goto fail_path;
    }
    extension = pdo->device_object_extension;
    pdo->flags |= 0x1000;
    extension->device_node = node;
    refcount_inc(&node->refs);
    list_add_tail(&node->node, &whisky_nt_pnp_nodes);
    mutex_unlock(&whisky_nt_pnp_lock);
    *device_object = pdo;
    kfree(registry_path);
    whisky_object_put(pdo_object);
    whisky_object_put(reporting_driver);
    return WHISKY_NT_STATUS_SUCCESS;

fail_path:
    kfree(registry_path);
fail_node:
    whisky_nt_pnp_node_put(node);
fail_object:
    whisky_object_put(pdo_object);
fail_device:
    whisky_nt_IoDeleteDevice_impl(pdo);
    whisky_object_put(reporting_driver);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoReportDetectedDevice(
    void *driver_object, u32 legacy_bus_type, u32 bus_number, u32 slot_number,
    void *resource_list, void *resource_requirements, u8 resource_assigned,
    struct whisky_nt_device_object_layout **device_object)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_IoReportDetectedDevice_impl(
        driver_object, legacy_bus_type, bus_number, slot_number,
        resource_list, resource_requirements, resource_assigned, device_object);
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCallDriver(void *device_body,
                                                   void *irp)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_IoCallDriver_impl(device_body, irp);
    whisky_nt_xstate_resume();
    return status;
}

static void WHISKY_NT_MS_ABI whisky_nt_IoMarkIrpPending(void *irp)
{
    struct whisky_nt_irp_meta *meta;
    unsigned long flags = 0;
    u8 *stack;

    if (!irp)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    meta = whisky_irp_meta_get(irp);
    if (meta) {
        spin_lock_irqsave(&meta->lock, flags);
        if (meta->state != WHISKY_IRP_ACTIVE &&
            !(meta->state == WHISKY_IRP_COMPLETING && meta->completion_scope &&
              meta->completion_scope->task == current)) {
            spin_unlock_irqrestore(&meta->lock, flags);
            whisky_irp_meta_put(meta);
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        }
    }
    stack = READ_ONCE(*(void **)((u8 *)irp + 0xb8));
    if (!stack || !READ_ONCE(*((u8 *)irp + 0x43)) ||
        READ_ONCE(*((u8 *)irp + 0x43)) > READ_ONCE(*((u8 *)irp + 0x42)))
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    WRITE_ONCE(stack[3], READ_ONCE(stack[3]) | 1U);
    if (meta) {
        meta->pending = true;
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_irp_meta_put(meta);
    }
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoSetCancelRoutine(void *irp,
                                                            void *routine)
{
    if (!irp)
        return NULL;
    return xchg((void **)((u8 *)irp + 0x68), routine);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoAcquireCancelSpinLock(u8 *old_irql)
{
    struct whisky_task_context *context;
    unsigned long flags;

    if (!old_irql || this_cpu_read(whisky_nt_cancel_lock_held))
        whisky_nt_bugcheck(0xA, (unsigned long)old_irql);
    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (!context || READ_ONCE(context->nt_irql) > 2) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, context ? READ_ONCE(context->nt_irql) : 0);
    }
    *old_irql = READ_ONCE(context->nt_irql);
    WRITE_ONCE(context->nt_irql, 2);
    rcu_read_unlock();
    spin_lock_irqsave(&whisky_nt_cancel_lock, flags);
    this_cpu_write(whisky_nt_cancel_irq_flags, flags);
    this_cpu_write(whisky_nt_cancel_lock_held, true);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoReleaseCancelSpinLock(u8 old_irql)
{
    struct whisky_task_context *context;
    unsigned long flags;

    if (!this_cpu_read(whisky_nt_cancel_lock_held) || old_irql > 2)
        whisky_nt_bugcheck(0xA, old_irql);
    flags = this_cpu_read(whisky_nt_cancel_irq_flags);
    this_cpu_write(whisky_nt_cancel_lock_held, false);
    spin_unlock_irqrestore(&whisky_nt_cancel_lock, flags);
    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (!context || READ_ONCE(context->nt_irql) != 2) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, context ? READ_ONCE(context->nt_irql) : 0);
    }
    WRITE_ONCE(context->nt_irql, old_irql);
    rcu_read_unlock();
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeGetCurrentIrql(void)
{
    struct whisky_task_context *context;
    u8 irql = 0;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context)
        irql = READ_ONCE(context->nt_irql);
    rcu_read_unlock();
    return irql;
}

static u8 whisky_nt_pool_current_irql(void)
{
    struct whisky_task_context *context;
    u8 irql = 0;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context)
        irql = READ_ONCE(context->nt_irql);
    rcu_read_unlock();
    return irql;
}

static void WHISKY_NT_MS_ABI whisky_nt_KeRaiseIrql(u8 new_irql,
                                                   u8 *old_irql)
{
    struct whisky_task_context *context;
    u8 previous;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (!context || !old_irql) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, (unsigned long)old_irql);
    }
    previous = READ_ONCE(context->nt_irql);
    if (new_irql < previous || new_irql > 15) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, new_irql);
    }
    if (previous < 2 && new_irql >= 2)
        preempt_disable();
    *old_irql = previous;
    WRITE_ONCE(context->nt_irql, new_irql);
    rcu_read_unlock();
}

static void WHISKY_NT_MS_ABI whisky_nt_KeLowerIrql(u8 new_irql)
{
    struct whisky_task_context *context;
    u8 previous;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (!context) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, new_irql);
    }
    previous = READ_ONCE(context->nt_irql);
    if (new_irql > previous || new_irql > 15) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, new_irql);
    }
    WRITE_ONCE(context->nt_irql, new_irql);
    rcu_read_unlock();
    if (previous >= 2 && new_irql < 2)
        preempt_enable();
    if (previous && !new_irql)
        whisky_nt_maybe_deliver_apcs();
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeRaiseIrqlToDpcLevel(void)
{
    struct whisky_task_context *context;
    u8 previous;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (!context || READ_ONCE(context->nt_irql) > 2) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, context ? READ_ONCE(context->nt_irql) : 0);
    }
    previous = READ_ONCE(context->nt_irql);
    if (previous < 2)
        preempt_disable();
    WRITE_ONCE(context->nt_irql, 2);
    rcu_read_unlock();
    return previous;
}

static u8 whisky_irp_cancel(void *irp, struct whisky_nt_irp_meta *meta,
                            struct whisky_task_context *requestor)
{
    struct whisky_nt_object *device_ref = NULL;
    struct whisky_nt_image *callback_image = NULL;
    void *routine;
    void *device = NULL;
    u8 old_irql;
    u8 stack_count;
    u8 current_location;
    void *current_stack;
    /* The callback may restore IRQs by releasing the cancel lock. Enter
     * the FPU bracket before the lock so both ends see the caller's IRQ state. */
    unsigned int depth = whisky_nt_callback_enter();

    whisky_nt_IoAcquireCancelSpinLock(&old_irql);
    if (meta) {
        spin_lock(&meta->lock);
        if (meta->state == WHISKY_IRP_FREED ||
            meta->state == WHISKY_IRP_RESETTING)
            goto not_claimed;
        if (requestor) {
            bool still_pending;

            /* A rundown reference can outlive its requestor-list entry. */
            spin_lock(&whisky_nt_irp_lock);
            still_pending = meta->requestor == requestor &&
                            !list_empty(&meta->requestor_node) &&
                            !meta->finalizing;
            if (still_pending)
                WRITE_ONCE(*(u8 *)((u8 *)irp + 0x44), 1);
            spin_unlock(&whisky_nt_irp_lock);
            if (!still_pending)
                goto not_claimed;
        }
    }
    if (!requestor)
        WRITE_ONCE(*(u8 *)((u8 *)irp + 0x44), 1);
    if (meta && (meta->state == WHISKY_IRP_COMPLETING ||
                 meta->state == WHISKY_IRP_COMPLETE))
        goto not_claimed;
    routine = xchg((void **)((u8 *)irp + 0x68), NULL);
    if (!routine)
        goto not_claimed;

    stack_count = READ_ONCE(*(u8 *)((u8 *)irp + 0x42));
    current_location = READ_ONCE(*(u8 *)((u8 *)irp + 0x43));
    current_stack = READ_ONCE(*(void **)((u8 *)irp + 0xb8));
    if (!current_stack || !current_location ||
        current_location > stack_count + 1U)
        whisky_nt_bugcheck(0x48, (unsigned long)irp);
    WRITE_ONCE(*(u8 *)((u8 *)irp + 0x45), old_irql);
    if (current_location <= stack_count &&
        copy_from_kernel_nofault(&device,
                                 (u8 *)current_stack + 0x28,
                                 sizeof(device)))
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    if (meta) {
        struct whisky_nt_irp_device_reference *reference;

        list_for_each_entry_reverse(reference, &meta->device_references, node) {
            if (reference->object->native_body == device) {
                device_ref = whisky_object_get(reference->object);
                break;
            }
        }
        spin_unlock(&meta->lock);
    }

    /* A cancel routine releases the cancel lock and can then complete IRP. */
    whisky_image_claim_callback(routine, &callback_image);
    whisky_call_nt_cancel(routine, device, irp);
    if (this_cpu_read(whisky_nt_cancel_lock_held))
        whisky_nt_bugcheck(0x11b, (unsigned long)irp);
    whisky_nt_callback_leave(depth);
    whisky_image_release_callback(callback_image);
    whisky_object_put(device_ref);
    return 1;

not_claimed:
    if (meta)
        spin_unlock(&meta->lock);
    whisky_nt_IoReleaseCancelSpinLock(old_irql);
    whisky_nt_callback_leave(depth);
    return 0;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_IoCancelIrp(void *irp)
{
    struct whisky_nt_irp_meta *meta;
    u8 cancelled;

    if (!irp)
        return 0;
    meta = whisky_irp_meta_get(irp);
    cancelled = whisky_irp_cancel(irp, meta, NULL);
    whisky_irp_meta_put(meta);
    return cancelled;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoAllocateMdl_impl(
    void *virtual_address, u32 length, u8 secondary_buffer,
    u8 charge_quota, void *irp)
{
    struct whisky_nt_mdl_layout *mdl;
    unsigned long first = (unsigned long)virtual_address & PAGE_MASK;
    unsigned long last = PAGE_ALIGN((unsigned long)virtual_address + length);
    unsigned long pages;
    size_t size;
    struct whisky_nt_mdl_meta *meta;
    gfp_t gfp = (in_atomic() || irqs_disabled()) ? GFP_ATOMIC :
                charge_quota ? GFP_KERNEL_ACCOUNT : GFP_KERNEL;
    unsigned long address = (unsigned long)virtual_address;

    if (!virtual_address && length)
        return NULL;
    if (length > ULONG_MAX - address ||
        address + length > ULONG_MAX - (PAGE_SIZE - 1))
        return NULL;
    if (last < first)
        return NULL;
    pages = (last - first) >> PAGE_SHIFT;
    if (pages > (SIZE_MAX - sizeof(*mdl)) / sizeof(unsigned long))
        return NULL;
    size = sizeof(*mdl) + pages * sizeof(unsigned long);
    if (size > S16_MAX)
        return NULL;
    mdl = kzalloc(size, gfp);
    if (!mdl)
        return NULL;
    mdl->size = (s16)size;
    mdl->flags = 0x0008;
    mdl->start_va = (void *)first;
    mdl->byte_count = length;
    mdl->byte_offset = (u32)((unsigned long)virtual_address & ~PAGE_MASK);
    mdl->mapped_system_va = NULL;
    meta = kzalloc(sizeof(*meta), (in_atomic() || irqs_disabled())
                                      ? GFP_ATOMIC : GFP_KERNEL);
    if (!meta) {
        kfree(mdl);
        return NULL;
    }
    INIT_HLIST_NODE(&meta->node);
    meta->mdl = mdl;
    spin_lock_init(&meta->lock);
    meta->page_count = pages;
    whisky_mdl_meta_add(meta);
    if (irp) {
        void **mdl_address = (void **)((u8 *)irp + 0x08);

        if (secondary_buffer && *mdl_address) {
            struct whisky_nt_mdl_layout *tail = *mdl_address;

            while (tail->next)
                tail = tail->next;
            tail->next = mdl;
        } else {
            WRITE_ONCE(*mdl_address, mdl);
        }
    }
    return mdl;
}

static void WHISKY_NT_MS_ABI whisky_nt_MmProbeAndLockPages_impl(
    void *mdl_pointer, u8 access_mode, u32 operation)
{
    struct whisky_nt_mdl_layout *mdl = mdl_pointer;
    struct whisky_nt_mdl_meta *meta;
    struct whisky_nt_mdl_pin *pin;
    unsigned long *pfns;
    unsigned int gup_flags = 0;
    unsigned long flags;
    long pinned;

    if (!mdl || operation > 2)
        whisky_nt_bugcheck(0xA, (unsigned long)mdl_pointer);
    meta = whisky_mdl_meta_get(mdl);
    if (!meta)
        whisky_nt_bugcheck(0xA, (unsigned long)mdl_pointer);
    spin_lock_irqsave(&meta->lock, flags);
    if (meta->retired || meta->locking ||
        (mdl->flags & WHISKY_NT_MDL_PAGES_LOCKED)) {
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_mdl_meta_put(meta);
        whisky_nt_bugcheck(0xA, (unsigned long)mdl_pointer);
    }
    if (mdl->flags & WHISKY_NT_MDL_SOURCE_IS_NONPAGED_POOL) {
        mdl->flags |= WHISKY_NT_MDL_PAGES_LOCKED;
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_mdl_meta_put(meta);
        return;
    }
    meta->locking = true;
    spin_unlock_irqrestore(&meta->lock, flags);
    if (access_mode > 1)
        whisky_nt_bugcheck(0xA, access_mode);
    pin = kzalloc(struct_size(pin, pages, meta->page_count),
                  (in_atomic() || irqs_disabled()) ? GFP_ATOMIC : GFP_KERNEL);
    if (!pin)
        whisky_nt_bugcheck(0xA, (unsigned long)mdl_pointer);
    INIT_WORK(&pin->release_work, whisky_mdl_release_pin);
    pin->mapping_index = ULONG_MAX;
    pin->page_count = meta->page_count;
    pin->write_access = operation != 0;
    if (access_mode == 1 ||
        access_ok((void __user *)mdl->start_va,
                  (unsigned long)meta->page_count << PAGE_SHIFT)) {
        if (!access_ok((void __user *)mdl->start_va,
                       (unsigned long)meta->page_count << PAGE_SHIFT))
            whisky_nt_bugcheck(0xA, (unsigned long)mdl->start_va);
        if (!current->mm ||
            account_locked_vm(current->mm, meta->page_count, true))
            whisky_nt_bugcheck(0xA, (unsigned long)mdl->start_va);
        if (operation != 0)
            gup_flags |= FOLL_WRITE;
        pinned = pin_user_pages_fast((unsigned long)mdl->start_va,
                                     meta->page_count, gup_flags,
                                     pin->pages);
        if (pinned != meta->page_count) {
            if (pinned > 0)
                while (pinned-- > 0)
                    unpin_user_page(pin->pages[pinned]);
            account_locked_vm(current->mm, meta->page_count, false);
            whisky_nt_bugcheck(0xA, (unsigned long)mdl->start_va);
        }
        pin->mm = current->mm;
        mmgrab(pin->mm);
    } else {
        for (unsigned long index = 0; index < meta->page_count; ++index) {
            unsigned long address = (unsigned long)mdl->start_va +
                                    (index << PAGE_SHIFT);
            struct page *page;

            if (is_vmalloc_addr((void *)address))
                page = vmalloc_to_page((void *)address);
            else if (virt_addr_valid(address))
                page = virt_to_page(address);
            else
                page = NULL;
            if (!page) {
                while (index)
                    put_page(pin->pages[--index]);
                whisky_nt_bugcheck(0xA, address);
            }
            get_page(page);
            pin->pages[index] = page;
        }
    }
    spin_lock_irqsave(&meta->lock, flags);
    pfns = (unsigned long *)(mdl + 1);
    for (unsigned long index = 0; index < pin->page_count; ++index)
        pfns[index] = page_to_pfn(pin->pages[index]);
    meta->pin = pin;
    mdl->flags = (mdl->flags & ~WHISKY_NT_MDL_WRITE_OPERATION) |
                 WHISKY_NT_MDL_PAGES_LOCKED;
    if (operation != 0)
        mdl->flags |= WHISKY_NT_MDL_WRITE_OPERATION;
    meta->locking = false;
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_mdl_meta_put(meta);
}

static void WHISKY_NT_MS_ABI whisky_nt_MmUnlockPages_impl(void *mdl_pointer)
{
    struct whisky_nt_mdl_layout *mdl = mdl_pointer;
    struct whisky_nt_mdl_meta *meta;
    struct whisky_nt_mdl_pin *pin;
    unsigned long flags;

    if (!mdl)
        return;
    meta = whisky_mdl_meta_get(mdl);
    if (!meta)
        return;
    spin_lock_irqsave(&meta->lock, flags);
    if (meta->retired || !(mdl->flags & WHISKY_NT_MDL_PAGES_LOCKED)) {
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_mdl_meta_put(meta);
        return;
    }
    pin = meta->pin;
    meta->pin = NULL;
    mdl->flags &= ~WHISKY_NT_MDL_PAGES_LOCKED;
    if (pin) {
        mdl->flags &= ~WHISKY_NT_MDL_MAPPED_TO_SYSTEM_VA;
        mdl->mapped_system_va = NULL;
    }
    spin_unlock_irqrestore(&meta->lock, flags);
    if (pin) {
        if (in_atomic() || irqs_disabled() || whisky_nt_KeGetCurrentIrql() >= 2)
            queue_work(whisky_nt_object_wq, &pin->release_work);
        else
            whisky_mdl_release_pin(&pin->release_work);
    }
    whisky_mdl_meta_put(meta);
}

static void WHISKY_NT_MS_ABI whisky_nt_MmBuildMdlForNonPagedPool_impl(void *mdl_pointer)
{
    struct whisky_nt_mdl_layout *mdl = mdl_pointer;
    struct whisky_nt_mdl_meta *meta;
    unsigned long flags;

    if (!mdl || !(meta = whisky_mdl_meta_get(mdl)))
        whisky_nt_bugcheck(0xA, (unsigned long)mdl_pointer);
    spin_lock_irqsave(&meta->lock, flags);
    if (meta->retired || meta->locking ||
        (mdl->flags & WHISKY_NT_MDL_PAGES_LOCKED)) {
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_mdl_meta_put(meta);
        whisky_nt_bugcheck(0xA, (unsigned long)mdl_pointer);
    }
    {
        unsigned long *pfns = (unsigned long *)(mdl + 1);

        for (unsigned long index = 0; index < meta->page_count; ++index) {
            unsigned long address = (unsigned long)mdl->start_va +
                                    (index << PAGE_SHIFT);
            struct page *page;

            if (is_vmalloc_addr((void *)address))
                page = vmalloc_to_page((void *)address);
            else if (virt_addr_valid(address))
                page = virt_to_page(address);
            else
                page = NULL;
            if (!page)
                whisky_nt_bugcheck(0xA, address);
            pfns[index] = page_to_pfn(page);
        }
    }
    mdl->mapped_system_va = (u8 *)mdl->start_va + mdl->byte_offset;
    mdl->flags |= 0x0004;
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_mdl_meta_put(meta);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoFreeMdl_impl(void *mdl)
{
    struct whisky_nt_mdl_layout *layout = mdl;
    struct whisky_nt_mdl_meta *meta;
    unsigned long flags;

    if (!layout)
        return;
    meta = whisky_mdl_meta_get(layout);
    if (!meta)
        whisky_nt_bugcheck(0xC2, (unsigned long)mdl);
    spin_lock_irqsave(&meta->lock, flags);
    if (meta->pin || meta->locking || meta->retired) {
        spin_unlock_irqrestore(&meta->lock, flags);
        whisky_mdl_meta_put(meta);
        whisky_nt_bugcheck(0xC2, (unsigned long)mdl);
    }
    meta->retired = true;
    spin_unlock_irqrestore(&meta->lock, flags);
    if (!whisky_mdl_meta_remove(meta)) {
        whisky_mdl_meta_put(meta);
        whisky_nt_bugcheck(0xC2, (unsigned long)mdl);
    }
    whisky_mdl_meta_put(meta); /* registry ownership */
    whisky_mdl_meta_put(meta); /* lookup ownership */
}

static void *WHISKY_NT_MS_ABI whisky_nt_MmGetSystemAddressForMdlSafe_impl(
    void *mdl, u32 priority)
{
    struct whisky_nt_mdl_layout *layout = mdl;
    struct whisky_nt_mdl_meta *meta;
    unsigned long flags;
    void *mapped = NULL;

    if (!layout)
        return NULL;
    meta = whisky_mdl_meta_get(layout);
    if (!meta)
        return NULL;
    spin_lock_irqsave(&meta->lock, flags);
    if (meta->retired)
        goto out;
    if (layout->flags & (WHISKY_NT_MDL_SOURCE_IS_NONPAGED_POOL |
                         WHISKY_NT_MDL_MAPPED_TO_SYSTEM_VA)) {
        mapped = layout->mapped_system_va;
        goto out;
    }
    if (!meta->pin)
        goto out;
    mapped = whisky_nt_map_mdl_pin(meta->pin, priority);
    if (!mapped)
        goto out;
    mapped = (u8 *)mapped + layout->byte_offset;
    layout->mapped_system_va = mapped;
    layout->flags |= WHISKY_NT_MDL_MAPPED_TO_SYSTEM_VA;
    if (READ_ONCE(whisky_mdl_diagnostics))
        pr_info("whisky_ntmm: MDL map mdl=%px base=%px pages=%lu offset=%u\n",
                mdl, mapped, meta->page_count, layout->byte_offset);
out:
    spin_unlock_irqrestore(&meta->lock, flags);
    whisky_mdl_meta_put(meta);
    return mapped;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoAllocateMdl(
    void *virtual_address, u32 length, u8 secondary_buffer,
    u8 charge_quota, void *irp)
{
    void *mdl;

    whisky_nt_xstate_suspend();
    mdl = whisky_nt_IoAllocateMdl_impl(virtual_address, length,
                                       secondary_buffer, charge_quota, irp);
    whisky_nt_xstate_resume();
    return mdl;
}

static void WHISKY_NT_MS_ABI whisky_nt_IoFreeMdl(void *mdl)
{
    whisky_nt_xstate_suspend();
    whisky_nt_IoFreeMdl_impl(mdl);
    whisky_nt_xstate_resume();
}

static void WHISKY_NT_MS_ABI whisky_nt_MmProbeAndLockPages(
    void *mdl, u8 access_mode, u32 operation)
{
    whisky_nt_xstate_suspend();
    whisky_nt_MmProbeAndLockPages_impl(mdl, access_mode, operation);
    whisky_nt_xstate_resume();
}

static void WHISKY_NT_MS_ABI whisky_nt_MmUnlockPages(void *mdl)
{
    whisky_nt_xstate_suspend();
    whisky_nt_MmUnlockPages_impl(mdl);
    whisky_nt_xstate_resume();
}

static void WHISKY_NT_MS_ABI whisky_nt_MmBuildMdlForNonPagedPool(void *mdl)
{
    whisky_nt_xstate_suspend();
    whisky_nt_MmBuildMdlForNonPagedPool_impl(mdl);
    whisky_nt_xstate_resume();
}

static void *WHISKY_NT_MS_ABI whisky_nt_MmGetSystemAddressForMdlSafe(
    void *mdl, u32 priority)
{
    void *address;

    whisky_nt_xstate_suspend();
    address = whisky_nt_MmGetSystemAddressForMdlSafe_impl(mdl, priority);
    whisky_nt_xstate_resume();
    return address;
}

static bool whisky_irp_queue_completion_locked(
    struct whisky_nt_irp_meta *meta, struct whisky_task_context *requestor,
    u8 priority_boost);

static void whisky_irp_finish(struct whisky_nt_irp_meta *meta)
{
    unsigned long flags;

    if (!meta)
        return;
    whisky_irp_release_completions(meta);
    whisky_irp_release_devices(meta);
    spin_lock_irqsave(&meta->lock, flags);
    meta->state = WHISKY_IRP_COMPLETE;
    meta->pending = false;
    spin_unlock_irqrestore(&meta->lock, flags);
}

static void whisky_irp_complete_event(void *irp, struct whisky_nt_irp_meta *meta,
                                      u32 flags, u8 priority_boost)
{
    void *iosb = READ_ONCE(*(void **)((u8 *)irp + 0x48));
    void *event = READ_ONCE(*(void **)((u8 *)irp + 0x50));
    u8 result[16];
    bool release_packet = flags & (WHISKY_NT_IRP_PAGING_IO |
                                   WHISKY_NT_IRP_SYNCHRONOUS_PAGING_IO);

    if (!event || !iosb ||
        copy_from_kernel_nofault(result, (u8 *)irp + 0x30, sizeof(result)) ||
        whisky_copy_to_kernel_nofault(iosb, result, sizeof(result)))
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    if (release_packet && meta)
        whisky_irp_retire_requestor(meta);
    whisky_irp_finish(meta);
    whisky_nt_KeSetEvent(event, priority_boost, 0);
    if (release_packet)
        whisky_nt_IoFreeIrp(irp);
    whisky_irp_meta_put(meta);
}

static void *whisky_irp_take_completion_auxiliary(void *irp)
{
    u8 *body = irp;
    void *auxiliary = READ_ONCE(*(void **)(body + 0xa0));
    u64 information = READ_ONCE(*(u64 *)(body + 0x38));
    bool keep_auxiliary = false;

    if (READ_ONCE(*(u32 *)(body + 0x30)) == 0x104 && information > 2) {
        switch (information) {
        case 0xa0000003: /* Mount point */
        case 0xa000000c: /* Symbolic link */
        case 0xa0000019: /* Global reparse */
            keep_auxiliary = true;
            break;
        default:
            WRITE_ONCE(*(u32 *)(body + 0x30), 0xc0000279);
            break;
        }
    }
    WRITE_ONCE(*(void **)(body + 0xa0), NULL);
    if (auxiliary && !keep_auxiliary)
        whisky_nt_pool_free(auxiliary, 0, false, 0);
    return keep_auxiliary ? auxiliary : NULL;
}

static void whisky_irp_finalize_create(void *irp, struct whisky_nt_irp_meta *meta,
                                        s32 status, bool publish_result)
{
    struct whisky_nt_file_object_layout *file = meta->completion_file;
    void *auxiliary = meta->completion_auxiliary;

    meta->completion_file = NULL;
    meta->completion_auxiliary = NULL;
    WRITE_ONCE(*(void **)((u8 *)irp + 0xa0), publish_result ? auxiliary : NULL);
    whisky_irp_finish(meta);
    if (publish_result) {
        WRITE_ONCE(file->final_status, status);
        whisky_nt_KeSetEvent((struct whisky_nt_dispatch_event *)file->event, 0, 0);
    } else {
        if (auxiliary)
            whisky_nt_pool_free(auxiliary, 0, false, 0);
        whisky_nt_IoFreeIrp(irp);
    }
}

static void whisky_irp_finalize_page_write(void *irp,
                                            struct whisky_nt_irp_meta *meta,
                                            bool publish_result)
{
    u8 *body = irp;
    struct whisky_nt_image *image = meta->page_write_image;
    void *iosb = READ_ONCE(*(void **)(body + 0x48));
    void *routine = READ_ONCE(*(void **)(body + 0x58));
    void *callback_context = READ_ONCE(*(void **)(body + 0x60));
    u32 status = READ_ONCE(*(u32 *)(body + 0x30));
    bool invoke = publish_result &&
                  (READ_ONCE(body[0x41]) || status >> 30 != 3);
    u8 result[16];

    meta->page_write_image = NULL;
    if (invoke &&
        (!iosb || !routine ||
         copy_from_kernel_nofault(result, body + 0x30, sizeof(result)) ||
         whisky_copy_to_kernel_nofault(iosb, result, sizeof(result))))
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    whisky_irp_retire_requestor(meta);
    whisky_irp_finish(meta);
    whisky_nt_IoFreeIrp(irp);
    if (invoke) {
        unsigned int depth = whisky_nt_callback_enter();

        whisky_call_nt_apc_normal(routine, callback_context, iosb, NULL);
        whisky_nt_callback_leave(depth);
    }
    whisky_image_release_callback(image);
}

static void whisky_irp_complete_page_write(void *irp,
                                            struct whisky_nt_irp_meta *meta,
                                            u8 priority_boost)
{
    struct whisky_task_context *requestor;
    unsigned long flags;

    if (!meta)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    whisky_image_claim_callback(READ_ONCE(*(void **)((u8 *)irp + 0x58)),
                                &meta->page_write_image);
    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    requestor = meta->requestor;
    if (requestor && !meta->requestor_disassociated) {
        /* Remove the NT thread-list entry while tracking the pending APC
         * privately until delivery or host-thread rundown. */
        list_del_init((struct list_head *)((u8 *)irp + 0x20));
        meta->requestor_cancel_issued = true;
        if (whisky_irp_queue_completion_locked(meta, requestor, priority_boost)) {
            spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
            return;
        }
    }
    meta->finalizing = true;
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    whisky_irp_finalize_page_write(irp, meta, false);
    whisky_irp_meta_put(meta);
}

static void whisky_irp_finalize(void *irp, struct whisky_nt_irp_meta *meta,
                                u8 priority_boost, bool associated,
                                bool publish_result)
{
    s32 io_status;
    void *user_event = NULL;
    bool release_packet;

    whisky_nt_xstate_suspend();
    if (copy_from_kernel_nofault(&io_status, (u8 *)irp + 0x30,
                                 sizeof(io_status)))
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    if (meta && meta->completion_file) {
        whisky_irp_finalize_create(irp, meta, io_status, publish_result);
        whisky_irp_meta_put(meta);
        whisky_nt_xstate_resume();
        return;
    }
    if (meta) {
        u64 information = READ_ONCE(*(u64 *)((u8 *)irp + 0x38));

        if (!whisky_irp_release_buffer(meta, irp, publish_result, information)) {
            io_status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            WRITE_ONCE(*(s32 *)((u8 *)irp + 0x30), io_status);
        }
    }
    release_packet = associated || (meta && meta->fsd_request);
    if (release_packet) {
        void *mdl = READ_ONCE(*(void **)((u8 *)irp +
                                         WHISKY_NT_IRP_MDL_ADDRESS_OFFSET));

        while (mdl) {
            void *next = READ_ONCE(*(void **)mdl);

            whisky_nt_IoFreeMdl(mdl);
            mdl = next;
        }
        WRITE_ONCE(*(void **)((u8 *)irp + WHISKY_NT_IRP_MDL_ADDRESS_OFFSET),
                   NULL);
    }
    if (!associated && publish_result) {
        void *user_iosb;
        u64 information;
        u8 requestor_mode;

        if (copy_from_kernel_nofault(&user_iosb, (u8 *)irp + 0x48,
                                     sizeof(user_iosb)) ||
            copy_from_kernel_nofault(&user_event, (u8 *)irp + 0x50,
                                     sizeof(user_event)) ||
            copy_from_kernel_nofault(&information, (u8 *)irp + 0x38,
                                     sizeof(information)) ||
            copy_from_kernel_nofault(&requestor_mode, (u8 *)irp + 0x40,
                                     sizeof(requestor_mode)))
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        if (user_iosb) {
            struct {
                u32 status;
                u32 reserved;
                u64 information;
            } status_information = {
                .status = (u32)io_status,
                .information = information,
            };

            if (requestor_mode == 1) {
                if (!whisky_irp_copy_to_user(
                        meta, (void __user *)user_iosb, &status_information,
                        sizeof(status_information)))
                    io_status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            } else {
                if (whisky_copy_to_kernel_nofault(user_iosb,
                                                   &status_information,
                                                   sizeof(status_information)))
                    whisky_nt_bugcheck(0x44, (unsigned long)user_iosb);
            }
            WRITE_ONCE(*(s32 *)((u8 *)irp + 0x30), io_status);
        }
    }
    whisky_irp_finish(meta);
    if (user_event)
        whisky_nt_KeSetEvent(user_event, priority_boost, 0);
    if (release_packet)
        whisky_nt_IoFreeIrp(irp);
    whisky_irp_meta_put(meta);
    whisky_nt_xstate_resume();
}

static void whisky_nt_complete_request(void *irp, u8 priority_boost,
                                        bool resume_deferred)
{
    struct whisky_nt_irp_meta *meta = NULL;
    unsigned long meta_flags = 0;
    u16 type;
    u8 stack_count;
    u8 current_location;
    void *current_stack;
    s32 io_status;
    u8 cancelled;
    bool associated = false;
    void *master_irp = NULL;
    struct whisky_nt_irp_meta *master_meta = NULL;
    bool publish_result = true;
    u32 irp_flags;

    if (!irp)
        whisky_nt_bugcheck(0x44, 0);
    meta = whisky_irp_meta_get(irp);
    if (meta) {
        int children;

        spin_lock_irqsave(&meta->lock, meta_flags);
        children = atomic_read(&meta->associated_count);
        if (resume_deferred ?
            meta->state != WHISKY_IRP_DEFERRED ||
            !meta->completion_deferred || children :
            meta->state != WHISKY_IRP_ACTIVE) {
            spin_unlock_irqrestore(&meta->lock, meta_flags);
            whisky_irp_meta_put(meta);
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        }
        if (!resume_deferred && children && !meta->associated) {
            meta->completion_deferred = true;
            meta->deferred_priority_boost = priority_boost;
            meta->state = WHISKY_IRP_DEFERRED;
            spin_unlock_irqrestore(&meta->lock, meta_flags);
            whisky_irp_meta_put(meta);
            return;
        }
        meta->completion_deferred = false;
        meta->state = WHISKY_IRP_COMPLETING;
        spin_unlock_irqrestore(&meta->lock, meta_flags);
    } else if (resume_deferred) {
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    }
    if (copy_from_kernel_nofault(&type, (u8 *)irp, sizeof(type)) ||
        copy_from_kernel_nofault(&stack_count, (u8 *)irp + 0x42,
                                 sizeof(stack_count)) ||
        copy_from_kernel_nofault(&current_location, (u8 *)irp + 0x43,
                                 sizeof(current_location)) ||
        copy_from_kernel_nofault(&current_stack, (u8 *)irp + 0xb8,
                                 sizeof(current_stack)))
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    {
        u32 flags = READ_ONCE(*(u32 *)((u8 *)irp +
                                       WHISKY_NT_IRP_FLAGS_OFFSET));

        associated = !!(flags & 0x8);
        if (associated) {
            master_irp = READ_ONCE(*(void **)((u8 *)irp +
                                              WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET));
            if (!master_irp || !meta || !meta->master_meta)
                whisky_nt_bugcheck(0x44, (unsigned long)irp);
            master_meta = meta->master_meta;
            refcount_inc(&master_meta->refs);
        }
    }
    if (type != 6 || current_location > stack_count + 1 ||
        current_location == 0 || !current_stack)
        whisky_nt_bugcheck(0x44, (unsigned long)irp);
    current_location++;
    current_stack = (u8 *)current_stack + 0x48;
    WRITE_ONCE(*(u8 *)((u8 *)irp + 0x43), current_location);
    WRITE_ONCE(*(void **)((u8 *)irp + 0xb8), current_stack);
    for (;;) {
        void *completed_stack;
        void *device_object = NULL;
        void *completion_routine;
        void *completion_context;
        u8 control;
        bool invoke;
        s32 completion_status;

        if (current_location > stack_count + 1)
            break;
        completed_stack = (u8 *)current_stack - 0x48;
        if (copy_from_kernel_nofault(&control,
                                     (u8 *)completed_stack + 3,
                                     sizeof(control)) ||
            copy_from_kernel_nofault(&completion_routine,
                                     (u8 *)completed_stack + 0x38,
                                     sizeof(completion_routine)) ||
            copy_from_kernel_nofault(&completion_context,
                                     (u8 *)completed_stack + 0x40,
                                     sizeof(completion_context)) ||
            copy_from_kernel_nofault(&io_status, (u8 *)irp + 0x30,
                                     sizeof(io_status)) ||
            copy_from_kernel_nofault(&cancelled, (u8 *)irp + 0x44,
                                     sizeof(cancelled)))
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        if (current_location <= stack_count &&
            copy_from_kernel_nofault(&device_object,
                                     (u8 *)current_stack + 0x28,
                                     sizeof(device_object)))
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        WRITE_ONCE(*(u8 *)((u8 *)irp + 0x41), control & 1);
        invoke = completion_routine &&
                 ((control & (io_status >= 0 ? 0x40 : 0x80)) ||
                  (cancelled && (control & 0x20)));
        if (READ_ONCE(whisky_irp_diagnostics))
            pr_info("whisky_ntmm: IRP complete irp=%px loc=%u count=%u control=%02x routine=%px status=%08x cancelled=%u invoke=%u\n",
                    irp, current_location, stack_count, control,
                    completion_routine, (u32)io_status, cancelled, invoke);
        if (!invoke && (control & 1) && current_location <= stack_count)
            WRITE_ONCE(*(u8 *)((u8 *)current_stack + 3),
                       READ_ONCE(*(u8 *)((u8 *)current_stack + 3)) | 1U);
        WRITE_ONCE(*(u8 *)((u8 *)completed_stack + 3), control & 2);
        WRITE_ONCE(*(u8 *)((u8 *)completed_stack + 1), 0);
        WRITE_ONCE(*(u8 *)((u8 *)completed_stack + 2), 0);
        memset((u8 *)completed_stack + 8, 0, 0x18);
        WRITE_ONCE(*(void **)((u8 *)completed_stack + 0x30), NULL);
        if (invoke) {
            const struct whisky_nt_irp_completion_scope scope = {
                .task = current,
            };
            struct whisky_nt_image *callback_image;
            unsigned int depth;
            bool more_processing;
            bool retained = true;

            if (meta) {
                spin_lock_irqsave(&meta->lock, meta_flags);
                meta->completion_scope = &scope;
                spin_unlock_irqrestore(&meta->lock, meta_flags);
            }
            whisky_image_claim_callback(completion_routine, &callback_image);
            depth = whisky_nt_callback_enter();
            completion_status = whisky_call_nt_completion(
                completion_routine, device_object, irp,
                completion_context);
            whisky_nt_callback_leave(depth);
            whisky_image_release_callback(callback_image);
            more_processing = (u32)completion_status ==
                              WHISKY_NT_STATUS_MORE_PROCESSING_REQUIRED;
            if (meta) {
                spin_lock_irqsave(&meta->lock, meta_flags);
                retained = meta->completion_scope == &scope;
                if (retained) {
                    meta->completion_scope = NULL;
                    if (more_processing) {
                        meta->pending = false;
                        meta->state = WHISKY_IRP_ACTIVE;
                    }
                }
                spin_unlock_irqrestore(&meta->lock, meta_flags);
            }
            if (more_processing) {
                whisky_irp_meta_put(meta);
                whisky_irp_meta_put(master_meta);
                return;
            }
            if (!retained)
                whisky_nt_bugcheck(0x44, (unsigned long)irp);
        }
        current_location++;
        current_stack = (u8 *)current_stack + 0x48;
        WRITE_ONCE(*(u8 *)((u8 *)irp + 0x43), current_location);
        WRITE_ONCE(*(void **)((u8 *)irp + 0xb8), current_stack);
    }

    irp_flags = READ_ONCE(*(u32 *)((u8 *)irp + WHISKY_NT_IRP_FLAGS_OFFSET));
    if (!associated &&
        ((irp_flags & WHISKY_NT_IRP_CLOSE_OPERATION) ||
         (irp_flags & (WHISKY_NT_IRP_PAGING_IO |
                       WHISKY_NT_IRP_SYNCHRONOUS_PAGING_IO)) ==
             (WHISKY_NT_IRP_PAGING_IO | WHISKY_NT_IRP_SYNCHRONOUS_PAGING_IO))) {
        whisky_irp_complete_event(irp, meta, irp_flags, priority_boost);
        return;
    }
    if (!associated && (irp_flags & WHISKY_NT_IRP_PAGING_IO)) {
        whisky_irp_complete_page_write(irp, meta, priority_boost);
        return;
    }

    {
        void *mdl = READ_ONCE(*(void **)((u8 *)irp + WHISKY_NT_IRP_MDL_ADDRESS_OFFSET));

        while (mdl) {
            void *next = READ_ONCE(*(void **)mdl);

            whisky_nt_MmUnlockPages(mdl);
            mdl = next;
        }
    }
    if (!associated && (irp_flags & WHISKY_NT_IRP_DEFER_IO_COMPLETION) &&
        !READ_ONCE(*((u8 *)irp + 0x41))) {
        void *auxiliary = whisky_irp_take_completion_auxiliary(irp);

        WRITE_ONCE(*(void **)((u8 *)irp + 0xa0), auxiliary);
        whisky_irp_finish(meta);
        whisky_irp_meta_put(meta);
        return;
    }
    if (!associated && (irp_flags & WHISKY_NT_IRP_CREATE_OPERATION)) {
        void *file = READ_ONCE(*(void **)((u8 *)irp + 0xc0));

        if (!meta || !file)
            whisky_nt_bugcheck(0x44, (unsigned long)irp);
        meta->completion_file = file;
        meta->completion_auxiliary = whisky_irp_take_completion_auxiliary(irp);
    }
    if (meta && (meta->fsd_request || meta->completion_file)) {
        struct whisky_task_context *requestor;
        bool defer;

        spin_lock_irqsave(&whisky_nt_irp_lock, meta_flags);
        requestor = meta->requestor;
        publish_result = requestor && !meta->requestor_disassociated;
        defer = publish_result &&
                (requestor->task != current ||
                 READ_ONCE(requestor->nt_irql) ||
                 READ_ONCE(requestor->special_apc_disable));
        if (defer && whisky_irp_queue_completion_locked(meta, requestor, priority_boost)) {
            spin_unlock_irqrestore(&whisky_nt_irp_lock, meta_flags);
            return;
        }
        publish_result &= !defer;
        meta->finalizing = true;
        spin_unlock_irqrestore(&whisky_nt_irp_lock, meta_flags);
    }
    whisky_irp_finalize(irp, meta, priority_boost, associated, publish_result);
    if (associated) {
        u32 count;
        unsigned long flags;
        bool resume_master;
        u8 master_priority;

        spin_lock_irqsave(&master_meta->lock, flags);
        count = (u32)atomic_dec_return(&master_meta->associated_count);
        WRITE_ONCE(*(u32 *)((u8 *)master_irp +
                            WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET), count);
        resume_master = count == 0 && master_meta->completion_deferred;
        master_priority = master_meta->deferred_priority_boost;
        if (READ_ONCE(whisky_irp_diagnostics))
            pr_info("whisky_ntmm: IRP child complete child=%px master=%px meta=%px count=%u deferred=%u resume=%u public=%u\n",
                    irp, master_irp, master_meta, count,
                    master_meta->completion_deferred, resume_master,
                    READ_ONCE(*(u32 *)((u8 *)master_irp +
                                       WHISKY_NT_IRP_ASSOCIATED_IRP_OFFSET)));
        spin_unlock_irqrestore(&master_meta->lock, flags);
        if (resume_master)
            whisky_nt_complete_request(master_irp, master_priority, true);
        whisky_irp_meta_put(master_meta);
    }
}

static void WHISKY_NT_MS_ABI whisky_nt_IofCompleteRequest(void *irp,
                                                          u8 priority_boost)
{
    whisky_nt_complete_request(irp, priority_boost, false);
}

static u32 whisky_nt_IoCreateDevice_impl(
    void *driver_object, u32 device_extension_size,
    struct whisky_nt_kernel_unicode_string *device_name,
    u32 device_type, u32 device_characteristics, u8 exclusive,
    struct whisky_nt_device_object_layout **device_object)
{
    struct whisky_nt_object *driver_ref = NULL;
    struct whisky_nt_object *object = NULL;
    struct whisky_nt_object *parent = NULL;
    struct whisky_nt_device_object_layout *device = NULL;
    struct whisky_nt_device_object_extension_layout *device_extension;
    u16 *name = NULL;
    u16 name_length = 0;
    bool generate_name = !!(device_characteristics &
                            WHISKY_NT_FILE_AUTOGENERATED_DEVICE_NAME);
    size_t extension_offset;
    size_t allocation_size;
    unsigned int flags = 0x80;
    int result;

    if (!device_object)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    *device_object = NULL;
    if (!driver_object)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    extension_offset = ALIGN(WHISKY_NT_DEVICE_OBJECT_SIZE +
                             (size_t)device_extension_size, 8);
    allocation_size = extension_offset +
                      sizeof(struct whisky_nt_device_object_extension_layout);
    if (allocation_size > U32_MAX)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    driver_ref = whisky_reference_native_body(driver_object,
                                              WHISKY_NT_OBJECT_DRIVER);
    if (!driver_ref)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (generate_name) {
        name_length = 8 * sizeof(*name);
        name = kmalloc(name_length, GFP_KERNEL);
        if (!name) {
            result = -ENOMEM;
            goto out;
        }
        parent = whisky_object_get(whisky_nt_device_directory);
    } else if (device_name) {
        u16 *leaf = NULL;
        u16 leaf_length = 0;

        if (!device_name->buffer || (device_name->length & 1) ||
            device_name->length > device_name->maximum_length ||
            device_name->length > 0x7ffe) {
            result = -EINVAL;
            goto out;
        }
        name_length = device_name->length;
        name = kmemdup(device_name->buffer, name_length, GFP_KERNEL);
        if (!name) {
            result = -ENOMEM;
            goto out;
        }
        result = whisky_resolve_parent(NULL, NULL, name, name_length, true,
                                       &parent, &leaf, &leaf_length);
        if (result) {
            kfree(leaf);
            goto out;
        }
        kfree(name);
        name = leaf;
        name_length = leaf_length;
    }
    device = kzalloc(allocation_size, GFP_KERNEL);
    if (!device) {
        result = -ENOMEM;
        goto out;
    }
    device->type = 3;
    device->size = WHISKY_NT_DEVICE_OBJECT_SIZE + device_extension_size;
    device->driver_object = driver_object;
    device->flags = flags | (name ? 0x40 : 0) | (exclusive ? 0x8 : 0);
    device->characteristics = device_characteristics;
    device->device_type = device_type;
    device->stack_size = 1;
    device->device_extension = device_extension_size
                                   ? (u8 *)device + WHISKY_NT_DEVICE_OBJECT_SIZE
                                   : NULL;
    switch (device_type) {
    case 3:
        device->sector_size = 0x800;
        break;
    case 7:
    case 8:
    case 0x24:
        device->sector_size = 0x200;
        break;
    }
    switch (device_type) {
    case 3:
    case 8:
    case 9:
    case 0x14:
    case 0x20:
        INIT_LIST_HEAD(&device->queue.wait_queue);
        break;
    default:
        device->device_queue.type = 0x14;
        device->device_queue.size = sizeof(device->device_queue);
        INIT_LIST_HEAD(&device->device_queue.entries);
        break;
    }
    device->device_object_extension = (u8 *)device + extension_offset;
    device_extension = device->device_object_extension;
    device_extension->type = 0xd;
    device_extension->device_object = device;
    if (!(device_characteristics & (BIT(0) | BIT(18))))
        device_extension->extension_flags = 0x800;

    object = whisky_alloc_native_object(WHISKY_NT_OBJECT_DEVICE, device,
                                        allocation_size, driver_ref);
    if (!object) {
        kfree(device);
        result = -ENOMEM;
        goto out;
    }
    object->native_destroy = whisky_destroy_native_device;
    if (device_type == 2 || device_type == 7 || device_type == 0x1f ||
        device_type == 0x24) {
        struct whisky_nt_vpb *vpb = whisky_nt_pool_allocate(
            WHISKY_NT_POOL_NX, sizeof(*vpb), 0x20627056U);

        if (!vpb) {
            result = -ENOMEM;
            goto out;
        }
        memset(vpb, 0, sizeof(*vpb));
        vpb->type = 0xa;
        vpb->size = sizeof(*vpb);
        vpb->real_device = device;
        object->initial_vpb = vpb;
        device->vpb = vpb;
        whisky_nt_KeInitializeEvent(
            (struct whisky_nt_dispatch_event *)device->device_lock, 1, 1);
    }
    mutex_lock(&whisky_nt_native_lock);
    if (driver_ref->native_delete_pending || driver_ref->native_unloading) {
        result = -ENODEV;
        goto unlock_native;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    if (name && (!parent ||
                 (!parent->namespace_published && parent != whisky_nt_root))) {
        result = -ENOENT;
        goto unlock_namespace;
    }
    if (generate_name) {
        struct whisky_nt_object *collision;

        do {
            char digits[9];
            unsigned int number =
                (unsigned int)atomic_inc_return(&whisky_nt_device_object_number);

            scnprintf(digits, sizeof(digits), "%08x", number);
            for (unsigned int index = 0; index < 8; ++index)
                name[index] = digits[index];
            collision = whisky_namespace_find_child_locked(parent, name,
                                                             name_length, true);
        } while (collision);
    } else if (name && whisky_namespace_find_child_locked(parent, name,
                                                   name_length, true)) {
        result = -EEXIST;
        goto unlock_namespace;
    }
    {
        struct whisky_nt_driver_object_layout *driver = driver_object;
        unsigned long device_lock_flags;

        if (name) {
            whisky_namespace_publish_locked(object, parent, name,
                                            name_length, true);
            name = NULL;
        }
        spin_lock_irqsave(&whisky_nt_device_lock, device_lock_flags);
        object->native_creation_reference = true;
        device->next_device = driver->device_object;
        whisky_publish_native_object_locked(object);
        WRITE_ONCE(driver->device_object, device);
        spin_unlock_irqrestore(&whisky_nt_device_lock, device_lock_flags);
    }
    *device_object = device;
    result = 0;
unlock_namespace:
    mutex_unlock(&whisky_nt_namespace_lock);
unlock_native:
    mutex_unlock(&whisky_nt_native_lock);
out:
    whisky_object_put(parent);
    if (result)
        whisky_object_put(object);
    kfree(name);
    whisky_object_put(driver_ref);
    return result ? (result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                     result == -EEXIST ? WHISKY_NT_STATUS_OBJECT_NAME_COLLISION :
                     result == -EXDEV ? WHISKY_NT_STATUS_OBJECT_PATH_SYNTAX_BAD :
                     result == -ENOENT ? WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND :
                     result == -ENODEV ? WHISKY_NT_STATUS_DELETE_PENDING :
                     WHISKY_NT_STATUS_INVALID_PARAMETER) :
           WHISKY_NT_STATUS_SUCCESS;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoCreateDevice(
    void *driver_object, u32 device_extension_size,
    struct whisky_nt_kernel_unicode_string *device_name,
    u32 device_type, u32 device_characteristics, u8 exclusive,
    struct whisky_nt_device_object_layout **device_object)
{
    u32 status;

    whisky_nt_xstate_suspend();
    status = whisky_nt_IoCreateDevice_impl(
        driver_object, device_extension_size, device_name, device_type,
        device_characteristics, exclusive, device_object);
    whisky_nt_xstate_resume();
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: IoCreateDevice driver=%px name=%px ext=%u type=%u characteristics=%08x exclusive=%u status=%08x device=%px\n",
                driver_object, device_name, device_extension_size,
                device_type, device_characteristics, exclusive, status,
                device_object ? *device_object : NULL);
    return status;
}

static unsigned long whisky_open_object_handle(
    struct whisky_nt_handle_table *table, struct whisky_nt_object *object,
    unsigned long access, bool lookup_by_name, bool check_security,
    u32 handle_attributes, unsigned long *status)
{
    struct whisky_nt_handle_entry *entry;
    u32 index;
    int result;

    *status = whisky_nt_grant_object_access(
        object->type, &access, object->security_descriptor,
        object->security_descriptor_length, check_security);
    if (*status != WHISKY_NT_STATUS_SUCCESS)
        return 0;
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        *status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        return 0;
    }
    entry->object = object;
    entry->granted_access = access;
    entry->attributes = handle_attributes & 0x3;
    INIT_LIST_HEAD(&entry->pending_node);
    mutex_lock(&table->lock);
    result = xa_alloc_cyclic(&table->entries, &index, entry,
                             XA_LIMIT(1, WHISKY_NT_HANDLE_INDEX_MAX),
                             &table->next_index, GFP_KERNEL);
    if (result < 0) {
        mutex_unlock(&table->lock);
        kfree(entry);
        *status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        return 0;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    if (lookup_by_name && object != whisky_nt_root &&
        !object->namespace_published) {
        mutex_unlock(&whisky_nt_namespace_lock);
        xa_erase(&table->entries, index);
        mutex_unlock(&table->lock);
        kfree(entry);
        *status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
        return 0;
    }
    refcount_inc(&object->refs);
    atomic_inc(&object->handles);
    mutex_unlock(&whisky_nt_namespace_lock);
    mutex_unlock(&table->lock);
    *status = WHISKY_NT_STATUS_SUCCESS;
    return index << 2;
}

static unsigned long whisky_open_existing_child_handle(
    struct whisky_nt_process *process, struct whisky_nt_object *parent,
    const u16 *name, u16 name_length, bool case_insensitive,
    unsigned long desired_access, unsigned long *status)
{
    struct whisky_nt_object *object;
    unsigned long handle;

    mutex_lock(&whisky_nt_namespace_lock);
    object = whisky_namespace_find_child_locked(parent, name, name_length,
                                                case_insensitive);
    object = whisky_object_get(object);
    mutex_unlock(&whisky_nt_namespace_lock);
    if (!object) {
        *status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
        return 0;
    }
    if (object->type != WHISKY_NT_OBJECT_SECTION) {
        whisky_object_put(object);
        *status = WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
        return 0;
    }
    handle = whisky_open_object_handle(&process->handles, object,
                                       desired_access, true, true, 0, status);
    whisky_object_put(object);
    return handle;
}

static bool whisky_nt_process_has_privilege(struct whisky_nt_process *process,
                                            u64 privilege);

static u32 whisky_nt_set_object_permanent(
    struct whisky_nt_process *process, unsigned long handle, bool permanent)
{
    struct whisky_nt_object *object;
    bool drop_permanent_reference;

    if (permanent && !whisky_nt_process_has_privilege(
                         process, WHISKY_NT_SE_PRIVILEGE_CREATE_PERMANENT))
        return WHISKY_NT_STATUS_PRIVILEGE_NOT_HELD;
    object = whisky_reference_process_handle(process, handle, 0);
    if (!object)
        return WHISKY_NT_STATUS_INVALID_HANDLE;
    mutex_lock(&whisky_nt_namespace_lock);
    drop_permanent_reference =
        whisky_object_set_permanent_locked(object, permanent);
    mutex_unlock(&whisky_nt_namespace_lock);
    if (drop_permanent_reference)
        whisky_object_put(object);
    if (!permanent)
        whisky_prune_namespace_chain(object);
    whisky_object_put(object);
    return WHISKY_NT_STATUS_SUCCESS;
}

static bool whisky_nt_process_has_privilege(struct whisky_nt_process *process,
                                            u64 privilege)
{
    bool present;

    if (!process || !process->primary_token)
        return false;
    down_read(&process->primary_token->security_lock);
    present = !!(process->primary_token->enabled_privileges & privilege);
    up_read(&process->primary_token->security_lock);
    return present;
}

static unsigned long whisky_close_handle(struct whisky_nt_process *process,
                                          unsigned long handle,
                                          bool kernel_mode)
{
    struct whisky_nt_handle_entry *entry;
    struct whisky_nt_handle_table *table;
    unsigned long index;

    table = whisky_decode_handle(process, handle, kernel_mode, &index);
    if (!table)
        return WHISKY_NT_STATUS_INVALID_HANDLE;
    mutex_lock(&table->lock);
    entry = xa_erase(&table->entries, index);
    mutex_unlock(&table->lock);
    if (!entry)
        return WHISKY_NT_STATUS_INVALID_HANDLE;
    whisky_release_object_handle(entry->object);
    kfree(entry);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_open_key(struct whisky_nt_process *process,
                           const struct whisky_nt_object_attributes_header *attrs,
                           const u16 *name, u16 length, u32 access,
                           bool kernel_mode, unsigned long *handle)
{
    struct whisky_nt_path_component *components;
    struct whisky_nt_object *start;
    struct whisky_nt_object *key;
    struct whisky_nt_handle_table *table;
    bool kernel_handle = kernel_mode &&
                        (attrs->attributes & WHISKY_NT_OBJ_KERNEL_HANDLE);
    bool case_insensitive = attrs->attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE;
    bool check_security = !kernel_mode ||
                          (attrs->attributes & WHISKY_NT_OBJ_FORCE_ACCESS_CHECK);
    unsigned int count;
    bool absolute;
    u32 root_status;
    unsigned long status;

    *handle = 0;
    table = kernel_handle ? &whisky_kernel_handles :
                           (process ? &process->handles : NULL);
    if (!table)
        return WHISKY_NT_STATUS_INVALID_HANDLE;
    components = kmalloc_array(WHISKY_NT_MAX_PATH_COMPONENTS,
                               sizeof(*components), GFP_KERNEL);
    if (!components)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    if (whisky_split_path(name, length, components, &count, &absolute)) {
        status = WHISKY_NT_STATUS_OBJECT_NAME_INVALID;
        goto free_components;
    }
    if (absolute == !!attrs->root_directory) {
        status = WHISKY_NT_STATUS_OBJECT_PATH_SYNTAX_BAD;
        goto free_components;
    }
    if (absolute) {
        start = whisky_object_get(whisky_nt_root);
    } else {
        start = whisky_reference_handle(process, attrs->root_directory, 0, 0,
                                        kernel_mode, &root_status);
        if (!start) {
            status = root_status;
            goto free_components;
        }
    }
    if (!whisky_object_is_directory(start)) {
        status = WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
        goto release_start;
    }
    mutex_lock(&whisky_nt_namespace_lock);
    key = whisky_resolve_path_locked(start, components, count,
                                      case_insensitive, true, 0);
    status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    if (!key && count > 1 &&
        !whisky_lookup_path_locked(start, components, count - 1,
                                   case_insensitive, true, 0))
        status = WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND;
    mutex_unlock(&whisky_nt_namespace_lock);
    if (!key)
        goto release_start;
    if (key->type == WHISKY_NT_OBJECT_KEY) {
        *handle = whisky_open_object_handle(
            table, key, access & ~WHISKY_NT_KEY_WOW64_VIEW_MASK, true,
            check_security, attrs->attributes, &status);
        if (*handle && kernel_handle)
            *handle |= WHISKY_NT_HANDLE_KERNEL_MASK;
    } else {
        status = WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    }
    whisky_object_put(key);
release_start:
    whisky_object_put(start);
free_components:
    kfree(components);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwOpenKey(
    unsigned long *handle, u32 access,
    const struct whisky_nt_object_attributes_header *attributes)
{
    struct whisky_task_context *context;
    const struct whisky_nt_kernel_unicode_string *name;
    u32 status;

    if (!handle || !attributes || attributes->length != sizeof(*attributes))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    name = (const void *)(unsigned long)attributes->object_name;
    if (!name || name->length > name->maximum_length ||
        (name->length && !name->buffer))
        return WHISKY_NT_STATUS_OBJECT_NAME_INVALID;
    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    status = whisky_open_key(context ? context->process : NULL, attributes,
                            name->buffer, name->length, access, true, handle);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: ZwOpenKey status=%08x handle=%lx access=%08x\n",
                status, handle ? *handle : 0, access);
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwClose(unsigned long handle)
{
    struct whisky_task_context *context;
    u32 status;

    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    status = whisky_close_handle(context ? context->process : NULL,
                                 handle, true);
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

enum whisky_nt_key_information_class {
    WHISKY_NT_KEY_BASIC_INFORMATION,
    WHISKY_NT_KEY_NODE_INFORMATION,
    WHISKY_NT_KEY_FULL_INFORMATION,
    WHISKY_NT_KEY_NAME_INFORMATION,
    WHISKY_NT_KEY_CACHED_INFORMATION,
    WHISKY_NT_KEY_FLAGS_INFORMATION,
    WHISKY_NT_KEY_VIRTUALIZATION_INFORMATION,
};

struct whisky_nt_key_basic_information {
    u64 last_write_time;
    u32 title_index;
    u32 name_length;
};

struct whisky_nt_key_node_information {
    u64 last_write_time;
    u32 title_index;
    u32 class_offset;
    u32 class_length;
    u32 name_length;
};

struct whisky_nt_key_full_information {
    u64 last_write_time;
    u32 title_index;
    u32 class_offset;
    u32 class_length;
    u32 subkeys;
    u32 max_name_length;
    u32 max_class_length;
    u32 values;
    u32 max_value_name_length;
    u32 max_value_data_length;
};
static_assert(sizeof(struct whisky_nt_key_full_information) == 0x30);

struct whisky_nt_key_cached_information {
    u64 last_write_time;
    u32 title_index;
    u32 subkeys;
    u32 max_name_length;
    u32 max_class_length;
    u32 values;
    u32 max_value_name_length;
    u32 max_value_data_length;
    u32 name_length;
};

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwQueryKey(
    unsigned long handle, u32 information_class, void *information,
    u32 length, u32 *result_length)
{
    struct whisky_task_context *context;
    struct whisky_nt_object *key;
    struct whisky_nt_object *child;
    struct whisky_nt_object **ancestors = NULL;
    struct whisky_registry_value_table *table;
    struct whisky_registry_value *value;
    struct whisky_nt_key_full_information full = {};
    u16 *full_name = NULL;
    u32 full_name_length = 0;
    u32 name_length;
    u32 fixed_length;
    u32 required_length;
    u32 status;
    void *buffer = NULL;
    u32 output_name_offset = 0;
    u32 subkey_count = 0;
    size_t ancestor_count = 0;

    if (information_class > WHISKY_NT_KEY_VIRTUALIZATION_INFORMATION)
        return 0xc0000003U;
    if (length && !information)
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    key = whisky_reference_handle(context ? context->process : NULL,
                                  handle, WHISKY_NT_OBJECT_KEY,
                                  WHISKY_NT_KEY_QUERY_VALUE, true, &status);
    if (!key)
        goto out;

    mutex_lock(&whisky_nt_namespace_lock);
    name_length = key->name_length;
    for (child = key->children.next == &key->children ? NULL :
         list_first_entry(&key->children, struct whisky_nt_object,
                          namespace_node);
         child; child = child->namespace_node.next == &key->children ? NULL :
         list_entry(child->namespace_node.next, struct whisky_nt_object,
                    namespace_node)) {
        if (child->type == WHISKY_NT_OBJECT_KEY) {
            ++subkey_count;
            full.max_name_length = max_t(u32, full.max_name_length,
                                         child->name_length);
        }
    }
    if (information_class == WHISKY_NT_KEY_NAME_INFORMATION) {
        struct whisky_nt_object *ancestor;

        full_name_length = sizeof(u16);
        for (ancestor = key; ancestor && ancestor != whisky_nt_root;
             ancestor = ancestor->parent) {
            if (ancestor_count == 256) {
                status = WHISKY_NT_STATUS_INVALID_PARAMETER;
                mutex_unlock(&whisky_nt_namespace_lock);
                goto release_key;
            }
            ++ancestor_count;
            full_name_length += ancestor->name_length;
            if (ancestor->parent != whisky_nt_root)
                full_name_length += sizeof(u16);
        }
        full_name = kmalloc(full_name_length ?: sizeof(u16), GFP_KERNEL);
        ancestors = kmalloc_array(ancestor_count, sizeof(*ancestors),
                                  GFP_KERNEL);
        if (!full_name || !ancestors) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            mutex_unlock(&whisky_nt_namespace_lock);
            goto release_key;
        }
        {
            size_t index = 0;
            u32 offset = 0;

            full_name[offset / sizeof(u16)] = '\\';
            offset += sizeof(u16);
            for (ancestor = key; ancestor && ancestor != whisky_nt_root;
                 ancestor = ancestor->parent)
                ancestors[index++] = ancestor;
            while (index) {
                ancestor = ancestors[--index];
                memcpy((u8 *)full_name + offset, ancestor->name,
                       ancestor->name_length);
                offset += ancestor->name_length;
                if (index) {
                    full_name[offset / sizeof(u16)] = '\\';
                    offset += sizeof(u16);
                }
            }
            full_name_length = offset;
        }
    }
    mutex_unlock(&whisky_nt_namespace_lock);

    table = key->registry_values;
    mutex_lock(&table->lock);
    full.values = 0;
    list_for_each_entry(value, &table->values, node) {
        ++full.values;
        full.max_value_name_length = max(full.max_value_name_length,
                                         (u32)value->value_name_length);
        full.max_value_data_length = max(full.max_value_data_length,
                                         value->data_length);
    }
    full.last_write_time = table->last_write_time_100ns;
    mutex_unlock(&table->lock);
    full.subkeys = subkey_count;
    full.max_class_length = 0;

    switch (information_class) {
    case WHISKY_NT_KEY_BASIC_INFORMATION:
        fixed_length = sizeof(struct whisky_nt_key_basic_information);
        output_name_offset = fixed_length;
        required_length = fixed_length + name_length;
        break;
    case WHISKY_NT_KEY_NODE_INFORMATION:
        fixed_length = sizeof(struct whisky_nt_key_node_information);
        output_name_offset = fixed_length;
        required_length = fixed_length + name_length;
        break;
    case WHISKY_NT_KEY_FULL_INFORMATION:
        fixed_length = sizeof(full);
        required_length = fixed_length;
        break;
    case WHISKY_NT_KEY_NAME_INFORMATION:
        fixed_length = sizeof(u32);
        output_name_offset = fixed_length;
        required_length = fixed_length + full_name_length;
        break;
    case WHISKY_NT_KEY_CACHED_INFORMATION:
        fixed_length = sizeof(struct whisky_nt_key_cached_information);
        output_name_offset = fixed_length;
        required_length = fixed_length + name_length;
        break;
    case WHISKY_NT_KEY_FLAGS_INFORMATION:
    case WHISKY_NT_KEY_VIRTUALIZATION_INFORMATION:
        fixed_length = sizeof(u32);
        required_length = fixed_length;
        break;
    default:
        status = 0xc0000003U;
        goto release_key;
    }
    buffer = kzalloc(required_length ?: 1, GFP_KERNEL);
    if (!buffer) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto release_key;
    }
    switch (information_class) {
    case WHISKY_NT_KEY_BASIC_INFORMATION: {
        struct whisky_nt_key_basic_information *basic = buffer;

        basic->last_write_time = full.last_write_time;
        basic->name_length = name_length;
        if (name_length)
            memcpy((u8 *)buffer + output_name_offset, key->name, name_length);
        break;
    }
    case WHISKY_NT_KEY_NODE_INFORMATION: {
        struct whisky_nt_key_node_information *node = buffer;

        node->last_write_time = full.last_write_time;
        node->name_length = name_length;
        if (name_length)
            memcpy((u8 *)buffer + output_name_offset, key->name, name_length);
        break;
    }
    case WHISKY_NT_KEY_FULL_INFORMATION:
        memcpy(buffer, &full, sizeof(full));
        break;
    case WHISKY_NT_KEY_NAME_INFORMATION:
        *(u32 *)buffer = full_name_length;
        if (full_name_length)
            memcpy((u8 *)buffer + output_name_offset, full_name,
                   full_name_length);
        break;
    case WHISKY_NT_KEY_CACHED_INFORMATION: {
        struct whisky_nt_key_cached_information *cached = buffer;

        cached->last_write_time = full.last_write_time;
        cached->subkeys = full.subkeys;
        cached->max_name_length = full.max_name_length;
        cached->max_class_length = full.max_class_length;
        cached->values = full.values;
        cached->max_value_name_length = full.max_value_name_length;
        cached->max_value_data_length = full.max_value_data_length;
        cached->name_length = name_length;
        if (name_length)
            memcpy((u8 *)buffer + output_name_offset, key->name, name_length);
        break;
    }
    case WHISKY_NT_KEY_FLAGS_INFORMATION:
    case WHISKY_NT_KEY_VIRTUALIZATION_INFORMATION:
        *(u32 *)buffer = 0;
        break;
    }
    if (result_length && whisky_copy_to_kernel_nofault(
            result_length, &required_length, sizeof(required_length))) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto release_key;
    }
    if (length < fixed_length) {
        status = WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
        goto release_key;
    }
    if (whisky_copy_to_kernel_nofault(information, buffer,
                                      min(length, required_length))) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto release_key;
    }
    status = length < required_length ? WHISKY_NT_STATUS_BUFFER_OVERFLOW :
                                        WHISKY_NT_STATUS_SUCCESS;
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: ZwQueryKey class=%u status=%08x length=%u required=%u subkeys=%u values=%u\n",
                information_class, status, length, required_length,
                full.subkeys, full.values);
release_key:
    kfree(buffer);
    kfree(full_name);
    kfree(ancestors);
    whisky_object_put(key);
out:
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

enum whisky_nt_key_value_information_class {
    WHISKY_NT_KEY_VALUE_BASIC_INFORMATION,
    WHISKY_NT_KEY_VALUE_FULL_INFORMATION,
    WHISKY_NT_KEY_VALUE_PARTIAL_INFORMATION,
    WHISKY_NT_KEY_VALUE_FULL_INFORMATION_ALIGN64,
    WHISKY_NT_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64,
};

static bool whisky_nt_copy_output(void *destination, const void *source,
                                  size_t length, bool kernel_mode)
{
    return kernel_mode ?
        !whisky_copy_to_kernel_nofault(destination, source, length) :
        !copy_to_user((void __user *)destination, source, length);
}

static u32 whisky_registry_query_value_key(
    struct whisky_nt_process *process, unsigned long handle,
    const void *name_pointer, u32 information_class, void *buffer,
    u32 length, u32 *result_length, bool kernel_mode)
{
    struct whisky_nt_kernel_unicode_string name;
    struct whisky_nt_object *key;
    struct whisky_registry_value_table *values;
    struct whisky_registry_value *value;
    u32 header[5] = {};
    u32 header_size, required, data_offset = 0;
    u32 name_length = 0, data_length = 0;
    u32 name_copy = 0, data_copy = 0;
    void *snapshot = NULL;
    void *name_buffer = NULL;
    u32 status;

    if (information_class > WHISKY_NT_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    key = whisky_reference_handle(process, handle, WHISKY_NT_OBJECT_KEY,
                                  WHISKY_NT_KEY_QUERY_VALUE, kernel_mode,
                                  &status);
    if (!key)
        return status;
    status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (kernel_mode) {
        if (copy_from_kernel_nofault(&name, name_pointer, sizeof(name)))
            goto out;
    } else {
        u32 previous_length;

        if (copy_from_user(&name, (const void __user *)name_pointer,
                           sizeof(name)))
            goto out;
        if ((name.length && ((unsigned long)name.buffer & 1)) ||
            (length && ((unsigned long)buffer & 3))) {
            status = WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT;
            goto out;
        }
        if ((length && !access_ok((void __user *)buffer, length)) ||
            get_user(previous_length, (u32 __user *)result_length) ||
            put_user(previous_length, (u32 __user *)result_length))
            goto out;
    }
    if (name.length & 1) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    if (name.length) {
        if (kernel_mode) {
            name_buffer = kmalloc(name.length, GFP_KERNEL);
            if (!name_buffer) {
                status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                goto out;
            }
            if (copy_from_kernel_nofault(name_buffer, name.buffer, name.length))
                goto out;
        } else {
            name_buffer = memdup_user((const void __user *)name.buffer,
                                     name.length);
            if (IS_ERR(name_buffer)) {
                if (PTR_ERR(name_buffer) == -ENOMEM)
                    status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                name_buffer = NULL;
                goto out;
            }
        }
        while (name.length && !((u16 *)name_buffer)[name.length / 2 - 1])
            name.length -= sizeof(u16);
    }
    values = key->registry_values;
    mutex_lock(&values->lock);
    value = whisky_registry_find_value_locked(values, name_buffer, name.length);
    if (!value) {
        status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
        goto unlock;
    }
    switch (information_class) {
    case WHISKY_NT_KEY_VALUE_BASIC_INFORMATION:
        header_size = 12;
        name_length = value->value_name_length;
        header[1] = value->type;
        header[2] = name_length;
        break;
    case WHISKY_NT_KEY_VALUE_FULL_INFORMATION:
    case WHISKY_NT_KEY_VALUE_FULL_INFORMATION_ALIGN64:
        header_size = 20;
        name_length = value->value_name_length;
        data_length = value->data_length;
        if (data_length)
            data_offset = ALIGN(header_size + name_length, 8);
        header[1] = value->type;
        header[2] = data_length ? data_offset : U32_MAX;
        header[3] = data_length;
        header[4] = name_length;
        break;
    case WHISKY_NT_KEY_VALUE_PARTIAL_INFORMATION:
        header_size = 12;
        data_offset = header_size;
        data_length = value->data_length;
        header[1] = value->type;
        header[2] = data_length;
        break;
    default:
        header_size = 8;
        data_offset = header_size;
        data_length = value->data_length;
        header[0] = value->type;
        header[1] = data_length;
        break;
    }
    required = data_length ? data_offset + data_length :
                             header_size + name_length;
    if (length < header_size) {
        status = WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
        goto unlock;
    }
    name_copy = min(name_length, length - header_size);
    if (length > data_offset)
        data_copy = min(data_length, length - data_offset);
    if (name_copy || data_copy) {
        snapshot = kvmalloc((size_t)name_copy + data_copy, GFP_KERNEL);
        if (!snapshot) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            goto unlock;
        }
        if (name_copy)
            memcpy(snapshot, value->value_name, name_copy);
        if (data_copy)
            memcpy((u8 *)snapshot + name_copy, value->data, data_copy);
    }
    status = (length < required) ? WHISKY_NT_STATUS_BUFFER_OVERFLOW :
                                   WHISKY_NT_STATUS_SUCCESS;
unlock:
    mutex_unlock(&values->lock);
    if (status == WHISKY_NT_STATUS_SUCCESS ||
        status == WHISKY_NT_STATUS_BUFFER_OVERFLOW ||
        status == WHISKY_NT_STATUS_BUFFER_TOO_SMALL) {
        if ((length >= header_size &&
             !whisky_nt_copy_output(buffer, header, header_size,
                                           kernel_mode)) ||
            (name_copy && !whisky_nt_copy_output(
                (u8 *)buffer + header_size, snapshot, name_copy, kernel_mode)) ||
            (data_copy && !whisky_nt_copy_output(
                (u8 *)buffer + data_offset, (u8 *)snapshot + name_copy,
                data_copy, kernel_mode)) ||
            !whisky_nt_copy_output(result_length, &required,
                                         sizeof(required), kernel_mode))
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
out:
    kvfree(snapshot);
    kfree(name_buffer);
    whisky_object_put(key);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwQueryValueKey(
    unsigned long handle, const struct whisky_nt_kernel_unicode_string *name,
    u32 information_class, void *buffer, u32 length, u32 *result_length)
{
    struct whisky_task_context *context;
    u32 status;

    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    status = whisky_registry_query_value_key(
        context ? context->process : NULL, handle, name, information_class,
        buffer, length, result_length, true);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: ZwQueryValueKey class=%u status=%08x length=%u\n",
                information_class, status, length);
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwEnumerateValueKey(
    unsigned long handle, u32 index, u32 information_class,
    void *information, u32 length, u32 *result_length)
{
    struct whisky_task_context *context;
    struct whisky_nt_object *key;
    struct whisky_registry_value *value;
    struct whisky_registry_value_table *table;
    struct whisky_nt_kernel_unicode_string value_name = {};
    u16 *name = NULL;
    u32 value_index = 0;
    u32 status;

    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    key = whisky_reference_handle(context ? context->process : NULL,
                                  handle, WHISKY_NT_OBJECT_KEY,
                                  WHISKY_NT_KEY_QUERY_VALUE, true, &status);
    if (!key)
        goto out;

    table = key->registry_values;
    mutex_lock(&table->lock);
    list_for_each_entry(value, &table->values, node) {
        if (value_index++ == index) {
            name = kmalloc(value->value_name_length + sizeof(u16),
                           GFP_KERNEL);
            if (name) {
                if (value->value_name_length)
                    memcpy(name, value->value_name,
                           value->value_name_length);
                name[value->value_name_length / sizeof(u16)] = 0;
                value_name.length = value->value_name_length;
                value_name.maximum_length =
                    value->value_name_length + sizeof(u16);
                value_name.buffer = name;
            }
            break;
        }
    }
    mutex_unlock(&table->lock);
    if (!value_index || value_index <= index) {
        status = WHISKY_NT_STATUS_NO_MORE_ENTRIES;
        goto release_key;
    }
    if (!name) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto release_key;
    }
    status = whisky_registry_query_value_key(
        context ? context->process : NULL, handle, &value_name,
        information_class, information, length, result_length, true);
    if (READ_ONCE(whisky_pool_diagnostics))
        pr_info("whisky_ntmm: ZwEnumerateValueKey index=%u class=%u status=%08x length=%u\n",
                index, information_class, status, length);
release_key:
    kfree(name);
    whisky_object_put(key);
out:
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

static u32 whisky_registry_set_value_key_user(
    struct whisky_nt_process *process, unsigned long handle,
    const void *name_pointer, u32 type, const void *data_pointer,
    u32 data_length, bool kernel_mode);
static u32 whisky_registry_delete_value_key_user(
    struct whisky_nt_process *process, unsigned long handle,
    const void *name_pointer, bool kernel_mode);

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwSetValueKey(
    unsigned long handle, const struct whisky_nt_kernel_unicode_string *name,
    u32 title_index, u32 type, const void *data, u32 data_length)
{
    struct whisky_task_context *context;
    u32 status;

    (void)title_index;
    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    status = whisky_registry_set_value_key_user(
        context ? context->process : NULL, handle, name, type, data,
        data_length, true);
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwDeleteValueKey(
    unsigned long handle, const struct whisky_nt_kernel_unicode_string *name)
{
    struct whisky_task_context *context;
    u32 status;

    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    status = whisky_registry_delete_value_key_user(
        context ? context->process : NULL, handle, name, true);
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

static int whisky_registry_copy_native_value_name(
    const struct whisky_nt_unicode_string *source, u16 **name,
    u16 *name_length, bool kernel_mode)
{
    struct whisky_nt_unicode_string captured;
    u16 *copy;

    if (kernel_mode ?
        copy_from_kernel_nofault(&captured, source, sizeof(captured)) :
        copy_from_user(&captured, (const void __user *)source,
                       sizeof(captured)))
        return -EFAULT;
    if (captured.length && (captured.buffer & 1))
        return -EILSEQ;
    if ((captured.length & 1) || captured.length > 0x7ffe ||
        captured.length > captured.maximum_length)
        return -EINVAL;
    copy = kmalloc(captured.length + sizeof(u16), GFP_KERNEL);
    if (!copy)
        return -ENOMEM;
    if (captured.length && (kernel_mode ?
        copy_from_kernel_nofault(copy,
            (const void *)(unsigned long)captured.buffer, captured.length) :
        copy_from_user(copy,
            (const void __user *)(unsigned long)captured.buffer,
            captured.length))) {
        kfree(copy);
        return -EFAULT;
    }
    copy[captured.length / sizeof(u16)] = 0;
    *name = copy;
    *name_length = captured.length;
    return 0;
}

static u32 whisky_registry_set_value_key_user(
    struct whisky_nt_process *process, unsigned long handle,
    const void *name_pointer, u32 type, const void *data_pointer,
    u32 data_length, bool kernel_mode)
{
    struct whisky_nt_object *key;
    struct whisky_registry_value *value;
    struct whisky_nt_kernel_unicode_string callback_name;
    struct whisky_registry_set_value_information notification;
    void *captured_data;
    u32 captured_data_length;
    u16 *name = NULL;
    u16 name_length = 0;
    void *data = NULL;
    u32 status;
    int result;

    key = whisky_reference_handle(process, handle, WHISKY_NT_OBJECT_KEY,
                                  WHISKY_NT_KEY_SET_VALUE, kernel_mode,
                                  &status);
    if (!key)
        return status;
    result = whisky_registry_copy_native_value_name(name_pointer, &name,
                                                     &name_length, kernel_mode);
    if (result) {
        status = result == -EILSEQ ? WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT :
                 result == -EFAULT ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
                 result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                     WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    if (name_length && !name[name_length / sizeof(u16) - 1])
        name_length -= sizeof(u16);
    if (data_length > 0x7ffff000U) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    if (data_length) {
        data = kvmalloc(data_length, GFP_KERNEL);
        if (!data) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        if (kernel_mode ? copy_from_kernel_nofault(data, data_pointer,
                                                    data_length) :
                          copy_from_user(data, data_pointer, data_length)) {
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            goto out;
        }
    }
    captured_data = data;
    captured_data_length = data_length;
    callback_name.length = name_length;
    callback_name.maximum_length = name_length + sizeof(u16);
    callback_name.padding = 0;
    callback_name.buffer = name;
    notification = (struct whisky_registry_set_value_information) {
        .object = key->native_body ? key->native_body : key,
        .value_name = &callback_name,
        .title_index = 0,
        .type = type,
        .data = data,
        .data_size = data_length,
    };
    status = whisky_registry_notify_callbacks(1, &notification);
    if (status != WHISKY_NT_STATUS_SUCCESS)
        goto out;
    if (notification.data_size > 0x7ffff000U ||
        (notification.data_size && !notification.data)) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    if (notification.data != captured_data ||
        notification.data_size != captured_data_length) {
        void *replacement = NULL;

        if (notification.data_size) {
            replacement = kvmalloc(notification.data_size, GFP_KERNEL);
            if (!replacement) {
                status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                goto out;
            }
            if (copy_from_kernel_nofault(replacement, notification.data,
                                         notification.data_size)) {
                kvfree(replacement);
                status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
                goto out;
            }
        }
        kvfree(captured_data);
        data = replacement;
    }
    type = notification.type;
    data_length = notification.data_size;
    value = whisky_registry_new_value(name, name_length, type);
    if (!value) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    value->data = data;
    value->data_length = data_length;
    data = NULL;
    whisky_registry_replace_values(key, &value, 1);
    status = WHISKY_NT_STATUS_SUCCESS;
    {
        struct whisky_registry_post_operation_information post = {
            .object = notification.object,
            .status = status,
            .pre_information = &notification,
            .return_status = status,
        };

        whisky_registry_notify_callbacks(16, &post);
    }
out:
    kvfree(data);
    kfree(name);
    whisky_object_put(key);
    return status;
}

static u32 whisky_registry_delete_value_key_user(
    struct whisky_nt_process *process, unsigned long handle,
    const void *name_pointer, bool kernel_mode)
{
    struct whisky_nt_object *key;
    struct whisky_nt_kernel_unicode_string callback_name;
    struct whisky_registry_delete_value_information notification;
    u16 *name = NULL;
    u16 name_length = 0;
    u32 status;
    int result;

    key = whisky_reference_handle(process, handle, WHISKY_NT_OBJECT_KEY,
                                  WHISKY_NT_KEY_SET_VALUE, kernel_mode,
                                  &status);
    if (!key)
        return status;
    result = whisky_registry_copy_native_value_name(name_pointer, &name,
                                                     &name_length, kernel_mode);
    if (result) {
        status = result == -EILSEQ ? WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT :
                 result == -EFAULT ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
                 result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                     WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    if (name_length && !name[name_length / sizeof(u16) - 1])
        name_length -= sizeof(u16);
    callback_name.length = name_length;
    callback_name.maximum_length = name_length + sizeof(u16);
    callback_name.padding = 0;
    callback_name.buffer = name;
    notification = (struct whisky_registry_delete_value_information) {
        .object = key->native_body ? key->native_body : key,
        .value_name = &callback_name,
    };
    status = whisky_registry_notify_callbacks(2, &notification);
    if (status != WHISKY_NT_STATUS_SUCCESS)
        goto out;
    status = whisky_registry_delete_value(key->registry_values, name,
                                          name_length) ?
        WHISKY_NT_STATUS_SUCCESS : WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
    if (status == WHISKY_NT_STATUS_SUCCESS) {
        struct whisky_registry_post_operation_information post = {
            .object = notification.object,
            .status = status,
            .pre_information = &notification,
            .return_status = status,
        };

        whisky_registry_notify_callbacks(17, &post);
    }
out:
    kfree(name);
    whisky_object_put(key);
    return status;
}

static u32 whisky_registry_enumerate_value_key(
    struct whisky_nt_process *process, unsigned long handle, u32 index,
    u32 information_class, void *buffer, u32 length, u32 *result_length,
    bool kernel_mode)
{
    struct whisky_nt_object *key;
    struct whisky_registry_value_table *values;
    struct whisky_registry_value *value = NULL;
    struct list_head *entry;
    u32 header[5] = {};
    u32 header_size, required, data_offset = 0;
    u32 name_length = 0, data_length = 0;
    u32 name_copy = 0, data_copy = 0;
    void *snapshot = NULL;
    u32 status;

    if (information_class > WHISKY_NT_KEY_VALUE_PARTIAL_INFORMATION)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    key = whisky_reference_handle(process, handle, WHISKY_NT_OBJECT_KEY,
                                  WHISKY_NT_KEY_QUERY_VALUE, kernel_mode,
                                  &status);
    if (!key)
        return status;
    status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (!kernel_mode) {
        u32 previous_length;

        if ((length && ((unsigned long)buffer & 3)) ||
            (length && !access_ok((void __user *)buffer, length)) ||
            get_user(previous_length, (u32 __user *)result_length) ||
            put_user(previous_length, (u32 __user *)result_length)) {
            if ((length && ((unsigned long)buffer & 3)))
                status = WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT;
            goto out;
        }
    }
    values = key->registry_values;
    mutex_lock(&values->lock);
    list_for_each(entry, &values->values) {
        if (!index--) {
            value = list_entry(entry, struct whisky_registry_value, node);
            break;
        }
    }
    if (!value) {
        status = WHISKY_NT_STATUS_NO_MORE_ENTRIES;
        goto unlock;
    }
    switch (information_class) {
    case WHISKY_NT_KEY_VALUE_BASIC_INFORMATION:
        header_size = 12;
        name_length = value->value_name_length;
        header[1] = value->type;
        header[2] = name_length;
        break;
    case WHISKY_NT_KEY_VALUE_FULL_INFORMATION:
    case WHISKY_NT_KEY_VALUE_FULL_INFORMATION_ALIGN64:
        header_size = 20;
        name_length = value->value_name_length;
        data_length = value->data_length;
        if (data_length)
            data_offset = ALIGN(header_size + name_length, 8);
        header[1] = value->type;
        header[2] = data_length ? data_offset : U32_MAX;
        header[3] = data_length;
        header[4] = name_length;
        break;
    case WHISKY_NT_KEY_VALUE_PARTIAL_INFORMATION:
        header_size = 12;
        data_offset = header_size;
        data_length = value->data_length;
        header[1] = value->type;
        header[2] = data_length;
        break;
    default:
        header_size = 8;
        data_offset = header_size;
        data_length = value->data_length;
        header[0] = value->type;
        header[1] = data_length;
        break;
    }
    required = data_length ? data_offset + data_length :
                             header_size + name_length;
    if (length < header_size) {
        status = WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
        goto unlock;
    }
    name_copy = min(name_length, length - header_size);
    if (length > data_offset)
        data_copy = min(data_length, length - data_offset);
    if (name_copy || data_copy) {
        snapshot = kvmalloc((size_t)name_copy + data_copy, GFP_KERNEL);
        if (!snapshot) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            goto unlock;
        }
        if (name_copy)
            memcpy(snapshot, value->value_name, name_copy);
        if (data_copy)
            memcpy((u8 *)snapshot + name_copy, value->data, data_copy);
    }
    status = length < required ? WHISKY_NT_STATUS_BUFFER_OVERFLOW :
                                 WHISKY_NT_STATUS_SUCCESS;
unlock:
    mutex_unlock(&values->lock);
    if (status == WHISKY_NT_STATUS_SUCCESS ||
        status == WHISKY_NT_STATUS_BUFFER_OVERFLOW ||
        status == WHISKY_NT_STATUS_BUFFER_TOO_SMALL) {
        if ((length >= header_size &&
             !whisky_nt_copy_output(buffer, header, header_size,
                                    kernel_mode)) ||
            (name_copy && !whisky_nt_copy_output(
                (u8 *)buffer + header_size, snapshot, name_copy, kernel_mode)) ||
            (data_copy && !whisky_nt_copy_output(
                (u8 *)buffer + data_offset, (u8 *)snapshot + name_copy,
                data_copy, kernel_mode)) ||
            !whisky_nt_copy_output(result_length, &required,
                                   sizeof(required), kernel_mode))
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
out:
    kvfree(snapshot);
    whisky_object_put(key);
    return status;
}

static u32 whisky_nt_open_process_token(
    struct whisky_nt_process *process, unsigned long process_handle,
    u32 access, u32 attributes, void *output, bool kernel_mode)
{
    unsigned long handle, status;
    struct whisky_nt_handle_table *table;
    bool kernel_handle;

    if (!process || process_handle != (unsigned long)-1)
        return WHISKY_NT_STATUS_INVALID_HANDLE;
    attributes &= kernel_mode ? 0x11ff2U : 0x1df2U;
    kernel_handle = attributes & WHISKY_NT_OBJ_KERNEL_HANDLE;
    table = kernel_handle ? &whisky_kernel_handles : &process->handles;
    handle = whisky_open_object_handle(
        table, process->primary_token->object, access, false,
        !kernel_mode || (attributes & WHISKY_NT_OBJ_FORCE_ACCESS_CHECK),
        attributes, &status);
    if (!handle)
        return status;
    if (kernel_handle)
        handle |= WHISKY_NT_HANDLE_KERNEL_MASK;
    if (!whisky_nt_copy_output(output, &handle, sizeof(handle), kernel_mode)) {
        whisky_close_handle(process, handle, kernel_mode);
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwOpenProcessTokenEx(
    unsigned long process, u32 access, u32 attributes, unsigned long *handle)
{
    struct whisky_task_context *context;
    u32 status;

    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    status = whisky_nt_open_process_token(
        context ? context->process : NULL, process, access, attributes,
        handle, true);
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwOpenProcessToken(
    unsigned long process, u32 access, unsigned long *handle)
{
    return whisky_nt_ZwOpenProcessTokenEx(process, access, 0, handle);
}

static u32 whisky_nt_capture_token_privileges(
    const void *input, bool kernel_mode,
    struct whisky_nt_luid_and_attributes **entries, u32 *count)
{
    size_t bytes;
    const struct whisky_nt_token_privileges *state = input;

    if (!input)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (!kernel_mode && ((unsigned long)input & 3))
        return WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT;
    if (kernel_mode ? copy_from_kernel_nofault(count, input, sizeof(*count)) :
        copy_from_user(count, (const void __user *)input, sizeof(*count)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (*count > (U32_MAX - sizeof(*state)) / sizeof(**entries))
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (!*count)
        return WHISKY_NT_STATUS_SUCCESS;
    bytes = array_size(*count, sizeof(**entries));
    if (!kernel_mode && !access_ok((const void __user *)state->entries, bytes))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    *entries = kvmalloc(bytes, GFP_KERNEL);
    if (!*entries)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    if (kernel_mode ? copy_from_kernel_nofault(*entries, state->entries, bytes) :
        copy_from_user(*entries, (const void __user *)state->entries, bytes))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    return WHISKY_NT_STATUS_SUCCESS;
}

static unsigned int whisky_nt_apply_token_privileges(
    const struct whisky_nt_luid_and_attributes *requested, u32 count,
    u64 *present, u64 *enabled, u64 *defaults,
    struct whisky_nt_token_privileges *previous, u32 *status)
{
    unsigned int changed = 0;

    for (u32 i = 0; i < count; ++i) {
        const struct whisky_nt_luid_and_attributes *entry = &requested[i];
        u64 bit = entry->low_part < 64 && !entry->high_part ?
                  BIT_ULL(entry->low_part) : 0;
        bool enable = entry->attributes & WHISKY_NT_PRIVILEGE_ENABLED;

        if (!(*present & bit)) {
            *status = WHISKY_NT_STATUS_NOT_ALL_ASSIGNED;
            continue;
        }
        if (entry->attributes & WHISKY_NT_PRIVILEGE_REMOVED) {
            *present &= ~bit;
            *enabled &= ~bit;
            *defaults &= ~bit;
            continue;
        }
        if (enable == !!(*enabled & bit))
            continue;
        if (previous)
            previous->entries[changed] =
                (struct whisky_nt_luid_and_attributes){
                    .low_part = entry->low_part,
                    .attributes =
                        ((*enabled & bit) ? WHISKY_NT_PRIVILEGE_ENABLED : 0) |
                        ((*defaults & bit) ?
                         WHISKY_NT_PRIVILEGE_ENABLED_BY_DEFAULT : 0),
                };
        ++changed;
        if (enable)
            *enabled |= bit;
        else
            *enabled &= ~bit;
    }
    return changed;
}

static u32 whisky_nt_adjust_privileges_token(
    struct whisky_nt_process *process, unsigned long handle,
    u8 disable_all, const void *new_state, u32 length, void *previous_state,
    u32 *return_length, bool kernel_mode)
{
    struct whisky_nt_luid_and_attributes *requested = NULL;
    struct whisky_nt_token_privileges *previous = NULL;
    struct whisky_nt_object *object;
    struct whisky_nt_token *token;
    u32 needed_access = WHISKY_NT_TOKEN_ADJUST_PRIVILEGES;
    u32 request_count = 0, output_count = 0, required = 0;
    u64 present, enabled, defaults;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    if (!disable_all) {
        status = whisky_nt_capture_token_privileges(new_state, kernel_mode,
                                                    &requested, &request_count);
        if (status)
            goto out;
    }
    if (previous_state) {
        u32 previous_length;

        needed_access |= WHISKY_NT_TOKEN_QUERY;
        if (!kernel_mode) {
            if (length && ((unsigned long)previous_state & 3)) {
                status = WHISKY_NT_STATUS_DATATYPE_MISALIGNMENT;
                goto out;
            }
            if (!access_ok((void __user *)previous_state, length) ||
                get_user(previous_length, (u32 __user *)return_length) ||
                put_user(previous_length, (u32 __user *)return_length)) {
                status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
                goto out;
            }
        }
    }
    object = whisky_reference_handle(process, handle, WHISKY_NT_OBJECT_TOKEN,
                                     needed_access, kernel_mode, &status);
    if (!object)
        goto out;
    token = object->native_body;
    down_write(&token->security_lock);
    present = token->present_privileges;
    enabled = token->enabled_privileges;
    defaults = token->default_privileges;
    if (previous_state) {
        if (disable_all) {
            output_count = hweight64(enabled);
        } else {
            u64 staged_present = present;
            u64 staged_enabled = enabled;
            u64 staged_defaults = defaults;

            output_count = whisky_nt_apply_token_privileges(
                requested, request_count, &staged_present, &staged_enabled,
                &staged_defaults, NULL, &status);
        }
        required = struct_size(previous, entries, max(output_count, 1U));
        if (!whisky_nt_copy_output(return_length, &required,
                                     sizeof(required), kernel_mode)) {
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            goto unlock;
        }
        if (length < required) {
            status = WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
            goto unlock;
        }
        previous = kvzalloc(required, GFP_KERNEL);
        if (!previous) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            goto unlock;
        }
    }
    if (disable_all) {
        if (previous) {
            for (u32 luid = 0; luid < 64; ++luid) {
                u64 bit = BIT_ULL(luid);

                if (enabled & bit)
                    previous->entries[previous->count++] =
                        (struct whisky_nt_luid_and_attributes){
                            .low_part = luid,
                            .attributes = WHISKY_NT_PRIVILEGE_ENABLED |
                                ((defaults & bit) ?
                                 WHISKY_NT_PRIVILEGE_ENABLED_BY_DEFAULT : 0),
                        };
            }
        }
        enabled = 0;
    } else {
        output_count = whisky_nt_apply_token_privileges(
            requested, request_count, &present, &enabled, &defaults,
            previous, &status);
        if (previous)
            previous->count = output_count;
    }
    if (previous && !whisky_nt_copy_output(
            previous_state, previous,
            struct_size(previous, entries, max(previous->count, 1U)),
            kernel_mode)) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto unlock;
    }
    token->present_privileges = present;
    token->enabled_privileges = enabled;
    token->default_privileges = defaults;
unlock:
    up_write(&token->security_lock);
    whisky_object_put(object);
out:
    kvfree(previous);
    kvfree(requested);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ZwAdjustPrivilegesToken(
    unsigned long handle, u8 disable_all, const void *new_state,
    u32 length, void *previous_state, u32 *required)
{
    struct whisky_task_context *context;
    u32 status;

    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    status = whisky_nt_adjust_privileges_token(
        context ? context->process : NULL, handle, disable_all, new_state,
        length, previous_state, required, true);
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

static DEFINE_HASHTABLE(whisky_task_contexts, WHISKY_NTMM_TASK_HASH_BITS);
static atomic64_t whisky_registration_count = ATOMIC64_INIT(0);
static atomic64_t whisky_dispatch_count = ATOMIC64_INIT(0);
static unsigned long whisky_sud_target;
static struct ftrace_ops whisky_sud_ops;

static struct page *whisky_shared_pages[WHISKY_NTMM_SHARED_PAGE_COUNT];
static struct page *whisky_gateway_page;
static DEFINE_MUTEX(whisky_mapping_mutex);
static atomic_t whisky_mapping_count = ATOMIC_INIT(0);
static atomic_t whisky_upper_mapping_count = ATOMIC_INIT(0);
static atomic_t whisky_callback_count = ATOMIC_INIT(0);
static atomic_t whisky_release_work_count = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(whisky_release_work_wait);

static struct whisky_task_context *whisky_find_task_context_rcu(
    struct task_struct *task)
{
    struct whisky_task_context *context;

    hash_for_each_possible_rcu(whisky_task_contexts, context, node,
                               (unsigned long)task) {
        if (context->task == task && READ_ONCE(context->linked))
            return context;
    }
    return NULL;
}

static struct whisky_task_context *whisky_find_task_context_get(
    struct task_struct *task)
{
    struct whisky_task_context *context;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(task);
    if (context && !refcount_inc_not_zero(&context->refs))
        context = NULL;
    rcu_read_unlock();
    return context;
}

static struct whisky_task_context *whisky_find_nt_thread_context_rcu(
    const void *thread)
{
    struct whisky_task_context *context;
    unsigned int bucket;

    hash_for_each_rcu(whisky_task_contexts, bucket, context, node)
        if (context == thread && READ_ONCE(context->linked))
            return context;
    return NULL;
}

static bool whisky_nt_apc_is_inserted(void *apc)
{
    return READ_ONCE(*(u8 *)((u8 *)apc + 0x52)) != 0;
}

static void whisky_nt_apc_release_entry(struct whisky_nt_apc_entry *entry)
{
    whisky_image_release_callback(entry->normal_image);
    whisky_image_release_callback(entry->rundown_image);
    whisky_image_release_callback(entry->kernel_image);
    kfree(entry);
}

static void whisky_nt_apc_unlink(struct whisky_nt_apc_entry *entry)
{
    u8 *apc = entry->apc;

    list_del(&entry->node);
    list_del_init((struct list_head *)(apc + 0x10));
    WRITE_ONCE(apc[0x52], 0);
}

static void whisky_nt_apc_link_locked(struct whisky_task_context *context,
                                      struct whisky_nt_apc_entry *entry)
{
    struct list_head *before = &context->apc_entries;
    struct list_head *public_before = &context->apc_queue;
    u8 *body = entry->apc;

    lockdep_assert_held(&context->apc_lock);
    if (!READ_ONCE(*(void **)(body + 0x30))) {
        struct whisky_nt_apc_entry *candidate;

        list_for_each_entry(candidate, &context->apc_entries, node) {
            const u8 *queued = candidate->apc;

            if (!queued[0x51] && *(void * const *)(queued + 0x30)) {
                before = &candidate->node;
                public_before = (struct list_head *)((u8 *)candidate->apc + 0x10);
                break;
            }
        }
    }
    list_add_tail(&entry->node, before);
    list_add_tail((struct list_head *)(body + 0x10), public_before);
    WRITE_ONCE(body[0x52], 1);
}

static bool whisky_irp_queue_completion_locked(
    struct whisky_nt_irp_meta *meta, struct whisky_task_context *requestor,
    u8 priority_boost)
{
    struct whisky_nt_apc_entry *entry = &meta->completion_apc;
    struct task_struct *task;
    unsigned long flags;

    lockdep_assert_held(&whisky_nt_irp_lock);
    spin_lock_irqsave(&requestor->apc_lock, flags);
    if (!READ_ONCE(requestor->linked) ||
        (requestor->apc_rundown && list_empty(&meta->requestor_node))) {
        spin_unlock_irqrestore(&requestor->apc_lock, flags);
        return false;
    }
    entry->apc = (u8 *)meta->irp + 0x78;
    entry->completion_irp = meta;
    meta->completion_increment = priority_boost;
    whisky_nt_KeInitializeApc(entry->apc, requestor,
                              READ_ONCE(*((u8 *)meta->irp + 0x46)),
                              NULL, NULL, NULL, 0, NULL);
    atomic_inc(&requestor->io_completion_apcs);
    whisky_nt_apc_link_locked(requestor, entry);
    task = requestor->task;
    get_task_struct(task);
    spin_unlock_irqrestore(&requestor->apc_lock, flags);
    wake_up(&requestor->io_rundown_wait);
    wake_up_process(task);
    put_task_struct(task);
    return true;
}

static bool whisky_nt_deliver_apc(struct whisky_task_context *context, u8 mode)
{
    struct whisky_nt_apc_entry *entry, *claimed = NULL;
    void *apc = NULL;
    unsigned long flags;
    void *kernel_routine;
    void *normal_routine;
    void *original_normal_routine;
    void *normal_context;
    void *system_argument1;
    void *system_argument2;
    u8 previous_irql;
    struct whisky_nt_image *new_normal_image = NULL;

    if (!context || mode != 0 || context->task != current ||
        READ_ONCE(context->nt_irql) ||
        READ_ONCE(context->special_apc_disable))
        return false;
    spin_lock_irqsave(&context->apc_lock, flags);
    list_for_each_entry(entry, &context->apc_entries, node) {
        u8 *candidate = entry->apc;

        if (READ_ONCE(candidate[0x51]) != mode)
            continue;
        if (READ_ONCE(*(void **)(candidate + 0x30)) &&
            (READ_ONCE(context->kernel_apc_disable) ||
             context->normal_apc_in_progress))
            continue;
        apc = candidate;
        kernel_routine = *(void **)(candidate + 0x20);
        original_normal_routine = normal_routine = *(void **)(candidate + 0x30);
        normal_context = *(void **)(candidate + 0x38);
        system_argument1 = *(void **)(candidate + 0x40);
        system_argument2 = *(void **)(candidate + 0x48);
        whisky_nt_apc_unlink(entry);
        claimed = entry;
        break;
    }
    spin_unlock_irqrestore(&context->apc_lock, flags);
    if (!apc)
        return false;
    __set_current_state(TASK_RUNNING);
    whisky_nt_xstate_suspend();
    if (claimed->completion_irp) {
        struct whisky_nt_irp_meta *meta = claimed->completion_irp;
        bool publish_result;

        atomic_dec(&context->io_completion_apcs);
        spin_lock_irqsave(&whisky_nt_irp_lock, flags);
        publish_result = !meta->requestor_disassociated;
        meta->finalizing = true;
        spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
        WRITE_ONCE(context->nt_irql, 1);
        if (READ_ONCE(*(u32 *)((u8 *)meta->irp + WHISKY_NT_IRP_FLAGS_OFFSET)) &
            WHISKY_NT_IRP_PAGING_IO) {
            whisky_irp_finalize_page_write(meta->irp, meta, publish_result);
            whisky_irp_meta_put(meta);
        } else {
            whisky_irp_finalize(meta->irp, meta, meta->completion_increment,
                                 false, publish_result);
        }
        WRITE_ONCE(context->nt_irql, 0);
        whisky_nt_xstate_resume();
        return true;
    }
    previous_irql = READ_ONCE(context->nt_irql);
    if (previous_irql > 1)
        whisky_nt_bugcheck(0xA, previous_irql);
    WRITE_ONCE(context->nt_irql, 1);
    if (kernel_routine) {
        unsigned int depth = whisky_nt_callback_enter();

        whisky_call_nt_apc_kernel(kernel_routine, apc, &normal_routine,
                                   &normal_context, &system_argument1,
                                   &system_argument2);
        whisky_nt_callback_leave(depth);
    }
    WRITE_ONCE(context->nt_irql, previous_irql);
    if (kernel_routine && normal_routine) {
        unsigned int depth;

        if (normal_routine != original_normal_routine &&
            !whisky_image_claim_callback(normal_routine, &new_normal_image))
            whisky_nt_bugcheck(0x20, (unsigned long)normal_routine);
        context->normal_apc_in_progress = true;
        depth = whisky_nt_callback_enter();
        whisky_call_nt_apc_normal(normal_routine, normal_context,
                                   system_argument1, system_argument2);
        whisky_nt_callback_leave(depth);
        context->normal_apc_in_progress = false;
    }
    whisky_image_release_callback(new_normal_image);
    whisky_nt_apc_release_entry(claimed);
    whisky_nt_xstate_resume();
    return true;
}

static void whisky_nt_apc_rundown_context(struct whisky_task_context *context)
{
    struct whisky_nt_apc_entry *entry;
    void *apc;
    unsigned long flags;

    spin_lock_irqsave(&context->apc_lock, flags);
    context->apc_rundown = true;
    spin_unlock_irqrestore(&context->apc_lock, flags);

    for (;;) {
        apc = NULL;
        spin_lock_irqsave(&context->apc_lock, flags);
        if (!list_empty(&context->apc_entries)) {
            entry = list_first_entry(&context->apc_entries,
                                     struct whisky_nt_apc_entry, node);
            apc = entry->apc;
            whisky_nt_apc_unlink(entry);
        }
        spin_unlock_irqrestore(&context->apc_lock, flags);
        if (!apc)
            break;
        if (!READ_ONCE(*(u8 *)((u8 *)apc + 0x51)))
            whisky_nt_bugcheck(0x20, (unsigned long)apc);
        if (*(void **)((u8 *)apc + 0x28)) {
            unsigned int depth;

            whisky_nt_xstate_suspend();
            if (READ_ONCE(context->nt_irql) > 1)
                whisky_nt_bugcheck(0xA, READ_ONCE(context->nt_irql));
            depth = whisky_nt_callback_enter();
            whisky_call_nt_apc_rundown(
                *(void **)((u8 *)apc + 0x28), apc);
            whisky_nt_callback_leave(depth);
            whisky_nt_xstate_resume();
        } else {
            whisky_nt_pool_free(apc, 0, false, 0);
        }
        whisky_nt_apc_release_entry(entry);
    }
}

static void WHISKY_NT_MS_ABI whisky_nt_KeInitializeApc(
    void *apc, void *thread, u8 environment, void *kernel_routine,
    void *rundown_routine, void *normal_routine, u8 mode,
    void *normal_context)
{
    struct whisky_task_context *context;
    unsigned int apc_state_index = environment;

    if (!apc || !thread || environment > 2 || mode > 1)
        whisky_nt_bugcheck(0xA, (unsigned long)apc);
    if (environment == 2) {
        rcu_read_lock();
        context = whisky_find_nt_thread_context_rcu(thread);
        if (!context) {
            rcu_read_unlock();
            whisky_nt_bugcheck(0xA, (unsigned long)thread);
        }
        apc_state_index = READ_ONCE(context->apc_state_index);
        rcu_read_unlock();
    }
    memset(apc, 0, 0x58);
    *(u8 *)apc = 0x12;
    *(u8 *)((u8 *)apc + 2) = 0x58;
    INIT_LIST_HEAD((struct list_head *)((u8 *)apc + 0x10));
    WRITE_ONCE(*(void **)((u8 *)apc + 8), thread);
    WRITE_ONCE(*(void **)((u8 *)apc + 0x20), kernel_routine);
    WRITE_ONCE(*(void **)((u8 *)apc + 0x28), rundown_routine);
    WRITE_ONCE(*(void **)((u8 *)apc + 0x30), normal_routine);
    WRITE_ONCE(*(void **)((u8 *)apc + 0x38),
               normal_routine ? normal_context : NULL);
    WRITE_ONCE(*(u8 *)((u8 *)apc + 0x50), apc_state_index);
    WRITE_ONCE(*(u8 *)((u8 *)apc + 0x51), normal_routine ? mode : 0);
    WRITE_ONCE(*(u8 *)((u8 *)apc + 0x52), 0);
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeInsertQueueApc(
    void *apc, void *system_argument1, void *system_argument2,
    s32 increment)
{
    struct whisky_task_context *context;
    struct task_struct *task;
    struct whisky_nt_apc_entry *entry;
    unsigned long flags;
    const u8 *body = apc;

    if (!apc || *(u8 *)((u8 *)apc + 0x52))
        return 0;
    entry = kzalloc(sizeof(*entry), GFP_ATOMIC);
    if (!entry)
        return 0;
    entry->apc = apc;
    if (!whisky_image_claim_callback(READ_ONCE(*(void * const *)(body + 0x20)),
                                     &entry->kernel_image) ||
        !whisky_image_claim_callback(READ_ONCE(*(void * const *)(body + 0x28)),
                                     &entry->rundown_image) ||
        (!READ_ONCE(body[0x51]) &&
         !whisky_image_claim_callback(READ_ONCE(*(void * const *)(body + 0x30)),
                                      &entry->normal_image)))
        goto release_entry;
    rcu_read_lock();
    context = whisky_find_nt_thread_context_rcu(
        READ_ONCE(*(void **)((u8 *)apc + 8)));
    if (!context || !READ_ONCE(context->linked)) {
        rcu_read_unlock();
        goto release_entry;
    }
    spin_lock_irqsave(&context->apc_lock, flags);
    if (whisky_nt_apc_is_inserted(apc) || context->apc_rundown ||
        !READ_ONCE(context->accepting)) {
        spin_unlock_irqrestore(&context->apc_lock, flags);
        rcu_read_unlock();
        goto release_entry;
    }
    WRITE_ONCE(*(void **)((u8 *)apc + 0x40), system_argument1);
    WRITE_ONCE(*(void **)((u8 *)apc + 0x48), system_argument2);
    whisky_nt_apc_link_locked(context, entry);
    task = context->task;
    get_task_struct(task);
    spin_unlock_irqrestore(&context->apc_lock, flags);
    wake_up_process(task);
    put_task_struct(task);
    rcu_read_unlock();
    return 1;
release_entry:
    whisky_nt_apc_release_entry(entry);
    return 0;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeRemoveQueueApc(void *apc)
{
    struct whisky_task_context *context;
    struct whisky_nt_apc_entry *entry, *removed = NULL;
    unsigned long flags;

    if (!apc || !whisky_nt_apc_is_inserted(apc))
        return 0;
    rcu_read_lock();
    context = whisky_find_nt_thread_context_rcu(
        READ_ONCE(*(void **)((u8 *)apc + 8)));
    if (!context) {
        rcu_read_unlock();
        return 0;
    }
    spin_lock_irqsave(&context->apc_lock, flags);
    list_for_each_entry(entry, &context->apc_entries, node) {
        if (entry->apc == apc) {
            whisky_nt_apc_unlink(entry);
            removed = entry;
            break;
        }
    }
    spin_unlock_irqrestore(&context->apc_lock, flags);
    rcu_read_unlock();
    if (removed)
        whisky_nt_apc_release_entry(removed);
    return removed != NULL;
}

static bool whisky_nt_dispatch_alert_pending(
    struct whisky_task_context *context, u8 mode, bool consume)
{
    unsigned long flags;
    bool pending = false;

    if (!context || !READ_ONCE(context->linked))
        return false;
    spin_lock_irqsave(&context->alert_lock, flags);
    pending = mode ? context->alert_user : context->alert_kernel;
    if (pending && consume) {
        if (mode)
            context->alert_user = false;
        else
            context->alert_kernel = false;
    }
    spin_unlock_irqrestore(&context->alert_lock, flags);
    return pending;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeTestAlertThread(u8 mode)
{
    struct whisky_task_context *context;

    if (mode > 1)
        whisky_nt_bugcheck(0xA, mode);
    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context && whisky_nt_dispatch_alert_pending(context, mode, true)) {
        rcu_read_unlock();
        return 1;
    }
    rcu_read_unlock();
    return 0;
}

static void *WHISKY_NT_MS_ABI whisky_nt_KeGetCurrentThread(void)
{
    struct whisky_task_context *context;
    void *thread = NULL;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context)
        thread = context->thread_object ? context->thread_object->native_body :
                                          context;
    rcu_read_unlock();
    if (!thread)
        whisky_nt_bugcheck(0xA, (unsigned long)current);
    return thread;
}

static void WHISKY_NT_MS_ABI whisky_nt_KeEnterCriticalRegion(void)
{
    whisky_nt_adjust_apc_disable(-1, false);
}

static void WHISKY_NT_MS_ABI whisky_nt_KeLeaveCriticalRegion(void)
{
    if (whisky_nt_adjust_apc_disable(1, false))
        whisky_nt_maybe_deliver_apcs();
}

static void WHISKY_NT_MS_ABI whisky_nt_KeEnterGuardedRegion(void)
{
    whisky_nt_adjust_apc_disable(-1, true);
}

static void WHISKY_NT_MS_ABI whisky_nt_KeLeaveGuardedRegion(void)
{
    if (whisky_nt_adjust_apc_disable(1, true))
        whisky_nt_maybe_deliver_apcs();
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeAreApcsDisabled(void)
{
    struct whisky_task_context *context =
        whisky_find_task_context_get(current);
    bool disabled;

    if (!context)
        whisky_nt_bugcheck(0xA, (unsigned long)current);
    disabled = READ_ONCE(context->kernel_apc_disable) != 0 ||
               READ_ONCE(context->special_apc_disable) != 0;
    whisky_context_put(context);
    return disabled;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeAreAllApcsDisabled(void)
{
    struct whisky_task_context *context =
        whisky_find_task_context_get(current);
    bool disabled;

    if (!context)
        whisky_nt_bugcheck(0xA, (unsigned long)current);
    disabled = READ_ONCE(context->special_apc_disable) != 0 ||
               READ_ONCE(context->nt_irql) != 0 || irqs_disabled();
    whisky_context_put(context);
    return disabled;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeAlertThread(void *thread, u8 mode)
{
    struct whisky_task_context *context;
    struct task_struct *task;
    struct whisky_nt_dispatch_wait_state *waiter;
    wait_queue_head_t *queue = NULL;
    unsigned long flags;
    bool previous;

    if (!thread || mode > 1)
        whisky_nt_bugcheck(0xA, (unsigned long)thread);
    rcu_read_lock();
    context = whisky_find_nt_thread_context_rcu(thread);
    if (!context) {
        rcu_read_unlock();
        whisky_nt_bugcheck(0xA, (unsigned long)thread);
    }
    task = context->task;
    spin_lock_irqsave(&context->alert_lock, flags);
    previous = mode ? context->alert_user : context->alert_kernel;
    if (mode)
        context->alert_user = true;
    else
        context->alert_kernel = true;
    spin_unlock_irqrestore(&context->alert_lock, flags);
    spin_lock_irqsave(&whisky_nt_dispatch_lock, flags);
    list_for_each_entry(waiter, &whisky_nt_dispatch_waiters, node) {
        if (waiter->thread_context == context && waiter->alertable &&
            waiter->wait_mode == mode) {
            queue = whisky_nt_event_wait_queue(waiter->event);
            break;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_dispatch_lock, flags);
    if (queue)
        wake_up_process(task);
    rcu_read_unlock();
    return previous ? 1 : 0;
}

static void whisky_remove_task_context(struct whisky_task_context *context)
{
    unsigned long flags;

    WRITE_ONCE(context->accepting, false);
    synchronize_rcu();
    for (;;) {
        wait_event(context->rundown_wait,
                   atomic_read(&context->in_flight) == 0);
        spin_lock_irqsave(&whisky_task_context_lock, flags);
        if (!atomic_read(&context->in_flight))
            break;
        spin_unlock_irqrestore(&whisky_task_context_lock, flags);
    }
    context->linked = false;
    hash_del_rcu(&context->node);
    atomic64_dec(&whisky_registration_count);
    spin_unlock_irqrestore(&whisky_task_context_lock, flags);
}

static bool whisky_gateway_contains(const struct whisky_task_context *context,
                                    unsigned long ip)
{
    return ip >= context->gateway_start && ip < context->gateway_end;
}

static notrace bool whisky_nt_dispatch(struct pt_regs *regs)
{
    struct whisky_task_context *context;
    unsigned long syscall_number = regs->orig_ax;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (!context || whisky_gateway_contains(context, regs->ip)) {
        rcu_read_unlock();
        return false;
    }
    rcu_read_unlock();

    current->syscall_dispatch.on_dispatch = true;
    switch (syscall_number) {
    case WHISKY_NT_NTCREATE_SECTION: {
        unsigned long page_protection;
        unsigned long allocation_attributes;
        unsigned long file_handle;
        s64 maximum_size;
        struct file *section_file;
        struct whisky_nt_object_attributes_header attributes = { 0 };
        struct whisky_nt_object *section_parent = NULL;
        u16 *section_lookup_name = NULL;
        u16 *section_name = NULL;
        u16 section_name_length = 0;
        void *security_descriptor = NULL;
        u32 security_descriptor_length = 0;
        unsigned long handle;
        unsigned long create_status;
        int page_protection_result;
        int allocation_attributes_result;
        int file_handle_result;
        int maximum_size_result;
        int object_attributes_result;

        page_protection = 0;
        allocation_attributes = 0;
        file_handle = 0;
        maximum_size = 0;
        page_protection_result =
            whisky_nt_stack_argument(regs, 4, &page_protection);
        allocation_attributes_result =
            whisky_nt_stack_argument(regs, 5, &allocation_attributes);
        file_handle_result = whisky_nt_stack_argument(regs, 6, &file_handle);
        maximum_size_result = regs->r9
            ? copy_from_user(&maximum_size, (void __user *)regs->r9,
                             sizeof(maximum_size))
            : -EFAULT;
        if (!regs->r10 || !regs->r9 || page_protection_result ||
            allocation_attributes_result || file_handle_result ||
            maximum_size_result) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if (regs->r8) {
            object_attributes_result = copy_from_user(
                &attributes, (void __user *)(unsigned long)regs->r8,
                sizeof(attributes));
            if (object_attributes_result ||
                attributes.length != sizeof(attributes)) {
                regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
                break;
            }
            if ((attributes.attributes & WHISKY_NT_OBJ_PERMANENT) &&
                !whisky_nt_process_has_privilege(
                    context->process, WHISKY_NT_SE_PRIVILEGE_CREATE_PERMANENT)) {
                regs->ax = WHISKY_NT_STATUS_PRIVILEGE_NOT_HELD;
                break;
            }
            if (attributes.object_name) {
                int name_result = whisky_copy_unicode_string_ex(
                    attributes.object_name, &section_name,
                    &section_name_length, false);

                if (name_result) {
                    regs->ax = name_result == -ENOMEM
                                   ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES
                                   : name_result == -EFAULT
                                         ? WHISKY_NT_STATUS_ACCESS_VIOLATION
                                         : WHISKY_NT_STATUS_INVALID_PARAMETER;
                    break;
                }
                {
                    u16 *full_section_name = section_name;

                    name_result = whisky_resolve_parent(
                    context->process, &attributes, full_section_name,
                    section_name_length,
                    !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
                    &section_parent, &section_name, &section_name_length);
                    kfree(full_section_name);
                }
                if (name_result) {
                    kfree(section_name);
                    section_name = NULL;
                    regs->ax = name_result == -ENOMEM
                                   ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES
                                   : name_result == -ENOENT
                                         ? WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND
                                         : WHISKY_NT_STATUS_INVALID_PARAMETER;
                    break;
                }
            }
        }
        if (maximum_size <= 0 ||
            maximum_size > LLONG_MAX - PAGE_SIZE || file_handle ||
            (allocation_attributes & ~(WHISKY_NT_SEC_COMMIT |
                                       WHISKY_NT_SEC_RESERVE |
                                       WHISKY_NT_SEC_NO_CHANGE)) ||
            ((allocation_attributes & WHISKY_NT_SEC_COMMIT) &&
             (allocation_attributes & WHISKY_NT_SEC_RESERVE)) ||
            !(allocation_attributes & (WHISKY_NT_SEC_COMMIT |
                                       WHISKY_NT_SEC_RESERVE)) ||
            whisky_nt_page_protection(page_protection) < 0) {
            whisky_object_put(section_parent);
            kfree(section_name);
            regs->ax = allocation_attributes & WHISKY_NT_SEC_IMAGE
                           ? WHISKY_NT_STATUS_SECTION_NOT_IMAGE
                           : WHISKY_NT_STATUS_NOT_SUPPORTED;
            break;
        }
        maximum_size = PAGE_ALIGN(maximum_size);
        if (section_name && section_parent &&
            (attributes.attributes & WHISKY_NT_OBJ_OPENIF)) {
            unsigned long existing_handle;
            unsigned long existing_status;

            section_lookup_name = kmemdup(section_name,
                                           section_name_length, GFP_KERNEL);
            if (!section_lookup_name) {
                whisky_object_put(section_parent);
                kfree(section_name);
                regs->ax = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
            existing_handle = whisky_open_existing_child_handle(
                context->process, section_parent, section_lookup_name,
                section_name_length,
                !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
                regs->dx, &existing_status);
            if (existing_handle ||
                existing_status != WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND) {
                whisky_object_put(section_parent);
                kfree(section_name);
                kfree(section_lookup_name);
                if (!existing_handle) {
                    regs->ax = existing_status;
                    break;
                }
                if (copy_to_user((void __user *)regs->r10,
                                 &existing_handle, sizeof(existing_handle))) {
                    whisky_close_handle(context->process, existing_handle,
                                        false);
                    regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
                    break;
                }
                regs->ax = WHISKY_NT_STATUS_OBJECT_NAME_EXISTS;
                break;
            }
        }
        object_attributes_result = whisky_nt_capture_security_descriptor(
            attributes.security_descriptor, &security_descriptor,
            &security_descriptor_length);
        if (object_attributes_result) {
            whisky_object_put(section_parent);
            kfree(section_name);
            kfree(section_lookup_name);
            regs->ax = object_attributes_result == -ENOMEM ?
                WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        section_file = shmem_file_setup("whisky_nt_section", maximum_size,
                                        WHISKY_SHMEM_EMPTY_FLAGS);
        if (IS_ERR(section_file)) {
            kfree(security_descriptor);
            whisky_object_put(section_parent);
            kfree(section_name);
            kfree(section_lookup_name);
            regs->ax = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        if ((allocation_attributes & WHISKY_NT_SEC_COMMIT) &&
            whisky_nt_commit_section_range(section_file, 0, maximum_size)) {
            fput(section_file);
            kfree(security_descriptor);
            whisky_object_put(section_parent);
            kfree(section_name);
            kfree(section_lookup_name);
            regs->ax = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        handle = whisky_create_object_handle(
            &context->process->handles, WHISKY_NT_OBJECT_SECTION,
            regs->dx, false, section_name, section_name_length, NULL, 0,
            section_parent,
            !!(attributes.attributes & WHISKY_NT_OBJ_PERMANENT),
            !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
            section_file, maximum_size,
            whisky_nt_page_protection(page_protection), allocation_attributes,
            security_descriptor, security_descriptor_length,
            &create_status);
        if (!handle) {
            if (create_status == WHISKY_NT_STATUS_OBJECT_NAME_COLLISION &&
                section_lookup_name) {
                handle = whisky_open_existing_child_handle(
                    context->process, section_parent, section_lookup_name,
                    section_name_length,
                    !!(attributes.attributes &
                       WHISKY_NT_OBJ_CASE_INSENSITIVE),
                    regs->dx, &create_status);
                if (handle) {
                    create_status = WHISKY_NT_STATUS_OBJECT_NAME_EXISTS;
                }
            }
            whisky_object_put(section_parent);
            kfree(section_lookup_name);
            if (handle)
                goto section_handle_created;
            regs->ax = create_status;
            break;
        }
        whisky_object_put(section_parent);
        kfree(section_lookup_name);
section_handle_created:
        if (copy_to_user((void __user *)regs->r10, &handle, sizeof(handle))) {
            whisky_close_handle(context->process, handle, false);
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = create_status;
        break;
    }
    case WHISKY_NT_NTMAP_VIEW_OF_SECTION: {
        unsigned long commit_size;
        unsigned long section_offset_pointer;
        unsigned long view_size_pointer;
        unsigned long inherit_disposition;
        unsigned long allocation_type;
        unsigned long win32_protection;
        unsigned long base_address;
        unsigned long view_size;
        unsigned long section_offset = 0;
        unsigned long mapped_address;
        unsigned long committed_size;
        unsigned long committed_end;
        int protection;
        int required_access;
        u32 section_status;
        struct whisky_nt_object *section;
        struct whisky_nt_section_view *view;

        if (!regs->r10 || regs->dx != (unsigned long)-1 || !regs->r8 ||
            whisky_nt_stack_argument(regs, 4, &commit_size) ||
            whisky_nt_stack_argument(regs, 5, &section_offset_pointer) ||
            whisky_nt_stack_argument(regs, 6, &view_size_pointer) ||
            whisky_nt_stack_argument(regs, 7, &inherit_disposition) ||
            whisky_nt_stack_argument(regs, 8, &allocation_type) ||
            whisky_nt_stack_argument(regs, 9, &win32_protection) ||
            copy_from_user(&base_address, (void __user *)regs->r8,
                           sizeof(base_address)) ||
            copy_from_user(&view_size, (void __user *)view_size_pointer,
                           sizeof(view_size))) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if (section_offset_pointer &&
            copy_from_user(&section_offset, (void __user *)section_offset_pointer,
                           sizeof(section_offset))) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        required_access = whisky_nt_section_required_access(win32_protection);
        if (required_access < 0) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PAGE_PROTECTION;
            break;
        }
        protection = whisky_nt_page_protection(win32_protection);
        if (protection < 0) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PAGE_PROTECTION;
            break;
        }
        section = whisky_reference_process_handle_access(
            context->process, regs->r10, WHISKY_NT_OBJECT_SECTION,
            required_access, &section_status);
        if (!section) {
            regs->ax = section_status;
            break;
        }
        if (inherit_disposition != WHISKY_NT_VIEW_UNMAP) {
            whisky_object_put(section);
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if ((section->section_no_change &&
             protection != section->section_protection) ||
            (protection & ~section->section_protection)) {
            whisky_object_put(section);
            regs->ax = WHISKY_NT_STATUS_SECTION_PROTECTION;
            break;
        }
        if (section_offset >= section->section_size) {
            whisky_object_put(section);
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if (!view_size || view_size > section->section_size - section_offset)
            view_size = section->section_size - section_offset;
        view_size = PAGE_ALIGN(view_size);
        if (!view_size || view_size > section->section_size - section_offset) {
            whisky_object_put(section);
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if ((allocation_type & ~(WHISKY_NT_MEM_COMMIT |
                                 WHISKY_NT_MEM_RESERVE)) ||
            ((allocation_type & WHISKY_NT_MEM_COMMIT) &&
             (allocation_type & WHISKY_NT_MEM_RESERVE)) ||
            ((section->section_allocation_attributes &
              WHISKY_NT_SEC_RESERVE) &&
             (allocation_type & WHISKY_NT_MEM_COMMIT) && !commit_size)) {
            whisky_object_put(section);
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if (commit_size) {
            committed_size = PAGE_ALIGN(commit_size);
            if (committed_size > view_size ||
                check_add_overflow(section_offset, committed_size,
                                   &committed_end) ||
                committed_end > section->section_size) {
                whisky_object_put(section);
                regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
                break;
            }
            if ((section->section_allocation_attributes &
                 WHISKY_NT_SEC_RESERVE) &&
                whisky_nt_commit_section_range(section->section_file,
                                               section_offset,
                                               committed_size)) {
                whisky_object_put(section);
                regs->ax = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
        }
        if (base_address && (base_address & ~PAGE_MASK)) {
            whisky_object_put(section);
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        mapped_address = vm_mmap(
            section->section_file, base_address, view_size, protection,
            (win32_protection == 0x08 || win32_protection == 0x80
                 ? MAP_PRIVATE : MAP_SHARED) |
                (base_address ? MAP_FIXED_NOREPLACE : 0),
            section_offset);
        if (IS_ERR_VALUE(mapped_address)) {
            whisky_object_put(section);
            regs->ax = mapped_address == (unsigned long)-EEXIST
                           ? WHISKY_NT_STATUS_CONFLICTING_ADDRESSES
                           : WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        view = kzalloc(sizeof(*view), GFP_KERNEL);
        if (!view) {
            vm_munmap(mapped_address, view_size);
            whisky_object_put(section);
            regs->ax = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        INIT_LIST_HEAD(&view->node);
        INIT_WORK(&view->release_work, whisky_nt_section_view_release_work);
        refcount_set(&view->refs, 1);
        view->mm = current->mm;
        mmgrab(view->mm);
        view->address = mapped_address;
        view->size = view_size;
        view->section = section;
        view->notifier.ops = &whisky_nt_section_view_notifier_ops;
        if (!try_module_get(THIS_MODULE)) {
            mmdrop(view->mm);
            whisky_object_put(section);
            kfree(view);
            vm_munmap(mapped_address, view_size);
            regs->ax = WHISKY_NT_STATUS_NOT_SUPPORTED;
            break;
        }
        mmap_write_lock(current->mm);
        {
            struct vm_area_struct *vma = find_vma(current->mm, mapped_address);

            if (!vma || vma->vm_start != mapped_address) {
                mmap_write_unlock(current->mm);
                module_put(THIS_MODULE);
                mmdrop(view->mm);
                whisky_object_put(section);
                kfree(view);
                vm_munmap(mapped_address, view_size);
                regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
                break;
            }
            vm_flags_set(vma, VM_DONTCOPY);
        }
        if (__mmu_notifier_register(&view->notifier, view->mm)) {
            mmap_write_unlock(current->mm);
            module_put(THIS_MODULE);
            mmdrop(view->mm);
            whisky_object_put(section);
            kfree(view);
            vm_munmap(mapped_address, view_size);
            regs->ax = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        mmap_write_unlock(current->mm);
        mutex_lock(&whisky_nt_section_view_lock);
        view->linked = true;
        list_add_tail(&view->node, &whisky_nt_section_views);
        mutex_unlock(&whisky_nt_section_view_lock);
        if (copy_to_user((void __user *)regs->r8, &mapped_address,
                         sizeof(mapped_address)) ||
            copy_to_user((void __user *)view_size_pointer, &view_size,
                         sizeof(view_size))) {
            whisky_nt_unmap_view(mapped_address);
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = WHISKY_NT_STATUS_SUCCESS;
        break;
    }
    case WHISKY_NT_NTUNMAP_VIEW_OF_SECTION:
        if (regs->r10 != (unsigned long)-1) {
            regs->ax = WHISKY_NT_STATUS_NOT_SUPPORTED;
            break;
        }
        regs->ax = whisky_nt_unmap_view(regs->dx);
        break;
    case WHISKY_NT_NTCLOSE:
        regs->ax = whisky_close_handle(context->process, regs->r10, false);
        break;
    case WHISKY_NT_NTOPEN_PROCESS_TOKEN:
    case WHISKY_NT_NTOPEN_PROCESS_TOKEN_EX: {
        bool extended = syscall_number == WHISKY_NT_NTOPEN_PROCESS_TOKEN_EX;

        regs->ax = whisky_nt_open_process_token(
            context->process, regs->r10, regs->dx, extended ? regs->r8 : 0,
            (void *)(extended ? regs->r9 : regs->r8), false);
        break;
    }
    case WHISKY_NT_NTADJUST_PRIVILEGES_TOKEN: {
        unsigned long previous_state, return_length;

        if (whisky_nt_stack_argument(regs, 4, &previous_state) ||
            whisky_nt_stack_argument(regs, 5, &return_length)) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = whisky_nt_adjust_privileges_token(
            context->process, regs->r10, regs->dx, (const void *)regs->r8,
            regs->r9, (void *)previous_state, (u32 *)return_length, false);
        break;
    }
    case WHISKY_NT_NTOPEN_KEY: {
        struct whisky_nt_object_attributes_header attributes;
        unsigned long handle = 0;
        u16 *name = NULL;
        u16 length;
        int result;

        if (put_user(0UL, (unsigned long __user *)regs->r10) ||
            copy_from_user(&attributes, (void __user *)regs->r8,
                           sizeof(attributes))) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        if (attributes.length != sizeof(attributes)) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        result = whisky_copy_unicode_string_ex(attributes.object_name, &name,
                                               &length, true);
        if (result) {
            regs->ax = result == -EFAULT ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
                result == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                    WHISKY_NT_STATUS_OBJECT_NAME_INVALID;
            break;
        }
        regs->ax = whisky_open_key(context->process, &attributes, name, length,
                                   regs->dx, false, &handle);
        kfree(name);
        if (handle && put_user(handle, (unsigned long __user *)regs->r10)) {
            whisky_close_handle(context->process, handle, false);
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        }
        break;
    }
    case WHISKY_NT_NTQUERY_VALUE_KEY: {
        unsigned long length, result_length;

        if (whisky_nt_stack_argument(regs, 4, &length) ||
            whisky_nt_stack_argument(regs, 5, &result_length)) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = whisky_registry_query_value_key(
            context->process, regs->r10, (const void *)regs->dx, regs->r8,
            (void *)regs->r9, length, (u32 *)result_length, false);
        break;
    }
    case WHISKY_NT_NTENUMERATE_VALUE_KEY: {
        unsigned long length, result_length;

        if (whisky_nt_stack_argument(regs, 4, &length) ||
            whisky_nt_stack_argument(regs, 5, &result_length)) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = whisky_registry_enumerate_value_key(
            context->process, regs->r10, regs->dx, regs->r8, (void *)regs->r9,
            length, (u32 *)result_length, false);
        break;
    }
    case WHISKY_NT_NTSET_VALUE_KEY: {
        unsigned long data_pointer, data_length;

        if (whisky_nt_stack_argument(regs, 4, &data_pointer) ||
            whisky_nt_stack_argument(regs, 5, &data_length)) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = whisky_registry_set_value_key_user(
            context->process, regs->r10, (const void *)regs->dx, regs->r9,
            (const void *)data_pointer, data_length, false);
        break;
    }
    case WHISKY_NT_NTDELETE_VALUE_KEY:
        regs->ax = whisky_registry_delete_value_key_user(
            context->process, regs->r10, (const void *)regs->dx, false);
        break;
    case WHISKY_NT_NTMAKE_PERMANENT_OBJECT:
        regs->ax = whisky_nt_set_object_permanent(
            context->process, regs->r10, true);
        break;
    case WHISKY_NT_NTMAKE_TEMPORARY_OBJECT:
        regs->ax = whisky_nt_set_object_permanent(
            context->process, regs->r10, false);
        break;
    case WHISKY_NT_NTCREATE_DIRECTORY_OBJECT: {
        struct whisky_nt_object_attributes_header attributes;
        u16 *name = NULL;
        u16 name_length = 0;
        struct whisky_nt_object *parent = NULL;
        u16 *leaf = NULL;
        u16 leaf_length = 0;
        unsigned long handle;
        unsigned long create_status;
        int name_result;
        void *security_descriptor = NULL;
        u32 security_descriptor_length = 0;

        if (!regs->r10 || !regs->r8) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if (copy_from_user(&attributes,
                           (void __user *)(unsigned long)regs->r8,
                           sizeof(attributes))) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        if (attributes.length != sizeof(attributes)) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        name_result = whisky_object_name_from_attributes(&attributes,
                                                         &name, &name_length);
        if (name_result) {
            regs->ax = name_result == -ENOMEM
                           ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES
                           : (name_result == -EFAULT
                                  ? WHISKY_NT_STATUS_ACCESS_VIOLATION
                                  : WHISKY_NT_STATUS_INVALID_PARAMETER);
            break;
        }
        if ((attributes.attributes & WHISKY_NT_OBJ_PERMANENT) &&
            !whisky_nt_process_has_privilege(
                context->process, WHISKY_NT_SE_PRIVILEGE_CREATE_PERMANENT)) {
            kfree(name);
            kfree(security_descriptor);
            regs->ax = WHISKY_NT_STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (name) {
            name_result = whisky_resolve_parent(
                context->process, &attributes, name, name_length,
                !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
                &parent, &leaf, &leaf_length);
            kfree(name);
            if (name_result) {
                regs->ax = name_result == -ENOMEM
                               ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES
                               : (name_result == -ENOENT
                                      ? WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND
                                      : WHISKY_NT_STATUS_INVALID_PARAMETER);
                break;
            }
            name = leaf;
            name_length = leaf_length;
            leaf = NULL;
        }
        name_result = whisky_nt_capture_security_descriptor(
            attributes.security_descriptor, &security_descriptor,
            &security_descriptor_length);
        if (name_result) {
            if (parent)
                whisky_object_put(parent);
            kfree(name);
            regs->ax = name_result == -ENOMEM ?
                WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        handle = whisky_create_object_handle(&context->process->handles,
                                             WHISKY_NT_OBJECT_DIRECTORY,
                                             regs->dx, false, name,
                                             name ? name_length : 0,
                                             NULL, 0, parent,
                                             !!(attributes.attributes & WHISKY_NT_OBJ_PERMANENT),
                                             !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
                                             NULL, 0, 0, 0,
                                             security_descriptor,
                                             security_descriptor_length,
                                             &create_status);
        if (parent)
            whisky_object_put(parent);
        if (!handle) {
            regs->ax = create_status;
            break;
        }
        if (copy_to_user((void __user *)(unsigned long)regs->r10,
                         &handle, sizeof(handle))) {
            whisky_close_handle(context->process, handle, false);
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = WHISKY_NT_STATUS_SUCCESS;
        break;
    }
    case WHISKY_NT_NTCREATE_SYMBOLIC_LINK_OBJECT: {
        struct whisky_nt_object_attributes_header attributes;
        u16 *name = NULL;
        u16 *target = NULL;
        u16 name_length = 0;
        u16 target_length = 0;
        struct whisky_nt_object *parent = NULL;
        u16 *leaf = NULL;
        u16 leaf_length = 0;
        unsigned long handle;
        int result;
        unsigned long create_status;
        void *security_descriptor = NULL;
        u32 security_descriptor_length = 0;

        if (!regs->r10 || !regs->r8 || !regs->r9) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if (copy_from_user(&attributes,
                           (void __user *)(unsigned long)regs->r8,
                           sizeof(attributes))) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        if (attributes.length != sizeof(attributes)) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        result = whisky_nt_capture_security_descriptor(
            attributes.security_descriptor, &security_descriptor,
            &security_descriptor_length);
        if (result) {
            regs->ax = result == -ENOMEM ?
                WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        result = whisky_object_name_from_attributes(&attributes, &name,
                                                    &name_length);
        if (!result)
            result = whisky_copy_unicode_string(regs->r9, &target,
                                                &target_length);
        if (result) {
            kfree(name);
            kfree(target);
            kfree(security_descriptor);
            regs->ax = result == -ENOMEM
                           ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES
                           : (result == -EFAULT
                                  ? WHISKY_NT_STATUS_ACCESS_VIOLATION
                                  : WHISKY_NT_STATUS_INVALID_PARAMETER);
            break;
        }
        if ((attributes.attributes & WHISKY_NT_OBJ_PERMANENT) &&
            !whisky_nt_process_has_privilege(
                context->process, WHISKY_NT_SE_PRIVILEGE_CREATE_PERMANENT)) {
            kfree(name);
            kfree(target);
            kfree(security_descriptor);
            regs->ax = WHISKY_NT_STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (name) {
            result = whisky_resolve_parent(
                context->process, &attributes, name, name_length,
                !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
                &parent, &leaf, &leaf_length);
            kfree(name);
            name = NULL;
            if (result) {
                kfree(target);
                kfree(security_descriptor);
                regs->ax = result == -ENOMEM
                               ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES
                               : (result == -ENOENT
                                      ? WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND
                                      : WHISKY_NT_STATUS_INVALID_PARAMETER);
                break;
            }
            name = leaf;
            name_length = leaf_length;
            leaf = NULL;
        }
        handle = whisky_create_object_handle(&context->process->handles,
                                             WHISKY_NT_OBJECT_SYMBOLIC_LINK,
                                             regs->dx, false, name,
                                             name_length, target,
                                             target_length, parent,
                                             !!(attributes.attributes & WHISKY_NT_OBJ_PERMANENT),
                                             !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
                                             NULL, 0, 0, 0,
                                             security_descriptor,
                                             security_descriptor_length,
                                             &create_status);
        if (parent)
            whisky_object_put(parent);
        if (!handle) {
            regs->ax = create_status;
            break;
        }
        if (copy_to_user((void __user *)(unsigned long)regs->r10,
                         &handle, sizeof(handle))) {
            whisky_close_handle(context->process, handle, false);
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = WHISKY_NT_STATUS_SUCCESS;
        break;
    }
    case 0x58UL: {
        struct whisky_nt_object_attributes_header attributes;
        struct whisky_nt_object *object;
        u16 *name = NULL;
        u16 name_length = 0;
        unsigned long handle;
        unsigned long open_status;
        bool lookup_by_name;
        int result;

        if (!regs->r10 || !regs->r8) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        if (copy_from_user(&attributes,
                           (void __user *)(unsigned long)regs->r8,
                           sizeof(attributes))) {
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        if (attributes.length != sizeof(attributes)) {
            regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        result = attributes.object_name
                     ? whisky_copy_unicode_string_ex(attributes.object_name,
                                                      &name, &name_length,
                                                      true)
                     : 0;
        if (result) {
            regs->ax = result == -EFAULT
                           ? WHISKY_NT_STATUS_ACCESS_VIOLATION
                           : WHISKY_NT_STATUS_INVALID_PARAMETER;
            break;
        }
        lookup_by_name = name != NULL;
        if (lookup_by_name) {
            result = whisky_resolve_named(
                context->process, &attributes, name, name_length,
                !!(attributes.attributes & WHISKY_NT_OBJ_CASE_INSENSITIVE),
                &object);
            kfree(name);
            name = NULL;
        } else if (attributes.root_directory) {
            object = whisky_reference_process_handle(
                context->process, attributes.root_directory,
                WHISKY_NT_OBJECT_DIRECTORY);
            result = object ? 0 : -EINVAL;
        } else {
            object = whisky_object_get(whisky_nt_root);
            result = object ? 0 : -EINVAL;
        }
        if (result || !object || object->type != WHISKY_NT_OBJECT_DIRECTORY) {
            if (object)
                whisky_object_put(object);
            kfree(name);
            if (result == -ENOMEM)
                regs->ax = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            else if (result == -EINVAL)
                regs->ax = WHISKY_NT_STATUS_INVALID_PARAMETER;
            else if (result == -ENOTDIR)
                regs->ax = WHISKY_NT_STATUS_OBJECT_PATH_NOT_FOUND;
            else
                regs->ax = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;
            break;
        }
        handle = whisky_open_object_handle(&context->process->handles, object,
                                           regs->dx, lookup_by_name, true,
                                           attributes.attributes, &open_status);
        whisky_object_put(object);
        kfree(name);
        if (!handle) {
            regs->ax = open_status;
            break;
        }
        if (copy_to_user((void __user *)(unsigned long)regs->r10,
                         &handle, sizeof(handle))) {
            whisky_close_handle(context->process, handle, false);
            regs->ax = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            break;
        }
        regs->ax = WHISKY_NT_STATUS_SUCCESS;
        break;
    }
    case WHISKY_NT_NTYIELD_EXECUTION:
        regs->ax = cond_resched() ? WHISKY_NT_STATUS_SUCCESS
                                  : WHISKY_NT_STATUS_NO_YIELD_PERFORMED;
        break;
    default:
        regs->ax = WHISKY_NT_STATUS_INVALID_SYSTEM_SERVICE;
        break;
    }
    atomic64_inc(&whisky_dispatch_count);
    atomic_dec(&context->in_flight);
    wake_up_all(&context->rundown_wait);
    return true;
}

static void whisky_sud_ipmodify(unsigned long ip, unsigned long parent_ip,
                                struct ftrace_ops *ops,
                                struct ftrace_regs *fregs)
{
    struct pt_regs *syscall_regs =
        (struct pt_regs *)ftrace_regs_get_argument(fregs, 0);

    (void)ip;
    (void)parent_ip;
    (void)ops;
    rcu_read_lock();
    if (ip == whisky_sud_target && syscall_regs) {
        struct whisky_task_context *context =
            whisky_find_task_context_rcu(current);
        u8 selector;

        if (context && READ_ONCE(context->accepting) &&
            !whisky_gateway_contains(context, syscall_regs->ip) &&
            READ_ONCE(current->syscall_dispatch.offset) ==
                context->gateway_start &&
            READ_ONCE(current->syscall_dispatch.len) == PAGE_SIZE &&
            READ_ONCE(current->syscall_dispatch.selector) ==
                (char __user *)context->selector &&
            !copy_from_user_nofault(&selector,
                                    (void __user *)context->selector,
                                    sizeof(selector)) &&
            selector == SYSCALL_DISPATCH_FILTER_BLOCK) {
            atomic_inc(&context->in_flight);
            smp_mb__after_atomic();
            if (READ_ONCE(context->accepting)) {
                WRITE_ONCE(current->syscall_dispatch.on_dispatch, true);
                ftrace_regs_set_instruction_pointer(
                    fregs, (unsigned long)whisky_nt_dispatch);
            } else {
                atomic_dec(&context->in_flight);
                wake_up_all(&context->rundown_wait);
            }
        }
    }
    rcu_read_unlock();
}

static struct ftrace_ops whisky_sud_ops = {
    .func = whisky_sud_ipmodify,
    .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION |
             FTRACE_OPS_FL_IPMODIFY,
};

static int whisky_lookup_sud_target(void)
{
    struct kprobe probe = { .symbol_name = "syscall_user_dispatch" };
    int result = register_kprobe(&probe);

    if (result)
        return result;
    whisky_sud_target = (unsigned long)probe.addr;
    unregister_kprobe(&probe);
    return whisky_sud_target ? 0 : -ENOENT;
}

static void whisky_nt_rundown_current_thread(struct whisky_task_context *context)
{
    struct whisky_nt_xstate_frame frame = {};
    unsigned long flags;
    bool pending;
    bool io_pending;
    bool own_frame;

    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    context->io_rundown = true;
    io_pending = !list_empty(&context->pending_irps);
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    spin_lock_irqsave(&context->apc_lock, flags);
    context->apc_rundown = true;
    pending = !list_empty(&context->apc_queue);
    spin_unlock_irqrestore(&context->apc_lock, flags);
    if (!pending && !io_pending) {
        whisky_nt_abandon_mutants(current);
        return;
    }
    own_frame = !READ_ONCE(context->driver_xstate);
    if (own_frame && whisky_nt_xstate_frame_begin(context, &frame))
        whisky_nt_bugcheck(0x20, (unsigned long)context);
    if (io_pending) {
        whisky_nt_xstate_suspend();
        whisky_irp_rundown_requestor(context);
        whisky_nt_xstate_resume();
    }
    whisky_nt_abandon_mutants(current);
    whisky_nt_maybe_deliver_apcs();
    whisky_nt_apc_rundown_context(context);
    if (own_frame)
        whisky_nt_xstate_frame_end(context, &frame);
}

static notrace __noreturn void whisky_nt_thread_exit(long exit_code)
{
    struct whisky_task_context *context = whisky_find_task_context_get(current);

    if (!context)
        whisky_nt_bugcheck(0x20, (unsigned long)current);
    whisky_nt_rundown_current_thread(context);
    whisky_context_put(context);
    do_exit(exit_code);
}

static void whisky_nt_finish_host_exit(struct task_struct *task)
{
    struct whisky_task_context *context = whisky_find_task_context_get(task);

    if (!context)
        return;
    if (READ_ONCE(context->host_exit_in_flight)) {
        refcount_inc(&context->refs);
        if (!queue_work(whisky_nt_object_wq, &context->unregister_work))
            whisky_context_put(context);
        atomic_dec(&context->in_flight);
        wake_up_all(&context->rundown_wait);
    }
    whisky_context_put(context);
}

static void whisky_exit_ipmodify(unsigned long ip, unsigned long parent_ip,
                                 struct ftrace_ops *ops,
                                 struct ftrace_regs *fregs)
{
    struct whisky_task_context *context;
    unsigned long flags;

    if (within_module(parent_ip, THIS_MODULE))
        return;
    rcu_read_lock();
    spin_lock_irqsave(&whisky_task_context_lock, flags);
    context = whisky_find_task_context_rcu(current);
    if (context && context->user_registration &&
        !context->host_exit_in_flight) {
        WRITE_ONCE(context->host_exit_in_flight, true);
        WRITE_ONCE(context->accepting, false);
        atomic_inc(&context->in_flight);
        ftrace_regs_set_instruction_pointer(
            fregs, (unsigned long)whisky_nt_thread_exit);
    }
    spin_unlock_irqrestore(&whisky_task_context_lock, flags);
    rcu_read_unlock();
}

static struct ftrace_ops whisky_exit_ops = {
    .func = whisky_exit_ipmodify,
    .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION |
             FTRACE_OPS_FL_IPMODIFY,
};

static int whisky_register_thread_exit(void)
{
    static unsigned char function[] = "do_exit";
    int status;

    status = ftrace_set_filter(&whisky_exit_ops, function,
                               sizeof(function) - 1, 1);
    if (status)
        return status;
    status = register_ftrace_function(&whisky_exit_ops);
    if (status)
        ftrace_free_filter(&whisky_exit_ops);
    return status;
}

static void whisky_unregister_thread_exit(void)
{
    unregister_ftrace_function(&whisky_exit_ops);
    ftrace_free_filter(&whisky_exit_ops);
}

static int whisky_initialize_gateway_page(void)
{
    static const u8 syscall_gateway[] = {
        0x48, 0x89, 0xf8,             /* mov rax, rdi */
        0x48, 0x89, 0xf7,             /* mov rdi, rsi */
        0x48, 0x89, 0xd6,             /* mov rsi, rdx */
        0x48, 0x89, 0xca,             /* mov rdx, rcx */
        0x4d, 0x89, 0xc2,             /* mov r10, r8 */
        0x4d, 0x89, 0xc8,             /* mov r8, r9 */
        0x4c, 0x8b, 0x4c, 0x24, 0x08, /* mov r9, [rsp+8] */
        0x0f, 0x05,                   /* syscall */
        0xc3,                         /* ret */
    };
    static const u8 signal_restorer[] = {
        0xb8, 0x0f, 0x00, 0x00, 0x00, /* mov eax, __NR_rt_sigreturn */
        0x0f, 0x05,                   /* syscall */
        0x0f, 0x0b,                   /* ud2 if rt_sigreturn returns */
    };
    void *page;

    whisky_gateway_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!whisky_gateway_page)
        return -ENOMEM;
    page = page_address(whisky_gateway_page);
    memset(page, 0xcc, PAGE_SIZE);
    memcpy(page, syscall_gateway, sizeof(syscall_gateway));
    memcpy(page + WHISKY_NTMM_GATEWAY_SIGNAL_RESTORER_OFFSET,
           signal_restorer, sizeof(signal_restorer));
    return 0;
}

static int whisky_register_current(struct file *file,
                                   struct whisky_ntmm_registration *request)
{
    struct whisky_task_context *context = file->private_data;
    struct whisky_task_context *existing;
    struct whisky_nt_process *process;
    struct whisky_nt_process *previous_process;
    unsigned long stored_length;
    unsigned long flags;
    int result = 0;

    if (!context)
        return -EPERM;
    mutex_lock(&context->setup_lock);
    if (!context || !context->authorized)
        result = -EPERM;
    else if (request->version != WHISKY_NTMM_ABI_VERSION || request->flags ||
             request->gateway_start != context->gateway_start ||
             request->gateway_end != context->gateway_end || !request->selector)
        result = -EINVAL;
    else if (context->linked || !current->mm ||
             context->gateway_mm != current->mm ||
             !READ_ONCE(current->syscall_dispatch.selector) ||
             READ_ONCE(current->syscall_dispatch.selector) !=
                 (char __user *)(unsigned long)request->selector)
        result = -EINVAL;
    else if (!(READ_ONCE(current_thread_info()->syscall_work) &
               SYSCALL_WORK_SYSCALL_USER_DISPATCH))
        result = -EINVAL;
    if (result)
        goto out_unlock;

    /* Exclusive SUD stores the range as (start, length). */
    stored_length = context->gateway_end - context->gateway_start;
    if (READ_ONCE(current->syscall_dispatch.offset) != context->gateway_start ||
        READ_ONCE(current->syscall_dispatch.len) != stored_length) {
        result = -EINVAL;
        goto out_unlock;
    }

    process = whisky_process_get_current();
    if (!process) {
        result = -ENOMEM;
        goto out_unlock;
    }
    get_task_struct(current);
    spin_lock_irqsave(&whisky_task_context_lock, flags);
    hash_for_each_possible(whisky_task_contexts, existing, node,
                           (unsigned long)current) {
        if (existing->task == current && existing->linked) {
            spin_unlock_irqrestore(&whisky_task_context_lock, flags);
            put_task_struct(current);
            whisky_process_put(process);
            result = -EEXIST;
            goto out_unlock;
        }
    }
    previous_process = context->process;
    context->task = current;
    context->process = process;
    context->selector = request->selector;
    context->apc_rundown = false;
    context->io_rundown = false;
    context->host_exit_in_flight = false;
    context->user_registration = true;
    __module_get(THIS_MODULE);
    refcount_inc(&context->refs);
    WRITE_ONCE(context->accepting, true);
    WRITE_ONCE(context->linked, true);
    hash_add_rcu(whisky_task_contexts, &context->node,
                 (unsigned long)current);
    atomic64_inc(&whisky_registration_count);
    spin_unlock_irqrestore(&whisky_task_context_lock, flags);
    whisky_process_put(previous_process);

    request->gateway_start = context->gateway_start;
    request->gateway_end = context->gateway_end;
    request->task_pid = task_pid_nr(current);
out_unlock:
    mutex_unlock(&context->setup_lock);
    return result;
}

static void whisky_retire_user_registration(struct whisky_task_context *context)
{
    unsigned long flags;
    bool pending;

    lockdep_assert_held(&context->setup_lock);
    if (!context->linked)
        return;
    WRITE_ONCE(context->accepting, false);
    spin_lock_irqsave(&context->apc_lock, flags);
    context->apc_rundown = true;
    pending = !list_empty(&context->apc_queue);
    spin_unlock_irqrestore(&context->apc_lock, flags);
    spin_lock_irqsave(&whisky_nt_irp_lock, flags);
    context->io_rundown = true;
    pending |= !list_empty(&context->pending_irps);
    spin_unlock_irqrestore(&whisky_nt_irp_lock, flags);
    if (pending) {
        if (context->task != current)
            return;
        whisky_nt_rundown_current_thread(context);
    }
    whisky_remove_task_context(context);
    synchronize_rcu();
    put_task_struct(context->task);
    context->task = NULL;
    whisky_context_put(context);
    module_put(THIS_MODULE);
}

static void whisky_unregister_file_context(struct file *file)
{
    struct whisky_task_context *context = file->private_data;

    if (!context)
        return;
    file->private_data = NULL;
    mutex_lock(&context->setup_lock);
    whisky_retire_user_registration(context);
    mutex_unlock(&context->setup_lock);
    whisky_context_put(context);
}

static void whisky_unregister_context(struct whisky_task_context *context)
{
    mutex_lock(&context->setup_lock);
    if (!context->linked || context->task != current) {
        mutex_unlock(&context->setup_lock);
        return;
    }
    whisky_nt_rundown_current_thread(context);
    whisky_retire_user_registration(context);
    mutex_unlock(&context->setup_lock);
}

static void whisky_unregister_work(struct work_struct *work)
{
    struct whisky_task_context *context =
        container_of(work, struct whisky_task_context, unregister_work);

    mutex_lock(&context->setup_lock);
    whisky_retire_user_registration(context);
    mutex_unlock(&context->setup_lock);
    whisky_context_put(context);
}

struct whisky_upper_mapping {
    struct list_head node;
    struct mmu_notifier notifier;
    struct work_struct release_work;
    refcount_t refs;
    struct mm_struct *mm;
    unsigned long address;
    unsigned int page_count;
    struct page **pages;
    bool pinned_pages;
    bool released;
    unsigned int protection;
    unsigned int maximum_protection;
    pgd_t *pgdp;
    pgd_t original_pgd;
    pgd_t original_kernel_pgd;
    p4d_t *p4dp;
    pud_t *pudp;
    pmd_t *pmdp;
    pte_t *ptep;
    bool l5_enabled;
#if CONFIG_PGTABLE_LEVELS > 4
    struct page *p4d_page;
#endif
    struct page *pud_page;
    struct page *pmd_page;
    struct page *pte_page;
};

static LIST_HEAD(whisky_upper_mappings);

static void whisky_upper_mapping_put(struct whisky_upper_mapping *mapping)
{
    if (refcount_dec_and_test(&mapping->refs))
        kfree(mapping);
}

static void whisky_upper_release_work(struct work_struct *work)
{
    struct whisky_upper_mapping *mapping =
        container_of(work, struct whisky_upper_mapping, release_work);

    mmu_notifier_synchronize();
    whisky_upper_mapping_put(mapping);
    if (atomic_dec_and_test(&whisky_release_work_count))
        wake_up_all(&whisky_release_work_wait);
}

static pte_t whisky_set_upper_protection(pte_t pte, unsigned int protection)
{
    if (protection & WHISKY_NTMM_PROT_EXEC)
        pte = pte_mkexec(pte);
    else
        pte = pte_set_flags(pte, _PAGE_NX);
    if (protection & WHISKY_NTMM_PROT_WRITE)
        pte = pte_mkwrite_novma(pte);
    else
        pte = pte_wrprotect(pte);
    return pte;
}

static void whisky_tlb_callback(void *unused)
{
    (void)unused;
    __flush_tlb_local();
    atomic_inc(&whisky_callback_count);
}

static struct whisky_upper_mapping *whisky_find_upper_locked(struct mm_struct *mm)
{
    struct whisky_upper_mapping *mapping;

    list_for_each_entry(mapping, &whisky_upper_mappings, node) {
        if (mapping->mm == mm)
            return mapping;
    }
    return NULL;
}

static void whisky_free_upper_pages(struct whisky_upper_mapping *mapping)
{
    if (mapping->pte_page)
        __free_page(mapping->pte_page);
    if (mapping->pmd_page)
        __free_page(mapping->pmd_page);
    if (mapping->pud_page)
        __free_page(mapping->pud_page);
#if CONFIG_PGTABLE_LEVELS > 4
    if (mapping->p4d_page)
        __free_page(mapping->p4d_page);
#endif
    if (mapping->pinned_pages && mapping->pages) {
        unpin_user_pages(mapping->pages, mapping->page_count);
        kfree(mapping->pages);
        mapping->pages = NULL;
    }
}

static void whisky_clear_upper_mapping(struct whisky_upper_mapping *mapping)
{
    spin_lock(&mapping->mm->page_table_lock);
    set_pgd(mapping->pgdp, mapping->original_pgd);
    spin_unlock(&mapping->mm->page_table_lock);
    on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                          cpu_online_mask);
}

static void whisky_upper_release(struct mmu_notifier *notifier,
                                 struct mm_struct *mm)
{
    struct whisky_upper_mapping *mapping =
        container_of(notifier, struct whisky_upper_mapping, notifier);

    (void)mm;
    mutex_lock(&whisky_mapping_mutex);
    if (!mapping->released) {
        mapping->released = true;
        if (!list_empty(&mapping->node)) {
            list_del_init(&mapping->node);
            atomic_dec(&whisky_upper_mapping_count);
        }
        whisky_clear_upper_mapping(mapping);
        whisky_free_upper_pages(mapping);
        atomic_inc(&whisky_release_work_count);
        schedule_work(&mapping->release_work);
    }
    mutex_unlock(&whisky_mapping_mutex);
}

static const struct mmu_notifier_ops whisky_upper_notifier_ops = {
    .release = whisky_upper_release,
};

static unsigned long whisky_upper_candidate(unsigned int index)
{
    return WHISKY_NTMM_UPPER_BASE +
           ((unsigned long)index << PGDIR_SHIFT);
}

static bool whisky_upper_root_empty(pgd_t *pgdp, unsigned long address,
                                    bool l5_enabled)
{
    if (l5_enabled)
        return pgd_none(*pgdp);
    /* CONFIG_PGTABLE_LEVELS can include L5 while the CPU folds P4D. */
    return p4d_none(*p4d_offset(pgdp, address));
}

static int whisky_build_upper_mapping(struct mm_struct *mm,
                                      struct whisky_upper_mapping *mapping)
{
    unsigned int index;
    const bool l5_enabled = pgtable_l5_enabled();
    const pgprotval_t table_flags = _PAGE_TABLE | _PAGE_USER;
    /* The NT aperture must be present after PTI returns to userspace. */
    pgd_t *user_pgd = kernel_to_user_pgdp(mm->pgd);

    for (index = 0; index != (l5_enabled ? 4U : 256U); ++index) {
        unsigned long address = whisky_upper_candidate(index);
        pgd_t *pgdp = pgd_offset_pgd(user_pgd, address);

        if (!whisky_upper_root_empty(pgdp, address, l5_enabled))
            continue;

#if CONFIG_PGTABLE_LEVELS > 4
        if (l5_enabled) {
            mapping->p4d_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
            if (!mapping->p4d_page)
                return -ENOMEM;
        }
#endif
        mapping->pud_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
        mapping->pmd_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
        mapping->pte_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
        if (!mapping->pud_page || !mapping->pmd_page || !mapping->pte_page) {
            whisky_free_upper_pages(mapping);
#if CONFIG_PGTABLE_LEVELS > 4
            mapping->p4d_page = NULL;
#endif
            mapping->pud_page = NULL;
            mapping->pmd_page = NULL;
            mapping->pte_page = NULL;
            return -ENOMEM;
        }

        mapping->mm = mm;
        mapping->address = address;
        mapping->l5_enabled = l5_enabled;
        mapping->pgdp = pgdp;
        mapping->original_pgd = *pgdp;
        mapping->original_kernel_pgd =
            *pgd_offset_pgd(mm->pgd, address);
        mapping->pudp = (pud_t *)page_address(mapping->pud_page) +
                        pud_index(address);
        mapping->pmdp = (pmd_t *)page_address(mapping->pmd_page) +
                        pmd_index(address);
        mapping->ptep = (pte_t *)page_address(mapping->pte_page) +
                        pte_index(address);

        spin_lock(&mm->page_table_lock);
        if (!whisky_upper_root_empty(pgdp, address, l5_enabled)) {
            spin_unlock(&mm->page_table_lock);
            whisky_free_upper_pages(mapping);
#if CONFIG_PGTABLE_LEVELS > 4
            mapping->p4d_page = NULL;
#endif
            mapping->pud_page = NULL;
            mapping->pmd_page = NULL;
            mapping->pte_page = NULL;
            continue;
        }
#if CONFIG_PGTABLE_LEVELS > 4
        if (l5_enabled) {
            mapping->p4dp = (p4d_t *)page_address(mapping->p4d_page) +
                            p4d_index(address);
            set_pgd(pgdp, __pgd(table_flags | page_to_phys(mapping->p4d_page)));
            set_p4d(mapping->p4dp,
                    __p4d(table_flags | page_to_phys(mapping->pud_page)));
        } else {
#endif
            mapping->p4dp = p4d_offset(pgdp, address);
            set_pgd(pgdp, __pgd(table_flags | page_to_phys(mapping->pud_page)));
#if CONFIG_PGTABLE_LEVELS > 4
        }
#endif
        set_pud(mapping->pudp, __pud(table_flags | page_to_phys(mapping->pmd_page)));
        set_pmd(mapping->pmdp, __pmd(table_flags | page_to_phys(mapping->pte_page)));
        for (unsigned int page_index = 0;
             page_index < mapping->page_count; ++page_index) {
            pte_t *ptep = (pte_t *)page_address(mapping->pte_page) +
                           pte_index(address) + page_index;
            set_pte(ptep, whisky_set_upper_protection(
                               pfn_pte(page_to_pfn(mapping->pages[page_index]),
                                       PAGE_SHARED),
                               mapping->protection));
        }
        spin_unlock(&mm->page_table_lock);
        return 0;
    }
    return -EEXIST;
}

static int whisky_upper_map(struct mm_struct *mm)
{
    struct whisky_upper_mapping *mapping;
    int result;

    mapping = kzalloc(sizeof(*mapping), GFP_KERNEL);
    if (!mapping)
        return -ENOMEM;
    INIT_LIST_HEAD(&mapping->node);
    INIT_WORK(&mapping->release_work, whisky_upper_release_work);
    refcount_set(&mapping->refs, 1);
    mapping->notifier.ops = &whisky_upper_notifier_ops;
    mapping->pages = whisky_shared_pages;
    mapping->page_count = WHISKY_NTMM_SHARED_PAGE_COUNT;
    mapping->protection = WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_WRITE;
    mapping->maximum_protection = mapping->protection | WHISKY_NTMM_PROT_EXEC;

    mmap_write_lock(mm);
    mutex_lock(&whisky_mapping_mutex);
    if (whisky_find_upper_locked(mm)) {
        mutex_unlock(&whisky_mapping_mutex);
        mmap_write_unlock(mm);
        kfree(mapping);
        return -EALREADY;
    }
    mutex_unlock(&whisky_mapping_mutex);

    result = whisky_build_upper_mapping(mm, mapping);
    if (result) {
        mmap_write_unlock(mm);
        kfree(mapping);
        return result;
    }
    result = __mmu_notifier_register(&mapping->notifier, mm);
    if (result) {
        whisky_clear_upper_mapping(mapping);
        whisky_free_upper_pages(mapping);
        mmap_write_unlock(mm);
        kfree(mapping);
        return result;
    }
    mutex_lock(&whisky_mapping_mutex);
    list_add_tail(&mapping->node, &whisky_upper_mappings);
    atomic_inc(&whisky_upper_mapping_count);
    mutex_unlock(&whisky_mapping_mutex);
    mmap_write_unlock(mm);
    on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                          cpu_online_mask);
    return 0;
}

static int whisky_upper_mirror(struct mm_struct *mm,
                               struct whisky_ntmm_mirror *request)
{
    struct whisky_upper_mapping *mapping;
    const unsigned long page_size = PAGE_SIZE;
    unsigned long page_count;
    long pinned;
    unsigned int gup_flags = 0;
    struct vm_area_struct *source_vma;
    unsigned long validate_address;
    const unsigned long source_end = request->source_address + request->size;
    int result;

    if (!request->source_address || !request->size ||
        (request->source_address & (page_size - 1)) ||
        (request->size & (page_size - 1)) ||
        request->source_address > ULONG_MAX - request->size)
        return -EINVAL;
    if (request->protection != WHISKY_NTMM_PROT_READ &&
        request->protection != (WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_WRITE) &&
        request->protection != (WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_EXEC) &&
        request->protection != (WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_WRITE |
                                WHISKY_NTMM_PROT_EXEC))
        return -EINVAL;
    page_count = request->size / page_size;
    if (page_count > PTRS_PER_PTE ||
        pte_index(WHISKY_NTMM_UPPER_BASE) + page_count > PTRS_PER_PTE)
        return -E2BIG;
    if (request->protection & WHISKY_NTMM_PROT_WRITE)
        gup_flags |= FOLL_WRITE;

    mmap_read_lock(mm);
    validate_address = request->source_address;
    while (validate_address < source_end) {
        source_vma = find_vma(mm, validate_address);
        if (!source_vma || source_vma->vm_start > validate_address ||
            !(source_vma->vm_flags & VM_READ) ||
            ((request->protection & WHISKY_NTMM_PROT_WRITE) &&
             !(source_vma->vm_flags & VM_WRITE)) ||
            ((request->protection & WHISKY_NTMM_PROT_EXEC) &&
             !(source_vma->vm_flags & VM_EXEC))) {
            mmap_read_unlock(mm);
            return -EACCES;
        }
        validate_address = min(source_end, source_vma->vm_end);
    }
    mapping = kzalloc(sizeof(*mapping), GFP_KERNEL);
    if (!mapping) {
        mmap_read_unlock(mm);
        return -ENOMEM;
    }
    mapping->pages = kcalloc(page_count, sizeof(*mapping->pages), GFP_KERNEL);
    if (!mapping->pages) {
        mmap_read_unlock(mm);
        kfree(mapping);
        return -ENOMEM;
    }
    mapping->page_count = page_count;
    mapping->pinned_pages = true;
    mapping->protection = request->protection;
    mapping->maximum_protection = request->protection;
    pinned = pin_user_pages(request->source_address, page_count, gup_flags,
                            mapping->pages);
    if (pinned != page_count) {
        mmap_read_unlock(mm);
        if (pinned > 0)
            unpin_user_pages(mapping->pages, pinned);
        kfree(mapping->pages);
        kfree(mapping);
        return pinned < 0 ? (int)pinned : -EFAULT;
    }
    mmap_read_unlock(mm);

    INIT_LIST_HEAD(&mapping->node);
    INIT_WORK(&mapping->release_work, whisky_upper_release_work);
    refcount_set(&mapping->refs, 1);
    mapping->notifier.ops = &whisky_upper_notifier_ops;
    mmap_write_lock(mm);
    mutex_lock(&whisky_mapping_mutex);
    if (whisky_find_upper_locked(mm)) {
        mutex_unlock(&whisky_mapping_mutex);
        mmap_write_unlock(mm);
        whisky_free_upper_pages(mapping);
        kfree(mapping);
        return -EALREADY;
    }
    mutex_unlock(&whisky_mapping_mutex);
    result = whisky_build_upper_mapping(mm, mapping);
    if (result) {
        mmap_write_unlock(mm);
        whisky_free_upper_pages(mapping);
        kfree(mapping);
        return result;
    }
    result = __mmu_notifier_register(&mapping->notifier, mm);
    if (result) {
        whisky_clear_upper_mapping(mapping);
        whisky_free_upper_pages(mapping);
        mmap_write_unlock(mm);
        kfree(mapping);
        return result;
    }
    mutex_lock(&whisky_mapping_mutex);
    list_add_tail(&mapping->node, &whisky_upper_mappings);
    atomic_inc(&whisky_upper_mapping_count);
    mutex_unlock(&whisky_mapping_mutex);
    mmap_write_unlock(mm);
    on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                          cpu_online_mask);
    request->upper_address = mapping->address;
    return 0;
}

static int whisky_upper_unmap(struct mm_struct *mm)
{
    struct whisky_upper_mapping *mapping;

    mutex_lock(&whisky_mapping_mutex);
    mapping = whisky_find_upper_locked(mm);
    if (mapping)
        refcount_inc(&mapping->refs);
    mutex_unlock(&whisky_mapping_mutex);
    if (!mapping)
        return -ENOENT;
    mmu_notifier_unregister(&mapping->notifier, mm);
    whisky_upper_mapping_put(mapping);
    return 0;
}

static int whisky_upper_protect(struct mm_struct *mm, unsigned int protection)
{
    struct whisky_upper_mapping *mapping;
    pte_t old_pte;

    if (protection != WHISKY_NTMM_PROT_READ &&
        protection != (WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_WRITE) &&
        protection != (WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_EXEC) &&
        protection != (WHISKY_NTMM_PROT_READ | WHISKY_NTMM_PROT_WRITE |
                       WHISKY_NTMM_PROT_EXEC))
        return -EINVAL;
    mmap_write_lock(mm);
    mutex_lock(&whisky_mapping_mutex);
    mapping = whisky_find_upper_locked(mm);
    if (!mapping) {
        mutex_unlock(&whisky_mapping_mutex);
        mmap_write_unlock(mm);
        return -ENOENT;
    }
    if (mapping->released ||
        (protection & ~mapping->maximum_protection)) {
        mutex_unlock(&whisky_mapping_mutex);
        mmap_write_unlock(mm);
        return -EACCES;
    }
    spin_lock(&mm->page_table_lock);
    for (unsigned int page_index = 0;
         page_index < mapping->page_count; ++page_index) {
        pte_t *ptep = (pte_t *)page_address(mapping->pte_page) +
                      pte_index(mapping->address) + page_index;
        old_pte = whisky_set_upper_protection(*ptep, protection);
        set_pte(ptep, old_pte);
    }
    mapping->protection = protection;
    spin_unlock(&mm->page_table_lock);
    mutex_unlock(&whisky_mapping_mutex);
    mmap_write_unlock(mm);
    on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                          cpu_online_mask);
    return 0;
}

static int whisky_upper_touch(struct mm_struct *mm,
                              struct whisky_ntmm_touch *touch)
{
    struct whisky_upper_mapping *mapping;
    unsigned char value;
    int result;

    mutex_lock(&whisky_mapping_mutex);
    mapping = whisky_find_upper_locked(mm);
    if (!mapping) {
        mutex_unlock(&whisky_mapping_mutex);
        return -ENOENT;
    }
    if (touch->write) {
        mutex_unlock(&whisky_mapping_mutex);
        return -EOPNOTSUPP;
    }
    if (!pte_present(*mapping->ptep)) {
        mutex_unlock(&whisky_mapping_mutex);
        return -EFAULT;
    }
    result = copy_from_kernel_nofault(&value, (void *)mapping->address, 1);
    mutex_unlock(&whisky_mapping_mutex);
    if (result)
        return -EFAULT;
    touch->observed = value;
    return 0;
}

static int whisky_query_pti(struct whisky_ntmm_info *info)
{
    struct mm_struct *mm = current->mm;
    pgd_t *kernel_pgd;
    pgd_t *user_pgd;

    if (!mm || !mm->pgd)
        return -ESRCH;

    kernel_pgd = mm->pgd;
#ifdef CONFIG_MITIGATION_PAGE_TABLE_ISOLATION
    user_pgd = kernel_to_user_pgdp(kernel_pgd);
    info->pti_enabled = 1;
#else
    user_pgd = kernel_pgd;
    info->pti_enabled = 0;
#endif
    info->kernel_pgd = (uintptr_t)kernel_pgd;
    info->user_pgd = (uintptr_t)user_pgd;
    info->shared_page_pfn = page_to_pfn(whisky_shared_pages[0]);
    info->shared_page_count = WHISKY_NTMM_SHARED_PAGE_COUNT;
    info->mapping_count = atomic_read(&whisky_mapping_count);
    info->callback_count = atomic_read(&whisky_callback_count);
    info->upper_mapping_count = atomic_read(&whisky_upper_mapping_count);
    info->l5_enabled = pgtable_l5_enabled() ? 1 : 0;
    mutex_lock(&whisky_mapping_mutex);
    {
        struct whisky_upper_mapping *mapping = whisky_find_upper_locked(mm);

        if (mapping) {
            info->upper_mapped = 1;
            info->upper_address = mapping->address;
            info->upper_pgd = (uintptr_t)mapping->pgdp;
            info->upper_p4d = (uintptr_t)mapping->p4dp;
            info->upper_pud = (uintptr_t)mapping->pudp;
            info->upper_pmd = (uintptr_t)mapping->pmdp;
            info->upper_pte = (uintptr_t)mapping->ptep;
            info->upper_pgd_value = pgd_val(*mapping->pgdp);
            info->upper_p4d_value = p4d_val(*mapping->p4dp);
            info->upper_pud_value = pud_val(*mapping->pudp);
            info->upper_pmd_value = pmd_val(*mapping->pmdp);
            info->kernel_upper_pgd_value =
                pgd_val(*pgd_offset_pgd(mm->pgd, mapping->address));
            info->kernel_upper_pgd_original_value =
                pgd_val(mapping->original_kernel_pgd);
            info->upper_pte_value = pte_val(*mapping->ptep);
            info->upper_page_count = mapping->page_count;
            info->upper_protection = (pte_write(*mapping->ptep)
                                          ? WHISKY_NTMM_PROT_WRITE : 0) |
                                     (pte_exec(*mapping->ptep)
                                          ? WHISKY_NTMM_PROT_EXEC : 0) |
                                     WHISKY_NTMM_PROT_READ;
        }
    }
    mutex_unlock(&whisky_mapping_mutex);
    return 0;
}

static struct whisky_task_context *whisky_alloc_task_context(void)
{
    struct whisky_task_context *context;

    context = kzalloc(sizeof(*context), GFP_KERNEL);
    if (!context)
        return NULL;
    mutex_init(&context->setup_lock);
    INIT_WORK(&context->unregister_work, whisky_unregister_work);
    INIT_WORK(&context->destroy_work, whisky_context_destroy_work);
    init_waitqueue_head(&context->rundown_wait);
    spin_lock_init(&context->alert_lock);
    context->alert_kernel = false;
    context->alert_user = false;
    spin_lock_init(&context->apc_lock);
    INIT_LIST_HEAD(&context->apc_queue);
    INIT_LIST_HEAD(&context->apc_entries);
    INIT_LIST_HEAD(&context->pending_irps);
    INIT_LIST_HEAD(&context->pending_irp_links);
    init_waitqueue_head(&context->io_rundown_wait);
    context->apc_state_index = 0;
    context->kernel_apc_disable = 0;
    context->special_apc_disable = 0;
    context->apc_rundown = false;
    atomic_set(&context->in_flight, 0);
    refcount_set(&context->refs, 1);
    return context;
}

static void whisky_nt_timer2_run_callback(struct whisky_nt_timer2_state *state)
{
    struct whisky_task_context *context;
    struct whisky_nt_xstate_frame frame = {};
    struct whisky_nt_image *callback_image = NULL;
    unsigned long flags;

    if (!state->routine || !whisky_image_claim_callback(state->routine,
                                                         &callback_image))
        return;
    context = whisky_alloc_task_context();
    if (!context)
        goto release_callback;
    context->process = whisky_process_get_current();
    if (!context->process) {
        whisky_context_put(context);
        goto release_callback;
    }
    context->task = current;
    if (whisky_nt_xstate_frame_begin(context, &frame)) {
        whisky_context_put(context);
        goto release_callback;
    }
    spin_lock_irqsave(&whisky_task_context_lock, flags);
    context->linked = true;
    hash_add_rcu(whisky_task_contexts, &context->node, (unsigned long)current);
    atomic64_inc(&whisky_registration_count);
    spin_unlock_irqrestore(&whisky_task_context_lock, flags);
    WRITE_ONCE(context->nt_irql, 2);
    preempt_disable();
    {
        unsigned int depth = whisky_nt_callback_enter();

        whisky_call_nt_dpc(state->routine, state->timer_object,
                           state->context, NULL, NULL);
        whisky_nt_callback_leave(depth);
    }
    WRITE_ONCE(context->nt_irql, 0);
    preempt_enable();
    whisky_nt_rundown_current_thread(context);
    whisky_remove_task_context(context);
    synchronize_rcu();
    whisky_nt_xstate_frame_end(context, &frame);
    whisky_context_put(context);
release_callback:
    whisky_image_release_callback(callback_image);
}

static void whisky_nt_system_thread_destroy(struct whisky_nt_object *object)
{
    struct whisky_nt_system_thread *thread = object->native_body;
    unsigned long flags;

    if (!thread)
        return;
    spin_lock_irqsave(&whisky_nt_system_thread_lock, flags);
    if (!list_empty(&thread->exit_node))
        list_del_init(&thread->exit_node);
    spin_unlock_irqrestore(&whisky_nt_system_thread_lock, flags);
    pr_emerg("whisky_ntmm: system thread destroy body=%px refs=%d handles=%d exit=%x task=%px\n",
             thread, refcount_read(&object->refs), atomic_read(&object->handles),
             thread->exit_status, thread->task);
    pr_info("whisky_ntmm: system thread body destroyed body=%px refs=%d handles=%d exit=%x task=%px\n",
            thread, refcount_read(&object->refs), atomic_read(&object->handles),
            thread->exit_status, thread->task);
    if (thread->callback_image)
        whisky_image_release_callback(thread->callback_image);
    if (thread->image) {
        if (thread->image_execution_user)
            atomic_dec(&thread->image->execution_users);
        whisky_image_put(thread->image);
    }
    kfree(thread);
    object->native_body = NULL;
}

static void whisky_nt_system_thread_finish(
    struct whisky_nt_system_thread *thread, u32 exit_status)
{
    struct whisky_task_context *context = thread->context;
    struct whisky_nt_xstate_frame *frame;
    struct whisky_nt_image *image = thread->image;

    thread->exit_status = exit_status;
    if (context) {
        frame = READ_ONCE(context->driver_xstate);
        whisky_nt_rundown_current_thread(context);
        if (READ_ONCE(context->linked))
            whisky_remove_task_context(context);
        if (frame)
            whisky_nt_xstate_frame_end(context, frame);
        if (context->thread_object)
            pr_emerg("whisky_ntmm: system thread context drops body=%px refs=%d\n",
                    context->thread_object->native_body,
                    refcount_read(&context->thread_object->refs));
        if (context->thread_object)
            whisky_object_put(context->thread_object);
        context->thread_object = NULL;
        thread->context = NULL;
        whisky_context_put(context);
    }
    WRITE_ONCE(thread->dispatcher.signal_state, 1);
    pr_emerg("whisky_ntmm: system thread signals body=%px refs=%d handles=%d\n",
            thread, refcount_read(&thread->object->refs),
            atomic_read(&thread->object->handles));
    wake_up_all(whisky_nt_event_wait_queue(&thread->dispatcher));
    if (image) {
        if (thread->image_execution_user)
            atomic_dec(&image->execution_users);
        thread->image_execution_user = false;
        whisky_image_put(image);
        thread->image = NULL;
    }
    whisky_image_release_callback(thread->callback_image);
    thread->callback_image = NULL;
    complete_all(&thread->started_completion);
}

static int whisky_nt_system_thread_main(void *opaque)
{
    struct whisky_nt_system_thread *thread = opaque;
    struct whisky_task_context *context;
    struct whisky_nt_xstate_frame frame = {};
    int status;

    if (kthread_should_stop()) {
        thread->start_status = WHISKY_NT_STATUS_CANCELLED;
        complete_all(&thread->started_completion);
        atomic_dec(&thread->image->execution_users);
        thread->image_execution_user = false;
        whisky_image_put(thread->image);
        thread->image = NULL;
        whisky_image_release_callback(thread->callback_image);
        thread->callback_image = NULL;
        return -ECANCELED;
    }

    context = whisky_alloc_task_context();
    if (!context) {
        thread->start_status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        complete_all(&thread->started_completion);
        atomic_dec(&thread->image->execution_users);
        thread->image_execution_user = false;
        whisky_image_put(thread->image);
        thread->image = NULL;
        whisky_image_release_callback(thread->callback_image);
        thread->callback_image = NULL;
        return -ENOMEM;
    }
    context->process = whisky_process_get_current();
    if (!context->process) {
        whisky_context_put(context);
        thread->start_status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        complete_all(&thread->started_completion);
        atomic_dec(&thread->image->execution_users);
        thread->image_execution_user = false;
        whisky_image_put(thread->image);
        thread->image = NULL;
        whisky_image_release_callback(thread->callback_image);
        thread->callback_image = NULL;
        return -ENOMEM;
    }
    context->task = current;
    context->thread_object = whisky_object_get(thread->object);
    if (!context->thread_object) {
        whisky_context_put(context);
        thread->context = NULL;
        thread->start_status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        complete_all(&thread->started_completion);
        atomic_dec(&thread->image->execution_users);
        thread->image_execution_user = false;
        whisky_image_put(thread->image);
        thread->image = NULL;
        whisky_image_release_callback(thread->callback_image);
        thread->callback_image = NULL;
        return -ENOMEM;
    }
    thread->context = context;
    thread->task = current;
    status = whisky_nt_xstate_frame_begin(context, &frame);
    if (status) {
        thread->start_status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        thread->context = NULL;
        whisky_object_put(context->thread_object);
        context->thread_object = NULL;
        whisky_context_put(context);
        complete_all(&thread->started_completion);
        atomic_dec(&thread->image->execution_users);
        thread->image_execution_user = false;
        whisky_image_put(thread->image);
        thread->image = NULL;
        whisky_image_release_callback(thread->callback_image);
        thread->callback_image = NULL;
        return status;
    }
    spin_lock(&whisky_task_context_lock);
    context->linked = true;
    hash_add_rcu(whisky_task_contexts, &context->node, (unsigned long)current);
    atomic64_inc(&whisky_registration_count);
    spin_unlock(&whisky_task_context_lock);
    thread->start_status = WHISKY_NT_STATUS_SUCCESS;
    thread->started = true;
    complete_all(&thread->started_completion);
    whisky_call_nt_system_thread_start(thread->start_routine,
                                      thread->start_context);
    whisky_nt_system_thread_finish(thread, WHISKY_NT_STATUS_SUCCESS);
    return 0;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_PsCreateSystemThread(
    unsigned long *thread_handle, u32 desired_access,
    const struct whisky_nt_object_attributes_header *object_attributes,
    unsigned long process_handle, void *client_id, void *start_routine,
    void *start_context)
{
    struct whisky_nt_image *callback_image = NULL;
    struct whisky_nt_image *driver_image = NULL;
    struct whisky_nt_system_thread *thread;
    struct whisky_nt_object *thread_object = NULL;
    struct task_struct *task = NULL;
    unsigned long handle = 0;
    unsigned long handle_status = WHISKY_NT_STATUS_SUCCESS;
    struct {
        unsigned long process_id;
        unsigned long thread_id;
    } client_ids;
    u32 status;

    pr_emerg("whisky_ntmm: PsCreateSystemThread start=%px handle_out=%px client_id=%px\n",
            start_routine, thread_handle, client_id);

    whisky_nt_xstate_suspend();
    if (thread_handle && whisky_copy_to_kernel_nofault(
            thread_handle, &(unsigned long){0}, sizeof(*thread_handle))) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto out;
    }
    if (client_id && whisky_copy_to_kernel_nofault(
            client_id, &((typeof(client_ids)){0}), sizeof(client_ids))) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto out;
    }
    if (!start_routine || process_handle) {
        status = process_handle ? WHISKY_NT_STATUS_INVALID_HANDLE :
                                  WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    if (object_attributes) {
        u32 attributes_length;

        if (copy_from_kernel_nofault(&attributes_length,
                                     &object_attributes->length,
                                     sizeof(attributes_length))) {
            status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
            goto out;
        }
        if (attributes_length < sizeof(*object_attributes)) {
            status = WHISKY_NT_STATUS_INVALID_PARAMETER;
            goto out;
        }
    }
    driver_image = whisky_find_image_containing_get(
        (unsigned long)start_routine);
    if (!driver_image) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto out;
    }
    if (!whisky_image_claim_callback(start_routine, &callback_image)) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto release_driver_image;
    }
    thread = kzalloc(sizeof(*thread), GFP_KERNEL);
    if (!thread) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto release_callback_image;
    }
    if (!whisky_image_get(driver_image)) {
        kfree(thread);
        status = WHISKY_NT_STATUS_DELETE_PENDING;
        goto release_callback_image;
    }
    thread->object = NULL;
    thread->image = driver_image;
    thread->start_routine = start_routine;
    thread->start_context = start_context;
    thread->callback_image = callback_image;
    callback_image = NULL;
    init_completion(&thread->started_completion);
    thread->dispatcher.type = 6;
    thread->dispatcher.size = 0x600;
    thread->dispatcher.signal_state = 0;
    INIT_LIST_HEAD(&thread->dispatcher.waiters);
    INIT_LIST_HEAD(&thread->dispatcher.mutant_list);
    thread_object = whisky_alloc_native_object(WHISKY_NT_OBJECT_THREAD,
                                                thread, sizeof(*thread), NULL);
    if (!thread_object) {
        whisky_image_release_callback(thread->callback_image);
        whisky_image_put(thread->image);
        kfree(thread);
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto release_driver_image;
    }
    thread->object = thread_object;
    thread_object->native_destroy = whisky_nt_system_thread_destroy;
    INIT_LIST_HEAD(&thread->exit_node);
    mutex_lock(&whisky_nt_native_lock);
    whisky_publish_native_object_locked(thread_object);
    mutex_unlock(&whisky_nt_native_lock);
    pr_emerg("whisky_ntmm: system thread created object=%px body=%px refs=%d\n",
            thread_object, thread, refcount_read(&thread_object->refs));
    if (!whisky_object_get(thread_object)) {
        callback_image = thread->callback_image;
        thread->callback_image = NULL;
        whisky_image_release_callback(callback_image);
        thread->image_execution_user = false;
        whisky_object_put(thread_object);
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto release_driver_image;
    }
    atomic_inc(&driver_image->execution_users);
    thread->image_execution_user = true;
    task = kthread_create(whisky_nt_system_thread_main, thread,
                          "whisky-nt-system");
    if (IS_ERR(task)) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        task = NULL;
        callback_image = thread->callback_image;
        thread->callback_image = NULL;
        whisky_image_release_callback(callback_image);
        whisky_object_put(thread_object); /* thread reference */
        whisky_object_put(thread_object); /* creator reference */
        goto release_driver_image;
    }
    thread->task = task;
    thread->running_reference = true;
    spin_lock(&whisky_nt_system_thread_lock);
    list_add_tail(&thread->exit_node, &whisky_nt_system_threads);
    spin_unlock(&whisky_nt_system_thread_lock);
    if (thread_handle) {
        handle = whisky_open_object_handle(&whisky_kernel_handles,
                                            thread_object,
                                            desired_access ?: 0x1fffff,
                                            false, false, 0,
                                            &handle_status);
        if (!handle) {
            kthread_stop(task);
            whisky_object_put(thread_object); /* creator reference */
            status = handle_status;
            goto release_driver_image;
        }
        pr_emerg("whisky_ntmm: system thread opened handle=%lx refs=%d handles=%d\n",
                handle, refcount_read(&thread_object->refs),
                atomic_read(&thread_object->handles));
        handle |= WHISKY_NT_HANDLE_KERNEL_MASK;
    }
    if (thread_handle && whisky_copy_to_kernel_nofault(
            thread_handle, &handle, sizeof(handle))) {
        /* The created system thread remains valid even when the output probe
         * fails, matching the target's partial-creation behavior. */
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    } else {
        status = WHISKY_NT_STATUS_SUCCESS;
    }
    if (client_id) {
        client_ids.process_id = task_tgid_nr(current);
        client_ids.thread_id = task_pid_nr(task);
        whisky_copy_to_kernel_nofault(client_id, &client_ids,
                                      sizeof(client_ids));
    }
    wake_up_process(task);
    whisky_object_put(thread_object); /* creator reference */
release_callback_image:
    whisky_image_release_callback(callback_image);
release_driver_image:
    whisky_image_put(driver_image);
    whisky_nt_xstate_resume();
    return status;
out:
    whisky_nt_xstate_resume();
    return status;
}

static __noreturn void WHISKY_NT_MS_ABI whisky_nt_PsTerminateSystemThread(
    u32 exit_status)
{
    struct whisky_task_context *context;
    struct whisky_nt_system_thread *thread;

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    thread = context && context->thread_object ?
             context->thread_object->native_body : NULL;
    rcu_read_unlock();
    if (!thread)
        whisky_nt_bugcheck(0x20, (unsigned long)current);
    whisky_nt_system_thread_finish(thread, exit_status);
    do_exit(exit_status);
}

static int whisky_nt_pnp_worker_main(void *unused)
{
    struct whisky_task_context *context = whisky_alloc_task_context();
    struct whisky_nt_xstate_frame frame = {};
    unsigned long flags;
    int status = -ENOMEM;

    if (!context)
        goto ready;
    context->process = whisky_process_get_current();
    if (!context->process)
        goto ready;
    status = whisky_nt_xstate_frame_begin(context, &frame);
    if (status)
        goto ready;
    context->task = current;
    spin_lock_irqsave(&whisky_task_context_lock, flags);
    WRITE_ONCE(context->linked, true);
    hash_add_rcu(whisky_task_contexts, &context->node, (unsigned long)current);
    atomic64_inc(&whisky_registration_count);
    spin_unlock_irqrestore(&whisky_task_context_lock, flags);
    whisky_nt_xstate_suspend();
ready:
    whisky_nt_pnp_worker_status = status;
    complete(&whisky_nt_pnp_worker_ready);
    if (!status) {
        while (!kthread_should_stop()) {
            s64 generation = atomic64_read(&whisky_nt_pnp_queue_generation);

            whisky_nt_pnp_dispatch_events(false);
            whisky_nt_file_teardown_drain();
            wait_event(whisky_nt_pnp_event_wait, kthread_should_stop() ||
                       generation != atomic64_read(&whisky_nt_pnp_queue_generation));
        }
        whisky_nt_pnp_dispatch_events(true);
        whisky_nt_file_teardown_drain();
        whisky_nt_rundown_current_thread(context);
        whisky_nt_dispatch_owner_exit(NULL, current);
        whisky_nt_xstate_frame_end(context, &frame);
        whisky_remove_task_context(context);
        synchronize_rcu();
    }
    if (context)
        whisky_context_put(context);
    return status;
}

static void whisky_nt_pnp_stop_worker(void)
{
    kthread_stop(whisky_nt_pnp_worker);
    put_task_struct(whisky_nt_pnp_worker);
    whisky_nt_pnp_worker = NULL;
}

static int whisky_nt_pnp_start_worker(void)
{
    struct task_struct *worker;

    worker = kthread_create(whisky_nt_pnp_worker_main, NULL, "whisky-nt-pnp");
    if (IS_ERR(worker))
        return PTR_ERR(worker);
    get_task_struct(worker);
    whisky_nt_pnp_worker = worker;
    wake_up_process(worker);
    wait_for_completion(&whisky_nt_pnp_worker_ready);
    if (whisky_nt_pnp_worker_status)
        whisky_nt_pnp_stop_worker();
    return whisky_nt_pnp_worker_status;
}

static int whisky_ntmm_open(struct inode *inode, struct file *file)
{
    struct whisky_task_context *context;

    (void)inode;
    if (!whisky_shared_pages[0])
        return -ENODEV;
    context = whisky_alloc_task_context();
    if (!context)
        return -ENOMEM;
    context->authorized = capable(CAP_SYS_ADMIN);
    file->private_data = context;
    return 0;
}

static int whisky_ntmm_release(struct inode *inode, struct file *file)
{
    (void)inode;
    whisky_unregister_file_context(file);
    return 0;
}

static void whisky_vma_close(struct vm_area_struct *vma)
{
    struct whisky_task_context *context = vma->vm_private_data;

    if (context && vma->vm_pgoff == WHISKY_NTMM_GATEWAY_PGOFF) {
        mutex_lock(&context->setup_lock);
        if (context->gateway_mm == vma->vm_mm &&
            context->gateway_start == vma->vm_start) {
            if (context->linked) {
                WRITE_ONCE(context->accepting, false);
                refcount_inc(&context->refs);
                if (!queue_work(whisky_nt_object_wq, &context->unregister_work))
                    whisky_context_put(context);
            }
            mmdrop(context->gateway_mm);
            context->gateway_mm = NULL;
            context->gateway_start = 0;
            context->gateway_end = 0;
        }
        mutex_unlock(&context->setup_lock);
        whisky_context_put(context);
    }
    atomic_dec(&whisky_mapping_count);
    module_put(THIS_MODULE);
}

static const struct vm_operations_struct whisky_vm_ops = {
    .close = whisky_vma_close,
};

static int whisky_ntmm_mmap(struct file *file, struct vm_area_struct *vma)
{
    unsigned long length = vma->vm_end - vma->vm_start;
    struct whisky_task_context *context = file->private_data;
    struct page *page;
    bool gateway = vma->vm_pgoff == WHISKY_NTMM_GATEWAY_PGOFF;
    int result;

    if (length != PAGE_SIZE)
        return -EINVAL;
    if (gateway) {
        if (!context || vma->vm_flags & VM_WRITE)
            return -EACCES;
        mutex_lock(&context->setup_lock);
        if (context->gateway_mm) {
            mutex_unlock(&context->setup_lock);
            return -EBUSY;
        }
        page = whisky_gateway_page;
    } else {
        if (vma->vm_pgoff >= WHISKY_NTMM_SHARED_PAGE_COUNT ||
            !whisky_shared_pages[vma->vm_pgoff])
            return -EINVAL;
        page = whisky_shared_pages[vma->vm_pgoff];
    }
    if (!try_module_get(THIS_MODULE))
        goto module_unavailable;

    // PFNMAP VMAs on this kernel do not reliably invoke vm_ops->open during
    // fork.  Keep the initial probe out of child address spaces until a
    // dedicated clone/lifetime contract is implemented.
    vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY);
    if (gateway) {
        vm_flags_clear(vma, VM_MAYWRITE);
        vma->vm_page_prot = PAGE_READONLY_EXEC;
    }
    vma->vm_ops = &whisky_vm_ops;
    vma->vm_private_data = gateway ? context : NULL;
    result = remap_pfn_range(vma, vma->vm_start,
                             page_to_pfn(page),
                             PAGE_SIZE, vma->vm_page_prot);
    if (result) {
        vma->vm_ops = NULL;
        vma->vm_private_data = NULL;
        module_put(THIS_MODULE);
        if (gateway)
            mutex_unlock(&context->setup_lock);
        return result;
    }
    if (gateway) {
        context->gateway_start = vma->vm_start;
        context->gateway_end = vma->vm_end;
        context->gateway_mm = current->mm;
        mmgrab(context->gateway_mm);
        refcount_inc(&context->refs);
        mutex_unlock(&context->setup_lock);
    }
    atomic_inc(&whisky_mapping_count);
    return 0;

module_unavailable:
    if (gateway)
        mutex_unlock(&context->setup_lock);
    return -ENODEV;
}

static long whisky_ntmm_ioctl_impl(struct file *file, unsigned int command,
                                   unsigned long argument)
{
    struct whisky_ntmm_info info;
    struct whisky_task_context *context = file->private_data;
    int result;

    switch (command) {
    case WHISKY_NTMM_XSTATE_HANDOFF: {
        u8 __aligned(64) state[896] = {0};
        u8 pattern[32] __aligned(32) = {
            0x57, 0x48, 0x53, 0x4b, 0x59, 0x2d, 0x59, 0x4d,
            0x4d, 0x2d, 0x58, 0x53, 0x41, 0x56, 0x45, 0x00,
            0x59, 0x4d, 0x4d, 0x36, 0x2d, 0x52, 0x45, 0x53,
            0x54, 0x4f, 0x52, 0x45, 0x2d, 0x50, 0x41, 0x53,
        };
        u8 observed[32] __aligned(32) = {0};
        struct whisky_ntmm_xstate_test test;
        int previous_cpu = -1;

        if (!boot_cpu_has(X86_FEATURE_XSAVE) ||
            !boot_cpu_has(X86_FEATURE_AVX))
            return -EOPNOTSUPP;
        if (copy_from_user(&test, (void __user *)argument, sizeof(test)))
            return -EFAULT;
        if (!test.iterations || test.iterations > 4096 || test.reserved)
            return -EINVAL;
        test.migrations = 0;
        test.mismatches = 0;
        for (u32 index = 0; index < test.iterations; ++index) {
            int saved_cpu;
            int resumed_cpu;

            kernel_fpu_begin_mask(KFPU_MXCSR);
            whisky_xstate_load_ymm6(pattern);
            whisky_xstate_save(state);
            saved_cpu = raw_smp_processor_id();
            kernel_fpu_end();
            schedule_timeout_interruptible(msecs_to_jiffies(1));
            resumed_cpu = raw_smp_processor_id();
            if (saved_cpu != resumed_cpu)
                ++test.migrations;
            if (previous_cpu >= 0 && previous_cpu != resumed_cpu)
                ++test.migrations;
            previous_cpu = resumed_cpu;
            kernel_fpu_begin_mask(KFPU_MXCSR);
            whisky_xstate_restore(state);
            whisky_xstate_store_ymm6(observed);
            kernel_fpu_end();
            if (memcmp(pattern, observed, sizeof(pattern)))
                ++test.mismatches;
        }
        if (copy_to_user((void __user *)argument, &test, sizeof(test)))
            return -EFAULT;
        return test.mismatches ? -EIO : 0;
    }
    case WHISKY_NTMM_QUERY:
        memset(&info, 0, sizeof(info));
        result = whisky_query_pti(&info);
        if (result)
            return result;
        return copy_to_user((void __user *)argument, &info, sizeof(info))
            ? -EFAULT : 0;
    case WHISKY_NTMM_FLUSH:
        atomic_set(&whisky_callback_count, 0);
        on_each_cpu_cond_mask(NULL, whisky_tlb_callback, NULL, true,
                              cpu_online_mask);
        return 0;
    case WHISKY_NTMM_UPPER_MAP:
        return current->mm ? whisky_upper_map(current->mm) : -ESRCH;
    case WHISKY_NTMM_UPPER_PROTECT: {
        __u32 protection;

        if (copy_from_user(&protection, (void __user *)argument,
                           sizeof(protection)))
            return -EFAULT;
        return current->mm ? whisky_upper_protect(current->mm, protection) : -ESRCH;
    }
    case WHISKY_NTMM_UPPER_TOUCH: {
        struct whisky_ntmm_touch touch;

        if (copy_from_user(&touch, (void __user *)argument, sizeof(touch)))
            return -EFAULT;
        result = current->mm ? whisky_upper_touch(current->mm, &touch) : -ESRCH;
        if (result)
            return result;
        return copy_to_user((void __user *)argument, &touch, sizeof(touch))
            ? -EFAULT : 0;
    }
    case WHISKY_NTMM_UPPER_UNMAP:
        return current->mm ? whisky_upper_unmap(current->mm) : -ESRCH;
    case WHISKY_NTMM_UPPER_MIRROR: {
        struct whisky_ntmm_mirror mirror;

        if (copy_from_user(&mirror, (void __user *)argument, sizeof(mirror)))
            return -EFAULT;
        result = current->mm ? whisky_upper_mirror(current->mm, &mirror) : -ESRCH;
        if (result)
            return result;
        return copy_to_user((void __user *)argument, &mirror, sizeof(mirror))
            ? -EFAULT : 0;
    }
    case WHISKY_NTMM_REGISTER: {
        struct whisky_ntmm_registration request;

        if (copy_from_user(&request, (void __user *)argument,
                           sizeof(request)))
            return -EFAULT;
        result = whisky_register_current(file, &request);
        if (result)
            return result;
        if (copy_to_user((void __user *)argument, &request, sizeof(request))) {
            whisky_unregister_context(file->private_data);
            return -EFAULT;
        }
        return 0;
    }
    case WHISKY_NTMM_UNREGISTER:
        if (!file->private_data)
            return -EINVAL;
        if (((struct whisky_task_context *)file->private_data)->task != current)
            return -EPERM;
        whisky_unregister_context(file->private_data);
        return 0;
    case WHISKY_NTMM_PE_LOAD: {
        struct whisky_ntmm_pe_load request;
        struct whisky_ntmm_pe_load response;
        struct whisky_task_context *context = file->private_data;

        if (!context || !context->authorized)
            return -EPERM;
        if (copy_from_user(&request, (void __user *)argument,
                           sizeof(request)))
            return -EFAULT;
        result = whisky_load_nt_image(&request, &response);
        if (result)
            return result;
        if (copy_to_user((void __user *)argument, &response,
                         sizeof(response))) {
            whisky_unload_nt_image(response.image_id);
            return -EFAULT;
        }
        return result;
    }
    case WHISKY_NTMM_PE_UNLOAD: {
        u64 image_id;
        struct whisky_task_context *context = file->private_data;

        if (!context || !context->authorized)
            return -EPERM;
        if (copy_from_user(&image_id, (void __user *)argument,
                           sizeof(image_id)))
            return -EFAULT;
        return whisky_unload_nt_image(image_id);
    }
    case WHISKY_NTMM_DRIVER_START: {
        struct whisky_ntmm_driver_start request;
        struct whisky_task_context *context = file->private_data;
        struct whisky_nt_image *image;
        struct whisky_nt_object *driver_object_ref = NULL;
        struct whisky_nt_driver_object_layout *driver = NULL;
        struct whisky_nt_kernel_unicode_string registry_string = {0};
        struct whisky_nt_xstate_frame frame = {0};
        u16 *driver_name = NULL;
        u16 *registry_name = NULL;
        u16 driver_name_length = 0;
        u16 registry_name_length = 0;
        u32 status;
        int entry_result;
        int frame_result;
        unsigned int preempt_before_entry;
        unsigned int softirq_before_entry;
        bool interrupts_disabled_before_entry;

        if (!context || !context->authorized || context->task != current)
            return -EPERM;
        if (copy_from_user(&request, (void __user *)argument,
                           sizeof(request)))
            return -EFAULT;
        if (request.reserved || !request.image_id || !request.driver_name)
            return -EINVAL;
        image = whisky_find_image_get(request.image_id);
        if (!image)
            return -ENOENT;
        if (!image->kernel_image || !image->executable ||
            image->unresolved_imports || !image->entry_executable ||
            image->entry_rva >= image->mapped_size) {
            whisky_image_put(image);
            return -EOPNOTSUPP;
        }
        result = whisky_copy_unicode_string(request.driver_name,
                                            &driver_name,
                                            &driver_name_length);
        if (result)
            goto driver_start_out_image;
        if (request.registry_path) {
            result = whisky_copy_unicode_string_ex(request.registry_path,
                                                   &registry_name,
                                                   &registry_name_length,
                                                   true);
            if (result)
                goto driver_start_out_name;
        }
        status = whisky_create_driver_object(image, driver_name,
                                             driver_name_length,
                                             (u8 *)image->mapping +
                                                 image->entry_rva,
                                             &driver,
                                             &driver_object_ref);
        if (status != WHISKY_NT_STATUS_SUCCESS) {
            result = status == WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES
                         ? -ENOMEM : status == WHISKY_NT_STATUS_OBJECT_NAME_COLLISION
                                         ? -EEXIST : -EINVAL;
            goto driver_start_out_registry;
        }
        whisky_nt_initialize_io_policy();
        whisky_nt_initialize_memory_policy();
        kfree(driver_name);
        driver_name = NULL;
        registry_string.length = registry_name_length;
        registry_string.maximum_length = registry_name_length + sizeof(u16);
        registry_string.buffer = registry_name;
        preempt_before_entry = preempt_count();
        softirq_before_entry = softirq_count();
        interrupts_disabled_before_entry = irqs_disabled();
        frame_result = whisky_nt_xstate_frame_begin(context, &frame);
        if (frame_result) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            result = frame_result;
            goto driver_start_out_object;
        }
        entry_result = whisky_call_nt_driver_entry(
            driver->driver_init, driver, &registry_string);
        if ((s32)entry_result >= 0)
            whisky_nt_run_driver_reinitializations(false);
        whisky_nt_xstate_frame_end(context, &frame);
        if (preempt_count() != preempt_before_entry ||
            softirq_count() != softirq_before_entry ||
            irqs_disabled() != interrupts_disabled_before_entry)
            whisky_nt_bugcheck(0x139, (unsigned long)current);
        status = (u32)entry_result;
        if (READ_ONCE(whisky_pool_diagnostics))
            pr_info("whisky_ntmm: DriverEntry image=%s status=%08x driver=%px\n",
                    image->module_name, status, driver);
        if ((s32)entry_result < 0) {
            request.driver_object = 0;
            request.entry_status = status;
            whisky_discard_driver_object(driver_object_ref, driver, false);
            kfree(registry_name);
            return copy_to_user((void __user *)argument, &request,
                                sizeof(request)) ? -EFAULT : 0;
        }
        request.driver_object = (u64)(unsigned long)driver;
        request.entry_status = status;
        kfree(registry_name);
        if (copy_to_user((void __user *)argument, &request,
                         sizeof(request))) {
            whisky_discard_driver_object(driver_object_ref, driver, false);
            return -EFAULT;
        }
        mutex_lock(&whisky_nt_native_lock);
        driver_object_ref->native_initializing = false;
        mutex_unlock(&whisky_nt_native_lock);
        atomic64_inc(&whisky_nt_pnp_queue_generation);
        wake_up(&whisky_nt_pnp_event_wait);
        whisky_finish_driver_device_initialization(driver_object_ref);
        whisky_nt_xstate_suspend();
        flush_workqueue(whisky_nt_object_wq);
        whisky_nt_xstate_resume();
        return 0;
driver_start_out_object:
        whisky_discard_driver_object(driver_object_ref, driver, false);
        if (frame.active)
            whisky_nt_xstate_frame_end(context, &frame);
        kfree(registry_name);
        return result;
driver_start_out_registry:
        kfree(registry_name);
driver_start_out_name:
        kfree(driver_name);
driver_start_out_image:
        whisky_image_put(image);
        return result;
    }
    case WHISKY_NTMM_REGISTRY_SET: {
        struct whisky_ntmm_registry_value request;
        u16 *key_path = NULL;
        u16 *value_name = NULL;
        u8 *data = NULL;
        int result;

        if (!context || !context->authorized || context->task != current)
            return -EPERM;
        if (copy_from_user(&request, (void __user *)argument,
                           sizeof(request)))
            return -EFAULT;
        if (request.reserved0 || request.reserved1 ||
            !request.key_path || request.key_path_length == 0 ||
            (request.key_path_length & 1) || request.key_path_length > 0xfffe ||
            request.value_name_length > 0xfffe ||
            (request.value_name_length & 1) ||
            (request.data_length && !request.data))
            return -EINVAL;
        key_path = memdup_user((void __user *)(uintptr_t)request.key_path,
                               request.key_path_length);
        if (IS_ERR(key_path))
            return PTR_ERR(key_path);
        if (request.value_name_length) {
            value_name = memdup_user(
                (void __user *)(uintptr_t)request.value_name,
                request.value_name_length);
            if (IS_ERR(value_name)) {
                result = PTR_ERR(value_name);
                value_name = NULL;
                goto registry_set_out;
            }
        }
        if (request.data_length) {
            data = memdup_user((void __user *)(uintptr_t)request.data,
                               request.data_length);
            if (IS_ERR(data)) {
                result = PTR_ERR(data);
                data = NULL;
                goto registry_set_out;
            }
        }
        result = whisky_registry_set_value(key_path,
                                           request.key_path_length,
                                           value_name,
                                           request.value_name_length,
                                           request.type, data,
                                           request.data_length, NULL);
registry_set_out:
        kfree(data);
        kfree(value_name);
        kfree(key_path);
        return result;
    }
    case WHISKY_NTMM_BOOT_VOLUME: {
        struct whisky_ntmm_boot_volume boot_volume;

        if (!context || !context->authorized || context->task != current)
            return -EPERM;
        if (copy_from_user(&boot_volume, (void __user *)argument,
                           sizeof(boot_volume)))
            return -EFAULT;
        if (boot_volume.version != WHISKY_NTMM_ABI_VERSION ||
            boot_volume.initialization_phase >= 2 ||
            !boot_volume.windows_partition_number ||
            boot_volume.windows_partition_number > 255 ||
            boot_volume.windows_disk_number > 255)
            return -EINVAL;
        mutex_lock(&whisky_boot_context_lock);
        whisky_boot_initialization_phase = boot_volume.initialization_phase;
        whisky_boot_linux_major = boot_volume.linux_device_major;
        whisky_boot_linux_minor = boot_volume.linux_device_minor;
        whisky_boot_disk_number = boot_volume.windows_disk_number;
        whisky_boot_partition_number = boot_volume.windows_partition_number;
        whisky_boot_disk_signature = boot_volume.disk_signature;
        whisky_boot_partition_signature = boot_volume.partition_signature;
        whisky_boot_volume_configured = true;
        mutex_unlock(&whisky_boot_context_lock);
        pr_info("whisky_ntmm: configured NT boot volume from Linux device %u:%u as disk %u partition %u phase %u\n",
                whisky_boot_linux_major, whisky_boot_linux_minor,
                whisky_boot_disk_number, whisky_boot_partition_number,
                whisky_boot_initialization_phase);
        return 0;
    }
    case WHISKY_NTMM_BOOT_PHASE: {
        struct whisky_ntmm_boot_phase boot_phase;
        struct whisky_task_context *context = file->private_data;

        if (!context || !context->authorized || context->task != current)
            return -EPERM;
        if (copy_from_user(&boot_phase, (void __user *)argument,
                           sizeof(boot_phase)))
            return -EFAULT;
        if (boot_phase.version != WHISKY_NTMM_ABI_VERSION ||
            boot_phase.reserved)
            return -EINVAL;
        boot_phase.status = whisky_nt_hal_run_boot_phase(boot_phase.phase);
        return copy_to_user((void __user *)argument, &boot_phase,
                            sizeof(boot_phase)) ? -EFAULT : 0;
    }
    case WHISKY_NTMM_EM_DATABASE: {
        struct whisky_ntmm_em_database database;
        void *data;

        if (!context || !context->authorized || context->task != current)
            return -EPERM;
        if (copy_from_user(&database, (void __user *)argument,
                           sizeof(database)))
            return -EFAULT;
        if (database.reserved || !database.data || !database.length ||
            database.length > 4 * 1024 * 1024)
            return -EINVAL;
        data = memdup_user((const void __user *)(unsigned long)database.data,
                           database.length);
        if (IS_ERR(data))
            return PTR_ERR(data);
        result = whisky_nt_em_load_database(data, database.length);
        pr_info("whisky_ntmm: EM database load status=%08x bytes=%u\n",
                result, database.length);
        if (result == WHISKY_NT_STATUS_SUCCESS) {
            result = whisky_nt_em_initialize_kernel_provider();
            pr_info("whisky_ntmm: EM kernel provider registration status=%08x\n",
                    result);
            if ((s32)result < 0)
                whisky_nt_em_reset_database();
        }
        kfree(data);
        if (result == WHISKY_NT_STATUS_SUCCESS)
            return 0;
        if (result == WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES)
            return -ENOMEM;
        if (result == WHISKY_NT_STATUS_ALREADY_REGISTERED)
            return -EALREADY;
        return -EINVAL;
    }
    case WHISKY_NTMM_BOOT_DRIVERS_COMPLETE: {
        bool already_complete;

        if (!context || !context->authorized || context->task != current)
            return -EPERM;
        mutex_lock(&whisky_boot_context_lock);
        already_complete = whisky_boot_reinitialization_complete;
        whisky_boot_reinitialization_complete = true;
        mutex_unlock(&whisky_boot_context_lock);
        if (!already_complete)
            whisky_nt_run_driver_reinitializations(true);
        return 0;
    }
    case WHISKY_NTMM_DRIVER_STOP: {
        struct whisky_ntmm_driver_stop request;
        struct whisky_task_context *context = file->private_data;
        struct whisky_nt_object *object;
        struct whisky_nt_driver_object_layout *driver;
        struct whisky_nt_xstate_frame frame = {};
        unsigned long flags;
        void *unload;


        if (!context || !context->authorized || context->task != current)
            return -EPERM;
        if (copy_from_user(&request, (void __user *)argument,
                           sizeof(request)))
            return -EFAULT;
        if (request.reserved || !request.driver_object)
            return -EINVAL;
        object = whisky_reference_native_body(
            (void *)(unsigned long)request.driver_object,
            WHISKY_NT_OBJECT_DRIVER);
        if (!object)
            return -ENOENT;
        mutex_lock(&whisky_nt_native_lock);
        if (object->native_initializing || object->native_unloading ||
            object->native_delete_pending) {
            mutex_unlock(&whisky_nt_native_lock);
            whisky_object_put(object);
            return -EBUSY;
        }
        spin_lock_irqsave(&object->dispatch_lock, flags);
        spin_lock(&whisky_nt_device_lock);
        if (whisky_driver_devices_busy_locked(object)) {
            spin_unlock(&whisky_nt_device_lock);
            spin_unlock_irqrestore(&object->dispatch_lock, flags);
            mutex_unlock(&whisky_nt_native_lock);
            whisky_object_put(object);
            return -EBUSY;
        }
        WRITE_ONCE(object->native_unloading, true);
        spin_unlock(&whisky_nt_device_lock);
        spin_unlock_irqrestore(&object->dispatch_lock, flags);
        mutex_unlock(&whisky_nt_native_lock);
        wait_event(whisky_nt_driver_rundown,
                   !atomic_read(&object->pnp_active_callbacks) &&
                   !atomic_read(&object->active_dispatches));
        if (atomic_read(&object->outstanding_dispatch_irps) ||
            atomic_read(&object->registered_irp_completions)) {
            result = -EBUSY;
            goto reopen_driver_dispatch;
        }
        driver = object->native_body;
        unload = driver->driver_unload;
        if (unload) {
            result = whisky_nt_xstate_frame_begin(context, &frame);
            if (result)
                goto reopen_driver_dispatch;
            whisky_call_nt_driver_entry(unload, driver, NULL);
            whisky_nt_xstate_frame_end(context, &frame);
            request.unload_called = 1;
        } else {
            request.unload_called = 0;
        }
        whisky_discard_driver_object(object, driver, true);
        if (copy_to_user((void __user *)argument, &request,
                         sizeof(request)))
            return -EFAULT;
        return 0;

reopen_driver_dispatch:
        mutex_lock(&whisky_nt_native_lock);
        spin_lock_irqsave(&object->dispatch_lock, flags);
        spin_lock(&whisky_nt_device_lock);
        WRITE_ONCE(object->native_unloading, false);
        spin_unlock(&whisky_nt_device_lock);
        spin_unlock_irqrestore(&object->dispatch_lock, flags);
        mutex_unlock(&whisky_nt_native_lock);
        whisky_object_put(object);
        return result;
    }
    default:
        return -ENOTTY;
    }
}

static long whisky_ntmm_ioctl(struct file *file, unsigned int command,
                              unsigned long argument)
{
    struct whisky_task_context *context;
    unsigned long flags;
    long result;

    if (command != WHISKY_NTMM_DRIVER_START && command != WHISKY_NTMM_DRIVER_STOP)
        return whisky_ntmm_ioctl_impl(file, command, argument);
    context = file->private_data;
    if (!context)
        return -EPERM;
    spin_lock_irqsave(&whisky_task_context_lock, flags);
    if (!context->linked || !READ_ONCE(context->accepting) ||
        context->task != current) {
        spin_unlock_irqrestore(&whisky_task_context_lock, flags);
        return -EPERM;
    }
    atomic_inc(&context->in_flight);
    spin_unlock_irqrestore(&whisky_task_context_lock, flags);
    result = whisky_ntmm_ioctl_impl(file, command, argument);
    atomic_dec(&context->in_flight);
    wake_up_all(&context->rundown_wait);
    return result;
}

static const struct file_operations whisky_ntmm_fops = {
    .owner = THIS_MODULE,
    .open = whisky_ntmm_open,
    .release = whisky_ntmm_release,
    .mmap = whisky_ntmm_mmap,
    .unlocked_ioctl = whisky_ntmm_ioctl,
    .llseek = noop_llseek,
};

static struct miscdevice whisky_ntmm_device = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "whisky_ntmm",
    .fops = &whisky_ntmm_fops,
    .mode = 0600,
};

static int __init whisky_ntmm_init(void)
{
    int result;

    for (unsigned int index = 0; index < WHISKY_NT_EVENT_WAIT_COUNT; ++index)
        init_waitqueue_head(&whisky_nt_event_waiters[index]);
    result = whisky_nt_dispatch_register_owner_exit();
    if (result)
        return result;
    result = whisky_nls_load_case_table();
    if (result)
        goto unregister_owner_exit;
    result = whisky_initialize_security_exports();
    if (result)
        goto unregister_owner_exit;
    whisky_nt_object_wq = alloc_workqueue("whisky_nt_object",
                                          WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
    if (!whisky_nt_object_wq)
        goto unregister_owner_exit_nomem;
    result = whisky_nt_pool_arena_create();
    if (result)
        goto destroy_object_workqueue;
    result = whisky_nt_system_ptes_init();
    if (result)
        goto destroy_pool_arena;
    result = whisky_initialize_namespace();
    if (result)
        goto destroy_system_ptes;
    result = whisky_initialize_kernel_namespace();
    if (result)
        goto destroy_root_namespace;
    {
        static const u16 registry_name[] = {
            '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y'
        };

        whisky_registry_root_key = whisky_registry_namespace_key(
            registry_name, sizeof(registry_name), true);
        if (!whisky_registry_root_key) {
            result = -ENOMEM;
            goto destroy_registry_namespace;
        }
        whisky_object_put(whisky_registry_root_key);
        whisky_registry_root_key = NULL;
    }
    xa_init_flags(&whisky_kernel_handles.entries, XA_FLAGS_ALLOC);
    mutex_init(&whisky_kernel_handles.lock);
    whisky_kernel_handles.next_index = 1;
    result = whisky_initialize_gateway_page();
    if (result)
        goto destroy_registry_namespace;
    for (unsigned int index = 0; index < WHISKY_NTMM_SHARED_PAGE_COUNT; ++index) {
        whisky_shared_pages[index] = alloc_page(GFP_KERNEL | __GFP_ZERO);
        if (!whisky_shared_pages[index]) {
            while (index != 0) {
                --index;
                __free_page(whisky_shared_pages[index]);
                whisky_shared_pages[index] = NULL;
            }
            __free_page(whisky_gateway_page);
            whisky_gateway_page = NULL;
            result = -ENOMEM;
            goto destroy_kernel_handles;
        }
    }
    result = whisky_lookup_sud_target();
    if (result)
        goto free_shared_pages;
    result = ftrace_set_filter_ip(&whisky_sud_ops, whisky_sud_target, 0, 1);
    if (result)
        goto free_shared_pages;
    result = register_ftrace_function(&whisky_sud_ops);
    if (result) {
        ftrace_free_filter(&whisky_sud_ops);
        goto free_shared_pages;
    }
    result = whisky_register_thread_exit();
    if (result)
        goto unregister_sud;
    result = register_die_notifier(&whisky_nt_die_notifier_block);
    if (result)
        goto unregister_thread_exit;
    result = whisky_register_page_fault_oops_hook();
    if (result)
        goto unregister_die_notifier;
    result = whisky_nt_pnp_start_worker();
    if (result)
        goto unregister_page_fault_oops_hook;
    result = misc_register(&whisky_ntmm_device);
    if (result)
        goto stop_pnp_worker;
    WRITE_ONCE(whisky_wmi_registration_ready, true);
    pr_info("whisky_ntmm: loaded, shared PFN=%lu\n",
            page_to_pfn(whisky_shared_pages[0]));
    return 0;

stop_pnp_worker:
    whisky_nt_pnp_stop_worker();
unregister_page_fault_oops_hook:
    whisky_unregister_page_fault_oops_hook();
unregister_die_notifier:
    unregister_die_notifier(&whisky_nt_die_notifier_block);
unregister_thread_exit:
    whisky_unregister_thread_exit();
unregister_sud:
    unregister_ftrace_function(&whisky_sud_ops);
    ftrace_free_filter(&whisky_sud_ops);
free_shared_pages:
    for (unsigned int index = 0; index < WHISKY_NTMM_SHARED_PAGE_COUNT; ++index) {
        if (!whisky_shared_pages[index])
            continue;
        __free_page(whisky_shared_pages[index]);
        whisky_shared_pages[index] = NULL;
    }
    __free_page(whisky_gateway_page);
    whisky_gateway_page = NULL;
destroy_kernel_handles:
    xa_destroy(&whisky_kernel_handles.entries);
destroy_registry_namespace:
    whisky_registry_namespace_cleanup();
    whisky_destroy_kernel_namespace();
    whisky_drain_object_namespace();
destroy_root_namespace:
    whisky_object_put(whisky_nt_root);
    whisky_nt_root = NULL;
destroy_system_ptes:
    whisky_nt_system_ptes_destroy();
destroy_pool_arena:
    whisky_nt_pool_arena_destroy();
    flush_workqueue(whisky_nt_object_wq);
    destroy_workqueue(whisky_nt_object_wq);
    whisky_nt_object_wq = NULL;
    goto unregister_owner_exit;

destroy_object_workqueue:
    destroy_workqueue(whisky_nt_object_wq);
    whisky_nt_object_wq = NULL;
    goto unregister_owner_exit;

unregister_owner_exit_nomem:
    result = -ENOMEM;
unregister_owner_exit:
    kfree(whisky_nls_upcase);
    whisky_nt_dispatch_unregister_owner_exit();
    return result;
}

static void __exit whisky_ntmm_exit(void)
{
    struct whisky_upper_mapping *mapping;

    whisky_unregister_page_fault_oops_hook();
    unregister_die_notifier(&whisky_nt_die_notifier_block);
    misc_deregister(&whisky_ntmm_device);
    flush_workqueue(whisky_nt_object_wq);
    whisky_unregister_thread_exit();
    whisky_nt_dispatch_unregister_owner_exit();
    whisky_etw_cleanup();
    unregister_ftrace_function(&whisky_sud_ops);
    ftrace_free_filter(&whisky_sud_ops);
    for (;;) {
        mutex_lock(&whisky_mapping_mutex);
        if (list_empty(&whisky_upper_mappings)) {
            mutex_unlock(&whisky_mapping_mutex);
            break;
        }
        mapping = list_first_entry(&whisky_upper_mappings,
                                   struct whisky_upper_mapping, node);
        refcount_inc(&mapping->refs);
        mutex_unlock(&whisky_mapping_mutex);
        mmu_notifier_unregister(&mapping->notifier, mapping->mm);
        whisky_upper_mapping_put(mapping);
    }
    wait_event(whisky_release_work_wait,
               atomic_read(&whisky_release_work_count) == 0);
    mutex_lock(&whisky_mapping_mutex);
    if (atomic_read(&whisky_mapping_count) != 0)
        pr_warn("whisky_ntmm: mappings remain during module removal: %d\n",
                atomic_read(&whisky_mapping_count));
    mutex_unlock(&whisky_mapping_mutex);
    for (unsigned int index = 0; index < WHISKY_NTMM_SHARED_PAGE_COUNT; ++index) {
        if (!whisky_shared_pages[index])
            continue;
        __free_page(whisky_shared_pages[index]);
        whisky_shared_pages[index] = NULL;
    }
    if (whisky_gateway_page) {
        __free_page(whisky_gateway_page);
        whisky_gateway_page = NULL;
    }
    whisky_unload_all_nt_section_views();
    whisky_nt_pnp_cleanup(NULL);
    whisky_discard_all_driver_objects();
    whisky_nt_resource_cleanup_image(NULL);
    whisky_wmi_registration_cleanup();
    whisky_nt_timer2_cleanup_image(NULL);
    whisky_bugcheck_callback_unregister_image(NULL);
    whisky_destroy_kernel_namespace();
    whisky_nt_pnp_stop_worker();
    whisky_nt_em_reset_database();
    whisky_unload_all_nt_images();
    whisky_nt_hal_cleanup();
    whisky_seh_cleanup();
    whisky_registry_namespace_cleanup();
    whisky_destroy_handles(&whisky_kernel_handles);
    whisky_drain_object_namespace();
    whisky_object_put(whisky_nt_root);
    whisky_nt_root = NULL;
    /* Destructors can drop the final image reference and enqueue an RCU
     * callback. Drain those producers before waiting for callbacks that queue
     * image reclamation work onto this module-owned workqueue. */
    flush_workqueue(whisky_nt_object_wq);
    do {
        rcu_barrier();
        flush_workqueue(whisky_nt_object_wq);
    } while (atomic_read(&whisky_nt_deferred_image_frees));
    whisky_nt_system_ptes_destroy();
    whisky_nt_pool_cleanup();
    whisky_nt_pool_arena_destroy();
    destroy_workqueue(whisky_nt_object_wq);
    whisky_nt_object_wq = NULL;
    kfree(whisky_nls_upcase);
    pr_info("whisky_ntmm: unloaded\n");
}

module_init(whisky_ntmm_init);
module_exit(whisky_ntmm_exit);

MODULE_DESCRIPTION("Whisky NT native-address foundation probe");
MODULE_AUTHOR("Whisky project");
MODULE_LICENSE("GPL");
