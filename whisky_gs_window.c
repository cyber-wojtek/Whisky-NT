// SPDX-License-Identifier: GPL-2.0
#include <linux/cpu.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/vmalloc.h>
#include <asm/msr.h>
#include <asm/tlbflush.h>

#include "whisky_gs_window.h"

static void *whisky_gs_reservation;
static struct page **whisky_gs_pages;
static unsigned int whisky_gs_page_count;

static void whisky_gs_flush(void *unused)
{
    __flush_tlb_global();
}

static int whisky_gs_unmap_pte(pte_t *pte, unsigned long address, void *unused)
{
    pte_clear(current->active_mm, address, pte);
    return 0;
}

static int whisky_gs_map_pte(pte_t *pte, unsigned long address, void *data)
{
    struct page ***next = data;

    set_pte_at(current->active_mm, address, pte,
               mk_pte(*(*next)++, PAGE_KERNEL));
    return 0;
}

bool whisky_gs_window_available(void)
{
    return READ_ONCE(whisky_gs_reservation) != NULL;
}

void *whisky_gs_window_for_cpu(unsigned int cpu)
{
    return (void *)per_cpu_offset(cpu);
}

void *whisky_gs_window_current(void)
{
    return whisky_gs_window_for_cpu(raw_smp_processor_id());
}

static void whisky_gs_check_base(void *data)
{
    bool *mismatch = data;
    unsigned long gs;

    rdmsrq(MSR_GS_BASE, gs);
    if (gs != (unsigned long)whisky_gs_window_current())
        WRITE_ONCE(*mismatch, true);
}

void whisky_gs_window_destroy(void)
{
    if (whisky_gs_reservation) {
        vunmap(whisky_gs_reservation);
        vm_unmap_aliases();
        whisky_gs_reservation = NULL;
    }
    while (whisky_gs_page_count)
        __free_page(whisky_gs_pages[--whisky_gs_page_count]);
    kvfree(whisky_gs_pages);
    whisky_gs_pages = NULL;
}

int whisky_gs_window_init(size_t size)
{
    unsigned long first = ULONG_MAX, end = 0;
    unsigned long address, length, count;
    unsigned int cpu, index = 0;
    unsigned int pages_per_cpu = PAGE_ALIGN(size) >> PAGE_SHIFT;
    struct page **placeholder_pages;
    struct page *placeholder;
    bool mismatch = false;
    int result = -ENOMEM;

    size = PAGE_ALIGN(size);
    for_each_possible_cpu(cpu) {
        unsigned long base = per_cpu_offset(cpu);
        unsigned int other;

        /* The normal embedded first chunk puts GSBASE in the direct map.
         * Stock Linux's percpu_alloc=page puts it in vmalloc space. */
        if (offset_in_page(base) || !is_vmalloc_addr((void *)base) ||
            !is_vmalloc_addr((void *)(base + size - 1)))
            return -EOPNOTSUPP;
        for_each_possible_cpu(other) {
            unsigned long next = per_cpu_offset(other);

            if (next >= base && next - base < size + PAGE_SIZE && cpu != other)
                return -EOPNOTSUPP;
        }
        first = min(first, base);
        end = max(end, base + size + PAGE_SIZE);
    }
    cpus_read_lock();
    on_each_cpu_cond_mask(NULL, whisky_gs_check_base, &mismatch, true,
                         cpu_online_mask);
    cpus_read_unlock();
    if (READ_ONCE(mismatch))
        return -EOPNOTSUPP;
    length = end - VMALLOC_START;
    count = length >> PAGE_SHIFT;
    if (count > UINT_MAX || count > totalram_pages())
        return -E2BIG;

    placeholder = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!placeholder)
        return -ENOMEM;
    placeholder_pages = kvmalloc_array(count, sizeof(*placeholder_pages),
                                       GFP_KERNEL);
    if (!placeholder_pages)
        goto free_placeholder;
    for (unsigned long page = 0; page < count; ++page)
        placeholder_pages[page] = placeholder;
    whisky_gs_reservation = vmap(placeholder_pages, count, VM_MAP, PAGE_KERNEL_RO);
    address = (unsigned long)whisky_gs_reservation;
    if (address > first) {
        /* A lazy vmap free may keep a lower range out of the allocator. */
        vunmap(whisky_gs_reservation);
        whisky_gs_reservation = NULL;
        vm_unmap_aliases();
        whisky_gs_reservation = vmap(placeholder_pages, count, VM_MAP,
                                     PAGE_KERNEL_RO);
        address = (unsigned long)whisky_gs_reservation;
    }
    kvfree(placeholder_pages);
    if (!address)
        goto free_placeholder;

    /* Touch only addresses owned by our successful vmap reservation. */
    if (first < address || end - address > length) {
        pr_info("whisky_ntmm: GS span unavailable: reservation starts %lu bytes above vmalloc base, first window offset %lu\n",
                address - VMALLOC_START, first - VMALLOC_START);
        result = -ENOSPC;
        goto free_window;
    }
    result = apply_to_page_range(current->active_mm, address, length,
                                 whisky_gs_unmap_pte, NULL);
    if (result)
        goto free_window;
    on_each_cpu_cond_mask(NULL, whisky_gs_flush, NULL, true, cpu_online_mask);
    __free_page(placeholder);
    placeholder = NULL;

    whisky_gs_pages = kvmalloc_array(pages_per_cpu * num_possible_cpus(),
                                     sizeof(*whisky_gs_pages), GFP_KERNEL);
    if (!whisky_gs_pages) {
        result = -ENOMEM;
        goto free_window;
    }
    for_each_possible_cpu(cpu) {
        struct page **next = &whisky_gs_pages[index];

        for (unsigned int page = 0; page < pages_per_cpu; ++page) {
            struct page *backing = alloc_page(GFP_KERNEL | __GFP_ZERO);

            if (!backing) {
                result = -ENOMEM;
                goto free_window;
            }
            whisky_gs_pages[whisky_gs_page_count++] = backing;
        }
        result = apply_to_page_range(current->active_mm, per_cpu_offset(cpu),
                                     size, whisky_gs_map_pte, &next);
        if (result)
            goto free_window;
        index += pages_per_cpu;
    }
    on_each_cpu_cond_mask(NULL, whisky_gs_flush, NULL, true, cpu_online_mask);
    pr_info("whisky_ntmm: mapped %u GS windows of %zu bytes on stock Linux\n",
            num_possible_cpus(), size);
    return 0;

free_window:
    whisky_gs_window_destroy();
free_placeholder:
    if (placeholder)
        __free_page(placeholder);
    return result;
}
