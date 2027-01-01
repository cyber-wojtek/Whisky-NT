#define _GNU_SOURCE
#include "whisky_ntmm.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/prctl.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/ucontext.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NT_CLOSE 0x0fUL
#define NT_YIELD_EXECUTION 0x46UL
#define NT_CREATE_DIRECTORY_OBJECT 0xa7UL
#define NT_CREATE_SECTION 0x4aUL
#define NT_MAP_VIEW_OF_SECTION 0x28UL
#define NT_UNMAP_VIEW_OF_SECTION 0x2aUL
#define STATUS_INVALID_HANDLE 0xc0000008UL
#define STATUS_OBJECT_NAME_COLLISION 0xc0000035UL
#define STATUS_OBJECT_NAME_NOT_FOUND 0xc0000034UL
#define STATUS_OBJECT_PATH_NOT_FOUND 0xc000003aUL
#define STATUS_NO_YIELD_PERFORMED 0x40000024UL
#define STATUS_NOT_IMPLEMENTED 0xc000025eUL

static volatile unsigned char *selector_pointer;
static __thread volatile unsigned char *thread_selector_pointer;
static volatile sig_atomic_t test_stage;
static volatile sig_atomic_t signal_count;
static __thread volatile uintptr_t diagnostic_gateway;
static volatile uint32_t diagnostic_stop_result;

static void fail(const char *operation)
{
    if (thread_selector_pointer)
        *thread_selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
    else if (selector_pointer)
        *selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
    perror(operation);
    exit(EXIT_FAILURE);
}

static void on_sigsys(int signal_number, siginfo_t *info, void *context)
{
    (void)signal_number;
    (void)info;
    (void)context;
    ++signal_count;
    if (thread_selector_pointer)
        *thread_selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
    else
        *selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
}

static void on_sigsegv(int signal_number, siginfo_t *info, void *context)
{
    static const char digits[] = "0123456789abcdef";
    char report[] = "SIGSEGV stage=00 addr=0x0000000000000000 rip=0x0000000000000000 gw=0x0000000000000000 off=0x0000000000000000 stop=0x00000000 rsp=0x0000000000000000\n";
    char signal_report[] = "signal=00 code=00000000\n";
    ucontext_t *machine = context;
    uintptr_t address = (uintptr_t)info->si_addr;
    uintptr_t instruction = (uintptr_t)machine->uc_mcontext.gregs[REG_RIP];
    uintptr_t gateway = diagnostic_gateway;
    uintptr_t stack_pointer = (uintptr_t)machine->uc_mcontext.gregs[REG_RSP];
    unsigned int index;

    (void)signal_number;
    report[14] = (char)('0' + (test_stage / 10) % 10);
    report[15] = (char)('0' + test_stage % 10);
    for (index = 0; index < sizeof(uintptr_t) * 2; ++index) {
        unsigned int shift = (sizeof(uintptr_t) * 2 - index - 1) * 4;
        report[24 + index] = digits[(address >> shift) & 0xf];
        report[47 + index] = digits[(instruction >> shift) & 0xf];
        report[69 + index] = digits[(gateway >> shift) & 0xf];
        report[92 + index] = digits[((instruction - gateway) >> shift) & 0xf];
        report[131 + index] = digits[(stack_pointer >> shift) & 0xf];
    }
    for (index = 0; index < sizeof(diagnostic_stop_result) * 2; ++index) {
        unsigned int shift = (sizeof(diagnostic_stop_result) * 2 - index - 1) * 4;
        report[116 + index] = digits[(diagnostic_stop_result >> shift) & 0xf];
    }
    if (thread_selector_pointer)
        *thread_selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
    write(STDERR_FILENO, report, sizeof(report) - 1);
    signal_report[7] = digits[(signal_number >> 4) & 0xf];
    signal_report[8] = digits[signal_number & 0xf];
    for (index = 0; index < sizeof(info->si_code) * 2; ++index) {
        unsigned int shift = (sizeof(info->si_code) * 2 - index - 1) * 4;
        signal_report[15 + index] = digits[((unsigned int)info->si_code >> shift) & 0xf];
    }
    write(STDERR_FILENO, signal_report, sizeof(signal_report) - 1);
    _exit(128 + SIGSEGV);
}

static long call_gateway(void *address, long number, long a1, long a2, long a3,
                        long a4, long a5, long a6)
{
    typedef long (*gateway_fn)(long, long, long, long, long, long, long);

    return ((gateway_fn)address)(number, a1, a2, a3, a4, a5, a6);
}

static void trace_gateway(void *gateway, const char *message, size_t length)
{
    (void)length;
    length = strlen(message);
    (void)call_gateway(gateway, SYS_write, STDERR_FILENO,
                      (long)(uintptr_t)message, (long)length, 0, 0, 0);
}

static void select_control_set(int fd, void *gateway, uint32_t number)
{
    static const uint16_t path[] = u"\\Registry\\Machine\\System\\Select";
    static const uint16_t name[] = u"Current";
    struct whisky_ntmm_registry_value value = {
        .key_path = (uintptr_t)path,
        .key_path_length = sizeof(path) - sizeof(path[0]),
        .value_name = (uintptr_t)name,
        .value_name_length = sizeof(name) - sizeof(name[0]),
        .type = 4,
        .data = (uintptr_t)&number,
        .data_length = sizeof(number),
    };

    long result = call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                               (long)(uintptr_t)&value, 0, 0, 0);

    if (result != 0) {
        char diagnostic[128];
        int length = snprintf(diagnostic, sizeof(diagnostic),
                              "select control set failed rc=%ld errno=%d\n",
                              result, errno);

        if (length > 0)
            trace_gateway(gateway, diagnostic, (size_t)length);
        fail("select control set");
    }
}

static void stage_registry_semantics(int fd, void *gateway, int test_nls)
{
    static const uint16_t memory_management_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
    static const uint16_t disable_paging_name[] = u"DisablePagingExecutive";
    static const uint32_t disable_paging = 0;
    static const uint16_t key_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','C','o','n','t','r','o','l','S','e','t','0','0','1',
        '\\','S','e','r','v','i','c','e','s','\\','R','e','g','i','s','t','r','y','S','e','m','a','n','t','i','c'
    };
    static const uint16_t child_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','C','o','n','t','r','o','l','S','e','t','0','0','1',
        '\\','S','e','r','v','i','c','e','s','\\','R','e','g','i','s','t','r','y','S','e','m','a','n','t','i','c',
        '\\','C','h','i','l','d'
    };
    static const uint16_t user_key_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','U','s','e','r','\\',
        '.','D','e','f','a','u','l','t','\\','R','e','g','i','s','t','r','y',
        'S','e','m','a','n','t','i','c'
    };
    static const uint16_t dword_name[] = {'D','w','o','r','d'};
    static const uint16_t dword_upper_name[] = {'D','W','O','R','D'};
    static const uint16_t nls_name[] = {0x0142};
    static const uint16_t string_name[] = {'S','t','r','i','n','g'};
    static const uint16_t binary_name[] = {'B','i','n','a','r','y'};
    static const uint16_t expand_name[] = {'E','x','p','a','n','d'};
    static const uint16_t multi_name[] = {'M','u','l','t','i'};
    static const uint16_t big_endian_name[] = {'B','i','g','E','n','d','i','a','n'};
    static const uint16_t link_name[] = {'L','i','n','k'};
    static const uint16_t full_resource_name[] = {
        'F','u','l','l','R','e','s','o','u','r','c','e'
    };
    static const uint16_t empty_name[] = {'E','m','p','t','y'};
    static const uint16_t child_value_name[] = {'V','a','l','u','e'};
    static const uint16_t user_value_name[] = {'U','s','e','r','V','a','l','u','e'};
    static const uint32_t dword = 0x2468ace0;
    static const uint32_t child_value = 0x11223344;
    static const uint32_t user_value = 0x55667788;
    static const uint8_t binary[] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const uint16_t string[] = {'h','e','l','l','o',0};
    static const uint16_t expand[] = {'%','P','A','T','H','%',0};
    static const uint16_t multi[] = {'o','n','e',0,'t','w','o',0,0};
    static const uint8_t big_endian[] = {0x12, 0x34, 0x56, 0x78};
    static const uint16_t link[] = {'x','y',0};
    static const uint8_t full_resource[] = {0x91,0x82,0x73,0x64,0x55,0x46,0x37,0x28};
    struct registry_seed {
        const uint16_t *path;
        uint32_t path_size;
        const uint16_t *name;
        uint32_t name_size;
        uint32_t type;
        const void *data;
        uint32_t data_size;
    } seeds[] = {
        {memory_management_path, sizeof(memory_management_path),
         disable_paging_name, sizeof(disable_paging_name), 4,
         &disable_paging, sizeof(disable_paging)},
        {key_path, sizeof(key_path), dword_name, sizeof(dword_name), 4,
         &child_value, sizeof(child_value)},
        {key_path, sizeof(key_path), dword_upper_name,
         sizeof(dword_upper_name), 4,
         &dword, sizeof(dword)},
        {key_path, sizeof(key_path), string_name, sizeof(string_name), 1,
         string, sizeof(string)},
        {key_path, sizeof(key_path), binary_name, sizeof(binary_name), 3,
         binary, sizeof(binary)},
        {key_path, sizeof(key_path), expand_name, sizeof(expand_name), 2,
         expand, sizeof(expand)},
        {key_path, sizeof(key_path), multi_name, sizeof(multi_name), 7,
         multi, sizeof(multi)},
        {key_path, sizeof(key_path), big_endian_name, sizeof(big_endian_name), 5,
         big_endian, sizeof(big_endian)},
        {key_path, sizeof(key_path), link_name, sizeof(link_name), 6,
         link, sizeof(link)},
        {key_path, sizeof(key_path), full_resource_name,
         sizeof(full_resource_name), 9, full_resource, sizeof(full_resource)},
        {key_path, sizeof(key_path), empty_name, sizeof(empty_name), 1,
         NULL, 0},
        {child_path, sizeof(child_path), child_value_name,
         sizeof(child_value_name), 4, &child_value, sizeof(child_value)},
        {child_path, sizeof(child_path), dword_name,
         sizeof(dword_name), 4, &child_value, sizeof(child_value)},
        {user_key_path, sizeof(user_key_path), user_value_name,
         sizeof(user_value_name), 4, &user_value, sizeof(user_value)},
        {key_path, sizeof(key_path), nls_name, sizeof(nls_name), 4,
         &dword, sizeof(dword)},
    };

    select_control_set(fd, gateway, 1);
    size_t seed_count = sizeof(seeds) / sizeof(seeds[0]) - !test_nls;
    for (size_t index = 0; index < seed_count; ++index) {
        struct whisky_ntmm_registry_value value = {
            .key_path = (uintptr_t)seeds[index].path,
            .key_path_length = seeds[index].path_size,
            .value_name = (uintptr_t)seeds[index].name,
            .value_name_length = seeds[index].name_size,
            .type = seeds[index].type,
            .data = (uintptr_t)seeds[index].data,
            .data_length = seeds[index].data_size,
        };

        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                         (long)(uintptr_t)&value, 0, 0, 0) != 0)
            fail("seed registry semantics");
    }
}

static void mutate_registry_extended_types(int fd, void *gateway)
{
    static const uint16_t key_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','C','o','n','t','r','o','l','S','e','t','0','0','1',
        '\\','S','e','r','v','i','c','e','s','\\','R','e','g','i','s','t','r','y','S','e','m','a','n','t','i','c'
    };
    static const uint16_t big_name[] = {'B','i','g','E','n','d','i','a','n'};
    static const uint16_t link_name[] = {'L','i','n','k'};
    static const uint16_t resource_name[] = {
        'F','u','l','l','R','e','s','o','u','r','c','e'
    };
    static const uint8_t big_endian[] = {0xde,0xad,0xbe,0xef};
    static const uint16_t link[] = {'z','w',0};
    static const uint8_t full_resource[] = {0x08,0x07,0x06,0x05,0x04,0x03,0x02,0x01};
    const struct whisky_ntmm_registry_value values[] = {
        {(uintptr_t)key_path, sizeof(key_path), 0,
         (uintptr_t)big_name, sizeof(big_name), 5,
         (uintptr_t)big_endian, sizeof(big_endian), 0},
        {(uintptr_t)key_path, sizeof(key_path), 0,
         (uintptr_t)link_name, sizeof(link_name), 6,
         (uintptr_t)link, sizeof(link), 0},
        {(uintptr_t)key_path, sizeof(key_path), 0,
         (uintptr_t)resource_name, sizeof(resource_name), 9,
         (uintptr_t)full_resource, sizeof(full_resource), 0},
    };

    for (size_t index = 0; index < sizeof(values) / sizeof(values[0]);
         ++index) {
        struct whisky_ntmm_registry_value value = values[index];

        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_REGISTRY_SET,
                         (long)(uintptr_t)&value, 0, 0, 0) != 0)
            fail("mutate Registry type 5/6/9 value");
    }
}

static long call_ntdll_stub(void *address, long argument)
{
    register long result asm("rax");

    asm volatile("mov %[argument], %%rcx\n\t"
                 "call *%[address]"
                 : "=a"(result)
                 : [argument] "r"(argument), [address] "r"(address)
                 : "rcx", "r10", "r11", "memory");
    return result;
}

static long call_ntdll_stub3(void *address, long argument1, long argument2,
                             long argument3)
{
    register long result asm("rax");

    asm volatile("mov %[argument1], %%rcx\n\t"
                 "mov %[argument2], %%rdx\n\t"
                 "mov %[argument3], %%r8\n\t"
                 "call *%[address]"
                 : "=a"(result)
                 : [argument1] "r"(argument1), [argument2] "r"(argument2),
                   [argument3] "r"(argument3), [address] "r"(address)
                 : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory");
    return result;
}

static long call_ntdll_stub4(void *address, long argument1, long argument2,
                             long argument3, long argument4)
{
    register long result asm("rax");

    asm volatile("mov %[argument1], %%rcx\n\t"
                 "mov %[argument2], %%rdx\n\t"
                 "mov %[argument3], %%r8\n\t"
                 "mov %[argument4], %%r9\n\t"
                 "call *%[address]"
                 : "=a"(result)
                 : [argument1] "r"(argument1), [argument2] "r"(argument2),
                   [argument3] "r"(argument3), [argument4] "r"(argument4),
                   [address] "r"(address)
                 : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory");
    return result;
}

static long call_ntcreate_section(void *address, uint64_t *handle,
                                  unsigned long access, void *attributes,
                                  int64_t *maximum_size,
                                  unsigned long page_protection,
                                  unsigned long allocation_attributes,
                                  unsigned long file_handle)
{
    register long result asm("rax");
    unsigned long arguments[] = {
        (uintptr_t)handle, access, (uintptr_t)attributes,
        (uintptr_t)maximum_size, page_protection,
        allocation_attributes, file_handle,
    };

    asm volatile("mov %[arguments], %%r12\n\t"
                 "sub $0x58, %%rsp\n\t"
                 "mov 0(%%r12), %%rcx\n\t"
                 "mov 8(%%r12), %%rdx\n\t"
                 "mov 16(%%r12), %%r8\n\t"
                 "mov 24(%%r12), %%r9\n\t"
                 "mov 32(%%r12), %%r10\n\t"
                 "mov %%r10, 0x20(%%rsp)\n\t"
                 "mov 40(%%r12), %%r10\n\t"
                 "mov %%r10, 0x28(%%rsp)\n\t"
                 "mov 48(%%r12), %%r10\n\t"
                 "mov %%r10, 0x30(%%rsp)\n\t"
                 "call *%[address]\n\t"
                 "add $0x58, %%rsp"
                 : "=a"(result)
                 : [address] "b"(address), [arguments] "r"(arguments)
                 : "rcx", "rdx", "r8", "r9", "r10", "r11", "r12",
                   "memory", "cc");
    return result;
}

static long call_ntmap_view(void *address, uint64_t section_handle,
                            unsigned long process_handle,
                            unsigned long *base_address,
                            unsigned long zero_bits,
                            unsigned long commit_size,
                            uint64_t *section_offset,
                            unsigned long *view_size,
                            unsigned long inherit_disposition,
                            unsigned long allocation_type,
                            unsigned long protection)
{
    register long result asm("rax");
    unsigned long arguments[] = {
        section_handle, process_handle, (uintptr_t)base_address, zero_bits,
        commit_size, (uintptr_t)section_offset, (uintptr_t)view_size,
        inherit_disposition, allocation_type, protection,
    };

    asm volatile("mov %[arguments], %%r12\n\t"
                 "sub $0x58, %%rsp\n\t"
                 "mov 0(%%r12), %%rcx\n\t"
                 "mov 8(%%r12), %%rdx\n\t"
                 "mov 16(%%r12), %%r8\n\t"
                 "mov 24(%%r12), %%r9\n\t"
                 "mov 32(%%r12), %%r10\n\t"
                 "mov %%r10, 0x20(%%rsp)\n\t"
                 "mov 40(%%r12), %%r10\n\t"
                 "mov %%r10, 0x28(%%rsp)\n\t"
                 "mov 48(%%r12), %%r10\n\t"
                 "mov %%r10, 0x30(%%rsp)\n\t"
                 "mov 56(%%r12), %%r10\n\t"
                 "mov %%r10, 0x38(%%rsp)\n\t"
                 "mov 64(%%r12), %%r10\n\t"
                 "mov %%r10, 0x40(%%rsp)\n\t"
                 "mov 72(%%r12), %%r10\n\t"
                 "mov %%r10, 0x48(%%rsp)\n\t"
                 "call *%[address]\n\t"
                 "add $0x58, %%rsp"
                 : "=a"(result)
                 : [address] "b"(address), [arguments] "r"(arguments)
                 : "rcx", "rdx", "r8", "r9", "r10", "r11", "r12",
                   "memory", "cc");
    return result;
}

static int read_exact(int fd, void *buffer, size_t size, off_t offset)
{
    return pread(fd, buffer, size, offset) == (ssize_t)size ? 0 : -1;
}

static int pe_rva_to_offset(int fd, off_t section_table, uint16_t section_count,
                            uint32_t rva, off_t *file_offset)
{
    for (uint16_t index = 0; index < section_count; ++index) {
        unsigned char section[40];
        uint32_t virtual_size;
        uint32_t virtual_address;
        uint32_t raw_size;
        uint32_t raw_offset;

        if (read_exact(fd, section, sizeof(section),
                       section_table + (off_t)index * sizeof(section)) != 0)
            return -1;
        memcpy(&virtual_size, section + 8, sizeof(virtual_size));
        memcpy(&virtual_address, section + 12, sizeof(virtual_address));
        memcpy(&raw_size, section + 16, sizeof(raw_size));
        memcpy(&raw_offset, section + 20, sizeof(raw_offset));
        const uint32_t covered = virtual_size > raw_size ? virtual_size : raw_size;
        if (rva >= virtual_address && rva - virtual_address < covered) {
            const uint32_t delta = rva - virtual_address;
            if (delta >= raw_size)
                return -1;
            *file_offset = (off_t)raw_offset + delta;
            return 0;
        }
    }
    return -1;
}

static off_t find_pe_export(int fd, const char *wanted)
{
    uint32_t pe_offset;
    uint16_t section_count;
    uint16_t optional_size;
    uint32_t export_rva;
    off_t export_offset;
    off_t section_table;
    unsigned char header[24];
    unsigned char optional[120];
    unsigned char export_directory[40];
    uint32_t function_count;
    uint32_t name_count;
    uint32_t functions_rva;
    uint32_t names_rva;
    uint32_t ordinals_rva;

    if (read_exact(fd, &pe_offset, sizeof(pe_offset), 0x3c) != 0 ||
        read_exact(fd, header, sizeof(header), pe_offset) != 0 ||
        memcmp(header, "PE\0\0", 4) != 0)
        return -1;
    memcpy(&section_count, header + 6, sizeof(section_count));
    memcpy(&optional_size, header + 20, sizeof(optional_size));
    if (optional_size < sizeof(optional) ||
        read_exact(fd, optional, sizeof(optional), pe_offset + 24) != 0)
        return -1;
    memcpy(&export_rva, optional + 112, sizeof(export_rva));
    section_table = (off_t)pe_offset + 24 + optional_size;
    if (pe_rva_to_offset(fd, section_table, section_count,
                         export_rva, &export_offset) != 0 ||
        read_exact(fd, export_directory, sizeof(export_directory),
                   export_offset) != 0)
        return -1;
    memcpy(&function_count, export_directory + 20, sizeof(function_count));
    memcpy(&name_count, export_directory + 24, sizeof(name_count));
    memcpy(&functions_rva, export_directory + 28, sizeof(functions_rva));
    memcpy(&names_rva, export_directory + 32, sizeof(names_rva));
    memcpy(&ordinals_rva, export_directory + 36, sizeof(ordinals_rva));

    off_t functions_offset;
    off_t names_offset;
    off_t ordinals_offset;
    if (pe_rva_to_offset(fd, section_table, section_count,
                         functions_rva, &functions_offset) != 0 ||
        pe_rva_to_offset(fd, section_table, section_count,
                         names_rva, &names_offset) != 0 ||
        pe_rva_to_offset(fd, section_table, section_count,
                         ordinals_rva, &ordinals_offset) != 0)
        return -1;

    for (uint32_t index = 0; index < name_count; ++index) {
        uint32_t name_rva;
        uint16_t ordinal;
        char name[64];
        off_t name_offset;

        if (read_exact(fd, &name_rva, sizeof(name_rva),
                       names_offset + (off_t)index * sizeof(name_rva)) != 0 ||
            pe_rva_to_offset(fd, section_table, section_count,
                             name_rva, &name_offset) != 0 ||
            pread(fd, name, sizeof(name), name_offset) <= 0)
            return -1;
        name[sizeof(name) - 1] = '\0';
        if (strcmp(name, wanted) != 0)
            continue;
        if (read_exact(fd, &ordinal, sizeof(ordinal),
                       ordinals_offset + (off_t)index * sizeof(ordinal)) != 0 ||
            ordinal >= function_count)
            return -1;
        uint32_t function_rva;
        if (read_exact(fd, &function_rva, sizeof(function_rva),
                       functions_offset + (off_t)ordinal * sizeof(function_rva)) != 0)
            return -1;
        off_t function_offset;
        if (pe_rva_to_offset(fd, section_table, section_count,
                             function_rva, &function_offset) != 0)
            return -1;
        return function_offset;
    }
    return -1;
}

static void *map_ntdll_export(int fd, const char *name)
{
    const off_t export_offset = find_pe_export(fd, name);
    const off_t page_offset = export_offset & ~(off_t)4095;
    void *page;

    if (export_offset < 0)
        return MAP_FAILED;
    page = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE,
                fd, page_offset);
    if (page == MAP_FAILED)
        return MAP_FAILED;
    return (unsigned char *)page + (export_offset - page_offset);
}

struct nt_object_attributes {
    uint32_t length;
    uint32_t padding;
    uint64_t root_directory;
    uint64_t object_name;
    uint32_t attributes;
    uint32_t padding2;
    uint64_t security_descriptor;
    uint64_t security_quality_of_service;
};

struct nt_unicode_string {
    uint16_t length;
    uint16_t maximum_length;
    uint32_t padding;
    uint64_t buffer;
};

typedef uint32_t (__attribute__((ms_abi)) *nt_query_value_key_fn)(
    uint64_t, const struct nt_unicode_string *, uint32_t, void *, uint32_t,
    uint32_t *);
typedef uint32_t (__attribute__((ms_abi)) *nt_enumerate_value_key_fn)(
    uint64_t, uint32_t, uint32_t, void *, uint32_t, uint32_t *);
typedef uint32_t (__attribute__((ms_abi)) *nt_set_value_key_fn)(
    uint64_t, const struct nt_unicode_string *, uint32_t, uint32_t,
    const void *, uint32_t);
typedef uint32_t (__attribute__((ms_abi)) *nt_delete_value_key_fn)(
    uint64_t, const struct nt_unicode_string *);

struct test_token_privileges {
    uint32_t count;
    struct {
        uint32_t low;
        int32_t high;
        uint32_t attributes;
    } entries[2];
};

typedef uint32_t (__attribute__((ms_abi)) *nt_adjust_privileges_fn)(
    uint64_t, uint8_t, const struct test_token_privileges *, uint32_t,
    struct test_token_privileges *, uint32_t *);

static int check_token_privilege_adjustment(void *open_token, void *close,
                                            nt_adjust_privileges_fn adjust,
                                            void *open_key,
                                            struct nt_object_attributes *attrs)
{
    struct test_token_privileges request = {2, {{8, 0, 2}, {63, 0, 2}}};
    struct test_token_privileges previous = {};
    uint32_t required = 0;
    uint64_t query = 0, full = 0, key = 0;

    if (call_ntdll_stub3(open_token, -1, 8, (long)&query) || !query ||
        call_ntdll_stub3(open_token, -1, 0x28, (long)&full) || !full)
        return 1;
    if (adjust(query, 0, &request, 0, NULL, NULL) != 0xc0000022U ||
        adjust(full, 0, &request, 4, &previous, &required) != 0xc0000023U ||
        required != 16)
        return 2;
    if (call_ntdll_stub3(open_key, (long)&key, 0x01000000, (long)attrs) !=
            0xc0000061UL || key)
        return 3;
    if (adjust(full, 0, &request, sizeof(previous), &previous, &required) !=
            0x106U || previous.count != 1 || previous.entries[0].low != 8 ||
        previous.entries[0].high || previous.entries[0].attributes ||
        required != 16)
        return 4;
    if (call_ntdll_stub3(open_key, (long)&key, 0x01000000, (long)attrs) ||
        !key || call_ntdll_stub(close, (long)key) ||
        adjust(full, 0, &previous, 0, NULL, NULL))
        return 5;
    if (call_ntdll_stub(close, (long)query) ||
        call_ntdll_stub(close, (long)full) ||
        adjust(full, 0, &request, 0, NULL, NULL) != STATUS_INVALID_HANDLE)
        return 6;
    return 0;
}

static int check_registry_value_query(nt_query_value_key_fn query,
                                      uint64_t query_handle,
                                      uint64_t write_handle)
{
    const uint16_t value_name[] = u"DWORD";
    const uint16_t absent[] = u"MissingValue";
    const uint16_t empty[] = u"Empty";
    struct nt_unicode_string name = {
        .length = sizeof(value_name),
        .maximum_length = sizeof(value_name),
        .buffer = (uintptr_t)value_name,
    };
    uint32_t output[20] __attribute__((aligned(8)));
    uint32_t required = 0;

    if (query(query_handle, &name, 0, NULL, 0, &required) != 0xc0000023U ||
        required != 22)
        return 1;
    if (query(query_handle, &name, 0, output, sizeof(output), &required) ||
        required != 22 || output[0] || output[1] != 4 || output[2] != 10 ||
        memcmp(output + 3, value_name, 10))
        return 2;
    for (uint32_t cls = 1; cls <= 3; cls += 2) {
        if (query(query_handle, &name, cls, output, sizeof(output), &required) ||
            required != 36 || output[0] || output[1] != 4 ||
            output[2] != 32 || output[3] != 4 || output[4] != 10 ||
            output[8] != 0x2468ace0U)
            return 3;
    }
    memset(output, 0, sizeof(output));
    if (query(query_handle, &name, 2, output, 14, &required) != 0x80000005U ||
        required != 16 || output[0] || output[1] != 4 || output[2] != 4 ||
        output[3] != 0xace0U)
        return 4;
    if (query(query_handle, &name, 4, output, sizeof(output), &required) ||
        required != 12 || output[0] != 4 || output[1] != 4 ||
        output[2] != 0x2468ace0U)
        return 5;
    if (query(write_handle, &name, 2, output, sizeof(output), &required) !=
            0xc0000022U ||
        query(query_handle | 0xffffffff80000000ULL, &name, 2, output,
              sizeof(output), &required) != STATUS_INVALID_HANDLE)
        return 6;
    if (query(query_handle, &name, 5, output, sizeof(output), &required) !=
            0xc000000dU ||
        query(query_handle, &name, 4, (char *)output + 1, 12, &required) !=
            0x80000002U ||
        query(query_handle, &name, 4, NULL, 12, &required) != 0xc0000005U)
        return 7;
    name.length = sizeof(absent);
    name.maximum_length = sizeof(absent);
    name.buffer = (uintptr_t)absent;
    required = 37;
    if (query(query_handle, &name, 2, output, sizeof(output), &required) !=
            0xc0000034U || required != 37)
        return 8;
    name.length = sizeof(empty);
    name.maximum_length = sizeof(empty);
    name.buffer = (uintptr_t)empty;
    if (query(query_handle, &name, 1, output, sizeof(output), &required) ||
        required != 30 || output[1] != 1 || output[2] != UINT32_MAX ||
        output[3] || output[4] != 10)
        return 9;

    static const unsigned char big_endian_data[] = {0x12, 0x34, 0x56, 0x78};
    static const unsigned char link_data[] = {'x', 0, 'y', 0, 0, 0};
    static const unsigned char full_resource_data[] = {
        0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28,
    };
    static const struct {
        const uint16_t *name;
        uint32_t name_length;
        uint32_t type;
        const unsigned char *data;
        uint32_t data_length;
    } typed_values[] = {
        {u"BigEndian", 18, 5, big_endian_data, sizeof(big_endian_data)},
        {u"Link", 8, 6, link_data, sizeof(link_data)},
        {u"FullResource", 24, 9, full_resource_data,
         sizeof(full_resource_data)},
    };

    for (size_t value_index = 0;
         value_index < sizeof(typed_values) / sizeof(typed_values[0]);
         ++value_index) {
        const typeof(typed_values[0]) *value = &typed_values[value_index];
        name.length = value->name_length;
        name.maximum_length = value->name_length;
        name.buffer = (uintptr_t)value->name;

        for (uint32_t information_class = 0; information_class <= 4;
             ++information_class) {
            uint32_t name_copy_offset = 0;
            uint32_t data_offset = 0;
            uint32_t expected_length;
            memset(output, 0, sizeof(output));
            if (information_class == 0) {
                name_copy_offset = 12;
                expected_length = 12 + value->name_length;
            } else if (information_class == 1 || information_class == 3) {
                name_copy_offset = 20;
                data_offset = (20 + value->name_length + 7U) & ~7U;
                expected_length = data_offset + value->data_length;
            } else if (information_class == 2) {
                data_offset = 12;
                expected_length = data_offset + value->data_length;
            } else {
                data_offset = 8;
                expected_length = data_offset + value->data_length;
            }
            uint32_t query_status = query(query_handle, &name,
                                          information_class, output,
                                          sizeof(output), &required);
            if (query_status != 0 || required != expected_length)
                return (int)(0xc2000000U |
                             ((uint32_t)value_index << 20) |
                             (information_class << 16) |
                             ((required & 0xffU) << 8) |
                             (query_status & 0xffU));
            if (information_class == 0) {
                if (output[1] != value->type ||
                    output[2] != value->name_length ||
                    memcmp((unsigned char *)output + name_copy_offset,
                           value->name, value->name_length))
                    return 15 + (int)value_index * 10;
            } else if (information_class == 1 || information_class == 3) {
                if (output[1] != value->type ||
                    output[2] != data_offset ||
                    output[3] != value->data_length ||
                    output[4] != value->name_length ||
                    memcmp((unsigned char *)output + name_copy_offset,
                           value->name, value->name_length) ||
                    memcmp((unsigned char *)output + data_offset,
                           value->data, value->data_length)) {
                    return 16 + (int)value_index * 10;
                }
            } else if (information_class == 2) {
                if (output[1] != value->type ||
                    output[2] != value->data_length ||
                    memcmp((unsigned char *)output + data_offset,
                           value->data, value->data_length))
                    return 17 + (int)value_index * 10;
            } else if (output[0] != value->type ||
                       output[1] != value->data_length ||
                       memcmp((unsigned char *)output + data_offset,
                              value->data, value->data_length)) {
                return 18 + (int)value_index * 10;
            }
        }
    }
    return 0;
}

static int check_registry_value_enumeration(nt_enumerate_value_key_fn enumerate,
                                            uint64_t handle)
{
    uint32_t output[24] __attribute__((aligned(8))) = {};
    uint32_t required = 0;
    const uint16_t expected_name[] = u"DWORD";
    uint32_t enum_index = UINT32_MAX;
    uint32_t end_index = 0;

    for (uint32_t index = 0; index < 64; ++index) {
        uint32_t status = enumerate(handle, index, 0, output, sizeof(output),
                                    &required);

        if (status == 0x8000001aU) {
            end_index = index;
            break;
        }
        if (status || required < 12 || required > sizeof(output))
            return 100 + index;
        if (output[1] == 4 && output[2] == 10 &&
            !memcmp(output + 3, expected_name, 10))
            enum_index = index;
    }
    if (enum_index == UINT32_MAX)
        return 200 + end_index;
    if (!end_index || enum_index >= end_index)
        return 300 + enum_index;
    if (enumerate(handle, enum_index, 1, output, sizeof(output), &required) ||
        required != 36 || output[1] != 4 || output[2] != 32 ||
        output[3] != 4 || output[4] != 10 ||
        memcmp(output + 5, expected_name, 10) ||
        output[8] != 0x2468ace0U)
        return 3;
    if (enumerate(handle, enum_index, 3, output, sizeof(output), &required) !=
        0xc000000dU)
        return 4;
    memset(output, 0, sizeof(output));
    if (enumerate(handle, enum_index, 2, output, 14, &required) !=
            0x80000005U ||
        required != 16 || output[1] != 4 || output[2] != 4 ||
        output[3] != 0xace0U)
        return 5;
    if (enumerate(handle, enum_index, 4, output, sizeof(output), &required) !=
        0xc000000dU)
        return 6;
    required = 0x12345678U;
    if (enumerate(handle, end_index, 0, output, sizeof(output), &required) !=
            0x8000001aU || required != 0x12345678U)
        return 7;
    if (enumerate(handle, 0, 4, output, sizeof(output), &required) !=
            0xc000000dU ||
        enumerate(handle, 0, 5, output, sizeof(output), &required) !=
            0xc000000dU)
        return 8;
    return 0;
}

static int check_registry_value_mutation(nt_set_value_key_fn set_value,
                                         nt_delete_value_key_fn delete_value,
                                         nt_query_value_key_fn query,
                                         uint64_t query_handle,
                                         uint64_t set_handle)
{
    const uint16_t name_buffer[] = u"NativeMutation";
    const uint16_t absent_buffer[] = u"AbsentMutation";
    const uint16_t malformed_buffer[] = u"Odd";
    const uint16_t terminated_buffer[] = u"Terminated";
    const unsigned char unaligned_buffer[] = {0, 'M', 0, 0};
    const uint32_t first_data = 0x10293847U;
    const uint32_t second_data = 0xabcdef01U;
    struct nt_unicode_string name = {
        .length = sizeof(name_buffer) - sizeof(name_buffer[0]),
        .maximum_length = sizeof(name_buffer),
        .buffer = (uintptr_t)name_buffer,
    };
    uint32_t output[8] __attribute__((aligned(8))) = {};
    uint32_t required = 0;

    if (set_value(set_handle, &name, 0, 4, &first_data, sizeof(first_data)))
        return 1;
    if (query(query_handle, &name, 2, output, sizeof(output), &required) ||
        required != 16 || output[1] != 4 || output[2] != 4 ||
        output[3] != first_data)
        return 2;
    if (set_value(query_handle, &name, 0, 4, &second_data,
                  sizeof(second_data)) != 0xc0000022U)
        return 3;
    if (set_value(set_handle, &name, 0, 3, NULL, 0))
        return 4;
    memset(output, 0, sizeof(output));
    if (query(query_handle, &name, 2, output, sizeof(output), &required) ||
        required != 12 || output[1] != 3 || output[2] || output[3])
        return 5;
    name.length = sizeof(terminated_buffer);
    name.maximum_length = sizeof(terminated_buffer);
    name.buffer = (uintptr_t)terminated_buffer;
    if (set_value(set_handle, &name, 0, 4, &first_data,
                  sizeof(first_data)))
        return 6;
    if (query(query_handle, &name, 2, output, sizeof(output), &required) ||
        required != 16 || output[1] != 4 || output[2] != 4 ||
        output[3] != first_data || delete_value(set_handle, &name))
        return 7;
    name.length = sizeof(name_buffer) - sizeof(name_buffer[0]);
    name.maximum_length = sizeof(name_buffer);
    name.buffer = (uintptr_t)name_buffer;
    if (delete_value(set_handle, &name) ||
        query(query_handle, &name, 2, output, sizeof(output), &required) !=
            0xc0000034U ||
        delete_value(set_handle, &name) != 0xc0000034U)
        return 8;
    if (set_value(set_handle, &name, 0, 4, NULL, 0x7ffff001U) !=
        0xc000000dU)
        return 9;
    if (set_value(set_handle, &name, 0, 4, NULL, sizeof(first_data)) !=
        0xc0000005U)
        return 10;
    struct nt_unicode_string oversized_name = {
        .length = 0x8000,
        .maximum_length = 0x8000,
        .buffer = 0,
    };
    if (set_value(set_handle, &oversized_name, 0, 4, &first_data,
                  sizeof(first_data)) != 0xc000000dU)
        return 11;
    struct nt_unicode_string short_maximum_name = {
        .length = sizeof(first_data),
        .maximum_length = sizeof(first_data) - sizeof(uint16_t),
        .buffer = (uintptr_t)name_buffer,
    };
    if (set_value(set_handle, &short_maximum_name, 0, 4, &first_data,
                  sizeof(first_data)) != 0xc000000dU)
        return 12;
    struct nt_unicode_string unaligned_name = {
        .length = 2,
        .maximum_length = 2,
        .buffer = (uintptr_t)(unaligned_buffer + 1),
    };
    if (set_value(set_handle, &unaligned_name, 0, 4, &first_data,
                  sizeof(first_data)) != 0x80000002U ||
        delete_value(set_handle, &unaligned_name) != 0x80000002U)
        return 13;
    struct nt_unicode_string empty_name = {};
    if (set_value(set_handle, &empty_name, 0, 4, &first_data,
                  sizeof(first_data)) ||
        query(query_handle, &empty_name, 2, output, sizeof(output), &required) ||
        output[1] != 4 || output[2] != 4 || output[3] != first_data ||
        delete_value(set_handle, &empty_name))
        return 14;
    name.length = sizeof(malformed_buffer) - 1;
    name.maximum_length = sizeof(malformed_buffer);
    name.buffer = (uintptr_t)malformed_buffer;
    if (set_value(set_handle, &name, 0, 4, &first_data, sizeof(first_data)) !=
            0xc000000dU ||
        delete_value(set_handle, &name) != 0xc000000dU)
        return 13;
    name.length = sizeof(absent_buffer) - sizeof(absent_buffer[0]);
    name.maximum_length = sizeof(absent_buffer);
    name.buffer = (uintptr_t)absent_buffer;
    if (delete_value(set_handle, &name) != 0xc0000034U)
        return 14;
    return 0;
}

struct shared_handle_test {
    void *ntclose_stub;
    void *ntopen_stub;
    const struct nt_unicode_string *stress_name;
    uint64_t handle;
    struct whisky_ntmm_driver_start *pnp_delivery;
    int pnp_delivery_ready;
    int pnp_delivery_done;
    long pnp_delivery_result;
    volatile int registered;
    volatile int stress_start;
    volatile int stress_entered;
    volatile int stress_release;
    volatile int stress_done;
    int stress_errors;
    volatile int ready;
    volatile int closed;
    volatile int finished;
    volatile int release;
    long close_status;
    int unregister_status;
};

struct migrate_nt_task {
    pid_t tid;
    pid_t controller_tid;
    int initial_cpu;
    int cpu;
    int hotplug;
    int result;
    int error;
};

static struct migrate_nt_task migration_control;

static int read_cpu0_local_timer_count(unsigned long long *count)
{
    char line[512];
    FILE *interrupts = fopen("/proc/interrupts", "r");
    int result = -ENOENT;

    if (!interrupts)
        return -errno;
    while (fgets(line, sizeof(line), interrupts)) {
        char *colon;
        char *end;

        if (!strstr(line, "Local timer interrupts"))
            continue;
        colon = strchr(line, ':');
        if (!colon)
            break;
        *count = strtoull(colon + 1, &end, 10);
        if (end != colon + 1)
            result = 0;
        break;
    }
    fclose(interrupts);
    return result;
}

static void *migrate_nt_task_while_waiting(void *opaque)
{
    struct migrate_nt_task *migration = opaque;
    const struct timespec delay = {.tv_sec = 0, .tv_nsec = 100000000};
    cpu_set_t destination;
    cpu_set_t controller_cpu;
    int online_fd = -1;
    bool cpu_was_offlined = false;

    migration->controller_tid = (pid_t)syscall(SYS_gettid);
    nanosleep(&delay, NULL);
    if (selector_pointer)
        *selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
    CPU_ZERO(&controller_cpu);
    CPU_SET(0, &controller_cpu);
    if (sched_setaffinity(0, sizeof(controller_cpu), &controller_cpu) != 0) {
        migration->result = -1;
        migration->error = errno;
        return NULL;
    }
    if (migration->hotplug) {
        static const char cpu_online_path[] =
            "/sys/devices/system/cpu/cpu1/online";
        static const char offline[] = "0\n";

        online_fd = open(cpu_online_path, O_WRONLY | O_CLOEXEC);
        if (online_fd < 0 || write(online_fd, offline, sizeof(offline) - 1) !=
                                 sizeof(offline) - 1) {
            migration->result = -1;
            migration->error = errno;
            if (online_fd >= 0)
                close(online_fd);
            return NULL;
        }
        cpu_was_offlined = true;
        close(online_fd);
    }
    CPU_ZERO(&destination);
    CPU_SET(migration->cpu, &destination);
    migration->result = sched_setaffinity(migration->tid,
                                          sizeof(destination), &destination);
    migration->error = errno;
    if (cpu_was_offlined) {
        static const char cpu_online_path[] =
            "/sys/devices/system/cpu/cpu1/online";
        static const char online[] = "1\n";
        int result;

        online_fd = open(cpu_online_path, O_WRONLY | O_CLOEXEC);
        result = online_fd < 0 ? -1 :
                 write(online_fd, online, sizeof(online) - 1) ==
                     sizeof(online) - 1 ? 0 : -1;
        migration->error = errno;
        if (online_fd >= 0)
            close(online_fd);
        if (result != 0 && migration->result == 0)
            migration->result = -1;
    }
    return NULL;
}

static void *close_shared_handle(void *opaque)
{
    struct shared_handle_test *test = opaque;
    struct whisky_ntmm_registration registration = {
        .version = WHISKY_NTMM_ABI_VERSION,
    };
    volatile unsigned char selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    void *gateway;

    thread_selector_pointer = &selector;
    test_stage = 1;
    if (fd < 0)
        goto setup_failed;
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED)
        goto setup_failed;
    diagnostic_gateway = (uintptr_t)gateway;
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector) != 0)
        goto setup_failed_gateway;
    registration.selector = (uintptr_t)&selector;
    registration.gateway_start = (uintptr_t)gateway;
    registration.gateway_end = (uintptr_t)gateway + 4096;
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &registration) != 0)
        goto setup_failed_gateway;
    test_stage = 2;
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    trace_gateway(gateway, "worker registered\n", 18);
    __atomic_store_n(&test->registered, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&test->ready, __ATOMIC_ACQUIRE) &&
           !__atomic_load_n(&test->stress_start, __ATOMIC_ACQUIRE)) {
        if (__atomic_exchange_n(&test->pnp_delivery_ready, 0,
                                __ATOMIC_ACQUIRE)) {
            test->pnp_delivery_result = call_gateway(
                gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                (long)(uintptr_t)test->pnp_delivery, 0, 0, 0);
            __atomic_store_n(&test->pnp_delivery_done, 1, __ATOMIC_RELEASE);
        }
        asm volatile("pause" ::: "memory");
    }

    if (__atomic_load_n(&test->stress_start, __ATOMIC_ACQUIRE)) {
        struct nt_object_attributes stress_attributes = {
            .length = sizeof(stress_attributes),
            .object_name = (uintptr_t)test->stress_name,
        };
        uint64_t held_handle = 0;
        long status;

        status = call_ntdll_stub3(test->ntopen_stub,
                                  (long)(uintptr_t)&held_handle, 0x000f000f,
                                  (long)(uintptr_t)&stress_attributes);
        if (status != 0 || !held_handle) {
            test->stress_errors++;
        } else {
            __atomic_store_n(&test->stress_entered, 1, __ATOMIC_RELEASE);
            while (!__atomic_load_n(&test->stress_release, __ATOMIC_ACQUIRE))
                asm volatile("pause" ::: "memory");
            if (call_ntdll_stub(test->ntclose_stub,
                                (long)held_handle) != 0)
                test->stress_errors++;
        }
        for (unsigned int index = 0; index != 256; ++index) {
            uint64_t handle = 0;

            status = call_ntdll_stub3(
                test->ntopen_stub, (long)(uintptr_t)&handle, 0x000f000f,
                (long)(uintptr_t)&stress_attributes);
            if (status == 0 && handle) {
                if (call_ntdll_stub(test->ntclose_stub, (long)handle) != 0)
                    test->stress_errors++;
                continue;
            }
            if (status == (long)STATUS_OBJECT_NAME_NOT_FOUND)
                break;
            test->stress_errors++;
            break;
        }
        __atomic_store_n(&test->stress_done, 1, __ATOMIC_RELEASE);
    }

    while (!__atomic_load_n(&test->ready, __ATOMIC_ACQUIRE))
        asm volatile("pause" ::: "memory");

    __atomic_store_n(&test->close_status,
                     call_ntdll_stub(test->ntclose_stub,
                                     (long)test->handle), __ATOMIC_RELEASE);
    test_stage = 3;
    trace_gateway(gateway, "worker NtClose returned\n", 24);
    __atomic_store_n(&test->closed, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&test->release, __ATOMIC_ACQUIRE)) {
        if (__atomic_exchange_n(&test->pnp_delivery_ready, 0,
                                __ATOMIC_ACQUIRE)) {
            test->pnp_delivery_result = call_gateway(
                gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                (long)(uintptr_t)test->pnp_delivery, 0, 0, 0);
            __atomic_store_n(&test->pnp_delivery_done, 1, __ATOMIC_RELEASE);
        }
        asm volatile("pause" ::: "memory");
    }
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    __atomic_store_n(&test->unregister_status,
                     call_gateway(gateway, SYS_ioctl, fd,
                                  WHISKY_NTMM_UNREGISTER, 0, 0, 0, 0),
                     __ATOMIC_RELEASE);
    trace_gateway(gateway, "worker unregistered\n", 20);
    const long disable_status = call_gateway(
        gateway, SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
        PR_SYS_DISPATCH_OFF, 0, 0, 0, 0);
    if (disable_status != 0)
        __atomic_store_n(&test->unregister_status, (int)disable_status,
                         __ATOMIC_RELEASE);
    trace_gateway(gateway, disable_status == 0 ?
                  "worker SUD off\n" : "worker SUD off failed\n",
                  disable_status == 0 ? 15 : 22);
    munmap(gateway, 4096);
    close(fd);
    __atomic_store_n(&test->finished, 1, __ATOMIC_RELEASE);
    return NULL;

setup_failed_gateway:
    munmap(gateway, 4096);
setup_failed:
    if (fd >= 0)
        close(fd);
    __atomic_store_n(&test->registered, -1, __ATOMIC_RELEASE);
    return NULL;
}

static void test_pnp_rundown(void *gateway, int fd, uint64_t image,
                             struct shared_handle_test *worker)
{
    static const uint16_t names[][24] = {
        u"\\Driver\\PnpPrepare", u"\\Driver\\PnpDeliver",
        u"\\Driver\\PnpUnregister",
        u"\\Driver\\PnpStop", u"\\Driver\\PnpVerifyStop",
    };
    static const uint16_t roles[] = u"PDUSV";
    struct whisky_ntmm_unicode_string driver_names[5] = {};
    struct whisky_ntmm_unicode_string registry_paths[5] = {};
    struct whisky_ntmm_driver_start starts[5] = {};
    long unregister_result;

    for (unsigned int i = 0; i < sizeof(starts) / sizeof(starts[0]); ++i) {
        while (names[i][driver_names[i].length / sizeof(uint16_t)])
            driver_names[i].length += sizeof(uint16_t);
        driver_names[i].maximum_length = driver_names[i].length + sizeof(uint16_t);
        driver_names[i].buffer = (uintptr_t)names[i];
        registry_paths[i].length = sizeof(uint16_t);
        registry_paths[i].maximum_length = sizeof(uint16_t);
        registry_paths[i].buffer = (uintptr_t)&roles[i];
        starts[i].image_id = image;
        starts[i].driver_name = (uintptr_t)&driver_names[i];
        starts[i].registry_path = (uintptr_t)&registry_paths[i];
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&starts[0], 0, 0, 0) ||
        starts[0].entry_status || !starts[0].driver_object)
        fail("prepare PnP concurrency fixture");
    trace_gateway(gateway, "PnP replay preparation passed\n", 0);
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&image, 0, 0, 0) != -EBUSY)
        fail("retain the image of a registered PnP callback");
    worker->pnp_delivery = &starts[1];
    __atomic_store_n(&worker->pnp_delivery_ready, 1, __ATOMIC_RELEASE);
    unregister_result = call_gateway(
        gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
        (long)(uintptr_t)&starts[2], 0, 0, 0);
    trace_gateway(gateway, "PnP unregister driver entry returned\n", 0);
    while (!__atomic_load_n(&worker->pnp_delivery_done, __ATOMIC_ACQUIRE))
        asm volatile("pause" ::: "memory");
    if (unregister_result || worker->pnp_delivery_result ||
        starts[1].entry_status || starts[2].entry_status ||
        !starts[1].driver_object || !starts[2].driver_object) {
        char message[200];

        snprintf(message, sizeof(message),
                 "PnP concurrency delivery=%ld/0x%x unregister=%ld/0x%x\n",
                 worker->pnp_delivery_result, starts[1].entry_status,
                 unregister_result, starts[2].entry_status);
        *selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
        dprintf(STDERR_FILENO,
                "PnP rundown details unregister=%ld deliver_ioctl=%ld deliver_entry=0x%x unregister_entry=0x%x deliver_object=%p unregister_object=%p\n",
                unregister_result, worker->pnp_delivery_result,
                starts[1].entry_status, starts[2].entry_status,
                (void *)(uintptr_t)starts[1].driver_object,
                (void *)(uintptr_t)starts[2].driver_object);
        *selector_pointer = SYSCALL_DISPATCH_FILTER_BLOCK;
        trace_gateway(gateway, message, strlen(message));
        fail("PnP cross-task callback rundown");
    }
    trace_gateway(gateway, "PnP replay assertion passed\n", 0);
    for (unsigned int i = 3; i > 0; --i) {
        struct whisky_ntmm_driver_stop stop = {
            .driver_object = starts[i - 1].driver_object,
        };

        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&stop, 0, 0, 0))
            fail("stop PnP concurrency fixture");
        trace_gateway(gateway, i == 3 ? "PnP U driver stopped\n" :
                      i == 2 ? "PnP D driver stopped\n" :
                               "PnP P driver stopped\n", 0);
    }
    for (unsigned int i = 3; i < sizeof(starts) / sizeof(starts[0]); ++i) {
        struct whisky_ntmm_driver_stop stop = {};

        long verify_start_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
            (long)(uintptr_t)&starts[i], 0, 0, 0);
        if (verify_start_result || (int32_t)starts[i].entry_status < 0 ||
            !starts[i].driver_object) {
            *selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
            dprintf(STDERR_FILENO,
                    "PnP stop verification start index=%u ioctl=%ld status=0x%x object=%p\n",
                    i, verify_start_result, starts[i].entry_status,
                    (void *)(uintptr_t)starts[i].driver_object);
            fail("verify PnP driver stop during callback");
        }
        trace_gateway(gateway, i == 3 ? "PnP Stop verification started\n" :
                                       "PnP VerifyStop verification started\n", 0);
        stop.driver_object = starts[i].driver_object;
        long verify_stop_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&stop, 0, 0, 0);
        if (verify_stop_result || (i == 3 && !stop.unload_called)) {
            *selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
            dprintf(STDERR_FILENO,
                    "PnP stop verification stop index=%u ioctl=%ld unload=%u\n",
                    i, verify_stop_result, stop.unload_called);
            fail("stop PnP driver during callback");
        }
        trace_gateway(gateway, i == 3 ? "PnP Stop verification stopped\n" :
                                       "PnP VerifyStop verification stopped\n", 0);
    }
    trace_gateway(gateway, "PnP cross-task replay and rundown passed\n", 0);
}

int main(void)
{
    const int test_nls = getenv("WHISKY_TEST_NLS") != NULL;
    struct sigaction action = {};
    struct sigaction segv_action = {};
    struct whisky_ntmm_registration registration = {
        .version = WHISKY_NTMM_ABI_VERSION,
    };
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = sizeof(filter) / sizeof(filter[0]),
        .filter = filter,
    };
    volatile unsigned char selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    void *gateway;
    void *ntclose_stub;
    void *ntopen_key_stub;
    void *ntquery_value_key_stub;
    void *ntenumerate_value_key_stub;
    void *ntset_value_key_stub;
    void *ntdelete_value_key_stub;
    void *ntopen_process_token_stub;
    void *ntadjust_privileges_token_stub;
    void *ntcreate_directory_stub;
    void *ntmake_permanent_stub;
    void *ntmake_temporary_stub;
    void *ntopen_directory_stub;
    void *ntcreate_symlink_stub;
    void *ntcreate_section_stub;
    void *ntmap_view_stub;
    void *ntunmap_view_stub;
    struct whisky_ntmm_pe_load driver_image = {};
    struct whisky_ntmm_pe_load registry_image = {};
    struct whisky_ntmm_pe_load rtl_bitmap_image = {};
    struct whisky_ntmm_driver_start driver_start = {};
    struct whisky_ntmm_driver_start registry_start = {};
    struct whisky_ntmm_driver_stop registry_stop = {};
    struct whisky_ntmm_driver_start rtl_bitmap_start = {};
    struct whisky_ntmm_driver_stop rtl_bitmap_stop = {};
    struct whisky_ntmm_driver_stop driver_stop = {};
    struct whisky_ntmm_unicode_string driver_name = {};
    struct whisky_ntmm_unicode_string registry_driver_name = {};
    struct whisky_ntmm_unicode_string rtl_bitmap_driver_name = {};
    struct whisky_ntmm_unicode_string registry_name = {};
    struct whisky_ntmm_pe_load hwpolicy_image = {};
    struct whisky_ntmm_pe_load etw_image = {};
    struct whisky_ntmm_pe_load pnp_image = {};
    struct whisky_ntmm_pe_load irp_image = {};
    struct whisky_ntmm_pe_load irp_lifecycle_image = {};
    struct whisky_ntmm_pe_load pool_image = {};
    struct whisky_ntmm_pe_load precise_time_image = {};
    struct whisky_ntmm_pe_load coalescable_timer_image = {};
    struct whisky_ntmm_pe_load power_setting_image = {};
    struct whisky_ntmm_pe_load sid_conversion_image = {};
    struct whisky_ntmm_pe_load alpc_message_attribute_image = {};
    struct whisky_ntmm_pe_load seh_image = {};
    struct whisky_ntmm_driver_start hwpolicy_start = {};
    struct whisky_ntmm_driver_start etw_start = {};
    struct whisky_ntmm_driver_start pnp_start = {};
    struct whisky_ntmm_driver_start irp_start = {};
    struct whisky_ntmm_driver_start irp_lifecycle_start = {};
    struct whisky_ntmm_driver_start pool_start = {};
    struct whisky_ntmm_driver_start precise_time_start = {};
    struct whisky_ntmm_driver_start coalescable_timer_start = {};
    struct whisky_ntmm_driver_start power_setting_start = {};
    struct whisky_ntmm_driver_start sid_conversion_start = {};
    struct whisky_ntmm_driver_start alpc_message_attribute_start = {};
    struct whisky_ntmm_driver_start seh_start = {};
    struct whisky_ntmm_unicode_string hwpolicy_name = {};
    struct whisky_ntmm_unicode_string etw_name = {};
    struct whisky_ntmm_unicode_string pnp_name = {};
    struct whisky_ntmm_unicode_string irp_name = {};
    struct whisky_ntmm_unicode_string irp_lifecycle_name = {};
    struct whisky_ntmm_unicode_string pool_name = {};
    struct whisky_ntmm_unicode_string precise_time_name = {};
    struct whisky_ntmm_unicode_string coalescable_timer_name = {};
    struct whisky_ntmm_unicode_string power_setting_name = {};
    struct whisky_ntmm_unicode_string sid_conversion_name = {};
    struct whisky_ntmm_unicode_string alpc_message_attribute_name = {};
    struct whisky_ntmm_unicode_string seh_name = {};
    uint16_t driver_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'N', 'u', 'l', 'l', 0
    };
    uint16_t registry_driver_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', 'S', 'e', 'm', 'a', 'n', 't', 'i', 'c', 0
    };
    uint16_t rtl_bitmap_driver_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'R', 't', 'l', 'B', 'i', 't', 'm', 'a', 'p', 'S', 'e', 'm', 'a', 'n', 't', 'i', 'c', 0
    };
    uint16_t registry_name_buffer[] = {
        '\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\', 'M', 'a', 'c',
        'h', 'i', 'n', 'e', '\\', 'S', 'y', 's', 't', 'e', 'm', '\\',
        'C', 'u', 'r', 'r', 'e', 'n', 't', 'C', 'o', 'n', 't', 'r', 'o',
        'l', 'S', 'e', 't', '0', '0', '1', '\\', 'S', 'e', 'r', 'v',
        'i', 'c', 'e', 's', '\\', 'N', 'u', 'l', 'l', 0
    };
    uint16_t hwpolicy_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'H', 'w', 'P', 'o',
        'l', 'i', 'c', 'y', 0
    };
    uint16_t etw_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'E', 't', 'w', 0
    };
    uint16_t pnp_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'P', 'n', 'p', 0
    };
    uint16_t pnp_registry_path_buffer[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\PnpSemantic";
    struct whisky_ntmm_unicode_string pnp_registry_path = {
        .length = sizeof(pnp_registry_path_buffer) - sizeof(uint16_t),
        .maximum_length = sizeof(pnp_registry_path_buffer),
        .buffer = (uintptr_t)pnp_registry_path_buffer,
    };
    uint16_t irp_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'I', 'r', 'p', 'S', 'e', 'm', 'a', 'n', 't', 'i', 'c', 0
    };
    uint16_t irp_lifecycle_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'I', 'r', 'p', 'L', 'i', 'f', 'e', 't', 'i', 'm', 'e', 0
    };
    uint16_t pool_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'P', 'o', 'o', 'l', 'S', 'e', 'm', 'a', 'n', 't', 'i', 'c', 0
    };
    uint16_t seh_name_buffer[] = {
        '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h', 0
    };
    uint16_t seh_restore_records_registry_buffer[] = {'J', 0};
    struct whisky_ntmm_unicode_string seh_restore_records_registry = {
        .length = sizeof(uint16_t),
        .maximum_length = sizeof(seh_restore_records_registry_buffer),
        .buffer = (uintptr_t)seh_restore_records_registry_buffer,
    };
    struct shared_handle_test shared_handle_test = {};
    uint16_t precise_time_name_buffer[] = u"\\Driver\\PreciseTime";
    uint16_t coalescable_timer_name_buffer[] = u"\\Driver\\CoalescableTimer";
    uint16_t power_setting_name_buffer[] = u"\\Driver\\PowerSetting";
    uint16_t sid_conversion_name_buffer[] = u"\\Driver\\SidConversion";
    uint16_t alpc_message_attribute_name_buffer[] =
        u"\\Driver\\AlpcMessageAttribute";
    pthread_t shared_handle_thread;
    const long process_id = getpid();
    int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    int ntdll_fd;
    int null_fd;
    int registry_test_fd;
    int rtl_bitmap_fd;
    struct stat null_stat;
    struct stat registry_test_stat;
    struct stat rtl_bitmap_stat;
    void *null_bytes;
    void *registry_test_bytes;
    void *rtl_bitmap_bytes;
    int hwpolicy_fd;
    struct stat hwpolicy_stat;
    void *hwpolicy_bytes;
    int etw_fd;
    struct stat etw_stat;
    void *etw_bytes;
    int pnp_fd;
    struct stat pnp_stat;
    void *pnp_bytes;
    int irp_fd;
    struct stat irp_stat;
    void *irp_bytes;
    int irp_lifecycle_fd;
    struct stat irp_lifecycle_stat;
    void *irp_lifecycle_bytes;
    int pool_fd;
    struct stat pool_stat;
    void *pool_bytes;
    int seh_fd;
    struct stat seh_stat;
    void *seh_bytes;
    int precise_time_fd;
    struct stat precise_time_stat;
    void *precise_time_bytes;
    int coalescable_timer_fd;
    struct stat coalescable_timer_stat;
    void *coalescable_timer_bytes;
    int power_setting_fd;
    struct stat power_setting_stat;
    void *power_setting_bytes;
    int sid_conversion_fd;
    struct stat sid_conversion_stat;
    void *sid_conversion_bytes;
    int alpc_message_attribute_fd;
    struct stat alpc_message_attribute_stat;
    void *alpc_message_attribute_bytes;

    thread_selector_pointer = &selector;

    if (fd < 0)
        fail("open");
    ntdll_fd = open("C/Windows/System32/ntdll.dll", O_RDONLY | O_CLOEXEC);
    if (ntdll_fd < 0)
        ntdll_fd = open("ntdll.dll", O_RDONLY | O_CLOEXEC);
    if (ntdll_fd < 0)
        fail("open ntdll");
    null_fd = open("C/Windows/System32/drivers/null.sys",
                   O_RDONLY | O_CLOEXEC);
    if (null_fd < 0)
        null_fd = open("null.sys", O_RDONLY | O_CLOEXEC);
    if (null_fd < 0 || fstat(null_fd, &null_stat) != 0 || null_stat.st_size <= 0)
        fail("open null.sys");
    null_bytes = malloc((size_t)null_stat.st_size);
    if (!null_bytes || read(null_fd, null_bytes, (size_t)null_stat.st_size) !=
                       null_stat.st_size)
        fail("read null.sys");
    close(null_fd);
    registry_test_fd = open("registry_semantic_test.sys",
                            O_RDONLY | O_CLOEXEC);
    if (registry_test_fd < 0 || fstat(registry_test_fd, &registry_test_stat) != 0 ||
        registry_test_stat.st_size <= 0)
        fail("open registry_semantic_test.sys");
    registry_test_bytes = malloc((size_t)registry_test_stat.st_size);
    if (!registry_test_bytes ||
        read(registry_test_fd, registry_test_bytes,
             (size_t)registry_test_stat.st_size) != registry_test_stat.st_size)
        fail("read registry_semantic_test.sys");
    close(registry_test_fd);
    rtl_bitmap_fd = open("rtl_bitmap_semantic_test.sys", O_RDONLY | O_CLOEXEC);
    if (rtl_bitmap_fd < 0 || fstat(rtl_bitmap_fd, &rtl_bitmap_stat) != 0 ||
        rtl_bitmap_stat.st_size <= 0)
        fail("open rtl_bitmap_semantic_test.sys");
    rtl_bitmap_bytes = malloc((size_t)rtl_bitmap_stat.st_size);
    if (!rtl_bitmap_bytes ||
        read(rtl_bitmap_fd, rtl_bitmap_bytes,
             (size_t)rtl_bitmap_stat.st_size) != rtl_bitmap_stat.st_size)
        fail("read rtl_bitmap_semantic_test.sys");
    close(rtl_bitmap_fd);
    etw_fd = open("etw_semantic_test.sys", O_RDONLY | O_CLOEXEC);
    if (etw_fd < 0 || fstat(etw_fd, &etw_stat) != 0 || etw_stat.st_size <= 0)
        fail("open etw_semantic_test.sys");
    etw_bytes = malloc((size_t)etw_stat.st_size);
    if (!etw_bytes || read(etw_fd, etw_bytes, (size_t)etw_stat.st_size) !=
                       etw_stat.st_size)
        fail("read etw_semantic_test.sys");
    close(etw_fd);
    pnp_fd = open("pnp_semantic_test.sys", O_RDONLY | O_CLOEXEC);
    if (pnp_fd < 0 || fstat(pnp_fd, &pnp_stat) != 0 || pnp_stat.st_size <= 0)
        fail("open pnp_semantic_test.sys");
    pnp_bytes = malloc((size_t)pnp_stat.st_size);
    if (!pnp_bytes || read(pnp_fd, pnp_bytes, (size_t)pnp_stat.st_size) !=
                       pnp_stat.st_size)
        fail("read pnp_semantic_test.sys");
    close(pnp_fd);
    irp_fd = open("irp_completion_semantic_test.sys", O_RDONLY | O_CLOEXEC);
    if (irp_fd < 0 || fstat(irp_fd, &irp_stat) != 0 || irp_stat.st_size <= 0)
        fail("open IRP completion semantic test");
    irp_bytes = malloc((size_t)irp_stat.st_size);
    if (!irp_bytes || read(irp_fd, irp_bytes, (size_t)irp_stat.st_size) !=
                      irp_stat.st_size)
        fail("read IRP completion semantic test");
    close(irp_fd);
    irp_lifecycle_fd = open("irp_semantic_test.sys", O_RDONLY | O_CLOEXEC);
    if (irp_lifecycle_fd < 0 ||
        fstat(irp_lifecycle_fd, &irp_lifecycle_stat) != 0 ||
        irp_lifecycle_stat.st_size <= 0)
        fail("open IRP lifecycle semantic test");
    irp_lifecycle_bytes = malloc((size_t)irp_lifecycle_stat.st_size);
    if (!irp_lifecycle_bytes ||
        read(irp_lifecycle_fd, irp_lifecycle_bytes,
             (size_t)irp_lifecycle_stat.st_size) != irp_lifecycle_stat.st_size)
        fail("read IRP lifecycle semantic test");
    close(irp_lifecycle_fd);
    pool_fd = open("pool_semantic_test.sys", O_RDONLY | O_CLOEXEC);
    if (pool_fd < 0 || fstat(pool_fd, &pool_stat) != 0 || pool_stat.st_size <= 0)
        fail("open pool semantic test");
    pool_bytes = malloc((size_t)pool_stat.st_size);
    if (!pool_bytes || read(pool_fd, pool_bytes, (size_t)pool_stat.st_size) !=
                       pool_stat.st_size)
        fail("read pool semantic test");
    close(pool_fd);
    seh_fd = open("seh_semantic_test.sys", O_RDONLY | O_CLOEXEC);
    if (seh_fd < 0 || fstat(seh_fd, &seh_stat) != 0 || seh_stat.st_size <= 0)
        fail("open SEH semantic test");
    seh_bytes = malloc((size_t)seh_stat.st_size);
    if (!seh_bytes || read(seh_fd, seh_bytes, (size_t)seh_stat.st_size) !=
                       seh_stat.st_size)
        fail("read SEH semantic test");
    close(seh_fd);
    precise_time_fd = open("precise_time_semantic_test.sys",
                           O_RDONLY | O_CLOEXEC);
    if (precise_time_fd < 0 ||
        fstat(precise_time_fd, &precise_time_stat) != 0 ||
        precise_time_stat.st_size <= 0)
        fail("open precise time semantic test");
    precise_time_bytes = malloc((size_t)precise_time_stat.st_size);
    if (!precise_time_bytes ||
        read(precise_time_fd, precise_time_bytes,
             (size_t)precise_time_stat.st_size) != precise_time_stat.st_size)
        fail("read precise time semantic test");
    close(precise_time_fd);
    coalescable_timer_fd = open("coalescable_timer_semantic_test.sys",
                                O_RDONLY | O_CLOEXEC);
    if (coalescable_timer_fd < 0 ||
        fstat(coalescable_timer_fd, &coalescable_timer_stat) != 0 ||
        coalescable_timer_stat.st_size <= 0)
        fail("open coalescable timer semantic test");
    coalescable_timer_bytes = malloc((size_t)coalescable_timer_stat.st_size);
    if (!coalescable_timer_bytes ||
        read(coalescable_timer_fd, coalescable_timer_bytes,
             (size_t)coalescable_timer_stat.st_size) !=
            coalescable_timer_stat.st_size)
        fail("read coalescable timer semantic test");
    close(coalescable_timer_fd);
    power_setting_fd = open("power_setting_semantic_test.sys",
                            O_RDONLY | O_CLOEXEC);
    if (power_setting_fd < 0 ||
        fstat(power_setting_fd, &power_setting_stat) != 0 ||
        power_setting_stat.st_size <= 0)
        fail("open power setting semantic test");
    power_setting_bytes = malloc((size_t)power_setting_stat.st_size);
    if (!power_setting_bytes ||
        read(power_setting_fd, power_setting_bytes,
             (size_t)power_setting_stat.st_size) !=
            power_setting_stat.st_size)
        fail("read power setting semantic test");
    close(power_setting_fd);
    sid_conversion_fd = open("sid_conversion_semantic_test.sys",
                             O_RDONLY | O_CLOEXEC);
    if (sid_conversion_fd < 0 || fstat(sid_conversion_fd, &sid_conversion_stat) != 0 ||
        sid_conversion_stat.st_size <= 0)
        fail("open SID conversion semantic test");
    sid_conversion_bytes = malloc((size_t)sid_conversion_stat.st_size);
    if (!sid_conversion_bytes ||
        read(sid_conversion_fd, sid_conversion_bytes,
             (size_t)sid_conversion_stat.st_size) != sid_conversion_stat.st_size)
        fail("read SID conversion semantic test");
    close(sid_conversion_fd);
    alpc_message_attribute_fd = open("alpc_message_attribute_semantic_test.sys",
                                     O_RDONLY | O_CLOEXEC);
    if (alpc_message_attribute_fd < 0 ||
        fstat(alpc_message_attribute_fd, &alpc_message_attribute_stat) != 0 ||
        alpc_message_attribute_stat.st_size <= 0)
        fail("open ALPC message-attribute semantic test");
    alpc_message_attribute_bytes =
        malloc((size_t)alpc_message_attribute_stat.st_size);
    if (!alpc_message_attribute_bytes ||
        read(alpc_message_attribute_fd, alpc_message_attribute_bytes,
             (size_t)alpc_message_attribute_stat.st_size) !=
            alpc_message_attribute_stat.st_size)
        fail("read ALPC message-attribute semantic test");
    close(alpc_message_attribute_fd);
    driver_image.image = (uintptr_t)null_bytes;
    driver_image.size = (size_t)null_stat.st_size;
    driver_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                         WHISKY_NTMM_PE_EXECUTABLE;
    if (ioctl(fd, WHISKY_NTMM_PE_LOAD, &driver_image) != 0)
        fail("stage null.sys");
    if (driver_image.import_count != 5 || driver_image.resolved_imports != 5 ||
        driver_image.unresolved_imports || !driver_image.executable) {
        fprintf(stderr, "null.sys imports=%u resolved=%u unresolved=%u executable=%u\n",
                driver_image.import_count, driver_image.resolved_imports,
                driver_image.unresolved_imports, driver_image.executable);
        return EXIT_FAILURE;
    }
    free(null_bytes);
    hwpolicy_fd = open("C/Windows/System32/drivers/hwpolicy.sys",
                       O_RDONLY | O_CLOEXEC);
    if (hwpolicy_fd < 0)
        hwpolicy_fd = open("hwpolicy.sys", O_RDONLY | O_CLOEXEC);
    if (hwpolicy_fd < 0 || fstat(hwpolicy_fd, &hwpolicy_stat) != 0 ||
        hwpolicy_stat.st_size <= 0)
        fail("open hwpolicy.sys");
    hwpolicy_bytes = malloc((size_t)hwpolicy_stat.st_size);
    if (!hwpolicy_bytes || read(hwpolicy_fd, hwpolicy_bytes,
                                (size_t)hwpolicy_stat.st_size) !=
                              hwpolicy_stat.st_size)
        fail("read hwpolicy.sys");
    close(hwpolicy_fd);
    {
        unsigned char *kuser = mmap((void *)0x7ffe0000UL, 4096,
                                    PROT_READ, MAP_SHARED |
                                    MAP_FIXED_NOREPLACE, fd,
                                    (off_t)WHISKY_NTMM_KUSER_PGOFF * 4096);
        unsigned char *backing = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                      MAP_SHARED, fd, 0);

        if (kuser == MAP_FAILED || backing == MAP_FAILED)
            fail("map native KUSER aliases");
        backing[0x3c] = 0x5a;
        if (kuser[0x3c] != 0x5a)
            fail("native KUSER alias mismatch");
        errno = 0;
        if (mmap((void *)0x7ffe0000UL, 4096, PROT_READ,
                 MAP_SHARED | MAP_FIXED_NOREPLACE, fd,
                 (off_t)WHISKY_NTMM_KUSER_PGOFF * 4096) != MAP_FAILED ||
            errno != EEXIST)
            fail("KUSER fixed alias reservation");
        {
            pid_t child = fork();
            int child_status;

            if (child < 0)
                fail("fork KUSER protection test");
            if (child == 0) {
                kuser[0x3c] = 0xa5;
                _exit(0);
            }
            if (waitpid(child, &child_status, 0) != child ||
                !WIFSIGNALED(child_status) ||
                (WTERMSIG(child_status) != SIGSEGV &&
                 WTERMSIG(child_status) != SIGBUS))
                fail("KUSER read-only protection");
        }
        {
            struct timespec delay = { .tv_nsec = 25000000L };
            uint32_t before_low;
            uint32_t after_low;

            memcpy(&before_low, backing + 0x08, sizeof(before_low));

            nanosleep(&delay, NULL);
            memcpy(&after_low, backing + 0x08, sizeof(after_low));
            if (after_low == before_low)
                fail("KUSER asynchronous publication");
        }
        /* Native ntdll syscall stubs continue to read KUSER_SHARED_DATA at
         * 0x7FFE0000 throughout this process. Keep the fixed alias until
         * process teardown, after all NT calls have completed. */
        munmap(backing, 4096);
    }
    ntclose_stub = map_ntdll_export(ntdll_fd, "NtClose");
    ntopen_key_stub = map_ntdll_export(ntdll_fd, "NtOpenKey");
    ntquery_value_key_stub = map_ntdll_export(ntdll_fd, "NtQueryValueKey");
    ntenumerate_value_key_stub = map_ntdll_export(ntdll_fd,
                                                  "NtEnumerateValueKey");
    ntset_value_key_stub = map_ntdll_export(ntdll_fd, "NtSetValueKey");
    ntdelete_value_key_stub = map_ntdll_export(ntdll_fd, "NtDeleteValueKey");
    ntopen_process_token_stub = map_ntdll_export(ntdll_fd, "NtOpenProcessToken");
    ntadjust_privileges_token_stub = map_ntdll_export(ntdll_fd, "NtAdjustPrivilegesToken");
    ntcreate_directory_stub = map_ntdll_export(
        ntdll_fd, "NtCreateDirectoryObject");
    ntmake_permanent_stub = map_ntdll_export(
        ntdll_fd, "NtMakePermanentObject");
    ntmake_temporary_stub = map_ntdll_export(
        ntdll_fd, "NtMakeTemporaryObject");
    ntopen_directory_stub = map_ntdll_export(
        ntdll_fd, "NtOpenDirectoryObject");
    ntcreate_symlink_stub = map_ntdll_export(
        ntdll_fd, "NtCreateSymbolicLinkObject");
    ntcreate_section_stub = map_ntdll_export(ntdll_fd, "NtCreateSection");
    ntmap_view_stub = map_ntdll_export(ntdll_fd, "NtMapViewOfSection");
    ntunmap_view_stub = map_ntdll_export(ntdll_fd, "NtUnmapViewOfSection");
    if (ntclose_stub == MAP_FAILED || ntopen_key_stub == MAP_FAILED ||
        ntquery_value_key_stub == MAP_FAILED ||
        ntenumerate_value_key_stub == MAP_FAILED ||
        ntset_value_key_stub == MAP_FAILED ||
        ntdelete_value_key_stub == MAP_FAILED ||
        ntopen_process_token_stub == MAP_FAILED ||
        ntadjust_privileges_token_stub == MAP_FAILED ||
        ntcreate_directory_stub == MAP_FAILED ||
        ntmake_permanent_stub == MAP_FAILED || ntmake_temporary_stub == MAP_FAILED ||
        ntopen_directory_stub == MAP_FAILED || ntcreate_symlink_stub == MAP_FAILED ||
        ntcreate_section_stub == MAP_FAILED || ntmap_view_stub == MAP_FAILED ||
        ntunmap_view_stub == MAP_FAILED)
        fail("map ntdll exports");
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED)
        fail("mmap gateway");
    diagnostic_gateway = (uintptr_t)gateway;
    selector_pointer = &selector;
    action.sa_sigaction = on_sigsys;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSYS, &action, NULL) != 0)
        fail("sigaction");
    segv_action.sa_sigaction = on_sigsegv;
    segv_action.sa_flags = SA_SIGINFO;
    sigemptyset(&segv_action.sa_mask);
    if (sigaction(SIGSEGV, &segv_action, NULL) != 0)
        fail("sigaction SIGSEGV");
    shared_handle_test.ntclose_stub = ntclose_stub;
    shared_handle_test.ntopen_stub = ntopen_directory_stub;
    if (pthread_create(&shared_handle_thread, NULL, close_shared_handle,
                       &shared_handle_test) != 0)
        fail("pthread_create shared handle test");
    while (!__atomic_load_n(&shared_handle_test.registered, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&shared_handle_test.registered, __ATOMIC_RELAXED) < 0)
            fail("worker SUD registration");
        asm volatile("pause" ::: "memory");
    }
    trace_gateway(gateway, "main worker ready\n", 18);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0)
        fail("seccomp");
    test_stage = 1;
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector) != 0)
        fail("prctl SUD");

    registration.selector = (uintptr_t)&selector;
    registration.gateway_start = (uintptr_t)gateway;
    registration.gateway_end = (uintptr_t)gateway + 4096;
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &registration) != 0)
        fail("register");
    test_stage = 2;
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    trace_gateway(gateway, "main NT registered\n", 19);

    stage_registry_semantics(fd, gateway, test_nls);
    {
        uint16_t path[] =
            u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\RegistrySemantic";
        uint16_t child_path[] = u"Child";
        struct nt_unicode_string name = {
            .length = sizeof(path) - sizeof(path[0]),
            .maximum_length = sizeof(path),
            .buffer = (uintptr_t)path,
        };
        struct nt_object_attributes attributes = {
            .length = sizeof(attributes),
            .object_name = (uintptr_t)&name,
            .attributes = 0x40,
        };
        uint64_t parent = 0, child = 0, write_only = 0;

        if (call_ntdll_stub3(ntopen_key_stub, (long)&parent, 0x80000000,
                              (long)&attributes) || !parent)
            fail("open CurrentControlSet key with NtOpenKey");
        if (call_ntdll_stub3(ntopen_key_stub, (long)&write_only, 2,
                              (long)&attributes) || !write_only)
            fail("open write-only Registry handle");
        if (call_ntdll_stub3(ntopen_key_stub, (long)&child, 0x01000000,
                              (long)&attributes) != 0xc0000061UL || child)
            fail("require native SeSecurityPrivilege for a Registry SACL");
        int privilege_failure = check_token_privilege_adjustment(
            ntopen_process_token_stub, ntclose_stub,
            (nt_adjust_privileges_fn)ntadjust_privileges_token_stub,
            ntopen_key_stub, &attributes);
        if (privilege_failure) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "NT token privilege verification failed at case %d\n",
                    privilege_failure);
            return EXIT_FAILURE;
        }
        int value_query_failure = check_registry_value_query(
            (nt_query_value_key_fn)ntquery_value_key_stub, parent, write_only);
        if (value_query_failure) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "NtQueryValueKey verification failed at case %d\n",
                    value_query_failure);
            return EXIT_FAILURE;
        }
        int value_enumeration_failure = check_registry_value_enumeration(
            (nt_enumerate_value_key_fn)ntenumerate_value_key_stub, parent);
        if (value_enumeration_failure) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "NtEnumerateValueKey verification failed at case %d\n",
                    value_enumeration_failure);
            return EXIT_FAILURE;
        }
        int value_mutation_failure = check_registry_value_mutation(
            (nt_set_value_key_fn)ntset_value_key_stub,
            (nt_delete_value_key_fn)ntdelete_value_key_stub,
            (nt_query_value_key_fn)ntquery_value_key_stub, parent, write_only);
        if (value_mutation_failure) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "native Registry mutation verification failed at case %d\n",
                    value_mutation_failure);
            return EXIT_FAILURE;
        }
        if (call_ntdll_stub(ntclose_stub, (long)write_only))
            fail("close write-only Registry handle");
        name.length = sizeof(child_path) - sizeof(child_path[0]);
        name.maximum_length = sizeof(child_path);
        name.buffer = (uintptr_t)child_path;
        attributes.root_directory = parent | 1;
        if (call_ntdll_stub3(ntopen_key_stub, (long)&child, 1,
                              (long)&attributes) || !child)
            fail("open relative Registry key with a tagged handle");
        if (call_ntdll_stub(ntclose_stub,
                            (long)(parent | 0xffffffff80000000UL)) !=
                STATUS_INVALID_HANDLE ||
            call_ntdll_stub(ntclose_stub, (long)(parent | 2)) ||
            call_ntdll_stub(ntclose_stub, (long)(child | 3)))
            fail("close tagged Registry handles in the process table");
        if (call_ntdll_stub3(ntopen_key_stub, (long)&child, 1,
                              (long)&attributes) != STATUS_INVALID_HANDLE ||
            child)
            fail("reject stale relative Registry handle");
    }
    registry_image.image = (uintptr_t)registry_test_bytes;
    registry_image.size = (size_t)registry_test_stat.st_size;
    registry_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                          WHISKY_NTMM_PE_EXECUTABLE;
    {
        long load_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
            (long)(uintptr_t)&registry_image, 0, 0, 0);

        if (load_result != 0 || registry_image.unresolved_imports ||
            !registry_image.executable) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "stage registry semantic test failed ioctl=%ld errno=%d unresolved=%u imports=%u executable=%u image=%llu\n",
                    load_result, errno, registry_image.unresolved_imports,
                    registry_image.import_count, registry_image.executable,
                    (unsigned long long)registry_image.image_id);
            return EXIT_FAILURE;
        }
    }
    registry_start.image_id = registry_image.image_id;
    registry_driver_name.length = sizeof(registry_driver_name_buffer) - sizeof(uint16_t);
    registry_driver_name.maximum_length = sizeof(registry_driver_name_buffer);
    registry_driver_name.buffer = (uintptr_t)registry_driver_name_buffer;
    registry_start.driver_name = (uintptr_t)&registry_driver_name;
    long registry_start_ioctl = call_gateway(
        gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
        (long)(uintptr_t)&registry_start, 0, 0, 0);
    if (registry_start_ioctl != 0 ||
        registry_start.entry_status != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "registry semantic test failed ioctl=%ld errno=%d status=0x%x object=%p image=%llu\n",
                registry_start_ioctl, errno,
                registry_start.entry_status,
                (void *)(uintptr_t)registry_start.driver_object,
                (unsigned long long)registry_start.image_id);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "registry query semantics passed\n", 32);
    if (registry_start.driver_object) {
        registry_stop.driver_object = registry_start.driver_object;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&registry_stop, 0, 0, 0) != 0)
            fail("stop registry semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&registry_image.image_id, 0, 0, 0) != 0)
        fail("unload registry semantic test");
    {
        struct whisky_ntmm_boot_volume boot_volume = {
            .version = WHISKY_NTMM_ABI_VERSION,
            .windows_disk_number = 0,
            .windows_partition_number = 1,
        };

        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_BOOT_VOLUME,
                         (long)(uintptr_t)&boot_volume, 0, 0, 0) != 0)
            fail("configure BIOS boot-volume query fixture");
    }
    rtl_bitmap_image.image = (uintptr_t)rtl_bitmap_bytes;
    rtl_bitmap_image.size = (size_t)rtl_bitmap_stat.st_size;
    rtl_bitmap_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                             WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&rtl_bitmap_image, 0, 0, 0) != 0 ||
        rtl_bitmap_image.unresolved_imports || !rtl_bitmap_image.executable)
        fail("stage RTL bitmap semantic test");
    rtl_bitmap_start.image_id = rtl_bitmap_image.image_id;
    rtl_bitmap_driver_name.length =
        sizeof(rtl_bitmap_driver_name_buffer) - sizeof(uint16_t);
    rtl_bitmap_driver_name.maximum_length =
        sizeof(rtl_bitmap_driver_name_buffer);
    rtl_bitmap_driver_name.buffer = (uintptr_t)rtl_bitmap_driver_name_buffer;
    rtl_bitmap_start.driver_name = (uintptr_t)&rtl_bitmap_driver_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&rtl_bitmap_start, 0, 0, 0) != 0 ||
        rtl_bitmap_start.entry_status != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "RTL bitmap semantic test failed status=0x%x\n",
                rtl_bitmap_start.entry_status);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "RTL bitmap hint and failure semantics passed\n",
                  sizeof("RTL bitmap hint and failure semantics passed\n") - 1);
    rtl_bitmap_stop.driver_object = rtl_bitmap_start.driver_object;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                     (long)(uintptr_t)&rtl_bitmap_stop, 0, 0, 0) != 0 ||
        call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&rtl_bitmap_image.image_id, 0, 0, 0) != 0)
        fail("stop RTL bitmap semantic test");
    mutate_registry_extended_types(fd, gateway);
    memset(&registry_image, 0, sizeof(registry_image));
    registry_image.image = (uintptr_t)registry_test_bytes;
    registry_image.size = (size_t)registry_test_stat.st_size;
    registry_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                           WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&registry_image, 0, 0, 0) != 0 ||
        registry_image.unresolved_imports || !registry_image.executable)
        fail("restage Registry mutation fixture");
    {
        uint16_t mutation_path_buffer[] = {'T', 0};
        struct whisky_ntmm_unicode_string mutation_path = {
            .length = sizeof(mutation_path_buffer) - sizeof(uint16_t),
            .maximum_length = sizeof(mutation_path_buffer),
            .buffer = (uintptr_t)mutation_path_buffer,
        };

        memset(&registry_start, 0, sizeof(registry_start));
        registry_start.image_id = registry_image.image_id;
        registry_start.driver_name = (uintptr_t)&registry_driver_name;
        registry_start.registry_path = (uintptr_t)&mutation_path;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&registry_start, 0, 0, 0) != 0 ||
            registry_start.entry_status != 0)
            fail("query mutated Registry type 5/6/9 values");
    }
    registry_stop.driver_object = registry_start.driver_object;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                     (long)(uintptr_t)&registry_stop, 0, 0, 0) != 0)
        fail("stop Registry mutation fixture");
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&registry_image.image_id, 0, 0, 0) != 0)
        fail("unload Registry mutation fixture");
    trace_gateway(gateway, "registry type mutation semantics passed\n", 39);
    free(registry_test_bytes);

    etw_image.image = (uintptr_t)etw_bytes;
    etw_image.size = (size_t)etw_stat.st_size;
    etw_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                      WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&etw_image, 0, 0, 0) != 0 ||
        etw_image.unresolved_imports || !etw_image.executable)
        fail("stage ETW semantic test");
    etw_name.length = sizeof(etw_name_buffer) - sizeof(uint16_t);
    etw_name.maximum_length = sizeof(etw_name_buffer);
    etw_name.buffer = (uintptr_t)etw_name_buffer;
    etw_start.image_id = etw_image.image_id;
    etw_start.driver_name = (uintptr_t)&etw_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&etw_start, 0, 0, 0) != 0 ||
        etw_start.entry_status != 0)
        fail("ETW semantic test");
    trace_gateway(gateway, "ETW lifecycle passed\n", 21);
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&etw_image.image_id, 0, 0, 0) != -EBUSY)
        fail("live ETW callback must retain its image");
    if (etw_start.driver_object) {
        struct whisky_ntmm_driver_stop etw_stop = {
            .driver_object = etw_start.driver_object,
        };
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&etw_stop, 0, 0, 0) != 0 ||
            !etw_stop.unload_called)
            fail("stop ETW semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&etw_image.image_id, 0, 0, 0) != 0)
        fail("unload ETW semantic test");
    free(etw_bytes);

    select_control_set(fd, gateway, 2);
    pnp_image.image = (uintptr_t)pnp_bytes;
    pnp_image.size = (size_t)pnp_stat.st_size;
    pnp_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                      WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&pnp_image, 0, 0, 0) != 0 ||
        pnp_image.unresolved_imports || !pnp_image.executable)
        fail("stage PnP semantic test");
    pnp_name.length = sizeof(pnp_name_buffer) - sizeof(uint16_t);
    pnp_name.maximum_length = sizeof(pnp_name_buffer);
    pnp_name.buffer = (uintptr_t)pnp_name_buffer;
    pnp_start.image_id = pnp_image.image_id;
    pnp_start.driver_name = (uintptr_t)&pnp_name;
    pnp_start.registry_path = (uintptr_t)&pnp_registry_path;
    const uint16_t pnp_link_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'P', 'n', 'p', 'L', 'i', 'n', 'k'
    };
    const uint16_t pnp_target_buffer[] = {'\\', 'D', 'e', 'v', 'i', 'c', 'e'};
    const struct nt_unicode_string pnp_link = {
        .length = sizeof(pnp_link_buffer),
        .maximum_length = sizeof(pnp_link_buffer),
        .buffer = (uintptr_t)pnp_link_buffer,
    };
    const struct nt_unicode_string pnp_target = {
        .length = sizeof(pnp_target_buffer),
        .maximum_length = sizeof(pnp_target_buffer),
        .buffer = (uintptr_t)pnp_target_buffer,
    };
    struct nt_object_attributes pnp_link_attributes = {
        .length = sizeof(pnp_link_attributes),
        .object_name = (uintptr_t)&pnp_link,
        .attributes = 0x10,
    };
    uint64_t pnp_link_handle = 0;
    long pnp_link_status = call_ntdll_stub4(
        ntcreate_symlink_stub, (long)(uintptr_t)&pnp_link_handle, 0xf0001,
        (long)(uintptr_t)&pnp_link_attributes, (long)(uintptr_t)&pnp_target);
    if (pnp_link_status || !pnp_link_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "PnP fixture link create status=0x%lx\n", pnp_link_status);
        return EXIT_FAILURE;
    }
    for (unsigned int run = 0; run < 2; ++run) {
        long pnp_start_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
            (long)(uintptr_t)&pnp_start, 0, 0, 0);
        if (pnp_start_result != 0 ||
            pnp_start.entry_status != 0 || !pnp_start.driver_object) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "PnP registration run %u ioctl=%ld errno=%d status=0x%x object=%p\n",
                    run, pnp_start_result, errno, pnp_start.entry_status,
                    (void *)(uintptr_t)pnp_start.driver_object);
            return EXIT_FAILURE;
        }
        if (run == 0) {
            uint64_t target_handle = 0;
            long open_status = call_ntdll_stub3(
                ntopen_directory_stub, (long)(uintptr_t)&target_handle, 1,
                (long)(uintptr_t)&pnp_link_attributes);
            if (open_status || !target_handle ||
                call_ntdll_stub(ntclose_stub, (long)target_handle) ||
                call_ntdll_stub(ntmake_temporary_stub,
                                (long)pnp_link_handle) ||
                call_ntdll_stub(ntclose_stub, (long)pnp_link_handle)) {
                selector = SYSCALL_DISPATCH_FILTER_ALLOW;
                fprintf(stderr, "PnP fixture retained link status=0x%lx\n",
                        open_status);
                return EXIT_FAILURE;
            }
        }
        struct whisky_ntmm_driver_stop pnp_stop = {
            .driver_object = pnp_start.driver_object,
        };
        long pnp_stop_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&pnp_stop, 0, 0, 0);
        if (pnp_stop_result != 0 || !pnp_stop.unload_called) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "PnP stop run %u ioctl=%ld errno=%d unload=%u object=%p\n",
                    run, pnp_stop_result, errno, pnp_stop.unload_called,
                    (void *)(uintptr_t)pnp_stop.driver_object);
            fail("stop PnP semantic test");
        }
    }
    trace_gateway(gateway, "PnP registration and teardown passed\n", 37);
    if (!getenv("WHISKY_SEH_ONLY"))
        test_pnp_rundown(gateway, fd, pnp_image.image_id,
                         &shared_handle_test);
    if (getenv("WHISKY_PNP_ONLY")) {
        __atomic_store_n(&shared_handle_test.ready, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_handle_test.release, 1, __ATOMIC_RELEASE);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_UNREGISTER,
                         0, 0, 0, 0) != 0 ||
            call_gateway(gateway, SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                         PR_SYS_DISPATCH_OFF, 0, 0, 0, 0) != 0 ||
            munmap(gateway, 4096) != 0 || close(fd) != 0)
            fail("release PnP-only context");
        while (!__atomic_load_n(&shared_handle_test.finished,
                                __ATOMIC_ACQUIRE))
            asm volatile("pause" ::: "memory");
        pthread_join(shared_handle_thread, NULL);
        static const char result[] = "PNP_ONLY PASS\n";
        write(STDOUT_FILENO, result, sizeof(result) - 1);
        _exit(0);
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&pnp_image.image_id, 0, 0, 0) != 0)
        fail("unload PnP semantic test");
    free(pnp_bytes);
    select_control_set(fd, gateway, 1);

    seh_image.image = (uintptr_t)seh_bytes;
    seh_image.size = (size_t)seh_stat.st_size;
    seh_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                      WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&seh_image, 0, 0, 0) != 0 ||
        seh_image.unresolved_imports || !seh_image.executable) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "SEH image staging failed unresolved=%u executable=%u image=%llu\n",
                seh_image.unresolved_imports, seh_image.executable,
                (unsigned long long)seh_image.image_id);
        fail("stage SEH semantic test");
    }
    seh_name.length = sizeof(seh_name_buffer) - sizeof(uint16_t);
    seh_name.maximum_length = sizeof(seh_name_buffer);
    seh_name.buffer = (uintptr_t)seh_name_buffer;
    seh_start.image_id = seh_image.image_id;
    seh_start.driver_name = (uintptr_t)&seh_name;
    if (getenv("WHISKY_MIGRATION_ONLY") || getenv("WHISKY_HOTPLUG_ONLY") ||
        getenv("WHISKY_NESTED_MIGRATION_ONLY") ||
        getenv("WHISKY_TIMER_INTERRUPT_ONLY") ||
        getenv("WHISKY_NMI_WINDOW_ONLY")) {
        struct whisky_ntmm_driver_stop migration_stop = {};
        struct whisky_ntmm_unicode_string migration_registry = {};
        bool hotplug = getenv("WHISKY_HOTPLUG_ONLY") != NULL;
        bool nested = getenv("WHISKY_NESTED_MIGRATION_ONLY") != NULL;
        bool timer_only = getenv("WHISKY_TIMER_INTERRUPT_ONLY") != NULL;
        bool nmi_only = getenv("WHISKY_NMI_WINDOW_ONLY") != NULL;
        uint16_t migration_registry_buffer[] = {0, 0};
        struct migrate_nt_task *migration = &migration_control;
        cpu_set_t original_affinity;
        cpu_set_t initial_affinity;
        pthread_t migration_thread;
        long migration_result;
        unsigned long long timer_count_before = 0;
        unsigned long long timer_count_after = 0;

        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        migration_registry.length = sizeof(uint16_t);
        migration_registry.maximum_length = sizeof(migration_registry_buffer);
        migration_registry.buffer = (uintptr_t)migration_registry_buffer;
        seh_start.registry_path = (uintptr_t)&migration_registry;
        migration_registry_buffer[0] = hotplug ? 'H' : nested ? 'C' :
                                       timer_only ? 'T' : nmi_only ? 'N' : 'G';
        *migration = (struct migrate_nt_task){
            .tid = (pid_t)process_id,
            .initial_cpu = hotplug ? 1 : 0,
            .cpu = hotplug ? 2 : (timer_only || nmi_only) ? 0 : 1,
            .hotplug = hotplug,
            .result = (timer_only || nmi_only) ? 0 : -1,
        };
        if (sched_getaffinity(0, sizeof(original_affinity),
                              &original_affinity) != 0 ||
            !CPU_ISSET(migration->initial_cpu, &original_affinity) ||
            !CPU_ISSET(migration->cpu, &original_affinity))
            fail("prepare CPU migration fixture");
        CPU_ZERO(&initial_affinity);
        CPU_SET(migration->initial_cpu, &initial_affinity);
        if (sched_setaffinity(0, sizeof(initial_affinity),
                              &initial_affinity) != 0)
            fail("pin NT execution fixture to initial CPU");
        if (!timer_only && !nmi_only &&
            pthread_create(&migration_thread, NULL,
                           migrate_nt_task_while_waiting, migration) != 0)
            fail("start NT migration controller");
        if (timer_only &&
            read_cpu0_local_timer_count(&timer_count_before) != 0)
            fail("read CPU 0 local timer counter before fixture");
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        migration_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
            (long)(uintptr_t)&seh_start, 0, 0, 0);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (timer_only &&
            read_cpu0_local_timer_count(&timer_count_after) != 0)
            fail("read CPU 0 local timer counter after fixture");
        if (!timer_only && !nmi_only)
            pthread_join(migration_thread, NULL);
        if (sched_setaffinity(0, sizeof(original_affinity),
                              &original_affinity) != 0)
            fail("restore NT migration fixture affinity");
        if (migration->result != 0 || migration_result != 0 ||
            (timer_only && timer_count_after <= timer_count_before) ||
            seh_start.entry_status != 0) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            if (hotplug) {
                static const char cpu_online_path[] =
                    "/sys/devices/system/cpu/cpu1/online";
                static const char online[] = "1\n";
                int online_fd = open(cpu_online_path, O_WRONLY | O_CLOEXEC);

                if (online_fd >= 0) {
                    write(online_fd, online, sizeof(online) - 1);
                    close(online_fd);
                }
            }
            fprintf(stderr,
                    "NT execution context fixture failed target=%d controller=%d/%d errno=%d ioctl=%ld status=0x%x timer=%llu->%llu\n",
                    migration->tid, migration->controller_tid,
                    migration->result, migration->error, migration_result,
                    seh_start.entry_status, timer_count_before,
                    timer_count_after);
            return EXIT_FAILURE;
        }
        migration_stop.driver_object = seh_start.driver_object;
        if (migration_stop.driver_object &&
            call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&migration_stop, 0, 0, 0) != 0)
            fail("stop NT migration fixture");
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                         (long)(uintptr_t)&seh_image.image_id, 0, 0, 0) != 0)
            fail("unload NT migration fixture");
        free(seh_bytes);
        __atomic_store_n(&shared_handle_test.ready, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_handle_test.release, 1, __ATOMIC_RELEASE);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_UNREGISTER,
                         0, 0, 0, 0) != 0 ||
            call_gateway(gateway, SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                         PR_SYS_DISPATCH_OFF, 0, 0, 0, 0) != 0 ||
            munmap(gateway, 4096) != 0 || close(fd) != 0)
            fail("release NT migration context");
        while (!__atomic_load_n(&shared_handle_test.finished,
                                __ATOMIC_ACQUIRE))
            asm volatile("pause" ::: "memory");
        pthread_join(shared_handle_thread, NULL);
        static const char result[] = "NT_FRAME_MIGRATION PASS\n";
        static const char hotplug_result[] = "NT_FRAME_HOTPLUG PASS\n";
        static const char nested_result[] = "NT_NESTED_MIGRATION PASS\n";
        static const char timer_result[] = "NT_TIMER_WINDOW PASS\n";
        static const char nmi_result[] = "NT_NMI_WINDOW PASS\n";
        if (hotplug)
            write(STDOUT_FILENO, hotplug_result,
                  sizeof(hotplug_result) - 1);
        else if (nested)
            write(STDOUT_FILENO, nested_result,
                  sizeof(nested_result) - 1);
        else if (timer_only)
            write(STDOUT_FILENO, timer_result,
                  sizeof(timer_result) - 1);
        else if (nmi_only)
            write(STDOUT_FILENO, nmi_result,
                  sizeof(nmi_result) - 1);
        else
            write(STDOUT_FILENO, result, sizeof(result) - 1);
        _exit(0);
    }
    if (getenv("WHISKY_SEH_RESTORE_ONLY"))
        seh_start.registry_path = (uintptr_t)&seh_restore_records_registry;
    long seh_start_result = call_gateway(
        gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
        (long)(uintptr_t)&seh_start, 0, 0, 0);
    if (seh_start_result != 0 || seh_start.entry_status != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "SEH semantic test failed status=0x%x ioctl=%ld\n",
                seh_start.entry_status, seh_start_result);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "SEH lookup and dynamic table passed\n", 36);
    if (seh_start.driver_object) {
        struct whisky_ntmm_driver_stop seh_stop = {
            .driver_object = seh_start.driver_object,
        };
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&seh_stop, 0, 0, 0) != 0)
            fail("stop SEH semantic test");
    }
    if (getenv("WHISKY_SEH_RESTORE_ONLY")) {
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                         (long)(uintptr_t)&seh_image.image_id, 0, 0, 0) != 0)
            fail("unload restore-record SEH fixture");
        free(seh_bytes);
        __atomic_store_n(&shared_handle_test.ready, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_handle_test.release, 1, __ATOMIC_RELEASE);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_UNREGISTER,
                         0, 0, 0, 0) != 0 ||
            call_gateway(gateway, SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                         PR_SYS_DISPATCH_OFF, 0, 0, 0, 0) != 0 ||
            munmap(gateway, 4096) != 0 || close(fd) != 0)
            fail("release restore-record SEH context");
        while (!__atomic_load_n(&shared_handle_test.finished,
                                __ATOMIC_ACQUIRE))
            asm volatile("pause" ::: "memory");
        pthread_join(shared_handle_thread, NULL);
        static const char result[] = "SEH_RESTORE_ONLY PASS\n";
        write(STDOUT_FILENO, result, sizeof(result) - 1);
        _exit(0);
    }
    {
        struct whisky_ntmm_driver_start restore_records_start = {};
        struct whisky_ntmm_driver_stop restore_records_stop = {};
        struct whisky_ntmm_unicode_string restore_records_name = {};
        struct whisky_ntmm_unicode_string restore_records_registry = {};
        uint16_t restore_records_name_buffer[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h',
            'R', 'e', 's', 't', 'o', 'r', 'e', 'R', 'e', 'c', 'o', 'r', 'd', 's', 0
        };
        uint16_t restore_records_registry_buffer[] = { 'J', 0 };

        restore_records_name.length = sizeof(restore_records_name_buffer) -
                                      sizeof(uint16_t);
        restore_records_name.maximum_length = sizeof(restore_records_name_buffer);
        restore_records_name.buffer = (uintptr_t)restore_records_name_buffer;
        restore_records_registry.length = sizeof(uint16_t);
        restore_records_registry.maximum_length =
            sizeof(restore_records_registry_buffer);
        restore_records_registry.buffer =
            (uintptr_t)restore_records_registry_buffer;
        restore_records_start.image_id = seh_image.image_id;
        restore_records_start.driver_name = (uintptr_t)&restore_records_name;
        restore_records_start.registry_path =
            (uintptr_t)&restore_records_registry;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&restore_records_start, 0, 0, 0) != 0 ||
            restore_records_start.entry_status != 0)
            fail("SEH longjump and consolidate fixtures");
        restore_records_stop.driver_object = restore_records_start.driver_object;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&restore_records_stop, 0, 0, 0) != 0)
            fail("stop SEH restore-record fixture");
    }
    {
        struct whisky_ntmm_driver_start malformed_start = {};
        struct whisky_ntmm_driver_stop malformed_stop = {};
        struct whisky_ntmm_unicode_string malformed_name = {};
        struct whisky_ntmm_unicode_string malformed_registry = {};
        uint16_t malformed_name_buffer[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h',
            'M', 'a', 'l', 'f', 'o', 'r', 'm', 'e', 'd', 0
        };
        uint16_t malformed_registry_buffer[] = { 'M', 0 };

        malformed_name.length = sizeof(malformed_name_buffer) - sizeof(uint16_t);
        malformed_name.maximum_length = sizeof(malformed_name_buffer);
        malformed_name.buffer = (uintptr_t)malformed_name_buffer;
        malformed_registry.length = sizeof(uint16_t);
        malformed_registry.maximum_length = sizeof(malformed_registry_buffer);
        malformed_registry.buffer = (uintptr_t)malformed_registry_buffer;
        malformed_start.image_id = seh_image.image_id;
        malformed_start.driver_name = (uintptr_t)&malformed_name;
        malformed_start.registry_path = (uintptr_t)&malformed_registry;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&malformed_start, 0, 0, 0) != 0 ||
            malformed_start.entry_status != 0)
            fail("SEH malformed unwind exception fixture");
        malformed_stop.driver_object = malformed_start.driver_object;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&malformed_stop, 0, 0, 0) != 0)
            fail("stop SEH malformed unwind fixture");
    }
    {
        struct whisky_ntmm_driver_start callback_owner = {};
        struct whisky_ntmm_driver_stop callback_owner_stop = {};
        struct whisky_ntmm_unicode_string callback_owner_name = {};
        struct whisky_ntmm_unicode_string callback_install_registry = {};
        uint16_t callback_owner_name_buffer[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h',
            'C', 'b', 'O', 'w', 'n', 'e', 'r', 0
        };
        uint16_t callback_install_registry_buffer[] = { 'I', 0 };
        long unload_result;

        callback_owner_name.length = sizeof(callback_owner_name_buffer) -
                                     sizeof(uint16_t);
        callback_owner_name.maximum_length = sizeof(callback_owner_name_buffer);
        callback_owner_name.buffer = (uintptr_t)callback_owner_name_buffer;
        callback_install_registry.length = sizeof(uint16_t);
        callback_install_registry.maximum_length = sizeof(callback_install_registry_buffer);
        callback_install_registry.buffer =
            (uintptr_t)callback_install_registry_buffer;
        callback_owner.image_id = seh_image.image_id;
        callback_owner.driver_name = (uintptr_t)&callback_owner_name;
        callback_owner.registry_path = (uintptr_t)&callback_install_registry;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&callback_owner, 0, 0, 0) != 0 ||
            callback_owner.entry_status != 0)
            fail("start SEH callback owner");
        callback_owner_stop.driver_object = callback_owner.driver_object;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&callback_owner_stop, 0, 0, 0) != 0)
            fail("stop SEH callback owner");
        unload_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
            (long)(uintptr_t)&seh_image.image_id, 0, 0, 0);
        if (unload_result != -EBUSY)
            fail("callback table image unload exclusion");

        struct whisky_ntmm_driver_start callback_lookup = {};
        struct whisky_ntmm_unicode_string callback_lookup_name = {};
        struct whisky_ntmm_unicode_string callback_lookup_registry = {};
        uint16_t callback_lookup_name_buffer[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h',
            'C', 'b', 'L', 'o', 'o', 'k', 'u', 'p', 0
        };
        uint16_t callback_lookup_registry_buffer[] = { 'L', 0 };

        callback_lookup_name.length = sizeof(callback_lookup_name_buffer) -
                                      sizeof(uint16_t);
        callback_lookup_name.maximum_length = sizeof(callback_lookup_name_buffer);
        callback_lookup_name.buffer = (uintptr_t)callback_lookup_name_buffer;
        callback_lookup_registry.length = sizeof(uint16_t);
        callback_lookup_registry.maximum_length =
            sizeof(callback_lookup_registry_buffer);
        callback_lookup_registry.buffer =
            (uintptr_t)callback_lookup_registry_buffer;
        callback_lookup.image_id = seh_image.image_id;
        callback_lookup.driver_name = (uintptr_t)&callback_lookup_name;
        callback_lookup.registry_path = (uintptr_t)&callback_lookup_registry;
        shared_handle_test.pnp_delivery = &callback_lookup;
        __atomic_store_n(&shared_handle_test.pnp_delivery_done, 0,
                         __ATOMIC_RELAXED);
        __atomic_store_n(&shared_handle_test.pnp_delivery_ready, 1,
                         __ATOMIC_RELEASE);

        struct whisky_ntmm_driver_start callback_query = {};
        struct whisky_ntmm_driver_stop callback_query_stop = {};
        struct whisky_ntmm_unicode_string callback_query_name = {};
        struct whisky_ntmm_unicode_string callback_query_registry = {};
        uint16_t callback_query_name_buffer[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h',
            'C', 'b', 'Q', 'u', 'e', 'r', 'y', 0
        };
        uint16_t callback_query_registry_buffer[] = { 'Q', 0 };
        uint32_t callback_state = 0;

        callback_query_name.length = sizeof(callback_query_name_buffer) -
                                     sizeof(uint16_t);
        callback_query_name.maximum_length = sizeof(callback_query_name_buffer);
        callback_query_name.buffer = (uintptr_t)callback_query_name_buffer;
        callback_query_registry.length = sizeof(uint16_t);
        callback_query_registry.maximum_length =
            sizeof(callback_query_registry_buffer);
        callback_query_registry.buffer =
            (uintptr_t)callback_query_registry_buffer;
        callback_query.image_id = seh_image.image_id;
        callback_query.driver_name = (uintptr_t)&callback_query_name;
        callback_query.registry_path = (uintptr_t)&callback_query_registry;
        for (unsigned int attempt = 0; attempt < 1000; ++attempt) {
            long query_result = call_gateway(
                gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                (long)(uintptr_t)&callback_query, 0, 0, 0);
            if (query_result != 0 ||
                (int32_t)callback_query.entry_status < 0) {
                fprintf(stderr, "query SEH callback rundown state: "
                        "attempt=%u ioctl=%ld entry=%#x previous=%#x\n",
                        attempt, query_result, callback_query.entry_status,
                        callback_state);
                exit(EXIT_FAILURE);
            }
            callback_state = callback_query.entry_status;
            callback_query_stop.driver_object = callback_query.driver_object;
            if (call_gateway(gateway, SYS_ioctl, fd,
                             WHISKY_NTMM_DRIVER_STOP,
                             (long)(uintptr_t)&callback_query_stop, 0, 0, 0) != 0)
                fail("stop SEH callback state query");
            if (callback_state & 1)
                break;
            asm volatile("pause" ::: "memory");
        }
        if (!(callback_state & 1))
            fail("SEH callback did not enter concurrently");

        struct whisky_ntmm_driver_start callback_deleter = {};
        struct whisky_ntmm_driver_stop callback_deleter_stop = {};
        struct whisky_ntmm_unicode_string callback_deleter_name = {};
        struct whisky_ntmm_unicode_string callback_delete_registry = {};
        uint16_t callback_deleter_name_buffer[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h',
            'C', 'b', 'D', 'e', 'l', 'e', 't', 'e', 0
        };
        uint16_t callback_delete_registry_buffer[] = { 'D', 0 };

        callback_deleter_name.length = sizeof(callback_deleter_name_buffer) -
                                       sizeof(uint16_t);
        callback_deleter_name.maximum_length = sizeof(callback_deleter_name_buffer);
        callback_deleter_name.buffer = (uintptr_t)callback_deleter_name_buffer;
        callback_delete_registry.length = sizeof(uint16_t);
        callback_delete_registry.maximum_length = sizeof(callback_delete_registry_buffer);
        callback_delete_registry.buffer =
            (uintptr_t)callback_delete_registry_buffer;
        callback_deleter.image_id = seh_image.image_id;
        callback_deleter.driver_name = (uintptr_t)&callback_deleter_name;
        callback_deleter.registry_path = (uintptr_t)&callback_delete_registry;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                         (long)(uintptr_t)&callback_deleter, 0, 0, 0) != 0 ||
            callback_deleter.entry_status != 7)
            fail("delete SEH callback table");
        while (!__atomic_load_n(&shared_handle_test.pnp_delivery_done,
                                __ATOMIC_ACQUIRE))
            asm volatile("pause" ::: "memory");
        if (shared_handle_test.pnp_delivery_result != 0 ||
            callback_lookup.entry_status != 0)
            fail("concurrent SEH callback lookup");
        struct whisky_ntmm_driver_stop callback_lookup_stop = {
            .driver_object = callback_lookup.driver_object,
        };
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&callback_lookup_stop, 0, 0, 0) != 0)
            fail("stop SEH callback lookup driver");
        callback_deleter_stop.driver_object = callback_deleter.driver_object;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&callback_deleter_stop, 0, 0, 0) != 0)
            fail("stop SEH callback deleter");
    }
    if (getenv("WHISKY_SEH_RAISE_TEST")) {
        struct whisky_ntmm_driver_start raise_start = {};
        struct whisky_ntmm_driver_stop raise_stop = {};
        struct whisky_ntmm_unicode_string raise_name = {};
        uint16_t raise_name_buffer[] = {
            '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'S', 'e', 'h', 'R', 'a', 'i', 's', 'e', 0
        };
        uint16_t raise_registry_buffer[] = { 'R', 0 };
        struct whisky_ntmm_unicode_string raise_registry = {
            .length = sizeof(raise_registry_buffer) - sizeof(uint16_t),
            .maximum_length = sizeof(raise_registry_buffer),
            .buffer = (uintptr_t)raise_registry_buffer,
        };
        long raise_start_result;

        raise_start.image_id = seh_image.image_id;
        raise_name.length = sizeof(raise_name_buffer) - sizeof(uint16_t);
        raise_name.maximum_length = sizeof(raise_name_buffer);
        raise_name.buffer = (uintptr_t)raise_name_buffer;
        raise_start.driver_name = (uintptr_t)&raise_name;
        raise_start.registry_path = (uintptr_t)&raise_registry;
        raise_start_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
            (long)(uintptr_t)&raise_start, 0, 0, 0);
        if (raise_start_result || raise_start.entry_status) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "SEH pool-raise fixture status=0x%x ioctl=%ld\\n",
                    raise_start.entry_status, raise_start_result);
            return EXIT_FAILURE;
        }
        raise_stop.driver_object = raise_start.driver_object;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&raise_stop, 0, 0, 0) != 0)
            fail("stop SEH pool-raise fixture");
        trace_gateway(gateway, "SEH pool raise propagation passed\\n", 36);
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&seh_image.image_id, 0, 0, 0) != 0) {
        fail("unload SEH semantic test");
    }
    free(seh_bytes);

    if (getenv("WHISKY_SEH_ONLY")) {
        __atomic_store_n(&shared_handle_test.ready, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_handle_test.release, 1, __ATOMIC_RELEASE);
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_UNREGISTER,
                         0, 0, 0, 0) != 0 ||
            call_gateway(gateway, SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH,
                         PR_SYS_DISPATCH_OFF, 0, 0, 0, 0) != 0 ||
            munmap(gateway, 4096) != 0 || close(fd) != 0)
            fail("release SEH-only context");
        while (!__atomic_load_n(&shared_handle_test.finished,
                                __ATOMIC_ACQUIRE))
            asm volatile("pause" ::: "memory");
        pthread_join(shared_handle_thread, NULL);
        static const char result[] = "SEH_ONLY PASS\n";
        write(STDOUT_FILENO, result, sizeof(result) - 1);
        _exit(0);
    }

    test_stage = 3;
    irp_image.image = (uintptr_t)irp_bytes;
    irp_image.size = (size_t)irp_stat.st_size;
    irp_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                      WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&irp_image, 0, 0, 0) != 0 ||
        irp_image.unresolved_imports || !irp_image.executable)
        fail("stage IRP semantic test");
    irp_name.length = sizeof(irp_name_buffer) - sizeof(uint16_t);
    irp_name.maximum_length = sizeof(irp_name_buffer);
    irp_name.buffer = (uintptr_t)irp_name_buffer;
    irp_start.image_id = irp_image.image_id;
    irp_start.driver_name = (uintptr_t)&irp_name;
    test_stage = 4;
    {
        long start_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
            (long)(uintptr_t)&irp_start, 0, 0, 0);

        test_stage = 5;
        if (start_result != 0) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "IRP completion test failed ioctl=%ld status=0x%x\n",
                    start_result, irp_start.entry_status);
            return EXIT_FAILURE;
        }
        if (irp_start.entry_status != 0) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "IRP completion test failed ioctl=%ld status=0x%x\n",
                    start_result, irp_start.entry_status);
            return EXIT_FAILURE;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        dprintf(STDERR_FILENO, "IRP start returned driver=%p\n",
                (void *)(uintptr_t)irp_start.driver_object);
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    }
    trace_gateway(gateway, "IRP completion and cancellation passed\n", 39);
    if (irp_start.driver_object) {
        struct whisky_ntmm_driver_stop irp_stop = {
            .driver_object = irp_start.driver_object,
        };
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&irp_stop, 0, 0, 0) != 0)
            fail("stop IRP semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&irp_image.image_id, 0, 0, 0) != 0)
        fail("unload IRP semantic test");
    free(irp_bytes);

    test_stage = 6;
    irp_lifecycle_image.image = (uintptr_t)irp_lifecycle_bytes;
    irp_lifecycle_image.size = (size_t)irp_lifecycle_stat.st_size;
    irp_lifecycle_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                               WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&irp_lifecycle_image, 0, 0, 0) != 0 ||
        irp_lifecycle_image.unresolved_imports ||
        !irp_lifecycle_image.executable)
        fail("stage IRP lifecycle semantic test");
    irp_lifecycle_name.length = sizeof(irp_lifecycle_name_buffer) -
                               sizeof(uint16_t);
    irp_lifecycle_name.maximum_length = sizeof(irp_lifecycle_name_buffer);
    irp_lifecycle_name.buffer = (uintptr_t)irp_lifecycle_name_buffer;
    irp_lifecycle_start.image_id = irp_lifecycle_image.image_id;
    irp_lifecycle_start.driver_name = (uintptr_t)&irp_lifecycle_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&irp_lifecycle_start, 0, 0, 0) != 0 ||
        irp_lifecycle_start.entry_status != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "IRP lifecycle test failed status=0x%x\n",
                irp_lifecycle_start.entry_status);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "IRP allocation lifecycle passed\n", 32);
    test_stage = 7;
    if (irp_lifecycle_start.driver_object) {
        test_stage = 71;
        struct whisky_ntmm_driver_stop irp_lifecycle_stop = {
            .driver_object = irp_lifecycle_start.driver_object,
        };
        diagnostic_gateway = (uintptr_t)gateway;
        diagnostic_stop_result = UINT32_MAX;
        long stop_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
            (long)(uintptr_t)&irp_lifecycle_stop, 0, 0, 0);
        diagnostic_stop_result = (uint32_t)stop_result;
        test_stage = 72;
        if (stop_result != 0) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "IRP lifecycle stop failed result=%ld\n",
                    stop_result);
            return EXIT_FAILURE;
        }
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        dprintf(STDERR_FILENO, "IRP lifecycle stop returned\n");
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    }
    {
        test_stage = 73;
        long unload_result = call_gateway(
            gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
            (long)(uintptr_t)&irp_lifecycle_image.image_id, 0, 0, 0);

        if (unload_result != 0)
        fail("unload IRP lifecycle semantic test");
    }
    test_stage = 9;
    free(irp_lifecycle_bytes);

    test_stage = 0;
    pool_image.image = (uintptr_t)pool_bytes;
    pool_image.size = (size_t)pool_stat.st_size;
    pool_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                       WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&pool_image, 0, 0, 0) != 0 ||
        pool_image.unresolved_imports || !pool_image.executable)
        fail("stage pool semantic test");
    test_stage = 9;
    pool_name.length = sizeof(pool_name_buffer) - sizeof(uint16_t);
    pool_name.maximum_length = sizeof(pool_name_buffer);
    pool_name.buffer = (uintptr_t)pool_name_buffer;
    pool_start.image_id = pool_image.image_id;
    pool_start.driver_name = (uintptr_t)&pool_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&pool_start, 0, 0, 0) != 0 ||
        pool_start.entry_status != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "pool semantic test failed status=0x%x object=%p\n",
                pool_start.entry_status,
                (void *)(uintptr_t)pool_start.driver_object);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "pool allocation and IRQL semantics passed\n", 42);
    if (pool_start.driver_object) {
        struct whisky_ntmm_driver_stop pool_stop = {
            .driver_object = pool_start.driver_object,
        };
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&pool_stop, 0, 0, 0) != 0)
            fail("stop pool semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&pool_image.image_id, 0, 0, 0) != 0)
        fail("unload pool semantic test");
    free(pool_bytes);

    precise_time_image.image = (uintptr_t)precise_time_bytes;
    precise_time_image.size = (size_t)precise_time_stat.st_size;
    precise_time_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                               WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&precise_time_image, 0, 0, 0) != 0 ||
        precise_time_image.unresolved_imports ||
        !precise_time_image.executable)
        fail("stage precise time semantic test");
    precise_time_name.length = sizeof(precise_time_name_buffer) - sizeof(uint16_t);
    precise_time_name.maximum_length = sizeof(precise_time_name_buffer);
    precise_time_name.buffer = (uintptr_t)precise_time_name_buffer;
    precise_time_start.image_id = precise_time_image.image_id;
    precise_time_start.driver_name = (uintptr_t)&precise_time_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&precise_time_start, 0, 0, 0) != 0 ||
        precise_time_start.entry_status != 0 ||
        !precise_time_start.driver_object) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "precise time semantic test failed status=0x%x object=%p\n",
                precise_time_start.entry_status,
                (void *)(uintptr_t)precise_time_start.driver_object);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "unbiased time semantics passed\n", 31);
    {
        struct whisky_ntmm_driver_stop precise_time_stop = {
            .driver_object = precise_time_start.driver_object,
        };
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&precise_time_stop, 0, 0, 0) != 0 ||
            !precise_time_stop.unload_called)
            fail("stop precise time semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&precise_time_image.image_id, 0, 0, 0) != 0)
        fail("unload precise time semantic test");
    free(precise_time_bytes);

    coalescable_timer_image.image = (uintptr_t)coalescable_timer_bytes;
    coalescable_timer_image.size = (size_t)coalescable_timer_stat.st_size;
    coalescable_timer_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                                    WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&coalescable_timer_image, 0, 0, 0) != 0 ||
        coalescable_timer_image.unresolved_imports ||
        !coalescable_timer_image.executable)
        fail("stage coalescable timer semantic test");
    coalescable_timer_name.length = sizeof(coalescable_timer_name_buffer) -
                                   sizeof(uint16_t);
    coalescable_timer_name.maximum_length =
        sizeof(coalescable_timer_name_buffer);
    coalescable_timer_name.buffer = (uintptr_t)coalescable_timer_name_buffer;
    coalescable_timer_start.image_id = coalescable_timer_image.image_id;
    coalescable_timer_start.driver_name =
        (uintptr_t)&coalescable_timer_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&coalescable_timer_start, 0, 0, 0) != 0 ||
        coalescable_timer_start.entry_status != 0 ||
        !coalescable_timer_start.driver_object) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "coalescable timer semantic test failed status=0x%x object=%p\n",
                coalescable_timer_start.entry_status,
                (void *)(uintptr_t)coalescable_timer_start.driver_object);
        return EXIT_FAILURE;
    }
    {
        static const char marker[] = "coalescable timer semantics passed\n";
        struct whisky_ntmm_driver_stop coalescable_timer_stop = {
            .driver_object = coalescable_timer_start.driver_object,
        };

        trace_gateway(gateway, marker, sizeof(marker) - 1);
        long stop_rc = call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                                    (long)(uintptr_t)&coalescable_timer_stop, 0, 0, 0);

        if (stop_rc || !coalescable_timer_stop.unload_called) {
            /* The gateway returns a raw syscall result and leaves errno alone. */
            if (thread_selector_pointer)
                *thread_selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
            else if (selector_pointer)
                *selector_pointer = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "stop coalescable timer semantic test: rc=%ld unload_called=%u\n",
                    stop_rc, coalescable_timer_stop.unload_called);
            return EXIT_FAILURE;
        }
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&coalescable_timer_image.image_id,
                     0, 0, 0) != 0)
        fail("unload coalescable timer semantic test");
    free(coalescable_timer_bytes);

    power_setting_image.image = (uintptr_t)power_setting_bytes;
    power_setting_image.size = (size_t)power_setting_stat.st_size;
    power_setting_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                                WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&power_setting_image, 0, 0, 0) != 0 ||
        power_setting_image.unresolved_imports ||
        !power_setting_image.executable)
        fail("stage power setting semantic test");
    power_setting_name.length = sizeof(power_setting_name_buffer) -
                                sizeof(uint16_t);
    power_setting_name.maximum_length = sizeof(power_setting_name_buffer);
    power_setting_name.buffer = (uintptr_t)power_setting_name_buffer;
    power_setting_start.image_id = power_setting_image.image_id;
    power_setting_start.driver_name = (uintptr_t)&power_setting_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&power_setting_start, 0, 0, 0) != 0 ||
        power_setting_start.entry_status != 0 ||
        !power_setting_start.driver_object) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "power setting semantic test failed status=0x%x object=%p\n",
                power_setting_start.entry_status,
                (void *)(uintptr_t)power_setting_start.driver_object);
        return EXIT_FAILURE;
    }
    {
        struct whisky_ntmm_driver_stop power_setting_stop = {
            .driver_object = power_setting_start.driver_object,
        };

        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&power_setting_stop, 0, 0, 0) != 0 ||
            !power_setting_stop.unload_called)
            fail("stop power setting semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&power_setting_image.image_id,
                     0, 0, 0) != 0)
        fail("unload power setting semantic test");
    free(power_setting_bytes);

    sid_conversion_image.image = (uintptr_t)sid_conversion_bytes;
    sid_conversion_image.size = (size_t)sid_conversion_stat.st_size;
    sid_conversion_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                                 WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&sid_conversion_image, 0, 0, 0) != 0 ||
        sid_conversion_image.unresolved_imports ||
        !sid_conversion_image.executable)
        fail("stage SID conversion semantic test");
    sid_conversion_name.length = sizeof(sid_conversion_name_buffer) -
                                sizeof(uint16_t);
    sid_conversion_name.maximum_length = sizeof(sid_conversion_name_buffer);
    sid_conversion_name.buffer = (uintptr_t)sid_conversion_name_buffer;
    sid_conversion_start.image_id = sid_conversion_image.image_id;
    sid_conversion_start.driver_name = (uintptr_t)&sid_conversion_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&sid_conversion_start, 0, 0, 0) != 0 ||
        sid_conversion_start.entry_status != 0 ||
        !sid_conversion_start.driver_object) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "SID conversion semantic test failed status=0x%x object=%p\n",
                sid_conversion_start.entry_status,
                (void *)(uintptr_t)sid_conversion_start.driver_object);
        return EXIT_FAILURE;
    }
    {
        struct whisky_ntmm_driver_stop sid_conversion_stop = {
            .driver_object = sid_conversion_start.driver_object,
        };
        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&sid_conversion_stop, 0, 0, 0) != 0 ||
            !sid_conversion_stop.unload_called)
            fail("stop SID conversion semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&sid_conversion_image.image_id,
                     0, 0, 0) != 0)
        fail("unload SID conversion semantic test");
    trace_gateway(gateway, "SID conversion semantics passed\n", 31);
    free(sid_conversion_bytes);

    alpc_message_attribute_image.image =
        (uintptr_t)alpc_message_attribute_bytes;
    alpc_message_attribute_image.size =
        (size_t)alpc_message_attribute_stat.st_size;
    alpc_message_attribute_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                                         WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&alpc_message_attribute_image,
                     0, 0, 0) != 0 ||
        alpc_message_attribute_image.unresolved_imports ||
        !alpc_message_attribute_image.executable)
        fail("stage ALPC message-attribute semantic test");
    alpc_message_attribute_name.length =
        sizeof(alpc_message_attribute_name_buffer) - sizeof(uint16_t);
    alpc_message_attribute_name.maximum_length =
        sizeof(alpc_message_attribute_name_buffer);
    alpc_message_attribute_name.buffer =
        (uintptr_t)alpc_message_attribute_name_buffer;
    alpc_message_attribute_start.image_id =
        alpc_message_attribute_image.image_id;
    alpc_message_attribute_start.driver_name =
        (uintptr_t)&alpc_message_attribute_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&alpc_message_attribute_start,
                     0, 0, 0) != 0 ||
        alpc_message_attribute_start.entry_status != 0 ||
        !alpc_message_attribute_start.driver_object) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "ALPC message-attribute test failed status=0x%x object=%p\n",
                alpc_message_attribute_start.entry_status,
                (void *)(uintptr_t)alpc_message_attribute_start.driver_object);
        return EXIT_FAILURE;
    }
    {
        struct whisky_ntmm_driver_stop stop = {
            .driver_object = alpc_message_attribute_start.driver_object,
        };

        if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                         (long)(uintptr_t)&stop, 0, 0, 0) != 0 ||
            !stop.unload_called)
            fail("stop ALPC message-attribute semantic test");
    }
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&alpc_message_attribute_image.image_id,
                     0, 0, 0) != 0)
        fail("unload ALPC message-attribute semantic test");
    trace_gateway(gateway, "ALPC message-attribute semantics passed\n", 40);
    free(alpc_message_attribute_bytes);

    driver_name.length = (sizeof(driver_name_buffer) - sizeof(uint16_t));
    driver_name.maximum_length = sizeof(driver_name_buffer);
    driver_name.buffer = (uintptr_t)driver_name_buffer;
    registry_name.length = (sizeof(registry_name_buffer) - sizeof(uint16_t));
    registry_name.maximum_length = sizeof(registry_name_buffer);
    registry_name.buffer = (uintptr_t)registry_name_buffer;
    driver_start.image_id = driver_image.image_id;
    driver_start.driver_name = (uintptr_t)&driver_name;
    driver_start.registry_path = (uintptr_t)&registry_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&driver_start, 0, 0, 0) != 0 ||
        driver_start.entry_status != 0 || !driver_start.driver_object) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "null.sys DriverEntry failed ioctl=%d status=0x%x object=%p\n",
                errno, driver_start.entry_status,
                (void *)(uintptr_t)driver_start.driver_object);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "null.sys DriverEntry passed\n", 28);
    driver_stop.driver_object = driver_start.driver_object;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_STOP,
                     (long)(uintptr_t)&driver_stop, 0, 0, 0) != 0 ||
        !driver_stop.unload_called) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fail("null.sys DriverUnload");
    }
    trace_gateway(gateway, "null.sys DriverUnload passed\n", 29);
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&driver_image.image_id, 0, 0, 0) != 0)
        fail("unload null.sys image");

    hwpolicy_image.image = (uintptr_t)hwpolicy_bytes;
    hwpolicy_image.size = (size_t)hwpolicy_stat.st_size;
    hwpolicy_image.flags = WHISKY_NTMM_PE_KERNEL_IMAGE |
                           WHISKY_NTMM_PE_EXECUTABLE;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_LOAD,
                     (long)(uintptr_t)&hwpolicy_image, 0, 0, 0) != 0 ||
        hwpolicy_image.import_count != 0 ||
        hwpolicy_image.unresolved_imports != 0 ||
        !hwpolicy_image.executable) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fail("stage hwpolicy.sys");
    }
    hwpolicy_name.length = sizeof(hwpolicy_name_buffer) - sizeof(uint16_t);
    hwpolicy_name.maximum_length = sizeof(hwpolicy_name_buffer);
    hwpolicy_name.buffer = (uintptr_t)hwpolicy_name_buffer;
    hwpolicy_start.image_id = hwpolicy_image.image_id;
    hwpolicy_start.driver_name = (uintptr_t)&hwpolicy_name;
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_DRIVER_START,
                     (long)(uintptr_t)&hwpolicy_start, 0, 0, 0) != 0 ||
        hwpolicy_start.driver_object != 0 ||
        hwpolicy_start.entry_status != STATUS_NOT_IMPLEMENTED) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "hwpolicy DriverEntry status=0x%x object=%p\n",
                hwpolicy_start.entry_status,
                (void *)(uintptr_t)hwpolicy_start.driver_object);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "hwpolicy failure unwind passed\n", 31);
    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_PE_UNLOAD,
                     (long)(uintptr_t)&hwpolicy_image.image_id, 0, 0, 0) != 0)
        fail("unload hwpolicy.sys image");
    free(hwpolicy_bytes);

    struct nt_object_attributes section_attributes = {
        .length = sizeof(section_attributes),
        .attributes = 2,
    };
    int64_t section_maximum_size = 0x18;
    uint64_t section_handle = 0;
    long section_status = call_ntcreate_section(
        ntcreate_section_stub, &section_handle, 0x000f001f,
        &section_attributes, &section_maximum_size, 0x04, 0x08400000, 0);
    if (section_status != 0 || !section_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "NtCreateSection baseline status=0x%016lx handle=0x%016lx max=0x%016lx\n",
                (unsigned long)section_status,
                (unsigned long)section_handle,
                (unsigned long)section_maximum_size);
        return EXIT_FAILURE;
    }
    unsigned long section_base = 0;
    unsigned long section_view_size = 0;
    if (call_ntmap_view(ntmap_view_stub, section_handle, (unsigned long)-1,
                        &section_base, 0, 0, NULL, &section_view_size,
                        2, 0, 0x04) != 0 || !section_base ||
        section_view_size != 4096) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtMapViewOfSection failed\n", 27);
        call_ntdll_stub(ntclose_stub, (long)section_handle);
        return EXIT_FAILURE;
    }
    unsigned long invalid_base = 0;
    unsigned long invalid_size = 0;
    long invalid_inherit_status = call_ntmap_view(
        ntmap_view_stub, section_handle, (unsigned long)-1,
        &invalid_base, 0, 0, NULL, &invalid_size, 3, 0, 0x04);
    long incompatible_protection_status = call_ntmap_view(
        ntmap_view_stub, section_handle, (unsigned long)-1,
        &invalid_base, 0, 0, NULL, &invalid_size, 2, 0, 0x01);
    long invalid_protection_status = call_ntmap_view(
        ntmap_view_stub, section_handle, (unsigned long)-1,
        &invalid_base, 0, 0, NULL, &invalid_size, 2, 0, 0);
    if (invalid_inherit_status != (long)0xc000000dUL ||
        incompatible_protection_status != (long)0xc000004eUL ||
        invalid_protection_status != (long)0xc0000045UL) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "section statuses inherit=0x%lx incompatible=0x%lx invalid=0x%lx\n",
                (unsigned long)invalid_inherit_status,
                (unsigned long)incompatible_protection_status,
                (unsigned long)invalid_protection_status);
        trace_gateway(gateway, "section status mapping failed\n", 30);
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)section_base, 0);
        call_ntdll_stub(ntclose_stub, (long)section_handle);
        return EXIT_FAILURE;
    }
    *(volatile uint64_t *)(uintptr_t)section_base = 0x574849534b595345ULL;
    if (*(volatile uint64_t *)(uintptr_t)section_base !=
            0x574849534b595345ULL ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)section_base, 0) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)section_handle) != 0) {
        trace_gateway(gateway, "section lifetime failed\n", 25);
        return EXIT_FAILURE;
    }
    const uint32_t read_grants[] = {0x4, 0x80000000U};
    for (size_t index = 0; index < sizeof(read_grants) / sizeof(read_grants[0]);
         ++index) {
        section_maximum_size = 0x1000;
        section_handle = 0;
        long read_handle_create_status = call_ntcreate_section(
            ntcreate_section_stub, &section_handle, read_grants[index],
            &section_attributes, &section_maximum_size, 0x04, 0x08000000, 0);
        if (read_handle_create_status != 0 || !section_handle) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "section read-handle create status=0x%lx handle=0x%lx\n",
                    (unsigned long)read_handle_create_status,
                    (unsigned long)section_handle);
            trace_gateway(gateway, "section read-handle create failed\n", 34);
            return EXIT_FAILURE;
        }
        unsigned long rights_base = 0;
        unsigned long rights_size = 0;
        long granted_read_status = call_ntmap_view(
            ntmap_view_stub, section_handle, (unsigned long)-1,
            &rights_base, 0, 0, NULL, &rights_size, 2, 0, 0x02);
        if (granted_read_status != 0 || !rights_base) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "section granted-read status=0x%lx base=0x%lx\n",
                    (unsigned long)granted_read_status,
                    (unsigned long)rights_base);
            trace_gateway(gateway, "section granted-read map failed\n", 32);
            return EXIT_FAILURE;
        }
        unsigned long denied_base = 0;
        unsigned long denied_size = 0;
        const long denied_write_status = call_ntmap_view(
            ntmap_view_stub, section_handle, (unsigned long)-1,
            &denied_base, 0, 0, NULL, &denied_size, 2, 0, 0x04);
        if (denied_write_status != (long)0xc0000022UL ||
            call_ntdll_stub3(ntunmap_view_stub, -1, (long)rights_base, 0) != 0 ||
            call_ntdll_stub(ntclose_stub, (long)section_handle) != 0) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "section granted access denied write status=0x%lx\n",
                    (unsigned long)denied_write_status);
            return EXIT_FAILURE;
        }
    }
    trace_gateway(gateway, "section access rights passed\n", 29);
    /* A non-NULL BaseAddress is an exact placement request.  Reuse the
     * released address, then prove a second live view reports a conflict. */
    unsigned long requested_section_base = section_base;
    section_handle = 0;
    section_maximum_size = 0x1000;
    if (call_ntcreate_section(ntcreate_section_stub, &section_handle,
                              0x000f001f, &section_attributes,
                              &section_maximum_size, 0x04, 0x08400000, 0) != 0 ||
        !section_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtCreateSection placement case failed\n", 39);
        return EXIT_FAILURE;
    }
    section_base = requested_section_base;
    section_view_size = 0;
    if (call_ntmap_view(ntmap_view_stub, section_handle, (unsigned long)-1,
                        &section_base, 0, 0, NULL, &section_view_size,
                        2, 0, 0x04) != 0 ||
        section_base != requested_section_base) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtMapViewOfSection placement failed\n", 35);
        return EXIT_FAILURE;
    }
    unsigned long conflicting_base = requested_section_base;
    unsigned long conflicting_size = 0;
    long conflict_status = call_ntmap_view(
        ntmap_view_stub, section_handle, (unsigned long)-1,
        &conflicting_base, 0, 0, NULL, &conflicting_size, 2, 0, 0x04);
    if (conflict_status != (long)0xc0000018UL ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)section_base, 0) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)section_handle) != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtMapViewOfSection conflict failed\n", 36);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "section exact placement passed\n", 32);
    uint16_t named_section_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'S', 'e', 'c', 't', 'i', 'o', 'n'
    };
    struct nt_unicode_string named_section_name = {
        .length = sizeof(named_section_buffer),
        .maximum_length = sizeof(named_section_buffer),
        .buffer = (uintptr_t)named_section_buffer,
    };
    section_attributes.object_name = (uintptr_t)&named_section_name;
    section_handle = 0;
    section_maximum_size = 0x1000;
    if (call_ntcreate_section(ntcreate_section_stub, &section_handle,
                              0x000f001f, &section_attributes,
                              &section_maximum_size, 0x04, 0x08400000, 0) != 0 ||
        !section_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "named section create failed\n", 29);
        return EXIT_FAILURE;
    }
    uint64_t named_section_handle = 0;
    section_attributes.attributes |= 0x80;
    section_maximum_size = 0x2000;
    long named_open_status = call_ntcreate_section(
        ntcreate_section_stub, &named_section_handle, 0x000f001f,
        &section_attributes, &section_maximum_size, 0x04, 0x08400000, 0);
    section_attributes.object_name = 0;
    section_attributes.attributes &= ~0x80U;
    unsigned long named_view_a = 0;
    unsigned long named_view_b = 0;
    unsigned long named_view_size_a = 0;
    unsigned long named_view_size_b = 0;
    if (named_open_status != (long)0x40000000UL || !named_section_handle ||
        call_ntmap_view(ntmap_view_stub, section_handle, (unsigned long)-1,
                        &named_view_a, 0, 0, NULL, &named_view_size_a,
                        2, 0, 0x04) != 0 ||
        call_ntmap_view(ntmap_view_stub, named_section_handle,
                        (unsigned long)-1, &named_view_b, 0, 0, NULL,
                        &named_view_size_b, 2, 0, 0x04) != 0 ||
        !named_view_a || !named_view_b ||
        named_view_size_a != named_view_size_b) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "named section open-if failed\n", 30);
        return EXIT_FAILURE;
    }
    *(volatile unsigned char *)(uintptr_t)named_view_a = 0xa6;
    if (*(volatile unsigned char *)(uintptr_t)named_view_b != 0xa6 ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)named_view_a, 0) != 0 ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)named_view_b, 0) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)named_section_handle) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)section_handle) != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "named section open-if failed\n", 30);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "named section open-if passed\n", 30);
    section_handle = 0;
    section_maximum_size = 0x1000;
    if (call_ntcreate_section(ntcreate_section_stub, &section_handle,
                              0x000f001f, &section_attributes,
                              &section_maximum_size, 0x04, 0x08400000, 0) != 0 ||
        !section_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtCreateSection copy case failed\n", 34);
        return EXIT_FAILURE;
    }
    unsigned long copy_base_a = 0;
    unsigned long copy_base_b = 0;
    unsigned long copy_view_size_a = 0;
    unsigned long copy_view_size_b = 0;
    if (call_ntmap_view(ntmap_view_stub, section_handle, (unsigned long)-1,
                        &copy_base_a, 0, 0, NULL, &copy_view_size_a,
                        2, 0, 0x08) != 0 ||
        call_ntmap_view(ntmap_view_stub, section_handle, (unsigned long)-1,
                        &copy_base_b, 0, 0, NULL, &copy_view_size_b,
                        2, 0, 0x08) != 0 || !copy_base_a || !copy_base_b) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtMapViewOfSection copy case failed\n", 35);
        return EXIT_FAILURE;
    }
    *(volatile unsigned char *)(uintptr_t)copy_base_a = 0x7a;
    if (*(volatile unsigned char *)(uintptr_t)copy_base_b != 0 ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)copy_base_a, 0) != 0 ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)copy_base_b, 0) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)section_handle) != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtMapViewOfSection copy semantics failed\n", 40);
        return EXIT_FAILURE;
    }
    section_handle = 0;
    section_maximum_size = 0x18;
    if (call_ntcreate_section(ntcreate_section_stub, &section_handle,
                              0x000f001f, &section_attributes,
                              &section_maximum_size, 0x04, 0x08400000, 0) != 0 ||
        !section_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "NtCreateSection commit case failed\n", 35);
        return EXIT_FAILURE;
    }
    section_base = 0;
    section_view_size = 0;
    long commit_map_status = call_ntmap_view(
        ntmap_view_stub, section_handle, (unsigned long)-1, &section_base, 0,
        4096, NULL, &section_view_size, 2, 0x1000, 0x04);
    if (commit_map_status != 0 || !section_base ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)section_base, 0) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)section_handle) != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "NtMapViewOfSection commit status=0x%016lx base=0x%016lx size=0x%016lx\n",
                (unsigned long)commit_map_status,
                (unsigned long)section_base,
                (unsigned long)section_view_size);
        return EXIT_FAILURE;
    }

    section_handle = 0;
    section_maximum_size = 0x1000;
    long reserve_status = call_ntcreate_section(
        ntcreate_section_stub, &section_handle, 0x000f001f,
        &section_attributes, &section_maximum_size, 0x04, 0x04400000, 0);
    if (reserve_status != 0 || !section_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "NtCreateSection reserve status=0x%016lx handle=0x%016lx\n",
                (unsigned long)reserve_status,
                (unsigned long)section_handle);
        return EXIT_FAILURE;
    }
    unsigned long reserve_base_a = 0;
    unsigned long reserve_base_b = 0;
    unsigned long reserve_view_size_a = 0;
    unsigned long reserve_view_size_b = 0;
    if (call_ntmap_view(ntmap_view_stub, section_handle, (unsigned long)-1,
                        &reserve_base_a, 0, 4096, NULL,
                        &reserve_view_size_a, 2, 0x1000, 0x04) != 0 ||
        call_ntmap_view(ntmap_view_stub, section_handle, (unsigned long)-1,
                        &reserve_base_b, 0, 4096, NULL,
                        &reserve_view_size_b, 2, 0x1000, 0x04) != 0 ||
        !reserve_base_a || !reserve_base_b) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "reserved section map failed\n", 28);
        return EXIT_FAILURE;
    }
    *(volatile unsigned char *)(uintptr_t)reserve_base_a = 0x6d;
    if (*(volatile unsigned char *)(uintptr_t)reserve_base_b != 0x6d ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)reserve_base_a, 0) != 0 ||
        call_ntdll_stub3(ntunmap_view_stub, -1, (long)reserve_base_b, 0) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)section_handle) != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "reserved section commit failed\n", 32);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "section create/map/unmap passed\n", 33);

    {
        struct {
            uint8_t revision;
            uint8_t sbz1;
            uint16_t control;
            uint32_t owner;
            uint32_t group;
            uint32_t sacl;
            uint32_t dacl;
            uint8_t acl_revision;
            uint8_t acl_sbz1;
            uint16_t acl_size;
            uint16_t ace_count;
            uint16_t acl_sbz2;
            uint8_t ace_type;
            uint8_t ace_flags;
            uint16_t ace_size;
            uint32_t ace_mask;
            uint8_t everyone_sid[12];
        } descriptor = {
            .revision = 1,
            .control = 0x8004,
            .dacl = 20,
            .acl_revision = 2,
            .acl_size = 28,
            .ace_count = 1,
            .ace_type = 0,
            .ace_size = 20,
            .ace_mask = 0x10,
            .everyone_sid = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
        };
        struct nt_object_attributes security_attributes = {
            .length = sizeof(security_attributes),
            .security_descriptor = (uintptr_t)&descriptor,
        };
        uint64_t secured_handle = 0;
        long allowed_status = call_ntdll_stub3(
            ntcreate_directory_stub, (long)(uintptr_t)&secured_handle, 0x10,
            (long)(uintptr_t)&security_attributes);

        if (allowed_status != 0 || !secured_handle ||
            call_ntdll_stub(ntclose_stub, (long)secured_handle) != 0) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            trace_gateway(gateway, "secured object allow failed\n", 29);
            return EXIT_FAILURE;
        }
        secured_handle = 0;
        long denied_status = call_ntdll_stub3(
            ntcreate_directory_stub, (long)(uintptr_t)&secured_handle, 0x20,
            (long)(uintptr_t)&security_attributes);
        if (denied_status != (long)0xc0000022UL || secured_handle) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr,
                    "secured object deny status=0x%lx handle=0x%lx\n",
                    (unsigned long)denied_status,
                    (unsigned long)secured_handle);
            return EXIT_FAILURE;
        }
        static const uint16_t secured_name_buffer[] = u"\\WhiskySecuredDirectory";
        const struct nt_unicode_string secured_name = {
            .length = sizeof(secured_name_buffer) - sizeof(uint16_t),
            .maximum_length = sizeof(secured_name_buffer),
            .buffer = (uintptr_t)secured_name_buffer,
        };
        uint64_t reopened_handle = 0;
        uint64_t rejected_handle = 0;

        descriptor.ace_mask = 1;
        security_attributes.object_name = (uintptr_t)&secured_name;
        allowed_status = call_ntdll_stub3(
            ntcreate_directory_stub, (long)(uintptr_t)&secured_handle, 1,
            (long)(uintptr_t)&security_attributes);
        if (allowed_status || !secured_handle) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "secured directory create status=0x%lx\n",
                    (unsigned long)allowed_status);
            return EXIT_FAILURE;
        }
        security_attributes.security_descriptor = 0;
        allowed_status = call_ntdll_stub3(
            ntopen_directory_stub, (long)(uintptr_t)&reopened_handle, 1,
            (long)(uintptr_t)&security_attributes);
        denied_status = call_ntdll_stub3(
            ntopen_directory_stub, (long)(uintptr_t)&rejected_handle, 2,
            (long)(uintptr_t)&security_attributes);
        if (allowed_status || !reopened_handle ||
            denied_status != (long)0xc0000022UL || rejected_handle ||
            call_ntdll_stub(ntclose_stub, (long)reopened_handle) ||
            call_ntdll_stub(ntclose_stub, (long)secured_handle)) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "secured directory reopen allow=0x%lx deny=0x%lx\n",
                    (unsigned long)allowed_status, (unsigned long)denied_status);
            return EXIT_FAILURE;
        }
        struct {
            uint8_t revision;
            uint8_t sbz1;
            uint16_t control;
            uint32_t padding;
            uint64_t owner;
            uint64_t group;
            uint64_t sacl;
            uint64_t dacl;
        } absolute_descriptor = {
            .revision = 1,
            .control = 4,
            .dacl = (uintptr_t)&descriptor.acl_revision,
        };
        security_attributes.object_name = 0;
        security_attributes.security_descriptor = (uintptr_t)&absolute_descriptor;
        secured_handle = 0;
        allowed_status = call_ntdll_stub3(
            ntcreate_directory_stub, (long)(uintptr_t)&secured_handle, 1,
            (long)(uintptr_t)&security_attributes);
        denied_status = call_ntdll_stub3(
            ntcreate_directory_stub, (long)(uintptr_t)&rejected_handle, 2,
            (long)(uintptr_t)&security_attributes);
        if (allowed_status || !secured_handle ||
            denied_status != (long)0xc0000022UL || rejected_handle ||
            call_ntdll_stub(ntclose_stub, (long)secured_handle)) {
            selector = SYSCALL_DISPATCH_FILTER_ALLOW;
            fprintf(stderr, "absolute descriptor allow=0x%lx deny=0x%lx\n",
                    (unsigned long)allowed_status, (unsigned long)denied_status);
            return EXIT_FAILURE;
        }
    }
    trace_gateway(gateway, "object descriptor access passed\n", 32);


    errno = 0;
    const long ntdll_close = call_ntdll_stub(
        ntclose_stub,
        0x12345678L);
    trace_gateway(gateway, ntdll_close == (long)STATUS_INVALID_HANDLE ?
                  "initial NtClose passed\n" : "initial NtClose failed\n",
                  ntdll_close == (long)STATUS_INVALID_HANDLE ? 23 : 23);
    if (ntdll_close != (long)STATUS_INVALID_HANDLE) {
        trace_gateway(gateway, "initial NtClose mismatch\n", 25);
        return EXIT_FAILURE;
    }
    test_stage = 3;

    struct nt_object_attributes object_attributes = {
        .length = sizeof(object_attributes),
    };
    uint64_t directory_handle = 0;
    const long create_status = call_ntdll_stub3(
        ntcreate_directory_stub, (long)(uintptr_t)&directory_handle,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    if (create_status != 0 || directory_handle == 0) {
        fprintf(stderr, "NtCreateDirectoryObject status=0x%lx handle=0x%llx\n",
                (unsigned long)create_status,
                (unsigned long long)directory_handle);
        return EXIT_FAILURE;
    }
    test_stage = 4;
    const long close_status = call_ntdll_stub(ntclose_stub,
                                               (long)directory_handle);
    const long double_close_status = call_ntdll_stub(
        ntclose_stub, (long)directory_handle);
    if (close_status != 0 ||
        double_close_status != (long)STATUS_INVALID_HANDLE) {
        fprintf(stderr, "NtClose lifecycle first=0x%lx second=0x%lx\n",
                (unsigned long)close_status,
                (unsigned long)double_close_status);
        return EXIT_FAILURE;
    }

    uint16_t named_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'T', 'e', 's', 't',
    };
    struct nt_unicode_string named_string = {
        .length = sizeof(named_buffer),
        .maximum_length = sizeof(named_buffer),
        .buffer = (uintptr_t)named_buffer,
    };
    object_attributes.object_name = (uintptr_t)&named_string;
    uint64_t named_handle = 0;
    const long named_status = call_ntdll_stub3(
        ntcreate_directory_stub, (long)(uintptr_t)&named_handle,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    trace_gateway(gateway, named_status == 0 ?
                  "named create passed\n" : "named create failed\n", 20);
    if (named_status != 0 || !named_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "named directory create failed status=0x%lx handle=0x%llx\n",
                (unsigned long)named_status,
                (unsigned long long)named_handle);
        return EXIT_FAILURE;
    }
    uint64_t collision_handle = 0xfeedfacecafebeefULL;
    const long collision_status = call_ntdll_stub3(
        ntcreate_directory_stub, (long)(uintptr_t)&collision_handle,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    trace_gateway(gateway, collision_status == (long)STATUS_OBJECT_NAME_COLLISION ?
                  "collision passed\n" : "collision failed\n", 18);
    if (collision_status != (long)STATUS_OBJECT_NAME_COLLISION ||
        collision_handle != 0xfeedfacecafebeefULL) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "named directory collision mismatch status=0x%lx handle=0x%llx\n",
                (unsigned long)collision_status,
                (unsigned long long)collision_handle);
        return EXIT_FAILURE;
    }
    object_attributes.attributes |= 0x80;
    uint64_t open_if_handle_a = 0;
    uint64_t open_if_handle_b = 0;
    const long open_if_status_a = call_ntdll_stub3(
        ntcreate_directory_stub, (long)(uintptr_t)&open_if_handle_a,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    const long open_if_status_b = call_ntdll_stub3(
        ntcreate_directory_stub, (long)(uintptr_t)&open_if_handle_b,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    const int open_if_values_valid =
        open_if_status_a == 0x40000000L && open_if_status_b == 0x40000000L &&
        open_if_handle_a && open_if_handle_b &&
        open_if_handle_a != open_if_handle_b &&
        open_if_handle_a != named_handle && open_if_handle_b != named_handle;
    const long open_if_close_b = open_if_handle_b ?
        call_ntdll_stub(ntclose_stub, (long)open_if_handle_b) :
        (long)STATUS_INVALID_HANDLE;
    const long open_if_close_a = open_if_handle_a ?
        call_ntdll_stub(ntclose_stub, (long)open_if_handle_a) :
        (long)STATUS_INVALID_HANDLE;
    if (!open_if_values_valid || open_if_close_b != 0 ||
        open_if_close_a != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "overlapping OBJ_OPENIF handles status_a=0x%lx handle_a=0x%llx status_b=0x%lx handle_b=0x%llx close_a=0x%lx close_b=0x%lx\n",
                (unsigned long)open_if_status_a,
                (unsigned long long)open_if_handle_a,
                (unsigned long)open_if_status_b,
                (unsigned long long)open_if_handle_b,
                (unsigned long)open_if_close_a,
                (unsigned long)open_if_close_b);
        return EXIT_FAILURE;
    }
    object_attributes.attributes &= ~0x80U;
    uint64_t opened_named_handle = 0;
    const long open_status = call_ntdll_stub3(
        ntopen_directory_stub, (long)(uintptr_t)&opened_named_handle,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    if (open_status != 0 || !opened_named_handle ||
        call_ntdll_stub(ntclose_stub, (long)opened_named_handle) != 0) {
        trace_gateway(gateway, "named open failed\n", 18);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "named open passed\n", 18);
    if (test_nls) {
        static const uint16_t lower[] = {'\\', 0x0142};
        static const uint16_t upper[] = {'\\', 0x0141};
        struct nt_unicode_string name = {
            .length = sizeof(lower),
            .maximum_length = sizeof(lower),
            .buffer = (uintptr_t)lower,
        };
        struct nt_object_attributes attributes = {
            .length = sizeof(attributes),
            .object_name = (uintptr_t)&name,
            .attributes = 0x40,
        };
        uint64_t created = 0, opened = 0;

        if (call_ntdll_stub3(ntcreate_directory_stub, (uintptr_t)&created,
                             1, (uintptr_t)&attributes) || !created)
            fail("create non-ASCII directory");
        name.buffer = (uintptr_t)upper;
        if (call_ntdll_stub3(ntopen_directory_stub, (uintptr_t)&opened,
                             1, (uintptr_t)&attributes) || !opened ||
            call_ntdll_stub(ntclose_stub, opened) ||
            call_ntdll_stub(ntclose_stub, created))
            fail("open non-ASCII directory case-insensitively");
        trace_gateway(gateway, "Windows NLS namespace comparison passed\n", 0);
    }

    uint16_t permanent_name_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'P', 'e', 'r', 'm', 'a', 'n', 'e', 'n', 't'
    };
    struct nt_unicode_string permanent_name = {
        .length = sizeof(permanent_name_buffer),
        .maximum_length = sizeof(permanent_name_buffer),
        .buffer = (uintptr_t)permanent_name_buffer,
    };
    object_attributes.object_name = (uintptr_t)&permanent_name;
    uint64_t permanent_handle = 0;
    if (call_ntdll_stub3(ntcreate_directory_stub,
                         (long)(uintptr_t)&permanent_handle, 0x000f000f,
                         (long)(uintptr_t)&object_attributes) != 0 ||
        call_ntdll_stub(ntmake_permanent_stub,
                        (long)permanent_handle) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)permanent_handle) != 0) {
        trace_gateway(gateway, "permanent transition failed\n", 28);
        return EXIT_FAILURE;
    }
    uint64_t permanent_open_handle = 0;
    if (call_ntdll_stub3(ntopen_directory_stub,
                         (long)(uintptr_t)&permanent_open_handle,
                         0x000f000f,
                         (long)(uintptr_t)&object_attributes) != 0 ||
        call_ntdll_stub(ntmake_temporary_stub,
                        (long)permanent_open_handle) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)permanent_open_handle) != 0) {
        trace_gateway(gateway, "temporary transition failed\n", 28);
        return EXIT_FAILURE;
    }
    uint64_t removed_permanent_handle = 0;
    const long removed_permanent_status = call_ntdll_stub3(
        ntopen_directory_stub, (long)(uintptr_t)&removed_permanent_handle,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    if (removed_permanent_status != (long)STATUS_OBJECT_NAME_NOT_FOUND) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "permanent teardown status=0x%lx\n",
                (unsigned long)removed_permanent_status);
        trace_gateway(gateway, "permanent teardown failed\n", 27);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "permanent lifecycle passed\n", 27);

    object_attributes.object_name = (uintptr_t)&named_string;
    shared_handle_test.stress_name = &named_string;
    __atomic_store_n(&shared_handle_test.stress_start, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&shared_handle_test.stress_entered,
                            __ATOMIC_ACQUIRE))
        asm volatile("pause" ::: "memory");
    if (call_ntdll_stub(ntclose_stub, (long)named_handle) != 0)
        fail("named directory close");
    __atomic_store_n(&shared_handle_test.stress_release, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&shared_handle_test.stress_done, __ATOMIC_ACQUIRE))
        asm volatile("pause" ::: "memory");
    if (shared_handle_test.stress_errors != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "namespace stress errors=%d\n",
                shared_handle_test.stress_errors);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "named close passed\n", 19);

    uint16_t parent_name_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'P', 'a', 'r', 'e', 'n', 't',
    };
    uint16_t child_name_buffer[] = {
        'C', 'h', 'i', 'l', 'd',
    };
    struct nt_unicode_string parent_name = {
        .length = sizeof(parent_name_buffer),
        .maximum_length = sizeof(parent_name_buffer),
        .buffer = (uintptr_t)parent_name_buffer,
    };
    struct nt_unicode_string child_name = {
        .length = sizeof(child_name_buffer),
        .maximum_length = sizeof(child_name_buffer),
        .buffer = (uintptr_t)child_name_buffer,
    };
    object_attributes.root_directory = 0;
    object_attributes.object_name = (uintptr_t)&parent_name;
    uint64_t parent_handle = 0;
    if (call_ntdll_stub3(ntcreate_directory_stub,
                         (long)(uintptr_t)&parent_handle, 0x000f000f,
                         (long)(uintptr_t)&object_attributes) != 0 ||
        !parent_handle) {
        trace_gateway(gateway, "hierarchy parent failed\n", 25);
        return EXIT_FAILURE;
    }
    object_attributes.root_directory = parent_handle;
    object_attributes.object_name = (uintptr_t)&child_name;
    uint64_t child_handle = 0;
    if (call_ntdll_stub3(ntcreate_directory_stub,
                         (long)(uintptr_t)&child_handle, 0x000f000f,
                         (long)(uintptr_t)&object_attributes) != 0 ||
        !child_handle) {
        trace_gateway(gateway, "hierarchy child failed\n", 24);
        return EXIT_FAILURE;
    }
    uint64_t relative_open_handle = 0;
    if (call_ntdll_stub3(ntopen_directory_stub,
                         (long)(uintptr_t)&relative_open_handle, 0x000f000f,
                         (long)(uintptr_t)&object_attributes) != 0 ||
        !relative_open_handle ||
        call_ntdll_stub(ntclose_stub, (long)relative_open_handle) != 0) {
        trace_gateway(gateway, "relative open failed\n", 22);
        return EXIT_FAILURE;
    }
    if (call_ntdll_stub(ntclose_stub, (long)parent_handle) != 0) {
        trace_gateway(gateway, "parent close failed\n", 21);
        return EXIT_FAILURE;
    }
    object_attributes.root_directory = 0;
    object_attributes.object_name = (uintptr_t)&parent_name;
    uint64_t parent_after_close = 0;
    if (call_ntdll_stub3(ntopen_directory_stub,
                         (long)(uintptr_t)&parent_after_close, 0x000f000f,
                         (long)(uintptr_t)&object_attributes) != 0 ||
        !parent_after_close ||
        call_ntdll_stub(ntclose_stub, (long)parent_after_close) != 0) {
        trace_gateway(gateway, "parent retention failed\n", 25);
        return EXIT_FAILURE;
    }
    if (call_ntdll_stub(ntclose_stub, (long)child_handle) != 0) {
        trace_gateway(gateway, "child close failed\n", 20);
        return EXIT_FAILURE;
    }
    uint16_t child_absolute_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'P', 'a', 'r', 'e', 'n', 't',
        '\\', 'C', 'h', 'i', 'l', 'd',
    };
    struct nt_unicode_string child_absolute_name = {
        .length = sizeof(child_absolute_buffer),
        .maximum_length = sizeof(child_absolute_buffer),
        .buffer = (uintptr_t)child_absolute_buffer,
    };
    object_attributes.object_name = (uintptr_t)&child_absolute_name;
    uint64_t removed_child = 0;
    const long removed_child_status = call_ntdll_stub3(
        ntopen_directory_stub, (long)(uintptr_t)&removed_child, 0x000f000f,
        (long)(uintptr_t)&object_attributes);
    if (removed_child_status != (long)STATUS_OBJECT_PATH_NOT_FOUND) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "hierarchy removal status=0x%lx\n",
                (unsigned long)removed_child_status);
        trace_gateway(gateway, "hierarchy removal failed\n", 27);
        return EXIT_FAILURE;
    }
    object_attributes.object_name = (uintptr_t)&parent_name;
    uint64_t recreated_parent = 0;
    const long recreate_parent_status = call_ntdll_stub3(
        ntcreate_directory_stub, (long)(uintptr_t)&recreated_parent,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    const long recreated_parent_close = recreated_parent ?
        call_ntdll_stub(ntclose_stub, (long)recreated_parent) :
        (long)STATUS_INVALID_HANDLE;
    if (recreate_parent_status != 0 || !recreated_parent ||
        recreated_parent_close != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr,
                "hierarchy parent recreation status=0x%lx handle=0x%llx close=0x%lx\n",
                (unsigned long)recreate_parent_status,
                (unsigned long long)recreated_parent,
                (unsigned long)recreated_parent_close);
        trace_gateway(gateway, "hierarchy recreation failed\n", 29);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "hierarchy retention passed\n", 28);

    uint16_t target_name_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'T', 'a', 'r', 'g', 'e', 't',
    };
    struct nt_unicode_string target_name = {
        .length = sizeof(target_name_buffer),
        .maximum_length = sizeof(target_name_buffer),
        .buffer = (uintptr_t)target_name_buffer,
    };
    object_attributes.object_name = (uintptr_t)&target_name;
    uint64_t target_handle = 0;
    if (call_ntdll_stub3(ntcreate_directory_stub,
                         (long)(uintptr_t)&target_handle, 0x000f000f,
                         (long)(uintptr_t)&object_attributes) != 0 ||
        !target_handle) {
        trace_gateway(gateway, "link target failed\n", 20);
        return EXIT_FAILURE;
    }

    uint16_t link_name_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'L', 'i', 'n', 'k',
    };
    uint16_t target_buffer[] = {
        '\\', 'W', 'h', 'i', 's', 'k', 'y', 'T', 'a', 'r', 'g', 'e', 't',
    };
    struct nt_unicode_string link_name = {
        .length = sizeof(link_name_buffer),
        .maximum_length = sizeof(link_name_buffer),
        .buffer = (uintptr_t)link_name_buffer,
    };
    struct nt_unicode_string link_target = {
        .length = sizeof(target_buffer),
        .maximum_length = sizeof(target_buffer),
        .buffer = (uintptr_t)target_buffer,
    };
    object_attributes.object_name = (uintptr_t)&link_name;
    uint64_t link_handle = 0;
    const long link_status = call_ntdll_stub4(
        ntcreate_symlink_stub, (long)(uintptr_t)&link_handle, 0x000f0001,
        (long)(uintptr_t)&object_attributes, (long)(uintptr_t)&link_target);
    uint64_t link_open_handle = 0;
    object_attributes.object_name = (uintptr_t)&link_name;
    const long link_open_status = call_ntdll_stub3(
        ntopen_directory_stub, (long)(uintptr_t)&link_open_handle,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    if (link_status != 0 || !link_handle || link_open_status != 0 ||
        !link_open_handle ||
        call_ntdll_stub(ntclose_stub, (long)link_open_handle) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)link_handle) != 0 ||
        call_ntdll_stub(ntclose_stub, (long)target_handle) != 0) {
        trace_gateway(gateway, "symbolic link failed\n", 22);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "symbolic link passed\n", 22);
    object_attributes.object_name = 0;

    uint64_t shared_directory_handle = 0;
    const long shared_create_status = call_ntdll_stub3(
        ntcreate_directory_stub, (long)(uintptr_t)&shared_directory_handle,
        0x000f000f, (long)(uintptr_t)&object_attributes);
    if (shared_create_status != 0 || !shared_directory_handle) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "shared NtCreateDirectoryObject status=0x%lx handle=0x%llx\n",
                (unsigned long)shared_create_status,
                (unsigned long long)shared_directory_handle);
        return EXIT_FAILURE;
    }
    test_stage = 5;
    shared_handle_test.handle = shared_directory_handle;
    trace_gateway(gateway, "main handle created\n", 20);
    __atomic_store_n(&shared_handle_test.ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&shared_handle_test.closed, __ATOMIC_ACQUIRE))
        asm volatile("pause" ::: "memory");
    trace_gateway(gateway, "worker close observed\n", 22);
    trace_gateway(gateway, "checking worker status\n", 23);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    const long worker_close_status = __atomic_load_n(
        &shared_handle_test.close_status, __ATOMIC_ACQUIRE);
    if (worker_close_status != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "worker NtClose failed\n", 23);
        return EXIT_FAILURE;
    }
    __atomic_store_n(&shared_handle_test.release, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&shared_handle_test.finished, __ATOMIC_ACQUIRE))
        asm volatile("pause" ::: "memory");
    if (__atomic_load_n(&shared_handle_test.unregister_status,
                        __ATOMIC_ACQUIRE) != 0) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        trace_gateway(gateway, "worker unregister failed\n", 25);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "worker status passed\n", 21);
    trace_gateway(gateway, "calling parent NtClose\n", 23);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    if (call_ntdll_stub(ntclose_stub, (long)shared_directory_handle) !=
        (long)STATUS_INVALID_HANDLE) {
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
        fprintf(stderr, "cross-thread close did not update process handle table\n");
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "parent NtClose passed\n", 22);
    trace_gateway(gateway, "shared handle verified\n", 23);

    errno = 0;
    const long nt_close = syscall(NT_CLOSE, 0x12345678L);
    trace_gateway(gateway, "direct NtClose complete\n", 24);
    if (nt_close != (long)STATUS_INVALID_HANDLE) {
        fprintf(stderr, "NtClose result=0x%lx errno=%d\n",
                (unsigned long)nt_close, errno);
        return EXIT_FAILURE;
    }
    errno = 0;
    const long nt_yield = syscall(NT_YIELD_EXECUTION);
    trace_gateway(gateway, "NtYield complete\n", 17);
    if (nt_yield != (long)STATUS_NO_YIELD_PERFORMED && nt_yield != 0) {
        fprintf(stderr, "NtYieldExecution result=0x%lx errno=%d\n",
                (unsigned long)nt_yield, errno);
        return EXIT_FAILURE;
    }

    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    errno = 0;
    errno = 0;
    const long native_pid = call_gateway(gateway, SYS_getpid, 0, 0, 0, 0, 0, 0);
    trace_gateway(gateway, "gateway seccomp complete\n", 25);
    if (native_pid != -EPERM) {
        fprintf(stderr, "gateway seccomp result=%ld expected=%d errno=%d pid=%ld\n",
                native_pid, -EPERM, errno, process_id);
        return EXIT_FAILURE;
    }

    if (call_gateway(gateway, SYS_ioctl, fd, WHISKY_NTMM_UNREGISTER,
                     0, 0, 0, 0) != 0)
        fail("unregister");
    trace_gateway(gateway, "main unregistered\n", 18);
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    errno = 0;
    const long after_unregister = syscall(NT_YIELD_EXECUTION);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (signal_count != 1 || after_unregister != NT_YIELD_EXECUTION) {
        fprintf(stderr, "post-unregister SUD mismatch signals=%d result=%ld errno=%d\n",
                signal_count, after_unregister, errno);
        return EXIT_FAILURE;
    }
    trace_gateway(gateway, "SUD restoration verified\n", 26);
    if (pthread_join(shared_handle_thread, NULL) != 0)
        fail("pthread_join shared handle test");

    if (ioctl(fd, WHISKY_NTMM_REGISTER, &registration) == -1)
        fail("register existing file again");
    struct nt_object_attributes unnamed = {.length = sizeof(unnamed)};
    uint64_t retained_handle = 0;
    uint64_t final_handle = 0;
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    long retained_status = call_ntdll_stub3(ntcreate_directory_stub,
        (uintptr_t)&retained_handle, 1, (uintptr_t)&unnamed);
    long final_status = call_ntdll_stub3(ntcreate_directory_stub,
        (uintptr_t)&final_handle, 1, (uintptr_t)&unnamed);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (retained_status || final_status || !retained_handle || !final_handle)
        fail("create re-registration handles");
    if (ioctl(fd, WHISKY_NTMM_UNREGISTER) || ioctl(fd, WHISKY_NTMM_REGISTER,
                                                 &registration))
        fail("re-register with retained handles");
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    retained_status = call_ntdll_stub(ntclose_stub, retained_handle);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (retained_status)
        fail("close retained handle after re-registration");
    if (ioctl(fd, WHISKY_NTMM_UNREGISTER) || munmap(gateway, 4096) || close(fd))
        fail("release final process context");

    fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        fail("open fresh context");
    gateway = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
                   (off_t)WHISKY_NTMM_GATEWAY_PGOFF * 4096);
    if (gateway == MAP_FAILED ||
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
              (unsigned long)gateway, 4096, (unsigned long)&selector))
        fail("prepare fresh context");
    registration.gateway_start = (uintptr_t)gateway;
    registration.gateway_end = (uintptr_t)gateway + 4096;
    if (ioctl(fd, WHISKY_NTMM_REGISTER, &registration))
        fail("register fresh context");
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    final_status = call_ntdll_stub(ntclose_stub, final_handle);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (final_status)
        fail("same-process handle did not survive re-registration");
    selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    final_status = call_ntdll_stub(ntclose_stub, final_handle);
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (final_status != (long)STATUS_INVALID_HANDLE)
        fail("closed process handle remained valid");
    if (ioctl(fd, WHISKY_NTMM_UNREGISTER) ||
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0) ||
        munmap(gateway, 4096) || close(fd))
        fail("release fresh context");
    puts("process handle lifetime across re-registration passed");
    puts("PASS");
    return 0;
}
