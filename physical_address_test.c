/* SPDX-License-Identifier: GPL-2.0 */
#define main whisky_driver_graph_main
#include "driver_graph_test.c"
#undef main

int main(int argc, char **argv)
{
    int fd = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    void *shared, *user;
    int result;

    if (fd < 0) { perror("open native physical test"); return 1; }
    shared = mmap((void *)0x7ffe0000UL, 4096, PROT_READ,
        MAP_SHARED | MAP_FIXED_NOREPLACE, fd,
        (off_t)WHISKY_NTMM_KUSER_PGOFF * 4096);
    if (shared == MAP_FAILED) { perror("map native KUSER alias"); close(fd); return 1; }
    user = mmap((void *)0x30000000UL, 16384, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (user == MAP_FAILED) {
        perror("map native user input"); munmap(shared, 4096); close(fd); return 1;
    }
    memset(user, 0x71, 16384);
    result = whisky_driver_graph_main(argc, argv);
    munmap(user, 16384);
    munmap(shared, 4096);
    close(fd);
    return result;
}
