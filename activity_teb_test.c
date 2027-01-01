/* SPDX-License-Identifier: GPL-2.0 */
#define main whisky_driver_graph_main
#include "driver_graph_test.c"
#undef main

/* Only the two TEB variants install this scratch address on their current
 * test thread. Ordinary registration continues to start without a TEB. */
int main(int argc, char **argv)
{
    void *base = (void *)0x30000000UL;
    size_t length = 0x3000;
    unsigned char *user = mmap(base, length, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    int result;

    if (user == MAP_FAILED) {
        perror("map activity test TEB");
        return 1;
    }
    if (user != base) {
        munmap(user, length);
        return 1;
    }
    memset(user, 0x71, length);
    memset(user + 0x2f50, 0x42, 16);
    result = whisky_driver_graph_main(argc, argv);
    for (size_t i = 0; i < length; ++i) {
        if (user[i] != (i >= 0x2f50 && i < 0x2f60 ? 0x42 : 0x71)) {
            fprintf(stderr, "unexpected activity TEB byte at %#zx\n", i);
            result = 1;
            break;
        }
    }
    munmap(user, length);
    return result;
}
