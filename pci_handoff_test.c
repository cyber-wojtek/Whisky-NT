// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "whisky_ntmm.h"

static int parse_u32(const char *text, uint32_t *value)
{
    char *end;
    unsigned long parsed;

    errno = 0;
    parsed = strtoul(text, &end, 0);
    if (errno || end == text || *end || parsed > UINT32_MAX)
        return -1;
    *value = (uint32_t)parsed;
    return 0;
}

int main(int argc, char **argv)
{
    struct whisky_ntmm_pci_device device = {};
    int descriptor;
    int result = 0;
    int child_status = 0;

    if (argc < 4 || parse_u32(argv[1], &device.segment) ||
        parse_u32(argv[2], &device.bus) || parse_u32(argv[3], &device.slot)) {
        fprintf(stderr, "usage: %s segment bus windows-slot-byte [-- command args...]\n",
                argv[0]);
        return 2;
    }

    descriptor = open("/dev/whisky_ntmm", O_RDWR | O_CLOEXEC);
    if (descriptor < 0) {
        perror("open /dev/whisky_ntmm");
        return 1;
    }
    if (ioctl(descriptor, WHISKY_NTMM_PCI_CLAIM, &device)) {
        perror("WHISKY_NTMM_PCI_CLAIM");
        close(descriptor);
        return 1;
    }
    printf("claimed %04x:%02x:%02x.%u\n", device.segment, device.bus,
           ((device.slot & 0x1f)), (device.slot >> 5) & 0x07);
    fflush(stdout);

    if (argc > 4) {
        pid_t child;

        if (strcmp(argv[4], "--") || argc < 6) {
            fprintf(stderr, "expected -- followed by a command\n");
            result = -1;
            goto release;
        }
        child = fork();
        if (child < 0) {
            perror("fork");
            result = -1;
            goto release;
        }
        if (!child) {
            execvp(argv[5], &argv[5]);
            perror("execvp");
            _exit(127);
        }
        if (waitpid(child, &child_status, 0) < 0) {
            perror("waitpid");
            result = -1;
            goto release;
        }
        if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
            result = -1;
    } else {
        result = 0;
    }

release:
    if (ioctl(descriptor, WHISKY_NTMM_PCI_RELEASE, &device)) {
        perror("WHISKY_NTMM_PCI_RELEASE");
        result = -1;
    }
    close(descriptor);
    if (!result)
        return 0;
    return WIFEXITED(child_status) && WEXITSTATUS(child_status) ?
        WEXITSTATUS(child_status) : 1;
}
