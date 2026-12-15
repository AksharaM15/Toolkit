/*
 * Synthetic Day 3/5 test process:
 *  - Sets PR_SET_PTRACER_ANY so unprivileged test runners can inspect /proc/<pid>/exe under Yama=1
 *  - Maps one anonymous RWX region to test /proc/<pid>/maps detection
 *  - Signals READY on stdout and waits for SIGTERM/SIGKILL after being unlinked from /tmp
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif
#ifndef PR_SET_PTRACER_ANY
#define PR_SET_PTRACER_ANY ((unsigned long)-1)
#endif

int main(void) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    void *rwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    (void)rwx;
    printf("READY\n");
    fflush(stdout);
    pause();
    return 0;
}
