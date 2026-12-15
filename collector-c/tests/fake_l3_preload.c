/*
 * Synthetic Tier L3 LD_PRELOAD test library for Day 5 validation.
 * Hooks libc readdir/readdir64 to hide HIDE_PID from libc-based tools (ps/ls)
 * while proving static raw-syscall toolkit-collect remains immune.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

struct dirent *readdir(DIR *dirp) {
    struct dirent *(*real_readdir)(DIR *) = dlsym(RTLD_NEXT, "readdir");
    const char *hide_pid = getenv("HIDE_PID");
    struct dirent *de;
    while ((de = real_readdir(dirp)) != NULL) {
        if (hide_pid && *hide_pid && strcmp(de->d_name, hide_pid) == 0) {
            continue;
        }
        return de;
    }
    return NULL;
}

struct dirent64 *readdir64(DIR *dirp) {
    struct dirent64 *(*real_readdir64)(DIR *) = dlsym(RTLD_NEXT, "readdir64");
    const char *hide_pid = getenv("HIDE_PID");
    struct dirent64 *de;
    while ((de = real_readdir64(dirp)) != NULL) {
        if (hide_pid && *hide_pid && strcmp(de->d_name, hide_pid) == 0) {
            continue;
        }
        return de;
    }
    return NULL;
}
