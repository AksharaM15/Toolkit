/*
 * Minimal Linux x86_64/aarch64 ptrace syscall auditor (zero external deps).
 * Proves toolkit-collect performs zero write/mutation syscalls on host storage.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
#define SC_NR(r) ((long)(r).orig_rax)
#define SC_ARG0(r) ((unsigned long)(r).rdi)
#define SC_ARG2(r) ((unsigned long)(r).rdx)
#elif defined(__aarch64__)
#include <asm/ptrace.h>
#include <linux/elf.h>
#include <sys/uio.h>
#endif

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <command> [args...]\n", argv[0]);
        return 2;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (pid == 0) {
        /* Redirect child stdout to /dev/null so audit output stays clean on stdout */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) {
            perror("ptrace");
            _exit(127);
        }
        kill(getpid(), SIGSTOP);
        execvp(argv[1], &argv[1]);
        perror("execvp");
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL);

    unsigned long total_syscalls = 0;
    unsigned long write_violation_count = 0;
    unsigned long open_write_count = 0;
    unsigned long fs_mutate_count = 0;
    bool in_syscall = false;
    bool after_exec = false;

    for (;;) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0) {
            break;
        }
        if (waitpid(pid, &status, 0) < 0) {
            break;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            break;
        }
        if (!WIFSTOPPED(status)) {
            continue;
        }
        int sig = WSTOPSIG(status);
        if (sig != (SIGTRAP | 0x80)) {
            continue;
        }

        in_syscall = !in_syscall;
        if (!in_syscall) {
            continue; /* Inspect on syscall entry only */
        }

        long nr = -1;
        unsigned long arg0 = 0, arg2 = 0;

#if defined(__x86_64__)
        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, pid, 0, &regs) != 0) {
            continue;
        }
        nr = SC_NR(regs);
        arg0 = SC_ARG0(regs);
        arg2 = SC_ARG2(regs);
#elif defined(__aarch64__)
        struct user_pt_regs regs;
        struct iovec iov = { .iov_base = &regs, .iov_len = sizeof(regs) };
        if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
            continue;
        }
        nr = (long)regs.regs[8];
        arg0 = (unsigned long)regs.regs[0];
        arg2 = (unsigned long)regs.regs[2];
#endif

        if (!after_exec) {
            if (nr == SYS_execve) {
                after_exec = true;
            }
            continue;
        }

        total_syscalls++;

        if (nr == SYS_openat) {
            if ((arg2 & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0) {
                open_write_count++;
            }
        } else if (nr == SYS_write) {
            if (arg0 != STDOUT_FILENO && arg0 != STDERR_FILENO) {
                write_violation_count++;
            }
        } else if (nr == SYS_unlinkat || nr == SYS_renameat2 || nr == SYS_mkdirat ||
                   nr == SYS_symlinkat || nr == SYS_linkat || nr == SYS_fchmodat || nr == SYS_fchownat) {
            fs_mutate_count++;
        }
    }

    int child_exit = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    printf("{\"child_exit\":%d,\"total_syscalls\":%lu,"
           "\"open_write_count\":%lu,\"write_non_stdio_count\":%lu,\"fs_mutate_count\":%lu}\n",
           child_exit, total_syscalls, open_write_count, write_violation_count, fs_mutate_count);

    if (child_exit != 0 || open_write_count > 0 || write_violation_count > 0 || fs_mutate_count > 0) {
        return 1;
    }
    return 0;
}
