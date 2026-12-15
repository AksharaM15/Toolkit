#include "toolkit.h"
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif

#if defined(__x86_64__)
#define TK_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define TK_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "Unsupported architecture for seccomp-bpf sandbox"
#endif

#define ALLOW_SC(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

static int sys_landlock_create_ruleset(const struct landlock_ruleset_attr *attr, size_t size, uint32_t flags) {
    return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int sys_landlock_add_rule(int ruleset_fd, enum landlock_rule_type type, const void *attr, uint32_t flags) {
    return (int)syscall(__NR_landlock_add_rule, ruleset_fd, type, attr, flags);
}

static int sys_landlock_restrict_self(int ruleset_fd, uint32_t flags) {
    return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

int tk_check_output_device(const char *output_path, const tk_host_info_t *host, bool allow_same_dev) {
    if (!output_path || !host) {
        errno = EINVAL;
        return -1;
    }

    char probe[1024];
    snprintf(probe, sizeof(probe), "%s", output_path);

    struct statx stx;
    memset(&stx, 0, sizeof(stx));

    for (;;) {
        if (tk_sys_statx(AT_FDCWD, probe, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &stx) == 0) {
            break;
        }
        if (strcmp(probe, "/") == 0 || strcmp(probe, ".") == 0) {
            return -1;
        }
        char *slash = strrchr(probe, '/');
        if (!slash) {
            snprintf(probe, sizeof(probe), ".");
        } else if (slash == probe) {
            probe[1] = '\0';
        } else {
            *slash = '\0';
        }
    }

    bool matches_root = (stx.stx_dev_major == host->root_dev_major &&
                         stx.stx_dev_minor == host->root_dev_minor);
    bool matches_var = (stx.stx_dev_major == host->var_dev_major &&
                        stx.stx_dev_minor == host->var_dev_minor);

    if ((matches_root || matches_var) && !allow_same_dev) {
        fprintf(stderr,
                "[!] REFUSED: --output (%s) resolves to device %u:%u which matches target host disk (/ or /var). "
                "Use --stdout or an external mount (e.g. /mnt/usb).\n",
                output_path, stx.stx_dev_major, stx.stx_dev_minor);
        errno = EXDEV;
        return -1;
    }
    return 0;
}

int tk_open_output_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    return fd;
}

static int apply_landlock_readonly(int *abi_out) {
    int abi = sys_landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        *abi_out = 0;
        return -1;
    }
    *abi_out = abi;

    uint64_t handled =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;

    if (abi >= 2) handled |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) handled |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

    struct landlock_ruleset_attr attr = { .handled_access_fs = handled };
    int ruleset_fd = sys_landlock_create_ruleset(&attr, sizeof(attr), 0);
    if (ruleset_fd < 0) {
        return -1;
    }

    int root_fd = open("/", O_PATH | O_CLOEXEC);
    if (root_fd < 0) {
        close(ruleset_fd);
        return -1;
    }

    struct landlock_path_beneath_attr path_attr = {
        .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
                          LANDLOCK_ACCESS_FS_READ_DIR |
                          LANDLOCK_ACCESS_FS_EXECUTE,
        .parent_fd = root_fd,
    };

    int rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0);
    close(root_fd);
    if (rc != 0) {
        close(ruleset_fd);
        return -1;
    }

    rc = sys_landlock_restrict_self(ruleset_fd, 0);
    close(ruleset_fd);
    return rc;
}

static int apply_seccomp_filter(int allowed_out_fd, int allowed_manifest_fd) {
    uint32_t mfd = (allowed_manifest_fd >= 0) ? (uint32_t)allowed_manifest_fd : (uint32_t)STDERR_FILENO;
    struct sock_filter filter[] = {
        /* Verify architecture */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TK_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        /* Load syscall number */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

        /* openat: allow only read-only opens (no write/create/trunc/append) */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

        /* write: allow ONLY to pre-opened output FD, manifest FD, or stderr */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_write, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)allowed_out_fd, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, mfd, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDERR_FILENO, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

        /* socket: allow ONLY AF_NETLINK (for SOCK_DIAG cross-view check) */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

#ifdef SYS_bpf
        /* bpf: allow ONLY read-only query commands (NEXT_ID=11, GET_FD=13, GET_INFO=15) */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_bpf, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 11, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 13, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 15, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#endif

        /* Allowlisted read-only & process-runtime syscalls */
        ALLOW_SC(SYS_read),
        ALLOW_SC(SYS_pread64),
        ALLOW_SC(SYS_close),
        ALLOW_SC(SYS_statx),
        ALLOW_SC(SYS_newfstatat),
        ALLOW_SC(SYS_fstat),
        ALLOW_SC(SYS_lseek),
        ALLOW_SC(SYS_getdents64),
        ALLOW_SC(SYS_readlinkat),
        ALLOW_SC(SYS_fcntl),
#ifdef SYS_fadvise64
        ALLOW_SC(SYS_fadvise64),
#endif
        ALLOW_SC(SYS_mmap),
        ALLOW_SC(SYS_mprotect),
        ALLOW_SC(SYS_munmap),
        ALLOW_SC(SYS_mremap),
        ALLOW_SC(SYS_brk),
        ALLOW_SC(SYS_sendto),
        ALLOW_SC(SYS_sendmsg),
        ALLOW_SC(SYS_recvfrom),
        ALLOW_SC(SYS_recvmsg),
        ALLOW_SC(SYS_clock_gettime),
        ALLOW_SC(SYS_gettimeofday),
        ALLOW_SC(SYS_uname),
        ALLOW_SC(SYS_sysinfo),
        ALLOW_SC(SYS_getpid),
        ALLOW_SC(SYS_getppid),
        ALLOW_SC(SYS_getuid),
        ALLOW_SC(SYS_geteuid),
        ALLOW_SC(SYS_getgid),
        ALLOW_SC(SYS_getegid),
        ALLOW_SC(SYS_getrandom),
        ALLOW_SC(SYS_rt_sigaction),
        ALLOW_SC(SYS_rt_sigprocmask),
        ALLOW_SC(SYS_rt_sigreturn),
        ALLOW_SC(SYS_exit),
        ALLOW_SC(SYS_exit_group),

        /* Default: deny everything else (unlinkat, renameat2, execve, connect, bind, ptrace, etc.) */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff))
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

int tk_lock_sandbox(int allowed_out_fd, int allowed_manifest_fd, bool strict_sandbox, bool seccomp_only, tk_sandbox_status_t *status) {
    memset(status, 0, sizeof(*status));
    status->impact_level = "MINIMIZED_IMPACT";
    status->fallback_reason = NULL;

    status->ioprio_idle_set = (tk_set_ioprio_idle() == 0);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        status->no_new_privs = false;
        status->impact_level = "UNSUPPORTED";
        status->fallback_reason = "prctl_no_new_privs_failed";
        return -1;
    }
    status->no_new_privs = true;

    if (seccomp_only && !strict_sandbox) {
        status->landlock_enforced = false;
        status->landlock_abi = 0;
        status->impact_level = "DOCUMENTED_IMPACT";
        status->fallback_reason = "seccomp_only_non_root_proc_read";
    } else if (apply_landlock_readonly(&status->landlock_abi) == 0) {
        status->landlock_enforced = true;
    } else {
        status->landlock_enforced = false;
        if (strict_sandbox) {
            status->impact_level = "UNSUPPORTED";
            status->fallback_reason = "landlock_unavailable_strict_abort";
            return -1;
        }
        status->impact_level = "DOCUMENTED_IMPACT";
        status->fallback_reason = "landlock_unavailable_seccomp_only";
    }

    if (apply_seccomp_filter(allowed_out_fd, allowed_manifest_fd) == 0) {
        status->seccomp_enforced = true;
    } else {
        status->seccomp_enforced = false;
        status->impact_level = "UNSUPPORTED";
        status->fallback_reason = "seccomp_filter_failed";
        return -1;
    }

    return 0;
}
