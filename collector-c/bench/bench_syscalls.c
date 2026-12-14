/*
 * Day 1 Kernel Syscall Benchmark & Compatibility Probe
 * Targets: statx, seccomp-bpf, Landlock LSM, /proc hidepid, O_NOATIME fallback
 *
 * Designed for standalone execution on Ubuntu LTS test kernels and analyst
 * Linux hosts to lock fallback rules before implementing toolkit-collect.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <linux/stat.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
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
#define TARGET_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define TARGET_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "Unsupported architecture for seccomp-bpf benchmark"
#endif

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int sys_statx(int dirfd, const char *path, int flags, unsigned int mask, struct statx *stx) {
    return (int)syscall(SYS_statx, dirfd, path, flags, mask, stx);
}

static int sys_landlock_create_ruleset(const struct landlock_ruleset_attr *attr, size_t size, uint32_t flags) {
    return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int sys_landlock_add_rule(int ruleset_fd, enum landlock_rule_type rule_type, const void *rule_attr, uint32_t flags) {
    return (int)syscall(__NR_landlock_add_rule, ruleset_fd, rule_type, rule_attr, flags);
}

static int sys_landlock_restrict_self(int ruleset_fd, uint32_t flags) {
    return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

struct statx_bench_res {
    bool supported;
    int errno_val;
    int iterations;
    double statx_ns_per_call;
    double fstatat_ns_per_call;
    bool btime_supported_on_root;
    bool btime_supported_on_proc;
    uint32_t root_dev_major;
    uint32_t root_dev_minor;
};

static struct statx_bench_res bench_statx(int iterations) {
    struct statx_bench_res res = {0};
    res.iterations = iterations;

    struct statx stx;
    memset(&stx, 0, sizeof(stx));
    if (sys_statx(AT_FDCWD, "/", AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS | STATX_BTIME, &stx) != 0) {
        res.supported = false;
        res.errno_val = errno;
        return res;
    }
    res.supported = true;
    res.btime_supported_on_root = (stx.stx_mask & STATX_BTIME) != 0;
    res.root_dev_major = stx.stx_dev_major;
    res.root_dev_minor = stx.stx_dev_minor;

    struct statx pstx;
    memset(&pstx, 0, sizeof(pstx));
    if (sys_statx(AT_FDCWD, "/proc/self/stat", AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS | STATX_BTIME, &pstx) == 0) {
        res.btime_supported_on_proc = (pstx.stx_mask & STATX_BTIME) != 0;
    }

    struct stat st;
    /* Warmup */
    for (int i = 0; i < 2000; i++) {
        sys_statx(AT_FDCWD, "/proc/self/stat", AT_SYMLINK_NOFOLLOW | AT_STATX_SYNC_AS_STAT,
                  STATX_BASIC_STATS | STATX_BTIME, &stx);
        fstatat(AT_FDCWD, "/proc/self/stat", &st, AT_SYMLINK_NOFOLLOW);
    }

    uint64_t t0 = monotonic_ns();
    for (int i = 0; i < iterations; i++) {
        sys_statx(AT_FDCWD, "/proc/self/stat", AT_SYMLINK_NOFOLLOW | AT_STATX_SYNC_AS_STAT,
                  STATX_BASIC_STATS | STATX_BTIME, &stx);
    }
    uint64_t t1 = monotonic_ns();

    uint64_t t2 = monotonic_ns();
    for (int i = 0; i < iterations; i++) {
        fstatat(AT_FDCWD, "/proc/self/stat", &st, AT_SYMLINK_NOFOLLOW);
    }
    uint64_t t3 = monotonic_ns();

    res.statx_ns_per_call = (double)(t1 - t0) / (double)iterations;
    res.fstatat_ns_per_call = (double)(t3 - t2) / (double)iterations;
    return res;
}

struct seccomp_bench_res {
    bool supported;
    int errno_val;
    int iterations;
    double install_us;
    double baseline_syscall_ns;
    double filtered_syscall_ns;
    double overhead_ns;
    bool blocked_open_write;
    bool blocked_unlink;
    bool allowed_stdout_write;
};

static struct seccomp_bench_res bench_seccomp(int iterations) {
    struct seccomp_bench_res res = {0};
    res.iterations = iterations;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        res.errno_val = errno;
        return res;
    }

    pid_t pid = fork();
    if (pid < 0) {
        res.errno_val = errno;
        close(pipefd[0]);
        close(pipefd[1]);
        return res;
    }

    if (pid == 0) {
        close(pipefd[0]);

        /* Warmup + measure baseline syscall cost before seccomp filter */
        for (int i = 0; i < 2000; i++) {
            syscall(SYS_getpid);
        }
        uint64_t b0 = monotonic_ns();
        for (int i = 0; i < iterations; i++) {
            syscall(SYS_getpid);
        }
        uint64_t b1 = monotonic_ns();
        res.baseline_syscall_ns = (double)(b1 - b0) / (double)iterations;

        struct sock_filter filter[] = {
            /* Load architecture */
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TARGET_AUDIT_ARCH, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

            /* Load syscall number */
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

            /* Deny openat with write/create/truncate flags */
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 5),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
            BPF_STMT(BPF_ALU | BPF_AND | BPF_K, (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            /* Explicitly deny filesystem mutation syscalls */
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unlinkat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_renameat2, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mkdirat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),

            /* Allow write only to pipefd[1], stdout, or stderr */
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_write, 0, 6),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)pipefd[1], 3, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDOUT_FILENO, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDERR_FILENO, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            /* Allow read-only benchmark & exit syscalls */
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 5, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 4, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_read, 3, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_close, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit, 1, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit_group, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff)),
        };

        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
            .filter = filter,
        };

        uint64_t i0 = monotonic_ns();
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            res.errno_val = errno;
            ssize_t wr = write(pipefd[1], &res, sizeof(res));
            (void)wr;
            _exit(1);
        }
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
            res.errno_val = errno;
            ssize_t wr = write(pipefd[1], &res, sizeof(res));
            (void)wr;
            _exit(1);
        }
        uint64_t i1 = monotonic_ns();

        res.supported = true;
        res.install_us = (double)(i1 - i0) / 1000.0;

        uint64_t f0 = monotonic_ns();
        for (int i = 0; i < iterations; i++) {
            syscall(SYS_getpid);
        }
        uint64_t f1 = monotonic_ns();
        res.filtered_syscall_ns = (double)(f1 - f0) / (double)iterations;
        res.overhead_ns = res.filtered_syscall_ns - res.baseline_syscall_ns;

        int fd = (int)syscall(SYS_openat, AT_FDCWD, "/tmp/.seccomp_probe_should_fail",
                              O_WRONLY | O_CREAT, 0600);
        if (fd < 0 && errno == EPERM) {
            res.blocked_open_write = true;
        } else if (fd >= 0) {
            close(fd);
        }

        if (syscall(SYS_unlinkat, AT_FDCWD, "/tmp/.seccomp_probe_nonexistent", 0) < 0 && errno == EPERM) {
            res.blocked_unlink = true;
        }

        res.allowed_stdout_write = true;
        ssize_t wr = write(pipefd[1], &res, sizeof(res));
        (void)wr;
        _exit(0);
    }

    close(pipefd[1]);
    ssize_t n = read(pipefd[0], &res, sizeof(res));
    close(pipefd[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (n != (ssize_t)sizeof(res)) {
        res.supported = false;
    }
    return res;
}

struct landlock_bench_res {
    bool supported;
    int abi_version;
    int errno_val;
    double create_us;
    double add_rule_us;
    double restrict_us;
    bool read_allowed;
    bool write_blocked_eacces;
};

static struct landlock_bench_res bench_landlock(void) {
    struct landlock_bench_res res = {0};

    int abi = sys_landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        res.supported = false;
        res.abi_version = 0;
        res.errno_val = errno;
        return res;
    }

    res.supported = true;
    res.abi_version = abi;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        res.errno_val = errno;
        return res;
    }

    pid_t pid = fork();
    if (pid < 0) {
        res.errno_val = errno;
        close(pipefd[0]);
        close(pipefd[1]);
        return res;
    }

    if (pid == 0) {
        close(pipefd[0]);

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

        if (abi >= 2) {
            handled |= LANDLOCK_ACCESS_FS_REFER;
        }
        if (abi >= 3) {
            handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        if (abi >= 5) {
            handled |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
        }

        struct landlock_ruleset_attr attr = {
            .handled_access_fs = handled,
        };

        uint64_t t0 = monotonic_ns();
        int ruleset_fd = sys_landlock_create_ruleset(&attr, sizeof(attr), 0);
        uint64_t t1 = monotonic_ns();
        if (ruleset_fd < 0) {
            res.errno_val = errno;
            ssize_t wr = write(pipefd[1], &res, sizeof(res));
            (void)wr;
            _exit(1);
        }
        res.create_us = (double)(t1 - t0) / 1000.0;

        int root_fd = open("/", O_PATH | O_CLOEXEC);
        if (root_fd < 0) {
            res.errno_val = errno;
            close(ruleset_fd);
            ssize_t wr = write(pipefd[1], &res, sizeof(res));
            (void)wr;
            _exit(1);
        }

        struct landlock_path_beneath_attr path_attr = {
            .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
                              LANDLOCK_ACCESS_FS_READ_DIR |
                              LANDLOCK_ACCESS_FS_EXECUTE,
            .parent_fd = root_fd,
        };

        uint64_t t2 = monotonic_ns();
        int rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0);
        uint64_t t3 = monotonic_ns();
        close(root_fd);
        if (rc != 0) {
            res.errno_val = errno;
            close(ruleset_fd);
            ssize_t wr = write(pipefd[1], &res, sizeof(res));
            (void)wr;
            _exit(1);
        }
        res.add_rule_us = (double)(t3 - t2) / 1000.0;

        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            res.errno_val = errno;
            close(ruleset_fd);
            ssize_t wr = write(pipefd[1], &res, sizeof(res));
            (void)wr;
            _exit(1);
        }

        uint64_t t4 = monotonic_ns();
        rc = sys_landlock_restrict_self(ruleset_fd, 0);
        uint64_t t5 = monotonic_ns();
        close(ruleset_fd);
        if (rc != 0) {
            res.errno_val = errno;
            ssize_t wr = write(pipefd[1], &res, sizeof(res));
            (void)wr;
            _exit(1);
        }
        res.restrict_us = (double)(t5 - t4) / 1000.0;

        int rfd = open("/proc/self/stat", O_RDONLY);
        if (rfd >= 0) {
            res.read_allowed = true;
            close(rfd);
        }

        int wfd = open("/tmp/.landlock_probe_should_fail", O_WRONLY | O_CREAT, 0600);
        if (wfd < 0 && errno == EACCES) {
            res.write_blocked_eacces = true;
        } else if (wfd >= 0) {
            close(wfd);
        }

        ssize_t wr = write(pipefd[1], &res, sizeof(res));
        (void)wr;
        _exit(0);
    }

    close(pipefd[1]);
    ssize_t n = read(pipefd[0], &res, sizeof(res));
    close(pipefd[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (n != (ssize_t)sizeof(res)) {
        res.supported = false;
    }
    return res;
}

struct proc_env_probe {
    uid_t euid;
    char proc_mount_opts[256];
    char hidepid_mode[32];
    int readdir_pids;
    int statx_pids_checked;
    int statx_pids_visible;
    bool noatime_own_file_ok;
    bool noatime_root_file_ok;
    int noatime_root_errno;
};

static struct proc_env_probe probe_proc_and_noatime(void) {
    struct proc_env_probe p = {0};
    p.euid = geteuid();
    snprintf(p.hidepid_mode, sizeof(p.hidepid_mode), "0_or_unset");
    snprintf(p.proc_mount_opts, sizeof(p.proc_mount_opts), "unknown");

    FILE *f = fopen("/proc/mounts", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            char fs[128], mnt[128], type[64], opts[256];
            if (sscanf(line, "%127s %127s %63s %255s", fs, mnt, type, opts) == 4) {
                if (strcmp(mnt, "/proc") == 0 && strcmp(type, "proc") == 0) {
                    snprintf(p.proc_mount_opts, sizeof(p.proc_mount_opts), "%s", opts);
                    char *hp = strstr(opts, "hidepid=");
                    if (hp) {
                        hp += strlen("hidepid=");
                        size_t k = 0;
                        while (*hp && *hp != ',' && k + 1 < sizeof(p.hidepid_mode)) {
                            p.hidepid_mode[k++] = *hp++;
                        }
                        p.hidepid_mode[k] = '\0';
                    }
                    break;
                }
            }
        }
        fclose(f);
    }

    DIR *d = opendir("/proc");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] >= '1' && de->d_name[0] <= '9') {
                char *end = NULL;
                long v = strtol(de->d_name, &end, 10);
                if (v > 0 && end && *end == '\0') {
                    p.readdir_pids++;
                }
            }
        }
        closedir(d);
    }

    /* Probe PID 1..2048 via direct statx to compare visibility */
    struct statx stx;
    for (int pid = 1; pid <= 2048; pid++) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d", pid);
        p.statx_pids_checked++;
        if (sys_statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &stx) == 0) {
            p.statx_pids_visible++;
        }
    }

    int fd1 = open("/proc/self/stat", O_RDONLY | O_NOATIME | O_NOFOLLOW);
    if (fd1 >= 0) {
        p.noatime_own_file_ok = true;
        close(fd1);
    }

    int fd2 = open("/etc/passwd", O_RDONLY | O_NOATIME | O_NOFOLLOW);
    if (fd2 >= 0) {
        p.noatime_root_file_ok = true;
        close(fd2);
    } else {
        p.noatime_root_errno = errno;
    }

    return p;
}

int main(int argc, char **argv) {
    bool json_mode = false;
    int iterations = 100000;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json_mode = true;
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iterations = atoi(argv[++i]);
            if (iterations < 1000) iterations = 1000;
        }
    }

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    uname(&uts);

    struct statx_bench_res sx = bench_statx(iterations);
    struct seccomp_bench_res sc = bench_seccomp(iterations);
    struct landlock_bench_res ll = bench_landlock();
    struct proc_env_probe pe = probe_proc_and_noatime();

    if (json_mode) {
        printf("{\n");
        printf("  \"host\": {\"sysname\": \"%s\", \"release\": \"%s\", \"machine\": \"%s\"},\n",
               uts.sysname, uts.release, uts.machine);
        printf("  \"statx\": {\n");
        printf("    \"supported\": %s,\n", sx.supported ? "true" : "false");
        printf("    \"iterations\": %d,\n", sx.iterations);
        printf("    \"statx_ns_per_call\": %.2f,\n", sx.statx_ns_per_call);
        printf("    \"fstatat_ns_per_call\": %.2f,\n", sx.fstatat_ns_per_call);
        printf("    \"btime_supported_root\": %s,\n", sx.btime_supported_on_root ? "true" : "false");
        printf("    \"btime_supported_proc\": %s,\n", sx.btime_supported_on_proc ? "true" : "false");
        printf("    \"root_st_dev\": \"%u:%u\"\n", sx.root_dev_major, sx.root_dev_minor);
        printf("  },\n");
        printf("  \"seccomp_bpf\": {\n");
        printf("    \"supported\": %s,\n", sc.supported ? "true" : "false");
        printf("    \"iterations\": %d,\n", sc.iterations);
        printf("    \"install_us\": %.2f,\n", sc.install_us);
        printf("    \"baseline_syscall_ns\": %.2f,\n", sc.baseline_syscall_ns);
        printf("    \"filtered_syscall_ns\": %.2f,\n", sc.filtered_syscall_ns);
        printf("    \"overhead_ns\": %.2f,\n", sc.overhead_ns);
        printf("    \"blocked_open_write_eperm\": %s,\n", sc.blocked_open_write ? "true" : "false");
        printf("    \"blocked_unlink_eperm\": %s\n", sc.blocked_unlink ? "true" : "false");
        printf("  },\n");
        printf("  \"landlock\": {\n");
        printf("    \"supported\": %s,\n", ll.supported ? "true" : "false");
        printf("    \"abi_version\": %d,\n", ll.abi_version);
        printf("    \"create_us\": %.2f,\n", ll.create_us);
        printf("    \"add_rule_us\": %.2f,\n", ll.add_rule_us);
        printf("    \"restrict_us\": %.2f,\n", ll.restrict_us);
        printf("    \"read_allowed\": %s,\n", ll.read_allowed ? "true" : "false");
        printf("    \"write_blocked_eacces\": %s\n", ll.write_blocked_eacces ? "true" : "false");
        printf("  },\n");
        printf("  \"proc_and_noatime\": {\n");
        printf("    \"euid\": %u,\n", pe.euid);
        printf("    \"proc_mount_opts\": \"%s\",\n", pe.proc_mount_opts);
        printf("    \"hidepid_mode\": \"%s\",\n", pe.hidepid_mode);
        printf("    \"readdir_pids\": %d,\n", pe.readdir_pids);
        printf("    \"statx_pids_checked_1_2048\": %d,\n", pe.statx_pids_checked);
        printf("    \"statx_pids_visible_1_2048\": %d,\n", pe.statx_pids_visible);
        printf("    \"noatime_own_file_ok\": %s,\n", pe.noatime_own_file_ok ? "true" : "false");
        printf("    \"noatime_etc_passwd_ok\": %s,\n", pe.noatime_root_file_ok ? "true" : "false");
        printf("    \"noatime_etc_passwd_errno\": %d\n", pe.noatime_root_errno);
        printf("  }\n");
        printf("}\n");
        return 0;
    }

    printf("=== Day 1 Syscall Benchmark & Kernel Probe ===\n");
    printf("Kernel: %s %s (%s)\n\n", uts.sysname, uts.release, uts.machine);

    printf("[statx]\n");
    printf("  supported=%s iters=%d statx=%.2f ns/call fstatat=%.2f ns/call\n",
           sx.supported ? "yes" : "no", sx.iterations, sx.statx_ns_per_call, sx.fstatat_ns_per_call);
    printf("  btime(/) = %s, btime(/proc) = %s, root_dev = %u:%u\n\n",
           sx.btime_supported_on_root ? "yes" : "no",
           sx.btime_supported_on_proc ? "yes" : "no",
           sx.root_dev_major, sx.root_dev_minor);

    printf("[seccomp-bpf]\n");
    printf("  supported=%s install=%.2f us baseline=%.2f ns filtered=%.2f ns overhead=%.2f ns\n",
           sc.supported ? "yes" : "no", sc.install_us,
           sc.baseline_syscall_ns, sc.filtered_syscall_ns, sc.overhead_ns);
    printf("  open(O_WRONLY|O_CREAT)->EPERM: %s | unlinkat->EPERM: %s\n\n",
           sc.blocked_open_write ? "PASS" : "FAIL",
           sc.blocked_unlink ? "PASS" : "FAIL");

    printf("[landlock]\n");
    printf("  supported=%s abi_v=%d create=%.2f us add_rule=%.2f us restrict=%.2f us\n",
           ll.supported ? "yes" : "no", ll.abi_version,
           ll.create_us, ll.add_rule_us, ll.restrict_us);
    printf("  read(/proc/self/stat)=%s | write(/tmp)->EACCES: %s\n\n",
           ll.read_allowed ? "PASS" : "FAIL",
           ll.write_blocked_eacces ? "PASS" : "FAIL");

    printf("[proc & O_NOATIME]\n");
    printf("  euid=%u proc_opts=\"%s\" hidepid=%s\n", pe.euid, pe.proc_mount_opts, pe.hidepid_mode);
    printf("  readdir_pids=%d | statx(1..2048) visible=%d\n", pe.readdir_pids, pe.statx_pids_visible);
    printf("  O_NOATIME own=%s /etc/passwd=%s (errno=%d)\n",
           pe.noatime_own_file_ok ? "yes" : "no",
           pe.noatime_root_file_ok ? "yes" : "fallback_needed",
           pe.noatime_root_errno);

    return 0;
}
