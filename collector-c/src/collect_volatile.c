#include "toolkit.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

struct linux_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

static void parse_os_release(tk_host_info_t *host) {
    snprintf(host->os_id, sizeof(host->os_id), "linux");
    snprintf(host->os_version, sizeof(host->os_version), "unknown");

    char buf[4096];
    bool atime_ok = false;
    if (tk_read_small_file("/etc/os-release", buf, sizeof(buf), true, &atime_ok) <= 0) {
        return;
    }

    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (strncmp(line, "ID=", 3) == 0) {
            const char *v = line + 3;
            size_t len = strlen(v);
            if (len >= 2 && v[0] == '"' && v[len - 1] == '"') {
                snprintf(host->os_id, sizeof(host->os_id), "%.*s", (int)(len - 2), v + 1);
            } else {
                snprintf(host->os_id, sizeof(host->os_id), "%s", v);
            }
        } else if (strncmp(line, "VERSION_ID=", 11) == 0) {
            const char *v = line + 11;
            size_t len = strlen(v);
            if (len >= 2 && v[0] == '"' && v[len - 1] == '"') {
                snprintf(host->os_version, sizeof(host->os_version), "%.*s", (int)(len - 2), v + 1);
            } else {
                snprintf(host->os_version, sizeof(host->os_version), "%s", v);
            }
        }
    }
}

static void parse_proc_hidepid(tk_host_info_t *host) {
    snprintf(host->proc_hidepid, sizeof(host->proc_hidepid), "0_or_unset");
    host->hidepid_restricted = false;

    char buf[16384];
    bool atime_ok = false;
    if (tk_read_small_file("/proc/mounts", buf, sizeof(buf), true, &atime_ok) <= 0) {
        return;
    }

    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char fs[128], mnt[128], fstype[64], opts[256];
        if (sscanf(line, "%127s %127s %63s %255s", fs, mnt, fstype, opts) == 4) {
            if (strcmp(mnt, "/proc") == 0 && strcmp(fstype, "proc") == 0) {
                char *hp = strstr(opts, "hidepid=");
                if (hp) {
                    hp += 8;
                    size_t k = 0;
                    while (*hp && *hp != ',' && k + 1 < sizeof(host->proc_hidepid)) {
                        host->proc_hidepid[k++] = *hp++;
                    }
                    host->proc_hidepid[k] = '\0';
                    if (geteuid() != 0 && strcmp(host->proc_hidepid, "0") != 0 &&
                        strcmp(host->proc_hidepid, "off") != 0) {
                        host->hidepid_restricted = true;
                    }
                }
                break;
            }
        }
    }
}

int tk_probe_host_info(tk_host_info_t *host) {
    memset(host, 0, sizeof(*host));
    tk_utc_now(host->collected_at_utc);

    if (gethostname(host->hostname, sizeof(host->hostname) - 1) != 0) {
        snprintf(host->hostname, sizeof(host->hostname), "unknown");
    }

    struct utsname uts;
    if (uname(&uts) == 0) {
        snprintf(host->kernel_release, sizeof(host->kernel_release), "%s", uts.release);
        snprintf(host->arch, sizeof(host->arch), "%s", uts.machine);
    } else {
        snprintf(host->kernel_release, sizeof(host->kernel_release), "unknown");
        snprintf(host->arch, sizeof(host->arch), "unknown");
    }

    char tmp[128];
    bool atime_ok = false;
    if (tk_read_small_file("/proc/sys/kernel/random/boot_id", tmp, sizeof(tmp), true, &atime_ok) > 0) {
        tmp[strcspn(tmp, "\r\n")] = '\0';
        snprintf(host->boot_id, sizeof(host->boot_id), "%s", tmp);
    } else {
        snprintf(host->boot_id, sizeof(host->boot_id), "unknown");
    }

    if (tk_read_small_file("/proc/sys/kernel/tainted", tmp, sizeof(tmp), true, &atime_ok) > 0) {
        host->kernel_tainted = atoi(tmp);
    }

    host->clk_tck = sysconf(_SC_CLK_TCK);
    if (host->clk_tck <= 0) host->clk_tck = 100;

    char sbuf[8192];
    if (tk_read_small_file("/proc/stat", sbuf, sizeof(sbuf), true, &atime_ok) > 0) {
        char *save = NULL;
        for (char *line = strtok_r(sbuf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
            if (strncmp(line, "btime ", 6) == 0) {
                host->boot_time_unix = strtoull(line + 6, NULL, 10);
                break;
            }
        }
    }

    parse_os_release(host);
    parse_proc_hidepid(host);

    struct statx stx;
    if (tk_sys_statx(AT_FDCWD, "/", AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &stx) == 0) {
        host->root_dev_major = stx.stx_dev_major;
        host->root_dev_minor = stx.stx_dev_minor;
    }
    if (tk_sys_statx(AT_FDCWD, "/var", AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &stx) == 0) {
        host->var_dev_major = stx.stx_dev_major;
        host->var_dev_minor = stx.stx_dev_minor;
    } else {
        host->var_dev_major = host->root_dev_major;
        host->var_dev_minor = host->root_dev_minor;
    }

    return 0;
}

static uint64_t read_ns_inode(int pid_fd, const char *ns_rel) {
    char target[128];
    ssize_t n = (ssize_t)syscall(SYS_readlinkat, pid_fd, ns_rel, target, sizeof(target) - 1);
    if (n <= 0) return 0;
    target[n] = '\0';
    char *lb = strchr(target, '[');
    if (!lb) return 0;
    return strtoull(lb + 1, NULL, 10);
}

static int count_anon_rwx_maps(int pid_fd) {
    bool atime_ok = false;
    int fd = tk_open_readonly_safe(pid_fd, "maps", true, &atime_ok);
    if (fd < 0) return 0;

    uint8_t *buf = NULL;
    ssize_t n = tk_read_all_fd(fd, &buf, 2 * 1024 * 1024, true);
    syscall(SYS_close, fd);
    if (n <= 0 || !buf) {
        free(buf);
        return 0;
    }

    int count = 0;
    char *save = NULL;
    for (char *line = strtok_r((char *)buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char perms[16] = {0};
        unsigned long long offset = 0, inode = 0;
        char dev[32] = {0};
        char path[256] = {0};
        int fields = sscanf(line, "%*s %15s %llx %31s %llu %255s", perms, &offset, dev, &inode, path);
        if (fields >= 4 && strstr(perms, "rwx") != NULL) {
            if (inode == 0 && (fields == 4 || path[0] != '/')) {
                count++;
            }
        }
    }
    free(buf);
    return count;
}

static void parse_uid_status(int pid_fd, uid_t *uid_out, uid_t *euid_out) {
    *uid_out = 0;
    *euid_out = 0;
    bool atime_ok = false;
    int fd = tk_open_readonly_safe(pid_fd, "status", true, &atime_ok);
    if (fd < 0) return;

    uint8_t *buf = NULL;
    ssize_t n = tk_read_all_fd(fd, &buf, 32768, true);
    syscall(SYS_close, fd);
    if (n <= 0 || !buf) {
        free(buf);
        return;
    }

    char *save = NULL;
    for (char *line = strtok_r((char *)buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (strncmp(line, "Uid:", 4) == 0) {
            unsigned int r = 0, e = 0;
            if (sscanf(line + 4, "%u %u", &r, &e) >= 2) {
                *uid_out = (uid_t)r;
                *euid_out = (uid_t)e;
            }
            break;
        }
    }
    free(buf);
}

static void inspect_proc_environ_flags(int pid_fd, bool *ld_preload_out, bool *hist_evasion_out) {
    *ld_preload_out = false;
    *hist_evasion_out = false;
    bool atime_ok = false;
    int efd = tk_open_readonly_safe(pid_fd, "environ", true, &atime_ok);
    if (efd < 0) return;

    uint8_t *ebuf = NULL;
    ssize_t n = tk_read_all_fd(efd, &ebuf, 65536, true);
    syscall(SYS_close, efd);
    if (n <= 0 || !ebuf) {
        free(ebuf);
        return;
    }

    size_t pos = 0;
    while (pos < (size_t)n) {
        const char *kv = (const char *)(ebuf + pos);
        size_t kvlen = strnlen(kv, (size_t)n - pos);
        if (strncmp(kv, "LD_PRELOAD=", 11) == 0 && kv[11] != '\0') {
            *ld_preload_out = true;
        } else if (strcmp(kv, "HISTFILE=/dev/null") == 0 ||
                   strcmp(kv, "HISTSIZE=0") == 0 ||
                   strcmp(kv, "HISTFILESIZE=0") == 0) {
            *hist_evasion_out = true;
        }
        pos += kvlen + 1;
    }
    free(ebuf);
}

static bool ends_with(const char *s, const char *suffix) {
    size_t sl = strlen(s), xl = strlen(suffix);
    return sl >= xl && strcmp(s + (sl - xl), suffix) == 0;
}

static int collect_single_pid(int proc_fd,
                              const char *pid_str,
                              pid_t pid,
                              pid_t self_pid,
                              tk_profile_t profile,
                              tk_bundle_t *bundle,
                              tk_buf_t *procs_buf,
                              tk_proc_summary_t *summary_out) {
    int pid_fd = (int)syscall(SYS_openat, proc_fd, pid_str, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (pid_fd < 0) {
        return -1;
    }

    struct statx pre_stx;
    memset(&pre_stx, 0, sizeof(pre_stx));
    bool pre_ok = (tk_sys_statx(pid_fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &pre_stx) == 0);

    bool stat_atime = false;
    int sfd = tk_open_readonly_safe(pid_fd, "stat", true, &stat_atime);
    if (sfd < 0) {
        syscall(SYS_close, pid_fd);
        return -1;
    }

    uint8_t *stat_raw = NULL;
    ssize_t sn = tk_read_all_fd(sfd, &stat_raw, 8192, true);
    syscall(SYS_close, sfd);
    if (sn <= 0 || !stat_raw) {
        free(stat_raw);
        syscall(SYS_close, pid_fd);
        return -1;
    }

    char comm[64] = {0};
    pid_t ppid = 0;
    unsigned long long start_ticks = 0;

    char *lp = strchr((char *)stat_raw, '(');
    char *rp = strrchr((char *)stat_raw, ')');
    if (lp && rp && rp > lp) {
        size_t clen = (size_t)(rp - lp - 1);
        if (clen >= sizeof(comm)) clen = sizeof(comm) - 1;
        memcpy(comm, lp + 1, clen);
        comm[clen] = '\0';

        char state = '?';
        sscanf(rp + 2,
               "%c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %*d %*d %llu",
               &state, &ppid, &start_ticks);
    }
    free(stat_raw);

    /* Read cmdline (NUL-separated argv) */
    char cmdline[1024] = {0};
    bool cmd_atime = false;
    int cfd = tk_open_readonly_safe(pid_fd, "cmdline", true, &cmd_atime);
    if (cfd >= 0) {
        uint8_t *cbuf = NULL;
        ssize_t cn = tk_read_all_fd(cfd, &cbuf, sizeof(cmdline) - 1, true);
        syscall(SYS_close, cfd);
        if (cn > 0 && cbuf) {
            for (ssize_t i = 0; i < cn - 1; i++) {
                if (cbuf[i] == '\0') cbuf[i] = ' ';
            }
            size_t copy_len = (size_t)cn;
            if (copy_len >= sizeof(cmdline)) copy_len = sizeof(cmdline) - 1;
            memcpy(cmdline, cbuf, copy_len);
            cmdline[copy_len] = '\0';
        }
        free(cbuf);
    }

    uid_t uid = 0, euid = 0;
    parse_uid_status(pid_fd, &uid, &euid);

    uint64_t mnt_ns = read_ns_inode(pid_fd, "ns/mnt");
    uint64_t pid_ns = read_ns_inode(pid_fd, "ns/pid");
    uint64_t net_ns = read_ns_inode(pid_fd, "ns/net");

    char exe_path[512] = {0};
    bool has_exe = false;
    ssize_t elen = (ssize_t)syscall(SYS_readlinkat, pid_fd, "exe", exe_path, sizeof(exe_path) - 1);
    if (elen > 0) {
        exe_path[elen] = '\0';
        has_exe = true;
    }

    uint64_t exe_inode = 0;
    struct statx exe_stx;
    memset(&exe_stx, 0, sizeof(exe_stx));
    if (tk_sys_statx(pid_fd, "exe", 0, STATX_BASIC_STATS, &exe_stx) == 0) {
        exe_inode = exe_stx.stx_ino;
    }

    bool exe_deleted = has_exe && ends_with(exe_path, " (deleted)");
    bool exe_memfd = has_exe && (strncmp(exe_path, "memfd:", 6) == 0 ||
                                 strncmp(exe_path, "/memfd:", 7) == 0);
    bool exec_tmp_shm = has_exe && (strncmp(exe_path, "/tmp/", 5) == 0 ||
                                    strncmp(exe_path, "/dev/shm/", 9) == 0);

    int anon_rwx = (profile >= PROFILE_STANDARD) ? count_anon_rwx_maps(pid_fd) : 0;
    bool env_ld_preload = false;
    bool env_hist_evasion = false;
    inspect_proc_environ_flags(pid_fd, &env_ld_preload, &env_hist_evasion);

    /* Recover deleted / memfd / tmp executables safely via /proc/<pid>/exe */
    char exe_sha256[65] = {0};
    char recovered_path[128] = {0};
    if ((exe_deleted || exe_memfd || exec_tmp_shm) && has_exe) {
        int efd = (int)syscall(SYS_openat, pid_fd, "exe", O_RDONLY | O_CLOEXEC, 0);
        if (efd >= 0) {
            uint8_t *ebuf = NULL;
            ssize_t ebytes = tk_read_all_fd(efd, &ebuf, TK_MAX_EXE_RECOVER_BYTES, true);
            syscall(SYS_close, efd);
            if (ebytes > 0 && ebuf) {
                tk_sha256(ebuf, (size_t)ebytes, exe_sha256);
                snprintf(recovered_path, sizeof(recovered_path), "recovered/pid_%d_exe.bin", (int)pid);
                if (tk_bundle_add_bytes(bundle, recovered_path, "recovered",
                                        ebuf, (size_t)ebytes, "CONSISTENT", "MINIMIZED_IMPACT") != 0) {
                    recovered_path[0] = '\0';
                }
            }
            free(ebuf);
        }
    }

    /* Post-read statx check to detect RACED process exits */
    struct statx post_stx;
    memset(&post_stx, 0, sizeof(post_stx));
    bool post_ok = (tk_sys_statx(pid_fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &post_stx) == 0);
    const char *consistency = (pre_ok && post_ok && pre_stx.stx_ino == post_stx.stx_ino)
                                  ? "CONSISTENT"
                                  : "RACED";

    syscall(SYS_close, pid_fd);

    bool is_self = (pid == self_pid);

    tk_buf_appendf(procs_buf,
                   "{\"schema_version\":\"%s\",\"pid\":%d,\"ppid\":%d,\"start_time_ticks\":%llu,"
                   "\"uid\":%u,\"euid\":%u,\"comm\":",
                   TOOLKIT_SCHEMA_VERSION, (int)pid, (int)ppid, start_ticks,
                   (unsigned int)uid, (unsigned int)euid);
    tk_buf_append_json_str(procs_buf, comm);
    tk_buf_append(procs_buf, ",\"cmdline\":", 11);
    tk_buf_append_json_str(procs_buf, cmdline);
    tk_buf_append(procs_buf, ",\"exe_path\":", 12);
    tk_buf_append_json_str(procs_buf, has_exe ? exe_path : NULL);
    if (exe_inode) {
        tk_buf_appendf(procs_buf, ",\"exe_inode\":%llu", (unsigned long long)exe_inode);
    } else {
        tk_buf_append(procs_buf, ",\"exe_inode\":null", 17);
    }
    tk_buf_append(procs_buf, ",\"exe_sha256\":", 14);
    tk_buf_append_json_str(procs_buf, exe_sha256[0] ? exe_sha256 : NULL);
    tk_buf_append(procs_buf, ",\"recovered_artifact_path\":", 27);
    tk_buf_append_json_str(procs_buf, recovered_path[0] ? recovered_path : NULL);
    tk_buf_appendf(procs_buf,
                   ",\"namespaces\":{\"mnt\":%llu,\"pid\":%llu,\"net\":%llu},"
                   "\"flags\":{\"exe_deleted\":%s,\"exe_memfd\":%s,\"exec_from_tmp_or_shm\":%s,"
                   "\"anon_rwx_count\":%d,\"env_ld_preload\":%s,\"env_hist_evasion\":%s,"
                   "\"collector_self\":%s},\"consistency\":",
                   (unsigned long long)mnt_ns, (unsigned long long)pid_ns, (unsigned long long)net_ns,
                   exe_deleted ? "true" : "false",
                   exe_memfd ? "true" : "false",
                   exec_tmp_shm ? "true" : "false",
                   anon_rwx,
                   env_ld_preload ? "true" : "false",
                   env_hist_evasion ? "true" : "false",
                   is_self ? "true" : "false");
    tk_buf_append_json_str(procs_buf, consistency);
    tk_buf_append(procs_buf, "}\n", 2);

    if (summary_out) {
        memset(summary_out, 0, sizeof(*summary_out));
        summary_out->pid = pid;
        summary_out->ppid = ppid;
        summary_out->start_time_ticks = start_ticks;
        summary_out->mnt_ns = mnt_ns;
        summary_out->pid_ns = pid_ns;
        summary_out->net_ns = net_ns;
        summary_out->uid = uid;
        summary_out->euid = euid;
        snprintf(summary_out->comm, sizeof(summary_out->comm), "%s", comm);
        if (has_exe) snprintf(summary_out->exe_path, sizeof(summary_out->exe_path), "%s", exe_path);
        summary_out->exe_deleted = exe_deleted;
        summary_out->exe_memfd = exe_memfd;
        summary_out->exec_from_tmp_or_shm = exec_tmp_shm;
        summary_out->anon_rwx_count = anon_rwx;
        summary_out->collector_self = is_self;
    }

    return 0;
}

static const char *tcp_state_name(unsigned int st) {
    switch (st) {
        case 1: return "ESTABLISHED";
        case 2: return "SYN_SENT";
        case 3: return "SYN_RECV";
        case 4: return "FIN_WAIT1";
        case 5: return "FIN_WAIT2";
        case 6: return "TIME_WAIT";
        case 7: return "CLOSE";
        case 8: return "CLOSE_WAIT";
        case 9: return "LAST_ACK";
        case 10: return "LISTEN";
        case 11: return "CLOSING";
        default: return "UNKNOWN";
    }
}

static void parse_proc_net_file(const char *path,
                                const char *proto,
                                bool is_v6,
                                tk_buf_t *socks_buf,
                                tk_socket_entry_t *socks_out,
                                size_t *socks_count,
                                size_t max_socks) {
    bool atime_ok = false;
    int fd = tk_open_readonly_safe(AT_FDCWD, path, true, &atime_ok);
    if (fd < 0) return;

    uint8_t *raw = NULL;
    ssize_t n = tk_read_all_fd(fd, &raw, 8 * 1024 * 1024, true);
    syscall(SYS_close, fd);
    if (n <= 0 || !raw) {
        free(raw);
        return;
    }

    char *save = NULL;
    bool header = true;
    for (char *line = strtok_r((char *)raw, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (header) {
            header = false;
            continue;
        }
        char loc_hex[64] = {0}, rem_hex[64] = {0};
        unsigned int loc_port = 0, rem_port = 0, state = 0, uid = 0;
        unsigned long long inode = 0;

        if (sscanf(line,
                   " %*d: %63[0-9A-Fa-f]:%x %63[0-9A-Fa-f]:%x %x %*x:%*x %*x:%*x %*x %u %*d %llu",
                   loc_hex, &loc_port, rem_hex, &rem_port, &state, &uid, &inode) < 7) {
            continue;
        }

        char laddr[64] = "0.0.0.0", raddr[64] = "0.0.0.0";
        if (!is_v6 && strlen(loc_hex) == 8 && strlen(rem_hex) == 8) {
            uint32_t la = (uint32_t)strtoul(loc_hex, NULL, 16);
            uint32_t ra = (uint32_t)strtoul(rem_hex, NULL, 16);
            struct in_addr in_l = { .s_addr = la };
            struct in_addr in_r = { .s_addr = ra };
            inet_ntop(AF_INET, &in_l, laddr, sizeof(laddr));
            inet_ntop(AF_INET, &in_r, raddr, sizeof(raddr));
        } else if (is_v6 && strlen(loc_hex) == 32 && strlen(rem_hex) == 32) {
            struct in6_addr in6_l, in6_r;
            uint32_t *pl = (uint32_t *)&in6_l;
            uint32_t *pr = (uint32_t *)&in6_r;
            for (int w = 0; w < 4; w++) {
                char seg_l[9] = {0}, seg_r[9] = {0};
                memcpy(seg_l, loc_hex + w * 8, 8);
                memcpy(seg_r, rem_hex + w * 8, 8);
                pl[w] = (uint32_t)strtoul(seg_l, NULL, 16);
                pr[w] = (uint32_t)strtoul(seg_r, NULL, 16);
            }
            inet_ntop(AF_INET6, &in6_l, laddr, sizeof(laddr));
            inet_ntop(AF_INET6, &in6_r, raddr, sizeof(raddr));
        }

        const char *st_str = tcp_state_name(state);
        tk_buf_appendf(socks_buf,
                       "{\"schema_version\":\"%s\",\"source_view\":\"proc_net\",\"protocol\":\"%s\","
                       "\"local_addr\":\"%s\",\"local_port\":%u,\"remote_addr\":\"%s\",\"remote_port\":%u,"
                       "\"state\":\"%s\",\"uid\":%u,\"inode\":%llu,\"pid\":null,\"start_time_ticks\":null,"
                       "\"collector_self\":false,\"consistency\":\"CONSISTENT\"}\n",
                       TOOLKIT_SCHEMA_VERSION, proto, laddr, loc_port, raddr, rem_port,
                       st_str, uid, inode);

        if (socks_out && *socks_count < max_socks) {
            tk_socket_entry_t *e = &socks_out[*socks_count];
            memset(e, 0, sizeof(*e));
            snprintf(e->protocol, sizeof(e->protocol), "%s", proto);
            snprintf(e->local_addr, sizeof(e->local_addr), "%s", laddr);
            e->local_port = (uint16_t)loc_port;
            snprintf(e->remote_addr, sizeof(e->remote_addr), "%s", raddr);
            e->remote_port = (uint16_t)rem_port;
            snprintf(e->state, sizeof(e->state), "%s", st_str);
            e->inode = inode;
            e->uid = (uid_t)uid;
            e->has_uid = true;
            (*socks_count)++;
        }
    }
    free(raw);
}

size_t tk_read_proc_sockets(tk_socket_entry_t *out, size_t max) {
    tk_buf_t scratch;
    size_t count = 0;
    if (tk_buf_init(&scratch, 4096) != 0) return 0;
    parse_proc_net_file("/proc/net/tcp", "tcp", false, &scratch, out, &count, max);
    parse_proc_net_file("/proc/net/tcp6", "tcp6", true, &scratch, out, &count, max);
    parse_proc_net_file("/proc/net/udp", "udp", false, &scratch, out, &count, max);
    parse_proc_net_file("/proc/net/udp6", "udp6", true, &scratch, out, &count, max);
    tk_buf_free(&scratch);
    return count;
}

int tk_collect_volatile(const tk_config_t *cfg,
                        const tk_host_info_t *host,
                        const tk_sandbox_status_t *sb,
                        tk_bundle_t *bundle,
                        tk_buf_t *ledger,
                        tk_proc_summary_t *procs_out,
                        size_t *procs_count_out,
                        tk_socket_entry_t *proc_socks_out,
                        size_t *proc_socks_count_out) {
    /* 1. volatile/host_info.json */
    tk_buf_t hbuf;
    tk_buf_init(&hbuf, 1024);
    tk_buf_append(&hbuf, "{\n", 2);
    tk_buf_appendf(&hbuf, "  \"schema_version\": \"%s\",\n", TOOLKIT_SCHEMA_VERSION);
    tk_buf_append(&hbuf, "  \"hostname\": ", 14);
    tk_buf_append_json_str(&hbuf, host->hostname);
    tk_buf_append(&hbuf, ",\n  \"boot_id\": ", 15);
    tk_buf_append_json_str(&hbuf, host->boot_id);
    tk_buf_append(&hbuf, ",\n  \"kernel_release\": ", 22);
    tk_buf_append_json_str(&hbuf, host->kernel_release);
    tk_buf_append(&hbuf, ",\n  \"arch\": ", 12);
    tk_buf_append_json_str(&hbuf, host->arch);
    tk_buf_append(&hbuf, ",\n  \"collected_at_utc\": ", 24);
    tk_buf_append_json_str(&hbuf, host->collected_at_utc);
    tk_buf_append(&hbuf, ",\n  \"clock_ntp_synced\": null,\n  \"proc_hidepid\": ", 48);
    tk_buf_append_json_str(&hbuf, host->proc_hidepid);
    tk_buf_appendf(&hbuf, ",\n  \"kernel_tainted\": %d,\n  \"boot_time_unix\": %llu,\n  \"clk_tck\": %ld,\n  \"memory_imaging_performed\": false,\n",
                   host->kernel_tainted,
                   (unsigned long long)host->boot_time_unix,
                   host->clk_tck);
    tk_buf_append(&hbuf, "  \"sandbox_capabilities\": {\n", 28);
    tk_buf_appendf(&hbuf, "    \"no_new_privs\": %s,\n", sb->no_new_privs ? "true" : "false");
    tk_buf_appendf(&hbuf, "    \"seccomp_enforced\": %s,\n", sb->seccomp_enforced ? "true" : "false");
    tk_buf_appendf(&hbuf, "    \"landlock_enforced\": %s,\n", sb->landlock_enforced ? "true" : "false");
    tk_buf_appendf(&hbuf, "    \"landlock_abi\": %d\n  }\n}\n", sb->landlock_abi);

    if (tk_bundle_add_buf(bundle, "volatile/host_info.json", "volatile", &hbuf,
                          "CONSISTENT", sb->impact_level) != 0) {
        tk_buf_free(&hbuf);
        return -1;
    }
    tk_buf_free(&hbuf);

    /* 2. volatile/processes.jsonl via raw getdents64 on /proc */
    tk_buf_t pbuf;
    tk_buf_init(&pbuf, 65536);
    *procs_count_out = 0;

    int proc_fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc",
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (proc_fd >= 0) {
        pid_t self_pid = getpid();
        uint8_t dbuf[8192];
        for (;;) {
            int nread = tk_sys_getdents64(proc_fd, dbuf, sizeof(dbuf));
            if (nread <= 0) break;
            int pos = 0;
            while (pos < nread) {
                struct linux_dirent64 *d = (struct linux_dirent64 *)(dbuf + pos);
                if (d->d_name[0] >= '1' && d->d_name[0] <= '9') {
                    char *end = NULL;
                    long pid = strtol(d->d_name, &end, 10);
                    if (pid > 0 && end && *end == '\0') {
                        tk_proc_summary_t *slot = (*procs_count_out < TK_MAX_PROCS)
                                                      ? &procs_out[*procs_count_out]
                                                      : NULL;
                        if (collect_single_pid(proc_fd, d->d_name, (pid_t)pid, self_pid,
                                               cfg->profile, bundle, &pbuf, slot) == 0) {
                            if (slot) (*procs_count_out)++;
                        }
                    }
                }
                pos += d->d_reclen;
            }
        }
        syscall(SYS_close, proc_fd);
    }

    int yama_scope = 0;
    char ybuf[16];
    bool y_atime = false;
    if (geteuid() != 0 &&
        tk_read_small_file("/proc/sys/kernel/yama/ptrace_scope", ybuf, sizeof(ybuf), true, &y_atime) > 0) {
        yama_scope = atoi(ybuf);
    }

    bool landlock_non_root = (geteuid() != 0 && sb->landlock_enforced);
    bool proc_partial = host->hidepid_restricted || (geteuid() != 0 && yama_scope >= 1) || landlock_non_root;
    const char *proc_cons = proc_partial ? "PARTIAL" : "CONSISTENT";
    const char *proc_imp = proc_partial ? "DOCUMENTED_IMPACT" : sb->impact_level;
    const char *proc_fb = host->hidepid_restricted
                              ? "proc_hidepid_active_non_root"
                              : (landlock_non_root
                                     ? "landlock_non_root_ptrace_scope_limits_proc_exe"
                                     : ((geteuid() != 0 && yama_scope >= 1)
                                            ? "yama_ptrace_scope_non_root"
                                            : sb->fallback_reason));

    if (tk_bundle_add_buf(bundle, "volatile/processes.jsonl", "volatile", &pbuf, proc_cons, proc_imp) != 0) {
        tk_buf_free(&pbuf);
        return -1;
    }
    tk_ledger_log(ledger, "collect_volatile_processes", "/proc",
                  "[\"openat\",\"getdents64\",\"statx\",\"readlinkat\",\"read\"]",
                  true, true, proc_imp, proc_fb, false);
    tk_buf_free(&pbuf);

    /* 3. volatile/sockets.jsonl via /proc/net/{tcp,tcp6,udp,udp6,raw,raw6} */
    tk_buf_t sbuf;
    tk_buf_init(&sbuf, 32768);
    *proc_socks_count_out = 0;

    parse_proc_net_file("/proc/net/tcp", "tcp", false, &sbuf, proc_socks_out, proc_socks_count_out, TK_MAX_SOCKETS);
    parse_proc_net_file("/proc/net/tcp6", "tcp6", true, &sbuf, proc_socks_out, proc_socks_count_out, TK_MAX_SOCKETS);
    parse_proc_net_file("/proc/net/udp", "udp", false, &sbuf, proc_socks_out, proc_socks_count_out, TK_MAX_SOCKETS);
    parse_proc_net_file("/proc/net/udp6", "udp6", true, &sbuf, proc_socks_out, proc_socks_count_out, TK_MAX_SOCKETS);
    if (cfg->profile >= PROFILE_STANDARD) {
        parse_proc_net_file("/proc/net/raw", "raw", false, &sbuf, proc_socks_out, proc_socks_count_out, TK_MAX_SOCKETS);
        parse_proc_net_file("/proc/net/raw6", "raw6", true, &sbuf, proc_socks_out, proc_socks_count_out, TK_MAX_SOCKETS);
    }

    if (tk_bundle_add_buf(bundle, "volatile/sockets.jsonl", "volatile", &sbuf, "CONSISTENT", sb->impact_level) != 0) {
        tk_buf_free(&sbuf);
        return -1;
    }
    tk_ledger_log(ledger, "collect_volatile_sockets", "/proc/net",
                  "[\"openat\",\"read\",\"fadvise64\"]", true, true,
                  sb->impact_level, sb->fallback_reason, false);
    tk_buf_free(&sbuf);

    return 0;
}
