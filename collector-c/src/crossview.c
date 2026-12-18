#include "toolkit.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

struct cv_linux_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

static void emit_crossview_record(tk_buf_t *out,
                                  const char *domain,
                                  const char *view_a_name,
                                  const char *view_b_name,
                                  int view_a_count,
                                  int view_b_count,
                                  const char *status,
                                  const char *consistency,
                                  const char *unavail_reason,
                                  const char *discrepancies_json) {
    tk_buf_appendf(out,
                   "{\"schema_version\":\"%s\",\"domain\":\"%s\","
                   "\"view_a_name\":\"%s\",\"view_b_name\":\"%s\","
                   "\"view_a_count\":%d,\"view_b_count\":%d,"
                   "\"status\":\"%s\",\"consistency\":\"%s\","
                   "\"unavailable_reason\":",
                   TOOLKIT_SCHEMA_VERSION, domain,
                   view_a_name, view_b_name,
                   view_a_count, view_b_count,
                   status, consistency);
    tk_buf_append_json_str(out, unavail_reason);
    tk_buf_appendf(out, ",\"discrepancies\":%s}\n",
                   discrepancies_json ? discrepancies_json : "[]");
}

static void append_discrepancy(tk_buf_t *disc,
                               bool *first,
                               const char *id,
                               const char *present_in,
                               const char *missing_from,
                               const char *detail) {
    if (*first) {
        *first = false;
    } else {
        tk_buf_append(disc, ",", 1);
    }
    tk_buf_append(disc, "{\"identifier\":", 14);
    tk_buf_append_json_str(disc, id);
    tk_buf_append(disc, ",\"present_in\":", 14);
    tk_buf_append_json_str(disc, present_in);
    tk_buf_append(disc, ",\"missing_from\":", 16);
    tk_buf_append_json_str(disc, missing_from);
    tk_buf_append(disc, ",\"detail\":", 10);
    tk_buf_append_json_str(disc, detail);
    tk_buf_append(disc, "}", 1);
}

static bool pid_in_list(pid_t pid, const tk_proc_summary_t *list, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (list[i].pid == pid) return true;
    }
    return false;
}

static bool is_tgid_leader(int proc_fd, const char *pid_str, pid_t pid) {
    int pfd = (int)syscall(SYS_openat, proc_fd, pid_str, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (pfd < 0) return false;

    bool atime_ok = false;
    int sfd = tk_open_readonly_safe(pfd, "status", true, &atime_ok);
    syscall(SYS_close, pfd);
    if (sfd < 0) return false;

    uint8_t *buf = NULL;
    ssize_t n = tk_read_all_fd(sfd, &buf, 8192, true);
    syscall(SYS_close, sfd);
    if (n <= 0 || !buf) {
        free(buf);
        return false;
    }

    pid_t tgid = -1;
    char *save = NULL;
    for (char *line = strtok_r((char *)buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (strncmp(line, "Tgid:", 5) == 0) {
            tgid = (pid_t)atoi(line + 5);
            break;
        }
    }
    free(buf);
    return (tgid == pid);
}

/* 1. Cross-view Process Check: getdents64(/proc) vs direct statx PID walk */
static void check_processes_crossview(const tk_config_t *cfg,
                                      const tk_host_info_t *host,
                                      const tk_proc_summary_t *readdir_procs,
                                      size_t readdir_count,
                                      tk_buf_t *out) {
    if (host->hidepid_restricted) {
        emit_crossview_record(out, "processes",
                              "getdents64_proc", "statx_proc_pid_walk",
                              (int)readdir_count, (int)readdir_count,
                              "UNAVAILABLE", "PARTIAL",
                              "proc_hidepid_active_non_root", "[]");
        return;
    }

    long pid_max = 65536;
    char pm_buf[64];
    bool atime_ok = false;
    if (tk_read_small_file("/proc/sys/kernel/pid_max", pm_buf, sizeof(pm_buf), true, &atime_ok) > 0) {
        long v = atol(pm_buf);
        if (v > 0) pid_max = v;
    }

    long max_seen = 1024;
    for (size_t i = 0; i < readdir_count; i++) {
        if (readdir_procs[i].pid > max_seen) max_seen = readdir_procs[i].pid;
    }

    long scan_limit = pid_max;
    if (cfg->profile == PROFILE_QUICK) {
        long cap = max_seen * 2;
        if (cap < 65536) cap = 65536;
        if (cap > 131072) cap = 131072;
        if (scan_limit > cap) scan_limit = cap;
    } else if (cfg->profile == PROFILE_STANDARD) {
        long cap = max_seen * 4;
        if (cap < 131072) cap = 131072;
        if (cap > 524288) cap = 524288;
        if (scan_limit > cap) scan_limit = cap;
    }

    int proc_fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc",
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (proc_fd < 0) {
        emit_crossview_record(out, "processes",
                              "getdents64_proc", "statx_proc_pid_walk",
                              (int)readdir_count, 0,
                              "UNAVAILABLE", "UNVERIFIED",
                              "open_proc_failed", "[]");
        return;
    }

    tk_buf_t disc;
    tk_buf_init(&disc, 512);
    tk_buf_append(&disc, "[", 1);
    bool first = true;
    int hidden_found = 0;
    int statx_tgid_count = 0;

    struct statx stx;
    for (long pid = 1; pid <= scan_limit; pid++) {
        char pstr[32];
        snprintf(pstr, sizeof(pstr), "%ld", pid);
        if (tk_sys_statx(proc_fd, pstr, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &stx) == 0) {
            if (pid_in_list((pid_t)pid, readdir_procs, readdir_count)) {
                statx_tgid_count++;
            } else if (is_tgid_leader(proc_fd, pstr, (pid_t)pid)) {
                /* Re-verify against /proc/<pid> once more via getdents check to avoid race noise */
                char check_path[64];
                snprintf(check_path, sizeof(check_path), "/proc/%ld/stat", pid);
                int rfd = tk_open_readonly_safe(AT_FDCWD, check_path, true, &atime_ok);
                if (rfd >= 0) {
                    syscall(SYS_close, rfd);
                    statx_tgid_count++;
                    /* Check if a fresh getdents64 sees it (new process spawned after snapshot) */
                    bool seen_now = false;
                    int p2 = (int)syscall(SYS_openat, AT_FDCWD, "/proc",
                                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
                    if (p2 >= 0) {
                        uint8_t dbuf[8192];
                        int nr;
                        while (!seen_now && (nr = tk_sys_getdents64(p2, dbuf, sizeof(dbuf))) > 0) {
                            int pos = 0;
                            while (pos < nr) {
                                struct cv_linux_dirent64 *d = (struct cv_linux_dirent64 *)(dbuf + pos);
                                if (strcmp(d->d_name, pstr) == 0) {
                                    seen_now = true;
                                    break;
                                }
                                pos += d->d_reclen;
                            }
                        }
                        syscall(SYS_close, p2);
                    }
                    if (!seen_now) {
                        hidden_found++;
                        append_discrepancy(&disc, &first, pstr,
                                           "statx_proc_pid_walk", "getdents64_proc",
                                           "TGID visible via direct statx but hidden from /proc getdents64");
                    }
                }
            }
        }
    }
    syscall(SYS_close, proc_fd);
    tk_buf_append(&disc, "]", 1);

    const char *status = hidden_found > 0 ? "OBSERVATION_TAMPERED" : "CONSISTENT";
    emit_crossview_record(out, "processes",
                          "getdents64_proc", "statx_proc_pid_walk",
                          (int)readdir_count, statx_tgid_count,
                          status, "CONSISTENT", NULL, disc.data);
    tk_buf_free(&disc);
}

/* 2. Cross-view Network Sockets: /proc/net vs AF_NETLINK SOCK_DIAG */
static bool sock_in_proc_view(uint16_t sport, uint16_t dport, uint64_t inode,
                              const char *proto,
                              const tk_socket_entry_t *proc_socks, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(proc_socks[i].protocol, proto) != 0) continue;
        if (inode != 0 && proc_socks[i].inode == inode) return true;
        if (proc_socks[i].local_port == sport && proc_socks[i].remote_port == dport) return true;
    }
    return false;
}

#define TK_MAX_HIDDEN 256
#define TK_SOCKET_PASSES 3

typedef struct {
    uint64_t inode;
    char id[96];
} hidden_sock_t;

/* Collect sockets the kernel reports that this /proc/net snapshot lacks. */
static int query_netlink_family(int nl_fd,
                                uint8_t family,
                                uint8_t protocol,
                                const char *proto_label,
                                const tk_socket_entry_t *proc_socks,
                                size_t proc_socks_count,
                                int *nl_count,
                                hidden_sock_t *hidden,
                                size_t *hidden_n) {
    struct {
        struct nlmsghdr nlh;
        struct inet_diag_req_v2 req;
    } msg;
    memset(&msg, 0, sizeof(msg));
    msg.nlh.nlmsg_len = sizeof(msg);
    msg.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    msg.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    msg.nlh.nlmsg_seq = 1;
    msg.req.sdiag_family = family;
    msg.req.sdiag_protocol = protocol;
    msg.req.idiag_states = 0xFFFFFFFFU;

    struct sockaddr_nl nladdr = { .nl_family = AF_NETLINK };
    if (sendto(nl_fd, &msg, sizeof(msg), 0, (struct sockaddr *)&nladdr, sizeof(nladdr)) < 0) {
        return -1;
    }

    uint8_t rbuf[16384];
    for (;;) {
        ssize_t n = recvfrom(nl_fd, rbuf, sizeof(rbuf), 0, NULL, NULL);
        if (n <= 0) break;

        struct nlmsghdr *h = (struct nlmsghdr *)rbuf;
        while (NLMSG_OK(h, (unsigned int)n)) {
            if (h->nlmsg_type == NLMSG_DONE) return 0;
            if (h->nlmsg_type == NLMSG_ERROR) return -1;
            if (h->nlmsg_type == SOCK_DIAG_BY_FAMILY && h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct inet_diag_msg))) {
                struct inet_diag_msg *dm = (struct inet_diag_msg *)NLMSG_DATA(h);
                (*nl_count)++;
                uint16_t sport = ntohs(dm->id.idiag_sport);
                uint16_t dport = ntohs(dm->id.idiag_dport);
                /* Skip TIME_WAIT (6) / CLOSE (7) ephemeral state churn */
                if (dm->idiag_state != 6 && dm->idiag_state != 7 && dm->idiag_inode != 0 &&
                    !sock_in_proc_view(sport, dport, dm->idiag_inode, proto_label,
                                       proc_socks, proc_socks_count) &&
                    *hidden_n < TK_MAX_HIDDEN) {
                    hidden_sock_t *e = &hidden[(*hidden_n)++];
                    e->inode = dm->idiag_inode;
                    snprintf(e->id, sizeof(e->id), "%s:sport=%u:dport=%u:ino=%u",
                             proto_label, sport, dport, dm->idiag_inode);
                }
            }
            h = NLMSG_NEXT(h, n);
        }
    }
    return 0;
}

static void check_sockets_crossview(const tk_socket_entry_t *proc_socks,
                                    size_t proc_socks_count,
                                    tk_buf_t *out) {
    int nl_fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (nl_fd < 0) {
        emit_crossview_record(out, "network_sockets",
                              "proc_net", "netlink_sock_diag",
                              (int)proc_socks_count, 0,
                              "UNAVAILABLE", "UNVERIFIED",
                              "netlink_sock_diag_open_failed", "[]");
        return;
    }

    hidden_sock_t *hidden = calloc(TK_MAX_HIDDEN, sizeof(*hidden));
    hidden_sock_t *prior = calloc(TK_MAX_HIDDEN, sizeof(*prior));
    tk_socket_entry_t *fresh = malloc(sizeof(*fresh) * TK_MAX_SOCKETS);
    if (!hidden || !prior || !fresh) {
        free(hidden); free(prior); free(fresh);
        syscall(SYS_close, nl_fd);
        emit_crossview_record(out, "network_sockets", "proc_net", "netlink_sock_diag",
                              (int)proc_socks_count, 0, "UNAVAILABLE", "UNVERIFIED",
                              "out_of_memory", "[]");
        return;
    }

    /* A connection opened after the first /proc/net read looks hidden. Re-read
     * /proc/net before each pass and keep only sockets missing on every pass. */
    const tk_socket_entry_t *view = proc_socks;
    size_t view_n = proc_socks_count;
    size_t prior_n = 0;
    size_t hidden_n = 0;
    bool seen_first_mismatch = false;
    int nl_count = 0;
    for (int pass = 0; pass < TK_SOCKET_PASSES; pass++) {
        if (pass > 0) {
            view_n = tk_read_proc_sockets(fresh, TK_MAX_SOCKETS);
            view = fresh;
        }
        hidden_n = 0;
        nl_count = 0;
        query_netlink_family(nl_fd, AF_INET, IPPROTO_TCP, "tcp", view, view_n, &nl_count, hidden, &hidden_n);
        query_netlink_family(nl_fd, AF_INET6, IPPROTO_TCP, "tcp6", view, view_n, &nl_count, hidden, &hidden_n);
        query_netlink_family(nl_fd, AF_INET, IPPROTO_UDP, "udp", view, view_n, &nl_count, hidden, &hidden_n);
        query_netlink_family(nl_fd, AF_INET6, IPPROTO_UDP, "udp6", view, view_n, &nl_count, hidden, &hidden_n);
        if (pass == 0) {
            seen_first_mismatch = hidden_n > 0;
        } else {
            size_t kept = 0;  /* keep only sockets that were also hidden on the previous pass */
            for (size_t i = 0; i < hidden_n; i++) {
                for (size_t k = 0; k < prior_n; k++) {
                    if (prior[k].inode == hidden[i].inode) { hidden[kept++] = hidden[i]; break; }
                }
            }
            hidden_n = kept;
        }
        if (hidden_n == 0) break;
        memcpy(prior, hidden, hidden_n * sizeof(*hidden));
        prior_n = hidden_n;
    }
    syscall(SYS_close, nl_fd);

    tk_buf_t disc;
    tk_buf_init(&disc, 512);
    tk_buf_append(&disc, "[", 1);
    bool first = true;
    for (size_t i = 0; i < hidden_n; i++) {
        append_discrepancy(&disc, &first, hidden[i].id, "netlink_sock_diag", "proc_net",
                           "Socket returned by AF_NETLINK SOCK_DIAG absent from /proc/net on every re-check");
    }
    tk_buf_append(&disc, "]", 1);

    const char *status = hidden_n > 0 ? "OBSERVATION_TAMPERED" : "CONSISTENT";
    const char *consistency = (hidden_n == 0 && seen_first_mismatch) ? "RACED" : "CONSISTENT";
    emit_crossview_record(out, "network_sockets",
                          "proc_net", "netlink_sock_diag",
                          (int)view_n, nl_count,
                          status, consistency,
                          (hidden_n == 0 && seen_first_mismatch) ? "transient_socket_race_cleared_on_recheck" : NULL,
                          disc.data);
    tk_buf_free(&disc);
    free(hidden); free(prior); free(fresh);
}

/* 3. Cross-view Kernel Modules: /proc/modules vs /sys/module/<name>/initstate */
static void check_modules_crossview(tk_buf_t *out) {
    char proc_mods[256][64];
    int proc_mod_count = 0;

    bool atime_ok = false;
    int pm_fd = tk_open_readonly_safe(AT_FDCWD, "/proc/modules", true, &atime_ok);
    if (pm_fd >= 0) {
        uint8_t *raw = NULL;
        ssize_t n = tk_read_all_fd(pm_fd, &raw, 1024 * 1024, true);
        syscall(SYS_close, pm_fd);
        if (n > 0 && raw) {
            char *save = NULL;
            for (char *line = strtok_r((char *)raw, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
                if (proc_mod_count < 256) {
                    sscanf(line, "%63s", proc_mods[proc_mod_count]);
                    proc_mod_count++;
                }
            }
        }
        free(raw);
    }

    int sys_fd = (int)syscall(SYS_openat, AT_FDCWD, "/sys/module",
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (sys_fd < 0) {
        emit_crossview_record(out, "kernel_modules",
                              "proc_modules", "sys_module_initstate",
                              proc_mod_count, 0,
                              "UNAVAILABLE", "UNVERIFIED",
                              "sys_module_open_failed", "[]");
        return;
    }

    tk_buf_t disc;
    tk_buf_init(&disc, 512);
    tk_buf_append(&disc, "[", 1);
    bool first = true;
    int sys_lkm_count = 0;
    int mismatches = 0;

    uint8_t dbuf[8192];
    for (;;) {
        int nr = tk_sys_getdents64(sys_fd, dbuf, sizeof(dbuf));
        if (nr <= 0) break;
        int pos = 0;
        while (pos < nr) {
            struct cv_linux_dirent64 *d = (struct cv_linux_dirent64 *)(dbuf + pos);
            if (d->d_name[0] != '.') {
                char init_rel[320];
                snprintf(init_rel, sizeof(init_rel), "%s/initstate", d->d_name);
                struct statx stx;
                /* Only loadable modules have initstate; built-ins do not */
                if (tk_sys_statx(sys_fd, init_rel, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &stx) == 0) {
                    sys_lkm_count++;
                    bool found = false;
                    for (int i = 0; i < proc_mod_count; i++) {
                        if (strcmp(proc_mods[i], d->d_name) == 0) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        mismatches++;
                        append_discrepancy(&disc, &first, d->d_name,
                                           "sys_module_initstate", "proc_modules",
                                           "Loadable module has /sys/module/<name>/initstate but missing from /proc/modules");
                    }
                }
            }
            pos += d->d_reclen;
        }
    }
    syscall(SYS_close, sys_fd);
    tk_buf_append(&disc, "]", 1);

    const char *status = mismatches > 0 ? "OBSERVATION_TAMPERED" : "CONSISTENT";
    emit_crossview_record(out, "kernel_modules",
                          "proc_modules", "sys_module_initstate",
                          proc_mod_count, sys_lkm_count,
                          status, "CONSISTENT", NULL, disc.data);
    tk_buf_free(&disc);
}

/* 4. Cross-view Filesystem Entries: getdents64 vs direct statx probing */
static void check_filesystem_dir(const char *dir_path,
                                 const char *const *probe_names,
                                 size_t probe_count,
                                 int *dents_total,
                                 int *statx_total,
                                 int *mismatches,
                                 tk_buf_t *disc,
                                 bool *first) {
    int dfd = (int)syscall(SYS_openat, AT_FDCWD, dir_path,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (dfd < 0) return;

    char seen[512][128];
    int seen_n = 0;
    uint8_t dbuf[8192];
    for (;;) {
        int nr = tk_sys_getdents64(dfd, dbuf, sizeof(dbuf));
        if (nr <= 0) break;
        int pos = 0;
        while (pos < nr) {
            struct cv_linux_dirent64 *d = (struct cv_linux_dirent64 *)(dbuf + pos);
            if (strcmp(d->d_name, ".") != 0 && strcmp(d->d_name, "..") != 0) {
                (*dents_total)++;
                if (seen_n < 512) {
                    snprintf(seen[seen_n], sizeof(seen[seen_n]), "%s", d->d_name);
                    seen_n++;
                }
            }
            pos += d->d_reclen;
        }
    }

    for (size_t i = 0; i < probe_count; i++) {
        struct statx stx;
        if (tk_sys_statx(dfd, probe_names[i], AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &stx) == 0) {
            (*statx_total)++;
            bool in_dents = false;
            for (int j = 0; j < seen_n; j++) {
                if (strcmp(seen[j], probe_names[i]) == 0) {
                    in_dents = true;
                    break;
                }
            }
            if (!in_dents && seen_n < 512) {
                char full[256];
                snprintf(full, sizeof(full), "%s/%s", dir_path, probe_names[i]);
                (*mismatches)++;
                append_discrepancy(disc, first, full,
                                   "statx_direct_probe", "getdents64",
                                   "File exists via statx but omitted from directory getdents64");
            }
        }
    }
    syscall(SYS_close, dfd);
}

static void check_filesystem_crossview(tk_buf_t *out) {
    static const char *etc_probes[] = {
        "ld.so.preload", "passwd", "shadow", "group", "sudoers", "crontab"
    };
    static const char *tmp_probes[] = {
        ".X11-unix", ".ICE-unix", "payload", "shell", "backdoor", "implant"
    };

    tk_buf_t disc;
    tk_buf_init(&disc, 256);
    tk_buf_append(&disc, "[", 1);
    bool first = true;
    int dents_total = 0;
    int statx_total = 0;
    int mismatches = 0;

    check_filesystem_dir("/etc", etc_probes, sizeof(etc_probes) / sizeof(etc_probes[0]),
                         &dents_total, &statx_total, &mismatches, &disc, &first);
    check_filesystem_dir("/tmp", tmp_probes, sizeof(tmp_probes) / sizeof(tmp_probes[0]),
                         &dents_total, &statx_total, &mismatches, &disc, &first);
    check_filesystem_dir("/dev/shm", tmp_probes, sizeof(tmp_probes) / sizeof(tmp_probes[0]),
                         &dents_total, &statx_total, &mismatches, &disc, &first);

    tk_buf_append(&disc, "]", 1);
    const char *status = mismatches > 0 ? "OBSERVATION_TAMPERED" : "CONSISTENT";
    emit_crossview_record(out, "filesystem_entries",
                          "getdents64_etc_tmp_shm", "statx_direct_probe",
                          dents_total, statx_total,
                          status, "CONSISTENT", NULL, disc.data);
    tk_buf_free(&disc);
}

/* 5. Cross-view eBPF Programs: direct bpf(BPF_PROG_GET_NEXT_ID) enumeration */
static void check_ebpf_crossview(tk_buf_t *out) {
#ifdef SYS_bpf
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    uint32_t id = 0;
    int bpf_count = 0;

    for (;;) {
        attr.start_id = id;
        int rc = (int)syscall(SYS_bpf, BPF_PROG_GET_NEXT_ID, &attr, sizeof(attr));
        if (rc != 0) {
            if (errno == ENOENT) {
                break;
            }
            if (bpf_count == 0 && (errno == EPERM || errno == EACCES || errno == ENOSYS)) {
                emit_crossview_record(out, "ebpf_programs",
                                      "sys_fs_bpf_pinned", "bpf_prog_get_next_id",
                                      0, 0,
                                      "UNAVAILABLE", "PARTIAL",
                                      "requires_cap_bpf_or_root", "[]");
                return;
            }
            break;
        }
        id = attr.next_id;
        bpf_count++;
        if (bpf_count > 4096) break;
    }

    int pinned_count = 0;
    int bpffs_fd = (int)syscall(SYS_openat, AT_FDCWD, "/sys/fs/bpf",
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (bpffs_fd >= 0) {
        uint8_t dbuf[4096];
        for (;;) {
            int nr = tk_sys_getdents64(bpffs_fd, dbuf, sizeof(dbuf));
            if (nr <= 0) break;
            int pos = 0;
            while (pos < nr) {
                struct cv_linux_dirent64 *d = (struct cv_linux_dirent64 *)(dbuf + pos);
                if (strcmp(d->d_name, ".") != 0 && strcmp(d->d_name, "..") != 0) {
                    pinned_count++;
                }
                pos += d->d_reclen;
            }
        }
        syscall(SYS_close, bpffs_fd);
    }

    emit_crossview_record(out, "ebpf_programs",
                          "sys_fs_bpf_pinned", "bpf_prog_get_next_id",
                          pinned_count, bpf_count,
                          "CONSISTENT", "CONSISTENT", NULL, "[]");
#else
    emit_crossview_record(out, "ebpf_programs",
                          "sys_fs_bpf_pinned", "bpf_prog_get_next_id",
                          0, 0,
                          "UNAVAILABLE", "UNVERIFIED",
                          "sys_bpf_not_supported", "[]");
#endif
}

int tk_run_crossview_checks(const tk_config_t *cfg,
                            const tk_host_info_t *host,
                            const tk_proc_summary_t *readdir_procs,
                            size_t readdir_count,
                            const tk_socket_entry_t *proc_socks,
                            size_t proc_socks_count,
                            tk_bundle_t *bundle,
                            tk_buf_t *ledger) {
    tk_buf_t cv_buf;
    tk_buf_init(&cv_buf, 4096);

    check_processes_crossview(cfg, host, readdir_procs, readdir_count, &cv_buf);
    check_sockets_crossview(proc_socks, proc_socks_count, &cv_buf);
    check_modules_crossview(&cv_buf);
    check_filesystem_crossview(&cv_buf);
    check_ebpf_crossview(&cv_buf);

    if (tk_bundle_add_buf(bundle, "crossview/checks.jsonl", "crossview", &cv_buf,
                          host->hidepid_restricted ? "PARTIAL" : "CONSISTENT",
                          host->hidepid_restricted ? "DOCUMENTED_IMPACT" : "MINIMIZED_IMPACT") != 0) {
        tk_buf_free(&cv_buf);
        return -1;
    }
    tk_ledger_log(ledger, "crossview_checks",
                  "/proc,/proc/net,/sys/module,AF_NETLINK,bpf",
                  "[\"getdents64\",\"statx\",\"socket(AF_NETLINK)\",\"bpf\"]",
                  true, true,
                  host->hidepid_restricted ? "DOCUMENTED_IMPACT" : "MINIMIZED_IMPACT",
                  host->hidepid_restricted ? "proc_hidepid_active_non_root" : NULL,
                  false);
    tk_buf_free(&cv_buf);
    return 0;
}
