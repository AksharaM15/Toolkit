/* Raw copies of persistence files, accounts and auth logs, plus a file index. */
#include "toolkit.h"
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define FILE_CAP (16U * 1024U * 1024U)
#define MAX_COPIES 4000
#define MAX_INDEX 100000
#define INDEX_PER_ROOT 8000 /* one flooded folder must not hide the others */
#define MAX_DEPTH 6

typedef struct {
    tk_bundle_t *bundle;
    const char *impact;
    tk_buf_t index;
    size_t copies, indexed, skipped, index_limit;
} ctx_t;

/* Keep the newest FILE_CAP bytes, so large logs keep their recent lines. */
static void copy_file(ctx_t *c, const char *path) {
    char name[256];
    if (c->copies >= MAX_COPIES || snprintf(name, sizeof(name), "host%s", path) > 99) {
        c->skipped++;
        return;
    }
    for (unsigned char *p = (unsigned char *)name; *p;) {
        size_t n = *p == '\\' ? 0 : tk_utf8_seq_len(p);  /* tar names stay valid UTF-8 */
        if (n == 0) { *p++ = '_'; } else { p += n; }
    }
    bool noatime = false;
    int fd = tk_open_readonly_safe(AT_FDCWD, path, true, &noatime);
    if (fd < 0) return;
    uint8_t *buf = malloc(FILE_CAP);
    if (!buf) { syscall(SYS_close, fd); return; }
    size_t len = 0;
    bool cut = false;
    for (;;) {
        if (len == FILE_CAP) {
            memmove(buf, buf + FILE_CAP / 2, FILE_CAP / 2);
            len = FILE_CAP / 2;
            cut = true;
        }
        long n = syscall(SYS_read, fd, buf + len, FILE_CAP - len);
        if (n <= 0) break;
        len += (size_t)n;
    }
    syscall(SYS_close, fd);
    if (tk_bundle_add_bytes(c->bundle, name, "host", buf, len,
                            cut ? "PARTIAL" : "CONSISTENT", c->impact) == 0)
        c->copies++;
    else
        c->skipped++;
    free(buf);
}

/* Index metadata for every entry; copy regular files when copy is true. */
static void walk(ctx_t *c, const char *path, bool copy, int depth) {
    struct statx st;
    if (tk_sys_statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &st) != 0) return;
    if (c->indexed < c->index_limit && c->index.len < 24U * 1024U * 1024U) {
        tk_buf_append(&c->index, "{\"path\":", 8);
        tk_buf_append_json_str(&c->index, path);
        if (S_ISLNK(st.stx_mode)) {
            char target[256];
            long n = syscall(SYS_readlinkat, AT_FDCWD, path, target, sizeof(target) - 1);
            if (n > 0) {
                target[n] = '\0';
                tk_buf_append(&c->index, ",\"link\":", 8);
                tk_buf_append_json_str(&c->index, target);
            }
        }
        tk_buf_appendf(&c->index, ",\"mode\":%u,\"uid\":%u,\"size\":%llu,\"mtime\":%lld,\"ctime\":%lld}\n",
                       (unsigned)st.stx_mode, (unsigned)st.stx_uid, (unsigned long long)st.stx_size,
                       (long long)st.stx_mtime.tv_sec, (long long)st.stx_ctime.tv_sec);
        c->indexed++;
    } else {
        c->skipped++;
    }
    if (S_ISREG(st.stx_mode)) {
        if (copy) copy_file(c, path);
        return;
    }
    if (!S_ISDIR(st.stx_mode) || depth >= MAX_DEPTH) return;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0) return;
    char ents[4096];
    for (;;) {
        int n = tk_sys_getdents64(fd, ents, sizeof(ents));
        if (n <= 0) break;
        for (int off = 0; off < n;) {
            unsigned short reclen;
            memcpy(&reclen, ents + off + 16, sizeof(reclen));
            const char *name = ents + off + 19;
            char child[1024];
            if (strcmp(name, ".") && strcmp(name, "..") &&
                snprintf(child, sizeof(child), "%s/%s", path, name) < (int)sizeof(child))
                walk(c, child, copy, depth + 1);
            off += reclen;
        }
    }
    syscall(SYS_close, fd);
}

static void copy_user(ctx_t *c, const char *home) {
    static const char *const files[] = {".bashrc", ".bash_profile", ".profile", ".zshrc",
                                        ".bash_history", ".ssh/authorized_keys"};
    char p[1024];
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", home, files[i]);
        copy_file(c, p);
    }
    snprintf(p, sizeof(p), "%s/.config/systemd/user", home);
    walk(c, p, true, 0);
}

int tk_collect_files(tk_bundle_t *bundle, const char *impact_level) {
    static const char *const copy_paths[] = {
        "/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d", "/etc/crontab",
        "/etc/anacrontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
        "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/etc/systemd",
        "/etc/rc.local", "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc",
        "/etc/ld.so.preload", "/etc/ssh/sshd_config", "/var/log/auth.log",
        "/var/log/auth.log.1", "/var/log/secure", "/var/log/audit/audit.log",
        "/var/log/audit/audit.log.1", "/etc/hosts", "/etc/resolv.conf",
        "/etc/nsswitch.conf", "/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite",
        "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/lib/apk/db/installed", "/var/www"};
    static const char *const index_paths[] = {
        "/etc", "/tmp", "/var/tmp", "/dev/shm", "/usr/local/bin", "/usr/local/sbin",
        "/usr/bin", "/usr/sbin", "/var/www", "/opt", "/root", "/home"};
    ctx_t c = {.bundle = bundle, .impact = impact_level};
    if (tk_buf_init(&c.index, 65536) != 0) return -1;

    for (size_t i = 0; i < sizeof(copy_paths) / sizeof(copy_paths[0]); i++) {
        c.index_limit = c.indexed + INDEX_PER_ROOT;
        walk(&c, copy_paths[i], true, 0);
    }
    c.index_limit = c.indexed + INDEX_PER_ROOT;
    copy_user(&c, "/root");
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/home", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd >= 0) {
        char ents[4096];
        int n;
        while ((n = tk_sys_getdents64(fd, ents, sizeof(ents))) > 0) {
            for (int off = 0; off < n;) {
                unsigned short reclen;
                memcpy(&reclen, ents + off + 16, sizeof(reclen));
                const char *name = ents + off + 19;
                char home[512];
                if (name[0] != '.' && snprintf(home, sizeof(home), "/home/%s", name) < (int)sizeof(home))
                    copy_user(&c, home);
                off += reclen;
            }
        }
        syscall(SYS_close, fd);
    }
    /* Entries already indexed above are de-duplicated by the analyzer. */
    for (size_t i = 0; i < sizeof(index_paths) / sizeof(index_paths[0]); i++) {
        c.index_limit = c.indexed + INDEX_PER_ROOT;
        walk(&c, index_paths[i], false, 0);
    }

    if (c.skipped)
        fprintf(stderr, "[!] File collection skipped %zu items (limits)\n", c.skipped);
    int rc = tk_bundle_add_buf(bundle, "host/file_index.jsonl", "host", &c.index,
                               c.skipped ? "PARTIAL" : "CONSISTENT", impact_level);
    tk_buf_free(&c.index);
    return rc;
}
