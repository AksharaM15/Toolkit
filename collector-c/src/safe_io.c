#include "toolkit.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/ioprio.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int tk_buf_init(tk_buf_t *b, size_t initial_cap) {
    if (initial_cap < 256) {
        initial_cap = 256;
    }
    b->data = malloc(initial_cap);
    if (!b->data) {
        return -1;
    }
    b->len = 0;
    b->cap = initial_cap;
    b->data[0] = '\0';
    return 0;
}

void tk_buf_free(tk_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int tk_buf_ensure(tk_buf_t *b, size_t extra) {
    if (b->len + extra + 1 <= b->cap) {
        return 0;
    }
    size_t new_cap = b->cap ? b->cap : 256;
    while (new_cap < b->len + extra + 1) {
        if (new_cap > (SIZE_MAX / 2)) {
            return -1;
        }
        new_cap *= 2;
    }
    char *p = realloc(b->data, new_cap);
    if (!p) {
        return -1;
    }
    b->data = p;
    b->cap = new_cap;
    return 0;
}

int tk_buf_append(tk_buf_t *b, const void *data, size_t len) {
    if (tk_buf_ensure(b, len) != 0) {
        return -1;
    }
    if (len > 0) {
        memcpy(b->data + b->len, data, len);
        b->len += len;
    }
    b->data[b->len] = '\0';
    return 0;
}

int tk_buf_appendf(tk_buf_t *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (needed < 0) {
        va_end(ap2);
        return -1;
    }
    if (tk_buf_ensure(b, (size_t)needed) != 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(b->data + b->len, (size_t)needed + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)needed;
    return 0;
}

/* Length of the valid UTF-8 sequence at p (1-4), or 0 if the bytes are invalid. */
size_t tk_utf8_seq_len(const unsigned char *p) {
    if (p[0] < 0x80) return 1;
    if (p[0] >= 0xC2 && p[0] <= 0xDF && (p[1] & 0xC0) == 0x80) return 2;
    if (p[0] >= 0xE0 && p[0] <= 0xEF && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
        if (p[0] == 0xE0 && p[1] < 0xA0) return 0;   /* overlong */
        if (p[0] == 0xED && p[1] >= 0xA0) return 0;  /* surrogate */
        return 3;
    }
    if (p[0] >= 0xF0 && p[0] <= 0xF4 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
        if (p[0] == 0xF0 && p[1] < 0x90) return 0;   /* overlong */
        if (p[0] == 0xF4 && p[1] >= 0x90) return 0;  /* above U+10FFFF */
        return 4;
    }
    return 0;
}

int tk_buf_append_json_str(tk_buf_t *b, const char *s) {
    if (!s) {
        return tk_buf_append(b, "null", 4);
    }
    if (tk_buf_append(b, "\"", 1) != 0) {
        return -1;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            char esc[2] = {'\\', (char)c};
            if (tk_buf_append(b, esc, 2) != 0) return -1;
        } else if (c == '\b') {
            if (tk_buf_append(b, "\\b", 2) != 0) return -1;
        } else if (c == '\f') {
            if (tk_buf_append(b, "\\f", 2) != 0) return -1;
        } else if (c == '\n') {
            if (tk_buf_append(b, "\\n", 2) != 0) return -1;
        } else if (c == '\r') {
            if (tk_buf_append(b, "\\r", 2) != 0) return -1;
        } else if (c == '\t') {
            if (tk_buf_append(b, "\\t", 2) != 0) return -1;
        } else if (c < 0x20) {
            if (tk_buf_appendf(b, "\\u%04x", (unsigned int)c) != 0) return -1;
        } else if (c < 0x80) {
            if (tk_buf_append(b, &c, 1) != 0) return -1;
        } else {
            /* Names from a suspect host may hold invalid UTF-8: keep valid text, mark the rest. */
            size_t n = tk_utf8_seq_len(p);
            if (n == 0) {
                if (tk_buf_append(b, "\\ufffd", 6) != 0) return -1;
            } else {
                if (tk_buf_append(b, p, n) != 0) return -1;
                p += n - 1;
            }
        }
    }
    return tk_buf_append(b, "\"", 1);
}

int tk_sys_statx(int dirfd, const char *path, int flags, unsigned int mask, struct statx *stx) {
    return (int)syscall(SYS_statx, dirfd, path, flags, mask, stx);
}

int tk_sys_getdents64(int fd, void *buf, size_t count) {
    return (int)syscall(SYS_getdents64, fd, buf, count);
}

int tk_open_readonly_safe(int dirfd, const char *name, bool try_noatime, bool *atime_preserved) {
    if (!name || strstr(name, "..") != NULL) {
        errno = EINVAL;
        return -1;
    }

    int base_flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
    if (try_noatime) {
        int fd = (int)syscall(SYS_openat, dirfd, name, base_flags | O_NOATIME, 0);
        if (fd >= 0) {
            if (atime_preserved) *atime_preserved = true;
            return fd;
        }
        if (errno != EPERM && errno != EINVAL) {
            if (atime_preserved) *atime_preserved = false;
            return -1;
        }
    }

    int fd = (int)syscall(SYS_openat, dirfd, name, base_flags, 0);
    if (atime_preserved) *atime_preserved = false;
    return fd;
}

void tk_fadvise_dontneed(int fd, off_t len) {
#ifdef SYS_fadvise64
    syscall(SYS_fadvise64, fd, (off_t)0, len, POSIX_FADV_DONTNEED);
#else
    (void)posix_fadvise(fd, 0, len, POSIX_FADV_DONTNEED);
#endif
}

ssize_t tk_read_all_fd(int fd, uint8_t **out_buf, size_t max_bytes, bool apply_fadvise) {
    size_t cap = 4096;
    size_t len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        return -1;
    }

    for (;;) {
        if (len >= max_bytes) {
            break;
        }
        if (len + 4096 + 1 > cap) {
            size_t next = cap * 2;
            if (next > max_bytes + 1) {
                next = max_bytes + 1;
            }
            if (next <= cap) {
                next = len + 4096 + 1;
            }
            uint8_t *nb = realloc(buf, next);
            if (!nb) {
                free(buf);
                return -1;
            }
            buf = nb;
            cap = next;
        }
        size_t to_read = max_bytes - len;
        if (to_read > 4096) to_read = 4096;
        ssize_t n = (ssize_t)syscall(SYS_read, fd, buf + len, to_read);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return -1;
        }
        if (n == 0) {
            break;
        }
        len += (size_t)n;
    }

    if (apply_fadvise) {
        tk_fadvise_dontneed(fd, (off_t)len);
    }

    buf[len] = '\0';
    *out_buf = buf;
    return (ssize_t)len;
}

int tk_read_small_file(const char *path, char *out, size_t out_cap, bool try_noatime, bool *atime_preserved) {
    if (!out || out_cap == 0) return -1;
    int fd = tk_open_readonly_safe(AT_FDCWD, path, try_noatime, atime_preserved);
    if (fd < 0) return -1;

    uint8_t *tmp = NULL;
    ssize_t n = tk_read_all_fd(fd, &tmp, out_cap - 1, true);
    syscall(SYS_close, fd);
    if (n < 0 || !tmp) {
        free(tmp);
        return -1;
    }
    memcpy(out, tmp, (size_t)n);
    out[n] = '\0';
    free(tmp);
    return (int)n;
}

void tk_utc_now(char out[32]) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_utc;
    gmtime_r(&ts.tv_sec, &tm_utc);
    strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

int tk_set_ioprio_idle(void) {
#ifdef SYS_ioprio_set
    int prio = (IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT);
    return (int)syscall(SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, prio);
#else
    errno = ENOSYS;
    return -1;
#endif
}
