#include "toolkit.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

void tk_bundle_init(tk_bundle_t *b, size_t max_bytes) {
    memset(b, 0, sizeof(*b));
    b->max_bytes = max_bytes ? max_bytes : TK_DEFAULT_MAX_BYTES;
}

void tk_bundle_free(tk_bundle_t *b) {
    for (size_t i = 0; i < b->count; i++) {
        free(b->items[i].path);
        free(b->items[i].category);
        free(b->items[i].data);
    }
    free(b->items);
    memset(b, 0, sizeof(*b));
}

int tk_bundle_add_bytes(tk_bundle_t *b,
                        const char *rel_path,
                        const char *category,
                        const uint8_t *data,
                        size_t size,
                        const char *consistency,
                        const char *impact_level) {
    if (!rel_path || strstr(rel_path, "..") != NULL || rel_path[0] == '/') {
        errno = EINVAL;
        return -1;
    }
    if (b->total_bytes + size > b->max_bytes) {
        errno = EFBIG;
        return -1;
    }

    if (b->count == b->cap) {
        size_t next = b->cap ? b->cap * 2 : 16;
        tk_artifact_t *arr = realloc(b->items, next * sizeof(tk_artifact_t));
        if (!arr) return -1;
        b->items = arr;
        b->cap = next;
    }

    tk_artifact_t *it = &b->items[b->count];
    memset(it, 0, sizeof(*it));
    it->path = strdup(rel_path);
    it->category = strdup(category ? category : "general");
    it->data = malloc(size ? size : 1);
    if (!it->path || !it->category || !it->data) {
        free(it->path);
        free(it->category);
        free(it->data);
        return -1;
    }
    if (size > 0 && data) {
        memcpy(it->data, data, size);
    }
    it->size = size;
    tk_sha256(it->data, size, it->sha256_hex);
    snprintf(it->consistency, sizeof(it->consistency), "%s", consistency ? consistency : "CONSISTENT");
    snprintf(it->impact_level, sizeof(it->impact_level), "%s", impact_level ? impact_level : "MINIMIZED_IMPACT");

    b->count++;
    b->total_bytes += size;
    return 0;
}

int tk_bundle_add_buf(tk_bundle_t *b,
                      const char *rel_path,
                      const char *category,
                      const tk_buf_t *buf,
                      const char *consistency,
                      const char *impact_level) {
    return tk_bundle_add_bytes(b, rel_path, category,
                               (const uint8_t *)buf->data, buf->len,
                               consistency, impact_level);
}

static int cmp_artifact_ptr(const void *a, const void *b) {
    const tk_artifact_t *pa = (const tk_artifact_t *)a;
    const tk_artifact_t *pb = (const tk_artifact_t *)b;
    return strcmp(pa->path, pb->path);
}

void tk_bundle_sort(tk_bundle_t *b) {
    if (b && b->count > 1) {
        qsort(b->items, b->count, sizeof(tk_artifact_t), cmp_artifact_ptr);
    }
}

int tk_build_manifest_json(const tk_config_t *cfg,
                           const tk_host_info_t *host,
                           const tk_sandbox_status_t *sb,
                           const tk_bundle_t *bundle,
                           tk_buf_t *out) {
    tk_buf_init(out, 4096);

    const char *transport = cfg->to_stdout ? "ssh_memfd_stdout" : "usb_external_tar";
    char bundle_id_buf[96];
    const char *bundle_id = cfg->bundle_id;
    if (!bundle_id || !*bundle_id) {
        snprintf(bundle_id_buf, sizeof(bundle_id_buf), "bnd_%s", host->collected_at_utc);
        bundle_id = bundle_id_buf;
    }

    tk_buf_append(out, "{\n", 2);
    tk_buf_appendf(out, "  \"schema_version\": \"%s\",\n", TOOLKIT_SCHEMA_VERSION);
    tk_buf_append(out, "  \"case_id\": ", 13);
    tk_buf_append_json_str(out, cfg->case_id ? cfg->case_id : "case-001");
    tk_buf_append(out, ",\n  \"bundle_id\": ", 16);
    tk_buf_append_json_str(out, bundle_id);
    tk_buf_append(out, ",\n  \"collected_at_utc\": ", 23);
    tk_buf_append_json_str(out, host->collected_at_utc);

    tk_buf_append(out, ",\n  \"host\": {\n    \"hostname\": ", 29);
    tk_buf_append_json_str(out, host->hostname);
    tk_buf_append(out, ",\n    \"boot_id\": ", 17);
    tk_buf_append_json_str(out, host->boot_id);
    tk_buf_append(out, ",\n    \"kernel_release\": ", 24);
    tk_buf_append_json_str(out, host->kernel_release);
    tk_buf_append(out, ",\n    \"os_id\": ", 15);
    tk_buf_append_json_str(out, host->os_id);
    tk_buf_append(out, ",\n    \"os_version\": ", 20);
    tk_buf_append_json_str(out, host->os_version);
    tk_buf_append(out, ",\n    \"arch\": ", 14);
    tk_buf_append_json_str(out, host->arch);
    tk_buf_append(out, "\n  },\n", 6);

    tk_buf_append(out, "  \"collector\": {\n    \"name\": \"toolkit-collect\",\n", 48);
    tk_buf_appendf(out, "    \"version\": \"%s\",\n", TOOLKIT_COLLECT_VERSION);
    tk_buf_append(out, "    \"transport\": ", 17);
    tk_buf_append_json_str(out, transport);
    tk_buf_append(out, ",\n    \"sandbox\": {\n", 19);
    tk_buf_appendf(out, "      \"no_new_privs\": %s,\n", sb->no_new_privs ? "true" : "false");
    tk_buf_appendf(out, "      \"seccomp_enforced\": %s,\n", sb->seccomp_enforced ? "true" : "false");
    tk_buf_appendf(out, "      \"landlock_enforced\": %s,\n", sb->landlock_enforced ? "true" : "false");
    tk_buf_append(out, "      \"impact_level\": ", 22);
    tk_buf_append_json_str(out, sb->impact_level ? sb->impact_level : "MINIMIZED_IMPACT");
    tk_buf_append(out, "\n    }\n  },\n", 12);

    tk_buf_append(out, "  \"provenance\": {\n    \"examiner\": ", 34);
    tk_buf_append_json_str(out, cfg->examiner ? cfg->examiner : "unassigned");
    tk_buf_append(out, ",\n    \"legal_authority\": ", 25);
    tk_buf_append_json_str(out, cfg->authority ? cfg->authority : "unspecified");
    tk_buf_append(out, ",\n    \"tlp\": ", 13);
    tk_buf_append_json_str(out, cfg->tlp ? cfg->tlp : "AMBER");
    tk_buf_append(out, "\n  },\n", 6);

    tk_buf_append(out, "  \"artifacts\": [\n", 17);
    for (size_t i = 0; i < bundle->count; i++) {
        const tk_artifact_t *it = &bundle->items[i];
        tk_buf_appendf(out, "    {\n      \"artifact_id\": \"art_%03zu\",\n      \"path\": ", i + 1);
        tk_buf_append_json_str(out, it->path);
        tk_buf_append(out, ",\n      \"category\": ", 20);
        tk_buf_append_json_str(out, it->category);
        tk_buf_appendf(out, ",\n      \"size_bytes\": %zu,\n      \"sha256\": \"%s\",\n      \"consistency\": ",
                       it->size, it->sha256_hex);
        tk_buf_append_json_str(out, it->consistency);
        tk_buf_append(out, ",\n      \"impact_level\": ", 24);
        tk_buf_append_json_str(out, it->impact_level);
        tk_buf_appendf(out, "\n    }%s\n", (i + 1 < bundle->count) ? "," : "");
    }
    tk_buf_append(out, "  ],\n", 4);
    static const char sig_block[] =
        "  \"signature\": {\n"
        "    \"algorithm\": \"Ed25519\",\n"
        "    \"key_id\": \"pending-workstation-sign\",\n"
        "    \"sig_file\": \"manifest.sig\"\n"
        "  }\n}\n";
    tk_buf_append(out, sig_block, sizeof(sig_block) - 1);
    return 0;
}

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = (ssize_t)syscall(SYS_write, fd, p + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void write_octal(char *dst, size_t width, uint64_t val) {
    /* POSIX ustar NUL-terminated octal field */
    memset(dst, '0', width - 1);
    dst[width - 1] = '\0';
    for (size_t i = width - 1; i > 0; i--) {
        dst[i - 1] = (char)('0' + (val & 7U));
        val >>= 3;
    }
}

static int write_ustar_entry(int out_fd, const tk_artifact_t *art) {
    uint8_t hdr[512];
    memset(hdr, 0, sizeof(hdr));

    size_t plen = strlen(art->path);
    if (plen <= 100) {
        memcpy(hdr, art->path, plen);
    } else if (plen <= 255) {
        const char *split = strchr(art->path + (plen - 100), '/');
        if (!split || (size_t)(split - art->path) > 155) {
            errno = ENAMETOOLONG;
            return -1;
        }
        size_t prefix_len = (size_t)(split - art->path);
        size_t name_len = plen - prefix_len - 1;
        memcpy(hdr, split + 1, name_len);
        memcpy(hdr + 345, art->path, prefix_len);
    } else {
        errno = ENAMETOOLONG;
        return -1;
    }

    write_octal((char *)(hdr + 100), 8, 0644);
    write_octal((char *)(hdr + 108), 8, 0);
    write_octal((char *)(hdr + 116), 8, 0);
    write_octal((char *)(hdr + 124), 12, (uint64_t)art->size);
    write_octal((char *)(hdr + 136), 12, 0); /* deterministic mtime=0 */
    memset(hdr + 148, ' ', 8);
    hdr[156] = '0'; /* REGTYPE */
    memcpy(hdr + 257, "ustar", 6);
    memcpy(hdr + 263, "00", 2);

    unsigned int csum = 0;
    for (size_t i = 0; i < 512; i++) {
        csum += hdr[i];
    }
    snprintf((char *)(hdr + 148), 7, "%06o", csum);
    hdr[155] = ' ';

    if (write_all_fd(out_fd, hdr, 512) != 0) return -1;
    if (art->size > 0) {
        if (write_all_fd(out_fd, art->data, art->size) != 0) return -1;
        size_t pad = (512 - (art->size % 512)) % 512;
        if (pad > 0) {
            uint8_t zeros[512];
            memset(zeros, 0, pad);
            if (write_all_fd(out_fd, zeros, pad) != 0) return -1;
        }
    }
    return 0;
}

int tk_write_deterministic_tar(int out_fd, const tk_bundle_t *bundle) {
    /* Sort a copy of artifact pointers/structs deterministically by relative path */
    tk_artifact_t *sorted = NULL;
    if (bundle->count > 0) {
        sorted = malloc(bundle->count * sizeof(tk_artifact_t));
        if (!sorted) return -1;
        memcpy(sorted, bundle->items, bundle->count * sizeof(tk_artifact_t));
        qsort(sorted, bundle->count, sizeof(tk_artifact_t), cmp_artifact_ptr);
    }

    for (size_t i = 0; i < bundle->count; i++) {
        if (write_ustar_entry(out_fd, &sorted[i]) != 0) {
            free(sorted);
            return -1;
        }
    }
    free(sorted);

    uint8_t eof_blocks[1024];
    memset(eof_blocks, 0, sizeof(eof_blocks));
    return write_all_fd(out_fd, eof_blocks, sizeof(eof_blocks));
}
