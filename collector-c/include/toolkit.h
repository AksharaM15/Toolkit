#ifndef TOOLKIT_H
#define TOOLKIT_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <linux/stat.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define TOOLKIT_SCHEMA_VERSION "1.0.0"
#define TOOLKIT_COLLECT_VERSION "0.2.0"

#define TK_DEFAULT_MAX_BYTES (128ULL * 1024ULL * 1024ULL)
#define TK_MAX_EXE_RECOVER_BYTES (32ULL * 1024ULL * 1024ULL)
#define TK_MAX_PROCS 16384
#define TK_MAX_SOCKETS 32768

typedef enum {
    PROFILE_QUICK = 0,
    PROFILE_STANDARD = 1,
    PROFILE_FULL = 2
} tk_profile_t;

typedef struct {
    bool dry_run;
    bool to_stdout;
    bool strict_sandbox;
    bool seccomp_only;
    bool strict_noatime;
    bool allow_same_dev;
    bool embed_manifest;
    tk_profile_t profile;
    size_t max_bytes;
    const char *output_path;
    const char *manifest_out_path;
    const char *case_id;
    const char *bundle_id;
    const char *examiner;
    const char *authority;
    const char *tlp;
} tk_config_t;

typedef struct {
    bool no_new_privs;
    bool seccomp_enforced;
    bool landlock_enforced;
    int landlock_abi;
    bool ioprio_idle_set;
    const char *impact_level;
    const char *fallback_reason;
} tk_sandbox_status_t;

typedef struct {
    char hostname[256];
    char boot_id[128];
    char kernel_release[128];
    char os_id[64];
    char os_version[64];
    char arch[128];
    char collected_at_utc[32];
    char proc_hidepid[32];
    int kernel_tainted;
    uint64_t boot_time_unix;
    long clk_tck;
    bool hidepid_restricted;
    uint32_t root_dev_major;
    uint32_t root_dev_minor;
    uint32_t var_dev_major;
    uint32_t var_dev_minor;
} tk_host_info_t;

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} tk_buf_t;

typedef struct {
    char *path;
    char *category;
    uint8_t *data;
    size_t size;
    char sha256_hex[65];
    char consistency[16];
    char impact_level[24];
} tk_artifact_t;

typedef struct {
    tk_artifact_t *items;
    size_t count;
    size_t cap;
    size_t total_bytes;
    size_t max_bytes;
} tk_bundle_t;

typedef struct {
    pid_t pid;
    uint64_t start_time_ticks;
    uint64_t mnt_ns;
    uint64_t pid_ns;
    uint64_t net_ns;
    uid_t uid;
    uid_t euid;
    pid_t ppid;
    char comm[64];
    char exe_path[512];
    bool exe_deleted;
    bool exe_memfd;
    bool exec_from_tmp_or_shm;
    int anon_rwx_count;
    bool collector_self;
} tk_proc_summary_t;

typedef struct {
    char protocol[16];
    char local_addr[64];
    uint16_t local_port;
    char remote_addr[64];
    uint16_t remote_port;
    char state[24];
    uint64_t inode;
    uid_t uid;
    bool has_uid;
} tk_socket_entry_t;

/* sha256.c */
void tk_sha256(const uint8_t *data, size_t len, char out_hex[65]);

/* safe_io.c */
int tk_buf_init(tk_buf_t *b, size_t initial_cap);
void tk_buf_free(tk_buf_t *b);
int tk_buf_append(tk_buf_t *b, const void *data, size_t len);
int tk_buf_appendf(tk_buf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
size_t tk_utf8_seq_len(const unsigned char *p);
int tk_buf_append_json_str(tk_buf_t *b, const char *s);

int tk_sys_statx(int dirfd, const char *path, int flags, unsigned int mask, struct statx *stx);
int tk_sys_getdents64(int fd, void *buf, size_t count);
int tk_open_readonly_safe(int dirfd, const char *name, bool try_noatime, bool *atime_preserved);
ssize_t tk_read_all_fd(int fd, uint8_t **out_buf, size_t max_bytes, bool apply_fadvise);
int tk_read_small_file(const char *path, char *out, size_t out_cap, bool try_noatime, bool *atime_preserved);
void tk_utc_now(char out[32]);
int tk_set_ioprio_idle(void);
void tk_fadvise_dontneed(int fd, off_t len);

/* sandbox.c */
int tk_check_output_device(const char *output_path, const tk_host_info_t *host, bool allow_same_dev);
int tk_open_output_file(const char *path);
int tk_lock_sandbox(int allowed_out_fd, int allowed_manifest_fd, bool strict_sandbox, bool seccomp_only, tk_sandbox_status_t *status);

/* impact_ledger.c */
void tk_ledger_init(tk_buf_t *ledger_buf);
void tk_ledger_log(tk_buf_t *ledger_buf,
                   const char *module,
                   const char *target,
                   const char *syscalls_json_array,
                   bool atime_preserved,
                   bool fadvise_dontneed,
                   const char *impact_level,
                   const char *fallback_reason,
                   bool tag_collector_activity);

/* collect_volatile.c */
int tk_probe_host_info(tk_host_info_t *host);
int tk_collect_volatile(const tk_config_t *cfg,
                        const tk_host_info_t *host,
                        const tk_sandbox_status_t *sb,
                        tk_bundle_t *bundle,
                        tk_buf_t *ledger,
                        tk_proc_summary_t *procs_out,
                        size_t *procs_count_out,
                        tk_socket_entry_t *proc_socks_out,
                        size_t *proc_socks_count_out);

/* Fresh read of /proc/net tcp/udp tables (used to re-check sockets). */
size_t tk_read_proc_sockets(tk_socket_entry_t *out, size_t max);

/* collect_files.c */
int tk_collect_files(tk_bundle_t *bundle, const char *impact_level);

/* crossview.c */
int tk_run_crossview_checks(const tk_config_t *cfg,
                            const tk_host_info_t *host,
                            const tk_proc_summary_t *readdir_procs,
                            size_t readdir_count,
                            const tk_socket_entry_t *proc_socks,
                            size_t proc_socks_count,
                            tk_bundle_t *bundle,
                            tk_buf_t *ledger);

/* tar_stream.c */
void tk_bundle_init(tk_bundle_t *b, size_t max_bytes);
void tk_bundle_free(tk_bundle_t *b);
int tk_bundle_add_bytes(tk_bundle_t *b,
                        const char *rel_path,
                        const char *category,
                        const uint8_t *data,
                        size_t size,
                        const char *consistency,
                        const char *impact_level);
int tk_bundle_add_buf(tk_bundle_t *b,
                      const char *rel_path,
                      const char *category,
                      const tk_buf_t *buf,
                      const char *consistency,
                      const char *impact_level);
void tk_bundle_sort(tk_bundle_t *b);
int tk_build_manifest_json(const tk_config_t *cfg,
                           const tk_host_info_t *host,
                           const tk_sandbox_status_t *sb,
                           const tk_bundle_t *bundle,
                           tk_buf_t *out);
int tk_write_deterministic_tar(int out_fd, const tk_bundle_t *bundle);

#endif
