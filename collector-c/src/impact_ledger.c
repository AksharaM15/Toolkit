#include "toolkit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint64_t g_ledger_seq = 0;

void tk_ledger_init(tk_buf_t *ledger_buf) {
    g_ledger_seq = 0;
    tk_buf_init(ledger_buf, 8192);
}

void tk_ledger_log(tk_buf_t *ledger_buf,
                   const char *module,
                   const char *target,
                   const char *syscalls_json_array,
                   bool atime_preserved,
                   bool fadvise_dontneed,
                   const char *impact_level,
                   const char *fallback_reason,
                   bool tag_collector_activity) {
    char utc[32];
    tk_utc_now(utc);
    g_ledger_seq++;

    const char *ssh_conn = getenv("SSH_CONNECTION");
    if (!ssh_conn || !*ssh_conn) {
        ssh_conn = getenv("SSH_CLIENT");
    }
    const char *tty_name = isatty(STDIN_FILENO) ? ttyname(STDIN_FILENO) : NULL;
    bool is_ssh = (ssh_conn && *ssh_conn);

    tk_buf_appendf(ledger_buf, "{\"schema_version\":\"%s\",\"seq\":%llu,\"timestamp_utc\":",
                   TOOLKIT_SCHEMA_VERSION, (unsigned long long)g_ledger_seq);
    tk_buf_append_json_str(ledger_buf, utc);
    tk_buf_append(ledger_buf, ",\"collector_module\":", 20);
    tk_buf_append_json_str(ledger_buf, module);
    tk_buf_append(ledger_buf, ",\"target\":", 10);
    tk_buf_append_json_str(ledger_buf, target);
    tk_buf_appendf(ledger_buf, ",\"syscalls_used\":%s",
                   syscalls_json_array ? syscalls_json_array : "[]");
    tk_buf_appendf(ledger_buf, ",\"atime_preserved\":%s,\"fadvise_dontneed\":%s",
                   atime_preserved ? "true" : "false",
                   fadvise_dontneed ? "true" : "false");
    tk_buf_append(ledger_buf, ",\"impact_level\":", 16);
    tk_buf_append_json_str(ledger_buf, impact_level ? impact_level : "MINIMIZED_IMPACT");
    tk_buf_append(ledger_buf, ",\"fallback_reason\":", 19);
    tk_buf_append_json_str(ledger_buf, fallback_reason);
    tk_buf_appendf(ledger_buf,
                   ",\"collector_activity\":{\"tag\":\"%s\",\"collector_pid\":%d,\"ppid\":%d,\"tty\":",
                   (tag_collector_activity || is_ssh) ? "COLLECTOR_ACTIVITY" : "NONE",
                   (int)getpid(), (int)getppid());
    tk_buf_append_json_str(ledger_buf, tty_name);
    tk_buf_append(ledger_buf, ",\"ssh_connection\":", 18);
    tk_buf_append_json_str(ledger_buf, ssh_conn);
    tk_buf_append(ledger_buf, "}}\n", 3);
}
