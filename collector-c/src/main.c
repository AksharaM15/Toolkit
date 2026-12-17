#include "toolkit.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [OPTIONS]\n"
            "  --dry-run                Probe kernel capabilities, sandbox support & exit\n"
            "  --stdout                 Stream deterministic .tar archive to stdout\n"
            "  --output <path.tar>      Write deterministic .tar to external media (checks st_dev)\n"
            "  --manifest-out <path>    Write manifest.json alongside .tar (optional)\n"
            "  --embed-manifest         Include manifest.json inside .tar (off by default)\n"
            "  --profile <quick|standard|full>  Collection depth (default: standard)\n"
            "  --case-id <id>           Case identifier (default: case-001)\n"
            "  --bundle-id <id>         Bundle identifier (default: auto UTC)\n"
            "  --examiner <name>        Examiner metadata\n"
            "  --authority <ref>        Legal/incident authority ref\n"
            "  --tlp <WHITE|GREEN|AMBER|RED>\n"
            "  --strict-sandbox         Abort if Landlock LSM is unavailable\n"
            "  --seccomp-only           Skip Landlock (use seccomp-bpf only; for non-root /proc/<pid>/exe)\n"
            "  --allow-same-dev         Allow --output on same device as / (testing only)\n"
            "  --max-bytes <N>          Max bundle bytes (default: 134217728)\n"
            "  -h, --help               Show this help\n",
            prog);
}

static int write_sidecar_file(const char *path, const tk_buf_t *buf) {
    int fd = tk_open_output_file(path);
    if (fd < 0) return -1;
    size_t sent = 0;
    while (sent < buf->len) {
        ssize_t n = write(fd, buf->data + sent, buf->len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    tk_config_t cfg = {
        .dry_run = false,
        .to_stdout = false,
        .strict_sandbox = false,
        .seccomp_only = false,
        .strict_noatime = false,
        .allow_same_dev = false,
        .embed_manifest = false,
        .profile = PROFILE_STANDARD,
        .max_bytes = TK_DEFAULT_MAX_BYTES,
        .output_path = NULL,
        .manifest_out_path = NULL,
        .case_id = "case-001",
        .bundle_id = NULL,
        .examiner = "Lead Responder",
        .authority = "IR-2026-000",
        .tlp = "AMBER",
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dry-run") == 0) {
            cfg.dry_run = true;
        } else if (strcmp(argv[i], "--stdout") == 0) {
            cfg.to_stdout = true;
        } else if (strcmp(argv[i], "--strict-sandbox") == 0) {
            cfg.strict_sandbox = true;
        } else if (strcmp(argv[i], "--seccomp-only") == 0) {
            cfg.seccomp_only = true;
        } else if (strcmp(argv[i], "--strict-noatime") == 0) {
            cfg.strict_noatime = true;
        } else if (strcmp(argv[i], "--allow-same-dev") == 0) {
            cfg.allow_same_dev = true;
        } else if (strcmp(argv[i], "--embed-manifest") == 0) {
            cfg.embed_manifest = true;
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            cfg.output_path = argv[++i];
            if (strcmp(cfg.output_path, "-") == 0) {
                cfg.to_stdout = true;
                cfg.output_path = NULL;
            }
        } else if (strcmp(argv[i], "--manifest-out") == 0 && i + 1 < argc) {
            cfg.manifest_out_path = argv[++i];
        } else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            if (strcmp(p, "quick") == 0) cfg.profile = PROFILE_QUICK;
            else if (strcmp(p, "standard") == 0) cfg.profile = PROFILE_STANDARD;
            else if (strcmp(p, "full") == 0) cfg.profile = PROFILE_FULL;
            else {
                fprintf(stderr, "Unknown profile: %s\n", p);
                return 2;
            }
        } else if (strcmp(argv[i], "--case-id") == 0 && i + 1 < argc) {
            cfg.case_id = argv[++i];
        } else if (strcmp(argv[i], "--bundle-id") == 0 && i + 1 < argc) {
            cfg.bundle_id = argv[++i];
        } else if (strcmp(argv[i], "--examiner") == 0 && i + 1 < argc) {
            cfg.examiner = argv[++i];
        } else if (strcmp(argv[i], "--authority") == 0 && i + 1 < argc) {
            cfg.authority = argv[++i];
        } else if (strcmp(argv[i], "--tlp") == 0 && i + 1 < argc) {
            cfg.tlp = argv[++i];
        } else if (strcmp(argv[i], "--max-bytes") == 0 && i + 1 < argc) {
            cfg.max_bytes = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    tk_host_info_t host;
    tk_probe_host_info(&host);

    if (cfg.dry_run) {
        tk_sandbox_status_t sb;
        int out_fd = STDOUT_FILENO;
        int rc = tk_lock_sandbox(out_fd, -1, cfg.strict_sandbox, cfg.seccomp_only, &sb);
        fprintf(stderr,
                "=== toolkit-collect dry-run ===\n"
                "host=%s kernel=%s (%s %s) euid=%u\n"
                "root_dev=%u:%u var_dev=%u:%u proc_hidepid=%s\n"
                "sandbox: no_new_privs=%s seccomp=%s landlock=%s (abi=%d) ioprio_idle=%s\n"
                "impact_level=%s fallback=%s\n",
                host.hostname, host.kernel_release, host.os_id, host.os_version, (unsigned int)geteuid(),
                host.root_dev_major, host.root_dev_minor, host.var_dev_major, host.var_dev_minor,
                host.proc_hidepid,
                sb.no_new_privs ? "true" : "false",
                sb.seccomp_enforced ? "true" : "false",
                sb.landlock_enforced ? "true" : "false", sb.landlock_abi,
                sb.ioprio_idle_set ? "true" : "false",
                sb.impact_level ? sb.impact_level : "UNKNOWN",
                sb.fallback_reason ? sb.fallback_reason : "none");
        return (rc == 0) ? 0 : 1;
    }

    if (!cfg.to_stdout && !cfg.output_path) {
        fprintf(stderr, "[!] Must specify --stdout or --output <external.tar> (or --dry-run).\n");
        return 2;
    }

    int out_fd = STDOUT_FILENO;
    if (!cfg.to_stdout) {
        if (tk_check_output_device(cfg.output_path, &host, cfg.allow_same_dev) != 0) {
            return 3;
        }
        out_fd = tk_open_output_file(cfg.output_path);
        if (out_fd < 0) {
            fprintf(stderr, "[!] Failed to open output %s: %s\n", cfg.output_path, strerror(errno));
            return 3;
        }
    }

    /* Check manifest-out device BEFORE locking sandbox */
    int manifest_fd = -1;
    if (cfg.manifest_out_path) {
        if (tk_check_output_device(cfg.manifest_out_path, &host, cfg.allow_same_dev) != 0) {
            if (!cfg.to_stdout) close(out_fd);
            return 3;
        }
        manifest_fd = tk_open_output_file(cfg.manifest_out_path);
        if (manifest_fd < 0) {
            fprintf(stderr, "[!] Failed to open manifest-out %s: %s\n",
                    cfg.manifest_out_path, strerror(errno));
            if (!cfg.to_stdout) close(out_fd);
            return 3;
        }
    }

    fprintf(stderr, "[1/5] Locking kernel read-only sandbox (no_new_privs + Landlock + seccomp)...\n");
    tk_sandbox_status_t sb;
    if (tk_lock_sandbox(out_fd, manifest_fd, cfg.strict_sandbox, cfg.seccomp_only, &sb) != 0) {
        fprintf(stderr, "[!] Sandbox lock failed (%s)\n",
                sb.fallback_reason ? sb.fallback_reason : "unknown");
        if (!cfg.to_stdout) close(out_fd);
        if (manifest_fd >= 0) close(manifest_fd);
        return 4;
    }

    tk_bundle_t bundle;
    tk_bundle_init(&bundle, cfg.max_bytes);
    tk_buf_t ledger;
    tk_ledger_init(&ledger);

    tk_ledger_log(&ledger, "sandbox_init", cfg.to_stdout ? "stdout" : cfg.output_path,
                  "[\"prctl\",\"landlock_create_ruleset\",\"landlock_restrict_self\",\"seccomp\",\"ioprio_set\"]",
                  true, false, sb.impact_level, sb.fallback_reason, true);

    tk_proc_summary_t *procs = calloc(TK_MAX_PROCS, sizeof(tk_proc_summary_t));
    tk_socket_entry_t *proc_socks = calloc(TK_MAX_SOCKETS, sizeof(tk_socket_entry_t));
    if (!procs || !proc_socks) {
        fprintf(stderr, "[!] Out of memory allocating volatile buffers\n");
        free(procs);
        free(proc_socks);
        tk_bundle_free(&bundle);
        tk_buf_free(&ledger);
        return 5;
    }
    size_t procs_count = 0;
    size_t proc_socks_count = 0;

    fprintf(stderr, "[2/5] Collecting volatile state (/proc, namespaces, deleted/memfd exes, sockets)...\n");
    if (tk_collect_volatile(&cfg, &host, &sb, &bundle, &ledger,
                            procs, &procs_count, proc_socks, &proc_socks_count) != 0) {
        fprintf(stderr, "[!] Volatile collection aborted (bundle exceeded --max-bytes=%zu)\n", cfg.max_bytes);
        free(procs);
        free(proc_socks);
        tk_bundle_free(&bundle);
        tk_buf_free(&ledger);
        if (!cfg.to_stdout) syscall(SYS_close, out_fd);
        if (manifest_fd >= 0) syscall(SYS_close, manifest_fd);
        return 7;
    }

    fprintf(stderr, "[3/5] Running 5 cross-view hidden-artifact checks...\n");
    if (tk_run_crossview_checks(&cfg, &host, procs, procs_count,
                                proc_socks, proc_socks_count, &bundle, &ledger) != 0) {
        fprintf(stderr, "[!] Cross-view collection aborted (bundle exceeded --max-bytes=%zu)\n", cfg.max_bytes);
        free(procs);
        free(proc_socks);
        tk_bundle_free(&bundle);
        tk_buf_free(&ledger);
        if (!cfg.to_stdout) syscall(SYS_close, out_fd);
        if (manifest_fd >= 0) syscall(SYS_close, manifest_fd);
        return 7;
    }

    free(procs);
    free(proc_socks);

    if (cfg.profile != PROFILE_QUICK && tk_collect_files(&bundle, sb.impact_level) != 0) {
        fprintf(stderr, "[!] File collection incomplete (raise --max-bytes)\n");
    }

    fprintf(stderr, "[4/5] Finalizing Forensic Impact Ledger (%zu artifacts)...\n", bundle.count + 1);
    if (tk_bundle_add_buf(&bundle, "ledger/impact_ledger.jsonl", "ledger", &ledger,
                          "CONSISTENT", sb.impact_level) != 0) {
        fprintf(stderr, "[!] Ledger append aborted (bundle exceeded --max-bytes=%zu)\n", cfg.max_bytes);
        tk_bundle_free(&bundle);
        tk_buf_free(&ledger);
        if (!cfg.to_stdout) syscall(SYS_close, out_fd);
        if (manifest_fd >= 0) syscall(SYS_close, manifest_fd);
        return 7;
    }
    tk_buf_free(&ledger);

    tk_bundle_sort(&bundle);

    tk_buf_t manifest_buf;
    tk_build_manifest_json(&cfg, &host, &sb, &bundle, &manifest_buf);

    if (manifest_fd >= 0) {
        size_t sent = 0;
        while (sent < manifest_buf.len) {
            ssize_t w = (ssize_t)syscall(SYS_write, manifest_fd,
                                         manifest_buf.data + sent, manifest_buf.len - sent);
            if (w <= 0) break;
            sent += (size_t)w;
        }
        syscall(SYS_close, manifest_fd);
    }
    (void)write_sidecar_file;

    if (cfg.embed_manifest) {
        tk_bundle_add_buf(&bundle, "manifest.json", "manifest", &manifest_buf,
                          "CONSISTENT", sb.impact_level);
    }

    fprintf(stderr, "[5/5] Streaming deterministic .tar (%zu files, %zu bytes)...\n",
            bundle.count, bundle.total_bytes);
    if (tk_write_deterministic_tar(out_fd, &bundle) != 0) {
        fprintf(stderr, "[!] Failed writing .tar stream: %s\n", strerror(errno));
        tk_buf_free(&manifest_buf);
        tk_bundle_free(&bundle);
        if (!cfg.to_stdout) syscall(SYS_close, out_fd);
        return 6;
    }

    char manifest_sha[65];
    tk_sha256((const uint8_t *)manifest_buf.data, manifest_buf.len, manifest_sha);
    fprintf(stderr, "[+] Complete: artifacts=%zu total_bytes=%zu manifest_sha256=%s\n",
            bundle.count, bundle.total_bytes, manifest_sha);

    tk_buf_free(&manifest_buf);
    tk_bundle_free(&bundle);
    if (!cfg.to_stdout) {
        syscall(SYS_close, out_fd);
    }
    return 0;
}
