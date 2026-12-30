/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 Panoptes Contributors
 *
 * Minimal userspace CO-RE eBPF loader and ring-buffer reader for Panoptes.
 * Dynamically links against libbpf (BSD-2-Clause / LGPL-2.1) on Linux >= 5.8,
 * attaches the read-only Panoptes tracepoints, and emits pure-ASCII NDJSON
 * lines to stdout for consumption by sensor/ebpf/agent.ts.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "panoptes_edr.h"

static volatile sig_atomic_t g_stop = 0;

static const long long STATS_EMIT_INTERVAL_NS = 5000000000LL; /* 5 seconds */

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static long long monotonic_time_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return ((long long)ts.tv_sec * 1000000000LL) + (long long)ts.tv_nsec;
}

static int read_percpu_stat_sum(
    int stats_fd,
    __u32 key,
    int num_cpus,
    __u64 *cpu_vals,
    __u64 *out_sum
) {
    if (stats_fd < 0 || num_cpus <= 0 || !cpu_vals || !out_sum) {
        return -1;
    }
    memset(cpu_vals, 0, (size_t)num_cpus * sizeof(*cpu_vals));
    if (bpf_map_lookup_elem(stats_fd, &key, cpu_vals) != 0) {
        return -1;
    }
    __u64 sum = 0;
    for (int i = 0; i < num_cpus; i++) {
        sum += cpu_vals[i];
    }
    *out_sum = sum;
    return 0;
}

static void emit_loader_stats(
    int stats_fd,
    int num_cpus,
    __u64 *cpu_vals,
    __u64 *last_emitted_dropped,
    long long *last_emit_ns,
    int force
) {
    if (stats_fd < 0 || num_cpus <= 0 || !cpu_vals) {
        return;
    }
    __u64 ringbuf_dropped = 0;
    if (read_percpu_stat_sum(
            stats_fd,
            PANOPTES_STAT_RINGBUF_DROPPED,
            num_cpus,
            cpu_vals,
            &ringbuf_dropped
        ) != 0) {
        return;
    }

    long long now_ns = monotonic_time_ns();
    int dropped_changed = (*last_emitted_dropped != ringbuf_dropped);
    int interval_elapsed = (*last_emit_ns == 0) || (now_ns - *last_emit_ns >= STATS_EMIT_INTERVAL_NS);
    if (!force && !dropped_changed && !interval_elapsed) {
        return;
    }

    __u64 events_emitted = 0;
    __u64 filtered_out = 0;
    (void)read_percpu_stat_sum(
        stats_fd, PANOPTES_STAT_EVENTS_EMITTED, num_cpus, cpu_vals, &events_emitted
    );
    (void)read_percpu_stat_sum(
        stats_fd, PANOPTES_STAT_FILTERED_OUT, num_cpus, cpu_vals, &filtered_out
    );

    fprintf(
        stdout,
        "{\"panoptes_loader_stats\":true,\"ringbuf_dropped\":%llu,\"events_emitted\":%llu,"
        "\"filtered_out\":%llu}\n",
        (unsigned long long)ringbuf_dropped,
        (unsigned long long)events_emitted,
        (unsigned long long)filtered_out
    );
    fflush(stdout);
    *last_emitted_dropped = ringbuf_dropped;
    *last_emit_ns = now_ns;
}

static const char *event_kind_name(__u32 kind) {
    switch (kind) {
        case PANOPTES_EVT_PROCESS_EXEC:     return "process_exec";
        case PANOPTES_EVT_FILE_ACCESS:      return "file_access";
        case PANOPTES_EVT_NETWORK_CONNECT:  return "network_connect";
        case PANOPTES_EVT_PTRACE:           return "ptrace";
        case PANOPTES_EVT_NAMESPACE_ESCAPE: return "namespace_escape";
        case PANOPTES_EVT_MOUNT_OP:         return "mount_op";
        case PANOPTES_EVT_MEMFD_EXEC:       return "memfd_exec";
        case PANOPTES_EVT_KERNEL_MODULE:    return "kernel_module";
        case PANOPTES_EVT_BPF_LOAD:         return "bpf_load";
        case PANOPTES_EVT_IO_URING_SETUP:   return "io_uring_setup";
        case PANOPTES_EVT_USERFAULTFD:      return "userfaultfd";
        default:                            return "unknown";
    }
}

static const char *event_syscall_name(__u32 kind) {
    switch (kind) {
        case PANOPTES_EVT_PROCESS_EXEC:     return "execve";
        case PANOPTES_EVT_FILE_ACCESS:      return "openat";
        case PANOPTES_EVT_NETWORK_CONNECT:  return "connect";
        case PANOPTES_EVT_PTRACE:           return "ptrace";
        case PANOPTES_EVT_NAMESPACE_ESCAPE: return "setns";
        case PANOPTES_EVT_MOUNT_OP:         return "mount";
        case PANOPTES_EVT_MEMFD_EXEC:       return "memfd_create";
        case PANOPTES_EVT_KERNEL_MODULE:    return "init_module";
        case PANOPTES_EVT_BPF_LOAD:         return "bpf";
        case PANOPTES_EVT_IO_URING_SETUP:   return "io_uring_setup";
        case PANOPTES_EVT_USERFAULTFD:      return "userfaultfd";
        default:                            return "unknown";
    }
}

/* Emit a JSON-escaped ASCII string with control characters sanitized. */
static void print_json_string(FILE *out, const char *s, size_t max_len) {
    fputc('"', out);
    for (size_t i = 0; i < max_len && s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            fputc('\\', out);
            fputc((int)c, out);
        } else if (c >= 0x20 && c <= 0x7E) {
            fputc((int)c, out);
        } else {
            fprintf(out, "\\u%04x", (unsigned int)c);
        }
    }
    fputc('"', out);
}

static int handle_ringbuf_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    if (data_sz < sizeof(struct panoptes_edr_event)) {
        return 0;
    }

    const struct panoptes_edr_event *ev = (const struct panoptes_edr_event *)data;
    struct timespec ts;
    /* 24 characters in practice. GCC sizes the format for any int and long: up to 88 bytes. */
    char iso_ts[96];
    iso_ts[0] = '\0';
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        struct tm utc_tm;
        if (gmtime_r(&ts.tv_sec, &utc_tm) != NULL) {
            snprintf(
                iso_ts,
                sizeof(iso_ts),
                "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
                utc_tm.tm_year + 1900,
                utc_tm.tm_mon + 1,
                utc_tm.tm_mday,
                utc_tm.tm_hour,
                utc_tm.tm_min,
                utc_tm.tm_sec,
                ts.tv_nsec / 1000000L
            );
        }
    }

    char ip_buf[INET6_ADDRSTRLEN];
    ip_buf[0] = '\0';
    if (ev->addr_family == PANOPTES_AF_INET) {
        inet_ntop(AF_INET, ev->dest_addr, ip_buf, sizeof(ip_buf));
    } else if (ev->addr_family == PANOPTES_AF_INET6) {
        inet_ntop(AF_INET6, ev->dest_addr, ip_buf, sizeof(ip_buf));
    }

    fputs("{\"schema_version\":", stdout);
    fprintf(stdout, "%u", ev->schema_version);
    fputs(",\"event_kind\":\"", stdout);
    fputs(event_kind_name(ev->event_kind), stdout);
    fputs("\",\"syscall\":\"", stdout);
    fputs(event_syscall_name(ev->event_kind), stdout);
    fputs("\",\"observed_at\":\"", stdout);
    fputs(iso_ts, stdout);
    fprintf(
        stdout,
        "\",\"timestamp_ns\":%llu,\"pid\":%u,\"tid\":%u,\"ppid\":%u,\"uid\":%u,\"gid\":%u,"
        "\"target_pid\":%u,\"cgroup_id\":\"%llu\",\"mnt_ns_id\":%u,\"pid_ns_id\":%u,"
        "\"net_ns_id\":%u,\"flags\":%u,\"watch_mask\":%u,\"comm\":",
        (unsigned long long)ev->timestamp_ns,
        ev->pid,
        ev->tid,
        ev->ppid,
        ev->uid,
        ev->gid,
        ev->target_pid,
        (unsigned long long)ev->cgroup_id,
        ev->mnt_ns_id,
        ev->pid_ns_id,
        ev->net_ns_id,
        ev->flags,
        ev->watch_mask
    );
    print_json_string(stdout, ev->comm, PANOPTES_COMM_LEN);

    if (ev->path[0] != '\0') {
        fputs(",\"path\":", stdout);
        print_json_string(stdout, ev->path, PANOPTES_PATH_LEN);
    }
    if (ev->aux[0] != '\0') {
        fputs(",\"aux\":", stdout);
        print_json_string(stdout, ev->aux, PANOPTES_AUX_LEN);
    }
    if (ip_buf[0] != '\0') {
        fputs(",\"dest_ip\":\"", stdout);
        fputs(ip_buf, stdout);
        fprintf(stdout, "\",\"dest_port\":%u", (unsigned int)ev->dest_port);
    }
    if (ev->event_kind == PANOPTES_EVT_BPF_LOAD) {
        fprintf(stdout, ",\"bpf_cmd\":%u", ev->flags);
    } else if (ev->event_kind == PANOPTES_EVT_IO_URING_SETUP) {
        fprintf(stdout, ",\"entries\":%u", ev->flags);
    }
    fputs("}\n", stdout);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    const char *obj_path = "/opt/panoptes-edr/bpf/panoptes_edr.bpf.o";
    if (argc >= 2 && argv[1][0] != '\0') {
        obj_path = argv[1];
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "panoptes-ebpf-loader: failed to open BPF object %s: %s\n",
                obj_path, strerror(errno));
        return 1;
    }

    int err = bpf_object__load(obj);
    if (err != 0) {
        fprintf(stderr, "panoptes-ebpf-loader: failed to load BPF object (err=%d)\n", err);
        bpf_object__close(obj);
        return 1;
    }

    /* Configure runtime ignore_pid to exclude this loader process itself. */
    struct bpf_map *cfg_map = bpf_object__find_map_by_name(obj, "panoptes_config");
    if (cfg_map) {
        __u32 key = 0;
        struct panoptes_sensor_config cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.ignore_pid = (__u32)getpid();
        const char *env_all = getenv("PANOPTES_EDR_EMIT_ALL_OPENAT");
        if (env_all && strcmp(env_all, "true") == 0) {
            cfg.emit_all_openat = 1U;
        }
        const char *env_skip_lo = getenv("PANOPTES_EDR_SKIP_LOOPBACK_CONNECT");
        if (env_skip_lo && strcmp(env_skip_lo, "true") == 0) {
            cfg.skip_loopback_connect = 1U;
        }
        bpf_map_update_elem(bpf_map__fd(cfg_map), &key, &cfg, BPF_ANY);
    }

    struct bpf_link *links[32];
    size_t link_count = 0;
    struct bpf_program *prog = NULL;
    bpf_object__for_each_program(prog, obj) {
        if (link_count >= (sizeof(links) / sizeof(links[0]))) {
            break;
        }
        struct bpf_link *link = bpf_program__attach(prog);
        if (!link) {
            fprintf(stderr, "panoptes-ebpf-loader: warning: failed to attach %s\n",
                    bpf_program__name(prog));
            continue;
        }
        links[link_count++] = link;
    }

    if (link_count == 0) {
        fprintf(stderr, "panoptes-ebpf-loader: no tracepoint programs attached\n");
        bpf_object__close(obj);
        return 1;
    }

    struct bpf_map *rb_map = bpf_object__find_map_by_name(obj, "panoptes_events");
    if (!rb_map) {
        fprintf(stderr, "panoptes-ebpf-loader: missing panoptes_events ringbuf map\n");
        for (size_t i = 0; i < link_count; i++) {
            bpf_link__destroy(links[i]);
        }
        bpf_object__close(obj);
        return 1;
    }

    struct bpf_map *stats_map = bpf_object__find_map_by_name(obj, "panoptes_stats");
    int stats_fd = stats_map ? bpf_map__fd(stats_map) : -1;
    int num_cpus = libbpf_num_possible_cpus();
    __u64 *cpu_vals = NULL;
    if (stats_fd >= 0 && num_cpus > 0) {
        cpu_vals = (__u64 *)calloc((size_t)num_cpus, sizeof(*cpu_vals));
        if (!cpu_vals) {
            fprintf(stderr, "panoptes-ebpf-loader: warning: failed to allocate per-CPU stats buffer\n");
        }
    }

    struct ring_buffer *rb = ring_buffer__new(
        bpf_map__fd(rb_map), handle_ringbuf_event, NULL, NULL
    );
    if (!rb) {
        fprintf(stderr, "panoptes-ebpf-loader: failed to create ring buffer consumer\n");
        free(cpu_vals);
        for (size_t i = 0; i < link_count; i++) {
            bpf_link__destroy(links[i]);
        }
        bpf_object__close(obj);
        return 1;
    }

    __u64 last_emitted_dropped = 0;
    long long last_emit_ns = 0;
    while (!g_stop) {
        int rc = ring_buffer__poll(rb, 250);
        if (rc < 0 && rc != -EINTR) {
            fprintf(stderr, "panoptes-ebpf-loader: ring_buffer__poll error %d\n", rc);
            break;
        }
        emit_loader_stats(stats_fd, num_cpus, cpu_vals, &last_emitted_dropped, &last_emit_ns, 0);
    }

    /* Emit final drop/event stats before teardown so last-second drops are recorded. */
    emit_loader_stats(stats_fd, num_cpus, cpu_vals, &last_emitted_dropped, &last_emit_ns, 1);

    free(cpu_vals);
    ring_buffer__free(rb);
    for (size_t i = 0; i < link_count; i++) {
        bpf_link__destroy(links[i]);
    }
    bpf_object__close(obj);
    return 0;
}
