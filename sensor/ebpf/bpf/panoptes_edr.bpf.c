/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 Panoptes Contributors
 *
 * Panoptes Linux eBPF CO-RE Kernel EDR Sensor.
 *
 * Strictly defensive, read-only kernel observability:
 *   - Attaches tracepoints only (zero kprobes that mutate state, zero LSM
 *     blocking, zero bpf_probe_write_user, zero bpf_send_signal, zero
 *     bpf_override_return).
 *   - Streams bounded events via BPF_MAP_TYPE_RINGBUF (Linux >= 5.8).
 *   - Uses CO-RE BTF relocations for cross-kernel portability.
 *
 * License note:
 *   This source file is 100% MIT-licensed with zero third-party GPL
 *   dependencies. The ELF "license" section uses "Dual MIT/GPL" (the standard
 *   convention used by MIT-licensed eBPF projects such as Cilium/Tetragon) so
 *   the Linux kernel BPF verifier permits tracepoint read helpers such as
 *   bpf_probe_read_user_str and bpf_probe_read_kernel_str.
 */

#ifdef PANOPTES_USE_VMLINUX_H
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#else
#include "panoptes_edr.h"

/* Minimal standalone BTF/CO-RE kernel type declarations for portable builds. */
#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

enum {
    BPF_MAP_TYPE_ARRAY = 2,
    BPF_MAP_TYPE_PERCPU_ARRAY = 6,
    BPF_MAP_TYPE_RINGBUF = 27
};

struct ns_common {
    unsigned int inum;
} __attribute__((preserve_access_index));

struct mnt_namespace {
    struct ns_common ns;
} __attribute__((preserve_access_index));

struct pid_namespace {
    struct ns_common ns;
} __attribute__((preserve_access_index));

struct net {
    struct ns_common ns;
} __attribute__((preserve_access_index));

struct nsproxy {
    struct mnt_namespace *mnt_ns;
    struct pid_namespace *pid_ns_for_children;
    struct net *net_ns;
} __attribute__((preserve_access_index));

struct task_struct {
    int tgid;
    struct task_struct *real_parent;
    struct nsproxy *nsproxy;
} __attribute__((preserve_access_index));

struct trace_entry {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
} __attribute__((preserve_access_index));

struct trace_event_raw_sched_process_exec {
    struct trace_entry ent;
    __u32 __data_loc_filename;
    int pid;
    int old_pid;
} __attribute__((preserve_access_index));

struct trace_event_raw_sys_enter {
    struct trace_entry ent;
    long id;
    unsigned long args[6];
} __attribute__((preserve_access_index));

struct in_addr {
    __u32 s_addr;
};

struct sockaddr_in {
    __u16 sin_family;
    __be16 sin_port;
    struct in_addr sin_addr;
    __u8 sin_zero[8];
};

struct in6_addr {
    __u8 s6_addr[16];
};

struct sockaddr_in6 {
    __u16 sin6_family;
    __be16 sin6_port;
    __u32 sin6_flowinfo;
    struct in6_addr sin6_addr;
    __u32 sin6_scope_id;
};

/* Linux BPF helper prototypes (uapi/linux/bpf.h helper IDs, Linux >= 5.8). */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_user_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)114;
static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)115;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
static __always_inline __u16 panoptes_ntohs(__be16 v) {
    return (__u16)(((v & 0x00FFU) << 8) | ((v & 0xFF00U) >> 8));
}
#else
static __always_inline __u16 panoptes_ntohs(__be16 v) {
    return (__u16)v;
}
#endif

#define PANOPTES_CORE_READ(dst, src, field) \
    bpf_probe_read_kernel((dst), sizeof(*(dst)), __builtin_preserve_access_index(&((src)->field)))
#endif /* PANOPTES_USE_VMLINUX_H */

#ifdef PANOPTES_USE_VMLINUX_H
#include "panoptes_edr.h"
static __always_inline __u16 panoptes_ntohs(__be16 v) {
    return bpf_ntohs(v);
}
#define PANOPTES_CORE_READ(dst, src, field) BPF_CORE_READ_INTO((dst), (src), field)
#endif

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* Scratch buffer stored in per-CPU map to keep BPF stack frames minimal (<128 B). */
struct panoptes_path_buf {
    char path[PANOPTES_PATH_LEN];
};

/* Primary kernel -> userspace event ring buffer (Linux >= 5.8). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, PANOPTES_RINGBUF_BYTES);
} panoptes_events SEC(".maps");

/* Per-CPU event and backpressure counters. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, PANOPTES_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} panoptes_stats SEC(".maps");

/* Runtime read-only configuration switches (key 0). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct panoptes_sensor_config);
} panoptes_config SEC(".maps");

/* Per-CPU path scratch buffer used to pre-filter openat before ringbuf reserve. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct panoptes_path_buf);
} panoptes_path_scratch SEC(".maps");

static __always_inline void stat_inc(__u32 key) {
    __u64 *val = bpf_map_lookup_elem(&panoptes_stats, &key);
    if (val) {
        *val += 1;
    }
}

static __always_inline const struct panoptes_sensor_config *get_config(void) {
    __u32 key = 0;
    return (const struct panoptes_sensor_config *)bpf_map_lookup_elem(&panoptes_config, &key);
}

static __always_inline int is_ignored_pid(__u32 pid) {
    const struct panoptes_sensor_config *cfg = get_config();
    if (cfg && cfg->ignore_pid != 0 && cfg->ignore_pid == pid) {
        return 1;
    }
    return 0;
}

/* Populate common process, credential, cgroup, and CO-RE namespace metadata. */
static __always_inline void fill_common_fields(struct panoptes_edr_event *ev, __u32 kind) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = (struct task_struct *)0;
    struct nsproxy *nsp = (struct nsproxy *)0;
    struct mnt_namespace *mnt_ns = (struct mnt_namespace *)0;
    struct pid_namespace *pid_ns = (struct pid_namespace *)0;
    struct net *net_ns = (struct net *)0;
    int ppid = 0;
    unsigned int inum = 0;

    ev->schema_version = PANOPTES_EDR_SCHEMA_VERSION;
    ev->event_kind = kind;
    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->tid = (__u32)(pid_tgid & 0xFFFFFFFFU);
    ev->uid = (__u32)(uid_gid & 0xFFFFFFFFU);
    ev->gid = (__u32)(uid_gid >> 32);
    ev->cgroup_id = bpf_get_current_cgroup_id();

    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    if (task) {
        if (PANOPTES_CORE_READ(&parent, task, real_parent) == 0 && parent) {
            if (PANOPTES_CORE_READ(&ppid, parent, tgid) == 0 && ppid > 0) {
                ev->ppid = (__u32)ppid;
            }
        }
        if (PANOPTES_CORE_READ(&nsp, task, nsproxy) == 0 && nsp) {
            if (PANOPTES_CORE_READ(&mnt_ns, nsp, mnt_ns) == 0 && mnt_ns) {
                if (PANOPTES_CORE_READ(&inum, mnt_ns, ns.inum) == 0) {
                    ev->mnt_ns_id = inum;
                }
            }
            if (PANOPTES_CORE_READ(&pid_ns, nsp, pid_ns_for_children) == 0 && pid_ns) {
                if (PANOPTES_CORE_READ(&inum, pid_ns, ns.inum) == 0) {
                    ev->pid_ns_id = inum;
                }
            }
            if (PANOPTES_CORE_READ(&net_ns, nsp, net_ns) == 0 && net_ns) {
                if (PANOPTES_CORE_READ(&inum, net_ns, ns.inum) == 0) {
                    ev->net_ns_id = inum;
                }
            }
        }
    }
}

static __always_inline struct panoptes_edr_event *reserve_event(__u32 kind) {
    struct panoptes_edr_event *ev = (struct panoptes_edr_event *)bpf_ringbuf_reserve(
        &panoptes_events, sizeof(*ev), 0
    );
    if (!ev) {
        stat_inc(PANOPTES_STAT_RINGBUF_DROPPED);
        return (struct panoptes_edr_event *)0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_fields(ev, kind);
    return ev;
}

/* Verifier-safe fixed-length prefix comparator (no variable unbounded loops). */
static __always_inline int has_prefix(const char *s, const char *prefix, __u32 len) {
    #pragma unroll
    for (__u32 i = 0; i < 36; i++) {
        if (i >= len) {
            return 1;
        }
        if (s[i] != prefix[i]) {
            return 0;
        }
    }
    return 1;
}

/* Verifier-safe bounded scan for "/.ssh/" or ".ssh/" substring within first 160 bytes. */
static __always_inline int contains_ssh_dir(const char *p) {
    for (__u32 i = 0; i < 160; i++) {
        char c = p[i];
        if (c == '\0') {
            return 0;
        }
        if (c == '.' && p[i + 1] == 's' && p[i + 2] == 's' && p[i + 3] == 'h' && p[i + 4] == '/') {
            return 1;
        }
    }
    return 0;
}

/* Verifier-safe bounded scan for "/proc/<pid>/mem" or "/proc/<pid>/environ". */
static __always_inline int is_proc_sensitive_path(const char *p) {
    if (!has_prefix(p, "/proc/", 6)) {
        return 0;
    }
    for (__u32 i = 6; i < 32; i++) {
        char c = p[i];
        if (c == '\0') {
            return 0;
        }
        if (c == '/') {
            if (p[i + 1] == 'm' && p[i + 2] == 'e' && p[i + 3] == 'm' && p[i + 4] == '\0') {
                return 1;
            }
            if (p[i + 1] == 'e' && p[i + 2] == 'n' && p[i + 3] == 'v' && p[i + 4] == 'i' &&
                p[i + 5] == 'r' && p[i + 6] == 'o' && p[i + 7] == 'n' && p[i + 8] == '\0') {
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

/* Verifier-safe bounded scan for "/../" or trailing "/.." traversal segments. */
static __always_inline int contains_dotdot(const char *p) {
    for (__u32 i = 0; i < 160; i++) {
        char c = p[i];
        if (c == '\0') {
            return 0;
        }
        if (c == '/' && p[i + 1] == '.' && p[i + 2] == '.' &&
            (p[i + 3] == '/' || p[i + 3] == '\0')) {
            return 1;
        }
    }
    return 0;
}

/* Classify sensitive openat paths in-kernel to suppress noisy library/cache opens.
 * Relative paths (path[0] != '/') and paths containing ".." traversal segments
 * cannot be canonicalized safely inside a tracepoint without dirfd/cwd lookup,
 * so they are tagged with PANOPTES_WATCH_RELATIVE_PATH and retained for userspace
 * path resolution instead of being discarded as non-sensitive. */
static __always_inline __u32 classify_sensitive_path(const char *p) {
    __u32 mask = PANOPTES_WATCH_NONE;

    if (p[0] != '\0' && p[0] != '/') {
        mask |= PANOPTES_WATCH_RELATIVE_PATH;
    }
    if (contains_ssh_dir(p)) {
        mask |= PANOPTES_WATCH_SSH;
    }
    if (p[0] != '/') {
        return mask;
    }
    if (contains_dotdot(p)) {
        mask |= PANOPTES_WATCH_RELATIVE_PATH;
    }

    if (has_prefix(p, "/etc/shadow", 11) || has_prefix(p, "/etc/gshadow", 12)) {
        mask |= PANOPTES_WATCH_SHADOW;
    }
    if (has_prefix(p, "/etc/sudoers", 12)) {
        mask |= PANOPTES_WATCH_SUDOERS;
    }
    if (has_prefix(p, "/var/run/secrets/kubernetes.io/", 31) ||
        has_prefix(p, "/run/secrets/kubernetes.io/", 27)) {
        mask |= PANOPTES_WATCH_K8S_SA;
    }
    if (has_prefix(p, "/var/run/docker.sock", 20) || has_prefix(p, "/run/docker.sock", 16)) {
        mask |= PANOPTES_WATCH_DOCKER_SOCK;
    }
    if (has_prefix(p, "/run/containerd/containerd.sock", 31) ||
        has_prefix(p, "/var/run/containerd/containerd.sock", 35)) {
        mask |= PANOPTES_WATCH_CONTAINERD_SOCK;
    }
    if (has_prefix(p, "/etc/cron", 9) || has_prefix(p, "/etc/systemd/system/", 20)) {
        mask |= PANOPTES_WATCH_PERSISTENCE;
    }
    if (has_prefix(p, "/etc/ld.so.preload", 18)) {
        mask |= PANOPTES_WATCH_LD_PRELOAD;
    }
    if (is_proc_sensitive_path(p)) {
        mask |= PANOPTES_WATCH_PROC_MEM;
    }

    return mask;
}

/* 1. Process execution lineage telemetry. */
SEC("tracepoint/sched/sched_process_exec")
int handle_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_PROCESS_EXEC);
    if (!ev) {
        return 0;
    }

    __u32 loc = 0;
    if (PANOPTES_CORE_READ(&loc, ctx, __data_loc_filename) == 0) {
        __u32 fname_off = loc & 0xFFFFU;
        if (fname_off < 4096U) {
            bpf_probe_read_kernel_str(ev->path, sizeof(ev->path), (const char *)ctx + fname_off);
        }
    }

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 2. Sensitive file access watch via sys_enter_openat. */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    __u32 scratch_key = 0;
    struct panoptes_path_buf *scratch = (struct panoptes_path_buf *)bpf_map_lookup_elem(
        &panoptes_path_scratch, &scratch_key
    );
    if (!scratch) {
        return 0;
    }

    const char *filename_ptr = (const char *)ctx->args[1];
    if (!filename_ptr) {
        return 0;
    }

    __builtin_memset(scratch->path, 0, sizeof(scratch->path));
    long n = bpf_probe_read_user_str(scratch->path, sizeof(scratch->path), filename_ptr);
    if (n <= 1) {
        return 0;
    }

    __u32 watch_mask = classify_sensitive_path(scratch->path);
    const struct panoptes_sensor_config *cfg = get_config();
    __u32 emit_all = cfg ? cfg->emit_all_openat : 0U;
    if (watch_mask == PANOPTES_WATCH_NONE && emit_all == 0U) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_FILE_ACCESS);
    if (!ev) {
        return 0;
    }

    ev->flags = (__u32)ctx->args[2];
    ev->watch_mask = watch_mask;
    __builtin_memcpy(ev->path, scratch->path, sizeof(ev->path));

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 3. Outbound IPv4/IPv6 network connect monitoring (IMDS, container egress). */
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    const void *uservaddr = (const void *)ctx->args[1];
    __u32 addrlen = (__u32)ctx->args[2];
    if (!uservaddr || addrlen < sizeof(__u16)) {
        return 0;
    }

    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), uservaddr) != 0) {
        return 0;
    }

    const struct panoptes_sensor_config *cfg = get_config();
    __u32 skip_loopback = cfg ? cfg->skip_loopback_connect : 0U;

    if (family == PANOPTES_AF_INET) {
        if (addrlen < sizeof(struct sockaddr_in)) {
            return 0;
        }
        struct sockaddr_in sin;
        __builtin_memset(&sin, 0, sizeof(sin));
        if (bpf_probe_read_user(&sin, sizeof(sin), uservaddr) != 0) {
            return 0;
        }
        __u8 addr4[4];
        __builtin_memcpy(addr4, &sin.sin_addr.s_addr, 4);
        if (skip_loopback && addr4[0] == 127U) {
            stat_inc(PANOPTES_STAT_FILTERED_OUT);
            return 0;
        }

        struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_NETWORK_CONNECT);
        if (!ev) {
            return 0;
        }
        ev->addr_family = PANOPTES_AF_INET;
        ev->dest_port = panoptes_ntohs(sin.sin_port);
        __builtin_memcpy(ev->dest_addr, addr4, 4);
        /* Flag cloud metadata endpoints 169.254.169.254 and 100.100.100.200. */
        if ((addr4[0] == 169U && addr4[1] == 254U && addr4[2] == 169U && addr4[3] == 254U) ||
            (addr4[0] == 100U && addr4[1] == 100U && addr4[2] == 100U && addr4[3] == 200U)) {
            ev->watch_mask |= PANOPTES_WATCH_IMDS;
        }
        bpf_ringbuf_submit(ev, 0);
        stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
        return 0;
    }

    if (family == PANOPTES_AF_INET6) {
        if (addrlen < sizeof(struct sockaddr_in6)) {
            return 0;
        }
        struct sockaddr_in6 sin6;
        __builtin_memset(&sin6, 0, sizeof(sin6));
        if (bpf_probe_read_user(&sin6, sizeof(sin6), uservaddr) != 0) {
            return 0;
        }
        if (skip_loopback) {
            int is_v6_loopback = 1;
            #pragma unroll
            for (int i = 0; i < 15; i++) {
                if (sin6.sin6_addr.s6_addr[i] != 0U) {
                    is_v6_loopback = 0;
                }
            }
            if (is_v6_loopback && sin6.sin6_addr.s6_addr[15] == 1U) {
                stat_inc(PANOPTES_STAT_FILTERED_OUT);
                return 0;
            }
        }

        struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_NETWORK_CONNECT);
        if (!ev) {
            return 0;
        }
        ev->addr_family = PANOPTES_AF_INET6;
        ev->dest_port = panoptes_ntohs(sin6.sin6_port);
        __builtin_memcpy(ev->dest_addr, sin6.sin6_addr.s6_addr, PANOPTES_ADDR_LEN);
        /* Flag IPv6 AWS IMDS fd00:ec2::254 (fd 00 0e c2 ... 02 54). */
        if (sin6.sin6_addr.s6_addr[0] == 0xFDU && sin6.sin6_addr.s6_addr[1] == 0x00U &&
            sin6.sin6_addr.s6_addr[2] == 0x0EU && sin6.sin6_addr.s6_addr[3] == 0xC2U &&
            sin6.sin6_addr.s6_addr[14] == 0x02U && sin6.sin6_addr.s6_addr[15] == 0x54U) {
            ev->watch_mask |= PANOPTES_WATCH_IMDS;
        }
        bpf_ringbuf_submit(ev, 0);
        stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
        return 0;
    }

    stat_inc(PANOPTES_STAT_FILTERED_OUT);
    return 0;
}

/* 4. Process memory inspection / injection telemetry via sys_enter_ptrace. */
SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_sys_enter_ptrace(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_PTRACE);
    if (!ev) {
        return 0;
    }

    ev->flags = (__u32)ctx->args[0];      /* ptrace request */
    ev->target_pid = (__u32)ctx->args[1]; /* target pid */

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 5. Container namespace escape telemetry via sys_enter_setns. */
SEC("tracepoint/syscalls/sys_enter_setns")
int handle_sys_enter_setns(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_NAMESPACE_ESCAPE);
    if (!ev) {
        return 0;
    }

    ev->target_pid = (__u32)ctx->args[0]; /* ns fd */
    ev->flags = (__u32)ctx->args[1];      /* nstype */

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 6. Container mount escape telemetry via sys_enter_mount. */
SEC("tracepoint/syscalls/sys_enter_mount")
int handle_sys_enter_mount(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_MOUNT_OP);
    if (!ev) {
        return 0;
    }

    const char *target_ptr = (const char *)ctx->args[1];
    const char *fstype_ptr = (const char *)ctx->args[2];
    ev->flags = (__u32)ctx->args[3];

    if (target_ptr) {
        bpf_probe_read_user_str(ev->path, sizeof(ev->path), target_ptr);
    }
    if (fstype_ptr) {
        bpf_probe_read_user_str(ev->aux, sizeof(ev->aux), fstype_ptr);
    }

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 7. Fileless memory execution telemetry via sys_enter_memfd_create. */
SEC("tracepoint/syscalls/sys_enter_memfd_create")
int handle_sys_enter_memfd_create(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_MEMFD_EXEC);
    if (!ev) {
        return 0;
    }

    const char *name_ptr = (const char *)ctx->args[0];
    ev->flags = (__u32)ctx->args[1];
    if (name_ptr) {
        bpf_probe_read_user_str(ev->path, sizeof(ev->path), name_ptr);
    }

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 8a. Kernel module loading telemetry via sys_enter_init_module. */
SEC("tracepoint/syscalls/sys_enter_init_module")
int handle_sys_enter_init_module(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_KERNEL_MODULE);
    if (!ev) {
        return 0;
    }

    ev->flags = (__u32)ctx->args[1]; /* module image length */
    const char *uargs_ptr = (const char *)ctx->args[2];
    if (uargs_ptr) {
        bpf_probe_read_user_str(ev->aux, sizeof(ev->aux), uargs_ptr);
    }

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 8b. Kernel module loading telemetry via sys_enter_finit_module (modern modprobe). */
SEC("tracepoint/syscalls/sys_enter_finit_module")
int handle_sys_enter_finit_module(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_KERNEL_MODULE);
    if (!ev) {
        return 0;
    }

    ev->target_pid = (__u32)ctx->args[0]; /* module fd */
    const char *uargs_ptr = (const char *)ctx->args[1];
    ev->flags = (__u32)ctx->args[2];      /* finit_module flags */
    if (uargs_ptr) {
        bpf_probe_read_user_str(ev->aux, sizeof(ev->aux), uargs_ptr);
    }

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 9. Unauthorized eBPF program load/attach telemetry via sys_enter_bpf (read-only). */
SEC("tracepoint/syscalls/sys_enter_bpf")
int handle_sys_enter_bpf(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    __u32 cmd = (__u32)ctx->args[0];
    /* Pre-filter high-frequency map lookups/updates; emit program load & attach ops. */
    if (cmd != PANOPTES_BPF_PROG_LOAD &&
        cmd != PANOPTES_BPF_PROG_ATTACH &&
        cmd != PANOPTES_BPF_RAW_TRACEPOINT_OPEN &&
        cmd != PANOPTES_BPF_LINK_CREATE) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_BPF_LOAD);
    if (!ev) {
        return 0;
    }

    ev->flags = cmd; /* bpf() syscall cmd (e.g. BPF_PROG_LOAD = 5) */
    if (cmd == PANOPTES_BPF_PROG_LOAD) {
        ev->watch_mask |= PANOPTES_WATCH_BPF_PROG_LOAD;
        const void *attr_ptr = (const void *)ctx->args[1];
        __u32 attr_size = (__u32)ctx->args[2];
        if (attr_ptr && attr_size >= sizeof(__u32)) {
            /* First __u32 of union bpf_attr for BPF_PROG_LOAD is prog_type. */
            __u32 prog_type = 0;
            if (bpf_probe_read_user(&prog_type, sizeof(prog_type), attr_ptr) == 0) {
                ev->target_pid = prog_type;
            }
        }
        __builtin_memcpy(ev->aux, "BPF_PROG_LOAD", 14);
    } else if (cmd == PANOPTES_BPF_PROG_ATTACH) {
        __builtin_memcpy(ev->aux, "BPF_PROG_ATTACH", 16);
    } else if (cmd == PANOPTES_BPF_RAW_TRACEPOINT_OPEN) {
        __builtin_memcpy(ev->aux, "BPF_RAW_TRACEPOINT_OPEN", 24);
    } else {
        __builtin_memcpy(ev->aux, "BPF_LINK_CREATE", 16);
    }

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 10. io_uring syscall-evasion channel telemetry via sys_enter_io_uring_setup (read-only). */
SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int handle_sys_enter_io_uring_setup(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_IO_URING_SETUP);
    if (!ev) {
        return 0;
    }

    ev->flags = (__u32)ctx->args[0]; /* io_uring ring entries count */
    ev->watch_mask |= PANOPTES_WATCH_IO_URING;

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}

/* 11. Kernel race / heap-spray primitive telemetry via sys_enter_userfaultfd (read-only). */
SEC("tracepoint/syscalls/sys_enter_userfaultfd")
int handle_sys_enter_userfaultfd(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_ignored_pid(pid)) {
        stat_inc(PANOPTES_STAT_FILTERED_OUT);
        return 0;
    }

    struct panoptes_edr_event *ev = reserve_event(PANOPTES_EVT_USERFAULTFD);
    if (!ev) {
        return 0;
    }

    ev->flags = (__u32)ctx->args[0]; /* userfaultfd flags (e.g. O_CLOEXEC | UFFD_USER_MODE_ONLY) */
    ev->watch_mask |= PANOPTES_WATCH_USERFAULTFD;

    bpf_ringbuf_submit(ev, 0);
    stat_inc(PANOPTES_STAT_EVENTS_EMITTED);
    return 0;
}
