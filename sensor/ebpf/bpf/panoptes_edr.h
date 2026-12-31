/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 Panoptes Contributors
 *
 * Shared pure-ASCII ABI header between the Linux eBPF CO-RE kernel sensor
 * (panoptes_edr.bpf.c) and userspace ring-buffer reader (panoptes_loader.c).
 *
 * Strictly defensive, read-only observability contract.
 */

#ifndef PANOPTES_EDR_H
#define PANOPTES_EDR_H

#ifndef __VMLINUX_H__
#ifdef __BPF__
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef signed short __s16;
typedef signed int __s32;
typedef signed long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
#else
#include <stdint.h>
#ifdef __linux__
#include <linux/types.h>
#else
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int8_t __s8;
typedef int16_t __s16;
typedef int32_t __s32;
typedef int64_t __s64;
#endif
#endif
#endif

#define PANOPTES_EDR_SCHEMA_VERSION 1U

/* Bounded field lengths chosen for verifier safety and zero stack overflow. */
#define PANOPTES_COMM_LEN 16U
#define PANOPTES_PATH_LEN 256U
#define PANOPTES_AUX_LEN 128U
#define PANOPTES_ADDR_LEN 16U

/* 4 MiB default BPF ring buffer capacity (must be a power of two * page size). */
#define PANOPTES_RINGBUF_BYTES (4U * 1024U * 1024U)

/* POSIX address family constants (Linux ABI). */
#define PANOPTES_AF_UNSPEC 0U
#define PANOPTES_AF_INET 2U
#define PANOPTES_AF_INET6 10U

/* Canonical kernel EDR event kinds matching Panoptes edr_events schema. */
enum panoptes_event_kind {
    PANOPTES_EVT_PROCESS_EXEC = 1,
    PANOPTES_EVT_FILE_ACCESS = 2,
    PANOPTES_EVT_NETWORK_CONNECT = 3,
    PANOPTES_EVT_PTRACE = 4,
    PANOPTES_EVT_NAMESPACE_ESCAPE = 5,
    PANOPTES_EVT_MOUNT_OP = 6,
    PANOPTES_EVT_MEMFD_EXEC = 7,
    PANOPTES_EVT_KERNEL_MODULE = 8,
    /* 9 = privilege_change, 10 = container_drift (userspace/EDR event kinds) */
    PANOPTES_EVT_BPF_LOAD = 11,
    PANOPTES_EVT_IO_URING_SETUP = 12,
    PANOPTES_EVT_USERFAULTFD = 13
};

/* Linux uapi/linux/bpf.h bpf() syscall command numbers of security interest. */
#define PANOPTES_BPF_PROG_LOAD          5U
#define PANOPTES_BPF_PROG_ATTACH        8U
#define PANOPTES_BPF_RAW_TRACEPOINT_OPEN 17U
#define PANOPTES_BPF_LINK_CREATE        28U

/* Watch bitmask tags emitted by kernel-side read-only pre-filters. */
#define PANOPTES_WATCH_NONE            0U
#define PANOPTES_WATCH_SHADOW          (1U << 0)
#define PANOPTES_WATCH_SUDOERS         (1U << 1)
#define PANOPTES_WATCH_K8S_SA          (1U << 2)
#define PANOPTES_WATCH_SSH             (1U << 3)
#define PANOPTES_WATCH_DOCKER_SOCK     (1U << 4)
#define PANOPTES_WATCH_CONTAINERD_SOCK (1U << 5)
#define PANOPTES_WATCH_PERSISTENCE     (1U << 6)
#define PANOPTES_WATCH_LD_PRELOAD      (1U << 7)
#define PANOPTES_WATCH_PROC_MEM        (1U << 8)
#define PANOPTES_WATCH_IMDS            (1U << 9)
#define PANOPTES_WATCH_BPF_PROG_LOAD   (1U << 10)
#define PANOPTES_WATCH_IO_URING        (1U << 11)
#define PANOPTES_WATCH_USERFAULTFD     (1U << 12)
#define PANOPTES_WATCH_RELATIVE_PATH   (1U << 13)

/* Per-CPU observability counters for backpressure and drop accounting. */
enum panoptes_stat_key {
    PANOPTES_STAT_EVENTS_EMITTED = 0,
    PANOPTES_STAT_RINGBUF_DROPPED = 1,
    PANOPTES_STAT_FILTERED_OUT = 2,
    PANOPTES_STAT_MAX = 3
};

/* Optional runtime filter switches stored in panoptes_config map (key 0). */
struct panoptes_sensor_config {
    /* 0 = emit sensitive openat paths only (default); 1 = emit all openat. */
    __u32 emit_all_openat;
    /* 0 = emit all IPv4/IPv6 connects (default); 1 = skip 127.0.0.0/8 and ::1. */
    __u32 skip_loopback_connect;
    /* Optional PID to exclude (e.g. sensor userspace daemon itself). */
    __u32 ignore_pid;
    __u32 reserved;
};

/*
 * Fixed-layout ring buffer event emitted from kernel space to userspace.
 * Explicit field ordering keeps 8-byte alignment with zero uninitialized holes.
 */
struct panoptes_edr_event {
    __u32 schema_version;
    __u32 event_kind;
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u32 target_pid;
    __u64 cgroup_id;
    __u32 mnt_ns_id;
    __u32 pid_ns_id;
    __u32 net_ns_id;
    __u32 flags;
    __u32 watch_mask;
    __u16 addr_family;
    __u16 dest_port;
    __u8 dest_addr[PANOPTES_ADDR_LEN];
    char comm[PANOPTES_COMM_LEN];
    char path[PANOPTES_PATH_LEN];
    char aux[PANOPTES_AUX_LEN];
};

#endif /* PANOPTES_EDR_H */
