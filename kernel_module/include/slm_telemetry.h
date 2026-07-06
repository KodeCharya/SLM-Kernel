/* SPDX-License-Identifier: GPL-2.0 */
/*
 * slm_telemetry.h - Shared telemetry event definitions for SLM Kernel integration
 *
 * This header defines the telemetry event format shared between:
 * - Kernel module (k_slm_bridge)
 * - eBPF programs (telemetry.bpf.c)
 * - User-space daemon (slmd)
 */

#ifndef _SLM_TELEMETRY_H
#define _SLM_TELEMETRY_H

#include <linux/types.h>
#include <linux/time.h>

/* Telemetry event types */
#define SLM_EVT_MCE           0x01    /* Machine Check Exception */
#define SLM_EVT_OOM_KILL      0x02    /* Out-of-Memory kill */
#define SLM_EVT_HUNG_TASK     0x03    /* Task hung timeout */
#define SLM_EVT_IO_ERROR      0x04    /* Block I/O error */
#define SLM_EVT_HARDLOCKUP    0x05    /* Hard lockup detected */
#define SLM_EVT_PAGE_FAULT    0x06    /* Memory page fault anomaly */
#define SLM_EVT_CPU_STALL     0x07    /* CPU scheduling stall */
#define SLM_EVT_MODULE_LOAD   0x08    /* Kernel module loaded */
#define SLM_EVT_MODULE_UNLOAD 0x09    /* Kernel module unloaded */

/* Event severity levels */
#define SLM_SEV_DEBUG         0
#define SLM_SEV_INFO          1
#define SLM_SEV_WARNING       2
#define SLM_SEV_ERROR         3
#define SLM_SEV_CRITICAL      4

/* Maximum payload sizes */
#define SLM_MAX_PAYLOAD_SIZE  4096
#define SLM_MAX_CONTEXT_SIZE  8192

/* Telemetry event header - packed for zero-copy alignment */
struct __attribute__((packed)) slm_telemetry_event {
    __u16  event_type;       /* Event classification (SLM_EVT_*) */
    __u16  severity;          /* Event severity (SLM_SEV_*) */
    __u16  cpu_id;            /* Source CPU ID */
    __u16  flags;             /* Event flags (reserved) */
    __u32  pid;               /* Process ID (if applicable, 0 otherwise) */
    __u32  tid;               /* Thread ID (if applicable, 0 otherwise) */
    __u64  timestamp_ns;     /* Monotonic timestamp (nanoseconds) */
    __u64  sequence;          /* Event sequence number */
    __u32  data_len;          /* Payload length in bytes */
    __u8   data[];            /* Variable-length payload */
};

/* Extended context structure for complex events */
struct __attribute__((packed)) slm_event_context {
    __u32  oom_score_adj;        /* OOM killer score adjustment */
    __u64  memory_pressure;       /* Memory pressure at event time */
    __u32  cpu_utilization;      /* CPU usage percentage */
    __u32  io_wait;              /* I/O wait time percentage */
    __u64  rx_bytes;             /* Network received bytes */
    __u64  tx_bytes;             /* Network transmitted bytes */
    __u8   comm[16];             /* Process command name */
};

/* Ring buffer configuration */
#define SLM_RINGBUF_SIZE_PAGES  512     /* 2MB (512 * 4096) */
#define SLM_RINGBUF_SIZE_BYTES  (SLM_RINGBUF_SIZE_PAGES * PAGE_SIZE)

/* Control messages for daemon communication */
#define SLM_CTRL_START         0x100     /* Start telemetry collection */
#define SLM_CTRL_STOP          0x101     /* Stop telemetry collection */
#define SLM_CTRL_FLUSH         0x102     /* Force buffer flush */
#define SLM_CTRL_STATUS        0x103      /* Get driver status */
#define SLM_CTRL_CONFIG        0x104     /* Update configuration */

/* IOCTL commands for /dev/slm_telemetry */
#define SLM_IOC_MAGIC          'S'
#define SLM_IOC_GET_RINGBUF_FD    _IOR(SLM_IOC_MAGIC, 0, int)
#define SLM_IOC_GET_STATUS        _IOR(SLM_IOC_MAGIC, 1, int)
#define SLM_IOC_SET_BUFFER_SIZE   _IOW(SLM_IOC_MAGIC, 2, int)
#define SLM_IOC_RESET_COUNTERS    _IO(SLM_IOC_MAGIC, 3)

/* Status flags */
#define SLM_STATUS_RUNNING     0x01      /* Telemetry collection active */
#define SLM_STATUS_ERROR       0x02       /* Driver in error state */
#define SLM_STATUS_BUFFER_FULL 0x04      /* Ring buffer at capacity */
#define SLM_STATUS_DROPPING    0x08       /* Events being dropped */

/* Driver statistics structure */
struct slm_driver_stats {
    __u64  total_events;           /* Total events generated */
    __u64  dropped_events;         /* Events dropped (buffer full) */
    __u64  consumed_events;       /* Events consumed by userspace */
    __u64  last_consume_ts;        /* Last consumer read timestamp */
    __u32  buffer_capacity;       /* Ring buffer capacity */
    __u32  buffer_used;            /* Current buffer usage */
};

/* Compilation flags */
#ifdef __KERNEL__
#include <linux/version.h>
#include <linux/bpf.h>

/* Kernel 5.8+ has bpf.h with ringbuf support */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#define HAVE_BPF_RINGBUF 1
#endif

#endif /* __KERNEL__ */

#endif /* _SLM_TELEMETRY_H */
