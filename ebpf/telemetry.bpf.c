// =============================================================================
// telemetry.bpf.c - eBPF telemetry collection programs
// =============================================================================
//
// This file contains eBPF programs for hooking into kernel tracepoints and
// collecting telemetry data for the SLM-based autonomic system management.
//
// Programs included:
// - slm_telemetry_mce: Hook to MCE (Machine Check Exception) handler
// - slm_telemetry_oom: Hook to OOM killer
// - slm_telemetry_hung_task: Hook to hung task detector
// - slm_telemetry_io_error: Hook to block I/O error handler
// - slm_telemetry_sched: Hook to scheduler events
//
// All programs use BPF ring buffers for zero-copy communication with userspace.
//
// Author: SLM Kernel Team
// License: GPL v2
// =============================================================================

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/utsname.h>
#include <uapi/linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// Shared telemetry header
#include "../kernel_module/include/slm_telemetry.h"

// ============================================================================
// License and Version
// ============================================================================

char _license[] SEC("license") = "GPL";
int _version = 1;

// ============================================================================
// BPF Map Definitions
// ============================================================================

/* Ring buffer for telemetry events */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE_BYTES);
    __uint(map_flags, 0);
} events SEC(".maps");

/* Hash map for tracking process metrics */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, u32);   // PID
    __type(value, struct process_metrics);
} process_metrics SEC(".maps");

/* Array for per-CPU statistics */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 256);
    __type(key, u32);
    __type(value, struct cpu_stats);
} cpu_stats SEC(".maps");

/* Control map for enabling/disabling telemetry */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} control_map SEC(".maps");

/* Ring buffer for high-priority events (MCE, OOM) */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE_BYTES / 4);  // Smaller buffer for critical events
    __uint(map_flags, 0);
} critical_events SEC(".maps");

// ============================================================================
// Data Structures
// ============================================================================

struct process_metrics {
    u64  create_time;
    u64  cpu_time;
    u64  io_wait_time;
    u32  memory_rss;
    u32  oom_score;
    u32  state;
};

struct cpu_stats {
    u64  idle_time;
    u64  iowait_time;
    u64  irq_time;
    u64  softirq_time;
    u64  steal_time;
    u64  user_time;
    u64  sys_time;
    u64  context_switches;
    u64  irq_count;
};

struct oom_event_data {
    u32  pid;
    u32  uid;
    char comm[16];
    s32  oom_score_adj;
    u64  memory_usage;
    u64  threshold;
};

struct mce_event_data {
    u64  mca_addr;
    u64  mca_bank;
    u64  mca_status;
    u64  mce_cap;
    u16  cpu;
    u8   socket;
    u8   core;
    u8   thread;
    u8   type;
};

struct hung_task_event_data {
    u32  pid;
    u32  timeout_jiffies;
    u64  last_switch_time;
    char comm[16];
};

// ============================================================================
// Helper Functions
// ============================================================================

static __always_inline u32 get_control_flags(void)
{
    u32 key = 0;
    u32 *flags = bpf_map_lookup_elem(&control_map, &key);
    return flags ? *flags : 0;
}

static __always_inline bool is_telemetry_enabled(void)
{
    return get_control_flags() & 0x01;
}

static __always_inline u64 get_timestamp_ns(void)
{
    struct bpf_perf_event_data ctx = {};
    return bpf_ktime_get_ns();
}

static __always_inline void *reserve_event(size_t size, int is_critical)
{
    void *rb = is_critical ? critical_events.map_ptr : events.map_ptr;
    if (!rb)
        return NULL;
    return bpf_ringbuf_reserve(rb, size, 0);
}

static __always_inline void commit_event(void *data, int is_critical, u64 size)
{
    void *rb = is_critical ? critical_events.map_ptr : events.map_ptr;
    if (!rb)
        return;
    bpf_ringbuf_commit(data, 0, 0);
}

// ============================================================================
// Machine Check Exception (MCE) Handler
// ============================================================================

SEC("tracepoint/arch/x86/mce/mce_record")
int slm_telemetry_mce(struct trace_event_raw_mce *ctx)
{
    if (!is_telemetry_enabled())
        return 0;

    struct mce_event_data *data;
    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event) + sizeof(*data);

    data = reserve_event(total_size, 1);  // Critical event
    if (!data)
        return 1;  // Event dropped

    // Fill MCE data
    __builtin_memset(data, 0, sizeof(*data));
    data->mca_addr = ctx->addr;
    data->mca_bank = ctx->bank;
    data->mca_status = ctx->status;
    data->mce_cap = ctx->mce_cap咧;
    data->cpu = bpf_get_smp_processor_id();
    data->socket = 0;  // Would need to read from MSR
    data->core = 0;
    data->thread = 0;
    data->type = (ctx->mcg_status & MCG_STATUS_EIPV) ? 1 : 0;

    // Fill event header
    event = (struct slm_telemetry_event *)data - 1;
    event->event_type = SLM_EVT_MCE;
    event->severity = (ctx->mcg_status & MCG_STATUS_PCC) ? SLM_SEV_CRITICAL : SLM_SEV_ERROR;
    event->cpu_id = data->cpu;
    event->flags = 0;
    event->pid = 0;
    event->tid = 0;
    event->timestamp_ns = get_timestamp_ns();
    event->sequence = bpf_ktime_get_ns();
    event->data_len = sizeof(*data);

    commit_event(event, 1, total_size);

    return 0;
}

// ============================================================================
// OOM Kill Handler
// ============================================================================

SEC("tracepoint/mm/oom_score_adj_update")
int slm_telemetry_oom_score(struct trace_event_raw_oom_score_adj_update *ctx)
{
    if (!is_telemetry_enabled())
        return 0;

    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event);

    event = reserve_event(total_size, 1);  // Critical event
    if (!event)
        return 1;

    event->event_type = SLM_EVT_OOM_KILL;
    event->severity = SLM_SEV_WARNING;
    event->cpu_id = bpf_get_smp_processor_id();
    event->flags = 0;
    event->pid = ctx->pid;
    event->tid = ctx->pid;
    event->timestamp_ns = get_timestamp_ns();
    event->sequence = bpf_ktime_get_ns();
    event->data_len = 0;

    // Update process metrics
    struct process_metrics *pm = bpf_map_lookup_elem(&process_metrics, &ctx->pid);
    if (pm) {
        pm->oom_score = (u32)(ctx->oom_score_adj);
    }

    commit_event(event, 1, total_size);

    return 0;
}

SEC("tracepoint/mm/oom_kill_process")
int slm_telemetry_oom_kill(struct trace_event_raw_oom_kill *ctx)
{
    if (!is_telemetry_enabled())
        return 0;

    struct oom_event_data *data;
    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event) + sizeof(*data);

    data = reserve_event(total_size, 1);
    if (!data)
        return 1;

    __builtin_memset(data, 0, sizeof(*data));
    data->pid = ctx->pid;
    data->uid = ctx->uid;
    __builtin_memcpy(data->comm, ctx->comm, sizeof(data->comm));
    data->oom_score_adj = 0;
    data->memory_usage = ctx->memory_oom;
    data->threshold = 0;

    event = (struct slm_telemetry_event *)data - 1;
    event->event_type = SLM_EVT_OOM_KILL;
    event->severity = SLM_SEV_CRITICAL;
    event->cpu_id = bpf_get_smp_processor_id();
    event->flags = 0;
    event->pid = ctx->pid;
    event->tid = ctx->pid;
    event->timestamp_ns = get_timestamp_ns();
    event->sequence = bpf_ktime_get_ns();
    event->data_len = sizeof(*data);

    commit_event(event, 1, total_size);

    return 0;
}

// ============================================================================
// Hung Task Handler
// ============================================================================

SEC("tracepoint/sched/sched_hung_task")
int slm_telemetry_hung_task(struct trace_event_raw_sched_hung_task *ctx)
{
    if (!is_telemetry_enabled())
        return 0;

    struct hung_task_event_data *data;
    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event) + sizeof(*data);

    data = reserve_event(total_size, 0);
    if (!data)
        return 1;

    __builtin_memset(data, 0, sizeof(*data));
    data->pid = ctx->pid;
    data->timeout_jiffies = ctx->timeout;
    data->last_switch_time = ctx->last_switch_time;
    __builtin_memcpy(data->comm, ctx->comm, sizeof(data->comm));

    event = (struct slm_telemetry_event *)data - 1;
    event->event_type = SLM_EVT_HUNG_TASK;
    event->severity = SLM_SEV_WARNING;
    event->cpu_id = bpf_get_smp_processor_id();
    event->flags = 0;
    event->pid = ctx->pid;
    event->tid = ctx->pid;
    event->timestamp_ns = get_timestamp_ns();
    event->sequence = bpf_ktime_get_ns();
    event->data_len = sizeof(*data);

    commit_event(event, 0, total_size);

    return 0;
}

// ============================================================================
// I/O Error Handler
// ============================================================================

SEC("tracepoint/block/block_bio_error")
int slm_telemetry_io_error(struct trace_event_raw_block_bio_error *ctx)
{
    if (!is_telemetry_enabled())
        return 0;

    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event);

    event = reserve_event(total_size, 0);
    if (!data)
        return 1;

    event->event_type = SLM_EVT_IO_ERROR;
    event->severity = SLM_SEV_ERROR;
    event->cpu_id = bpf_get_smp_processor_id();
    event->flags = 0;
    event->pid = 0;
    event->tid = 0;
    event->timestamp_ns = get_timestamp_ns();
    event->sequence = bpf_ktime_get_ns();
    event->data_len = 0;

    commit_event(event, 0, total_size);

    return 0;
}

// ============================================================================
// CPU Stall Handler (Softlockup/Watchdog)
// ============================================================================

SEC("tracepoint/hardlockup/hardlockup_fn")
int slm_telemetry_hardlockup(struct trace_event_raw_hardlockup *ctx)
{
    if (!is_telemetry_enabled())
        return 0;

    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event);

    event = reserve_event(total_size, 1);  // Critical
    if (!event)
        return 1;

    event->event_type = SLM_EVT_HARDLOCKUP;
    event->severity = SLM_SEV_CRITICAL;
    event->cpu_id = bpf_get_smp_processor_id();
    event->flags = 0;
    event->pid = 0;
    event->tid = 0;
    event->timestamp_ns = get_timestamp_ns();
    event->sequence = bpf_ktime_get_ns();
    event->data_len = 0;

    commit_event(event, 1, total_size);

    return 0;
}

// ============================================================================
// Scheduler Events
// ============================================================================

SEC("tracepoint/sched/sched_switch")
int slm_telemetry_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    u32 pid = ctx->prev_pid;

    // Track process metrics
    struct process_metrics *pm = bpf_map_lookup_elem(&process_metrics, &pid);
    if (!pm) {
        struct process_metrics new_pm = {};
        bpf_map_update_elem(&process_metrics, &pid, &new_pm, BPF_ANY);
        pm = bpf_map_lookup_elem(&process_metrics, &pid);
    }

    if (pm) {
        // Update CPU time (simplified - would need actual CPU accounting)
        pm->state = ctx->prev_state;
    }

    return 0;
}

// ============================================================================
// Page Fault Handler
// ============================================================================

SEC("tracepoint/exceptions/page_fault_user")
int slm_telemetry_page_fault(struct trace_event_raw_page_fault *ctx)
{
    if (!is_telemetry_enabled())
        return 0;

    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event);

    event = reserve_event(total_size, 0);
    if (!event)
        return 1;

    event->event_type = SLM_EVT_PAGE_FAULT;
    event->severity = SLM_SEV_INFO;
    event->cpu_id = bpf_get_smp_processor_id();
    event->flags = ctx->error_code;
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
    event->timestamp_ns = get_timestamp_ns();
    event->sequence = bpf_ktime_get_ns();
    event->data_len = 0;

    commit_event(event, 0, total_size);

    return 0;
}

// ============================================================================
// Kprobe: Direct kernel function hooking
// ============================================================================

SEC("kprobe/alloc_pages_current")
int BPF_KPROBE(slm_kprobe_alloc_pages, gfp_t gfp_mask, unsigned int order)
{
    // Track high-order allocations (potential memory pressure indicator)
    if (order > 8) {  // > 256KB
        struct slm_telemetry_event *event;
        size_t total_size = sizeof(*event);

        event = reserve_event(total_size, 0);
        if (!event)
            return 0;

        event->event_type = SLM_EVT_PAGE_FAULT;
        event->severity = SLM_SEV_WARNING;
        event->cpu_id = bpf_get_smp_processor_id();
        event->flags = 0;
        event->pid = bpf_get_current_pid_tgid() >> 32;
        event->tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
        event->timestamp_ns = get_timestamp_ns();
        event->sequence = bpf_ktime_get_ns();
        event->data_len = 0;

        commit_event(event, 0, total_size);
    }

    return 0;
}

// ============================================================================
// Statistics Collection (Periodic via Userspace)
// ============================================================================

SEC("iter/task")
int slm_iter_task(struct bpf_iter__task *ctx)
{
    // This would be used for periodic task enumeration
    return 0;
}

// ============================================================================
// Initialization
// ============================================================================

// Note: BPF programs are auto-loaded via their SEC() declarations
// Initialization happens in the userspace daemon (slmd)
