# SLM Kernel Architecture

**Document Version:** 1.0  
**Target System:** Production Linux Kernel 6.x with custom SLM integration  
**Last Updated:** 2026-07-02

---

## Table of Contents

1. [Overview](#overview)
2. [System Architecture](#system-architecture)
3. [Component Details](#component-details)
4. [Data Flow](#data-flow)
5. [Security Model](#security-model)
6. [Performance Targets](#performance-targets)

---

## Overview

This document describes the architecture of the SLM (Small Language Model) enabled Linux Kernel system. The system integrates a quantized SLM directly into the kernel ecosystem to perform real-time autonomic system management.

### Design Goals

1. **Real-time Detection** - Identify kernel-level errors (MCEs, OOM kills, I/O bottlenecks) with sub-millisecond latency
2. **Intelligent Analysis** - Use ML inference with sub-10ms latency for root-cause analysis
3. **Safe Remediation** - Execute autonomous actions through a deterministic guardrail mechanism
4. **Zero Interference** - Ensure SLM workload never impacts standard system operations

---

## System Architecture

### High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         LINUX KERNEL STACK                          │
├─────────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────────┐ │
│  │  Tracepoints │  │   eBPF       │  │   k_slm_bridge Module     │ │
│  │  (MCE, OOM,  │──│  Programs    │──│  (Ring Buffer Producer)  │ │
│  │   kprobe)    │  │              │  │                          │ │
│  └──────────────┘  └──────────────┘  └────────────┬───────────────┘ │
│                                                    │               │
│  ┌────────────────────────────────────────────────▼───────────────┐│
│  │          perf_event / BPF_MAP_TYPE_RINGBUF (IPC)                 ││
│  │          Zero-copy, mmap'd ring buffer (2MB default)             ││
│  └────────────────────────────────────────────────┬────────────────┘│
└───────────────────────────────────────────────────┼─────────────────┘
                                                    │
┌──────────────────────────────────────────────────▼─────────────────┐
│                         USER SPACE                                       │
├─────────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────────┐  │
│  │    slmd      │  │  Guardrail   │  │     SLM Inference       │  │
│  │   Daemon     │──│   Layer      │──│       Engine            │  │
│  │  (Consumer)  │  │ (Validation) │  │  (llama.cpp / ONNX RT)  │  │
│  └──────────────┘  └──────────────┘  └──────────────────────────┘  │
│         │                                                        │
│  ┌──────▼────────────────────────────────────────────────────────┐ │
│  │                  Remediation Executor                          │ │
│  │  (sysctl, cgroup, process kill, memory offlining, service restart)│
│  └────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Component Details

### Kernel Module (`k_slm_bridge`)

**Location:** `kernel_module/k_slm_bridge.c`

The kernel module provides the bridge between kernel telemetry sources and user space.

**Responsibilities:**
- Manage ring buffers for zero-copy IPC
- Expose character device interface (`/dev/slm_telemetry`)
- Provide mmap interface for efficient data transfer
- Implement poll/epoll for event notification

**Key APIs:**
```c
void *slm_ringbuf_reserve(int cpu, size_t size);
void slm_ringbuf_commit(int cpu, void *data, size_t size);
void slm_ringbuf_discard(int cpu, void *data);
int slm_emit_event(u16 event_type, u16 severity, u32 pid, const void *data, size_t data_len);
```

### eBPF Telemetry (`slm-ebpf-telemetry`)

**Location:** `ebpf/telemetry.bpf.c`

eBPF programs hook into kernel tracepoints to collect telemetry with minimal overhead.

**Tracepoints:**
| Event | Tracepoint | Severity |
|-------|------------|----------|
| MCE | `arch/x86/mce/mce_record` | CRITICAL |
| OOM Kill | `mm/oom_kill_process` | CRITICAL |
| Hung Task | `sched/sched_hung_task` | WARNING |
| I/O Error | `block/block_bio_error` | ERROR |
| Hardlockup | `hardlockup/hardlockup_fn` | CRITICAL |

### User-Space Daemon (`slmd`)

**Location:** `daemon/slmd.py`

The daemon orchestrates telemetry consumption, inference, and remediation.

**Components:**
1. **RingBufferReader** - Consumes events from kernel via mmap
2. **SLMInferenceEngine** - Runs ML inference with llama.cpp or ONNX
3. **GuardrailValidator** - Validates model outputs
4. **FallbackManager** - Provides deterministic fallback when SLM unavailable
5. **OODAController** - Implements the OODA loop

### Guardrail Layer

**Location:** `daemon/slmd_guardrail.cpp`

The guardrail ensures model outputs cannot cause catastrophic system modifications.

**Validation Rules:**
- Action type whitelist: `sysctl`, `kill`, `cgroup`, `restart`, `memory_offline`, `log`
- Protected PIDs: 0 (swapper), 1 (init), 2 (kthreadd)
- Protected services: systemd, init, sshd, docker, containerd
- Confidence thresholds by action severity

---

## Data Flow

### Telemetry Flow

```
1. eBPF hook triggers at tracepoint
2. Event data copied to BPF ring buffer (zero-copy)
3. User-space daemon polls ring buffer
4. Event parsed and queued for inference
5. OODA loop processes event
6. Model generates remediation action
7. Guardrail validates action
8. If valid, action executed
9. Result logged for audit
```

### Event Structure

```c
struct slm_telemetry_event {
    __u16   event_type;      // SLM_EVT_* 
    __u16   severity;        // SLM_SEV_*
    __u16   cpu_id;          // Source CPU
    __u16   flags;           // Reserved
    __u32   pid;             // Process ID
    __u32   tid;             // Thread ID
    __u64   timestamp_ns;    // Monotonic timestamp
    __u64   sequence;        // Event sequence
    __u32   data_len;        // Payload length
    __u8    data[];          // Variable payload
};
```

---

## Security Model

### Defense in Depth

1. **Kernel Module** - Runs in kernel space with GPL license requirement
2. **eBPF Verification** - BPF programs verified before loading
3. **Ring Buffer** - Zero-copy, no shared memory vulnerabilities
4. **Guardrail** - Strict whitelist validation
5. **CPU Isolation** - SLM cannot starve critical workloads
6. **Memory Locking** - SLM weights never swapped

### Action Safety

| Action | Risk Level | Confidence Required |
|--------|------------|-------------------|
| log | SAFE | Any |
| sysctl | MODERATE | 0.7 |
| cgroup | MODERATE | 0.7 |
| restart | RISKY | 0.85 |
| kill | DANGEROUS | 0.95 |
| memory_offline | DANGEROUS | 0.95 |

### Protected Resources

- **PIDs 0-2**: Cannot be killed
- **System services**: Cannot be restarted
- **Memory reservation**: Cannot be revoked without reboot

---

## Performance Targets

### Latency Budget

| Stage | Target | Maximum |
|-------|--------|---------|
| Event capture | < 1 μs | 10 μs |
| IPC transfer | < 1 μs | 10 μs |
| Model inference | < 5 ms | 8 ms |
| Guardrail validation | < 1 ms | 2 ms |
| **Total OODA loop** | **< 10 ms** | **20 ms** |

### Resource Requirements

| Resource | Requirement |
|----------|-------------|
| CPU cores | 4 dedicated (CPU 8-15) |
| RAM | 4 GB locked |
| Disk | None (model loaded in RAM) |
| NUMA node | 1 dedicated |

### Throughput

- Events processed: Up to 10,000/second
- Inference batch size: 1 (real-time requirement)
- Ring buffer: 2 MB (holds ~5000 minimal events)

---

## OODA Loop Implementation

### Observe

Collect telemetry from kernel via ring buffer:
```python
event = ringbuf.read_event()
```

### Orient

Build context from event history:
```python
context = build_context(event, recent_events)
```

### Decide

Run SLM inference:
```python
prompt = build_prompt(event, context)
response = model.generate(prompt)
action = parse_response(response)
```

### Act

Validate and execute:
```python
if guardrail.validate(action):
    execute(action)
```

---

## Error Handling

### Fallback States

| State | Trigger | Behavior |
|-------|---------|----------|
| NORMAL | SLM available | Full inference |
| DEGRADED | SLM slow/errors | Reduced inference |
| EMERGENCY | SLM unavailable | Rules-based only |
| RECOVERING | SLM returning | Gradual return |

### Graceful Degradation

When SLM is unavailable:
1. Events continue to be logged
2. Predefined rules handle critical events
3. System maintains safety invariants
4. Automatic recovery when SLM returns

---

## Future Enhancements

1. **GPU Acceleration** - Offload inference to GPU for lower latency
2. **Distributed OODA** - Multiple nodes coordinating remediation
3. **Predictive Analytics** - Detect issues before they occur
4. **Custom Models** - Support for fine-tuned models per workload type
