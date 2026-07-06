# SLM Kernel - Troubleshooting Guide

**Version:** 1.0  
**Last Updated:** 2026-07-02

This guide covers common issues and their solutions for the SLM Kernel system.

---

## Table of Contents

1. [Kernel Module Issues](#kernel-module-issues)
2. [eBPF Program Issues](#ebpf-program-issues)
3. [Daemon Issues](#daemon-issues)
4. [Inference Issues](#inference-issues)
5. [Guardrail Issues](#guardrail-issues)
6. [Performance Issues](#performance-issues)
7. [Debugging Tips](#debugging-tips)

---

## Kernel Module Issues

### Module Won't Load

**Symptom:**
```
insmod: ERROR: could not insert module k_slm_bridge.ko: Required key not available
```

**Causes:**
- Module signature verification failed
- Kernel version mismatch
- Missing dependencies

**Solutions:**

1. Check kernel version:
```bash
uname -r
```

2. Disable module signature enforcement (development only):
```bash
sudo sysctl kernel.module.sig_enforce=0
sudo insmod k_slm_bridge.ko
```

3. Rebuild for your kernel:
```bash
cd kernel_module
make clean
make KDIR=/lib/modules/$(uname -r)/build
```

---

### Device Not Created

**Symptom:**
```
/dev/slm_telemetry: No such file or directory
```

**Causes:**
- Module not loaded
- Device creation failed
- udev rule not applied

**Solutions:**

1. Verify module is loaded:
```bash
lsmod | grep slm
dmesg | grep k_slm_bridge
```

2. Manually create device:
```bash
sudo mknod /dev/slm_telemetry c $(cat /proc/devices | grep slm_telemetry | awk '{print $1}') 0
sudo chmod 666 /dev/slm_telemetry
```

3. Check module initialization:
```bash
dmesg | tail -50 | grep slm
```

---

### Ring Buffer Allocation Fails

**Symptom:**
```
Failed to allocate ring buffer: Cannot allocate memory
```

**Causes:**
- Insufficient memory
- Memory fragmentation
- cgroup limits

**Solutions:**

1. Check available memory:
```bash
free -h
cat /proc/meminfo | grep -E "MemAvailable|MemFree"
```

2. Increase memory limits:
```bash
sudo sysctl vm.max_map_count=655360
```

3. Reduce ring buffer size in module:
```c
// In k_slm_bridge.c
#define RINGBUF_SIZE_PAGES  256  // Reduce from 512 to 256
```

---

## eBPF Program Issues

### eBPF Program Won't Load

**Symptom:**
```
libbpf: failed to load BPF program: Permission denied
```

**Causes:**
- Insufficient permissions
- BPF restrictions enabled
- Verification failure

**Solutions:**

1. Run as root:
```bash
sudo ./load_ebpf.sh
```

2. Check BPF restrictions:
```bash
cat /proc/sys/kernel/unprivileged_bpf_disabled
# If 2, set to 0:
sudo sysctl kernel.unprivileged_bpf_disabled=0
```

3. Check verifier logs:
```bash
dmesg | grep bpf
```

---

### BPF Map Creation Fails

**Symptom:**
```
failed to create ringbuf map: Invalid argument
```

**Causes:**
- Kernel doesn't support BPF ringbuf
- Map size too large

**Solutions:**

1. Check kernel version (requires 5.8+):
```bash
uname -r
```

2. Check for ringbuf support:
```bash
grep -i ringbuf /boot/config-$(uname -r)
```

3. Use perf buffer fallback instead:
```c
// Replace BPF_MAP_TYPE_RINGBUF with BPF_MAP_TYPE_PERF_EVENT_ARRAY
```

---

### Tracepoint Attachment Fails

**Symptom:**
```
failed to attach to tracepoint: No such file or directory
```

**Solutions:**

1. List available tracepoints:
```bash
ls /sys/kernel/debug/tracing/events/
```

2. Check specific tracepoint:
```bash
ls /sys/kernel/debug/tracing/events/arch/x86/mce/
```

3. Verify tracefs is mounted:
```bash
mount | grep tracefs
# If not mounted:
sudo mount -t tracefs tracefs /sys/kernel/debug/tracing
```

---

## Daemon Issues

### Daemon Won't Start

**Symptom:**
```
PermissionError: [Errno 13] Permission denied: '/dev/slm_telemetry'
```

**Solutions:**

1. Check permissions:
```bash
ls -la /dev/slm_telemetry
```

2. Add user to appropriate group or run as root:
```bash
sudo python3 slmd.py
```

3. Set device permissions:
```bash
sudo chmod 666 /dev/slm_telemetry
```

---

### Import Errors

**Symptom:**
```
ModuleNotFoundError: No module named 'numpy'
```

**Solutions:**

1. Install dependencies:
```bash
cd daemon
pip3 install -r requirements.txt
```

2. Verify installation:
```bash
python3 -c "import numpy; print(numpy.__version__)"
```

---

### Daemon Crashes Immediately

**Symptom:**
```
Segmentation fault (core dumped)
```

**Debugging:**

1. Run with GDB:
```bash
gdb python3
(gdb) run slmd.py
# When crashed:
(gdb) bt
```

2. Check for memory issues:
```bash
dmesg | tail -20
```

3. Verify Python version:
```bash
python3 --version  # Need 3.8+
```

---

## Inference Issues

### Model Won't Load

**Symptom:**
```
Failed to load model: Invalid model format
```

**Solutions:**

1. Verify model file exists:
```bash
ls -la /var/lib/slm/models/
file /var/lib/slm/models/phi-3-mini-q4.gguf
```

2. Check model format:
- GGUF files should have `.gguf` extension
- File should start with "GGUF" magic bytes

3. Use mock backend for testing:
```bash
python3 slmd.py  # No --model flag uses mock
```

---

### Inference Timeout

**Symptom:**
```
Inference timeout after 5 seconds
```

**Causes:**
- Model too large
- CPU contention
- Insufficient threads

**Solutions:**

1. Reduce CPU affinity:
```bash
python3 slmd.py --cpus 8 9 10 11
```

2. Increase timeout:
```bash
python3 slmd.py --max-latency 20.0
```

3. Use smaller model:
```bash
# Use TinyLlama instead of Phi-3
python3 slmd.py --model /var/lib/slm/models/tinyllama-q4.gguf
```

4. Increase threads:
```python
# In slm_inference.py
config["n_threads"] = 8
```

---

### Out of Memory

**Symptom:**
```
Killed by OOM killer
```

**Solutions:**

1. Lock memory:
```bash
ulimit -l unlimited
sudo python3 slmd.py
```

2. Reduce model size:
```bash
# Use INT8 instead of INT4
# Or use smaller model
```

3. Increase swap (not recommended for SLM):
```bash
sudo sysctl vm.swappiness=10
```

---

## Guardrail Issues

### Valid Actions Blocked

**Symptom:**
```
Action rejected: Not in whitelist
```

**Solutions:**

1. Check action type is supported:
```c
// In slmd_guardrail.cpp
static const std::unordered_set<std::string> allowed_actions = {
    "sysctl", "kill", "cgroup", "restart",
    "memory_offline", "log", "none"
};
```

2. Add custom action:
```python
# In slmd.py
ALLOWED_ACTIONS.add("custom_action")
```

3. Check target pattern:
```c
// Ensure target matches regex pattern
```

---

### Guardrail Python Import Fails

**Symptom:**
```
ImportError: cannot import name 'GuardrailValidator'
```

**Solutions:**

1. Build C++ extension:
```bash
cd daemon
cmake .
make
```

2. Or use pure Python fallback:
```python
# slmd.py automatically falls back to Python guardrail
# if C++ extension unavailable
```

---

## Performance Issues

### High Latency

**Symptom:**
```
OODA cycle took 15ms (> 10ms budget)
```

**Solutions:**

1. Check CPU contention:
```bash
top
htop
```

2. Set CPU isolation:
```bash
sudo ./setup_slm_cpuset.sh --setup
python3 slmd.py --cpus 8 9 10 11
```

3. Reduce model context:
```python
config["n_ctx"] = 1024  # Reduce from 2048
```

4. Enable GPU inference (if available):
```bash
python3 slmd.py --device cuda
```

---

### High Memory Usage

**Symptom:**
```
System memory usage > 90%
```

**Solutions:**

1. Check SLM memory:
```bash
grep -E "VmRSS|VmSwap" /proc/$(pgrep slmd)/status
```

2. Reduce ring buffer size:
```c
// In k_slm_bridge.c
#define RINGBUF_SIZE_PAGES  256
```

3. Clear event history:
```python
# Restart daemon periodically
```

---

### Events Dropped

**Symptom:**
```
dmesg: Events dropped (buffer full)
```

**Solutions:**

1. Increase buffer size:
```c
// In k_slm_bridge.c
#define RINGBUF_SIZE_PAGES  1024  // 4MB
```

2. Reduce event rate:
```bash
# Disable verbose logging
```

3. Increase consumer polling speed:
```python
# In slmd.py - decrease POLL_TIMEOUT_MS
POLL_TIMEOUT_MS = 10
```

---

## Debugging Tips

### Enable Verbose Logging

```bash
python3 slmd.py --verbose
```

### Check Kernel Logs

```bash
dmesg -w | grep slm
dmesg -w | grep bpf
```

### Trace System Calls

```bash
sudo strace -f python3 slmd.py 2>&1 | grep -E "open|read|write|ioctl"
```

### Monitor BPF Maps

```bash
bpftool map list
bpftool prog list
```

### Check CPU Usage Per Core

```bash
mpstat -P ALL 1
```

### Memory Profiling

```bash
# Check for memory leaks
valgrind --leak-check=full python3 slmd.py
```

### Network Debugging (if applicable)

```bash
# Monitor all network activity
sudo tcpdump -i any port 8080
```

---

## Getting Help

### Collect Debug Information

Run this script to collect system info:
```bash
#!/bin/bash
echo "=== System Info ==="
uname -a
cat /proc/cpuinfo | grep "model name" | head -1
free -h
cat /proc/meminfo | grep -E "MemAvailable|Hugepagesize"

echo "=== Module Status ==="
lsmod | grep slm
ls -la /dev/slm_telemetry 2>/dev/null || echo "Device not found"

echo "=== Kernel Logs ==="
dmesg | tail -50 | grep -i slm

echo "=== BPF Status ==="
bpftool prog list 2>/dev/null || echo "bpftool not available"
bpftool map list 2>/dev/null || echo "bpftool not available"

echo "=== Daemon Status ==="
ps aux | grep slmd | grep -v grep
```

### Report Issues

When reporting issues, include:
1. Output of the debug script above
2. Kernel version (`uname -a`)
3. Steps to reproduce
4. Expected vs actual behavior
5. Relevant logs

---

## Known Limitations

1. **Kernel 5.8+ Required** - Older kernels lack ring buffer support
2. **Root Required** - Kernel module access requires root
3. **CPU Isolation Needed** - For predictable latency
4. **Memory Locking** - Model weights must be locked in RAM
5. **Single Node** - No distributed coordination yet

---

## Common Error Messages

| Error | Cause | Solution |
|-------|-------|----------|
| `ENOMEM` | Out of memory | Lock memory, reduce model size |
| `EPERM` | Permission denied | Run as root |
| `ENOENT` | Device not found | Load kernel module |
| `EINVAL` | Invalid argument | Check configuration |
| `ETIMEDOUT` | Inference timeout | Reduce model, increase timeout |
| `EFAULT` | Bad address | Update kernel headers |
