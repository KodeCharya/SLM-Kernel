# SLM Kernel - Quick Start Guide

**Version:** 1.0  
**Last Updated:** 2026-07-02

This guide provides step-by-step instructions for setting up and running the SLM Kernel system.

---

## Prerequisites

### Hardware Requirements

- **CPU**: Multi-core x86_64 processor (8+ cores recommended)
- **RAM**: 16+ GB (4 GB dedicated to SLM)
- **Disk**: 10+ GB free space
- **Kernel**: Linux 5.8+ (for BPF ringbuf support)

### Software Requirements

- Linux kernel headers
- clang >= 10.0 with BPF support
- bpftool
- Python 3.8+
- GCC for kernel module compilation

---

## Installation

### 1. Install System Dependencies

```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    linux-headers-$(uname -r) \
    clang \
    llvm \
    bpftool \
    python3 \
    python3-pip \
    python3-dev

# CentOS/RHEL
sudo yum install -y \
    gcc \
    make \
    kernel-devel \
    clang \
    llvm \
    python3 \
    python3-pip
```

### 2. Clone the Repository

```bash
git clone https://github.com/slm-kernel/slmd.git
cd slmd
```

### 3. Build Kernel Modules

```bash
cd kernel_module
make KDIR=/lib/modules/$(uname -r)/build
```

Expected output:
```
Building SLM Kernel Modules...
  CC [M]  k_slm_bridge.c
  CC [M]  k_slm_reserve.c
  LD [M]  k_slm_bridge.ko
  LD [M]  k_slm_reserve.ko
```

### 4. Build eBPF Programs

```bash
cd ../ebpf
make
```

### 5. Install Python Dependencies

```bash
cd ../daemon
pip3 install -r requirements.txt
```

---

## Configuration

### 1. Setup CPU Isolation

Run the cpuset setup script to reserve CPU cores for SLM:

```bash
cd ../config
sudo ./setup_slm_cpuset.sh --setup
```

This reserves CPU cores 8-15 for SLM inference.

### 2. Load Kernel Modules

```bash
cd ../kernel_module
sudo insmod k_slm_bridge.ko
sudo insmod k_slm_reserve.ko
```

Verify modules are loaded:
```bash
lsmod | grep slm
dmesg | grep k_slm_bridge
```

### 3. Load eBPF Programs

```bash
cd ../ebpf
sudo make load
```

### 4. Download SLM Model (Optional)

For production use, download a quantized model:

```bash
mkdir -p /var/lib/slm/models

# Download Phi-3-mini (INT4 quantized)
huggingface-cli download microsoft/Phi-3-mini-4k-instruct \
    --local-dir /var/lib/slm/models/phi-3-mini

# Or use the mock backend for testing
# The daemon works without a model in mock mode
```

### 5. Apply Safe Sysctl Settings

```bash
sudo cp sysctl-safe.conf /etc/sysctl.d/99-slm-safe.conf
sudo sysctl --system
```

---

## Running the Daemon

### Basic Usage

Run the daemon with default settings:

```bash
cd daemon
sudo python3 slmd.py --verbose
```

### With Real Model

```bash
sudo python3 slmd.py \
    --model /var/lib/slm/models/phi-3-mini-q4.gguf \
    --device cpu \
    --cpus 8 9 10 11 \
    --max-latency 10.0 \
    --verbose
```

### Dry Run Mode

Test without executing actions:

```bash
sudo python3 slmd.py --dry-run --verbose
```

### As Systemd Service

Install and enable the service:

```bash
sudo cp config/slmd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable slmd
sudo systemctl start slmd
```

Check status:
```bash
sudo systemctl status slmd
journalctl -u slmd -f
```

---

## Testing

### Run Unit Tests

```bash
cd tests
python3 -m pytest test_guardrail.py -v
python3 -m pytest test_ooda.py -v
python3 -m pytest test_integration.py -v
```

### Generate Test Events

Generate synthetic events to test the system:

```bash
# Trigger OOM-like conditions (use with caution)
# This is for testing only
echo 1 | sudo tee /proc/sys/vm/drop_caches
```

### Check Ring Buffer

Verify events are being generated:

```bash
# Check kernel log
dmesg | grep slm

# Check device
cat /dev/slm_telemetry
```

---

## Monitoring

### View Daemon Logs

```bash
# Real-time logs
sudo journalctl -u slmd -f

# With specific log level
sudo journalctl -u slmd PRIORITY=3 -f
```

### Check System Status

```bash
# cpuset status
cat /sys/fs/cgroup/cpuset/slm/cpuset.cpus
cat /sys/fs/cgroup/cpuset/slm/cpuset.mems

# SLM cgroup tasks
cat /sys/fs/cgroup/cpuset/slm/tasks

# Memory locked
grep Locked /proc/self/status
```

### Prometheus Metrics (Optional)

If metrics are enabled:

```bash
curl http://localhost:9090/metrics
```

---

## Troubleshooting

### Module Won't Load

```
Error: Required key not available
```

**Solution:** Disable module signature enforcement temporarily:
```bash
sudo sysctl kernel.module.sig_enforce=0
```

### eBPF Programs Won't Load

**Solution:** Verify BPF is enabled:
```bash
cat /proc/sys/kernel/bpf_stats_enabled
# If 0, enable: sudo sysctl kernel.bpf_stats_enabled=1
```

### Permission Denied

**Solution:** Ensure running as root for kernel module access:
```bash
sudo python3 slmd.py
```

### Model Won't Load

**Solution:** Check model file format and permissions:
```bash
ls -la /var/lib/slm/models/
file /var/lib/slm/models/phi-3-mini-q4.gguf
```

### High CPU Usage

**Solution:** Adjust CPU affinity:
```bash
sudo python3 slmd.py --cpus 8 9 10 11
```

---

## Uninstall

### Stop and Disable Service

```bash
sudo systemctl stop slmd
sudo systemctl disable slmd
```

### Unload Modules

```bash
sudo rmmod k_slm_bridge
sudo rmmod k_slm_reserve
```

### Cleanup cpuset

```bash
sudo ./config/setup_slm_cpuset.sh --cleanup
```

### Remove Files

```bash
# Remove kernel modules
cd kernel_module && sudo make clean

# Remove systemd service
sudo rm /etc/systemd/system/slmd.service

# Remove configuration
sudo rm /etc/sysctl.d/99-slm-safe.conf
```

---

## Next Steps

- Read the [Architecture Documentation](ARCHITECTURE.md) for design details
- Review [Troubleshooting Guide](TROUBLESHOOTING.md) for common issues
- Customize guardrail rules in `daemon/slmd_guardrail.cpp`
- Configure custom remediation actions in `daemon/slmd_fallback.py`

---

## Support

For issues and questions:
- GitHub Issues: https://github.com/slm-kernel/slmd/issues
- Documentation: https://docs.slmkernel.dev/
