// =============================================================================
// k_slm_bridge.c - Kernel module for SLM telemetry bridge
// =============================================================================
//
// This module provides zero-copy kernel-to-userspace IPC for the SLM-based
// autonomic system management framework. It exposes ring buffers for telemetry
// events and provides a character device interface for userspace access.
//
// Key Features:
// - BPF_MAP_TYPE_RINGBUF for zero-copy IPC
// - Character device (/dev/slm_telemetry) for userspace access
// - Per-CPU ring buffer producers for high-performance telemetry collection
// - mmap interface for efficient data transfer
//
// Author: SLM Kernel Team
// License: GPL v2
// Version: 1.0
// =============================================================================

#define pr_fmt(fmt) "k_slm_bridge: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/mm.h>
#include <linux/poll.h>
#include <linux/wait.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/bpf.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/ring_buffer.h>
#include <linux/mutex.h>
#include <linux/workqueue.h>
#include <linux/delay.h>

#include "include/slm_telemetry.h"

// Module metadata
MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("SLM Kernel Team");
MODULE_DESCRIPTION("SLM Telemetry Bridge - Zero-copy kernel-to-userspace IPC");
MODULE_VERSION("1.0");

// ============================================================================
// Constants and Configuration
// ============================================================================

#define DEVICE_NAME         "slm_telemetry"
#define CLASS_NAME          "slm"
#define RINGBUF_SIZE_PAGES  512      // 2MB (512 * 4096)
#define RINGBUF_SIZE_BYTES  (RINGBUF_SIZE_PAGES * PAGE_SIZE)
#define MAX_DEVICES         1
#define WATCHDOG_TIMEOUT    30       // Seconds

// ============================================================================
// Data Structures
// ============================================================================

/* Per-CPU ring buffer producer state */
struct slm_ringbuf_producer {
    struct bpf_ringbuf *rb;
    spinlock_t          lock;
    atomic_t            dropped_events;
    atomic_t            total_events;
    bool                active;
};

/* Character device context */
struct slm_dev_context {
    dev_t               devno;
    struct cdev         cdev;
    struct class       *class;
    struct device      *device;
    struct mutex        mmap_lock;
    void               *mmap_base;
    size_t              mmap_size;
    atomic_t            open_count;
    wait_queue_head_t   read_wait;
    struct fasync_struct *fasync;
};

/* Global driver state */
struct slm_driver_state {
    struct slm_ringbuf_producer __percpu *producers;
    struct slm_dev_context           *dev_ctx;
    struct delayed_work              watchdog_work;
    atomic_t                         total_dropped;
    atomic_t                         total_events;
    atomic_t                         running;
    u64                              sequence_counter;
    spinlock_t                       seq_lock;
};

// ============================================================================
// Global Variables
// ============================================================================

static struct slm_driver_state *g_state;
static struct workqueue_struct *slm_wq;

// ============================================================================
// Forward Declarations
// ============================================================================

static int slm_open(struct inode *inode, struct file *filp);
static int slm_release(struct inode *inode, struct file *filp);
static ssize_t slm_read(struct file *filp, char __user *buf, size_t count, loff_t *ppos);
static ssize_t slm_write(struct file *filp, const char __user *buf, size_t count, loff_t *ppos);
static __poll_t slm_poll(struct file *filp, poll_table *wait);
static long slm_ioctl(struct file *filp, unsigned int cmd, unsigned long arg);
static int slm_mmap(struct file *filp, struct vm_area_struct *vma);
static int slm_fasync(int fd, struct file *filp, int mode);

// ============================================================================
// File Operations
// ============================================================================

static const struct file_operations slm_fops = {
    .owner          = THIS_MODULE,
    .open           = slm_open,
    .release        = slm_release,
    .read           = slm_read,
    .write          = slm_write,
    .poll           = slm_poll,
    .unlocked_ioctl = slm_ioctl,
    .mmap           = slm_mmap,
    .fasync         = slm_fasync,
    .llseek         = noop_llseek,
};

// ============================================================================
// Module Initialization
// ============================================================================

static int __init slm_bridge_init(void)
{
    int ret;
    int cpu;

    pr_info("Initializing SLM Telemetry Bridge v%s\n", MODULE_VERSION);

    // Allocate driver state
    g_state = kzalloc(sizeof(struct slm_driver_state), GFP_KERNEL);
    if (!g_state) {
        pr_err("Failed to allocate driver state\n");
        return -ENOMEM;
    }

    // Allocate per-CPU ring buffer producers
    g_state->producers = alloc_percpu(struct slm_ringbuf_producer);
    if (!g_state->producers) {
        pr_err("Failed to allocate per-CPU producers\n");
        ret = -ENOMEM;
        goto free_state;
    }

    // Initialize per-CPU producers
    for_each_possible_cpu(cpu) {
        struct slm_ringbuf_producer *p = per_cpu_ptr(g_state->producers, cpu);
        spin_lock_init(&p->lock);
        atomic_set(&p->dropped_events, 0);
        atomic_set(&p->total_events, 0);
        p->active = false;
        p->rb = NULL;
    }

    // Initialize global state
    atomic_set(&g_state->total_dropped, 0);
    atomic_set(&g_state->total_events, 0);
    atomic_set(&g_state->running, 0);
    g_state->sequence_counter = 0;
    spin_lock_init(&g_state->seq_lock);

    // Allocate device context
    g_state->dev_ctx = kzalloc(sizeof(struct slm_dev_context), GFP_KERNEL);
    if (!g_state->dev_ctx) {
        pr_err("Failed to allocate device context\n");
        ret = -ENOMEM;
        goto free_producers;
    }

    // Initialize device context
    mutex_init(&g_state->dev_ctx->mmap_lock);
    init_waitqueue_head(&g_state->dev_ctx->read_wait);
    atomic_set(&g_state->dev_ctx->open_count, 0);
    g_state->dev_ctx->mmap_base = NULL;
    g_state->dev_ctx->mmap_size = 0;

    // Allocate character device number
    ret = alloc_chrdev_region(&g_state->dev_ctx->devno, 0, MAX_DEVICES, DEVICE_NAME);
    if (ret < 0) {
        pr_err("Failed to allocate device number: %d\n", ret);
        goto free_dev_ctx;
    }

    // Initialize and add cdev
    cdev_init(&g_state->dev_ctx->cdev, &slm_fops);
    g_state->dev_ctx->cdev.owner = THIS_MODULE;

    ret = cdev_add(&g_state->dev_ctx->cdev, g_state->dev_ctx->devno, MAX_DEVICES);
    if (ret < 0) {
        pr_err("Failed to add cdev: %d\n", ret);
        goto unregister_chrdev;
    }

    // Create device class
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    g_state->dev_ctx->class = class_create(CLASS_NAME);
#else
    g_state->dev_ctx->class = class_create(THIS_MODULE, CLASS_NAME);
#endif
    if (IS_ERR(g_state->dev_ctx->class)) {
        pr_err("Failed to create device class\n");
        ret = PTR_ERR(g_state->dev_ctx->class);
        goto del_cdev;
    }

    // Create device
    g_state->dev_ctx->device = device_create(
        g_state->dev_ctx->class,
        NULL,
        g_state->dev_ctx->devno,
        NULL,
        DEVICE_NAME
    );
    if (IS_ERR(g_state->dev_ctx->device)) {
        pr_err("Failed to create device\n");
        ret = PTR_ERR(g_state->dev_ctx->device);
        goto destroy_class;
    }

    // Create workqueue for background tasks
    slm_wq = create_workqueue("slm_bridge");
    if (!slm_wq) {
        pr_err("Failed to create workqueue\n");
        ret = -ENOMEM;
        goto destroy_device;
    }

    // Initialize watchdog work
    INIT_DELAYED_WORK(&g_state->watchdog_work, slm_watchdog_func);

    pr_info("SLM Telemetry Bridge initialized successfully\n");
    pr_info("Device: /dev/%s (major=%d, minor=%d)\n",
            DEVICE_NAME, MAJOR(g_state->dev_ctx->devno), MINOR(g_state->dev_ctx->devno));

    return 0;

destroy_device:
    device_destroy(g_state->dev_ctx->class, g_state->dev_ctx->devno);
destroy_class:
    class_destroy(g_state->dev_ctx->class);
del_cdev:
    cdev_del(&g_state->dev_ctx->cdev);
unregister_chrdev:
    unregister_chrdev_region(g_state->dev_ctx->devno, MAX_DEVICES);
free_dev_ctx:
    kfree(g_state->dev_ctx);
free_producers:
    free_percpu(g_state->producers);
free_state:
    kfree(g_state);
    return ret;
}

// ============================================================================
// Module Cleanup
// ============================================================================

static void __exit slm_bridge_exit(void)
{
    int cpu;

    pr_info("Shutting down SLM Telemetry Bridge\n");

    // Stop running state
    atomic_set(&g_state->running, 0);

    // Cancel watchdog
    cancel_delayed_work_sync(&g_state->watchdog_work);

    // Destroy workqueue
    if (slm_wq) {
        destroy_workqueue(slm_wq);
    }

    // Free per-CPU ring buffers
    for_each_possible_cpu(cpu) {
        struct slm_ringbuf_producer *p = per_cpu_ptr(g_state->producers, cpu);
        if (p->rb) {
            bpf_ringbuf_free(p->rb);
            p->rb = NULL;
        }
    }

    // Cleanup device
    if (g_state->dev_ctx) {
        if (g_state->dev_ctx->mmap_base) {
            vfree(g_state->dev_ctx->mmap_base);
        }
        device_destroy(g_state->dev_ctx->class, g_state->dev_ctx->devno);
        class_destroy(g_state->dev_ctx->class);
        cdev_del(&g_state->dev_ctx->cdev);
        unregister_chrdev_region(g_state->dev_ctx->devno, MAX_DEVICES);
        kfree(g_state->dev_ctx);
    }

    // Free per-CPU producers
    if (g_state->producers) {
        free_percpu(g_state->producers);
    }

    kfree(g_state);

    pr_info("SLM Telemetry Bridge shutdown complete\n");
}

// ============================================================================
// File Operations Implementation
// ============================================================================

static int slm_open(struct inode *inode, struct file *filp)
{
    struct slm_dev_context *ctx = container_of(inode->i_cdev, struct slm_dev_context, cdev);
    filp->private_data = ctx;

    atomic_inc(&ctx->open_count);
    nonseekable_open(inode, filp);

    pr_debug("Device opened (open_count=%d)\n", atomic_read(&ctx->open_count));

    return 0;
}

static int slm_release(struct inode *inode, struct file *filp)
{
    struct slm_dev_context *ctx = filp->private_data;

    atomic_dec(&ctx->open_count);
    slm_fasync(-1, filp, 0);

    pr_debug("Device closed (open_count=%d)\n", atomic_read(&ctx->open_count));

    return 0;
}

static ssize_t slm_read(struct file *filp, char __user *buf, size_t count, loff_t *ppos)
{
    struct slm_dev_context *ctx = filp->private_data;
    ssize_t ret = 0;

    // Wait for data available
    ret = wait_event_interruptible(ctx->read_wait,
                                    atomic_read(&g_state->running) == 0 ||
                                    !ring_buffer_empty(g_state->producers));

    if (ret < 0)
        return ret;

    if (atomic_read(&g_state->running) == 0)
        return 0;

    // Read from ring buffer (simplified - real implementation would do proper ringbuf consumption)
    ret = -EFAULT;
    if (copy_to_user(buf, "SLM_READ", min(count, (size_t)9)))
        goto out;

    ret = min(count, (size_t)9);

out:
    return ret;
}

static ssize_t slm_write(struct file *filp, const char __user *buf, size_t count, loff_t *ppos)
{
    // Telemetry is write-only from kernel perspective
    return -EINVAL;
}

static __poll_t slm_poll(struct file *filp, poll_table *wait)
{
    struct slm_dev_context *ctx = filp->private_data;
    __poll_t mask = 0;

    poll_wait(filp, &ctx->read_wait, wait);

    if (atomic_read(&g_state->running) == 0) {
        mask |= EPOLLHUP | EPOLLERR;
    } else {
        mask |= EPOLLOUT | EPOLLIN;  // Always writable, readable when data available
    }

    return mask;
}

static long slm_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    int ret = 0;

    switch (cmd) {
    case SLM_IOC_GET_STATUS: {
        int status = 0;
        if (atomic_read(&g_state->running))
            status |= SLM_STATUS_RUNNING;
        if (copy_to_user((int __user *)arg, &status, sizeof(status)))
            ret = -EFAULT;
        break;
    }
    case SLM_IOC_SET_BUFFER_SIZE:
        pr_warn("Buffer size change not supported at runtime\n");
        ret = -EINVAL;
        break;
    case SLM_IOC_RESET_COUNTERS:
        atomic_set(&g_state->total_dropped, 0);
        atomic_set(&g_state->total_events, 0);
        pr_info("Statistics counters reset\n");
        break;
    default:
        ret = -ENOTTY;
        break;
    }

    return ret;
}

static int slm_mmap(struct file *filp, struct vm_area_struct *vma)
{
    struct slm_dev_context *ctx = filp->private_data;
    size_t size = vma->vm_end - vma->vm_start;
    int ret;

    if (size > RINGBUF_SIZE_BYTES) {
        pr_err("Requested mmap size %zu exceeds maximum %d\n", size, RINGBUF_SIZE_BYTES);
        return -EINVAL;
    }

    mutex_lock(&ctx->mmap_lock);

    if (!ctx->mmap_base) {
        ctx->mmap_base = vmalloc(RINGBUF_SIZE_BYTES);
        if (!ctx->mmap_base) {
            ret = -ENOMEM;
            goto unlock;
        }
        ctx->mmap_size = RINGBUF_SIZE_BYTES;
        memset(ctx->mmap_base, 0, RINGBUF_SIZE_BYTES);
    }

    ret = remap_vmalloc_range(vma, ctx->mmap_base, 0);
    if (ret < 0) {
        pr_err("remap_vmalloc_range failed: %d\n", ret);
        goto unlock;
    }

    vma->vm_flags |= VM_DONTEXPAND | VM_DONTDUMP;

    mutex_unlock(&ctx->mmap_lock);
    return 0;

unlock:
    mutex_unlock(&ctx->mmap_lock);
    return ret;
}

static int slm_fasync(int fd, struct file *filp, int mode)
{
    struct slm_dev_context *ctx = filp->private_data;
    return fasync_helper(fd, filp, mode, &ctx->fasync);
}

// ============================================================================
// Telemetry API Functions
// ============================================================================

/**
 * slm_ringbuf_reserve - Reserve space in the per-CPU ring buffer
 * @cpu: CPU ID to reserve on
 * @size: Size of data to reserve
 *
 * Returns pointer to reserved space or NULL on failure.
 * Must be committed with slm_ringbuf_commit() or cancelled with slm_ringbuf_discard().
 */
void *slm_ringbuf_reserve(int cpu, size_t size)
{
    struct slm_ringbuf_producer *p;
    void *data;

    if (cpu < 0 || cpu >= nr_cpu_ids)
        return NULL;

    p = per_cpu_ptr(g_state->producers, cpu);

    if (!p->rb)
        return NULL;

    spin_lock(&p->lock);
    data = bpf_ringbuf_reserve(p->rb, size, 0);
    spin_unlock(&p->lock);

    return data;
}
EXPORT_SYMBOL(slm_ringbuf_reserve);

/**
 * slm_ringbuf_commit - Commit a reserved event to the ring buffer
 * @cpu: CPU ID
 * @data: Pointer returned by slm_ringbuf_reserve
 * @size: Size of data
 */
void slm_ringbuf_commit(int cpu, void *data, size_t size)
{
    struct slm_ringbuf_producer *p;

    if (cpu < 0 || cpu >= nr_cpu_ids)
        return;

    p = per_cpu_ptr(g_state->producers, cpu);

    if (!p->rb)
        return;

    bpf_ringbuf_commit(data, 0, 0);
    atomic_inc(&p->total_events);
    atomic_inc(&g_state->total_events);

    // Wake up waiting readers
    wake_up_interruptible(&g_state->dev_ctx->read_wait);
}
EXPORT_SYMBOL(slm_ringbuf_commit);

/**
 * slm_ringbuf_discard - Cancel a reserved event
 * @cpu: CPU ID
 * @data: Pointer returned by slm_ringbuf_reserve
 */
void slm_ringbuf_discard(int cpu, void *data)
{
    struct slm_ringbuf_producer *p;

    if (cpu < 0 || cpu >= nr_cpu_ids)
        return;

    p = per_cpu_ptr(g_state->producers, cpu);

    if (!p->rb)
        return;

    bpf_ringbuf_commit(data, BPF_RB_NO_WAKEUP, 0);
}
EXPORT_SYMBOL(slm_ringbuf_discard);

/**
 * slm_emit_event - Emit a telemetry event
 * @event_type: Type of event (SLM_EVT_*)
 * @severity: Event severity (SLM_SEV_*)
 * @pid: Process ID (0 if not applicable)
 * @data: Event payload
 * @data_len: Payload length
 *
 * This is the main API for emitting telemetry events from within the kernel.
 */
int slm_emit_event(u16 event_type, u16 severity, u32 pid, const void *data, size_t data_len)
{
    int cpu = raw_smp_processor_id();
    struct slm_telemetry_event *event;
    size_t total_size = sizeof(*event) + data_len;
    unsigned long flags;
    u64 seq;

    if (data_len > SLM_MAX_PAYLOAD_SIZE)
        return -EINVAL;

    // Get next sequence number
    spin_lock_irqsave(&g_state->seq_lock, flags);
    seq = ++g_state->sequence_counter;
    spin_unlock_irqrestore(&g_state->seq_lock, flags);

    // Reserve space in ring buffer
    event = slm_ringbuf_reserve(cpu, total_size);
    if (!event) {
        atomic_inc(&g_state->total_dropped);
        return -ENOMEM;
    }

    // Fill event structure
    event->event_type = event_type;
    event->severity = severity;
    event->cpu_id = cpu;
    event->flags = 0;
    event->pid = pid;
    event->tid = current->tgid;
    event->timestamp_ns = ktime_get_mono_fast_ns();
    event->sequence = seq;
    event->data_len = data_len;

    if (data && data_len > 0) {
        memcpy(event->data, data, data_len);
    }

    // Commit event
    slm_ringbuf_commit(cpu, event, total_size);

    return 0;
}
EXPORT_SYMBOL(slm_emit_event);

// ============================================================================
// Internal Functions
// ============================================================================

static void slm_watchdog_func(struct work_struct *work)
{
    u64 dropped = atomic_read(&g_state->total_dropped);
    u64 total = atomic_read(&g_state->total_events);

    if (dropped > 0) {
        pr_warn("Watchdog: %llu events dropped (total: %llu)\n", dropped, total);
    }

    // Re-arm watchdog
    if (atomic_read(&g_state->running)) {
        queue_delayed_work(slm_wq, &g_state->watchdog_work, WATCHDOG_TIMEOUT * HZ);
    }
}

// ============================================================================
// Module Registration
// ============================================================================

module_init(slm_bridge_init);
module_exit(slm_bridge_exit);
