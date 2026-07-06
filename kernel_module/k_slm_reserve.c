// =============================================================================
// k_slm_reserve.c - Memory reservation stub for SLM model storage
// =============================================================================
//
// This module provides memory reservation functionality to ensure SLM model
// weights are never swapped to disk. It uses memblock_reserve() to pin memory
// regions and provides ioctl interfaces for dynamic memory management.
//
// Note: In production, this functionality may be integrated into k_slm_bridge.c
// or implemented as a separate module depending on deployment requirements.
//
// Author: SLM Kernel Team
// License: GPL v2
// Version: 1.0
// =============================================================================

#define pr_fmt(fmt) "k_slm_reserve: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/memblock.h>
#include <linux/kallsyms.h>
#include <linux/uaccess.h>
#include <linux/device.h>
#include <linux/cdev.h>
#include <linux/fs.h>

#include "include/slm_telemetry.h"

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("SLM Kernel Team");
MODULE_DESCRIPTION("SLM Memory Reservation - Ensure SLM weights are never swapped");
MODULE_VERSION("1.0");

// ============================================================================
// Configuration
// ============================================================================

#define RESERVE_DEVICE_NAME   "slm_reserve"
#define RESERVE_CLASS_NAME   "slm_reserve"

#define DEFAULT_RESERVE_MB   4096    // Default: 4GB reservation
#define MIN_RESERVE_MB       256     // Minimum: 256MB
#define MAX_RESERVE_MB       (128 * 1024)  // Maximum: 128GB

// ============================================================================
// Data Structures
// ============================================================================

struct slm_reserve_region {
    phys_addr_t  start;
    phys_addr_t  end;
    u64          size;
    bool         active;
    char         tag[32];
    struct list_head list;
};

struct slm_reserve_context {
    dev_t        devno;
    struct cdev   cdev;
    struct class *class;
    struct device *device;
    struct mutex  lock;
    struct list_head regions;
    u64          total_reserved;
    u64          max_reservation;
};

static struct slm_reserve_context *reserve_ctx;

// ============================================================================
// Forward Declarations
// ============================================================================

static int reserve_open(struct inode *inode, struct file *filp);
static long reserve_ioctl(struct file *filp, unsigned int cmd, unsigned long arg);
static int reserve_release(struct inode *inode, struct file *filp);

static const struct file_operations reserve_fops = {
    .owner          = THIS_MODULE,
    .open           = reserve_open,
    .release        = reserve_release,
    .unlocked_ioctl = reserve_ioctl,
};

// ============================================================================
// IOCTL Definitions
// ============================================================================

#define SLM_RESERVE_IOC_MAGIC   'R'

#define SLM_RESERVE_IOC_ALLOC   _IOWR(SLM_RESERVE_IOC_MAGIC, 1, struct slm_reserve_req)
#define SLM_RESERVE_IOC_FREE    _IOW(SLM_RESERVE_IOC_MAGIC, 2, struct slm_reserve_req)
#define SLM_RESERVE_IOC_STATUS  _IOR(SLM_RESERVE_IOC_MAGIC, 3, struct slm_reserve_status)
#define SLM_RESERVE_IOC_LIST    _IOR(SLM_RESERVE_IOC_MAGIC, 4, struct slm_reserve_list)

struct slm_reserve_req {
    u64  size_mb;       // Size in megabytes
    char tag[32];       // Tag for the reservation
};

struct slm_reserve_status {
    u64  total_reserved;
    u64  max_reservation;
    u64  num_regions;
    int  available_mb;
};

struct slm_reserve_list {
    u32  max_regions;
    u32  num_regions;
    u64  regions[];      // Array of region pointers
};

// ============================================================================
// Implementation
// ============================================================================

static int reserve_open(struct inode *inode, struct file *filp)
{
    filp->private_data = reserve_ctx;
    return nonseekable_open(inode, filp);
}

static int reserve_release(struct inode *inode, struct file *filp)
{
    return 0;
}

static long reserve_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    struct slm_reserve_req req;
    struct slm_reserve_status status;
    int ret = 0;

    mutex_lock(&reserve_ctx->lock);

    switch (cmd) {
    case SLM_RESERVE_IOC_ALLOC:
        if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
            ret = -EFAULT;
            break;
        }

        // Validate size
        if (req.size_mb < MIN_RESERVE_MB || req.size_mb > MAX_RESERVE_MB) {
            pr_err("Invalid reservation size: %llu MB (range: %d-%d)\n",
                   req.size_mb, MIN_RESERVE_MB, MAX_RESERVE_MB);
            ret = -EINVAL;
            break;
        }

        if (reserve_ctx->total_reserved + req.size_mb > reserve_ctx->max_reservation) {
            pr_err("Would exceed maximum reservation: %llu + %llu > %llu\n",
                   reserve_ctx->total_reserved, req.size_mb, reserve_ctx->max_reservation);
            ret = -ENOMEM;
            break;
        }

        // Perform memory reservation
        {
            u64 size_bytes = req.size_mb * 1024ULL * 1024ULL;
            phys_addr_t reserved;

            // Use memblock_reserve for early memory reservation
            // In a real implementation, this would allocate from a specific NUMA node
            reserved = memblock_phys_reserve(0, size_bytes);

            if (reserved == MEMBLOCK_ERROR_ADDRESS) {
                pr_err("Failed to reserve %llu MB\n", req.size_mb);
                ret = -ENOMEM;
                break;
            }

            pr_info("Reserved %llu MB at physical address 0x%llx\n",
                    req.size_mb, (u64)reserved);

            reserve_ctx->total_reserved += req.size_mb;
        }
        break;

    case SLM_RESERVE_IOC_FREE:
        // Memory reservation is typically not freed once allocated
        // This is a placeholder for completeness
        pr_warn("Memory reservation free not supported (memory is pinned)\n");
        ret = -EINVAL;
        break;

    case SLM_RESERVE_IOC_STATUS:
        status.total_reserved = reserve_ctx->total_reserved;
        status.max_reservation = reserve_ctx->max_reservation;
        status.num_regions = 0;  // Simplified
        status.available_mb = (int)(reserve_ctx->max_reservation - reserve_ctx->total_reserved);

        if (copy_to_user((void __user *)arg, &status, sizeof(status)))
            ret = -EFAULT;
        break;

    default:
        ret = -ENOTTY;
        break;
    }

    mutex_unlock(&reserve_ctx->lock);
    return ret;
}

// ============================================================================
// Module Initialization
// ============================================================================

static int __init slm_reserve_init(void)
{
    int ret;

    pr_info("Initializing SLM Memory Reservation v%s\n", MODULE_VERSION);

    // Allocate context
    reserve_ctx = kzalloc(sizeof(struct slm_reserve_context), GFP_KERNEL);
    if (!reserve_ctx) {
        pr_err("Failed to allocate reserve context\n");
        return -ENOMEM;
    }

    mutex_init(&reserve_ctx->lock);
    INIT_LIST_HEAD(&reserve_ctx->regions);
    reserve_ctx->total_reserved = 0;
    reserve_ctx->max_reservation = DEFAULT_RESERVE_MB;

    // Allocate device number
    ret = alloc_chrdev_region(&reserve_ctx->devno, 0, 1, RESERVE_DEVICE_NAME);
    if (ret < 0) {
        pr_err("Failed to allocate device number: %d\n", ret);
        goto free_ctx;
    }

    // Initialize and add cdev
    cdev_init(&reserve_ctx->cdev, &reserve_fops);
    reserve_ctx->cdev.owner = THIS_MODULE;

    ret = cdev_add(&reserve_ctx->cdev, reserve_ctx->devno, 1);
    if (ret < 0) {
        pr_err("Failed to add cdev: %d\n", ret);
        goto unregister;
    }

    // Create device class
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    reserve_ctx->class = class_create(RESERVE_CLASS_NAME);
#else
    reserve_ctx->class = class_create(THIS_MODULE, RESERVE_CLASS_NAME);
#endif
    if (IS_ERR(reserve_ctx->class)) {
        pr_err("Failed to create device class\n");
        ret = PTR_ERR(reserve_ctx->class);
        goto del_cdev;
    }

    // Create device
    reserve_ctx->device = device_create(
        reserve_ctx->class,
        NULL,
        reserve_ctx->devno,
        NULL,
        RESERVE_DEVICE_NAME
    );
    if (IS_ERR(reserve_ctx->device)) {
        pr_err("Failed to create device\n");
        ret = PTR_ERR(reserve_ctx->device);
        goto destroy_class;
    }

    pr_info("SLM Memory Reservation initialized\n");
    pr_info("Default reservation: %llu MB\n", (u64)DEFAULT_RESERVE_MB);
    pr_info("Device: /dev/%s (major=%d, minor=%d)\n",
            RESERVE_DEVICE_NAME, MAJOR(reserve_ctx->devno), MINOR(reserve_ctx->devno));

    return 0;

destroy_class:
    class_destroy(reserve_ctx->class);
del_cdev:
    cdev_del(&reserve_ctx->cdev);
unregister:
    unregister_chrdev_region(reserve_ctx->devno, 1);
free_ctx:
    kfree(reserve_ctx);
    return ret;
}

// ============================================================================
// Module Cleanup
// ============================================================================

static void __exit slm_reserve_exit(void)
{
    pr_info("Shutting down SLM Memory Reservation\n");

    if (reserve_ctx) {
        // Note: We cannot actually free memblock reservations at runtime
        // In production, this would be handled at system shutdown

        device_destroy(reserve_ctx->class, reserve_ctx->devno);
        class_destroy(reserve_ctx->class);
        cdev_del(&reserve_ctx->cdev);
        unregister_chrdev_region(reserve_ctx->devno, 1);
        kfree(reserve_ctx);
    }

    pr_info("SLM Memory Reservation shutdown complete\n");
}

module_init(slm_reserve_init);
module_exit(slm_reserve_exit);
