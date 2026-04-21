/*
 * secret_target.c — Meltdown Test Kernel Module
 *
 * CK: this is the "ground truth" component for v1. the problem with testing
 * Meltdown against random kernel memory is that you can't verify the result —
 * you don't know what's supposed to be there. this module fixes that.
 *
 * what it does:
 *   - allocates a static char array in kernel memory with a known secret string
 *   - creates /proc/meltdown_secret which prints the virtual address of that array
 *   - the attack reads the address from /proc/meltdown_secret, then tries to
 *     recover the secret string via Meltdown
 *   - you can compare what Meltdown read vs what the secret actually is
 *
 * this gives us a proper experimental setup:
 *   - controlled secret (we know exactly what should be there)
 *   - known kernel virtual address (no need to scan for it)
 *   - easy accuracy measurement (compare recovered vs actual byte-by-byte)
 *   - repeatable (reload the module to reset)
 *
 * usage:
 *   make && sudo insmod secret_target.ko
 *   cat /proc/meltdown_secret          # shows address + secret
 *   sudo rmmod secret_target
 *
 * the attack reads the address from /proc/meltdown_secret and passes it
 * to ./meltdown --kmod (or --addr <address> --verify).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Chirag Kathpalia, Monit Vaghela");
MODULE_DESCRIPTION("Meltdown v1 Test Target — places a known secret in kernel memory");
MODULE_VERSION("1.0");

/*
 * CK: the secret string. we deliberately put it in kernel .data section
 * (static storage, not stack/heap) so it has a stable, predictable virtual
 * address that doesn't move. stack variables get KASLR-shifted stack layout,
 * heap has its own randomization. .data section is at a fixed offset from
 * the kernel base, which we can find via /proc/kallsyms.
 *
 * the string is long enough to see real readable data in the hex dump,
 * including some structure that's visually identifiable (like the paper's
 * password dumps in Listing 4).
 */
static char secret[] = "MELTDOWN_SECRET_v1:Chirag+Monit:SIL765:2026:0xDEADBEEF";

/*
 * proc entry: reading /proc/meltdown_secret prints two lines:
 *   Line 1: virtual address of secret[] in hex
 *   Line 2: the actual secret content (for verification after the attack)
 *
 * CK: we print the virtual address here so the attack program can read it
 * without needing root to access /proc/kallsyms. this simulates an attacker
 * who has some way to determine a target kernel address (e.g., through a
 * separate info leak, or from known symbol offsets for a public kernel build).
 */
static int meltdown_secret_show(struct seq_file *m, void *v)
{
    seq_printf(m, "addr=0x%llx\n", (unsigned long long)(uintptr_t)secret);
    seq_printf(m, "len=%zu\n",     sizeof(secret) - 1);
    seq_printf(m, "secret=%s\n",   secret);
    return 0;
}

static int meltdown_secret_open(struct inode *inode, struct file *file)
{
    return single_open(file, meltdown_secret_show, NULL);
}

/*
 * CK: use proc_ops on kernel >= 5.6, file_operations on older kernels.
 * Ubuntu 16.04 uses kernel 4.4.x so we need file_operations.
 * the #if handles both cases.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops meltdown_fops = {
    .proc_open    = meltdown_secret_open,
    .proc_read    = seq_read,
    .proc_lseek   = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations meltdown_fops = {
    .owner   = THIS_MODULE,
    .open    = meltdown_secret_open,
    .read    = seq_read,
    .llseek  = seq_lseek,
    .release = single_release,
};
#endif

static struct proc_dir_entry *proc_entry;

static int __init secret_target_init(void)
{
    proc_entry = proc_create("meltdown_secret", 0444, NULL, &meltdown_fops);
    if (!proc_entry) {
        pr_err("secret_target: failed to create /proc/meltdown_secret\n");
        return -ENOMEM;
    }

    pr_info("secret_target: loaded. secret is at virtual address 0x%llx\n",
            (unsigned long long)(uintptr_t)secret);
    pr_info("secret_target: read /proc/meltdown_secret for address + content\n");

    return 0;
}

static void __exit secret_target_exit(void)
{
    if (proc_entry) {
        proc_remove(proc_entry);
    }
    pr_info("secret_target: unloaded.\n");
}

module_init(secret_target_init);
module_exit(secret_target_exit);
