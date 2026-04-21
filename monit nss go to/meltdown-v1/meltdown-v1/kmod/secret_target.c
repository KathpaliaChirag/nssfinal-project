/*
 * secret_target.c - Meltdown Test Kernel Module
 *
 * CK (march 15): this is a linux kernel module. it exists for one reason:
 * to give us a controlled target for testing the attack accuracy.
 *
 * the problem with attacking random kernel memory is that you cannot verify
 * the result. you do not know what is supposed to be at address 0xffff...
 * so you cannot tell if what you recovered is correct or garbage.
 *
 * this module fixes that by placing a KNOWN string in kernel memory and
 * telling you exactly where it is. you attack it, compare what you got
 * against what it should be, and get a precise accuracy measurement.
 *
 * what this module does:
 *   1. declares a static char array with a known secret string
 *      static = lives in kernel .data section = stable virtual address
 *   2. creates /proc/meltdown_secret that exposes:
 *      - the virtual address of the secret string
 *      - the length of the string
 *      - the actual secret string (for comparison after attack)
 *   3. main.c --kmod mode reads /proc/meltdown_secret, attacks the address,
 *      and calls compare_result() to measure byte-accurate recovery rate
 *
 * usage:
 *   make -C kmod
 *   sudo insmod kmod/secret_target.ko
 *   cat /proc/meltdown_secret         <- verify it is loaded
 *   ./meltdown --kmod                 <- run the accuracy test
 *   sudo rmmod secret_target
 *
 * kernel module basics for context:
 *   kernel modules are pieces of code that run IN the kernel, at ring 0.
 *   they can allocate kernel memory, create /proc entries, hook into kernel
 *   subsystems, etc. this module is simple: it just allocates a string
 *   and creates one /proc file. but since it runs in ring 0, its data
 *   lives in kernel virtual address space... exactly what meltdown targets.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Chirag Kathpalia, Monit Vaghela");
MODULE_DESCRIPTION("Meltdown Test Target - places a known secret in kernel memory");
MODULE_VERSION("1.0");

// the secret string we want meltdown to recover
//
// CK (march 15): WHY STATIC AND NOT STACK OR HEAP?
//
// stack variables: local variables inside a function live on the kernel stack.
// the kernel stack address is randomized per-thread. we would need to find it
// every time. also, stack variables only exist while the function is running.
//
// heap variables: kmalloc'd memory in the kernel heap (slab allocator).
// heap addresses change on every allocation. we would need to track the
// pointer across module load/unload. also affected by heap ASLR.
//
// static (kernel .data section): a static variable at file scope lives in
// the kernel's .data section. the .data section is at a FIXED OFFSET from
// the kernel base address. once KASLR randomizes the kernel base at boot,
// every .data symbol's address is determined and does not change until reboot.
// we can find it via /proc/kallsyms (if kptr_restrict=0) or expose it
// ourselves via /proc/meltdown_secret.
//
// in short: static = stable address = reliable target for meltdown.
// the string is long enough to show structure in the hex dump,
// making it visually clear when the attack succeeds.
static char secret[] = "MELTDOWN_SECRET_v1:Chirag+Monit:SIL765:2026:0xDEADBEEF";

// meltdown_secret_show - called when someone reads /proc/meltdown_secret
//
// CK (march 15): seq_file is the standard linux kernel API for implementing
// readable /proc files. when userspace does read() on /proc/meltdown_secret,
// the kernel calls this function to generate the content.
//
// seq_printf is like printf but writes into the seq_file buffer instead of
// stdout. the kernel then copies that buffer to userspace.
//
// we print three lines:
//   addr=0xXXXX    <- virtual address of secret[] in the kernel
//   len=56         <- length of secret string (without null terminator)
//   secret=...     <- the actual secret string
//
// the attack program (main.c run_kmod_mode) reads and parses these three lines.
// it uses the addr and len to call meltdown_read_buffer(), then compares
// the recovered bytes against the secret= line.
//
// WHY EXPOSE THE ADDRESS VIA /proc?
// normally you would need root access to /proc/kallsyms to find kernel
// symbol addresses (kptr_restrict). by exposing it via our own /proc file
// (world-readable, mode 0444), any unprivileged user can get the address.
// this simulates an attacker who has obtained a kernel address through some
// other info leak (a realistic scenario in real attacks).
static int meltdown_secret_show(struct seq_file *m, void *v)
{
    seq_printf(m, "addr=0x%llx\n", (unsigned long long)(uintptr_t)secret);
    seq_printf(m, "len=%zu\n",     sizeof(secret) - 1);
    seq_printf(m, "secret=%s\n",   secret);
    return 0;
}

// meltdown_secret_open - called when someone opens /proc/meltdown_secret
//
// CK (march 15): single_open() is the standard helper for simple /proc files
// that generate their entire content in one shot. it sets up the seq_file
// machinery and registers meltdown_secret_show as the content generator.
// we do not need to understand the internals of seq_file here... single_open
// handles all the complexity. our job is just to write meltdown_secret_show.
static int meltdown_secret_open(struct inode *inode, struct file *file)
{
    return single_open(file, meltdown_secret_show, NULL);
}

// meltdown_fops - file operations struct for /proc/meltdown_secret
//
// CK (march 15): the linux kernel uses function pointer tables (called
// "operations structs") to implement polymorphism in C. when userspace
// calls open(), read(), lseek(), or close() on our /proc file, the kernel
// calls the corresponding function pointer from this struct.
//
// we use a compile-time #if to handle the API change in kernel 5.6:
//   kernel < 5.6:  use struct file_operations (the old API)
//   kernel >= 5.6: use struct proc_ops (the new API, slightly different fields)
//
// our lab machine runs kernel 6.8 so it uses proc_ops. but the #if makes
// the code portable to older kernels too.
//
// the functions:
//   proc_open / open:     called on open() -> runs meltdown_secret_open
//   proc_read / read:     called on read() -> seq_read handles this for us
//   proc_lseek / llseek:  called on lseek() -> seq_lseek handles this
//   proc_release / release: called on close() -> single_release cleans up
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

// proc_entry - handle to our /proc/meltdown_secret entry
//
// CK (march 15): proc_create() returns a handle we need to keep so we can
// remove the /proc entry cleanly when the module unloads. stored as a global
// so secret_target_exit() can access it.
static struct proc_dir_entry *proc_entry;

// secret_target_init - called when the module is loaded (insmod)
//
// CK (march 15): __init is a kernel macro that marks this function as
// initialization code. after the module loads successfully, the kernel
// can free the memory used by __init functions (they are never called again).
//
// proc_create() creates the /proc/meltdown_secret file:
//   "meltdown_secret" - the filename (appears as /proc/meltdown_secret)
//   0444             - permissions: world-readable, nobody can write
//   NULL             - parent directory (NULL = /proc itself)
//   &meltdown_fops   - the file operations table defined above
//
// pr_info() and pr_err() are kernel logging functions. they write to the
// kernel ring buffer which you can read with dmesg.
// pr_info = informational message. pr_err = error message.
//
// if proc_create fails (returns NULL), we return -ENOMEM to signal the
// kernel that loading failed. insmod will report an error.
//
// returns 0 on success, negative error code on failure.
static int __init secret_target_init(void)
{
    proc_entry = proc_create("meltdown_secret", 0444, NULL, &meltdown_fops);
    if (!proc_entry) {
        pr_err("secret_target: failed to create /proc/meltdown_secret\n");
        return -ENOMEM;
    }

    // log the secret address to the kernel ring buffer (visible via dmesg)
    // useful for debugging if /proc/meltdown_secret is not working
    pr_info("secret_target: loaded. secret is at virtual address 0x%llx\n",
            (unsigned long long)(uintptr_t)secret);
    pr_info("secret_target: read /proc/meltdown_secret for address + content\n");

    return 0;   // 0 = success, module is now loaded
}

// secret_target_exit - called when the module is unloaded (rmmod)
//
// CK (march 15): __exit marks this as cleanup code. it MUST remove the
// /proc entry we created. if we do not, /proc/meltdown_secret will still
// exist after rmmod but point to code that no longer exists in memory.
// any attempt to read it would cause a kernel oops (null pointer dereference
// or use-after-free). always clean up /proc entries on exit.
//
// proc_remove() removes the /proc entry and frees the associated kernel memory.
// the if (proc_entry) check guards against the edge case where proc_create
// failed during init but exit is still called (should not happen with our
// error handling, but defensive programming is good practice in kernel code).
static void __exit secret_target_exit(void)
{
    if (proc_entry) {
        proc_remove(proc_entry);
    }
    pr_info("secret_target: unloaded.\n");
}

// register the init and exit functions with the kernel module subsystem
// module_init: tells the kernel to call secret_target_init on insmod
// module_exit: tells the kernel to call secret_target_exit on rmmod
module_init(secret_target_init);
module_exit(secret_target_exit);