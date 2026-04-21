/*
 * kaslr.h - KASLR Derandomization for Meltdown
 *
 * CK (march 13): before we can read kernel memory we need to know WHERE
 * kernel memory is. this file defines the constants and functions for
 * finding that out.
 *
 * some context you need first:
 *
 * the linux kernel maps ALL of physical RAM into its own virtual address
 * space. this is called the DIRECT-PHYSICAL MAP. it means:
 *   physical address 0x0     -> kernel virtual (base + 0x0)
 *   physical address 0x1000  -> kernel virtual (base + 0x1000)
 *   ... and so on for every byte of RAM
 *
 * this is how the kernel can access any physical address without needing
 * to set up individual page table mappings each time.
 *
 * before linux 4.12, the direct-physical map ALWAYS started at the same
 * address: 0xffff880000000000. every system, every boot, same address.
 * you could hardcode it and it just worked.
 *
 * linux 4.12 (2017) added KASLR for the direct-physical map. at boot,
 * the kernel picks a random offset and adds it to the base. the offset
 * is stored in a kernel variable called page_offset_base.
 *
 * BUT KASLR has a critical weakness: the offset is always 1GB-aligned.
 * meaning the base is always DEFAULT + N * 1GB for some random N.
 * with a max of 64 candidates to try, we can brute force it quickly.
 *
 * two bypass strategies implemented in kaslr.c:
 *   1. read page_offset_base from /proc/kallsyms (fast, needs kptr_restrict=0)
 *   2. brute force: try each 1GB candidate with meltdown until one reads (slow)
 *
 * paper reference: section 5.2 (dealing with KASLR), appendix A.2.1
 */

#ifndef KASLR_H
#define KASLR_H

#include <stdint.h>
#include "flush_reload.h"

// LINUX_DIRECT_MAP_DEFAULT - the canonical direct-physical map base
//
// CK (march 13): on x86-64 linux, this is where the direct-physical map
// starts when KASLR is disabled or has zero offset applied. physical
// address 0x0 maps to this virtual address. physical 0x1000 maps to
// this + 0x1000. etc.
//
// on kernels < 4.12 (no KASLR for direct-physical map): this is always
// the correct base. hardcode it and go.
//
// on kernels >= 4.12 (KASLR enabled): this is just the STARTING POINT
// for our scan. the real base is this + N * 1GB for some unknown N.
// we find N by probing with meltdown or reading /proc/kallsyms.
//
// the ULL suffix = unsigned long long = ensures this is treated as a
// 64-bit value even on systems where long is 32-bit.
#define LINUX_DIRECT_MAP_DEFAULT    0xffff880000000000ULL

// KASLR_STEP_SIZE - granularity of KASLR randomization (1 GB)
//
// CK (march 13): linux KASLR for the direct-physical map uses 1GB aligned
// offsets. this is an architecture constraint... the x86-64 page table
// supports 1GB huge pages, and the direct-physical map uses them for
// efficiency. so the base is ALWAYS aligned to 1GB boundaries.
//
// 1GB = 2^30 bytes = 0x40000000.
// this means we only need to try: DEFAULT, DEFAULT+1GB, DEFAULT+2GB...
// at most 64 candidates to check every possible position.
#define KASLR_STEP_SIZE             0x40000000ULL

// KASLR_MAX_CANDIDATES - how many 1GB offsets to try before giving up
//
// CK (march 13): linux KASLR for the direct-physical map has at most
// 64 possible positions (64GB range / 1GB step = 64 candidates).
// after 64 failed probes, KPTI is almost certainly active and blocking us.
#define KASLR_MAX_CANDIDATES        64

// kaslr_read_from_kallsyms - get direct-physical map base from /proc/kallsyms
//
// CK (march 13): /proc/kallsyms lists every kernel symbol with its current
// virtual address. "page_offset_base" is the kernel variable holding the
// current randomized base of the direct-physical map. if we can read it,
// we get the answer instantly without any brute forcing.
//
// requires kptr_restrict=0. our lab machine sets this via provision.sh.
// kptr_restrict=1 or 2 blocks unprivileged access to kernel addresses.
//
// returns the base address on success.
// returns 0 if not found (kptr_restrict blocks access, or kernel < 4.12
// where page_offset_base does not exist as a symbol).
// caller checks for 0 and falls back to kaslr_find_direct_map() if needed.
uint64_t kaslr_read_from_kallsyms(void);

// kaslr_find_direct_map - brute force the direct-physical map base with meltdown
//
// CK (march 13): fallback when /proc/kallsyms is not readable.
// we use meltdown_read_byte() to probe each 1GB candidate address.
//
// the logic: if a candidate address IS the correct direct-physical map base,
// then physical address 0x0 is mapped there. physical address 0x0 always
// has data (x86 BIOS/UEFI structures, interrupt vectors, etc.). meltdown
// can read it. meltdown_read_byte() returns a valid byte (not -1).
//
// if the candidate is WRONG, that virtual address is either unmapped or
// points to something our meltdown cannot read consistently. read_byte
// returns -1 after exhausting retries.
//
// so we try DEFAULT, DEFAULT+1GB, DEFAULT+2GB... first valid read = found it.
//
// returns the base address when found.
// returns 0 if all KASLR_MAX_CANDIDATES probes failed (KPTI likely active).
// 0 is safe as "not found" because 0 is never a valid kernel virtual address
// on x86-64 (bottom half of VA space = user space, top half = kernel).
uint64_t kaslr_find_direct_map(uint8_t *probe_array);

#endif // KASLR_H