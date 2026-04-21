/*
 * kaslr.h — KASLR Derandomization for Meltdown
 *
 * CK: KASLR (Kernel Address Space Layout Randomization) was enabled by
 * default in Linux 4.12. before that, the kernel always loaded at fixed
 * virtual addresses and our hardcoded 0xffff880000000000 just worked.
 *
 * with KASLR, the direct-physical map (the region where the kernel maps
 * all of physical RAM) is offset by a random amount. we need to find the
 * actual base before we can dump physical memory.
 *
 * the paper's approach (Section 5.2, "Dealing with KASLR"):
 *   - KASLR entropy for the direct-physical map is only 40 bits
 *   - but the offset is 1GB-aligned (architecture constraint)
 *   - so there are at most 2^40 / 2^30 = 1024 possible positions
 *   - the paper says for 8GB RAM, test in 8GB steps → 128 tests max
 *   - as soon as we get a readable byte at a candidate address, we found it
 *
 * we implement a slightly more thorough scan: try every 1GB position starting
 * from the canonical base, stop at the first address that returns a valid byte.
 *
 * paper reference: Section 5.2 (Dealing with KASLR), Appendix A.2.1
 */

#ifndef KASLR_H
#define KASLR_H

#include <stdint.h>
#include "flush_reload.h"

/*
 * canonical direct-physical map base (no KASLR / KASLR offset = 0)
 *
 * CK: on x86-64 Linux, the kernel maps all of physical RAM starting at
 * this virtual address. physical address 0x0 is at this VA, physical
 * address 0x1000 is at this VA + 0x1000, and so on.
 *
 * the physical address of the start of DRAM is typically 0x1000000 (16MB)
 * because the first 16MB is used for legacy hardware. but physical address
 * 0x0 still maps there (it's just usually zero-page or BIOS stuff).
 */
#define LINUX_DIRECT_MAP_DEFAULT    0xffff880000000000ULL

/*
 * KASLR scan parameters.
 *
 * CK: the Linux KASLR implementation for the direct-physical map uses
 * 1GB granularity within a 64GB range starting from the default base.
 * so we scan 64 candidates max in 1GB steps.
 *
 * for the paper's "8GB step" scan: you'd test 8 positions per step
 * which is faster but might miss the base if RAM < 8GB. our 1GB scan
 * is slower (max 64 probes) but more reliable.
 */
#define KASLR_STEP_SIZE             0x40000000ULL   /* 1 GB */
#define KASLR_MAX_CANDIDATES        64

/*
 * try to find the direct-physical map base address
 *
 * scans from LINUX_DIRECT_MAP_DEFAULT in KASLR_STEP_SIZE steps,
 * attempting to read one byte from each candidate.
 * returns the first address where Meltdown successfully reads a byte,
 * or 0 if not found within KASLR_MAX_CANDIDATES attempts.
 *
 * note: returns 0 on "not found" because 0 is never a valid kernel
 * virtual address on x86-64 (the bottom half of the VA space is user).
 */
uint64_t kaslr_find_direct_map(uint8_t *probe_array);

/*
 * try to read the direct-physical map base from /proc/kallsyms
 *
 * CK: if kptr_restrict=0 (which provision.sh sets), we can read
 * kernel symbol addresses directly from /proc/kallsyms. much faster
 * than the brute-force scan. we look for "page_offset_base" which is
 * the kernel variable holding the direct-physical map base address.
 *
 * returns the base address, or 0 if not found (kptr_restrict != 0,
 * or symbol not present in older kernels).
 *
 * paper reference: Appendix A.2.1 (de-randomizing the direct-physical map)
 */
uint64_t kaslr_read_from_kallsyms(void);

#endif /* KASLR_H */
