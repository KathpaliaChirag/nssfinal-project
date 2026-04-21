/*
 * meltdown.h — Meltdown Attack Interface
 *
 * CK: this is where everything comes together. the flush+reload primitive
 * (flush_reload.h) gives us a way to observe the cache. now we need to get
 * something secret INTO the cache without "officially" accessing it.
 *
 * Meltdown does exactly that by exploiting the gap between when the CPU
 * executes instructions (speculatively, out-of-order) and when it checks
 * whether those instructions were actually allowed to execute.
 *
 * the three steps from the paper (Section 5.1):
 *
 *   Step 1: load a byte from a kernel address into a register.
 *           this is illegal — the CPU will raise an exception.
 *           but before the exception is processed...
 *
 *   Step 2: the out-of-order engine keeps running. it uses the secret
 *           byte to index into our probe array: probe_array[secret * 4096].
 *           that access loads one specific probe array page into cache.
 *           the pipeline is then flushed (exception processed, everything
 *           rolled back architecturally), but the cache state PERSISTS.
 *
 *   Step 3: we use Flush+Reload (flush_reload.h) to find which probe array
 *           page got cached. that index IS the secret byte.
 *
 * the key insight: architectural state is rolled back on exception, but
 * microarchitectural state (cache contents) is NOT. that asymmetry is
 * the entire vulnerability.
 *
 * paper reference: CVE-2017-5754, USENIX Security 2018
 *                  Lipp et al., "Meltdown: Reading Kernel Memory from User Space"
 */

#ifndef MELTDOWN_H
#define MELTDOWN_H

#include <stdint.h>
#include <stddef.h>
#include "flush_reload.h"

/*
 * CK: how many times to retry reading a single byte.
 *
 * the "zero-bias" problem (paper Section 5.2): the out-of-order execution
 * window is a race condition. when the race is lost, the secret byte appears
 * to be 0x00 (either because the CPU assumed zero for a stalled load, or
 * because the exception fired before the transient load completed).
 *
 * the paper measured that on i5-6200U, about 5.25% of reads incorrectly
 * return 0 without a retry loop, dropping to 0.67% with retries.
 *
 * 1000 retries with early exit on confidence gives us high accuracy without
 * waiting the full loop if we get confident early.
 */
#define MAX_RETRIES           1000

/*
 * CK: confidence threshold — how many times we need to see the same byte
 * value before we trust it. think of it as majority voting across retries.
 *
 * 3 is enough in practice: the signal from a genuine cache hit is clear
 * and repeatable, while noise rarely produces the same wrong value 3 times
 * in a row. higher values = more accurate, lower = faster.
 */
#define CONFIDENCE_THRESHOLD  3

/*
 * allocate and initialize the probe array, install SIGSEGV handler
 *
 * CK: must be called once before any meltdown_read_*() calls.
 * we use mmap (not malloc) because:
 *   1. guaranteed page alignment — critical for probe array indexing
 *   2. MAP_ANONYMOUS ensures fresh physical pages, no aliases
 *   3. we can touch each page to fault them in (no demand-paging surprises
 *      in the middle of timing-sensitive Flush+Reload measurements)
 *
 * returns: pointer to the 1MB probe array, or NULL on failure
 */
uint8_t *meltdown_init(void);

/* free the probe array */
void meltdown_cleanup(uint8_t *probe_array);

/*
 * attempt to read one byte from target_addr using Meltdown
 *
 * target_addr: any virtual address (typically a kernel address)
 * probe_array: the array from meltdown_init()
 *
 * returns: 0-255 (the byte value), or -1 if the read failed
 *
 * CK: "failed" can mean several things:
 *   (a) KPTI/KAISER is active — kernel address not mapped in user page tables
 *       at all, so there's nothing for the out-of-order engine to speculatively
 *       load. the whole attack relies on the kernel being mapped (but protected).
 *   (b) race condition consistently lost — exception fired before transient
 *       instructions had time to encode the secret. can happen on AMD, ARM,
 *       or Intel with microcode mitigations.
 *   (c) uncached memory — if the target isn't in any cache level, the load
 *       is too slow and the race window closes before transient exec completes.
 *
 * paper reference: Section 5.1 (Attack Description), Section 5.2 (Optimizations)
 */
int meltdown_read_byte(uint64_t target_addr, uint8_t *probe_array);

/*
 * read len bytes starting at target_addr
 *
 * fills output buffer with leaked bytes.
 * bytes that could not be read are set to 0xFF (our "unknown" marker,
 * matching the paper's "XX" notation in Listing 3 and 4).
 *
 * returns: number of bytes successfully read (non-0xFF bytes)
 */
size_t meltdown_read_buffer(uint64_t target_addr,
                            uint8_t  *output,
                            size_t    len,
                            uint8_t  *probe_array);

/*
 * self-test: verify that the Flush+Reload primitive works on this machine
 *
 * CK: this does NOT test the actual Meltdown attack. it's a pure user-space
 * test of the side channel itself. we write a known value into a buffer,
 * manually perform the probe array encoding (regular access, no transient
 * execution), then scan to see if we can recover the value.
 *
 * if this passes: the measurement primitive (CACHE_HIT_THRESHOLD, timing,
 * clflush) is working correctly on this CPU. the Meltdown attack might work.
 *
 * if this fails: CACHE_HIT_THRESHOLD needs tuning. try adjusting it in
 * flush_reload.h — increase if getting misses, decrease for false positives.
 *
 * returns: 1 if all test values recovered correctly, 0 if any failed
 */
int selftest_flush_reload(uint8_t *probe_array);

#endif /* MELTDOWN_H */
