/*
 * flush_reload.h — Flush+Reload Side Channel (v1)
 *
 * CK: same as v0 with one important addition — threshold auto-calibration.
 *
 * in v0 we hardcoded CACHE_HIT_THRESHOLD = 150 cycles. that works on
 * most bare-metal Intel systems. but in a VM, the timing is different:
 *   - VirtualBox with rdtsc interception adds variable overhead (~50-200 cycles)
 *   - virtualized L3 cache may have different latency characteristics
 *   - load on the host machine introduces timing noise
 *
 * v1 adds calibrate_threshold() which measures actual cache-hit and cache-miss
 * latencies on the current machine/VM and computes an appropriate threshold.
 * call this once at startup and use the returned value instead of the hardcoded one.
 *
 * the hardcoded default is kept as a fallback in case calibration is skipped.
 */

#ifndef FLUSH_RELOAD_H
#define FLUSH_RELOAD_H

#include <stdint.h>
#include <stddef.h>

/*
 * default threshold — fallback if calibration is not run.
 * 150 cycles is reasonable for bare-metal Intel (L3 hit ~40 cycles, DRAM ~250).
 * for VMs, calibration will typically return a higher value (200-400 cycles).
 */
#define CACHE_HIT_THRESHOLD_DEFAULT   150

/*
 * probe array sizing — same as v0, no change needed here.
 * 256 entries × 4096 bytes = 1MB, one page per possible byte value.
 */
#define PROBE_ENTRIES         256
#define PROBE_PAGE_SIZE       4096
#define PROBE_SIZE            (PROBE_ENTRIES * PROBE_PAGE_SIZE)

/* evict a cache line from all cache levels */
static inline void cache_flush(volatile void *addr)
{
    asm volatile("clflush 0(%0)\n" : : "r"(addr) : "memory");
}

/* read cycle counter */
static inline uint64_t read_tsc(void)
{
    uint32_t lo, hi;
    asm volatile("rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

/* full memory fence */
static inline void mem_fence(void)
{
    asm volatile("mfence" ::: "memory");
}

/* time a single memory access, return elapsed cycles */
uint64_t time_access(volatile uint8_t *addr);

/* flush all 256 probe array pages from cache */
void flush_probe_array(volatile uint8_t *probe_array);

/*
 * scan probe array for the cached page, return its index (= secret byte)
 * returns -1 if no cache hit detected
 * uses the provided threshold instead of the hardcoded default
 */
int scan_probe_array_thresh(volatile uint8_t *probe_array, int threshold);

/* scan with default threshold (CACHE_HIT_THRESHOLD_DEFAULT) */
static inline int scan_probe_array(volatile uint8_t *probe_array)
{
    return scan_probe_array_thresh(probe_array, CACHE_HIT_THRESHOLD_DEFAULT);
}

/*
 * auto-calibrate the cache hit threshold for this machine/VM
 *
 * CK: the algorithm:
 *   1. allocate a fresh page
 *   2. measure a cache MISS: clflush then immediately time the access
 *   3. measure a cache HIT: access again (it's now in L1/L2) and time it
 *   4. repeat N times, take medians (median is robust against outliers)
 *   5. threshold = midpoint between median miss and median hit times
 *
 * returns the calibrated threshold in cycles.
 * typically: bare-metal 80-150, VirtualBox 150-300, nested VM 200-500.
 *
 * CK: we use median not mean because timing measurements have long tails
 * (occasional OS interrupts, cache evictions by other processes). the mean
 * gets pulled toward these outliers; the median is much more stable.
 */
int calibrate_threshold(void);

#endif /* FLUSH_RELOAD_H */
