/*
 * flush_reload.h - Flush+Reload Side Channel
 *
 * CK (march 10): this header defines the primitives that make the entire
 * attack observable. the attack itself (tsx.h) makes the CPU speculatively
 * encode a secret byte into cache state. this file gives us the tools to
 * READ that cache state back out.
 *
 * the technique is called flush+reload and works in three steps:
 *   FLUSH  - evict all probe pages from cache so we start with a clean slate
 *   [gadget runs and encodes secret byte into one probe page - see tsx.h]
 *   RELOAD - time every probe page. the fast one reveals the secret byte.
 *
 * the fundamental observation: L3 cache hit takes ~40 cycles. DRAM access
 * takes ~250 cycles. these are different enough that rdtsc (hardware cycle
 * counter) can tell them apart. that timing difference is the entire side channel.
 *
 * this file defines:
 *   constants    - probe array sizing, default threshold
 *   inline asm   - cache_flush, read_tsc, mem_fence (performance critical, inlined)
 *   functions    - time_access, flush_probe_array, scan_probe_array_thresh,
 *                  calibrate_threshold (implemented in flush_reload.c)
 */

#ifndef FLUSH_RELOAD_H
#define FLUSH_RELOAD_H

#include <stdint.h>
#include <stddef.h>

// CACHE_HIT_THRESHOLD_DEFAULT - fallback threshold if calibration is skipped
//
// CK (march 10): on a typical bare-metal intel system:
//   L1 hit:  ~4 cycles
//   L2 hit:  ~12 cycles
//   L3 hit:  ~40 cycles
//   DRAM:    ~200-300 cycles
//
// 150 sits comfortably between L3 (~40) and DRAM (~250).
// anything below 150 = cache hit = someone accessed this address.
// anything above 150 = cache miss = nobody touched it since last flush.
//
// in a VM this breaks. the hypervisor intercepts rdtsc and adds 50-200
// extra cycles to every measurement. a real cache hit that took 40 cycles
// now appears to take 90-240 cycles. 150 is no longer a safe boundary.
// use calibrate_threshold() instead to measure the actual boundary on
// this specific machine. this constant is just the fallback.
#define CACHE_HIT_THRESHOLD_DEFAULT   150

// probe array sizing
//
// CK (march 10): the probe array has 256 pages, one per possible byte value.
// each page is 4096 bytes apart.
//
// WHY 4096 BYTES BETWEEN PAGES AND NOT 64 (cache line size)?
// because cache lines are 64 bytes. if pages were only 64 bytes apart,
// accessing page[5] and page[6] would land on the SAME cache line.
// when we scan, both would appear hot even though the gadget only touched one.
// false positive. 4096 byte spacing = each page on its own separate cache line.
// accessing page[42] brings in ONLY the cache line for page[42]. clean signal.
//
// total size: 256 * 4096 = 1MB. fits comfortably in L3 cache.
#define PROBE_ENTRIES         256
#define PROBE_PAGE_SIZE       4096
#define PROBE_SIZE            (PROBE_ENTRIES * PROBE_PAGE_SIZE)

// cache_flush - evict one cache line from ALL cache levels (L1, L2, L3)
//
// CK (march 11): clflush is an x86 instruction that takes an address and
// evicts the 64-byte cache line containing it from every level of the cache
// hierarchy. after this the next access to that address MUST go to DRAM.
//
// inline asm breakdown:
//   "clflush 0(%0)" - flush the cache line at address in register %0
//   : : "r"(addr)  - put addr into any general purpose register (%0)
//   : "memory"      - compiler barrier: do not reorder memory ops around this
//
// static inline: we call this 256 times in flush_probe_array(). inlining
// eliminates 256 function call overheads. worth it for a hot path.
static inline void cache_flush(volatile void *addr)
{
    asm volatile("clflush 0(%0)\n" : : "r"(addr) : "memory");
}

// read_tsc - read the CPU timestamp counter (cycles since boot)
//
// CK (march 11): rdtsc reads a 64-bit hardware register that increments
// every CPU clock cycle. on a 3.7 GHz machine it ticks 3.7 billion times
// per second. subtracting two readings gives elapsed cycles with nanosecond
// precision... enough to distinguish L3 hit (~40 cycles) from DRAM (~250).
//
// the result comes back split across two 32-bit registers:
//   EDX = high 32 bits  ("=d" constraint)
//   EAX = low 32 bits   ("=a" constraint)
// we combine: ((uint64_t)hi << 32) | lo = full 64-bit counter value.
//
// the "memory" clobber tells the compiler: rdtsc acts as a memory barrier,
// do not move loads/stores across it. without this the compiler might
// reorder our timed access outside the measurement window entirely.
//
// note: rdtsc is NOT serializing on its own. the CPU can still execute
// instructions out of order around it. we use mfence (mem_fence) in
// time_access() to fully bound the measurement window on both sides.
static inline uint64_t read_tsc(void)
{
    uint32_t lo, hi;
    asm volatile("rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

// mem_fence - full memory fence (mfence instruction)
//
// CK (march 11): mfence is a two-way serializing fence for memory operations.
// ALL loads and stores before mfence complete before ANY load or store after
// mfence starts. nothing sneaks past it in either direction.
//
// we need this around rdtsc calls in time_access() because:
//   without fence: CPU might start the timed load before the first rdtsc,
//                  or complete rdtsc before the load finishes. garbage timing.
//   with fence:    load is strictly bounded between the two rdtsc calls.
//
// mfence is expensive (~100 cycles) so we only use it in time_access()
// around measurements, not anywhere inside the attack hot loop itself.
static inline void mem_fence(void)
{
    asm volatile("mfence" ::: "memory");
}

// time_access - time a single memory access, return elapsed cycles
//
// CK (march 11): wraps a load with mfence + rdtsc on both sides to get
// an accurate cycle count for that one access. see flush_reload.c for
// the full implementation and explanation.
//
// returns < ~100 cycles for cache hit, > ~150 cycles for DRAM access.
// the exact boundary depends on the machine - use calibrate_threshold().
uint64_t time_access(volatile uint8_t *addr);

// flush_probe_array - evict all 256 probe pages from all cache levels
//
// CK (march 12): called at the start of every single byte attempt.
// ensures a completely cold probe array before the gadget runs so that
// only the page the gadget touches will be hot during the scan.
// see flush_reload.c for full explanation including why mem_fence at end.
void flush_probe_array(volatile uint8_t *probe_array);

// scan_probe_array_thresh - find which probe page is in cache
//
// CK (march 12): the RELOAD step. scans all 256 pages in RANDOM ORDER
// (fisher-yates shuffle to defeat the hardware prefetcher) and returns
// the index of the first page below threshold = the secret byte value.
// returns -1 if no page was below threshold (race lost this round, retry).
// see flush_reload.c for full explanation of the shuffle and why it matters.
int scan_probe_array_thresh(volatile uint8_t *probe_array, int threshold);

// scan_probe_array - convenience wrapper using the default threshold
//
// CK (march 12): uses CACHE_HIT_THRESHOLD_DEFAULT (150 cycles).
// fine for bare metal. for VM use, call calibrate_threshold() first and
// pass the result to scan_probe_array_thresh() directly instead.
static inline int scan_probe_array(volatile uint8_t *probe_array)
{
    return scan_probe_array_thresh(probe_array, CACHE_HIT_THRESHOLD_DEFAULT);
}

// calibrate_threshold - measure actual cache hit/miss timing on this machine
//
// CK (march 13): allocates a fresh page, takes 200 measurements of cache
// miss (clflush then access) and 200 measurements of cache hit (access
// while still hot), computes medians of both, returns a threshold 60% of
// the way from hit median to miss median.
//
// WHY MEDIAN NOT MEAN?
// timing has long tails. occasional OS interrupts add thousands of cycles
// to one sample. mean gets dragged toward those outliers. median ignores
// them... it is just the middle value after sorting. much more stable.
//
// WHY 60% NOT 50%?
// threshold too low: miss some real hits, retry more, just slower.
// threshold too high: count noise as hits, WRONG BYTE recovered.
// conservative bias (toward miss side) is safer. slower is recoverable.
// wrong byte is not.
//
// typical values:
//   bare-metal intel:  80-150 cycles
//   virtualbox:        150-300 cycles
//   nested VM:         200-500 cycles
//
// call once at startup, pass the result to every scan_probe_array_thresh call.
int calibrate_threshold(void);

#endif // FLUSH_RELOAD_H