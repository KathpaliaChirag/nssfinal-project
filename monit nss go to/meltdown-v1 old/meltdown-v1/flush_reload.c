/*
 * flush_reload.c — Flush+Reload Implementation (v1)
 *
 * CK: same primitives as v0 plus calibrate_threshold(). the calibration
 * is the key new piece for running reliably in a VM environment.
 */

#include "flush_reload.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/* time one memory access */
uint64_t time_access(volatile uint8_t *addr)
{
    uint64_t start, end;
    volatile uint8_t dummy;

    mem_fence();
    start = read_tsc();
    dummy = *addr;
    mem_fence();
    end   = read_tsc();

    (void)dummy;
    return end - start;
}

/* flush entire probe array */
void flush_probe_array(volatile uint8_t *probe_array)
{
    int i;
    for (i = 0; i < PROBE_ENTRIES; i++) {
        cache_flush(&probe_array[i * PROBE_PAGE_SIZE]);
    }
    mem_fence();
}

/* scan probe array with explicit threshold parameter */
int scan_probe_array_thresh(volatile uint8_t *probe_array, int threshold)
{
    int order[PROBE_ENTRIES];
    int i;

    /* Fisher-Yates shuffle */
    for (i = 0; i < PROBE_ENTRIES; i++) {
        order[i] = i;
    }
    for (i = PROBE_ENTRIES - 1; i > 0; i--) {
        int j   = rand() % (i + 1);
        int tmp  = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }

    for (i = 0; i < PROBE_ENTRIES; i++) {
        int idx = order[i];
        volatile uint8_t *target = &probe_array[idx * PROBE_PAGE_SIZE];
        if (time_access(target) < (uint64_t)threshold) {
            return idx;
        }
    }

    return -1;
}

/* -------------------------------------------------------------------------
 * threshold auto-calibration
 * ------------------------------------------------------------------------- */

/*
 * comparison function for qsort (uint64_t ascending)
 *
 * CK: we sort the timing samples to find the median. qsort needs a
 * comparator that returns negative / zero / positive.
 */
static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    if (va < vb) return -1;
    if (va > vb) return  1;
    return 0;
}

/*
 * compute median of an array of uint64_t (array is modified — sorted in place)
 */
static uint64_t median_u64(uint64_t *arr, int n)
{
    qsort(arr, (size_t)n, sizeof(uint64_t), cmp_u64);
    if (n % 2 == 0) {
        return (arr[n/2 - 1] + arr[n/2]) / 2;
    }
    return arr[n/2];
}

/*
 * auto-calibrate the cache hit threshold
 *
 * CK: we need a page for the calibration measurements. using mmap with
 * MAP_ANONYMOUS gives us a fresh physical page guaranteed not to be
 * in any cache (it hasn't been accessed yet after allocation).
 *
 * we first touch it (fault in the physical page), then run the measurement loop.
 *
 * why 200 samples? enough to get a stable median even with VM noise,
 * not so many that calibration takes a noticeable amount of time.
 */
int calibrate_threshold(void)
{
    const int N = 200;

    uint64_t *miss_times;
    uint64_t *hit_times;
    uint64_t  median_miss, median_hit;
    int       result;
    int       i;

    /* allocate one page for timing measurements */
    volatile uint8_t *page = (volatile uint8_t *)mmap(
        NULL, PROBE_PAGE_SIZE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1, 0
    );
    if (page == MAP_FAILED) {
        return CACHE_HIT_THRESHOLD_DEFAULT;
    }

    /* fault the page in */
    *page = 1;

    miss_times = (uint64_t *)malloc((size_t)N * sizeof(uint64_t));
    hit_times  = (uint64_t *)malloc((size_t)N * sizeof(uint64_t));

    if (!miss_times || !hit_times) {
        free(miss_times);
        free(hit_times);
        munmap((void *)page, PROBE_PAGE_SIZE);
        return CACHE_HIT_THRESHOLD_DEFAULT;
    }

    for (i = 0; i < N; i++) {
        /* measure a CACHE MISS: flush then immediately time the reload */
        cache_flush(page);
        mem_fence();
        miss_times[i] = time_access(page);

        /* measure a CACHE HIT: page is now hot from the miss measurement */
        mem_fence();
        hit_times[i] = time_access(page);
    }

    median_miss = median_u64(miss_times, N);
    median_hit  = median_u64(hit_times,  N);

    free(miss_times);
    free(hit_times);
    munmap((void *)page, PROBE_PAGE_SIZE);

    /*
     * CK: threshold = midpoint between median hit and median miss.
     * slight bias toward the miss side (60/40 split instead of 50/50) to
     * reduce false positives — it's better to miss a few cache hits than
     * to report noise as hits, which would corrupt the attack results.
     */
    result = (int)(median_hit + (median_miss - median_hit) * 60 / 100);

    return result;
}
