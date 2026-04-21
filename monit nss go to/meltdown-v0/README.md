                                 
# Meltdown v0 — Full Paper Implementation

**SIL765: Networks & System Security, Semester 2, 2025-26**
**Chirag Kathpalia (2025MCS2098) · Monit Vaghela (2025MCS2117)**

Based on: Lipp et al., *"Meltdown: Reading Kernel Memory from User Space"*,
USENIX Security 2018 · CVE-2017-5754

---

## So what is this

This is a full from-scratch implementation of the Meltdown attack. Not a wrapper around
someone else's binary, not a toy snippet — an actual implementation that starts from the
same place the paper starts: a `clflush` instruction and a timing measurement. Everything
built up from there.

The goal of v0 is to get the base implementation working and understand every single piece
of it. No shortcuts, no magic numbers without explanation.

---

## The Mental Model — what Meltdown actually exploits

So at its core, Meltdown exploits a gap between two things the CPU does at different speeds:

1. **Permission checking** — verifying whether a memory address is actually accessible
   to the currently running privilege level (user space vs kernel). This involves reading
   the page table entries and checking the supervisor bit.

2. **Executing subsequent instructions** — modern CPUs don't wait around for slow operations
   to complete. while the permission check and memory fetch are happening, the CPU is already
   executing the instructions that come after, speculatively, out of order.

The problem is that these two things are not synchronized. The CPU speculatively loads the
data from the kernel address into a register AND executes subsequent instructions using that
data... before it has confirmed that the current process is allowed to read that address.

When the confirmation finally arrives (answer: no, you're not allowed), the CPU raises an
exception, flushes the pipeline, and rolls back all the register values. Architecturally,
nothing happened. Correct behavior at the ISA level.

But here's the catch — **the cache state is not rolled back.**

Those speculative instructions that ran for a brief moment? They accessed memory. And memory
accesses leave traces in the cache. The cache state persists even after the architectural
rollback. And we can measure the cache state from user space using nothing more exotic than
a `clflush` instruction and a cycle counter.

That's it. That's the whole thing.

---

## The Three Steps (from Paper Section 5.1)

The paper describes Meltdown as three steps. This is exactly what `meltdown_read_byte()`
implements:

### Step 1 — Read the secret byte from kernel memory

```asm
movb (%[target]), %al
```

Load one byte from a kernel address into `al`. This will raise `SIGSEGV` eventually — but
not instantly. The CPU starts executing subsequent instructions speculatively while the
permission check is still in-progress.

### Step 2 — Encode the secret into the cache (the covert channel transmit)

```asm
shlq $12, %rax        ; multiply the byte value by 4096 (page size)
jz   retry            ; if zero, retry (zero-bias mitigation)
movq (%[probe], %rax, 1), %rbx   ; access probe_array[secret * 4096]
```

This is the transient instruction sequence. It runs out-of-order before the exception fires.
The `movq` loads one page of `probe_array` into L3 cache — specifically, the page
corresponding to the secret byte value. When the exception fires and the pipeline is flushed,
`rbx` is rolled back. The cached page is not.

### Step 3 — Recover the secret via Flush+Reload (the covert channel receive)

Scan all 256 pages of `probe_array`. Time each access. The one that's fast (cache hit) was
the one the transient instruction loaded. Its index is the secret byte value.

---

## How We Built It — Component by Component

### Component 1: The Measurement Primitive (flush_reload.h / flush_reload.c)

The first thing we needed was a way to observe the cache from user space. Before we even
think about kernel memory, we need to answer: "was this address recently accessed?"

The answer comes from `clflush` and `rdtsc`:

```c
/* evict the address from all cache levels */
asm volatile("clflush 0(%0)" : : "r"(addr) : "memory");

/* then time how long the next access takes */
start = rdtsc();
dummy = *addr;
end   = rdtsc();
/* fast (~50 cycles) = was cached. slow (~250 cycles) = wasn't. */
```

The timing gap between an L3 cache hit and a DRAM access is huge and very reliable on
Intel hardware. We settle on 150 cycles as the threshold (configurable in `flush_reload.h`).

**The probe array** is where the covert channel lives. 256 entries × 4096 bytes = 1MB.
Each of the 256 possible byte values gets its own page. Why 4096 bytes between entries?
Because the hardware prefetcher won't cross page boundaries (Intel Optimization Manual).
Without page spacing, a cache hit on entry N might bring entry N+1 into cache too, giving
false positives.

We scan in a random order (Fisher-Yates shuffle in `scan_probe_array()`) to avoid a subtle
timing artifact where scanning sequentially makes later entries appear slower due to
accumulated measurement time from earlier entries.

### Component 2: Exception Handling (inside meltdown.c)

Reading a kernel address from user space causes `SIGSEGV`. We can't just let the program
crash — we need to survive the fault and probe the array afterward.

The approach: `sigsetjmp` / `siglongjmp`.

```c
/* install handler */
sigaction(SIGSEGV, &sa, NULL);

/* save CPU state */
if (sigsetjmp(jump_buffer, 1) == 0) {
    /* execute the transient instruction sequence */
    asm volatile( ... );
}
/* SIGSEGV fires → handler calls siglongjmp → we land here */
/* probe the array now */
```

The `savemask=1` argument to `sigsetjmp` is important — it saves and restores the signal
mask. Without it, `SIGSEGV` would stay blocked after `siglongjmp` and we couldn't catch
subsequent exceptions. We'd get one read and then crash on the second.

The paper also describes exception suppression using Intel TSX (hardware transactional
memory) which completely hides the exception. That's faster but hardware-specific. We use
the SIGSEGV approach in v0 — it works on any Linux system, just slower.

### Component 3: The Transient Instruction Sequence (meltdown.c:meltdown_read_byte)

This is Paper Listing 2, translated to AT&T syntax for GCC inline asm. The full sequence:

```c
asm volatile (
    "xorq %%rax, %%rax\n\t"          /* clear rax */
    "1:\n\t"
    "movb (%[target]), %%al\n\t"     /* ILLEGAL LOAD — kernel byte into al */
    "shlq $12, %%rax\n\t"           /* rax = al * 4096 */
    "jz 1b\n\t"                      /* retry if zero (zero-bias fix) */
    "movq (%[probe], %%rax, 1), %%rbx\n\t"  /* cache probe_array[secret * 4096] */
    :
    : [target] "r" (target_addr), [probe] "r" (probe_array)
    : "rax", "rbx", "memory"
);
```

The `"memory"` clobber is critical — it prevents the compiler from reordering the probe
array flush (which happens before this block) with the asm itself.

### Component 4: The Retry Loop and Zero-Bias Mitigation

The paper (Section 5.2) observed that the illegal `movb` frequently returns 0 instead of
the actual secret value. This happens because:
- The race condition was lost (exception fired before data arrived)
- The CPU speculatively assumed 0 for the stalled load

The `jz 1b` instruction inside the transient sequence retries the load if it gets 0. But
the loop itself races against the exception — it terminates either by reading a non-zero
value or by the SIGSEGV arriving.

Outside the asm, we also run `MAX_RETRIES` outer attempts per byte, accumulating scores
in an array and using majority voting (`CONFIDENCE_THRESHOLD = 3`). This makes the read
much more robust against noise.

### Component 5: The Full Read Loop (meltdown_read_buffer)

With `meltdown_read_byte` working, reading multiple bytes is just iteration. Unknown bytes
(failed reads) get `0xFF` as a marker — matching the paper's `XX` notation in the memory
dump listings (see Paper Listings 3 and 4).

---

## What the Paper Achieves vs What v0 Achieves

| Metric | Paper (i7-8700K, TSX) | v0 (exception handling) |
|--------|----------------------|------------------------|
| Max read rate | 503 KB/s | ~10-50 KB/s (estimate) |
| Error rate | 0.003% | ~1-5% |
| Exception method | Intel TSX | SIGSEGV + siglongjmp |
| Zero-bias | asm retry + TSX | asm retry + outer loop |

The performance gap is expected. TSX (Transactional Synchronization Extensions) suppresses
the exception entirely without trapping into the kernel, so there's no SIGSEGV overhead per
byte. v0 pays that overhead every single read. That's the main thing to optimize in v1.

---

## File Structure

```
meltdown-v0/
├── README.md           this file
├── Makefile            build system (see notes on -O0, -no-pie)
├── flush_reload.h      Flush+Reload side channel — declarations + inline primitives
├── flush_reload.c      time_access(), flush_probe_array(), scan_probe_array()
├── meltdown.h          Meltdown attack interface
└── meltdown.c          meltdown_init(), meltdown_read_byte(), selftest_flush_reload()
    main.c              demonstration entry point
```

---

## Building and Running

**Requirements:**
- Linux x86-64 (this is a hardware attack, Linux-specific APIs)
- GCC with inline asm support
- A system where `clflush` is available from user space (standard on x86)
- For the actual Meltdown demo: an unpatched kernel without KPTI
  (kernel < 4.15, or KPTI disabled with `nopti` boot parameter)

```bash
# build
make

# run the self-test only (no kernel address reads — safe on any system)
./meltdown --selftest-only

# run the full demo (attempts to read kernel memory)
./meltdown

# check if your system is vulnerable before running
make check-vuln

# read a specific kernel address (once you have it from /proc/kallsyms)
sudo cat /proc/kallsyms | grep page_offset_base
./meltdown --addr 0x<address_from_kallsyms> --len 256

# inspect the compiled transient instruction sequence
make disasm
```

---

## What to Expect When You Run It

**On an unpatched system (no KPTI):**

The self-test will pass (side channel working). The demo will show a hex dump of physical
memory starting at address 0. You'll see actual bytes — often the first bytes of the Linux
kernel image or boot data. Error rate should be low, most bytes should be readable.

**On a patched system (KPTI active, modern kernel):**

The self-test will pass (Flush+Reload still works in user space). The demo will show all
`XX` bytes — nothing leaked. This is KPTI working exactly as intended: the kernel is not
mapped in the user-space page tables at all, so there's nothing for the speculative load
to actually load. The race condition has nothing to race over.

**In a VM:**

Timing thresholds might need adjustment. VM exits add variable latency to `rdtsc` measurements
which can make cache hits and misses harder to distinguish. Try adjusting `CACHE_HIT_THRESHOLD`
in `flush_reload.h` — increase it to account for the added VM overhead.

---

## The Zero-Bias Problem (Paper Section 5.2)

This is subtle and worth understanding. The paper observed that on Intel CPUs, the illegal
`movb` frequently returns 0 even when the actual secret byte is not 0. Two possible reasons:

1. The memory load is "masked out" by a failed permission check — the CPU returns a default
   value of 0 instead of the actual loaded data.

2. The CPU speculatively assumes 0 for the stalled load (load lookahead prefetch behavior,
   referenced in the paper as US Patent 20060149935).

Either way: reading a `0` from the side channel doesn't tell you the secret byte IS 0.
It might just be noise. Our implementation handles this at two levels:

- **Inside the asm**: `jz 1b` retries if `al == 0`. The loop races against the exception.
- **Outside the asm**: byte value 0 is explicitly excluded from the scoring accumulation.
  If nothing else scores, we return -1 (unknown). The outer caller marks it `0xFF`.

The paper reports: without retry loop ~5.25% false zeros. With retry loop ~0.67%. Using
Intel TSX reduces it further to ~0.008%.

---

## Why We Used -O0

This is worth explaining explicitly because it seems wrong at first.

With `-O2` or higher, the compiler might eliminate the probe array access in the transient
sequence because from the compiler's perspective, loading `probe_array[secret * 4096]` into
`rbx` and never using `rbx` is a dead computation. The compiler would be correct to remove
it architecturally. But that access is the ENTIRE POINT — its only purpose is the
microarchitectural side effect (loading a cache line). The compiler has no concept of
"intentional side effects in the cache", so it would optimize away exactly the instruction
we need.

Using inline asm with `"memory"` clobber prevents reordering, but `-O0` ensures the
surrounding code isn't rearranged either. For a v1 we could mark things more carefully
and use `-O2` safely, but for v0 `-O0` is the safe choice.

---

## The Countermeasure — KPTI / KAISER

The paper's Section 7.2 discusses KAISER (Kernel Address Isolation to have Side-channels
Efficiently Removed), which was later merged into Linux as KPTI (Kernel Page-Table Isolation).

The fix is conceptually simple: **don't map the kernel in the user-space page tables at all.**

Without KPTI: the kernel IS mapped in every process's address space. It's marked non-accessible
(supervisor bit set), but it's there. So when the CPU speculatively loads a kernel byte, it
can actually find the physical address via the page table. The data loads. The cache gets
populated. Meltdown works.

With KPTI: when running in user space, the kernel's virtual addresses aren't even in the
page tables. There's no physical address to resolve. The speculative load has nowhere to go.
The race condition can't be won because there's nothing to race over.

The cost: every syscall and interrupt now requires a page table switch (CR3 register write),
which is expensive (TLB flush unless PCIDs are used). The paper mentions this overhead but
doesn't quantify it deeply — that's one of our proposed extensions (measuring KPTI overhead
across different workload types).

---

## What's Next (v1 Ideas)

v0 establishes the base. here are the natural extensions:

1. **TSX exception suppression**: wrap the transient sequence in `XBEGIN`/`XEND` to suppress
   the exception entirely without kernel traps. should give ~10x speed improvement.

2. **KASLR derandomization**: implement the 128-probe scan described in paper Section 5.2
   to find the actual direct-physical map base when KASLR is active.

3. **KPTI overhead measurement**: benchmark syscall-heavy, compute-heavy, and I/O-heavy
   workloads with KPTI on and off. quantify what "the fix" actually costs.

4. **Multi-byte transmission**: instead of transmitting 8 bits through 256 probe pages,
   try single-bit transmission (probe only 2 pages) and compare throughput.

5. **Process memory dump**: implement the real-world exploit from Paper Appendix A.2 —
   dereference kernel task list, walk page tables, dump another process's memory.

---

## A Note on Ethics and Context

This is implemented for SIL765 coursework to deeply understand a landmark vulnerability in
hardware security. Meltdown (CVE-2017-5754) was publicly disclosed in January 2018 and is
patched on every modern operating system and processor. Running this on your own lab machine
(especially a VM without KPTI disabled) is the intended use.

The same knowledge that lets us implement this is what allows us to understand and evaluate
mitigations, understand what KPTI actually does and why, and think clearly about future
hardware vulnerabilities in the same class.

---

*v0 — base implementation complete. all paper components implemented:*
*Flush+Reload primitive, probe array covert channel, transient instruction sequence,*
*exception handling, zero-bias mitigation, retry loop, majority voting.*
