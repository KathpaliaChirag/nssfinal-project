# Meltdown v1 — VM Environment + TSX Exception Suppression

**SIL765: Networks & System Security, Semester 2, 2025-26**
**Chirag Kathpalia (2025MCS2098) · Monit Vaghela (2025MCS2117)**

Based on: Lipp et al., *"Meltdown: Reading Kernel Memory from User Space"*,
USENIX Security 2018 · CVE-2017-5754

---

## What v1 is about

v0 got the base implementation working — Flush+Reload, transient sequence, SIGSEGV exception
handling, the full attack loop. It works. But there were a few things that bothered me about it.

**First problem: reproducibility.** v0 assumes you're running on an unpatched kernel without
KPTI. That's increasingly hard to arrange on a real machine. Every modern distro ships with
KPTI enabled, and KPTI completely defeats Meltdown (by design — that's the fix). Running v0
on your laptop just gives you 256 lines of `XX`. That's fine for understanding KPTI, but it
doesn't let you actually measure the attack working.

**Second problem: accuracy measurement.** Even on a vulnerable system, v0 had no way to
verify whether what it recovered was correct. We were reading arbitrary physical memory —
we could see plausible-looking bytes but we had no ground truth to compare against. The
paper measures error rate as a concrete number (Table 1: 0.003% error with TSX). We couldn't
do that.

**Third problem: timing calibration.** v0 uses a hardcoded 150-cycle cache hit threshold.
That's fine on bare metal. But VMs are weird — `rdtsc` behavior varies by hypervisor, VM
exits add variable latency, and some KVM configurations intercept `rdtsc`. The 150-cycle
number that works perfectly on one machine might split cache hits and misses poorly on another.

**Fourth problem: TSX.** This is the big performance one. In v0, every single byte read costs
a full SIGSEGV delivery: user space raises an exception, kernel takes a trap, delivers the
signal, returns via `sigreturn`. That's thousands of cycles per byte. The paper reports
503 KB/s with TSX. We were probably hitting something like 10-50 KB/s. TSX suppresses the
exception entirely in hardware — the transaction aborts, cache state persists, no OS involvement.
We needed to implement this.

So v1 fixes all of these:

1. **Vagrant VM** on Ubuntu 16.04 with kernel 4.4.x — old enough that KPTI wasn't in the
   kernel yet. Configured with `nopti` boot parameter as a backup. This gives a reliable
   vulnerable environment on any machine.

2. **Kernel module ground-truth target** — a loadable kernel module that places a known secret
   in kernel memory and exposes its virtual address via `/proc`. Now we can compare exactly
   what Meltdown recovered against what the value actually is. Exact error rate measurement.

3. **Auto-calibration** — `calibrate_threshold()` measures actual cache hit and miss latencies
   on the running machine and computes the right threshold dynamically. No more hardcoded values.

4. **Intel TSX exception suppression** — full `XBEGIN`/`XEND` transient sequence. When TSX
   is available, the SIGSEGV handler is still installed as a safety net but never fires.

---

## File Structure

```
meltdown-v1/
├── README.md              this file
├── Makefile               build system (see -mrtm flag, kmod targets)
│
├── flush_reload.h         Flush+Reload primitives + calibrate_threshold() decl
├── flush_reload.c         time_access(), flush_probe_array(), calibrate_threshold()
│
├── meltdown.h             attack interface: mode enum, stats struct, read API
├── meltdown.c             TSX path + SIGNAL path + stats collection
│
├── tsx.h                  TSX detection (CPUID) + transient sequence wrappers
├── kaslr.h                KASLR scan interface + constants
├── kaslr.c                kallsyms reader + Meltdown-based 1GB scan
│
├── main.c                 multi-mode demo (--kmod, --phys, --addr, --selftest-only)
│
├── kmod/
│   ├── secret_target.c    kernel module: places known secret, exposes via /proc
│   └── Makefile           kbuild Makefile for the kernel module
│
└── vm-setup/
    ├── Vagrantfile        Ubuntu 16.04 VM, VirtualBox, 2GB RAM, host CPU passthrough
    └── provision.sh       installs build tools, kernel headers, configures sysctl
```

---

## Setting Up the VM

This is where to start. Don't try running the attack on your main machine — it needs a
vulnerable kernel. The VM gives us a controlled environment.

**Requirements:**
- [VirtualBox](https://www.virtualbox.org/) ≥ 6.1
- [Vagrant](https://www.vagrantup.com/) ≥ 2.3

```bash
# from the repo root, spin up the VM
cd vm-setup
vagrant up
```

This downloads Ubuntu 16.04 (first time takes a while), then `provision.sh` runs automatically.
What provision does:
- installs `gcc`, `make`, `linux-headers-$(uname -r)` for kernel module compilation
- sets `kptr_restrict=0` so `/proc/kallsyms` exposes real addresses
- sets `perf_event_paranoid=0` for timing measurement access
- adds `nopti` to GRUB command line (belt and suspenders — kernel 4.4.x doesn't have KPTI
  compiled in anyway, but this makes the state explicit)
- rebuilds the attack binary and kernel module inside the VM

Once it's up:

```bash
vagrant ssh                  # enter the VM
cd /vagrant/meltdown-v1      # shared folder — live with your local files
make check-vuln              # verify: should say "Vulnerable" for Meltdown
```

The `check-vuln` target also shows whether `rtm` is in your CPU flags (TSX availability) and
the current `kptr_restrict` value. Make sure you see `Vulnerable` before proceeding.

---

## The Kernel Module Experiment (--kmod mode)

This is the key thing v1 adds scientifically. Let me explain what it does and why it matters.

The kernel module (`kmod/secret_target.c`) does two things when loaded:

1. Declares a static string `secret_str` in kernel `.data` section. This is real kernel
   memory — mapped with the supervisor bit set, inaccessible from user space. The string is:
   `"MELTDOWN_SECRET_v1:Chirag+Monit:SIL765:2026:0xDEADBEEF"`.

2. Creates `/proc/meltdown_secret` which exposes three things: the virtual address of
   `secret_str`, the length, and the actual content.

So from user space, before running the attack, we can learn exactly where the secret lives
in kernel virtual memory. After running the attack, we compare byte-by-byte what Meltdown
recovered against what the value actually is.

This gives us the paper's key metric: **error rate**. Without this, we'd just be reading
unknown memory and hoping. With this, we can say "Meltdown recovered 53/54 bytes correctly,
error rate 1.9%".

```bash
# in the VM
make load-kmod               # builds and loads secret_target.ko
cat /proc/meltdown_secret    # see the target address + secret content

# run the ground-truth attack
sudo ./meltdown --kmod
```

The `--kmod` output shows:
- the target address (from /proc/meltdown_secret)
- what Meltdown recovered vs what it should be
- accuracy statistics (correct/unknown/wrong)
- a hex dump of both expected and recovered bytes side by side
- throughput (KB/s) and error rate

When you're done:

```bash
make unload-kmod
```

---

## TSX Exception Suppression — Why It's So Much Faster

The paper (Section 5.2) mentions Intel TSX as one of the major optimizations. I want to
explain what's actually happening here because it's not obvious from the paper alone.

### The SIGSEGV path (v0)

Every time we try to read one byte of kernel memory in v0:

```
flush probe array
  → sigsetjmp (save CPU state)
  → execute transient asm  ← the illegal load
  → CPU raises exception
  → kernel takes control (ring 0)
  → kernel checks signal disposition
  → kernel sets up signal frame on user stack
  → kernel returns to user space via sigreturn
  → OS calls our sigsegv_handler
  → siglongjmp back to sigsetjmp point
  → scan probe array
```

The expensive parts are the ring transitions: user → kernel for the exception, kernel →
user for the signal delivery. Each `syscall`/trap roundtrip costs thousands of cycles just
in context switching overhead (save registers, switch stacks, TLB interactions). On top of
that, the signal delivery path itself is non-trivial — the kernel sets up a `sigframe` on
the user stack and returns via `sigreturn`. This is why v0 tops out at maybe 10-50 KB/s.

### The TSX path (v1)

With TSX:

```
flush probe array
  → _xbegin() — marks start of hardware transaction
  → execute transient asm  ← the illegal load
  → CPU detects: this access violates permissions → transaction abort
  → CPU rolls back register state (architecturally committed = 0 instructions)
  → CPU resumes execution at the _xbegin() continuation path
  → scan probe array
```

The transaction abort is handled entirely in the CPU microcode. The OS never sees it. No
ring transition, no signal frame, no sigreturn. The abort costs around 30-100 cycles instead
of thousands. Cache effects survive the abort — that's the key. Whatever the transient
instructions put in cache is still there after the hardware rolls back the register state.

This is why the paper reports 503 KB/s with TSX. We're replacing a kernel context switch
with a microcode-level hardware event.

### When TSX isn't available

Not all Intel CPUs have TSX. Some had it disabled via microcode updates (Intel's TAA and
MDS responses removed or disabled it on certain processors). We check at runtime:

```c
/* tsx.h: checks CPUID leaf 7, EBX bit 11 (RTM support) */
int tsx_available(void);
```

In `MODE_AUTO` (the default), the attack uses TSX if available and falls back to SIGSEGV if
not. You can force either mode with `--tsx` or `--signal` flags. The SIGSEGV handler is
installed unconditionally even in TSX mode — transaction aborts can occasionally not happen
(e.g., cache pressure, the transaction failed to start), and in those edge cases we still
want to catch the exception.

---

## Auto-Calibrated Threshold

In v0, `CACHE_HIT_THRESHOLD = 150` cycles is hardcoded. On my machine that's fine. On a VM
with `rdtsc` interception or a KVM configuration that adds latency, that 150-cycle number
might sit right in the middle of the hit and miss distributions, making it useless.

v1 measures the threshold dynamically on startup:

```c
/* flush a fresh page, access it, time it → cache hit samples
   flush it again, DON'T access, time it → cache miss samples
   collect 200 of each, take medians, split 60/40 between the two */
int calibrate_threshold(void);
```

The 60/40 split (toward the miss side) is intentional — false positives (cache miss
mistaken for hit) are worse than false negatives for us. A false positive adds a wrong
byte to our recovered output. A false negative just means we retry. So we bias the
threshold toward the miss side to reduce false positives.

The calibration output on startup shows the calibrated threshold vs the default:

```
  calibrating cache hit threshold for this machine...
  calibrated threshold: 182 cycles
  (default was 150 cycles)
```

If you're in a VM and the numbers are weird, this is why they're weird. You can still
override with `--threshold N` if you have a specific value you want to try.

---

## KASLR Derandomization

Modern Linux kernels (since 3.14 on x86) randomize the direct-physical map base address.
In v0 we hardcoded `0xffff880000000000` — which is the pre-KASLR default. That doesn't
work on systems with KASLR enabled (which is why the VM uses kernel 4.4.x without it, or
we use `/proc/kallsyms` directly).

v1 handles KASLR two ways:

**Fast path:** Read `page_offset_base` from `/proc/kallsyms`. This symbol holds the current
direct-physical map base after KASLR relocation. Requires `kptr_restrict=0` (which
provision.sh sets). Takes microseconds.

**Slow path:** If kallsyms isn't available, scan candidate addresses by trying to read one
byte at each. Candidates start at `0xffff880000000000` and step by 1GB (`0x40000000`) for up
to 64 tries. Any candidate where Meltdown returns a non-0xFF byte is the live base. This
is slower but works without root access to kallsyms.

In `--phys` mode, the scan runs automatically. You'll see:

```
  locating direct-physical map...
  found via /proc/kallsyms: 0xffff888000000000
```

or (if kallsyms is locked down):

```
  /proc/kallsyms unavailable — scanning with Meltdown...
  trying 0xffff880000000000... miss
  trying 0xffff888000000000... hit
  direct-physical map base: 0xffff888000000000
```

---

## Running the Attack — Each Mode

### Selftest only (safe everywhere)

```bash
./meltdown --selftest-only
```

Runs calibration and the Flush+Reload self-test. Does not touch kernel addresses. Safe to
run on any system, including patched ones. Use this first to verify the side channel is
working correctly in the current environment.

### Kernel module mode (ground truth)

```bash
make load-kmod
sudo ./meltdown --kmod
make unload-kmod
```

The proper scientific experiment. Attacks a known target, gives exact accuracy numbers.
Do this first before going into wild physical memory reads.

### Physical memory dump (default mode)

```bash
sudo ./meltdown                    # 128 bytes (default)
sudo ./meltdown --phys --len 4096  # 4KB
```

Reads from physical address 0x0 via the direct-physical map. First bytes of physical RAM
are usually BIOS/boot data. You should see a mix of ASCII and binary. If you see all `XX`,
KPTI is active or the base address is wrong.

### Specific address

```bash
# get an address to read
sudo cat /proc/kallsyms | grep linux_proc_banner
# read it
sudo ./meltdown --addr 0xffffffff<rest_of_address> --len 64
```

Combined with kallsyms, you can point at specific kernel strings or data. The paper's
famous demo is reading `linux_proc_banner` (the kernel version string). Try it.

---

## Performance Comparison

| Mode | Method | Approx. throughput | Error rate |
|------|--------|-------------------|------------|
| Paper (i7-8700K) | TSX | 503 KB/s | 0.003% |
| v1 (bare metal, TSX) | TSX | ~200-400 KB/s | ~0.1-1% |
| v1 (VM, TSX) | TSX | ~50-150 KB/s | ~1-3% |
| v1 (no TSX) | SIGSEGV | ~10-50 KB/s | ~1-5% |
| v0 | SIGSEGV | ~10-50 KB/s | ~1-5% |

The VM overhead mainly comes from `rdtsc` latency variation (the Flush+Reload threshold
gets fuzzier in a VM) and potential TSX transaction aborts from hypervisor interrupts.
The attack still works, it's just noisier. The `--kmod` accuracy numbers will reflect this.

---

## What to Expect on the VM

**Calibration:** Should give a reasonable threshold (usually 150-300 cycles depending on
the VM's TSC behavior). If calibration gives a number below 100 or above 500, the VM is
doing something unusual with rdtsc and you may need to adjust manually.

**Self-test:** Should always pass. If it fails, the VM is intercepting rdtsc in a way that
breaks the timing measurement entirely. Try `--threshold` with a manual value.

**`--kmod` mode:** With TSX: expect 90-100% of bytes correct on a good run. Without TSX:
expect 80-95%. The `compare_result()` output tells you exactly. The hex dump shows side by
side what we expected vs what we got — easy to see where errors occurred.

**`--phys` mode:** If you see actual bytes (not all XX), Meltdown is working. You'll often
see a repeating pattern in the first 256 bytes of physical RAM — that's BIOS data or
bootloader residue.

---

## The Precision the v0 README Didn't Have

In v0 I described zero-bias and mentioned we skip index 0 in scoring. Let me be more precise
about what "scoring" means since v1 makes this clearer.

For each byte we're trying to read, we run `MAX_RETRIES` attempts. Each attempt:
1. Flush the probe array
2. Run the transient sequence (TSX or SIGSEGV path)
3. Scan all 256 probe pages, find which one had a cache hit
4. If a hit is found at index `i`, increment `scores[i]`
5. If `scores[i]` reaches `CONFIDENCE_THRESHOLD` (3), return `i` early — we're confident

If we exhaust all retries without hitting the confidence threshold, we return the index
with the highest score (majority vote). If nothing scored at all, return -1 (unknown → 0xFF).

The reason we need retries at all is that the transient window is a race condition. The
illegal memory load and the probe array access both need to happen before the exception
fires and the pipeline is flushed. Sometimes the exception wins the race and nothing gets
cached. Multiple attempts with voting filters out the noise. Paper Section 5.2 discusses
this as the "retry" optimization.

---

## Why This Experiment Matters

Meltdown was disclosed in January 2018 alongside Spectre. The security community had known
hardware was complicated for a long time, but this was the first public demonstration that
the gap between architectural behavior (what the ISA promises) and microarchitectural
behavior (what the silicon actually does) could be exploited to leak arbitrary memory.

The fix — KPTI — works. It has a cost (5-30% overhead on syscall-heavy workloads, much
less on compute-heavy ones). Every production system runs with KPTI now. The vulnerability
is patched. But implementing it from scratch teaches you something you can't get from just
reading the paper: why the timing measurements are hard, what the zero-bias problem feels
like in practice, why the retry loop matters, how much difference TSX actually makes.

The kernel module experiment in particular lets you put a number on the accuracy. That
number — how many bytes Meltdown can correctly recover, under what conditions — is what
makes this a scientific experiment rather than just a demo.

---

## v2 Ideas

If we take this further:

1. **KPTI overhead measurement** — benchmark the same workloads with KPTI on/off. The
   paper mentions overhead but doesn't quantify it deeply. We could use `perf stat` on
   syscall-heavy (e.g., `find /usr -name "*.c"`) and compute-heavy benchmarks and produce
   a table like the paper's but with KPTI off as the explicit baseline.

2. **Process memory dump** — Paper Appendix A.2 describes dereferencing the kernel's
   `task_struct` list and walking page tables to dump another process's memory. This is
   the real-world exploit scenario. It requires reading kernel data structures, not just
   arbitrary bytes.

3. **Single-bit transmission** — instead of 256 probe pages (one per byte value), use 2
   pages (0 and 1) and read one bit at a time. 8 reads per byte instead of 1 read per byte,
   but much smaller probe array (8KB instead of 1MB). Interesting throughput tradeoff.

4. **Spectre comparison** — implement Spectre variant 1 (bounds check bypass) alongside
   for a side-by-side on how the covert channel is the same but the trigger mechanism differs.

---

*v1 — TSX path, auto-calibration, KASLR handling, kernel module ground truth, VM environment.*
*all paper components from Table 1 implemented. ready for proper accuracy measurement.*
