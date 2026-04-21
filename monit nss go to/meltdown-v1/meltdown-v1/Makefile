# Makefile for meltdown-v1
#
# CK: v1 adds a few compiler flags that v0 didn't need:
#
# -mrtm: enables Intel RTM (Restricted Transactional Memory) intrinsics.
#   _xbegin(), _xend(), _xabort() all live in <immintrin.h> and require
#   the compiler to know the target supports RTM instructions. without this
#   flag you get "implicit declaration" errors even if the CPU has TSX.
#   note: this doesn't force TSX use — we check tsx_available() at runtime.
#   on a CPU without RTM, the build still works, TSX path just never runs.
#
# -O0: still intentional for the same reason as v0. the probe array access
#   inside the transient sequence is microarchitecturally essential but
#   architecturally "dead". -O2 would delete it. don't change this.
#
# -no-pie: same reason as v0. inline asm addressing assumes flat memory model.
#
# -g: debug symbols. useful with objdump to verify the transient sequence
#   compiled as expected. make disasm to check.
#
# kernel module (kmod/) uses its own kbuild Makefile — we just invoke it.
# requires: linux-headers-$(uname -r) installed (provision.sh handles this).

CC      = gcc
CFLAGS  = -O0 -Wall -Wextra -std=gnu99 -mrtm -g -mrtm
LDFLAGS = -no-pie

TARGET  = meltdown
SRCS    = flush_reload.c meltdown.c kaslr.c main.c
OBJS    = $(SRCS:.c=.o)

KMOD_DIR = kmod

.PHONY: all clean disasm check-vuln load-kmod unload-kmod kmod kmod-clean

# -------------------------------------------------------------------------
# main binary
# -------------------------------------------------------------------------

all: $(TARGET)
	@echo ""
	@echo "  build successful: ./$(TARGET)"
	@echo ""
	@echo "  modes:"
	@echo "    ./$(TARGET)                    selftest + physical memory dump"
	@echo "    ./$(TARGET) --selftest-only    calibration + side channel test only"
	@echo "    ./$(TARGET) --kmod             attack kernel module (load kmod first)"
	@echo "    ./$(TARGET) --addr 0x<hex>     read from specific kernel address"
	@echo ""
	@echo "  options:"
	@echo "    --len N           how many bytes to read (default: 128)"
	@echo "    --tsx             force TSX mode"
	@echo "    --signal          force SIGSEGV mode (v0-style)"
	@echo "    --threshold N     override calibrated threshold"
	@echo ""

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

# -------------------------------------------------------------------------
# kernel module (kmod/)
# -------------------------------------------------------------------------

#
# CK: the kernel module needs its own build via kbuild. we just forward to
# the kmod/ subdirectory. see kmod/Makefile for how kbuild two-phase works.
#
kmod:
	$(MAKE) -C $(KMOD_DIR)

kmod-clean:
	$(MAKE) -C $(KMOD_DIR) clean

# -------------------------------------------------------------------------
# convenience: load/unload kernel module
# -------------------------------------------------------------------------

#
# CK: insmod / rmmod need root. these targets just make it easier to
# remember the right commands. after load-kmod, check that the proc
# entry appeared: cat /proc/meltdown_secret
#
load-kmod: kmod
	@echo "  loading secret_target.ko..."
	sudo insmod $(KMOD_DIR)/secret_target.ko
	@echo "  loaded. checking /proc/meltdown_secret:"
	@cat /proc/meltdown_secret

unload-kmod:
	@echo "  unloading secret_target.ko..."
	sudo rmmod secret_target
	@echo "  unloaded."

# -------------------------------------------------------------------------
# diagnostics
# -------------------------------------------------------------------------

# disassemble to verify transient sequence compiled correctly.
# CK: look for the pattern: movb (%r??), %al  →  shlq  →  jz  →  movq
# in the read_byte_tsx or read_byte_signal functions. if -O0 did its job
# the sequence is intact. if you see it missing, something is wrong.
disasm: $(TARGET)
	objdump -d -M intel ./$(TARGET) | less

# check if the system is actually vulnerable before wasting time running.
# CK: on a VM with nopti boot flag this should say "Vulnerable".
# on a modern patched system it'll say "Mitigation: PTI". don't bother
# running the attack mode on a patched system — you'll just get all 0xFF.
check-vuln:
	@echo "=== Vulnerability and Mitigation Status ==="
	@echo ""
	@echo "Meltdown mitigation:"
	@cat /sys/devices/system/cpu/vulnerabilities/meltdown 2>/dev/null || \
		echo "  (file not found — older kernel, likely unpatched)"
	@echo ""
	@echo "KPTI / page table isolation:"
	@dmesg 2>/dev/null | grep -i "page table isolation" | tail -3 || \
		echo "  (check dmesg manually with sudo)"
	@echo ""
	@echo "Kernel version:"
	@uname -r
	@echo ""
	@echo "CPU (TSX support check — look for 'rtm' in flags):"
	@grep "model name" /proc/cpuinfo | head -1
	@grep "flags" /proc/cpuinfo | head -1 | tr ' ' '\n' | grep -E "rtm|hle" || \
		echo "  no rtm/hle flags found — TSX not available, will use SIGSEGV mode"
	@echo ""
	@echo "kernel pointer exposure (needs 0 for --kmod and --addr):"
	@cat /proc/sys/kernel/kptr_restrict
	@echo ""

# -------------------------------------------------------------------------

clean: kmod-clean
	rm -f $(OBJS) $(TARGET)
