# Makefile for meltdown-v0
#
# CK: build notes:
#
# -O0 is INTENTIONAL for the attack code. compiler optimizations can
# eliminate or reorder memory accesses that "look dead" architecturally
# but are essential for the microarchitectural side effect (cache state).
# specifically, the probe array access in the transient sequence
# (movq [probe + rax]) has no architectural output we use — the compiler
# would be within its rights to delete it under -O2. -O0 keeps it.
#
# -no-pie: position-independent executables change how the linker lays out
# code and data. our probe array addressing math in inline asm assumes
# flat addressing. -no-pie keeps the binary at a fixed base address.
#
# -g: debug symbols. useful for understanding what the compiler did to our
# inline asm (objdump -d ./meltdown to check the generated code).

CC      = gcc
CFLAGS  = -O0 -Wall -Wextra -std=c99 -g
LDFLAGS = -no-pie

TARGET  = meltdown
SRCS    = flush_reload.c meltdown.c main.c
OBJS    = $(SRCS:.c=.o)

.PHONY: all clean disasm check-vuln

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^
	@echo ""
	@echo "  build successful: ./$(TARGET)"
	@echo "  run:  ./$(TARGET)              (selftest + demo)"
	@echo "  run:  ./$(TARGET) --selftest-only  (side channel test only)"
	@echo ""

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

# disassemble the binary to verify the transient instruction sequence
# CK: this is useful to confirm -O0 kept the probe array access in place.
# look for the movb (%r??), %al followed by shlq + movq pattern.
disasm: $(TARGET)
	objdump -d -M intel ./$(TARGET) | less

# quick vulnerability check on current system
# CK: tells you what the kernel thinks about Meltdown mitigation status
check-vuln:
	@echo "=== Vulnerability Status ==="
	@echo ""
	@echo "Meltdown mitigation:"
	@cat /sys/devices/system/cpu/vulnerabilities/meltdown 2>/dev/null || \
		echo "  (file not found — older kernel, likely unpatched)"
	@echo ""
	@echo "KPTI status:"
	@dmesg 2>/dev/null | grep -i "page table isolation" | tail -3 || \
		echo "  (check dmesg manually with sudo)"
	@echo ""
	@echo "CPU info:"
	@grep "model name" /proc/cpuinfo | head -1
	@echo ""

clean:
	rm -f $(OBJS) $(TARGET)
