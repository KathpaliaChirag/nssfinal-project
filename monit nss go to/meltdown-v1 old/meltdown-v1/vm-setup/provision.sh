#!/usr/bin/env bash
# provision.sh — Meltdown Lab VM Setup
#
# CK: this script runs once when vagrant up provisions the VM.
# it does everything needed to go from a fresh Ubuntu 16.04 to a working
# Meltdown lab environment: build tools, kernel headers, disable any
# mitigations that Ubuntu might have backported.
#
# on Ubuntu 16.04 with kernel 4.4.x, there are NO Meltdown mitigations
# of any kind — this is exactly what we want for a controlled lab.

set -euo pipefail

echo "================================================================"
echo "  Meltdown v1 Lab — VM Provisioning"
echo "  $(date)"
echo "================================================================"

# -------------------------------------------------------------------------
# 1. system update and build tools
# -------------------------------------------------------------------------
echo ""
echo "[1/5] Installing build tools..."

apt-get update -qq
apt-get install -y -qq \
    build-essential \
    gcc \
    make \
    git \
    linux-headers-$(uname -r) \
    libssl-dev \
    strace \
    perf-tools-unstable 2>/dev/null || true

# -------------------------------------------------------------------------
# 2. verify kernel version — must be pre-KPTI
# -------------------------------------------------------------------------
echo ""
echo "[2/5] Checking kernel version..."

KERNEL=$(uname -r)
echo "  kernel: $KERNEL"

# KPTI was merged in 4.15. On Ubuntu 16.04 LTS the kernel is 4.4.x.
# Ubuntu also backported KPTI to some 4.4.x and 4.13.x versions, but
# the clean xenial64 base image at provision time should not have it.
MAJOR=$(echo $KERNEL | cut -d. -f1)
MINOR=$(echo $KERNEL | cut -d. -f2)

if [ "$MAJOR" -gt 4 ] || ([ "$MAJOR" -eq 4 ] && [ "$MINOR" -ge 15 ]); then
    echo "  WARNING: kernel $KERNEL has KPTI. Meltdown will NOT work."
    echo "  The attack demo will show all XX bytes."
    echo "  Consider using ubuntu/xenial64 with kernel <= 4.13."
else
    echo "  kernel $KERNEL predates KPTI — good for Meltdown demo."
fi

# -------------------------------------------------------------------------
# 3. check/report Meltdown mitigation status
# -------------------------------------------------------------------------
echo ""
echo "[3/5] Vulnerability status..."

if [ -f /sys/devices/system/cpu/vulnerabilities/meltdown ]; then
    echo "  meltdown: $(cat /sys/devices/system/cpu/vulnerabilities/meltdown)"
else
    echo "  /sys/devices/system/cpu/vulnerabilities/ not present (old kernel)"
    echo "  this means no mitigation framework = likely vulnerable"
fi

# check if KPTI is compiled in
if grep -q "CONFIG_PAGE_TABLE_ISOLATION=y" /boot/config-$(uname -r) 2>/dev/null; then
    echo "  CONFIG_PAGE_TABLE_ISOLATION=y in kernel config — KPTI compiled in"
    echo "  adding 'nopti' to boot parameters to disable it..."

    # CK: even if KPTI is compiled in, we can disable it at boot with nopti.
    # on Ubuntu, GRUB_CMDLINE_LINUX_DEFAULT is the right place.
    if ! grep -q "nopti" /etc/default/grub; then
        sed -i 's/GRUB_CMDLINE_LINUX_DEFAULT="\(.*\)"/GRUB_CMDLINE_LINUX_DEFAULT="\1 nopti"/' \
            /etc/default/grub
        update-grub
        echo "  added 'nopti' to GRUB. reboot required for this to take effect."
        echo "  run: vagrant halt && vagrant up"
    else
        echo "  nopti already in GRUB config — good."
    fi
else
    echo "  CONFIG_PAGE_TABLE_ISOLATION not found in kernel config"
    echo "  KPTI is not present in this kernel build — ideal for the demo."
fi

# -------------------------------------------------------------------------
# 4. build the attack binary and kernel module
# -------------------------------------------------------------------------
echo ""
echo "[4/5] Building meltdown-v1..."

cd /vagrant
make clean 2>/dev/null || true
make

echo ""
echo "  building kernel module..."
cd /vagrant/kmod
make clean 2>/dev/null || true
make

# -------------------------------------------------------------------------
# 5. useful environment setup
# -------------------------------------------------------------------------
echo ""
echo "[5/5] Setting up environment..."

# allow reading /proc/kallsyms without root for easier testing
# CK: kptr_restrict=0 lets us read kernel symbol addresses from /proc/kallsyms
# this is how we find the direct-physical map base when KASLR is active.
# default is 1 (addresses hidden) or 2 (addresses hidden even from root).
echo 0 > /proc/sys/kernel/kptr_restrict

# allow rdtsc from user space without SIGILL
echo 0 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null || true

# disable ASLR for user space (not strictly needed but makes debugging easier)
# CK: we keep KASLR on at kernel level, only disable user ASLR
echo 0 > /proc/sys/kernel/randomize_va_space

# add these settings to rc.local so they persist across reboots
cat > /etc/rc.local << 'EOF'
#!/bin/sh -e
echo 0 > /proc/sys/kernel/kptr_restrict
echo 0 > /proc/sys/kernel/perf_event_paranoid
echo 0 > /proc/sys/kernel/randomize_va_space
exit 0
EOF
chmod +x /etc/rc.local

echo ""
echo "================================================================"
echo "  Provisioning complete!"
echo ""
echo "  To run the attack:"
echo "    vagrant ssh"
echo "    cd /vagrant"
echo "    sudo insmod kmod/secret_target.ko    # load the test kernel module"
echo "    cat /proc/meltdown_secret            # see the secret + its address"
echo "    sudo ./meltdown                      # run the attack"
echo ""
echo "  To check vulnerability status:"
echo "    make check-vuln"
echo "================================================================"
