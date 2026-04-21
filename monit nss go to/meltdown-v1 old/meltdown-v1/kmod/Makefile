# Kernel module Makefile
#
# CK: kernel modules use the kernel's own build system (kbuild).
# we can't just gcc the .c file directly — it needs to be built
# in the context of the running kernel's headers. the two-phase
# make invocation here handles that:
#
#   phase 1 (make from repo): when KERNELRELEASE is not set, we invoke
#   the kernel's Makefile with M= pointing to our module directory.
#
#   phase 2 (kernel kbuild): when the kernel's Makefile calls back,
#   KERNELRELEASE is set and we just define obj-m to build our module.
#
# requires: linux-headers-$(uname -r) installed (provision.sh handles this)

obj-m := secret_target.o

KDIR  := /lib/modules/$(shell uname -r)/build
PWD   := $(shell pwd)

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f Module.symvers modules.order
