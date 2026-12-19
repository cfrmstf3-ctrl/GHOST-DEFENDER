CLANG   ?= clang
BPFTOOL ?= bpftool
ARCH    := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Wextra

.PHONY: all vmlinux clean load unload

all: vmlinux.h ghost_lsm.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

ghost_lsm.bpf.o: ghost_lsm.bpf.c ghost_shared.h vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c ghost_lsm.bpf.c -o ghost_lsm.bpf.o

load: ghost_lsm.bpf.o
	sudo mkdir -p /sys/fs/bpf/ghost_defender
	sudo $(BPFTOOL) prog loadall ghost_lsm.bpf.o /sys/fs/bpf/ghost_defender autoattach

unload:
	sudo rm -rf /sys/fs/bpf/ghost_defender

clean:
	rm -f ghost_lsm.bpf.o vmlinux.h
