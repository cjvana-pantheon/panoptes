# SPDX-License-Identifier: MIT
# Build rules for the Panoptes Linux eBPF CO-RE Kernel EDR Sensor.

CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool

UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
  TARGET_ARCH ?= x86
else ifeq ($(UNAME_M),aarch64)
  TARGET_ARCH ?= arm64
else ifeq ($(UNAME_M),arm64)
  TARGET_ARCH ?= arm64
else
  TARGET_ARCH ?= $(UNAME_M)
endif

BPF_SRC := bpf/panoptes_edr.bpf.c
BPF_HDR := bpf/panoptes_edr.h
BPF_OBJ := build/panoptes_edr.bpf.o
LOADER_SRC := bpf/panoptes_loader.c
LOADER_BIN := build/panoptes-ebpf-loader
VMLINUX_H := bpf/vmlinux.h

BPF_CFLAGS := -target bpf -O2 -g -Wall -Wextra -Werror \
  -D__TARGET_ARCH_$(TARGET_ARCH) -I./bpf

ifeq ($(USE_VMLINUX),1)
  BPF_CFLAGS += -DPANOPTES_USE_VMLINUX_H
  BPF_DEPS := $(BPF_SRC) $(BPF_HDR) $(VMLINUX_H)
else
  BPF_DEPS := $(BPF_SRC) $(BPF_HDR)
endif

LOADER_CFLAGS := -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -I./bpf
LOADER_LDFLAGS := -lbpf -lelf -lz

.PHONY: all bpf loader vmlinux check-bpf test clean

all: bpf loader

build:
	@mkdir -p build

vmlinux:
	@test -r /sys/kernel/btf/vmlinux || (echo "BTF missing: /sys/kernel/btf/vmlinux requires Linux >= 5.8 with CONFIG_DEBUG_INFO_BTF=y" >&2; exit 1)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX_H)

bpf: $(BPF_OBJ)

$(BPF_OBJ): $(BPF_DEPS) | build
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $(BPF_OBJ)

loader: $(LOADER_BIN)

$(LOADER_BIN): $(LOADER_SRC) $(BPF_HDR) | build
	$(CC) $(LOADER_CFLAGS) $(LOADER_SRC) -o $(LOADER_BIN) $(LOADER_LDFLAGS)

check-bpf: bpf
	@echo "Built CO-RE BPF object: $(BPF_OBJ)"

test:
	pnpm exec vitest run sensor/ebpf/agent.test.ts

clean:
	rm -rf build $(VMLINUX_H)
