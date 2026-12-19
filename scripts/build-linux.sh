#!/usr/bin/env bash
set -euo pipefail

echo "=== Building GHOST DEFENDER (Linux) ==="

if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: Rust/Cargo not found. Install via: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    exit 1
fi

echo "[1/2] Building Rust User-Mode Engine & CLI (release)..."
cargo build --release --workspace

if command -v clang >/dev/null 2>&1 && command -v bpftool >/dev/null 2>&1; then
    echo "[2/2] Building Linux eBPF LSM Kernel Shield..."
    make -C kernel/linux-ebpf all
    echo "To load the Linux kernel shield (requires root & BPF LSM enabled):"
    echo "  make -C kernel/linux-ebpf load"
else
    echo "[2/2] Skipping eBPF build (install clang, llvm, libbpf-dev, bpftool to enable Ring-0 LSM shield)."
fi

echo ""
echo "Done! Run: ./target/release/ghost-defender status"
