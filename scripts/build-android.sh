#!/usr/bin/env bash
set -euo pipefail

echo "=== Building GHOST DEFENDER Android Native Core (libghost_android.so) ==="
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo install cargo-ndk --locked || true

mkdir -p android/app/src/main/jniLibs
cargo ndk -t arm64-v8a -t armeabi-v7a -o android/app/src/main/jniLibs \
  build --release --manifest-path crates/ghost-android/Cargo.toml

echo "Android native libraries built into android/app/src/main/jniLibs/"
