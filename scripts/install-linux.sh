#!/usr/bin/env bash
set -euo pipefail

echo "============================================================"
echo "   GHOST DEFENDER v1.1.0 — LINUX KURULUM SİHİRBAZI          "
echo "============================================================"

if ! command -v cargo >/dev/null 2>&1; then
  echo "[!] Rust/Cargo bulunamadı. Kuruluyor (rustup)..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "$HOME/.cargo/env"
fi

echo "[1/4] GHOST DEFENDER çekirdek motoru derleniyor..."
cargo build --release --workspace

echo "[2/4] Yerel Masaüstü GUI (egui/eframe) derleniyor..."
cargo build --release --manifest-path crates/ghost-gui/Cargo.toml || true

echo "[3/4] Sistem dizinlerine kuruluyor (/usr/local/bin & /etc/ghost-defender)..."
sudo mkdir -p /etc/ghost-defender/config /etc/ghost-defender/legal
sudo cp target/release/ghost-defender /usr/local/bin/ghost-defender
if [ -f crates/ghost-gui/target/release/ghost-defender-gui ]; then
  sudo cp crates/ghost-gui/target/release/ghost-defender-gui /usr/local/bin/ghost-defender-gui
fi
sudo cp config/ghost-defender.toml /etc/ghost-defender/ghost-defender.toml
sudo cp config/rules.json /etc/ghost-defender/config/rules.json
sudo cp legal/*.txt /etc/ghost-defender/legal/

if command -v clang >/dev/null 2>&1 && command -v bpftool >/dev/null 2>&1; then
  echo "[4/4] Linux eBPF LSM Çekirdek Kalkanı derleniyor..."
  make -C kernel/linux-ebpf all || true
fi

if [ -f deploy/linux/ghost-defender.service ]; then
  sudo cp deploy/linux/ghost-defender.service /etc/systemd/system/ghost-defender.service
  sudo systemctl daemon-reload
  sudo systemctl enable ghost-defender.service || true
fi

echo ""
echo "✓ GHOST DEFENDER v1.1.0 Linux kurulumu tamamlandı!"
echo "  • Komut satırı : ghost-defender status"
echo "  • Masaüstü GUI : ghost-defender-gui"
echo "  • Servis       : sudo systemctl start ghost-defender"
