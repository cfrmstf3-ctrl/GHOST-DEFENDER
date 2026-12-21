<div align="center">

<img src="docs/logo.png" alt="GHOST DEFENDER Logo" width="140" />

# GHOST DEFENDER v1.1.0

**Windows, Linux ve Android için Çekirdek Destekli (Ring 0 + Ring 3), 7/24 Otonom Polis Devriyeli, Yerel-Öncelikli Kurumsal Siber Güvenlik Kalkanı & EDR**

[![Website](https://img.shields.io/badge/Canlı%20Web%20Sitesi-docs--chi--ashen--50.vercel.app-0ea5e9?style=for-the-badge)](https://docs-chi-ashen-50.vercel.app)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Android-0ea5e9?style=for-the-badge)](#platform-matrisi)
[![Language](https://img.shields.io/badge/Core-Rust%20%2B%20C%2B%2B%20WDK%20%2B%20eBPF-10b981?style=for-the-badge)](#mimari)
[![Threat Intel](https://img.shields.io/badge/Embedded%20IOCs-3%2C806%2B%20Live%20Feeds-f59e0b?style=for-the-badge)](#tehdit-istihbaratı)
[![KVKK](https://img.shields.io/badge/KVKK%206698-Local--First%20%26%20Zero--Telemetry-a855f7?style=for-the-badge)](legal/KVKK_AYDINLATMA_METNI.txt)
[![Tests](https://img.shields.io/badge/Security%20Suite-37%2F37%20Passed-10b981?style=for-the-badge)](#doğrulama-ve-testler)

**[Resmi Web Sitesi (Canlı)](https://docs-chi-ashen-50.vercel.app)** • **[Windows İndir (.exe)](https://github.com/gezgin1314/GHOST-DEFENDER/releases/download/v1.1.0/GhostDefender-Setup.exe)** • **[Linux İndir (.tar.gz)](https://github.com/gezgin1314/GHOST-DEFENDER/releases/download/v1.1.0/ghost-defender-linux-v1.1.0.tar.gz)** • **[KVKK Aydınlatma Metni](legal/KVKK_AYDINLATMA_METNI.txt)** • **[EULA Lisans](legal/EULA_LISANS_SOZLESMESI.txt)**

</div>

---

## Genel Bakış

**GHOST DEFENDER**, modern fidye yazılımlarına (Ransomware), bilgi hırsızlarına (InfoStealer), bellek içi dosya-dışı (Fileless) saldırılara, C2 (Command & Control) ağ trafiğine ve BYOVD çekirdek sürücü suistimallerine karşı geliştirilmiş **%100 yerel (offline / sıfır bulut bağımlılığı)** çalışan, açık kaynak tehdit istihbaratıyla güçlendirilmiş yeni nesil bir uç nokta güvenlik (EDR) kalkanıdır.

* **Sıfır Web / Sıfır Tarayıcı Arayüzü:** Tamamen yerel GPU hızlandırmalı Rust (`egui`/`eframe`) masaüstü komuta merkezi ve çok adımlı yerel Windows Kurulum Sihirbazı (`GhostDefender-Setup.exe`).
* **7/24 5 Birimli Otonom Polis Devriyesi:** RAM (unbacked `RWX` shellcode), Süreçler (Sigma LOLBins), Kalıcılık (Persistence), BYOVD Sürücüleri ve Kill-Chain korelasyonu için kesintisiz devriye.
* **Oyun & Anti-Cheat Zero-Touch Uyumluluğu:** Riot Vanguard (`vgc`, `VALORANT`, `LoL`), EasyAntiCheat, BattlEye, FACEIT, Antigravity, VS Code ve işletim sistemi çekirdek süreçlerine asla `PROCESS_VM_READ` ile müdahale etmez.

---

## Mimari

```
┌─────────────────────────────────────────────────────────────────────────┐
│         GHOST DEFENDER Native Desktop GUI (Rust egui/eframe)            │
│    Canlı 7/24 Radar • CPU/RAM Grafiği • Arka Plan Tarayıcı • Ayarlar   │
├────────────────────────────────────┬────────────────────────────────────┤
│   4-Katmanlı Tespit & EDR Motoru   │   Çapraz Platform OS & IPC Köprüsü │
│   crates/ghost-engine              │   crates/ghost-platform            │
│   • Bloom + SHA256 (3.806+ IOC)    │   • Windows: WinAPI + Named Pipes  │
│   • goblin PE/ELF + Zip Bomb/RLO   │     + AMSI + ETW + NtSuspendProcess│
│   • Sigma LOLBins + Kill-Chain     │   • Linux: fanotify + Unix Sockets │
│   • Offline ML + AES-256 Karantina │     + nftables + POSIX Signals     │
│   • 7/24 5 Birimli Polis Devriyesi │   • Android: NDK JNI cdylib (.so)  │
└─────────────────┬──────────────────┴──────────────────┬─────────────────┘
                  │                                     │
    [Windows Ring 0 — C++ WDK]            [Linux Ring 0 — C eBPF LSM]
    kernel/windows-driver/                kernel/linux-ebpf/
    • Minifilter (FltMgr)                 • lsm/bprm_check_security
    • ObRegisterCallbacks (Self + LSASS)  • lsm/task_kill & ptrace_access
    • WFP Callout (WfpShield.cpp)         • lsm/socket_connect & cgroup/v4
    • Ring-0 KernelPatrol Thread          • tracepoint/memfd_create, mprotect
```

---

## Platform Matrisi

| Katman | Windows | Linux | Android |
|---|---|---|---|
| **Dosya İzleme** | Minifilter Driver (`FltMgr`) | `fanotify` (`FAN_OPEN_PERM`) + eBPF | 4-Katmanlı APK / ZIP Tarayıcı |
| **Süreç & Bellek** | ETW + `ObRegisterCallbacks` + `VirtualQueryEx` | eBPF `execve`/`ptrace`/`mprotect` + `/proc` | JNI Native Core (`libghost_android.so`) |
| **Ağ Kontrolü** | WFP Callout + Canlı TCP + DNS DGA + JA3 | eBPF `cgroup/connect4` + `nftables` + JA3 | Android `VpnService` DGA & JA3 Köprüsü |
| **Fileless / Script** | AMSI (PowerShell / JS / VBA) | `memfd_create` + `execveat` tracepoint | Magic Bytes + Entropi Analizi |
| **Servis & IPC** | Windows Service + Named Pipes | `systemd` daemon + Unix Domain Sockets | Foreground Service |

---

## Temel Güvenlik Katmanları

Windows sürümü **kullanıcı modunda** çalışır. `kernel/` altındaki sürücü kodu kurulum paketine dahil değildir: Windows'ta yüklenebilmesi için WDK ile derlenmesi ve Microsoft tarafından imzalanması gerekir. Ghost Defender, Windows Defender'ın yerine geçmez, onunla birlikte çalışır.

1. **Dosya tarama (`scanner.rs`, `os_security.rs`):**
   * Dosyayı kurulu antivirüsün imza veritabanına sorar (AMSI). AMSI yanıt vermezse program, script ve arşivler için Microsoft Defender'ın komut satırı tarayıcısını kullanır.
   * Yalnızca kesin bulgular dosyayı karantinaya alır: antivirüs tespiti, bilinen zararlı özet, sahte uzantı, yüksek puanlı script, silahlandırılmış belge. Bir programın içinde geçen metinler sadece uyarı üretir.
   * Geçerli dijital imzası olan programlarda sezgisel uyarılar gösterilmez.
2. **Fidye yazılımı koruması (`ransomware.rs`):**
   * Değişen dosya sayısına değil, belgelerin içeriğinin şifrelenmiş veriye dönüşüp dönüşmediğine bakar. 30 saniyede üç belge şifrelenirse alarm verir.
   * En olası programı bulup duraklatır. **Hiçbir dosyayı kendiliğinden geri yüklemez:** hasarlı dosyaları listeler, onayınızı bekler ve değiştirdiği her dosyanın son hâlini `rollback_cache/previous_versions` altında saklar.
   * Masaüstü, Belgeler ve İndirilenler'de üç klasör derinliğe ve 32 MB'a kadar olan dosyalar yedeklenir.
   * Komut satırı: `ghost-defender rollback show | restore | dismiss`
3. **Tarayıcı şifreleri (`cred_shield.rs`):**
   * Chrome, Edge, Brave ve Firefox şifre dosyalarını ve SSH anahtarlarını açık tutan yabancı programları iki saniyede bir arar. Çok kısa süren okumalar gözden kaçabilir.
4. **PowerShell izleme:** Çalışan script bloklarını Windows olay günlüğünden (4104) okuyup puanlar. Uyarı verir, engellemez.
5. **Süreç ve ağ izleme (`sigma.rs`, `edr.rs`, `live_net.rs`):**
   * Bilinen saldırı komutlarını tanır. Yalnızca kritik kurallar programı sonlandırır.
   * Listelenmiş IP'lere giden bağlantılar için güvenlik duvarı kuralı ekler (yönetici yetkisi gerekir). Şüpheli port numarası tek başına yalnızca uyarıdır.
6. **YARA-lite, script ve belge analizi (`yara_lite.rs`, `script_analyzer.rs`, `doc_analyzer.rs`):**
   * 51 gömülü kural, gizlenmiş script çözme, Office makrosu / şablon enjeksiyonu / PDF analizi. Kendi kurallarınızı `config/yara/` dizinine ekleyebilirsiniz.
7. **Karantina:** AES-256-GCM ile şifrelenir ve geri alınabilir.

---

## Tehdit İstihbaratı

Çevrimdışı gömülü listeler: 1.791 zararlı IP, 97 TLS JA3 parmak izi, 1.918 zafiyetli sürücü özeti. JA3 ve DGA kontrolleri elle çalıştırılır, ağ trafiği otomatik incelenmez. Zararlı dosya tanıma kurulu antivirüsün veritabanına dayanır.

---

## Kurulum ve Derleme

### Windows (PowerShell)
```powershell
# Ana motoru ve CLI aracını derle
cargo build --release --workspace

# 100% Yerel Masaüstü GUI'yi derle
cargo build --release --manifest-path crates\ghost-gui\Cargo.toml

# Çok adımlı Windows Kurulum Sihirbazını (GhostDefender-Setup.exe) derle
cargo build --release --manifest-path installer\Cargo.toml
```

### Linux (Bash)
```bash
chmod +x scripts/build-linux.sh
./scripts/build-linux.sh
# Opsiyonel: eBPF LSM çekirdek kalkanını yükle (root & BPF LSM gerekir)
make -C kernel/linux-ebpf all && make -C kernel/linux-ebpf load
```

### Android (NDK)
```bash
chmod +x scripts/build-android.sh
./scripts/build-android.sh
```

---

## Doğrulama ve Testler

```bash
cargo test -p ghost-engine
```
37 test (20 birim + 17 entegrasyon): *AES-256-GCM Karantina & Geri Yükleme, Magic Bytes & Unicode RLO, DNS DGA & Cobalt Strike JA3, InfoStealer Kalkanı, Never-Kill OS & Riot Vanguard/Antigravity Koruması, PII Maskeleme, TUF Downgrade Engeli, Sigma LOLBins & Kill-Chain, Gömülü 3.806+ IOC Doğrulaması, YARA-lite söz dizimi/modifikatörler, çözülmüş script katmanlarında ve arşivlerde YARA, makro/şablon enjeksiyonu/Follina/PDF analizi ve zararsız dosyalarda sıfır yanlış pozitif.*

```bash
# Kural paketlerini doğrula ve bir dosyayı kanıtlarıyla test et
ghost-defender rules --test şüpheli_dosya.php
```

---

## Hukuki & KVKK Uyumluluğu

* [6698 Sayılı KVKK Aydınlatma Metni](legal/KVKK_AYDINLATMA_METNI.txt)
* [Son Kullanıcı Lisans Sözleşmesi (EULA)](legal/EULA_LISANS_SOZLESMESI.txt)
* [Gizlilik Politikası ve Sıfır-Telemetri Taahhüdü](legal/GIZLILIK_POLITIKASI.txt)
