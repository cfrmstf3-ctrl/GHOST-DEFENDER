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

1. **7/24 Otonom Polis Devriyesi (`patrol_24_7.rs` & `KernelPatrol.cpp`):**
   * RAM'de diske karşılığı olmayan `RWX` shellcode ve `/memfd:` ELF taraması, gizli Linux rootkit PID tespiti, Windows Ring-0 hook bütünlüğü denetimi.
2. **InfoStealer & Kimlik Bilgisi Kalkanı (`cred_shield.rs` & `ProcessProtect.cpp`):**
   * Chrome, Edge, Brave (`Login Data`, `Cookies`), Firefox (`logins.json`, `key4.db`), `~/.ssh/`, `~/.aws/`, `~/.gnupg/` ve kripto cüzdan dosyalarına yetkisiz erişimi engeller.
   * Windows çekirdeğinde `lsass.exe` bellek dökümünü (`PROCESS_VM_READ`) reddeder; kripto pano hırsızlarını (Clipper) yakalar.
3. **Ransomware Canary & Otomatik Rollback (`ransomware.rs`):**
   * İzlenen dizinlere alfabetik baş/orta/son tuzak dosyaları yerleştirir; saldırı anında gölge önbellekten (`rollback_cache`) dosyaları otomatik geri yükler.
4. **Arşiv, Magic Bytes & Unicode RLO Koruması (`scanner.rs`):**
   * `.jpg`/`.pdf` içine gizlenen `MZ`/`ELF` ikili dosyalarını, `U+202E` sağdan-sola gizli karakter sahtekarlığını ve Zip Bomb (maks. 3 katman, 100 MB, 100x sıkıştırma oranı) saldırılarını yakalar.
5. **Never-Kill, Parser Isolation, TUF & PII Gizlilik (`safety.rs`, `sandbox_worker.rs`, `updater.rs`, `privacy.rs`):**
   * Kritik OS süreçlerini ve anti-cheat sistemlerini asla sonlandırmaz; komut satırındaki şifre ve API anahtarlarını (`--password`, `--token`, `Bearer `) SQLite günlüğüne yazmadan önce `***` ile maskeler.
   * Ed25519 imzalı + TUF sürüm/zaman aşımı korumalı atomik güncelleme motoru.
6. **YARA-lite Kural Motoru (`yara_lite.rs` + `config/yara/*.yar`):**
   * Gerçek YARA söz diziminin pratik bir alt kümesini derleyip Aho-Corasick + regex ile tarar: metin (`nocase`, `wide`, `ascii`, `fullword`, `xor`, `base64`, `base64wide`), hex (`??`, `4?`, `[2-8]` atlamaları, `(AA|BB)`), regex, `N of them`, `$a at 0`, `#a > 3`, `@a[1]`, `uint16(0) == 0x5A4D`, `filesize`, kural referansları, `private`/`global` kurallar.
   * 51 gömülü kural: Cobalt Strike / Sliver / Meterpreter, Mimikatz / Rubeus / SharpHound / Impacket, Remcos / njRAT / AsyncRAT, tarayıcı & kripto cüzdan hırsızları, PHP/ASPX/JSP webshell'leri, LNK / ISO / OneNote / HTML Smuggling teslimatları, fidye notları, BYOVD yükleyicileri, EDR killer'lar.
   * Kurallar ham baytlarda **ve** çözülmüş script katmanlarında (Base64/UTF-16LE, `[char]`, `Chr()`, `fromCharCode`, ters çevrilmiş metin) ile ZIP arşivi içindeki dosyalarda çalışır. Gömülü paketler derleme sırasında XOR maskelenir; böylece motorun kendi ikilisi kendini tespit etmez.
   * Kendi kurallarınızı `config/yara/` dizinine bırakın; `ghost-defender rules --test <dosya>` ile derleyip deneyin. Hatalı bir kural yalnızca kendisini düşürür.
7. **Script Davranış Analizi (`script_analyzer.rs`):**
   * PowerShell, Batch, VBS/JS/HTA, Bash, Python ve PHP için ağırlıklı puanlama: download-cradle, gizli pencere + bypass bayrakları, `-EncodedCommand`, reflektif .NET yükleme, WMI/Run-key/zamanlanmış görev kalıcılığı, Defender kurcalama, reverse shell (`/dev/tcp`, netcat, socat, Python), `curl | sh`, `/etc/ld.so.preload` kancası, madenci yapılandırması, katmanlı PHP decode-eval; sembol yoğunluğu ve dev satır gibi istatistiksel gizleme sinyalleri.
8. **Silahlandırılmış Belge Analizi (`doc_analyzer.rs`):**
   * OOXML: otomatik çalışan VBA makroları, Excel 4.0 (XLM) makro sayfaları, uzaktan şablon enjeksiyonu (T1221), Follina `ms-msdt`/`mhtml` (CVE-2022-30190), DDE alanları, gömülü yürütülebilir paketler. OLE2/RTF: Equation Editor istismarı (CVE-2017-11882), otomatik güncellenen nesneler. PDF: `/Launch`, `/OpenAction` + JavaScript istismar ilkelleri, `#xx` ile gizlenmiş eylem adları, otomatik açılan gömülü dosyalar.

---

## Tehdit İstihbaratı

GHOST DEFENDER v1.1.0, çevrimdışı gömülü **3.806+ gerçek açık kaynak IOC** ile gelir:
* **1.791 Aktif C2 / Zararlı IP:** Abuse.ch Feodo Tracker + Proofpoint Emerging Threats
* **97 Zararlı TLS JA3 Parmak İzi:** Abuse.ch SSLBL + Cobalt Strike / Metasploit / Sliver / TrickBot
* **1.918 Zafiyetli BYOVD Sürücü SHA-256 Özeti:** GitHub `magicsword-io/LOLDrivers`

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
