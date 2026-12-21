#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, RichText, Rounding, Stroke, Vec2};
use std::env;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const DAEMON_EXE: &[u8] = include_bytes!("../../target/release/ghost-defender.exe");
const GUI_EXE: &[u8] = include_bytes!("../../crates/ghost-gui/target/release/ghost-defender-gui.exe");
const CFG_TOML: &[u8] = include_bytes!("../../config/ghost-defender.toml");
const RULES_JSON: &[u8] = include_bytes!("../../config/rules.json");
const LOGO_ICO: &[u8] = include_bytes!("../../assets/logo.ico");
const LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");
const EULA_DOC: &str = include_str!("../../legal/EULA_LISANS_SOZLESMESI.txt");
const KVKK_DOC: &str = include_str!("../../legal/KVKK_AYDINLATMA_METNI.txt");
const PRIVACY_DOC: &str = include_str!("../../legal/GIZLILIK_POLITIKASI.txt");

const BG_MAIN: Color32 = Color32::from_rgb(9, 13, 23);
const BG_LEFT: Color32 = Color32::from_rgb(13, 20, 36);
const BG_CARD: Color32 = Color32::from_rgb(15, 22, 39);
const BG_INPUT: Color32 = Color32::from_rgb(8, 12, 22);
const BORDER: Color32 = Color32::from_rgb(30, 44, 72);
const BLUE: Color32 = Color32::from_rgb(56, 189, 248);
const EMERALD: Color32 = Color32::from_rgb(16, 185, 129);
const TEXT: Color32 = Color32::from_rgb(236, 242, 250);
const MUTED: Color32 = Color32::from_rgb(138, 154, 182);

#[derive(PartialEq, Eq, Clone, Copy)]
enum WizardStep {
    Welcome,
    License,
    Destination,
    Installing,
    Finished,
}

struct SetupWizard {
    step: WizardStep,
    legal_tab: u8,
    accepted_license: bool,
    accepted_kvkk: bool,
    install_path: String,
    create_shortcut: bool,
    launch_after: bool,
    install_stage: usize,
    install_log: Vec<String>,
    install_error: Option<String>,
    logo_tex: Option<egui::TextureHandle>,
}

impl SetupWizard {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_theme(&cc.egui_ctx);
        let default_base = env::var("LOCALAPPDATA")
            .unwrap_or_else(|_| env::var("USERPROFILE").unwrap_or_else(|_| "C:".to_string()));
        let default_dir = PathBuf::from(default_base)
            .join("GhostDefender")
            .to_string_lossy()
            .into_owned();

        Self {
            step: WizardStep::Welcome,
            legal_tab: 0,
            accepted_license: false,
            accepted_kvkk: false,
            install_path: default_dir,
            create_shortcut: true,
            launch_after: true,
            install_stage: 0,
            install_log: Vec::new(),
            install_error: None,
            logo_tex: load_logo_tex(&cc.egui_ctx),
        }
    }

    fn safe_write_exe(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
        if fs::write(path, bytes).is_ok() {
            return Ok(());
        }
        // Windows allows renaming a locked/running .exe even when direct overwrite fails
        let old_path = path.with_extension("exe.old");
        let _ = fs::remove_file(&old_path);
        let _ = fs::rename(path, &old_path);
        fs::write(path, bytes).map_err(|e| e.to_string())
    }

    fn run_next_install_stage(&mut self) {
        let base = PathBuf::from(&self.install_path);
        let cfg_dir = base.join("config");
        let watch_dir = base.join("watched_test_zone");

        let result: Result<&'static str, String> = match self.install_stage {
            0 => {
                // Stop any previously running Ghost Defender instances so .exe files are unlocked
                let _ = Command::new("taskkill.exe")
                    .args(["/F", "/IM", "ghost-defender.exe", "/T"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
                let _ = Command::new("taskkill.exe")
                    .args(["/F", "/IM", "ghost-defender-gui.exe", "/T"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
                std::thread::sleep(std::time::Duration::from_millis(450));

                fs::create_dir_all(&base)
                    .and_then(|_| fs::create_dir_all(&cfg_dir))
                    .and_then(|_| fs::create_dir_all(&watch_dir))
                    .map(|_| "Eski servisler durduruldu ve kurulum dizinleri hazirlandi.")
                    .map_err(|e| e.to_string())
            }
            1 => Self::safe_write_exe(&base.join("ghost-defender.exe"), DAEMON_EXE)
                .map(|_| "ghost-defender.exe (Koruma Motoru) kuruldu."),
            2 => Self::safe_write_exe(&base.join("ghost-defender-gui.exe"), GUI_EXE)
                .map(|_| "ghost-defender-gui.exe (Yerel Masaustu Arayuzu) kuruldu."),
            3 => {
                let legal_dir = base.join("legal");
                fs::create_dir_all(&legal_dir)
                    .and_then(|_| {
                        // Keep the user's settings when updating.
                        let cfg = cfg_dir.join("ghost-defender.toml");
                        if cfg.exists() { Ok(()) } else { fs::write(cfg, CFG_TOML) }
                    })
                    .and_then(|_| fs::write(cfg_dir.join("rules.json"), RULES_JSON))
                    .and_then(|_| fs::write(base.join("logo.ico"), LOGO_ICO))
                    .and_then(|_| fs::write(legal_dir.join("EULA_LISANS_SOZLESMESI.txt"), EULA_DOC))
                    .and_then(|_| fs::write(legal_dir.join("KVKK_AYDINLATMA_METNI.txt"), KVKK_DOC))
                    .and_then(|_| fs::write(legal_dir.join("GIZLILIK_POLITIKASI.txt"), PRIVACY_DOC))
                    .map(|_| "Yapilandirma, tehdit istihbarati, KVKK/EULA belgeleri ve logo kuruldu.")
                    .map_err(|e| e.to_string())
            }
            4 => {
                let gui_exe = base.join("ghost-defender-gui.exe");
                let ico = base.join("logo.ico");
                let uninstaller_copy = base.join("Uninstall-GhostDefender.exe");
                if let Ok(self_exe) = env::current_exe() {
                    let _ = fs::copy(self_exe, &uninstaller_copy);
                }

                // Register in Windows Add/Remove Programs (Settings -> Installed Apps)
                let uninst_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\GhostDefender";
                for (name, val) in [
                    ("DisplayName", "GHOST DEFENDER Enterprise Security".to_string()),
                    ("DisplayVersion", "1.1.0".to_string()),
                    ("Publisher", "Ghost Defender Security".to_string()),
                    ("DisplayIcon", ico.display().to_string()),
                    ("InstallLocation", base.display().to_string()),
                    ("UninstallString", format!("\"{}\" --uninstall", uninstaller_copy.display())),
                ] {
                    let _ = Command::new("reg.exe")
                        .args(["add", uninst_key, "/v", name, "/t", "REG_SZ", "/d", &val, "/f"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                }

                // Create Start Menu shortcut + optional Desktop shortcut
                let ps = format!(
                    "$Wsh = New-Object -ComObject WScript.Shell; \
                     $StartMenu = [Environment]::GetFolderPath('Programs'); \
                     $SmSc = $Wsh.CreateShortcut((Join-Path $StartMenu 'Ghost Defender.lnk')); \
                     $SmSc.TargetPath = '{exe}'; \
                     $SmSc.WorkingDirectory = '{dir}'; \
                     $SmSc.IconLocation = '{ico},0'; \
                     $SmSc.Description = 'GHOST DEFENDER Enterprise Endpoint Security'; \
                     $SmSc.Save(); \
                     if ({desk_flag}) {{ \
                       $Desk = [Environment]::GetFolderPath('Desktop'); \
                       $Sc = $Wsh.CreateShortcut((Join-Path $Desk 'Ghost Defender.lnk')); \
                       $Sc.TargetPath = '{exe}'; \
                       $Sc.WorkingDirectory = '{dir}'; \
                       $Sc.IconLocation = '{ico},0'; \
                       $Sc.Description = 'GHOST DEFENDER Enterprise Endpoint Security'; \
                       $Sc.Save(); \
                     }}",
                    exe = gui_exe.display(),
                    dir = base.display(),
                    ico = ico.display(),
                    desk_flag = if self.create_shortcut { "$true" } else { "$false" }
                );
                let _ = Command::new("powershell.exe")
                    .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
                Ok("Windows Programlar kaydi, Baslat Menusu ve kisayollar olusturuldu.")
            }
            _ => {
                self.step = WizardStep::Finished;
                return;
            }
        };

        match result {
            Ok(msg) => {
                self.install_log.push(format!("✓ {}", msg));
                self.install_stage += 1;
                if self.install_stage >= 5 {
                    self.step = WizardStep::Finished;
                }
            }
            Err(err) => {
                self.install_error = Some(err);
            }
        }
    }
}

impl eframe::App for SetupWizard {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.step == WizardStep::Installing && self.install_error.is_none() {
            self.run_next_install_stage();
            ctx.request_repaint();
        }

        // Left Corporate Brand Column
        egui::SidePanel::left("setup_left")
            .resizable(false)
            .default_width(210.0)
            .frame(
                egui::Frame::none()
                    .fill(BG_LEFT)
                    .inner_margin(20.0)
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    if let Some(tex) = &self.logo_tex {
                        ui.image((tex.id(), Vec2::new(110.0, 110.0)));
                    }
                    ui.add_space(14.0);
                    ui.label(RichText::new("GHOST DEFENDER").strong().size(16.0).color(Color32::WHITE));
                    ui.label(RichText::new("v1.1.0 Enterprise").size(12.0).color(BLUE));
                });

                ui.add_space(26.0);
                ui.separator();
                ui.add_space(14.0);

                let steps = [
                    (WizardStep::Welcome, "1. Hos Geldiniz"),
                    (WizardStep::License, "2. Lisans Sozlesmesi"),
                    (WizardStep::Destination, "3. Kurulum Dizini"),
                    (WizardStep::Installing, "4. Dosyalar Kuruluyor"),
                    (WizardStep::Finished, "5. Tamamlandi"),
                ];
                for (st, label) in steps {
                    let active = self.step == st;
                    let col = if active { BLUE } else { MUTED };
                    ui.label(RichText::new(label).size(12.5).strong().color(col));
                    ui.add_space(6.0);
                }
            });

        // Bottom Navigation Bar (Geri / Ileri / Kur / Bitir / Iptal)
        egui::TopBottomPanel::bottom("setup_bottom")
            .frame(
                egui::Frame::none()
                    .fill(BG_LEFT)
                    .inner_margin(egui::Margin::symmetric(20.0, 14.0))
                    .stroke(Stroke::new(1.0_f32, BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if self.step != WizardStep::Installing && self.step != WizardStep::Finished {
                        if ui.add(egui::Button::new("Iptal").min_size(Vec2::new(84.0, 32.0))).clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        match self.step {
                            WizardStep::Welcome => {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Ileri >").strong().color(Color32::from_rgb(5, 18, 28)))
                                            .fill(BLUE)
                                            .min_size(Vec2::new(105.0, 32.0)),
                                    )
                                    .clicked()
                                {
                                    self.step = WizardStep::License;
                                }
                            }
                            WizardStep::License => {
                                let both_ok = self.accepted_license && self.accepted_kvkk;
                                let next_btn = egui::Button::new(
                                    RichText::new("İleri >").strong().color(if both_ok {
                                        Color32::from_rgb(5, 18, 28)
                                    } else {
                                        MUTED
                                    }),
                                )
                                .fill(if both_ok { BLUE } else { BG_CARD })
                                .min_size(Vec2::new(105.0, 32.0));

                                if ui.add_enabled(both_ok, next_btn).clicked() {
                                    self.step = WizardStep::Destination;
                                }
                                if ui.add(egui::Button::new("< Geri").min_size(Vec2::new(90.0, 32.0))).clicked() {
                                    self.step = WizardStep::Welcome;
                                }
                            }
                            WizardStep::Destination => {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Kur >").strong().color(Color32::from_rgb(4, 22, 15)))
                                            .fill(EMERALD)
                                            .min_size(Vec2::new(110.0, 32.0)),
                                    )
                                    .clicked()
                                {
                                    self.install_stage = 0;
                                    self.install_log.clear();
                                    self.install_error = None;
                                    self.step = WizardStep::Installing;
                                }
                                if ui.add(egui::Button::new("< Geri").min_size(Vec2::new(90.0, 32.0))).clicked() {
                                    self.step = WizardStep::License;
                                }
                            }
                            WizardStep::Installing => {
                                if self.install_error.is_some() {
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("Tekrar Dene").strong().color(Color32::from_rgb(5, 18, 28)))
                                                .fill(BLUE)
                                                .min_size(Vec2::new(110.0, 32.0)),
                                        )
                                        .clicked()
                                    {
                                        self.install_error = None;
                                    }
                                    if ui.add(egui::Button::new("Kapat").min_size(Vec2::new(84.0, 32.0))).clicked() {
                                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                    }
                                } else {
                                    ui.label(RichText::new("Kurulum devam ediyor...").color(MUTED));
                                }
                            }
                            WizardStep::Finished => {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Bitir").strong().color(Color32::from_rgb(4, 22, 15)))
                                            .fill(EMERALD)
                                            .min_size(Vec2::new(110.0, 32.0)),
                                    )
                                    .clicked()
                                {
                                    if self.launch_after {
                                        let base = PathBuf::from(&self.install_path);
                                        let _ = Command::new(base.join("ghost-defender-gui.exe"))
                                            .current_dir(&base)
                                            .spawn();
                                    }
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                        }
                    });
                });
            });

        // Main Wizard Content
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG_MAIN).inner_margin(26.0))
            .show(ctx, |ui| match self.step {
                WizardStep::Welcome => {
                    ui.label(RichText::new("GHOST DEFENDER Kurulum Sihirbazina Hos Geldiniz").size(19.0).strong().color(Color32::WHITE));
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new(
                            "Bu sihirbaz, GHOST DEFENDER v1.1.0 kurumsal siber guvenlik kalkanini bilgisayariniza kuracaktir.",
                        )
                        .size(13.0)
                        .color(TEXT),
                    );
                    ui.add_space(16.0);
                    egui::Frame::none()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(14.0)
                        .show(ui, |ui| {
                            ui.label(RichText::new("Kurulacak Bilesenler:").strong().color(BLUE));
                            ui.add_space(6.0);
                            for item in [
                                "• Dosya Tarayici + Kurulu Antivirusun Imza Veritabani",
                                "• RAM Devriyesi + Tarayici Sifreleri Icin Erisim Uyarisi",
                                "• Fidye Yazilimi Algilama & Onayinizla Dosya Geri Yukleme",
                                "• Bilinen Zararli IP Baglantilari Icin Uyari ve Engelleme",
                                "• 100% Yerel Rust Masaustu Kontrol Merkezi (Sifir Web)",
                            ] {
                                ui.label(RichText::new(item).size(12.5).color(TEXT));
                                ui.add_space(3.0);
                            }
                        });
                    ui.add_space(16.0);
                    ui.label(RichText::new("Devam etmek icin 'Ileri >' butonuna tiklayin.").size(12.5).color(MUTED));
                }

                WizardStep::License => {
                    ui.label(RichText::new("Lisans Sözleşmesi & 6698 Sayılı KVKK Aydınlatma Metni").size(17.0).strong().color(Color32::WHITE));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        for (idx, lbl) in [
                            (0u8, "EULA Lisans"),
                            (1u8, "6698 KVKK Metni"),
                            (2u8, "Gizlilik Politikası"),
                        ] {
                            let active = self.legal_tab == idx;
                            if ui
                                .add(
                                    egui::Button::new(RichText::new(lbl).strong().color(if active { BLUE } else { TEXT }))
                                        .fill(if active { Color32::from_rgb(19, 36, 64) } else { BG_CARD }),
                                )
                                .clicked()
                            {
                                self.legal_tab = idx;
                            }
                        }
                    });
                    ui.add_space(8.0);

                    let mut doc_text = match self.legal_tab {
                        0 => EULA_DOC.to_string(),
                        1 => KVKK_DOC.to_string(),
                        _ => PRIVACY_DOC.to_string(),
                    };

                    egui::Frame::none()
                        .fill(BG_INPUT)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(195.0).show(ui, |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut doc_text)
                                        .frame(false)
                                        .interactive(false)
                                        .desired_width(f32::INFINITY),
                                );
                            });
                        });

                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.accepted_license,
                        RichText::new("Son Kullanıcı Lisans Sözleşmesini (EULA) okudum ve kabul ediyorum.").strong().size(12.0),
                    );
                    ui.checkbox(
                        &mut self.accepted_kvkk,
                        RichText::new("6698 Sayılı KVKK Aydınlatma Metni'ni ve Gizlilik Politikasını okudum, onaylıyorum.").strong().size(12.0),
                    );
                }

                WizardStep::Destination => {
                    ui.label(RichText::new("Kurulum Dizini ve Secenekler").size(18.0).strong().color(Color32::WHITE));
                    ui.add_space(12.0);
                    ui.label(RichText::new("GHOST DEFENDER asagidaki klasore kurulacaktir:").size(12.5).color(MUTED));
                    ui.add_space(6.0);
                    ui.add(egui::TextEdit::singleline(&mut self.install_path).desired_width(f32::INFINITY));
                    ui.add_space(18.0);
                    ui.checkbox(
                        &mut self.create_shortcut,
                        RichText::new("Masaustune 'Ghost Defender' kisayolu olustur").size(13.0),
                    );
                    ui.add_space(6.0);
                    ui.checkbox(
                        &mut self.launch_after,
                        RichText::new("Kurulum tamamlandiginda GHOST DEFENDER uygulamasini baslat").size(13.0),
                    );
                    ui.add_space(18.0);
                    ui.label(
                        RichText::new("Gerekli disk alani: ~15 MB — Kurulumu baslatmak icin 'Kur >' butonuna tiklayin.")
                            .size(12.0)
                            .color(MUTED),
                    );
                }

                WizardStep::Installing => {
                    ui.label(RichText::new("GHOST DEFENDER Kuruluyor...").size(18.0).strong().color(Color32::WHITE));
                    ui.add_space(14.0);
                    let progress = (self.install_stage as f32 / 5.0).clamp(0.0, 1.0);
                    ui.add(
                        egui::ProgressBar::new(progress)
                            .show_percentage()
                            .animate(true),
                    );
                    ui.add_space(14.0);
                    for line in &self.install_log {
                        ui.label(RichText::new(line).size(12.5).color(EMERALD));
                    }
                    if let Some(ref err) = self.install_error {
                        ui.add_space(10.0);
                        ui.label(RichText::new(format!("HATA: {}", err)).color(Color32::from_rgb(239, 68, 68)));
                    }
                }

                WizardStep::Finished => {
                    ui.label(RichText::new("Kurulum Basariyla Tamamlandi!").size(20.0).strong().color(EMERALD));
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new(format!(
                            "GHOST DEFENDER v1.1.0 basariyla '{}' dizinine kuruldu.",
                            self.install_path
                        ))
                        .size(13.0)
                        .color(TEXT),
                    );
                    ui.add_space(14.0);
                    for line in &self.install_log {
                        ui.label(RichText::new(line).size(12.5).color(EMERALD));
                    }
                    ui.add_space(18.0);
                    ui.checkbox(
                        &mut self.launch_after,
                        RichText::new("GHOST DEFENDER Komuta Merkezini simdi baslat").strong(),
                    );
                }
            });
    }
}

fn configure_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe".to_owned(), FontData::from_owned(bytes));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe".to_owned());
        ctx.set_fonts(fonts);
    }

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.override_text_color = Some(TEXT);
    v.panel_fill = BG_MAIN;
    v.window_fill = BG_CARD;
    v.extreme_bg_color = BG_INPUT;
    v.widgets.inactive.bg_fill = Color32::from_rgb(20, 30, 52);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.inactive.rounding = Rounding::same(6.0);
    v.widgets.hovered.bg_fill = Color32::from_rgb(28, 44, 76);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BLUE);
    v.widgets.hovered.rounding = Rounding::same(6.0);
    style.visuals = v;
    ctx.set_style(style);
}

fn load_logo_tex(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(LOGO_PNG).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let ci = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture("setup_logo", ci, egui::TextureOptions::LINEAR))
}

fn load_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(LOGO_PNG).ok()?.to_rgba8();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width: 256,
        height: 256,
    })
}

fn run_silent_uninstall() {
    let _ = Command::new("taskkill.exe")
        .args(["/F", "/IM", "ghost-defender.exe", "/T"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let _ = Command::new("taskkill.exe")
        .args(["/F", "/IM", "ghost-defender-gui.exe", "/T"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let _ = Command::new("reg.exe")
        .args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\GhostDefender",
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let _ = Command::new("reg.exe")
        .args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "GhostDefender",
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let ps = "$d = [Environment]::GetFolderPath('Desktop'); \
              $p = [Environment]::GetFolderPath('Programs'); \
              Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $d 'Ghost Defender.lnk'), (Join-Path $p 'Ghost Defender.lnk')";
    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

fn main() -> eframe::Result<()> {
    if env::args().any(|a| a == "--uninstall") {
        run_silent_uninstall();
        return Ok(());
    }

    let mut vp = egui::ViewportBuilder::default()
        .with_inner_size([700.0, 460.0])
        .with_resizable(false)
        .with_title("GHOST DEFENDER v1.1.0 — Kurulum Sihirbazı");
    if let Some(icon) = load_icon() {
        vp = vp.with_icon(std::sync::Arc::new(icon));
    }
    eframe::run_native(
        "GHOST DEFENDER Setup",
        eframe::NativeOptions {
            viewport: vp,
            ..Default::default()
        },
        Box::new(|cc| Ok(Box::new(SetupWizard::new(cc)))),
    )
}
