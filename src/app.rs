use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};

use crate::types::{format_bytes, CryptoMode, LogEntry, LogLevel, ProgressReport, TaskResult};
use crate::worker::{build_output_path, is_encrypted_path, run_crypto_task, BUFFER_SIZE};

const COLOR_BASE: Color32 = Color32::from_rgb(0x0B, 0x0D, 0x10);
const COLOR_RAIL: Color32 = Color32::from_rgb(0x12, 0x15, 0x1B);
const COLOR_CARD: Color32 = Color32::from_rgb(0x17, 0x1B, 0x22);
const COLOR_WELL: Color32 = Color32::from_rgb(0x0E, 0x11, 0x16);
const COLOR_BORDER: Color32 = Color32::from_rgb(0x25, 0x2B, 0x36);
const COLOR_BORDER_HOVER: Color32 = Color32::from_rgb(0x3B, 0x44, 0x54);
const COLOR_TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF1, 0xF5, 0xF9);
const COLOR_TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
const COLOR_TEXT_MUTED: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);
const COLOR_ENCRYPT_BTN: Color32 = Color32::from_rgb(0x25, 0x63, 0xEB);
const COLOR_DECRYPT_BTN: Color32 = Color32::from_rgb(0x05, 0x96, 0x69);
const COLOR_ACCENT: Color32 = Color32::from_rgb(0x3B, 0x82, 0xF6);
const COLOR_SUCCESS: Color32 = Color32::from_rgb(0x22, 0xC5, 0x5E);
const COLOR_WARNING: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
const COLOR_ERROR: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    Encrypt,
    Decrypt,
}

impl OperationKind {
    fn is_encrypt(self) -> bool {
        matches!(self, OperationKind::Encrypt)
    }
}

pub struct CryptoApp {
    pub operation: OperationKind,
    pub input_path: Option<PathBuf>,
    pub file_size_bytes: u64,
    pub last_encrypted_path: Option<PathBuf>,
    pub last_original_sha256: Option<String>,
    pub key: String,
    pub show_key: bool,
    pub mode: CryptoMode,
    pub is_processing: bool,
    pub progress: f32,
    pub bytes_processed: u64,
    pub total_bytes: u64,
    pub current_chunk: usize,
    pub total_chunks: usize,
    pub status: String,
    pub last_error: Option<String>,
    pub elapsed_ms: u128,
    pub throughput: f64,
    pub sha256_in: String,
    pub sha256_out: String,
    pub output_path: Option<PathBuf>,
    pub logs: Vec<LogEntry>,
    pub auto_scroll_log: bool,
    pub tx_progress: Sender<ProgressReport>,
    pub rx_progress: Receiver<ProgressReport>,
    pub tx_log: Sender<LogEntry>,
    pub rx_log: Receiver<LogEntry>,
    pub tx_result: Sender<TaskResult>,
    pub rx_result: Receiver<TaskResult>,
}

impl CryptoApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_dark_theme(&cc.egui_ctx);
        let (tx_progress, rx_progress) = mpsc::channel();
        let (tx_log, rx_log) = mpsc::channel();
        let (tx_result, rx_result) = mpsc::channel();

        let initial_log = LogEntry::now(
            LogLevel::Info,
            "Aplikasi siap. Pilih mode operasi (Enkripsi/Dekripsi), pilih file video, dan masukkan kunci.",
        );

        Self {
            operation: OperationKind::Encrypt,
            input_path: None,
            file_size_bytes: 0,
            last_encrypted_path: None,
            last_original_sha256: None,
            key: String::new(),
            show_key: false,
            mode: CryptoMode::SuperEncryption,
            is_processing: false,
            progress: 0.0,
            bytes_processed: 0,
            total_bytes: 0,
            current_chunk: 0,
            total_chunks: 0,
            status: "Siap memproses".to_string(),
            last_error: None,
            elapsed_ms: 0,
            throughput: 0.0,
            sha256_in: String::new(),
            sha256_out: String::new(),
            output_path: None,
            logs: vec![initial_log],
            auto_scroll_log: true,
            tx_progress,
            rx_progress,
            tx_log,
            rx_log,
            tx_result,
            rx_result,
        }
    }

    fn set_operation(&mut self, next: OperationKind) {
        if self.operation == next || self.is_processing {
            return;
        }
        self.operation = next;
        self.last_error = None;
        self.progress = 0.0;

        if next == OperationKind::Decrypt {
            if let Some(last) = self.last_encrypted_path.clone().filter(|p| p.is_file()) {
                self.load_file_path(last);
                return;
            }
        }
        if self
            .input_path
            .as_deref()
            .is_some_and(|p| is_encrypted_path(p) == next.is_encrypt())
        {
            self.input_path = None;
            self.file_size_bytes = 0;
            self.total_chunks = 0;
            self.total_bytes = 0;
            self.current_chunk = 0;
            self.bytes_processed = 0;
            self.status = if next.is_encrypt() {
                "Pilih file video asli"
            } else {
                "Pilih file terenkripsi (.enc atau *_encrypted.mp4 lama)"
            }
            .to_string();
        }
    }

    fn load_file_path(&mut self, path: PathBuf) {
        if is_encrypted_path(&path) == self.operation.is_encrypt() {
            let msg = if self.operation.is_encrypt() {
                "Pilih file video asli, bukan file terenkripsi."
            } else {
                "Pilih .enc atau file lama *_encrypted.mp4."
            };
            self.last_error = Some(msg.to_string());
            self.logs.push(LogEntry::now(LogLevel::Error, msg));
            return;
        }
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let len = meta.len();
                let chunks = ((len as usize).max(1)).div_ceil(BUFFER_SIZE);
                self.file_size_bytes = len;
                self.total_bytes = len;
                self.total_chunks = chunks;
                self.current_chunk = 0;
                self.bytes_processed = 0;
                self.progress = 0.0;
                self.last_error = None;
                self.status = "Siap memproses".to_string();
                self.logs.push(LogEntry::now(
                    LogLevel::Info,
                    format!(
                        "File dipilih: {} ({}, {} chunk @ 1 MB)",
                        path.display(),
                        format_bytes(len),
                        chunks
                    ),
                ));
                self.input_path = Some(path);
            }
            Ok(_) => {
                let msg = "Input harus berupa file.";
                self.last_error = Some(msg.to_string());
                self.logs.push(LogEntry::now(LogLevel::Error, msg));
            }
            Err(err) => {
                let msg = format!("Gagal membaca file: {}", err);
                self.last_error = Some(msg.clone());
                self.logs.push(LogEntry::now(LogLevel::Error, msg));
            }
        }
    }

    fn pick_video_file(&mut self) {
        let title = if self.operation.is_encrypt() {
            "Pilih File Video Asli"
        } else {
            "Pilih File Terenkripsi (.enc / MP4 lama)"
        };
        let dialog = rfd::FileDialog::new().set_title(title);
        let dialog = if self.operation.is_encrypt() {
            dialog.add_filter("Video umum", &["mp4", "mkv", "avi", "mov", "webm", "m4v"])
        } else {
            dialog.add_filter("Terenkripsi (.enc dan MP4 lama)", &["enc", "mp4"])
        };
        if let Some(path) = dialog.add_filter("Semua file", &["*"]).pick_file() {
            self.load_file_path(path);
        }
    }

    fn poll_channels(&mut self) {
        while let Ok(report) = self.rx_progress.try_recv() {
            self.bytes_processed = report.bytes_processed;
            self.total_bytes = report.total_bytes;
            self.current_chunk = report.current_chunk;
            self.total_chunks = report.total_chunks;
            self.throughput = report.speed_mb_s;
            self.progress = if report.total_bytes > 0 {
                (report.bytes_processed as f32 / report.total_bytes as f32).clamp(0.0, 1.0)
            } else {
                1.0
            };
            self.status = format!(
                "Memproses chunk {}/{} ({:.1}%)",
                report.current_chunk,
                report.total_chunks,
                self.progress * 100.0
            );
        }

        while let Ok(entry) = self.rx_log.try_recv() {
            self.logs.push(entry);
        }

        while let Ok(result) = self.rx_result.try_recv() {
            self.is_processing = false;
            self.elapsed_ms = result.elapsed_ms;
            self.sha256_in = result.sha256_in.clone();
            self.sha256_out = result.sha256_out.clone();
            self.output_path = result.output_path.clone();

            if result.success {
                self.progress = 1.0;
                self.status = result.message;
                self.last_error = None;
                if self.operation.is_encrypt() {
                    self.last_encrypted_path = result.output_path;
                    self.last_original_sha256 = Some(result.sha256_in);
                } else if let Some(orig_hash) = &self.last_original_sha256 {
                    if orig_hash == &result.sha256_out {
                        self.logs.push(LogEntry::now(
                            LogLevel::Success,
                            "[VERIFY] SHA-256 hasil dekripsi IDENTIK dengan video asli sebelumnya.",
                        ));
                    }
                }
            } else {
                self.status = "Gagal memproses".to_string();
                self.last_error = Some(result.message);
            }
        }
    }

    fn trigger_worker(&mut self, ctx: &egui::Context) {
        if self.input_path.is_none() {
            self.pick_video_file();
            if self.input_path.is_none() {
                return;
            }
        }

        let Some(input_path) = self.input_path.clone() else {
            return;
        };

        if self.key.is_empty() {
            let msg = "[WARN] Kunci enkripsi wajib diisi.".to_string();
            self.last_error = Some("Kunci rahasia tidak boleh kosong.".to_string());
            self.logs.push(LogEntry::now(LogLevel::Info, msg));
            return;
        }

        let encrypt = self.operation.is_encrypt();
        self.is_processing = true;
        self.progress = 0.0;
        self.bytes_processed = 0;
        self.current_chunk = 0;
        self.elapsed_ms = 0;
        self.throughput = 0.0;
        self.sha256_in.clear();
        self.sha256_out.clear();
        self.output_path = None;
        self.last_error = None;
        self.status = if encrypt {
            "Memulai enkripsi...".to_string()
        } else {
            "Memulai dekripsi...".to_string()
        };

        let key = self.key.clone();
        let mode = self.mode;
        let tx_p = self.tx_progress.clone();
        let tx_l = self.tx_log.clone();
        let tx_r = self.tx_result.clone();
        let repaint_ctx = ctx.clone();

        std::thread::spawn(move || {
            run_crypto_task(
                input_path,
                key,
                mode,
                encrypt,
                tx_p,
                tx_l,
                tx_r,
                Some(repaint_ctx),
            );
        });
    }
}

impl eframe::App for CryptoApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_channels();
        if self.is_processing {
            ctx.request_repaint();
        }

        // Accept video file drag-and-drop onto the window when idle.
        if !self.is_processing {
            let dropped: Option<PathBuf> =
                ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()));
            if let Some(path) = dropped {
                self.load_file_path(path);
            }
        }

        let is_encrypt = self.operation.is_encrypt();
        let active_accent = if is_encrypt {
            COLOR_ENCRYPT_BTN
        } else {
            COLOR_DECRYPT_BTN
        };

        // Top Command Bar
        egui::TopBottomPanel::top("command_bar")
            .frame(
                egui::Frame::none()
                    .fill(COLOR_RAIL)
                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                    .inner_margin(egui::Margin::symmetric(18.0, 11.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("VIDEO CRYPTOGRAPHY ENGINE")
                                    .size(14.0)
                                    .strong()
                                    .color(COLOR_TEXT_PRIMARY),
                            );
                            egui::Frame::none()
                                .fill(COLOR_WELL)
                                .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                                .rounding(Rounding::same(4.0))
                                .inner_margin(egui::Margin::symmetric(7.0, 2.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("1 MB CHUNK • SHA-256")
                                            .size(10.0)
                                            .monospace()
                                            .color(COLOR_TEXT_SECONDARY),
                                    );
                                });
                        });
                        ui.label(
                            RichText::new("Workstation enkripsi & dekripsi video lokal")
                                .size(11.0)
                                .color(COLOR_TEXT_MUTED),
                        );
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Segmented Mode Switcher
                        egui::Frame::none()
                            .fill(COLOR_WELL)
                            .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                            .rounding(Rounding::same(6.0))
                            .inner_margin(3.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.0;
                                    let dec_btn = egui::Button::new(
                                        RichText::new("Dekripsi").size(12.0).strong().color(
                                            if !is_encrypt {
                                                Color32::WHITE
                                            } else {
                                                COLOR_TEXT_SECONDARY
                                            },
                                        ),
                                    )
                                    .fill(if !is_encrypt {
                                        COLOR_DECRYPT_BTN
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .stroke(Stroke::NONE)
                                    .rounding(Rounding::same(4.0))
                                    .min_size(Vec2::new(82.0, 26.0));

                                    if ui.add_enabled(!self.is_processing, dec_btn).clicked() {
                                        self.set_operation(OperationKind::Decrypt);
                                    }

                                    let enc_btn = egui::Button::new(
                                        RichText::new("Enkripsi").size(12.0).strong().color(
                                            if is_encrypt {
                                                Color32::WHITE
                                            } else {
                                                COLOR_TEXT_SECONDARY
                                            },
                                        ),
                                    )
                                    .fill(if is_encrypt {
                                        COLOR_ENCRYPT_BTN
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .stroke(Stroke::NONE)
                                    .rounding(Rounding::same(4.0))
                                    .min_size(Vec2::new(82.0, 26.0));

                                    if ui.add_enabled(!self.is_processing, enc_btn).clicked() {
                                        self.set_operation(OperationKind::Encrypt);
                                    }
                                });
                            });

                        ui.add_space(10.0);

                        // Live status pill
                        let (dot_color, status_text) = if self.is_processing {
                            (COLOR_WARNING, "MEMPROSES")
                        } else if self.last_error.is_some() {
                            (COLOR_ERROR, "GAGAL")
                        } else if self.output_path.is_some() {
                            (COLOR_SUCCESS, "SELESAI")
                        } else {
                            (COLOR_TEXT_MUTED, "SIAP")
                        };

                        egui::Frame::none()
                            .fill(COLOR_WELL)
                            .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                            .rounding(Rounding::same(4.0))
                            .inner_margin(egui::Margin::symmetric(8.0, 4.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    let (rect, _) = ui.allocate_exact_size(
                                        Vec2::splat(7.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().circle_filled(rect.center(), 3.5, dot_color);
                                    ui.label(
                                        RichText::new(status_text)
                                            .size(10.5)
                                            .monospace()
                                            .strong()
                                            .color(COLOR_TEXT_SECONDARY),
                                    );
                                });
                            });
                    });
                });
            });

        // Left Control Rail (330px)
        egui::SidePanel::left("control_rail")
            .exact_width(330.0)
            .resizable(false)
            .frame(
                egui::Frame::none()
                    .fill(COLOR_RAIL)
                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                    .inner_margin(16.0),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 12.0;

                // 1. Source File Dropzone
                rail_label(ui, "01 / FILE SUMBER");
                let is_hovering_drop = ctx.input(|i| !i.raw.hovered_files.is_empty());
                let drop_border = if is_hovering_drop && !self.is_processing {
                    active_accent
                } else {
                    COLOR_BORDER
                };

                egui::Frame::none()
                    .fill(COLOR_CARD)
                    .stroke(Stroke::new(1.0, drop_border))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if let Some(path) = &self.input_path {
                            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("video");
                            ui.label(
                                RichText::new(name)
                                    .size(13.0)
                                    .strong()
                                    .color(COLOR_TEXT_PRIMARY),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                egui::Frame::none()
                                    .fill(COLOR_WELL)
                                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                                    .rounding(Rounding::same(4.0))
                                    .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format_bytes(self.file_size_bytes))
                                                .size(11.0)
                                                .monospace()
                                                .color(COLOR_TEXT_SECONDARY),
                                        );
                                    });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let change_btn = egui::Button::new(
                                            RichText::new("Ganti File")
                                                .size(11.5)
                                                .color(COLOR_TEXT_PRIMARY),
                                        )
                                        .fill(COLOR_WELL)
                                        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                                        .rounding(Rounding::same(4.0));
                                        if ui.add_enabled(!self.is_processing, change_btn).clicked()
                                        {
                                            self.pick_video_file();
                                        }
                                    },
                                );
                            });
                        } else {
                            ui.vertical_centered(|ui| {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(if is_encrypt {
                                        "Tarik video ke jendela ini"
                                    } else {
                                        "Tarik file .enc ke jendela ini"
                                    })
                                    .size(12.5)
                                    .strong()
                                    .color(COLOR_TEXT_PRIMARY),
                                );
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new(if is_encrypt {
                                        "MP4, MKV, AVI, MOV, WebM"
                                    } else {
                                        "Ekstensi asli dipulihkan otomatis"
                                    })
                                    .size(11.0)
                                    .color(COLOR_TEXT_MUTED),
                                );
                                ui.add_space(8.0);
                                let pick_btn = egui::Button::new(
                                    RichText::new("Pilih File...")
                                        .size(12.0)
                                        .strong()
                                        .color(COLOR_TEXT_PRIMARY),
                                )
                                .fill(COLOR_WELL)
                                .stroke(Stroke::new(1.0, COLOR_BORDER_HOVER))
                                .rounding(Rounding::same(5.0))
                                .min_size(Vec2::new(120.0, 28.0));
                                if ui.add_enabled(!self.is_processing, pick_btn).clicked() {
                                    self.pick_video_file();
                                }
                                ui.add_space(4.0);
                            });
                        }
                    });

                // 2. Secret Key Input
                ui.horizontal(|ui| {
                    rail_label(ui, "02 / KUNCI RAHASIA");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{} CHAR", self.key.len()))
                                .size(10.0)
                                .monospace()
                                .color(if self.key.is_empty() {
                                    COLOR_TEXT_MUTED
                                } else {
                                    COLOR_SUCCESS
                                }),
                        );
                    });
                });

                egui::Frame::none()
                    .fill(COLOR_WELL)
                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let key_edit = egui::TextEdit::singleline(&mut self.key)
                                .password(!self.show_key)
                                .hint_text("Masukkan kunci enkripsi...")
                                .frame(false)
                                .desired_width(ui.available_width() - 78.0);
                            ui.add_enabled(!self.is_processing, key_edit);

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let toggle_label =
                                        if self.show_key { "Tutup" } else { "Lihat" };
                                    let toggle_btn = egui::Button::new(
                                        RichText::new(toggle_label)
                                            .size(11.0)
                                            .color(COLOR_TEXT_SECONDARY),
                                    )
                                    .fill(COLOR_CARD)
                                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                                    .rounding(Rounding::same(4.0))
                                    .min_size(Vec2::new(56.0, 22.0));
                                    if ui.add(toggle_btn).clicked() {
                                        self.show_key = !self.show_key;
                                    }
                                },
                            );
                        });
                    });

                // 3. Cipher Mode Cards
                rail_label(ui, "03 / ALGORITMA CIPHER");
                let modes = [
                    (
                        CryptoMode::SuperEncryption,
                        "Super Encryption",
                        "Vigenere + Stream XOR",
                    ),
                    (
                        CryptoMode::StreamXor,
                        "Stream XOR",
                        "Keystream per-chunk cepat",
                    ),
                    (
                        CryptoMode::Vigenere,
                        "Vigenere Byte",
                        "Substitusi byte klasik",
                    ),
                ];

                for (m, title, desc) in modes {
                    let selected = self.mode == m;
                    let border_col = if selected {
                        active_accent
                    } else {
                        COLOR_BORDER
                    };
                    let bg_col = if selected { COLOR_CARD } else { COLOR_WELL };

                    let resp = egui::Frame::none()
                        .fill(bg_col)
                        .stroke(Stroke::new(if selected { 1.5 } else { 1.0 }, border_col))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(title)
                                            .size(12.5)
                                            .strong()
                                            .color(COLOR_TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(desc).size(11.0).color(COLOR_TEXT_MUTED),
                                    );
                                });
                                if selected {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            egui::Frame::none()
                                                .fill(active_accent)
                                                .rounding(Rounding::same(3.0))
                                                .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new("AKTIF")
                                                            .size(9.5)
                                                            .strong()
                                                            .color(Color32::WHITE),
                                                    );
                                                });
                                        },
                                    );
                                }
                            });
                        })
                        .response
                        .interact(egui::Sense::click());

                    if !self.is_processing && resp.clicked() {
                        self.mode = m;
                    }
                }

                ui.add_space(4.0);

                // 4. Primary Action CTA
                let can_run =
                    !self.is_processing && self.input_path.is_some() && !self.key.is_empty();
                let cta_text = if self.is_processing {
                    if is_encrypt {
                        "Mengenkripsi..."
                    } else {
                        "Mendekripsi..."
                    }
                } else if is_encrypt {
                    "Enkripsi Video"
                } else {
                    "Dekripsi Video"
                };

                let cta_btn = egui::Button::new(
                    RichText::new(cta_text)
                        .size(13.5)
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(if can_run { active_accent } else { COLOR_CARD })
                .stroke(Stroke::new(
                    1.0,
                    if can_run { active_accent } else { COLOR_BORDER },
                ))
                .rounding(Rounding::same(6.0))
                .min_size(Vec2::new(ui.available_width(), 38.0));

                if ui
                    .add_enabled_ui(can_run, |ui| {
                        ui.add_sized([ui.available_width(), 38.0], cta_btn)
                    })
                    .inner
                    .clicked()
                {
                    self.trigger_worker(ctx);
                }

                if let Some(err) = &self.last_error {
                    egui::Frame::none()
                        .fill(COLOR_WELL)
                        .stroke(Stroke::new(1.0, COLOR_ERROR))
                        .rounding(Rounding::same(5.0))
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.label(RichText::new(err).size(11.0).color(COLOR_ERROR));
                        });
                }
            });

        // Right Main Stage
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(COLOR_BASE).inner_margin(16.0))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 12.0;

                // 1. Pipeline Preview Card (Input -> Output)
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    rail_label(ui, "PIPELINE OUTPUT");
                    ui.add_space(4.0);

                    let in_str = self
                        .input_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "Belum ada file dipilih".to_string());

                    let out_preview = if let Some(out) = &self.output_path {
                        out.display().to_string()
                    } else if let Some(inp) = &self.input_path {
                        build_output_path(inp, is_encrypt).display().to_string()
                    } else if is_encrypt {
                        "<nama_video>.<ext>.enc".to_string()
                    } else {
                        "<nama_video>_decrypted.<ext>".to_string()
                    };

                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("IN ")
                                .size(10.5)
                                .monospace()
                                .strong()
                                .color(COLOR_TEXT_MUTED),
                        );
                        ui.label(
                            RichText::new(in_str)
                                .size(11.5)
                                .monospace()
                                .color(COLOR_TEXT_PRIMARY),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("OUT")
                                .size(10.5)
                                .monospace()
                                .strong()
                                .color(active_accent),
                        );
                        ui.label(
                            RichText::new(out_preview)
                                .size(11.5)
                                .monospace()
                                .color(COLOR_TEXT_SECONDARY),
                        );
                    });
                });

                // 2. Live Telemetry KPIs (4-column grid)
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        rail_label(ui, "TELEMETRI EKSEKUSI");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(&self.status)
                                    .size(11.0)
                                    .color(COLOR_TEXT_SECONDARY),
                            );
                        });
                    });
                    ui.add_space(6.0);

                    ui.columns(4, |cols| {
                        kpi_cell(
                            &mut cols[0],
                            "PROGRESS",
                            &format!("{:.1}%", self.progress * 100.0),
                        );
                        kpi_cell(
                            &mut cols[1],
                            "CHUNK",
                            &format!("{}/{}", self.current_chunk, self.total_chunks),
                        );
                        kpi_cell(
                            &mut cols[2],
                            "THROUGHPUT",
                            &format!("{:.1} MB/s", self.throughput),
                        );
                        kpi_cell(&mut cols[3], "DURASI", &format!("{} ms", self.elapsed_ms));
                    });

                    ui.add_space(8.0);
                    let bar = egui::ProgressBar::new(self.progress)
                        .desired_height(7.0)
                        .fill(active_accent);
                    ui.add(bar);
                });

                // 3. SHA-256 Integrity Verification Card
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        rail_label(ui, "VERIFIKASI INTEGRITAS SHA-256");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !is_encrypt
                                && !self.sha256_out.is_empty()
                                && self.last_original_sha256.as_deref()
                                    == Some(self.sha256_out.as_str())
                            {
                                egui::Frame::none()
                                    .fill(COLOR_SUCCESS)
                                    .rounding(Rounding::same(3.0))
                                    .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("IDENTIK")
                                                .size(9.5)
                                                .strong()
                                                .color(COLOR_BASE),
                                        );
                                    });
                            }
                        });
                    });
                    ui.add_space(4.0);

                    hash_row(ui, "IN ", &self.sha256_in);
                    hash_row(ui, "OUT", &self.sha256_out);
                });

                // 4. Recessed Execution Console
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        rail_label(ui, "KONSOL EKSEKUSI");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let clear_btn = egui::Button::new(
                                RichText::new("Bersihkan")
                                    .size(10.5)
                                    .color(COLOR_TEXT_SECONDARY),
                            )
                            .fill(COLOR_WELL)
                            .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                            .rounding(Rounding::same(4.0));
                            if ui.add(clear_btn).clicked() {
                                self.logs.clear();
                            }
                            ui.checkbox(&mut self.auto_scroll_log, "Auto-scroll");
                        });
                    });
                    ui.add_space(4.0);

                    egui::Frame::none()
                        .fill(COLOR_WELL)
                        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                        .rounding(Rounding::same(5.0))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            let avail_h = ui.available_height().max(120.0);
                            egui::ScrollArea::vertical()
                                .max_height(avail_h)
                                .auto_shrink([false, false])
                                .stick_to_bottom(self.auto_scroll_log)
                                .show(ui, |ui| {
                                    for entry in &self.logs {
                                        let lvl_color = match entry.level {
                                            LogLevel::Info => COLOR_TEXT_SECONDARY,
                                            LogLevel::Success => COLOR_SUCCESS,
                                            LogLevel::Progress => COLOR_ACCENT,
                                            LogLevel::Error => COLOR_ERROR,
                                        };
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(format!("[{}]", entry.timestamp))
                                                    .size(11.0)
                                                    .monospace()
                                                    .color(COLOR_TEXT_MUTED),
                                            );
                                            ui.label(
                                                RichText::new(&entry.message)
                                                    .size(11.5)
                                                    .monospace()
                                                    .color(lvl_color),
                                            );
                                        });
                                    }
                                });
                        });
                });
            });
    }
}

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(COLOR_CARD)
        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
        .rounding(Rounding::same(6.0))
        .inner_margin(12.0)
}

fn rail_label(ui: &mut egui::Ui, text: &str) {
    ui.label(
        RichText::new(text)
            .size(10.5)
            .strong()
            .color(COLOR_TEXT_MUTED),
    );
}

fn kpi_cell(ui: &mut egui::Ui, label: &str, value: &str) {
    egui::Frame::none()
        .fill(COLOR_WELL)
        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
        .rounding(Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(label)
                    .size(9.5)
                    .strong()
                    .color(COLOR_TEXT_MUTED),
            );
            ui.add_space(2.0);
            ui.label(
                RichText::new(value)
                    .size(13.5)
                    .monospace()
                    .strong()
                    .color(COLOR_TEXT_PRIMARY),
            );
        });
}

fn hash_row(ui: &mut egui::Ui, label: &str, hash: &str) {
    egui::Frame::none()
        .fill(COLOR_WELL)
        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
        .rounding(Rounding::same(4.0))
        .inner_margin(egui::Margin::symmetric(8.0, 5.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(label)
                        .size(10.5)
                        .monospace()
                        .strong()
                        .color(COLOR_TEXT_MUTED),
                );
                let display = if hash.is_empty() { "—" } else { hash };
                ui.label(
                    RichText::new(display)
                        .size(11.0)
                        .monospace()
                        .color(COLOR_TEXT_SECONDARY),
                );
                if !hash.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let copy_btn = egui::Button::new(
                            RichText::new("Salin").size(10.0).color(COLOR_TEXT_PRIMARY),
                        )
                        .fill(COLOR_CARD)
                        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                        .rounding(Rounding::same(3.0));
                        if ui.add(copy_btn).clicked() {
                            ui.ctx().copy_text(hash.to_string());
                        }
                    });
                }
            });
        });
}

fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = COLOR_BASE;
    visuals.window_fill = COLOR_BASE;
    visuals.extreme_bg_color = COLOR_WELL;
    visuals.widgets.noninteractive.bg_fill = COLOR_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, COLOR_TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = COLOR_WELL;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, COLOR_TEXT_PRIMARY);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, COLOR_ACCENT);
    visuals.selection.bg_fill = COLOR_ENCRYPT_BTN;
    visuals.selection.stroke = Stroke::new(1.5_f32, COLOR_ACCENT);
    ctx.set_visuals(visuals);
}
