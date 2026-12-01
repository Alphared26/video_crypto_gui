use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};

use crate::types::{format_bytes, CryptoMode, LogEntry, LogLevel, ProgressReport, TaskResult};
use crate::worker::{build_output_path, is_encrypted_path, run_crypto_task, BUFFER_SIZE};

const COLOR_BASE: Color32 = Color32::from_rgb(0x0F, 0x17, 0x2A);
const COLOR_CARD: Color32 = Color32::from_rgb(0x1E, 0x29, 0x3B);
const COLOR_SURFACE_ALT: Color32 = Color32::from_rgb(0x16, 0x20, 0x32);
const COLOR_BORDER: Color32 = Color32::from_rgb(0x33, 0x41, 0x55);
const COLOR_TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF8, 0xFA, 0xFC);
const COLOR_TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
const COLOR_ENCRYPT_BTN: Color32 = Color32::from_rgb(0x25, 0x63, 0xEB);
const COLOR_DECRYPT_BTN: Color32 = Color32::from_rgb(0x0F, 0x76, 0x6E);
const COLOR_ACCENT: Color32 = Color32::from_rgb(0x3B, 0x82, 0xF6);
const COLOR_SUCCESS: Color32 = Color32::from_rgb(0x4A, 0xDE, 0x80);
const COLOR_WARNING: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
const COLOR_ERROR: Color32 = Color32::from_rgb(0xF8, 0x71, 0x71);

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

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(COLOR_BASE).inner_margin(18.0))
            .show(ctx, |ui| {
                // Header + Segmented Operation Switcher
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Video Cryptography Engine")
                                .size(21.0)
                                .strong()
                                .color(COLOR_TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(
                                "Enkripsi dan dekripsi file video lossless berbasis chunk 1 MB",
                            )
                            .size(12.5)
                            .color(COLOR_TEXT_SECONDARY),
                        );
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        egui::Frame::none()
                            .fill(COLOR_CARD)
                            .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                            .rounding(Rounding::same(6.0))
                            .inner_margin(4.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let dec_active = self.operation == OperationKind::Decrypt;
                                    let dec_btn = egui::Button::new(
                                        RichText::new("Dekripsi").strong().color(if dec_active {
                                            Color32::WHITE
                                        } else {
                                            COLOR_TEXT_SECONDARY
                                        }),
                                    )
                                    .fill(if dec_active {
                                        COLOR_DECRYPT_BTN
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .rounding(Rounding::same(4.0))
                                    .min_size(Vec2::new(92.0, 28.0));

                                    if ui.add_enabled(!self.is_processing, dec_btn).clicked() {
                                        self.set_operation(OperationKind::Decrypt);
                                    }

                                    let enc_active = self.operation == OperationKind::Encrypt;
                                    let enc_btn = egui::Button::new(
                                        RichText::new("Enkripsi").strong().color(if enc_active {
                                            Color32::WHITE
                                        } else {
                                            COLOR_TEXT_SECONDARY
                                        }),
                                    )
                                    .fill(if enc_active {
                                        COLOR_ENCRYPT_BTN
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .rounding(Rounding::same(4.0))
                                    .min_size(Vec2::new(92.0, 28.0));

                                    if ui.add_enabled(!self.is_processing, enc_btn).clicked() {
                                        self.set_operation(OperationKind::Encrypt);
                                    }
                                });
                            });
                    });
                });

                ui.add_space(12.0);

                // 1. File Selection Card
                card_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let step_title = if self.operation.is_encrypt() {
                            "1. Pilih File Video Sumber"
                        } else {
                            "1. Pilih File Terenkripsi (.enc / MP4 lama)"
                        };
                        section_title(ui, step_title);

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let btn_text = if self.input_path.is_some() {
                                "Ganti File..."
                            } else {
                                "Pilih File Video..."
                            };
                            let pick_btn = egui::Button::new(
                                RichText::new(btn_text).color(COLOR_TEXT_PRIMARY),
                            )
                            .fill(COLOR_SURFACE_ALT)
                            .stroke(Stroke::new(1.0_f32, COLOR_ACCENT))
                            .rounding(Rounding::same(4.0))
                            .min_size(Vec2::new(130.0, 28.0));
                            if ui.add_enabled(!self.is_processing, pick_btn).clicked() {
                                self.pick_video_file();
                            }

                            if self.operation == OperationKind::Decrypt {
                                if let Some(last_enc) = self.last_encrypted_path.clone() {
                                    let same_as_current =
                                        self.input_path.as_ref() == Some(&last_enc);
                                    if !same_as_current && last_enc.exists() {
                                        let quick_btn = egui::Button::new(
                                            RichText::new("Pakai Hasil Enkripsi Terakhir")
                                                .size(11.5)
                                                .color(COLOR_TEXT_PRIMARY),
                                        )
                                        .fill(COLOR_DECRYPT_BTN)
                                        .rounding(Rounding::same(4.0))
                                        .min_size(Vec2::new(185.0, 28.0));
                                        if ui.add_enabled(!self.is_processing, quick_btn).clicked() {
                                            self.load_file_path(last_enc);
                                        }
                                    }
                                }
                            }
                        });
                    });

                    ui.add_space(4.0);
                    egui::Frame::none()
                        .fill(COLOR_SURFACE_ALT)
                        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                        .rounding(Rounding::same(4.0))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            if let Some(path) = &self.input_path {
                                ui.label(
                                    RichText::new(path.display().to_string())
                                        .monospace()
                                        .size(12.5)
                                        .color(COLOR_TEXT_PRIMARY),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "Ukuran: {}  |  Total Chunk: {} (1 MB/chunk)",
                                        format_bytes(self.file_size_bytes),
                                        self.total_chunks
                                    ))
                                    .size(11.5)
                                    .color(COLOR_TEXT_SECONDARY),
                                );
                            } else {
                                let empty_hint = if self.operation.is_encrypt() {
                                    "Belum ada file dipilih. Klik 'Pilih File Video...' atau seret file video ke sini."
                                } else {
                                    "Belum ada file terenkripsi dipilih. Pilih atau seret .enc maupun *_encrypted.mp4 lama."
                                };
                                ui.label(
                                    RichText::new(empty_hint)
                                        .size(12.0)
                                        .color(COLOR_TEXT_SECONDARY),
                                );
                            }
                        });
                });

                ui.add_space(10.0);

                // 2. Two-column middle row: Algorithm & Key (left) | Execution Summary & CTA (right)
                ui.columns(2, |cols| {
                    cols[0].vertical(|ui| {
                        card_frame().show(ui, |ui| {
                            ui.set_min_height(190.0);
                            section_title(ui, "2. Kunci & Algoritma");

                            ui.horizontal(|ui| {
                                let key_edit = egui::TextEdit::singleline(&mut self.key)
                                    .password(!self.show_key)
                                    .hint_text("Masukkan kunci rahasia...")
                                    .desired_width(ui.available_width() - 95.0);
                                ui.add_enabled(!self.is_processing, key_edit);
                                ui.add_enabled(
                                    !self.is_processing,
                                    egui::Checkbox::new(&mut self.show_key, "Tampilkan"),
                                );
                            });

                            ui.add_space(8.0);
                            for candidate in [
                                CryptoMode::Vigenere,
                                CryptoMode::StreamXor,
                                CryptoMode::SuperEncryption,
                            ] {
                                ui.add_enabled_ui(!self.is_processing, |ui| {
                                    ui.radio_value(
                                        &mut self.mode,
                                        candidate,
                                        RichText::new(candidate.display_name()).size(12.5),
                                    );
                                });
                                ui.indent(candidate.display_name(), |ui| {
                                    ui.label(
                                        RichText::new(candidate.summary())
                                            .size(11.0)
                                            .color(COLOR_TEXT_SECONDARY),
                                    );
                                });
                            }
                        });
                    });

                    cols[1].vertical(|ui| {
                        card_frame().show(ui, |ui| {
                            ui.set_min_height(190.0);
                            section_title(ui, "3. Ringkasan & Eksekusi");

                            let input_name = self
                                .input_path
                                .as_deref()
                                .and_then(Path::file_name)
                                .and_then(|s| s.to_str())
                                .unwrap_or("-");
                            let output_name_owned = self
                                .input_path
                                .as_deref()
                                .map(|p| build_output_path(p, self.operation.is_encrypt()))
                                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
                                .unwrap_or_else(|| "-".to_string());

                            egui::Grid::new("summary_preview_grid")
                                .num_columns(2)
                                .spacing([10.0, 4.0])
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("Operasi:").size(12.0).color(COLOR_TEXT_SECONDARY),
                                    );
                                    ui.label(
                                        RichText::new(if self.operation.is_encrypt() {
                                            "Enkripsi Video"
                                        } else {
                                            "Dekripsi Video"
                                        })
                                        .size(12.0)
                                        .strong()
                                        .color(COLOR_TEXT_PRIMARY),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        RichText::new("Input:").size(12.0).color(COLOR_TEXT_SECONDARY),
                                    );
                                    ui.label(
                                        RichText::new(input_name)
                                            .monospace()
                                            .size(11.5)
                                            .color(COLOR_TEXT_PRIMARY),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        RichText::new("Output:").size(12.0).color(COLOR_TEXT_SECONDARY),
                                    );
                                    ui.label(
                                        RichText::new(&output_name_owned)
                                            .monospace()
                                            .size(11.5)
                                            .color(COLOR_ACCENT),
                                    );
                                    ui.end_row();
                                });

                            ui.add_space(12.0);

                            // Single dynamic primary action button
                            let (cta_label, cta_fill) = if self.operation.is_encrypt() {
                                ("Mulai Enkripsi Video", COLOR_ENCRYPT_BTN)
                            } else {
                                ("Mulai Dekripsi Video", COLOR_DECRYPT_BTN)
                            };
                            let can_execute = !self.is_processing
                                && self.input_path.is_some()
                                && !self.key.is_empty();

                            let cta_btn = egui::Button::new(
                                RichText::new(cta_label)
                                    .size(14.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(cta_fill)
                            .rounding(Rounding::same(5.0))
                            .min_size(Vec2::new(ui.available_width(), 38.0));

                            if ui.add_enabled(can_execute, cta_btn).clicked() {
                                self.trigger_worker(ctx);
                            }

                            ui.add_space(6.0);
                            if self.is_processing {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(
                                        RichText::new(&self.status)
                                            .size(12.0)
                                            .color(COLOR_ACCENT),
                                    );
                                });
                            } else if let Some(err) = &self.last_error {
                                ui.label(RichText::new(err).size(11.5).color(COLOR_ERROR));
                            } else if self.input_path.is_none() {
                                ui.label(
                                    RichText::new("Langkah berikutnya: pilih file video target.")
                                        .size(11.5)
                                        .color(COLOR_WARNING),
                                );
                            } else if self.key.is_empty() {
                                ui.label(
                                    RichText::new("Langkah berikutnya: masukkan kunci rahasia.")
                                        .size(11.5)
                                        .color(COLOR_WARNING),
                                );
                            } else {
                                ui.label(
                                    RichText::new(&self.status)
                                        .size(11.5)
                                        .color(COLOR_SUCCESS),
                                );
                            }
                        });
                    });
                });

                ui.add_space(10.0);

                // 4. Progress & SHA-256 Verification
                card_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "4. Progres & Verifikasi SHA-256");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{:.2} s  |  {:.2} MB/s  |  {} / {}",
                                    self.elapsed_ms as f64 / 1000.0,
                                    self.throughput,
                                    format_bytes(self.bytes_processed),
                                    format_bytes(self.total_bytes)
                                ))
                                .monospace()
                                .size(11.5)
                                .color(COLOR_TEXT_SECONDARY),
                            );
                        });
                    });

                    ui.add(
                        egui::ProgressBar::new(self.progress)
                            .show_percentage()
                            .fill(if self.operation.is_encrypt() {
                                COLOR_ACCENT
                            } else {
                                COLOR_DECRYPT_BTN
                            }),
                    );
                    ui.add_space(6.0);

                    egui::Grid::new("sha_grid")
                        .num_columns(3)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("SHA-256 Input").size(12.0).color(COLOR_TEXT_SECONDARY),
                            );
                            let mut in_hash = self.sha256_in.clone();
                            ui.add_enabled(
                                false,
                                egui::TextEdit::singleline(&mut in_hash)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(570.0),
                            );
                            if ui
                                .add_enabled(!self.sha256_in.is_empty(), egui::Button::new("Salin"))
                                .clicked()
                            {
                                ui.ctx().copy_text(self.sha256_in.clone());
                            }
                            ui.end_row();

                            ui.label(
                                RichText::new("SHA-256 Output").size(12.0).color(COLOR_TEXT_SECONDARY),
                            );
                            let mut out_hash = self.sha256_out.clone();
                            ui.add_enabled(
                                false,
                                egui::TextEdit::singleline(&mut out_hash)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(570.0),
                            );
                            if ui
                                .add_enabled(!self.sha256_out.is_empty(), egui::Button::new("Salin"))
                                .clicked()
                            {
                                ui.ctx().copy_text(self.sha256_out.clone());
                            }
                            ui.end_row();
                        });
                });

                ui.add_space(10.0);

                // 5. Full-width Execution Log Monitor
                card_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "5. Log Eksekusi Real-time");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let can_open = self.output_path.is_some();
                            if ui
                                .add_enabled(can_open, egui::Button::new("Buka Folder Hasil"))
                                .clicked()
                            {
                                if let Some(out) = &self.output_path {
                                    let dir = out.parent().unwrap_or_else(|| Path::new("."));
                                    if let Err(err) = open::that(dir) {
                                        self.logs.push(LogEntry::now(
                                            LogLevel::Error,
                                            format!("Gagal membuka folder hasil: {}", err),
                                        ));
                                    }
                                }
                            }
                            if ui.button("Bersihkan Log").clicked() {
                                self.logs.clear();
                            }
                            ui.checkbox(&mut self.auto_scroll_log, "Auto-scroll");
                        });
                    });

                    let log_height = (ui.available_height() - 6.0).max(150.0);
                    egui::Frame::none()
                        .fill(COLOR_BASE)
                        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                        .rounding(Rounding::same(4.0))
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(log_height)
                                .min_scrolled_height(log_height)
                                .stick_to_bottom(self.auto_scroll_log)
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    for entry in &self.logs {
                                        let color = match entry.level {
                                            LogLevel::Info => COLOR_TEXT_SECONDARY,
                                            LogLevel::Progress => Color32::from_rgb(0x38, 0xBD, 0xF8),
                                            LogLevel::Success => COLOR_SUCCESS,
                                            LogLevel::Error => COLOR_ERROR,
                                        };
                                        ui.label(
                                            RichText::new(format!(
                                                "[{}] [{}] {}",
                                                entry.timestamp,
                                                entry.level.label(),
                                                entry.message
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(color),
                                        );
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

fn section_title(ui: &mut egui::Ui, title: &str) {
    ui.label(
        RichText::new(title)
            .size(13.5)
            .strong()
            .color(COLOR_TEXT_PRIMARY),
    );
}

fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = COLOR_BASE;
    visuals.window_fill = COLOR_BASE;
    visuals.extreme_bg_color = COLOR_BASE;
    visuals.widgets.noninteractive.bg_fill = COLOR_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, COLOR_TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = COLOR_SURFACE_ALT;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, COLOR_TEXT_PRIMARY);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, COLOR_ACCENT);
    visuals.selection.bg_fill = COLOR_ENCRYPT_BTN;
    visuals.selection.stroke = Stroke::new(1.5_f32, COLOR_ACCENT);
    ctx.set_visuals(visuals);
}
