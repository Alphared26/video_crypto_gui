use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use eframe::egui::{self, Color32, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};

use crate::types::{
    detect_media_kind, format_bytes, ByteTransformTrace, CryptoMode, ExecutionPace, LogEntry,
    LogLevel, MediaKind, ProcessStage, ProgressReport, StageEvent, TaskResult,
};
use crate::worker::{
    build_output_path, is_encrypted_filename, run_crypto_task, CryptoTaskChannels,
    CryptoTaskConfig, BUFFER_SIZE,
};

// Obsidian Carbon Studio palette
const COLOR_BASE: Color32 = Color32::from_rgb(0x0B, 0x0D, 0x10);
const COLOR_SURFACE: Color32 = Color32::from_rgb(0x13, 0x16, 0x1C);
const COLOR_WELL: Color32 = Color32::from_rgb(0x09, 0x0B, 0x0E);
const COLOR_SURFACE_HOVER: Color32 = Color32::from_rgb(0x1A, 0x1E, 0x26);
const COLOR_BORDER: Color32 = Color32::from_rgb(0x22, 0x27, 0x31);
const COLOR_BORDER_STRONG: Color32 = Color32::from_rgb(0x32, 0x39, 0x47);

const COLOR_TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF3, 0xF5, 0xF8);
const COLOR_TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0x9E, 0xB0);
const COLOR_TEXT_MUTED: Color32 = Color32::from_rgb(0x64, 0x6E, 0x80);

const COLOR_ENCRYPT_PRIMARY: Color32 = Color32::from_rgb(0x25, 0x63, 0xEB);
const COLOR_ENCRYPT_ACCENT: Color32 = Color32::from_rgb(0x3B, 0x82, 0xF6);
const COLOR_ENCRYPT_TINT: Color32 = Color32::from_rgb(0x14, 0x1D, 0x33);

const COLOR_DECRYPT_PRIMARY: Color32 = Color32::from_rgb(0x05, 0x96, 0x69);
const COLOR_DECRYPT_ACCENT: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
const COLOR_DECRYPT_TINT: Color32 = Color32::from_rgb(0x0E, 0x23, 0x1E);

const COLOR_SUCCESS: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
const COLOR_SUCCESS_TINT: Color32 = Color32::from_rgb(0x0D, 0x26, 0x1F);
const COLOR_WARNING: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
const COLOR_ERROR: Color32 = Color32::from_rgb(0xF8, 0x71, 0x71);
const COLOR_LOG_PROGRESS: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);

const VIDEO_EXTS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "webm", "flv", "wmv", "m4v", "3gp", "ts", "mpeg", "mpg",
];
const AUDIO_EXTS: &[&str] = &[
    "mp3", "wav", "flac", "aac", "ogg", "m4a", "opus", "wma", "aiff", "alac",
];
const IMAGE_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "gif", "bmp", "tiff", "tif", "svg", "heic", "ico", "raw",
];
const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "zip", "rar", "7z",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    Encrypt,
    Decrypt,
}

impl OperationKind {
    fn is_encrypt(self) -> bool {
        matches!(self, OperationKind::Encrypt)
    }

    fn primary_color(self) -> Color32 {
        if self.is_encrypt() {
            COLOR_ENCRYPT_PRIMARY
        } else {
            COLOR_DECRYPT_PRIMARY
        }
    }

    fn accent_color(self) -> Color32 {
        if self.is_encrypt() {
            COLOR_ENCRYPT_ACCENT
        } else {
            COLOR_DECRYPT_ACCENT
        }
    }

    fn tint_color(self) -> Color32 {
        if self.is_encrypt() {
            COLOR_ENCRYPT_TINT
        } else {
            COLOR_DECRYPT_TINT
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppTab {
    Controls,
    Inspector,
}

#[derive(Default)]
struct StageInspector {
    active_stage: Option<ProcessStage>,
    completed_stages: [bool; 5],
    waiting_prompt: Option<(ProcessStage, String)>,
    key_bytes: Option<Vec<u8>>,
    fnv1a_seed: Option<u64>,
    input_sample: Option<Vec<u8>>,
    traces: Option<Vec<ByteTransformTrace>>,
    output_sample: Option<Vec<u8>>,
    run_mode: Option<CryptoMode>,
    run_encrypt: Option<bool>,
}

impl StageInspector {
    fn reset_for_run(&mut self, mode: CryptoMode, encrypt: bool) {
        self.active_stage = Some(ProcessStage::KeyDerivation);
        self.completed_stages = [false; 5];
        self.waiting_prompt = None;
        self.key_bytes = None;
        self.fnv1a_seed = None;
        self.input_sample = None;
        self.traces = None;
        self.output_sample = None;
        self.run_mode = Some(mode);
        self.run_encrypt = Some(encrypt);
    }

    fn apply_event(&mut self, event: StageEvent) {
        match event {
            StageEvent::StageStarted { stage } => {
                self.active_stage = Some(stage);
                self.waiting_prompt = None;
            }
            StageEvent::KeyDerived {
                key_bytes,
                fnv1a_seed,
            } => {
                self.key_bytes = Some(key_bytes);
                self.fnv1a_seed = Some(fnv1a_seed);
            }
            StageEvent::SampleLoaded { input_sample, .. } => {
                self.input_sample = Some(input_sample);
            }
            StageEvent::CipherTraced { traces } => {
                self.traces = Some(traces);
            }
            StageEvent::WaitingForStep { stage, prompt } => {
                self.waiting_prompt = Some((stage, prompt));
            }
            StageEvent::StageCompleted { stage } => {
                self.completed_stages[stage.index()] = true;
                self.waiting_prompt = None;
            }
            StageEvent::OutputSampleVerified { output_sample } => {
                self.output_sample = Some(output_sample);
            }
        }
    }
}

pub struct CryptoApp {
    pub operation: OperationKind,
    active_tab: AppTab,
    pub pace: ExecutionPace,
    pub input_path: Option<PathBuf>,
    pub file_size_bytes: u64,
    pub last_encrypted_path: Option<PathBuf>,
    pub last_original_sha256: Option<String>,
    pub key: String,
    pub show_key: bool,
    pub mode: CryptoMode,
    pub is_processing: bool,
    pub is_verified_match: bool,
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
    inspector: StageInspector,
    tx_step: Option<Sender<()>>,
    cancel_flag: Option<Arc<AtomicBool>>,
    pub tx_progress: Sender<ProgressReport>,
    pub rx_progress: Receiver<ProgressReport>,
    pub tx_log: Sender<LogEntry>,
    pub rx_log: Receiver<LogEntry>,
    tx_stage: Sender<StageEvent>,
    rx_stage: Receiver<StageEvent>,
    pub tx_result: Sender<TaskResult>,
    pub rx_result: Receiver<TaskResult>,
}

impl CryptoApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_obsidian_theme(&cc.egui_ctx);
        let (tx_progress, rx_progress) = mpsc::channel();
        let (tx_log, rx_log) = mpsc::channel();
        let (tx_stage, rx_stage) = mpsc::channel();
        let (tx_result, rx_result) = mpsc::channel();

        let initial_log = LogEntry::now(
            LogLevel::Info,
            "Engine siap. Pilih mode, media, dan alur eksekusi (Cepat / Bertahap / Presentasi Klik Lanjut).",
        );

        Self {
            operation: OperationKind::Encrypt,
            active_tab: AppTab::Controls,
            pace: ExecutionPace::InteractiveStep,
            input_path: None,
            file_size_bytes: 0,
            last_encrypted_path: None,
            last_original_sha256: None,
            key: String::new(),
            show_key: false,
            mode: CryptoMode::SuperEncryption,
            is_processing: false,
            is_verified_match: false,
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
            inspector: StageInspector::default(),
            tx_step: None,
            cancel_flag: None,
            tx_progress,
            rx_progress,
            tx_log,
            rx_log,
            tx_stage,
            rx_stage,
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
        self.is_verified_match = false;
        self.progress = 0.0;

        if let Some(current) = &self.input_path {
            let looks_encrypted = is_encrypted_filename(current);

            if next == OperationKind::Decrypt && !looks_encrypted {
                self.reset_loaded_file("Pilih file terenkripsi (*_encrypted.<ext>)");
                self.logs.push(LogEntry::now(
                    LogLevel::Info,
                    "Mode diubah ke Dekripsi. Pilihan file direset agar media asli tidak terenkripsi ulang.",
                ));
            } else if next == OperationKind::Encrypt && looks_encrypted {
                self.reset_loaded_file("Pilih file media asli untuk dienkripsi");
                self.logs.push(LogEntry::now(
                    LogLevel::Info,
                    "Mode diubah ke Enkripsi. Pilih file media asli yang belum terenkripsi.",
                ));
            }
        }
    }

    fn reset_loaded_file(&mut self, status_msg: &str) {
        self.input_path = None;
        self.file_size_bytes = 0;
        self.total_chunks = 0;
        self.total_bytes = 0;
        self.bytes_processed = 0;
        self.current_chunk = 0;
        self.progress = 0.0;
        self.is_verified_match = false;
        self.status = status_msg.to_string();
    }

    fn load_file_path(&mut self, path: PathBuf) {
        match std::fs::metadata(&path) {
            Ok(meta) => {
                if meta.is_dir() {
                    let msg =
                        "Folder tidak dapat diproses langsung. Pilih file media target.".to_string();
                    self.last_error = Some(msg.clone());
                    self.logs.push(LogEntry::now(LogLevel::Error, msg));
                    return;
                }
                let len = meta.len();
                let chunks = ((len as usize).max(1)).div_ceil(BUFFER_SIZE);
                let kind = detect_media_kind(&path);
                self.file_size_bytes = len;
                self.total_bytes = len;
                self.total_chunks = chunks;
                self.current_chunk = 0;
                self.bytes_processed = 0;
                self.progress = 0.0;
                self.is_verified_match = false;
                self.last_error = None;
                self.status = "Siap memproses".to_string();
                self.logs.push(LogEntry::now(
                    LogLevel::Info,
                    format!(
                        "Media [{}] dipilih: {} ({}, {} chunk @ 1 MB)",
                        kind.label(),
                        path.display(),
                        format_bytes(len),
                        chunks
                    ),
                ));
                self.input_path = Some(path);
            }
            Err(err) => {
                let msg = format!("Gagal membaca file: {}", err);
                self.last_error = Some(msg.clone());
                self.logs.push(LogEntry::now(LogLevel::Error, msg));
            }
        }
    }

    fn pick_media_file(&mut self) {
        let title = if self.operation.is_encrypt() {
            "Pilih File Media untuk Dienkripsi"
        } else {
            "Pilih File Media Terenkripsi (*_encrypted.<ext>)"
        };
        if let Some(path) = rfd::FileDialog::new()
            .set_title(title)
            .add_filter("Semua File & Media", &["*"])
            .add_filter("Video", VIDEO_EXTS)
            .add_filter("Audio", AUDIO_EXTS)
            .add_filter("Gambar", IMAGE_EXTS)
            .add_filter("Dokumen & Arsip", DOC_EXTS)
            .pick_file()
        {
            self.load_file_path(path);
        }
    }

    fn poll_channels(&mut self) {
        while let Ok(stage_ev) = self.rx_stage.try_recv() {
            match &stage_ev {
                StageEvent::StageStarted { stage } => {
                    self.status = stage.title().to_string();
                }
                StageEvent::SampleLoaded {
                    total_bytes,
                    total_chunks,
                    ..
                } => {
                    self.total_bytes = *total_bytes;
                    self.total_chunks = *total_chunks;
                }
                _ => {}
            }
            self.inspector.apply_event(stage_ev);
        }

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
                "Tahap 4: Chunk {}/{} ({:.1}%)",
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
            self.tx_step = None;
            self.cancel_flag = None;
            self.inspector.waiting_prompt = None;
            self.inspector.active_stage = None;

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
                    self.is_verified_match = false;
                } else if let Some(orig_hash) = &self.last_original_sha256 {
                    if orig_hash == &result.sha256_out {
                        self.is_verified_match = true;
                        self.logs.push(LogEntry::now(
                            LogLevel::Success,
                            "[VERIFY] SHA-256 hasil dekripsi IDENTIK dengan media asli sebelumnya.",
                        ));
                    }
                }
            } else {
                self.is_verified_match = false;
                self.status = "Dihentikan / Gagal".to_string();
                self.last_error = Some(result.message);
            }
        }
    }

    fn trigger_worker(&mut self, ctx: &egui::Context) {
        if self.input_path.is_none() {
            self.pick_media_file();
            if self.input_path.is_none() {
                return;
            }
        }

        let Some(input_path) = self.input_path.clone() else {
            return;
        };

        if self.key.is_empty() {
            let msg = "[WARN] Kunci rahasia wajib diisi.".to_string();
            self.last_error = Some("Kunci rahasia tidak boleh kosong.".to_string());
            self.logs.push(LogEntry::now(LogLevel::Info, msg));
            return;
        }

        let encrypt = self.operation.is_encrypt();
        self.is_processing = true;
        self.is_verified_match = false;
        self.progress = 0.0;
        self.bytes_processed = 0;
        self.current_chunk = 0;
        self.elapsed_ms = 0;
        self.throughput = 0.0;
        self.sha256_in.clear();
        self.sha256_out.clear();
        self.output_path = None;
        self.last_error = None;
        self.inspector.reset_for_run(self.mode, encrypt);
        self.status = ProcessStage::KeyDerivation.title().to_string();

        if self.pace != ExecutionPace::Fast {
            self.active_tab = AppTab::Inspector;
        }

        let (tx_step, rx_step) = if self.pace == ExecutionPace::InteractiveStep {
            let (tx, rx) = mpsc::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.tx_step = tx_step;
        self.cancel_flag = Some(Arc::clone(&cancel_flag));

        let config = CryptoTaskConfig {
            input_path,
            key: self.key.clone(),
            mode: self.mode,
            encrypt,
            pace: self.pace,
        };
        let channels = CryptoTaskChannels {
            tx_progress: self.tx_progress.clone(),
            tx_log: self.tx_log.clone(),
            tx_stage: self.tx_stage.clone(),
            tx_result: self.tx_result.clone(),
            rx_step,
            cancel_flag,
            repaint_ctx: Some(ctx.clone()),
        };

        std::thread::spawn(move || {
            run_crypto_task(config, channels);
        });
    }

    fn advance_interactive_step(&mut self) {
        if let Some(tx) = &self.tx_step {
            let _ = tx.send(());
        }
    }

    fn cancel_active_task(&mut self) {
        if let Some(flag) = &self.cancel_flag {
            flag.store(true, Ordering::Relaxed);
        }
        self.advance_interactive_step();
    }

    fn status_badge(&self) -> (&'static str, Color32) {
        if self.is_processing && self.inspector.waiting_prompt.is_some() {
            ("MENUNGGU LANJUT", COLOR_WARNING)
        } else if self.is_processing {
            ("MEMPROSES", self.operation.accent_color())
        } else if self.last_error.is_some() {
            ("ERROR / BATAL", COLOR_ERROR)
        } else if self.is_verified_match {
            ("TERVERIFIKASI", COLOR_SUCCESS)
        } else if self.output_path.is_some() {
            ("SELESAI", COLOR_SUCCESS)
        } else {
            ("SIAP", COLOR_TEXT_SECONDARY)
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        let (badge_label, badge_color) = self.status_badge();

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Media Cryptography Engine")
                            .size(19.5)
                            .strong()
                            .color(COLOR_TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    status_pill(ui, badge_label, badge_color);
                });
                ui.label(
                    RichText::new(
                        "Enkripsi & dekripsi lossless semua media per chunk 1 MB dengan pelacakan bertahap",
                    )
                    .size(11.5)
                    .color(COLOR_TEXT_SECONDARY),
                );
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Mode switcher (Encrypt / Decrypt)
                egui::Frame::none()
                    .fill(COLOR_SURFACE)
                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::same(4.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            self.mode_segment_button(ui, OperationKind::Decrypt, "Dekripsi");
                            self.mode_segment_button(ui, OperationKind::Encrypt, "Enkripsi");
                        });
                    });

                ui.add_space(8.0);

                // View tab switcher (Kontrol | Bedah Proses)
                egui::Frame::none()
                    .fill(COLOR_SURFACE)
                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::same(4.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            self.tab_segment_button(ui, AppTab::Inspector, "Bedah Proses");
                            self.tab_segment_button(ui, AppTab::Controls, "Kontrol");
                        });
                    });
            });
        });
    }

    fn mode_segment_button(&mut self, ui: &mut egui::Ui, target: OperationKind, label: &str) {
        let active = self.operation == target;
        let btn = egui::Button::new(RichText::new(label).size(12.0).strong().color(if active {
            Color32::WHITE
        } else {
            COLOR_TEXT_SECONDARY
        }))
        .fill(if active {
            target.primary_color()
        } else {
            Color32::TRANSPARENT
        })
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(5.0))
        .min_size(Vec2::new(84.0, 26.0));

        if ui.add_enabled(!self.is_processing, btn).clicked() {
            self.set_operation(target);
        }
    }

    fn tab_segment_button(&mut self, ui: &mut egui::Ui, target: AppTab, label: &str) {
        let active = self.active_tab == target;
        let btn = egui::Button::new(RichText::new(label).size(12.0).strong().color(if active {
            COLOR_TEXT_PRIMARY
        } else {
            COLOR_TEXT_SECONDARY
        }))
        .fill(if active {
            COLOR_SURFACE_HOVER
        } else {
            Color32::TRANSPARENT
        })
        .stroke(if active {
            Stroke::new(1.0_f32, COLOR_BORDER_STRONG)
        } else {
            Stroke::NONE
        })
        .rounding(Rounding::same(5.0))
        .min_size(Vec2::new(96.0, 26.0));

        if ui.add(btn).clicked() {
            self.active_tab = target;
        }
    }

    fn render_stage_stepper(&mut self, ui: &mut egui::Ui) {
        surface_panel().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.columns(5, |cols| {
                for (i, stage) in ProcessStage::ALL.iter().enumerate() {
                    let completed = self.inspector.completed_stages[stage.index()];
                    let active = self.inspector.active_stage == Some(*stage) && self.is_processing;
                    let waiting = self
                        .inspector
                        .waiting_prompt
                        .as_ref()
                        .is_some_and(|(s, _)| *s == *stage);

                    let (fill, border, text_color, prefix) = if completed && !waiting {
                        (COLOR_SUCCESS_TINT, COLOR_SUCCESS, COLOR_SUCCESS, "✓ ")
                    } else if waiting {
                        (self.operation.tint_color(), COLOR_WARNING, COLOR_WARNING, "⏸ ")
                    } else if active {
                        (
                            self.operation.tint_color(),
                            self.operation.accent_color(),
                            COLOR_TEXT_PRIMARY,
                            "▶ ",
                        )
                    } else {
                        (COLOR_WELL, COLOR_BORDER, COLOR_TEXT_MUTED, "")
                    };

                    egui::Frame::none()
                        .fill(fill)
                        .stroke(Stroke::new(1.0_f32, border))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(Margin::symmetric(8.0, 5.0))
                        .show(&mut cols[i], |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new(format!("{}{}", prefix, stage.short_title()))
                                    .size(11.0)
                                    .strong()
                                    .color(text_color),
                            );
                        });
                }
            });

            if let Some((stage, prompt)) = self.inspector.waiting_prompt.clone() {
                ui.add_space(6.0);
                egui::Frame::none()
                    .fill(self.operation.tint_color())
                    .stroke(Stroke::new(1.0_f32, COLOR_WARNING))
                    .rounding(Rounding::same(7.0))
                    .inner_margin(Margin::symmetric(10.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} — Siap Dijelaskan",
                                        stage.title()
                                    ))
                                    .size(12.0)
                                    .strong()
                                    .color(COLOR_WARNING),
                                );
                                ui.label(
                                    RichText::new(prompt)
                                        .size(11.5)
                                        .color(COLOR_TEXT_PRIMARY),
                                );
                            });

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let next_btn = egui::Button::new(
                                        RichText::new("Lanjut Tahap ->")
                                            .size(12.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(self.operation.primary_color())
                                    .rounding(Rounding::same(6.0))
                                    .min_size(Vec2::new(136.0, 30.0));
                                    if ui.add(next_btn).clicked() {
                                        self.advance_interactive_step();
                                    }

                                    let cancel_btn = egui::Button::new(
                                        RichText::new("Batalkan").size(11.5).color(COLOR_ERROR),
                                    )
                                    .fill(COLOR_WELL)
                                    .stroke(Stroke::new(1.0_f32, COLOR_ERROR))
                                    .rounding(Rounding::same(6.0))
                                    .min_size(Vec2::new(82.0, 30.0));
                                    if ui.add(cancel_btn).clicked() {
                                        self.cancel_active_task();
                                    }

                                    if self.active_tab == AppTab::Controls {
                                        let open_tab_btn = egui::Button::new(
                                            RichText::new("Lihat Bedah Proses")
                                                .size(11.5)
                                                .color(COLOR_TEXT_PRIMARY),
                                        )
                                        .fill(COLOR_SURFACE_HOVER)
                                        .stroke(Stroke::new(1.0_f32, COLOR_BORDER_STRONG))
                                        .rounding(Rounding::same(6.0))
                                        .min_size(Vec2::new(132.0, 30.0));
                                        if ui.add(open_tab_btn).clicked() {
                                            self.active_tab = AppTab::Inspector;
                                        }
                                    }
                                },
                            );
                        });
                    });
            } else if self.is_processing {
                ui.add_space(5.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new(&self.status)
                            .size(11.5)
                            .color(self.operation.accent_color()),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let cancel_btn = egui::Button::new(
                            RichText::new("Batalkan").size(11.0).color(COLOR_ERROR),
                        )
                        .fill(COLOR_WELL)
                        .stroke(Stroke::new(1.0_f32, COLOR_ERROR))
                        .rounding(Rounding::same(5.0));
                        if ui.add(cancel_btn).clicked() {
                            self.cancel_active_task();
                        }
                    });
                });
            }
        });
    }

    fn render_left_column(&mut self, ui: &mut egui::Ui) {
        // File target & dropzone panel
        surface_panel().show(ui, |ui| {
            ui.horizontal(|ui| {
                panel_heading(
                    ui,
                    if self.operation.is_encrypt() {
                        "Target Media"
                    } else {
                        "Media Terenkripsi"
                    },
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let pick_label = if self.input_path.is_some() {
                        "Ganti Media..."
                    } else {
                        "Pilih File Media..."
                    };
                    let pick_btn = egui::Button::new(
                        RichText::new(pick_label).size(12.0).color(COLOR_TEXT_PRIMARY),
                    )
                    .fill(COLOR_SURFACE_HOVER)
                    .stroke(Stroke::new(1.0_f32, COLOR_BORDER_STRONG))
                    .rounding(Rounding::same(6.0))
                    .min_size(Vec2::new(124.0, 26.0));

                    if ui.add_enabled(!self.is_processing, pick_btn).clicked() {
                        self.pick_media_file();
                    }

                    if self.operation == OperationKind::Decrypt {
                        if let Some(last_enc) = self.last_encrypted_path.clone() {
                            if self.input_path.as_ref() != Some(&last_enc) && last_enc.exists() {
                                let quick_btn = egui::Button::new(
                                    RichText::new("Pakai Hasil Terakhir")
                                        .size(11.5)
                                        .color(Color32::WHITE),
                                )
                                .fill(COLOR_DECRYPT_PRIMARY)
                                .rounding(Rounding::same(6.0))
                                .min_size(Vec2::new(132.0, 26.0));

                                if ui.add_enabled(!self.is_processing, quick_btn).clicked() {
                                    self.load_file_path(last_enc);
                                }
                            }
                        }
                    }
                });
            });

            ui.add_space(6.0);
            self.render_dropzone_or_file_info(ui);
        });

        ui.add_space(10.0);

        // Secret key & algorithm selector panel
        surface_panel().show(ui, |ui| {
            ui.horizontal(|ui| {
                panel_heading(ui, "Kunci & Algoritma");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let key_info = if self.key.is_empty() {
                        "Kunci belum diisi".to_string()
                    } else {
                        format!("{} byte", self.key.len())
                    };
                    ui.label(
                        RichText::new(key_info)
                            .monospace()
                            .size(11.0)
                            .color(if self.key.is_empty() {
                                COLOR_TEXT_MUTED
                            } else {
                                self.operation.accent_color()
                            }),
                    );
                });
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let toggle_w = 76.0;
                let edit_w = (ui.available_width() - toggle_w - 8.0).max(120.0);
                let key_edit = egui::TextEdit::singleline(&mut self.key)
                    .password(!self.show_key)
                    .hint_text("Masukkan kunci rahasia...")
                    .desired_width(edit_w);
                ui.add_enabled(!self.is_processing, key_edit);

                let toggle_label = if self.show_key { "Tutup" } else { "Lihat" };
                let toggle_btn = egui::Button::new(
                    RichText::new(toggle_label)
                        .size(11.5)
                        .color(COLOR_TEXT_SECONDARY),
                )
                .fill(COLOR_WELL)
                .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                .rounding(Rounding::same(5.0))
                .min_size(Vec2::new(toggle_w, 24.0));

                if ui.add_enabled(!self.is_processing, toggle_btn).clicked() {
                    self.show_key = !self.show_key;
                }
            });

            ui.add_space(8.0);
            for candidate in [
                CryptoMode::Vigenere,
                CryptoMode::StreamXor,
                CryptoMode::SuperEncryption,
            ] {
                self.render_algorithm_card(ui, candidate);
                ui.add_space(4.0);
            }
        });
    }

    fn render_dropzone_or_file_info(&mut self, ui: &mut egui::Ui) {
        if let Some(path) = self.input_path.clone() {
            let kind = detect_media_kind(&path);
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("media")
                .to_string();
            let parent_dir = path
                .parent()
                .map(|p| p.display().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ".".to_string());

            egui::Frame::none()
                .fill(COLOR_WELL)
                .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                .rounding(Rounding::same(7.0))
                .inner_margin(Margin::same(10.0))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        media_kind_badge(ui, kind);
                        ui.label(
                            RichText::new(&file_name)
                                .monospace()
                                .strong()
                                .size(13.0)
                                .color(COLOR_TEXT_PRIMARY),
                        );
                    });
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(parent_dir)
                            .monospace()
                            .size(10.5)
                            .color(COLOR_TEXT_MUTED),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "{}  •  {} chunk @ 1 MB",
                            format_bytes(self.file_size_bytes),
                            self.total_chunks
                        ))
                        .size(11.5)
                        .color(COLOR_TEXT_SECONDARY),
                    );
                });
        } else {
            let is_hovering_drop =
                !self.is_processing && ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
            let dash_color = if is_hovering_drop {
                self.operation.accent_color()
            } else {
                COLOR_BORDER_STRONG
            };

            let frame_res = egui::Frame::none()
                .fill(COLOR_WELL)
                .rounding(Rounding::same(7.0))
                .inner_margin(Margin::symmetric(12.0, 12.0))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        let headline = if is_hovering_drop {
                            "Lepaskan file media untuk memuat..."
                        } else if self.operation.is_encrypt() {
                            "Seret & lepas file media ke sini, atau klik Pilih File Media..."
                        } else {
                            "Seret file *_encrypted ke sini, atau klik Pilih File Media..."
                        };
                        ui.label(
                            RichText::new(headline)
                                .size(12.5)
                                .strong()
                                .color(if is_hovering_drop {
                                    self.operation.accent_color()
                                } else {
                                    COLOR_TEXT_PRIMARY
                                }),
                        );
                        ui.add_space(5.0);
                        ui.label(
                            RichText::new(
                                "Ekstensi didukung: Video (.mp4, .mkv, .avi, .mov, .webm)  •  Audio (.mp3, .wav, .flac, .aac, .ogg)\nGambar (.png, .jpg, .webp, .gif, .bmp)  •  Dokumen & Lainnya (.pdf, .docx, .zip, *.*)",
                            )
                            .size(10.5)
                            .color(COLOR_TEXT_MUTED),
                        );
                    });
                });

            let rect = frame_res.response.rect;
            draw_dashed_rect(
                ui.painter(),
                rect,
                Stroke::new(1.2_f32, dash_color),
                6.0,
                4.0,
            );

            let click_res = frame_res.response.interact(Sense::click());
            if !self.is_processing && click_res.clicked() {
                self.pick_media_file();
            }
        }
    }

    fn render_algorithm_card(&mut self, ui: &mut egui::Ui, candidate: CryptoMode) {
        let selected = self.mode == candidate;
        let accent = self.operation.accent_color();
        let bg = if selected {
            self.operation.tint_color()
        } else {
            COLOR_WELL
        };
        let border = if selected { accent } else { COLOR_BORDER };

        let frame_res = egui::Frame::none()
            .fill(bg)
            .stroke(Stroke::new(1.0_f32, border))
            .rounding(Rounding::same(7.0))
            .inner_margin(Margin::symmetric(10.0, 7.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (dot_rect, _) =
                        ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                    let center = dot_rect.center();
                    ui.painter().circle_stroke(
                        center,
                        6.0,
                        Stroke::new(
                            1.5_f32,
                            if selected {
                                accent
                            } else {
                                COLOR_BORDER_STRONG
                            },
                        ),
                    );
                    if selected {
                        ui.painter().circle_filled(center, 3.2, accent);
                    }

                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(candidate.display_name())
                                .size(12.0)
                                .strong()
                                .color(if selected {
                                    COLOR_TEXT_PRIMARY
                                } else {
                                    COLOR_TEXT_SECONDARY
                                }),
                        );
                        ui.label(
                            RichText::new(candidate.summary())
                                .size(10.5)
                                .color(COLOR_TEXT_MUTED),
                        );
                    });
                });
            });

        let interact = frame_res.response.interact(Sense::click());
        if !self.is_processing && interact.clicked() {
            self.mode = candidate;
        }
    }

    fn render_right_column(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Pipeline Preview, Pace Selector & Execute Panel
        surface_panel().show(ui, |ui| {
            panel_heading(ui, "Pipeline & Mode Eksekusi");
            ui.add_space(6.0);

            let input_name = self
                .input_path
                .as_deref()
                .and_then(Path::file_name)
                .and_then(|s| s.to_str())
                .unwrap_or("belum dipilih");
            let output_name = self
                .input_path
                .as_deref()
                .map(|p| build_output_path(p, self.operation.is_encrypt()))
                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
                .unwrap_or_else(|| "-".to_string());

            egui::Frame::none()
                .fill(COLOR_WELL)
                .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                .rounding(Rounding::same(7.0))
                .inner_margin(Margin::same(10.0))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    pipeline_row(ui, "INPUT", input_name, COLOR_TEXT_PRIMARY);
                    ui.add_space(3.0);
                    pipeline_row(
                        ui,
                        if self.operation.is_encrypt() {
                            "OUTPUT"
                        } else {
                            "PULIHKAN"
                        },
                        &output_name,
                        self.operation.accent_color(),
                    );
                    ui.add_space(4.0);
                    let ext_note = if self.operation.is_encrypt() {
                        "Ekstensi file tetap dipertahankan; file terenkripsi tidak dapat dibuka sampai didekripsi."
                    } else {
                        "Byte asli dan ekstensi file akan dipulihkan identik sesuai kunci."
                    };
                    ui.label(RichText::new(ext_note).size(10.5).color(COLOR_TEXT_MUTED));
                });

            ui.add_space(8.0);

            // Execution Pace selector
            ui.label(
                RichText::new("Alur Tampilan Proses:")
                    .size(11.0)
                    .color(COLOR_TEXT_SECONDARY),
            );
            ui.horizontal_wrapped(|ui| {
                for pace_opt in [
                    ExecutionPace::Fast,
                    ExecutionPace::TimedDemo,
                    ExecutionPace::InteractiveStep,
                ] {
                    let active = self.pace == pace_opt;
                    let pill = egui::Button::new(
                        RichText::new(pace_opt.label())
                            .size(11.5)
                            .strong()
                            .color(if active {
                                COLOR_TEXT_PRIMARY
                            } else {
                                COLOR_TEXT_SECONDARY
                            }),
                    )
                    .fill(if active {
                        self.operation.tint_color()
                    } else {
                        COLOR_WELL
                    })
                    .stroke(Stroke::new(
                        1.0_f32,
                        if active {
                            self.operation.accent_color()
                        } else {
                            COLOR_BORDER
                        },
                    ))
                    .rounding(Rounding::same(5.0));

                    if ui.add_enabled(!self.is_processing, pill).clicked() {
                        self.pace = pace_opt;
                    }
                }
            });
            ui.label(
                RichText::new(self.pace.summary())
                    .size(10.5)
                    .color(COLOR_TEXT_MUTED),
            );

            ui.add_space(8.0);

            let cta_label = if self.operation.is_encrypt() {
                "Mulai Enkripsi Media"
            } else {
                "Mulai Dekripsi Media"
            };
            let can_execute =
                !self.is_processing && self.input_path.is_some() && !self.key.is_empty();

            let cta_btn = egui::Button::new(
                RichText::new(cta_label)
                    .size(13.5)
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(self.operation.primary_color())
            .rounding(Rounding::same(7.0))
            .min_size(Vec2::new(ui.available_width(), 36.0));

            if ui.add_enabled(can_execute, cta_btn).clicked() {
                self.trigger_worker(ctx);
            }

            ui.add_space(5.0);
            self.render_execution_feedback(ui);
        });

        ui.add_space(10.0);

        // Progress & SHA-256 Verification Panel
        surface_panel().show(ui, |ui| {
            ui.horizontal(|ui| {
                panel_heading(ui, "Progres & Integritas SHA-256");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.is_verified_match {
                        status_pill(ui, "SHA-256 MATCH", COLOR_SUCCESS);
                    }
                });
            });

            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{:.2} s   •   {:.2} MB/s   •   {} / {}",
                    self.elapsed_ms as f64 / 1000.0,
                    self.throughput,
                    format_bytes(self.bytes_processed),
                    format_bytes(self.total_bytes)
                ))
                .monospace()
                .size(11.5)
                .color(COLOR_TEXT_SECONDARY),
            );

            ui.add_space(5.0);
            ui.add(
                egui::ProgressBar::new(self.progress)
                    .show_percentage()
                    .desired_height(15.0)
                    .rounding(Rounding::same(4.0))
                    .fill(self.operation.accent_color()),
            );

            ui.add_space(6.0);
            let sha_in_val = self.sha256_in.clone();
            sha_hash_row(ui, "SHA-256 Input", &sha_in_val);
            ui.add_space(4.0);
            let sha_out_val = self.sha256_out.clone();
            sha_hash_row(ui, "SHA-256 Output", &sha_out_val);
        });
    }

    fn render_execution_feedback(&self, ui: &mut egui::Ui) {
        if let Some(err) = &self.last_error {
            ui.label(RichText::new(err).size(11.5).color(COLOR_ERROR));
        } else if self.input_path.is_none() {
            ui.label(
                RichText::new("Pilih atau seret file media target terlebih dahulu.")
                    .size(11.5)
                    .color(COLOR_WARNING),
            );
        } else if self.key.is_empty() {
            ui.label(
                RichText::new("Masukkan kunci rahasia untuk memulai proses.")
                    .size(11.5)
                    .color(COLOR_WARNING),
            );
        } else if !self.is_processing {
            ui.label(
                RichText::new(&self.status)
                    .size(11.5)
                    .color(COLOR_SUCCESS),
            );
        }
    }

    fn render_inspector_tab(&mut self, ui: &mut egui::Ui) {
        let avail_h = ui.available_height().max(240.0);
        egui::ScrollArea::vertical()
            .max_height(avail_h)
            .show(ui, |ui| {
                if self.inspector.key_bytes.is_none() && !self.is_processing {
                    surface_panel().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        panel_heading(ui, "Bedah Proses Step-by-Step (Presentasi)");
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "Belum ada eksekusi berjalan. Pada tab Kontrol, pilih file media, isi kunci, lalu pilih mode 'Presentasi (Klik Lanjut)' atau 'Bertahap (Auto)' dan klik Mulai. Setiap tahap akan terbuka satu per satu di halaman ini.",
                            )
                            .size(12.0)
                            .color(COLOR_TEXT_SECONDARY),
                        );
                    });
                    return;
                }

                let run_mode = self.inspector.run_mode.unwrap_or(self.mode);
                let run_encrypt = self
                    .inspector
                    .run_encrypt
                    .unwrap_or_else(|| self.operation.is_encrypt());

                // Section A: Stage 1 - Key Derivation
                surface_panel().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    panel_heading(ui, "Tahap 1 — Penurunan Kunci & Seed FNV-1a 64-bit");
                    ui.add_space(6.0);
                    if let (Some(kb), Some(seed)) =
                        (&self.inspector.key_bytes, self.inspector.fnv1a_seed)
                    {
                        let preview_len = kb.len().min(16);
                        let key_hex = format_bytes_hex(&kb[..preview_len]);
                        let suffix = if kb.len() > preview_len { " ..." } else { "" };

                        well_box(ui, |ui| {
                            pipeline_row(
                                ui,
                                "KEY BYTE",
                                &format!("{} ({} byte){}", key_hex, kb.len(), suffix),
                                COLOR_TEXT_PRIMARY,
                            );
                            ui.add_space(3.0);
                            pipeline_row(
                                ui,
                                "FNV-1a",
                                &format!("0x{:016X}  (desimal: {})", seed, seed),
                                self.operation.accent_color(),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "Rumus FNV-1a: hash = (hash ^ byte_kunci) * 0x100000001B3 (basis awal 0xCBF29CE484222325). Nilai ini menjadi seed awal PRNG LCG.",
                                )
                                .size(11.0)
                                .color(COLOR_TEXT_MUTED),
                            );
                        });
                    } else {
                        waiting_placeholder(ui, "Menunggu Tahap 1...");
                    }
                });

                ui.add_space(10.0);

                // Section B: Stage 2 - Sample Header Bytes
                surface_panel().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    panel_heading(ui, "Tahap 2 — Sampel 8 Byte Awal Header File Input");
                    ui.add_space(6.0);
                    if let Some(sample) = &self.inspector.input_sample {
                        well_box(ui, |ui| {
                            render_byte_strip(ui, "INPUT HEX", sample, COLOR_TEXT_PRIMARY);
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "ASCII aman: [{}]  •  Ukuran total: {} ({} chunk @ 1 MB)",
                                    format_safe_ascii(sample),
                                    format_bytes(self.total_bytes),
                                    self.total_chunks
                                ))
                                .monospace()
                                .size(11.0)
                                .color(COLOR_TEXT_SECONDARY),
                            );
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(
                                    "8 byte awal biasanya berisi magic bytes/header format file (mis. PNG, MP4 ftyp, ID3 MP3). Jika header ini diacak saat enkripsi, file tetap berekstensi sama tetapi tidak bisa dibuka aplikasi media.",
                                )
                                .size(11.0)
                                .color(COLOR_TEXT_MUTED),
                            );
                        });
                    } else {
                        waiting_placeholder(ui, "Menunggu Tahap 2 (klik Lanjut jika mode Presentasi)...");
                    }
                });

                ui.add_space(10.0);

                // Section C: Stage 3 - Cipher Transformation Table & Byte #0 Formula
                surface_panel().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    panel_heading(
                        ui,
                        &format!(
                            "Tahap 3 — Bedah Transformasi Byte ({} | {})",
                            run_mode.display_name(),
                            if run_encrypt { "Enkripsi" } else { "Dekripsi" }
                        ),
                    );
                    ui.add_space(6.0);
                    if let Some(traces) = &self.inspector.traces {
                        if let Some(first) = traces.first() {
                            well_box(ui, |ui| {
                                ui.label(
                                    RichText::new("Contoh Perhitungan Nyata pada Byte #0:")
                                        .size(11.5)
                                        .strong()
                                        .color(self.operation.accent_color()),
                                );
                                ui.add_space(3.0);
                                for line in explain_byte_zero(run_mode, run_encrypt, first) {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .size(11.0)
                                            .color(COLOR_TEXT_PRIMARY),
                                    );
                                }
                            });
                            ui.add_space(8.0);
                        }

                        well_box(ui, |ui| {
                            egui::Grid::new("cipher_trace_grid")
                                .num_columns(6)
                                .striped(true)
                                .spacing([14.0, 5.0])
                                .show(ui, |ui| {
                                    for hdr in [
                                        "Idx",
                                        "Input",
                                        "Key (Vig)",
                                        "Hasil Lapis 1",
                                        "Keystream LCG",
                                        "Output",
                                    ] {
                                        ui.label(
                                            RichText::new(hdr)
                                                .monospace()
                                                .strong()
                                                .size(11.0)
                                                .color(COLOR_TEXT_SECONDARY),
                                        );
                                    }
                                    ui.end_row();

                                    for t in traces {
                                        ui.label(
                                            RichText::new(format!("#{}", t.index))
                                                .monospace()
                                                .size(11.0)
                                                .color(COLOR_TEXT_MUTED),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "0x{:02X} ({:3})",
                                                t.input_byte, t.input_byte
                                            ))
                                            .monospace()
                                            .size(11.0)
                                            .color(COLOR_TEXT_PRIMARY),
                                        );
                                        let key_str = if run_mode == CryptoMode::StreamXor {
                                            "-".to_string()
                                        } else {
                                            format!(
                                                "0x{:02X} ({:3})",
                                                t.vigenere_key_byte, t.vigenere_key_byte
                                            )
                                        };
                                        ui.label(
                                            RichText::new(key_str)
                                                .monospace()
                                                .size(11.0)
                                                .color(COLOR_TEXT_SECONDARY),
                                        );
                                        let stage1_str = if run_mode == CryptoMode::SuperEncryption
                                        {
                                            format!(
                                                "0x{:02X} ({:3})",
                                                t.after_stage1, t.after_stage1
                                            )
                                        } else {
                                            "-".to_string()
                                        };
                                        ui.label(
                                            RichText::new(stage1_str)
                                                .monospace()
                                                .size(11.0)
                                                .color(COLOR_LOG_PROGRESS),
                                        );
                                        let ks_str = if run_mode == CryptoMode::Vigenere {
                                            "-".to_string()
                                        } else {
                                            format!(
                                                "0x{:02X} ({:3})",
                                                t.xor_keystream_byte, t.xor_keystream_byte
                                            )
                                        };
                                        ui.label(
                                            RichText::new(ks_str)
                                                .monospace()
                                                .size(11.0)
                                                .color(COLOR_WARNING),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "0x{:02X} ({:3})",
                                                t.output_byte, t.output_byte
                                            ))
                                            .monospace()
                                            .strong()
                                            .size(11.0)
                                            .color(COLOR_SUCCESS),
                                        );
                                        ui.end_row();
                                    }
                                });
                        });
                    } else {
                        waiting_placeholder(
                            ui,
                            "Menunggu Tahap 3 (klik Lanjut untuk membedah transformasi byte)...",
                        );
                    }
                });

                ui.add_space(10.0);

                // Section D: Stage 4 & 5 - Chunk Progress, Before/After Header Comparison & SHA-256
                surface_panel().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        panel_heading(
                            ui,
                            "Tahap 4 & 5 — Progres Chunk, Perbandingan Output & SHA-256",
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.is_verified_match {
                                status_pill(ui, "SHA-256 MATCH", COLOR_SUCCESS);
                            }
                        });
                    });
                    ui.add_space(6.0);

                    ui.add(
                        egui::ProgressBar::new(self.progress)
                            .show_percentage()
                            .desired_height(15.0)
                            .rounding(Rounding::same(4.0))
                            .fill(self.operation.accent_color()),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "Chunk: {}/{}   •   Diproses: {} / {}   •   Kecepatan: {:.2} MB/s",
                            self.current_chunk,
                            self.total_chunks,
                            format_bytes(self.bytes_processed),
                            format_bytes(self.total_bytes),
                            self.throughput
                        ))
                        .monospace()
                        .size(11.0)
                        .color(COLOR_TEXT_SECONDARY),
                    );

                    ui.add_space(6.0);
                    if let (Some(in_s), Some(out_s)) =
                        (&self.inspector.input_sample, &self.inspector.output_sample)
                    {
                        well_box(ui, |ui| {
                            render_byte_strip(ui, "HEADER INPUT ", in_s, COLOR_TEXT_PRIMARY);
                            ui.add_space(3.0);
                            render_byte_strip(ui, "HEADER OUTPUT", out_s, COLOR_SUCCESS);
                            ui.add_space(4.0);
                            let summary = if run_encrypt {
                                "Header berubah dari aslinya -> aplikasi media tidak mengenali isi file meski ekstensi sama."
                            } else {
                                "Header kembali ke byte asli -> file media dapat dibuka kembali secara normal."
                            };
                            ui.label(RichText::new(summary).size(11.0).color(COLOR_TEXT_MUTED));
                        });
                        ui.add_space(6.0);
                    }

                    if !self.sha256_in.is_empty() {
                        well_box(ui, |ui| {
                            pipeline_row(ui, "SHA-IN ", &self.sha256_in, COLOR_TEXT_PRIMARY);
                            ui.add_space(2.0);
                            pipeline_row(ui, "SHA-OUT", &self.sha256_out, COLOR_SUCCESS);
                        });
                    } else {
                        waiting_placeholder(
                            ui,
                            "Menunggu Tahap 4 & 5 untuk hasil akhir SHA-256...",
                        );
                    }
                });
            });
    }

    fn render_console(&mut self, ui: &mut egui::Ui) {
        surface_panel().show(ui, |ui| {
            ui.horizontal(|ui| {
                panel_heading(ui, "Console Eksekusi");
                ui.add_space(4.0);
                status_pill(ui, &format!("{} LOG", self.logs.len()), COLOR_TEXT_MUTED);

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let can_open = self.output_path.is_some();
                    let open_btn = egui::Button::new(
                        RichText::new("Buka Folder Hasil").size(11.5),
                    )
                    .rounding(Rounding::same(5.0));

                    if ui.add_enabled(can_open, open_btn).clicked() {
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

                    let clear_btn =
                        egui::Button::new(RichText::new("Bersihkan").size(11.5))
                            .rounding(Rounding::same(5.0));
                    if ui.add(clear_btn).clicked() {
                        self.logs.clear();
                    }

                    ui.checkbox(&mut self.auto_scroll_log, "Auto-scroll");
                });
            });

            ui.add_space(5.0);
            let log_height = (ui.available_height() - 4.0).max(115.0);
            egui::Frame::none()
                .fill(COLOR_WELL)
                .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                .rounding(Rounding::same(6.0))
                .inner_margin(Margin::same(8.0))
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
                                    LogLevel::Progress => COLOR_LOG_PROGRESS,
                                    LogLevel::Success => COLOR_SUCCESS,
                                    LogLevel::Error => COLOR_ERROR,
                                };
                                ui.label(
                                    RichText::new(format!(
                                        "[{}] [{:<8}] {}",
                                        entry.timestamp,
                                        entry.level.label(),
                                        entry.message
                                    ))
                                    .monospace()
                                    .size(11.0)
                                    .color(color),
                                );
                            }
                        });
                });
        });
    }
}

impl eframe::App for CryptoApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_channels();
        if self.is_processing && self.inspector.waiting_prompt.is_none() {
            ctx.request_repaint();
        }

        // Accept any media file drag-and-drop onto the window when idle.
        if !self.is_processing {
            let dropped: Option<PathBuf> =
                ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()));
            if let Some(path) = dropped {
                self.load_file_path(path);
            }
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(COLOR_BASE)
                    .inner_margin(Margin::same(16.0)),
            )
            .show(ctx, |ui| {
                self.render_header(ui);
                ui.add_space(10.0);
                self.render_stage_stepper(ui);
                ui.add_space(10.0);

                match self.active_tab {
                    AppTab::Controls => {
                        ui.columns(2, |cols| {
                            cols[0].vertical(|ui| self.render_left_column(ui));
                            cols[1].vertical(|ui| self.render_right_column(ui, ctx));
                        });
                        ui.add_space(10.0);
                        self.render_console(ui);
                    }
                    AppTab::Inspector => {
                        self.render_inspector_tab(ui);
                    }
                }
            });
    }
}

fn surface_panel() -> egui::Frame {
    egui::Frame::none()
        .fill(COLOR_SURFACE)
        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(12.0))
}

fn well_box(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(COLOR_WELL)
        .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
        .rounding(Rounding::same(7.0))
        .inner_margin(Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

fn waiting_placeholder(ui: &mut egui::Ui, msg: &str) {
    well_box(ui, |ui| {
        ui.label(RichText::new(msg).size(11.5).color(COLOR_TEXT_MUTED));
    });
}

fn panel_heading(ui: &mut egui::Ui, title: &str) {
    ui.label(
        RichText::new(title)
            .size(13.0)
            .strong()
            .color(COLOR_TEXT_PRIMARY),
    );
}

fn status_pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(COLOR_WELL)
        .stroke(Stroke::new(1.0_f32, color.linear_multiply(0.55)))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(8.0, 2.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 3.0, color);
                ui.label(
                    RichText::new(text)
                        .monospace()
                        .strong()
                        .size(10.5)
                        .color(color),
                );
            });
        });
}

fn media_kind_badge(ui: &mut egui::Ui, kind: MediaKind) {
    let color = match kind {
        MediaKind::Video => COLOR_ENCRYPT_ACCENT,
        MediaKind::Audio => COLOR_DECRYPT_ACCENT,
        MediaKind::Image => COLOR_WARNING,
        MediaKind::Document => COLOR_LOG_PROGRESS,
        MediaKind::Other => COLOR_TEXT_SECONDARY,
    };
    egui::Frame::none()
        .fill(COLOR_SURFACE)
        .stroke(Stroke::new(1.0_f32, color.linear_multiply(0.6)))
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(
                RichText::new(kind.label())
                    .monospace()
                    .strong()
                    .size(10.0)
                    .color(color),
            );
        });
}

fn pipeline_row(ui: &mut egui::Ui, tag: &str, value: &str, value_color: Color32) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(74.0, 18.0),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.label(
                    RichText::new(tag)
                        .monospace()
                        .strong()
                        .size(10.5)
                        .color(COLOR_TEXT_MUTED),
                );
            },
        );
        ui.label(
            RichText::new(value)
                .monospace()
                .size(11.5)
                .color(value_color),
        );
    });
}

fn render_byte_strip(ui: &mut egui::Ui, label: &str, bytes: &[u8], accent: Color32) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("{}:", label))
                .monospace()
                .strong()
                .size(11.0)
                .color(COLOR_TEXT_MUTED),
        );
        for b in bytes {
            egui::Frame::none()
                .fill(COLOR_SURFACE)
                .stroke(Stroke::new(1.0_f32, COLOR_BORDER))
                .rounding(Rounding::same(4.0))
                .inner_margin(Margin::symmetric(6.0, 2.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("{:02X}", b))
                            .monospace()
                            .strong()
                            .size(11.5)
                            .color(accent),
                    );
                });
        }
    });
}

fn format_bytes_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_safe_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn explain_byte_zero(mode: CryptoMode, encrypt: bool, t: &ByteTransformTrace) -> Vec<String> {
    match mode {
        CryptoMode::Vigenere => {
            let op = if encrypt { "+" } else { "-" };
            vec![format!(
                "Vigenere Mod 256: ({} {} {}) mod 256 = {}  [0x{:02X} {} 0x{:02X} -> 0x{:02X}]",
                t.input_byte,
                op,
                t.vigenere_key_byte,
                t.output_byte,
                t.input_byte,
                op,
                t.vigenere_key_byte,
                t.output_byte
            )]
        }
        CryptoMode::StreamXor => vec![
            format!(
                "1) LCG State: (0x{:X} * 1103515245 + 12345) & 0x7FFFFFFF = 0x{:X}",
                t.lcg_state_before, t.lcg_state_after
            ),
            format!(
                "2) Keystream Byte = (0x{:X} >> 16) & 0xFF = 0x{:02X} ({})",
                t.lcg_state_after, t.xor_keystream_byte, t.xor_keystream_byte
            ),
            format!(
                "3) XOR: 0x{:02X} ({}) XOR 0x{:02X} ({}) = 0x{:02X} ({})",
                t.input_byte,
                t.input_byte,
                t.xor_keystream_byte,
                t.xor_keystream_byte,
                t.output_byte,
                t.output_byte
            ),
        ],
        CryptoMode::SuperEncryption => {
            if encrypt {
                vec![
                    format!(
                        "Lapis 1 (Vigenere): ({} + {}) mod 256 = {}  [0x{:02X} -> 0x{:02X}]",
                        t.input_byte, t.vigenere_key_byte, t.after_stage1, t.input_byte, t.after_stage1
                    ),
                    format!(
                        "Lapis 2 (LCG State -> KS): 0x{:X} -> 0x{:X}, Keystream = 0x{:02X} ({})",
                        t.lcg_state_before,
                        t.lcg_state_after,
                        t.xor_keystream_byte,
                        t.xor_keystream_byte
                    ),
                    format!(
                        "Lapis 2 (Stream XOR): 0x{:02X} XOR 0x{:02X} = 0x{:02X} ({})",
                        t.after_stage1, t.xor_keystream_byte, t.output_byte, t.output_byte
                    ),
                ]
            } else {
                vec![
                    format!(
                        "Lapis 1 (Reverse XOR): 0x{:02X} XOR 0x{:02X} (dari LCG 0x{:X}) = 0x{:02X} ({})",
                        t.input_byte,
                        t.xor_keystream_byte,
                        t.lcg_state_after,
                        t.after_stage1,
                        t.after_stage1
                    ),
                    format!(
                        "Lapis 2 (Reverse Vigenere): ({} - {}) mod 256 = {}  [0x{:02X} -> 0x{:02X}]",
                        t.after_stage1,
                        t.vigenere_key_byte,
                        t.output_byte,
                        t.after_stage1,
                        t.output_byte
                    ),
                ]
            }
        }
    }
}

fn sha_hash_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(
        RichText::new(label)
            .size(11.0)
            .color(COLOR_TEXT_SECONDARY),
    );
    ui.horizontal(|ui| {
        let copy_w = 54.0;
        let field_w = (ui.available_width() - copy_w - 6.0).max(120.0);
        let mut display_val = value.to_string();
        ui.add_enabled(
            false,
            egui::TextEdit::singleline(&mut display_val)
                .font(egui::TextStyle::Monospace)
                .hint_text("Menunggu hasil proses...")
                .desired_width(field_w),
        );
        let copy_btn = egui::Button::new(RichText::new("Salin").size(11.0))
            .rounding(Rounding::same(5.0))
            .min_size(Vec2::new(copy_w, 22.0));
        if ui.add_enabled(!value.is_empty(), copy_btn).clicked() {
            ui.ctx().copy_text(value.to_string());
        }
    });
}

fn draw_dashed_rect(
    painter: &egui::Painter,
    rect: Rect,
    stroke: Stroke,
    dash: f32,
    gap: f32,
) {
    let edges = [
        (rect.left_top(), rect.right_top()),
        (rect.right_top(), rect.right_bottom()),
        (rect.right_bottom(), rect.left_bottom()),
        (rect.left_bottom(), rect.left_top()),
    ];
    for (start, end) in edges {
        let delta = end - start;
        let len = delta.length();
        if len <= f32::EPSILON {
            continue;
        }
        let dir = delta / len;
        let mut offset = 0.0;
        while offset < len {
            let seg_end = (offset + dash).min(len);
            let p0: Pos2 = start + dir * offset;
            let p1: Pos2 = start + dir * seg_end;
            painter.line_segment([p0, p1], stroke);
            offset += dash + gap;
        }
    }
}

fn apply_obsidian_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = COLOR_BASE;
    visuals.window_fill = COLOR_SURFACE;
    visuals.extreme_bg_color = COLOR_WELL;
    visuals.widgets.noninteractive.bg_fill = COLOR_SURFACE;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, COLOR_TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = COLOR_WELL;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, COLOR_TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = COLOR_SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, COLOR_BORDER_STRONG);
    visuals.selection.bg_fill = COLOR_ENCRYPT_PRIMARY;
    visuals.selection.stroke = Stroke::new(1.2_f32, COLOR_ENCRYPT_ACCENT);
    style.visuals = visuals;

    ctx.set_style(style);
}
