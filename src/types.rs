use std::path::Path;

use chrono::Local;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MediaKind {
    Video,
    Audio,
    Image,
    Document,
    Other,
}

impl MediaKind {
    pub fn label(self) -> &'static str {
        match self {
            MediaKind::Video => "VIDEO",
            MediaKind::Audio => "AUDIO",
            MediaKind::Image => "GAMBAR",
            MediaKind::Document => "DOKUMEN",
            MediaKind::Other => "FILE",
        }
    }
}

pub fn detect_media_kind(path: &Path) -> MediaKind {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "flv" | "wmv" | "m4v" | "3gp" | "ts"
        | "mpeg" | "mpg" => MediaKind::Video,
        "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "opus" | "wma" | "aiff" | "alac" => {
            MediaKind::Audio
        }
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tiff" | "tif" | "svg" | "heic"
        | "ico" | "raw" => MediaKind::Image,
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "csv" | "zip"
        | "rar" | "7z" => MediaKind::Document,
        _ => MediaKind::Other,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CryptoMode {
    Vigenere,
    StreamXor,
    SuperEncryption,
}

impl CryptoMode {
    pub fn display_name(self) -> &'static str {
        match self {
            CryptoMode::Vigenere => "Extended Vigenere (Mod 256)",
            CryptoMode::StreamXor => "Stream Cipher XOR (LCG)",
            CryptoMode::SuperEncryption => "Super Enkripsi (Vigenere + Stream XOR)",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            CryptoMode::Vigenere => "Substitusi byte modulo 256 dengan offset global antar-chunk.",
            CryptoMode::StreamXor => "XOR keystream PRNG LCG dengan seed FNV-1a 64-bit dari kunci.",
            CryptoMode::SuperEncryption => {
                "Kaskade Vigenere lalu Stream XOR dalam satu pass memori."
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogLevel {
    Info,
    Progress,
    Success,
    Error,
}

impl LogLevel {
    pub fn label(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Progress => "PROGRESS",
            LogLevel::Success => "SUCCESS",
            LogLevel::Error => "ERROR",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

impl LogEntry {
    pub fn now(level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level,
            message: message.into(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExecutionPace {
    Fast,
    TimedDemo,
    InteractiveStep,
}

impl ExecutionPace {
    pub fn label(self) -> &'static str {
        match self {
            ExecutionPace::Fast => "Cepat",
            ExecutionPace::TimedDemo => "Bertahap (Auto)",
            ExecutionPace::InteractiveStep => "Presentasi (Klik Lanjut)",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            ExecutionPace::Fast => "Eksekusi langsung tanpa jeda (kecepatan penuh).",
            ExecutionPace::TimedDemo => {
                "Jeda otomatis di setiap tahap agar alur terlihat mengalir."
            }
            ExecutionPace::InteractiveStep => {
                "Berhenti di tiap tahap sampai tombol Lanjut Tahap diklik."
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum ProcessStage {
    KeyDerivation = 0,
    SampleInspection = 1,
    CipherTransform = 2,
    ChunkStreaming = 3,
    HashVerification = 4,
}

impl ProcessStage {
    pub const ALL: [ProcessStage; 5] = [
        ProcessStage::KeyDerivation,
        ProcessStage::SampleInspection,
        ProcessStage::CipherTransform,
        ProcessStage::ChunkStreaming,
        ProcessStage::HashVerification,
    ];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn short_title(self) -> &'static str {
        match self {
            ProcessStage::KeyDerivation => "1. Kunci & Seed",
            ProcessStage::SampleInspection => "2. Sampel Header",
            ProcessStage::CipherTransform => "3. Proses Cipher",
            ProcessStage::ChunkStreaming => "4. Stream Chunk",
            ProcessStage::HashVerification => "5. SHA-256",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            ProcessStage::KeyDerivation => "Tahap 1: Konversi Kunci & Seed FNV-1a",
            ProcessStage::SampleInspection => "Tahap 2: Inspeksi Sampel Header File",
            ProcessStage::CipherTransform => "Tahap 3: Bedah Transformasi Byte Cipher",
            ProcessStage::ChunkStreaming => "Tahap 4: Pemrosesan Stream per Chunk 1 MB",
            ProcessStage::HashVerification => "Tahap 5: Finalisasi SHA-256 & Verifikasi",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ByteTransformTrace {
    pub index: usize,
    pub input_byte: u8,
    pub vigenere_key_byte: u8,
    pub after_stage1: u8,
    pub lcg_state_before: u64,
    pub lcg_state_after: u64,
    pub xor_keystream_byte: u8,
    pub output_byte: u8,
}

#[derive(Clone, Debug)]
pub enum StageEvent {
    StageStarted {
        stage: ProcessStage,
    },
    KeyDerived {
        key_bytes: Vec<u8>,
        fnv1a_seed: u64,
    },
    SampleLoaded {
        input_sample: Vec<u8>,
        total_bytes: u64,
        total_chunks: usize,
    },
    CipherTraced {
        traces: Vec<ByteTransformTrace>,
    },
    WaitingForStep {
        stage: ProcessStage,
        prompt: String,
    },
    StageCompleted {
        stage: ProcessStage,
    },
    OutputSampleVerified {
        output_sample: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
pub struct ProgressReport {
    pub bytes_processed: u64,
    pub total_bytes: u64,
    pub speed_mb_s: f64,
    pub current_chunk: usize,
    pub total_chunks: usize,
}

#[derive(Clone, Debug)]
pub struct TaskResult {
    pub success: bool,
    pub message: String,
    pub elapsed_ms: u128,
    pub sha256_in: String,
    pub sha256_out: String,
    pub output_path: Option<std::path::PathBuf>,
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}
