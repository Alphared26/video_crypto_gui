use chrono::Local;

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
