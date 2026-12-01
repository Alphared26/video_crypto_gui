use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::crypto::CryptoEngine;
use crate::types::{format_bytes, CryptoMode, LogEntry, LogLevel, ProgressReport, TaskResult};

pub const BUFFER_SIZE: usize = 1_048_576;

fn is_enc(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("enc"))
}

fn legacy_stem(path: &Path) -> Option<&str> {
    path.extension()
        .filter(|ext| ext.eq_ignore_ascii_case("mp4"))?;
    path.file_stem()?.to_str()?.strip_suffix("_encrypted")
}

pub fn is_encrypted_path(path: &Path) -> bool {
    is_enc(path) || legacy_stem(path).is_some()
}

pub fn build_output_path(input_path: &Path, encrypt: bool) -> PathBuf {
    if encrypt {
        let mut name = input_path.file_name().unwrap_or_default().to_os_string();
        name.push(".enc");
        return input_path.with_file_name(name);
    }

    if let Some(stem) = legacy_stem(input_path) {
        return input_path.with_file_name(format!("{stem}_decrypted.mp4"));
    }

    let original = input_path.with_extension("");
    let mut name = original.file_stem().unwrap_or_default().to_os_string();
    name.push("_decrypted");
    if let Some(ext) = original.extension() {
        name.push(".");
        name.push(ext);
    }
    input_path.with_file_name(name)
}

pub fn run_crypto_task(
    input_path: PathBuf,
    key: String,
    mode: CryptoMode,
    encrypt: bool,
    tx_progress: Sender<ProgressReport>,
    tx_log: Sender<LogEntry>,
    tx_result: Sender<TaskResult>,
    repaint_ctx: Option<eframe::egui::Context>,
) {
    let wake_ui = || {
        if let Some(ctx) = &repaint_ctx {
            ctx.request_repaint();
        }
    };

    let send_log = |level: LogLevel, msg: String| {
        let _ = tx_log.send(LogEntry::now(level, msg));
        wake_ui();
    };

    let op_label = if encrypt { "ENKRIPSI" } else { "DEKRIPSI" };
    let op_title = if encrypt { "Enkripsi" } else { "Dekripsi" };

    if !input_path.is_file() {
        let msg = format!(
            "[ERROR] File input tidak ditemukan atau tidak dapat diakses: {}",
            input_path.display()
        );
        send_log(LogLevel::Error, msg.clone());
        let _ = tx_result.send(TaskResult {
            success: false,
            message: msg,
            elapsed_ms: 0,
            sha256_in: String::new(),
            sha256_out: String::new(),
            output_path: None,
        });
        wake_ui();
        return;
    }

    if key.is_empty() || is_encrypted_path(&input_path) == encrypt {
        let msg = if key.is_empty() {
            "[ERROR] Kunci enkripsi wajib diisi."
        } else {
            "[ERROR] Enkripsi menerima video asli; dekripsi menerima .enc atau *_encrypted.mp4 lama."
        }.to_string();
        send_log(LogLevel::Error, msg.clone());
        let _ = tx_result.send(TaskResult {
            success: false,
            message: msg,
            elapsed_ms: 0,
            sha256_in: String::new(),
            sha256_out: String::new(),
            output_path: None,
        });
        wake_ui();
        return;
    }

    let output_path = build_output_path(&input_path, encrypt);
    send_log(
        LogLevel::Info,
        format!(
            "[START] Memulai proses {} | Mode: {}",
            op_label,
            mode.display_name()
        ),
    );
    send_log(
        LogLevel::Info,
        format!("File input : {}", input_path.display()),
    );
    send_log(
        LogLevel::Info,
        format!("File output: {}", output_path.display()),
    );

    let total_bytes = match std::fs::metadata(&input_path) {
        Ok(meta) => meta.len(),
        Err(err) => {
            let msg = format!("[ERROR] Gagal membaca metadata file: {}", err);
            send_log(LogLevel::Error, msg.clone());
            let _ = tx_result.send(TaskResult {
                success: false,
                message: msg,
                elapsed_ms: 0,
                sha256_in: String::new(),
                sha256_out: String::new(),
                output_path: None,
            });
            wake_ui();
            return;
        }
    };

    let total_chunks = ((total_bytes as usize).max(1)).div_ceil(BUFFER_SIZE);
    send_log(
        LogLevel::Info,
        format!(
            "[INIT] Membuka file stream ({} | {} chunk @ 1 MB)...",
            format_bytes(total_bytes),
            total_chunks
        ),
    );

    let in_file = match File::open(&input_path) {
        Ok(f) => f,
        Err(err) => {
            let msg = format!("[ERROR] Gagal membuka file sumber: {}", err);
            send_log(LogLevel::Error, msg.clone());
            let _ = tx_result.send(TaskResult {
                success: false,
                message: msg,
                elapsed_ms: 0,
                sha256_in: String::new(),
                sha256_out: String::new(),
                output_path: None,
            });
            wake_ui();
            return;
        }
    };

    let out_file = match File::create_new(&output_path) {
        Ok(f) => f,
        Err(err) => {
            let msg = format!("[ERROR] Gagal membuat file output: {}", err);
            send_log(LogLevel::Error, msg.clone());
            let _ = tx_result.send(TaskResult {
                success: false,
                message: msg,
                elapsed_ms: 0,
                sha256_in: String::new(),
                sha256_out: String::new(),
                output_path: None,
            });
            wake_ui();
            return;
        }
    };

    let mut reader = BufReader::with_capacity(BUFFER_SIZE, in_file);
    let mut writer = BufWriter::with_capacity(BUFFER_SIZE, out_file);
    let mut hasher_in = Sha256::new();
    let mut hasher_out = Sha256::new();
    let mut engine = CryptoEngine::new(mode, &key);

    send_log(
        LogLevel::Info,
        format!(
            "[INIT] Hasher SHA-256 dan {} siap (panjang kunci: {} byte, seed LCG: 0x{:016X}).",
            mode.display_name(),
            key.len(),
            engine.initial_seed()
        ),
    );

    let start = Instant::now();
    let mut buffer = vec![0u8; BUFFER_SIZE];
    let mut bytes_processed: u64 = 0;
    let mut current_chunk: usize = 0;

    loop {
        let read_bytes = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                drop(writer);
                let _ = std::fs::remove_file(&output_path);
                let msg = format!(
                    "[ERROR] Kegagalan I/O saat membaca chunk {}: {}. Proses dibatalkan tanpa mengubah file sumber.",
                    current_chunk + 1,
                    err
                );
                send_log(LogLevel::Error, msg.clone());
                let _ = tx_result.send(TaskResult {
                    success: false,
                    message: msg,
                    elapsed_ms: start.elapsed().as_millis(),
                    sha256_in: String::new(),
                    sha256_out: String::new(),
                    output_path: None,
                });
                wake_ui();
                return;
            }
        };

        current_chunk += 1;
        let chunk_slice = &mut buffer[..read_bytes];

        hasher_in.update(&*chunk_slice);
        engine.process_chunk(chunk_slice, encrypt);
        hasher_out.update(&*chunk_slice);

        if let Err(err) = writer.write_all(chunk_slice) {
            drop(writer);
            let _ = std::fs::remove_file(&output_path);
            let msg = format!(
                "[ERROR] Kegagalan I/O saat menulis chunk {}: {}. Proses dibatalkan tanpa mengubah file sumber.",
                current_chunk, err
            );
            send_log(LogLevel::Error, msg.clone());
            let _ = tx_result.send(TaskResult {
                success: false,
                message: msg,
                elapsed_ms: start.elapsed().as_millis(),
                sha256_in: String::new(),
                sha256_out: String::new(),
                output_path: None,
            });
            wake_ui();
            return;
        }

        bytes_processed += read_bytes as u64;
        let elapsed_s = start.elapsed().as_secs_f64().max(0.0001);
        let speed_mb_s = (bytes_processed as f64 / 1_048_576.0) / elapsed_s;
        let percent = if total_bytes > 0 {
            (bytes_processed as f64 / total_bytes as f64) * 100.0
        } else {
            100.0
        };

        let _ = tx_progress.send(ProgressReport {
            bytes_processed,
            total_bytes,
            speed_mb_s,
            current_chunk,
            total_chunks,
        });

        send_log(
            LogLevel::Progress,
            format!(
                "[CHUNK {}/{}] Diproses: {:.2} / {:.2} MB ({:.1}%) | Kecepatan: {:.2} MB/s",
                current_chunk,
                total_chunks,
                bytes_processed as f64 / 1_048_576.0,
                total_bytes as f64 / 1_048_576.0,
                percent,
                speed_mb_s
            ),
        );
    }

    send_log(
        LogLevel::Info,
        "[HASH] Melakukan flush buffer output dan finalisasi digest SHA-256...".to_string(),
    );

    if let Err(err) = writer.flush() {
        drop(writer);
        let _ = std::fs::remove_file(&output_path);
        let msg = format!("[ERROR] Gagal flush output ke disk: {}", err);
        send_log(LogLevel::Error, msg.clone());
        let _ = tx_result.send(TaskResult {
            success: false,
            message: msg,
            elapsed_ms: start.elapsed().as_millis(),
            sha256_in: String::new(),
            sha256_out: String::new(),
            output_path: None,
        });
        wake_ui();
        return;
    }

    let sha256_in = hex::encode(hasher_in.finalize());
    let sha256_out = hex::encode(hasher_out.finalize());
    let elapsed_ms = start.elapsed().as_millis();
    let elapsed_s = (elapsed_ms as f64 / 1000.0).max(0.0001);
    let avg_speed = (bytes_processed as f64 / 1_048_576.0) / elapsed_s;

    send_log(
        LogLevel::Success,
        format!("[HASH] SHA-256 Input : {}", sha256_in),
    );
    send_log(
        LogLevel::Success,
        format!("[HASH] SHA-256 Output: {}", sha256_out),
    );
    send_log(
        LogLevel::Success,
        format!(
            "[SUCCESS] {} selesai dalam {:.2} detik ({:.2} MB/s). Output: {}",
            op_title,
            elapsed_ms as f64 / 1000.0,
            avg_speed,
            output_path.display()
        ),
    );

    let _ = tx_result.send(TaskResult {
        success: true,
        message: format!("{} selesai tanpa error", op_title),
        elapsed_ms,
        sha256_in,
        sha256_out,
        output_path: Some(output_path),
    });
    wake_ui();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn process(path: &Path, mode: CryptoMode, encrypt: bool) -> TaskResult {
        let (tx_p, _rx_p) = mpsc::channel();
        let (tx_l, _rx_l) = mpsc::channel();
        let (tx_r, rx_r) = mpsc::channel();
        run_crypto_task(
            path.into(),
            "test-key".into(),
            mode,
            encrypt,
            tx_p,
            tx_l,
            tx_r,
            None,
        );
        rx_r.recv().unwrap()
    }

    #[test]
    fn worker_round_trip_preserves_extension_and_bytes() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("video-crypto-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let payload: Vec<u8> = (0..1_200_000)
            .map(|i| ((i * 17 + 3) & 0xFF) as u8)
            .collect();
        for (name, enc_name, dec_name, mode) in [
            (
                "sample.cut.MKV",
                "sample.cut.MKV.enc",
                "sample.cut_decrypted.MKV",
                CryptoMode::SuperEncryption,
            ),
            (
                "sample.mp4",
                "sample.mp4.enc",
                "sample_decrypted.mp4",
                CryptoMode::Vigenere,
            ),
        ] {
            let src = dir.join(name);
            let enc_path = dir.join(enc_name);
            let dec_path = dir.join(dec_name);
            std::fs::write(&src, &payload).unwrap();
            let enc = process(&src, mode, true);
            assert_eq!(enc.output_path.as_deref(), Some(enc_path.as_path()));
            let ciphertext = std::fs::read(&enc_path).unwrap();
            assert!(!process(&src, mode, true).success);
            assert_eq!(std::fs::read(&enc_path).unwrap(), ciphertext);
            let dec = process(&enc_path, mode, false);
            assert_eq!(dec.output_path.as_deref(), Some(dec_path.as_path()));
            assert_eq!(enc.sha256_in, dec.sha256_out);
            assert_eq!(std::fs::read(dec_path).unwrap(), payload);
            assert_eq!(std::fs::read(src).unwrap(), payload);
        }
        let legacy = dir.join("sample.cut_encrypted.mp4");
        std::fs::copy(dir.join("sample.mp4.enc"), &legacy).unwrap();
        let dec = process(&legacy, CryptoMode::Vigenere, false);
        assert_eq!(dec.output_path, Some(dir.join("sample.cut_decrypted.mp4")));
        assert_eq!(std::fs::read(dec.output_path.unwrap()).unwrap(), payload);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
