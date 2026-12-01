use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::crypto::CryptoEngine;
use crate::types::{format_bytes, CryptoMode, LogEntry, LogLevel, ProgressReport, TaskResult};

pub const BUFFER_SIZE: usize = 1_048_576;

pub fn build_output_path(input_path: &Path, encrypt: bool) -> PathBuf {
    let parent = input_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = input_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("video");
    let suffix = if encrypt {
        "_encrypted.mp4"
    } else {
        "_decrypted.mp4"
    };
    parent.join(format!("{}{}", stem, suffix))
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

    if !input_path.exists() {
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

    if key.is_empty() {
        let msg = "[ERROR] Kunci enkripsi wajib diisi.".to_string();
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

    let out_file = match File::create(&output_path) {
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

    #[test]
    fn worker_file_round_trip_sha256_match() {
        let temp_dir = std::env::temp_dir().join("video_crypto_gui_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let src_path = temp_dir.join("sample_test.mp4");
        let payload: Vec<u8> = (0..(1_200_000))
            .map(|i| ((i * 17 + 3) & 0xFF) as u8)
            .collect();
        std::fs::write(&src_path, &payload).unwrap();

        let (tx_p, _rx_p) = mpsc::channel();
        let (tx_l, _rx_l) = mpsc::channel();
        let (tx_r, rx_r) = mpsc::channel();

        run_crypto_task(
            src_path.clone(),
            "test-key-123".to_string(),
            CryptoMode::SuperEncryption,
            true,
            tx_p,
            tx_l,
            tx_r,
            None,
        );
        let enc_res = rx_r.recv().unwrap();
        assert!(enc_res.success);
        let enc_path = enc_res.output_path.unwrap();

        let (tx_p2, _rx_p2) = mpsc::channel();
        let (tx_l2, _rx_l2) = mpsc::channel();
        let (tx_r2, rx_r2) = mpsc::channel();

        run_crypto_task(
            enc_path.clone(),
            "test-key-123".to_string(),
            CryptoMode::SuperEncryption,
            false,
            tx_p2,
            tx_l2,
            tx_r2,
            None,
        );
        let dec_res = rx_r2.recv().unwrap();
        assert!(dec_res.success);
        assert_eq!(enc_res.sha256_in, dec_res.sha256_out);

        let dec_path = dec_res.output_path.unwrap();
        let _ = std::fs::remove_file(src_path);
        let _ = std::fs::remove_file(enc_path);
        let _ = std::fs::remove_file(dec_path);
    }
}
