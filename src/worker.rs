use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::crypto::{trace_sample_bytes, CryptoEngine};
use crate::types::{
    format_bytes, CryptoMode, ExecutionPace, LogEntry, LogLevel, ProcessStage, ProgressReport,
    StageEvent, TaskResult,
};

pub const BUFFER_SIZE: usize = 1_048_576;
const ENCRYPTED_STEM_SUFFIX: &str = "_encrypted";

pub struct CryptoTaskConfig {
    pub input_path: PathBuf,
    pub key: String,
    pub mode: CryptoMode,
    pub encrypt: bool,
    pub pace: ExecutionPace,
}

pub struct CryptoTaskChannels {
    pub tx_progress: Sender<ProgressReport>,
    pub tx_log: Sender<LogEntry>,
    pub tx_stage: Sender<StageEvent>,
    pub tx_result: Sender<TaskResult>,
    pub rx_step: Option<Receiver<()>>,
    pub cancel_flag: Arc<AtomicBool>,
    pub repaint_ctx: Option<eframe::egui::Context>,
}

pub fn is_encrypted_filename(path: &Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    stem.get(stem.len().saturating_sub(ENCRYPTED_STEM_SUFFIX.len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(ENCRYPTED_STEM_SUFFIX))
}

pub fn build_output_path(input_path: &Path, encrypt: bool) -> PathBuf {
    let parent = input_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = input_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("media");

    let out_stem = if encrypt {
        format!("{}{}", stem, ENCRYPTED_STEM_SUFFIX)
    } else {
        let clean_stem = if is_encrypted_filename(input_path) {
            let prefix = &stem[..stem.len() - ENCRYPTED_STEM_SUFFIX.len()];
            if prefix.is_empty() {
                stem
            } else {
                prefix
            }
        } else {
            stem
        };
        format!("{}_decrypted", clean_stem)
    };

    match input_path.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() => parent.join(format!("{}.{}", out_stem, ext)),
        _ => parent.join(out_stem),
    }
}

fn format_hex_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn sleep_with_cancel(total: Duration, cancel_flag: &AtomicBool) -> bool {
    let slice = Duration::from_millis(40);
    let mut waited = Duration::ZERO;
    while waited < total {
        if cancel_flag.load(Ordering::Relaxed) {
            return false;
        }
        let step = (total - waited).min(slice);
        std::thread::sleep(step);
        waited += step;
    }
    !cancel_flag.load(Ordering::Relaxed)
}

fn wait_stage_gate(
    stage: ProcessStage,
    prompt: &str,
    pace: ExecutionPace,
    channels: &CryptoTaskChannels,
) -> bool {
    let _ = channels.tx_stage.send(StageEvent::StageCompleted { stage });
    if let Some(ctx) = &channels.repaint_ctx {
        ctx.request_repaint();
    }

    if channels.cancel_flag.load(Ordering::Relaxed) {
        return false;
    }

    match pace {
        ExecutionPace::Fast => true,
        ExecutionPace::TimedDemo => sleep_with_cancel(Duration::from_millis(650), &channels.cancel_flag),
        ExecutionPace::InteractiveStep => {
            let Some(rx_step) = &channels.rx_step else {
                return true;
            };
            let _ = channels.tx_stage.send(StageEvent::WaitingForStep {
                stage,
                prompt: prompt.to_string(),
            });
            if let Some(ctx) = &channels.repaint_ctx {
                ctx.request_repaint();
            }

            loop {
                if channels.cancel_flag.load(Ordering::Relaxed) {
                    return false;
                }
                match rx_step.recv_timeout(Duration::from_millis(80)) {
                    Ok(()) => return true,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return false,
                }
            }
        }
    }
}

pub fn run_crypto_task(config: CryptoTaskConfig, channels: CryptoTaskChannels) {
    let wake_ui = || {
        if let Some(ctx) = &channels.repaint_ctx {
            ctx.request_repaint();
        }
    };

    let send_log = |level: LogLevel, msg: String| {
        let _ = channels.tx_log.send(LogEntry::now(level, msg));
        wake_ui();
    };

    let fail_task = |msg: String, elapsed_ms: u128| {
        send_log(LogLevel::Error, msg.clone());
        let _ = channels.tx_result.send(TaskResult {
            success: false,
            message: msg,
            elapsed_ms,
            sha256_in: String::new(),
            sha256_out: String::new(),
            output_path: None,
        });
        wake_ui();
    };

    let op_label = if config.encrypt {
        "ENKRIPSI"
    } else {
        "DEKRIPSI"
    };
    let op_title = if config.encrypt {
        "Enkripsi"
    } else {
        "Dekripsi"
    };

    if !config.input_path.exists() {
        fail_task(
            format!(
                "[ERROR] File input tidak ditemukan atau tidak dapat diakses: {}",
                config.input_path.display()
            ),
            0,
        );
        return;
    }

    if config.key.is_empty() {
        fail_task("[ERROR] Kunci enkripsi wajib diisi.".to_string(), 0);
        return;
    }

    let output_path = build_output_path(&config.input_path, config.encrypt);
    send_log(
        LogLevel::Info,
        format!(
            "[START] Memulai {} | Mode: {} | Alur: {}",
            op_label,
            config.mode.display_name(),
            config.pace.label()
        ),
    );
    send_log(
        LogLevel::Info,
        format!("File input : {}", config.input_path.display()),
    );
    send_log(
        LogLevel::Info,
        format!("File output: {}", output_path.display()),
    );

    // Tahap 1: Key Derivation
    let _ = channels.tx_stage.send(StageEvent::StageStarted {
        stage: ProcessStage::KeyDerivation,
    });
    let mut engine = CryptoEngine::new(config.mode, &config.key);
    let seed = engine.initial_seed();
    let key_bytes = config.key.as_bytes().to_vec();
    let _ = channels.tx_stage.send(StageEvent::KeyDerived {
        key_bytes: key_bytes.clone(),
        fnv1a_seed: seed,
    });
    send_log(
        LogLevel::Info,
        format!(
            "[TAHAP 1/5] Kunci ({} byte) -> FNV-1a 64-bit Seed: 0x{:016X}",
            key_bytes.len(),
            seed
        ),
    );

    if !wait_stage_gate(
        ProcessStage::KeyDerivation,
        "Tahap 1 selesai: Kunci dikonversi ke byte & Seed FNV-1a. Klik Lanjut untuk membaca sampel header file.",
        config.pace,
        &channels,
    ) {
        fail_task("[CANCEL] Proses dibatalkan pada Tahap 1.".to_string(), 0);
        return;
    }

    // Tahap 2: Sample Inspection (8 byte awal)
    let _ = channels.tx_stage.send(StageEvent::StageStarted {
        stage: ProcessStage::SampleInspection,
    });
    let total_bytes = match std::fs::metadata(&config.input_path) {
        Ok(meta) => meta.len(),
        Err(err) => {
            fail_task(format!("[ERROR] Gagal membaca metadata file: {}", err), 0);
            return;
        }
    };
    let total_chunks = ((total_bytes as usize).max(1)).div_ceil(BUFFER_SIZE);

    let mut sample_file = match File::open(&config.input_path) {
        Ok(f) => f,
        Err(err) => {
            fail_task(format!("[ERROR] Gagal membuka file sumber: {}", err), 0);
            return;
        }
    };
    let mut sample_buf = [0u8; 8];
    let sample_len = match sample_file.read(&mut sample_buf) {
        Ok(n) => n,
        Err(err) => {
            fail_task(
                format!("[ERROR] Gagal membaca sampel header file: {}", err),
                0,
            );
            return;
        }
    };
    drop(sample_file);

    let input_sample = sample_buf[..sample_len].to_vec();
    let _ = channels.tx_stage.send(StageEvent::SampleLoaded {
        input_sample: input_sample.clone(),
        total_bytes,
        total_chunks,
    });
    send_log(
        LogLevel::Info,
        format!(
            "[TAHAP 2/5] Sampel {} byte awal: [{}] | Total: {} ({} chunk @ 1 MB)",
            input_sample.len(),
            format_hex_preview(&input_sample),
            format_bytes(total_bytes),
            total_chunks
        ),
    );

    if !wait_stage_gate(
        ProcessStage::SampleInspection,
        "Tahap 2 selesai: Sampel header file terbaca. Klik Lanjut untuk membedah transformasi cipher byte demi byte.",
        config.pace,
        &channels,
    ) {
        fail_task("[CANCEL] Proses dibatalkan pada Tahap 2.".to_string(), 0);
        return;
    }

    // Tahap 3: Cipher Trace pada sampel 8 byte
    let _ = channels.tx_stage.send(StageEvent::StageStarted {
        stage: ProcessStage::CipherTransform,
    });
    let (_, traces) = trace_sample_bytes(config.mode, &config.key, &input_sample, config.encrypt);
    if let Some(first) = traces.first() {
        send_log(
            LogLevel::Info,
            format!(
                "[TAHAP 3/5] Sampel Byte #0: 0x{:02X} -> Lapis1 0x{:02X} -> Output 0x{:02X} (Key: 0x{:02X}, KS: 0x{:02X})",
                first.input_byte,
                first.after_stage1,
                first.output_byte,
                first.vigenere_key_byte,
                first.xor_keystream_byte
            ),
        );
    }
    let _ = channels.tx_stage.send(StageEvent::CipherTraced { traces });

    if !wait_stage_gate(
        ProcessStage::CipherTransform,
        "Tahap 3 selesai: Transformasi cipher terbedah. Klik Lanjut untuk memproses seluruh chunk 1 MB ke file output.",
        config.pace,
        &channels,
    ) {
        fail_task("[CANCEL] Proses dibatalkan pada Tahap 3.".to_string(), 0);
        return;
    }

    // Tahap 4: Chunk Streaming & Output File Write
    let _ = channels.tx_stage.send(StageEvent::StageStarted {
        stage: ProcessStage::ChunkStreaming,
    });

    let in_file = match File::open(&config.input_path) {
        Ok(f) => f,
        Err(err) => {
            fail_task(format!("[ERROR] Gagal membuka file sumber: {}", err), 0);
            return;
        }
    };
    let out_file = match File::create(&output_path) {
        Ok(f) => f,
        Err(err) => {
            fail_task(format!("[ERROR] Gagal membuat file output: {}", err), 0);
            return;
        }
    };

    let mut reader = BufReader::with_capacity(BUFFER_SIZE, in_file);
    let mut writer = BufWriter::with_capacity(BUFFER_SIZE, out_file);
    let mut hasher_in = Sha256::new();
    let mut hasher_out = Sha256::new();

    let io_start = Instant::now();
    let mut buffer = vec![0u8; BUFFER_SIZE];
    let mut bytes_processed: u64 = 0;
    let mut current_chunk: usize = 0;
    let mut output_sample: Vec<u8> = Vec::new();

    loop {
        if channels.cancel_flag.load(Ordering::Relaxed) {
            drop(writer);
            let _ = std::fs::remove_file(&output_path);
            fail_task(
                "[CANCEL] Proses dibatalkan oleh pengguna. File output parsial dibersihkan.".to_string(),
                io_start.elapsed().as_millis(),
            );
            return;
        }

        let read_bytes = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                drop(writer);
                let _ = std::fs::remove_file(&output_path);
                fail_task(
                    format!(
                        "[ERROR] Kegagalan I/O saat membaca chunk {}: {}. Proses dibatalkan tanpa mengubah file sumber.",
                        current_chunk + 1,
                        err
                    ),
                    io_start.elapsed().as_millis(),
                );
                return;
            }
        };

        current_chunk += 1;
        let chunk_slice = &mut buffer[..read_bytes];

        hasher_in.update(&*chunk_slice);
        engine.process_chunk(chunk_slice, config.encrypt);
        hasher_out.update(&*chunk_slice);

        if current_chunk == 1 && !chunk_slice.is_empty() {
            let take = chunk_slice.len().min(8);
            output_sample = chunk_slice[..take].to_vec();
        }

        if let Err(err) = writer.write_all(chunk_slice) {
            drop(writer);
            let _ = std::fs::remove_file(&output_path);
            fail_task(
                format!(
                    "[ERROR] Kegagalan I/O saat menulis chunk {}: {}. Proses dibatalkan tanpa mengubah file sumber.",
                    current_chunk, err
                ),
                io_start.elapsed().as_millis(),
            );
            return;
        }

        bytes_processed += read_bytes as u64;
        let elapsed_s = io_start.elapsed().as_secs_f64().max(0.0001);
        let speed_mb_s = (bytes_processed as f64 / 1_048_576.0) / elapsed_s;
        let percent = if total_bytes > 0 {
            (bytes_processed as f64 / total_bytes as f64) * 100.0
        } else {
            100.0
        };

        let _ = channels.tx_progress.send(ProgressReport {
            bytes_processed,
            total_bytes,
            speed_mb_s,
            current_chunk,
            total_chunks,
        });

        send_log(
            LogLevel::Progress,
            format!(
                "[TAHAP 4/5] [CHUNK {}/{}] {:.2} / {:.2} MB ({:.1}%) | {:.2} MB/s",
                current_chunk,
                total_chunks,
                bytes_processed as f64 / 1_048_576.0,
                total_bytes as f64 / 1_048_576.0,
                percent,
                speed_mb_s
            ),
        );

        if config.pace == ExecutionPace::TimedDemo && total_chunks > 1 {
            let chunk_delay_ms = (550 / total_chunks.min(12) as u64).max(40);
            if !sleep_with_cancel(Duration::from_millis(chunk_delay_ms), &channels.cancel_flag) {
                drop(writer);
                let _ = std::fs::remove_file(&output_path);
                fail_task(
                    "[CANCEL] Proses dibatalkan oleh pengguna.".to_string(),
                    io_start.elapsed().as_millis(),
                );
                return;
            }
        }
    }

    if let Err(err) = writer.flush() {
        drop(writer);
        let _ = std::fs::remove_file(&output_path);
        fail_task(
            format!("[ERROR] Gagal flush output ke disk: {}", err),
            io_start.elapsed().as_millis(),
        );
        return;
    }

    let elapsed_ms = io_start.elapsed().as_millis();

    if !wait_stage_gate(
        ProcessStage::ChunkStreaming,
        "Tahap 4 selesai: Seluruh chunk berhasil ditulis ke disk. Klik Lanjut untuk finalisasi & verifikasi SHA-256.",
        config.pace,
        &channels,
    ) {
        let _ = std::fs::remove_file(&output_path);
        fail_task(
            "[CANCEL] Proses dibatalkan sebelum finalisasi SHA-256.".to_string(),
            elapsed_ms,
        );
        return;
    }

    // Tahap 5: Finalisasi SHA-256 & Verifikasi Sampel Output
    let _ = channels.tx_stage.send(StageEvent::StageStarted {
        stage: ProcessStage::HashVerification,
    });
    let sha256_in = hex::encode(hasher_in.finalize());
    let sha256_out = hex::encode(hasher_out.finalize());
    let elapsed_s = (elapsed_ms as f64 / 1000.0).max(0.0001);
    let avg_speed = (bytes_processed as f64 / 1_048_576.0) / elapsed_s;

    let _ = channels.tx_stage.send(StageEvent::OutputSampleVerified {
        output_sample: output_sample.clone(),
    });
    let _ = channels.tx_stage.send(StageEvent::StageCompleted {
        stage: ProcessStage::HashVerification,
    });

    send_log(
        LogLevel::Success,
        format!(
            "[TAHAP 5/5] Sampel Output: [{}]",
            format_hex_preview(&output_sample)
        ),
    );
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

    let _ = channels.tx_result.send(TaskResult {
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

    fn run_fast(
        input_path: PathBuf,
        key: &str,
        mode: CryptoMode,
        encrypt: bool,
    ) -> (Vec<StageEvent>, TaskResult) {
        let (tx_p, _rx_p) = mpsc::channel();
        let (tx_l, _rx_l) = mpsc::channel();
        let (tx_s, rx_s) = mpsc::channel();
        let (tx_r, rx_r) = mpsc::channel();
        run_crypto_task(
            CryptoTaskConfig {
                input_path,
                key: key.to_string(),
                mode,
                encrypt,
                pace: ExecutionPace::Fast,
            },
            CryptoTaskChannels {
                tx_progress: tx_p,
                tx_log: tx_l,
                tx_stage: tx_s,
                tx_result: tx_r,
                rx_step: None,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                repaint_ctx: None,
            },
        );
        let events: Vec<StageEvent> = rx_s.try_iter().collect();
        let res = rx_r.recv().unwrap();
        (events, res)
    }

    #[test]
    fn worker_file_round_trip_sha256_match() {
        let temp_dir = std::env::temp_dir().join("video_crypto_gui_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let src_path = temp_dir.join("sample_test.mp4");
        let payload: Vec<u8> = (0..1_200_000)
            .map(|i| ((i * 17 + 3) & 0xFF) as u8)
            .collect();
        std::fs::write(&src_path, &payload).unwrap();

        let (events, enc_res) = run_fast(
            src_path.clone(),
            "test-key-123",
            CryptoMode::SuperEncryption,
            true,
        );
        assert!(enc_res.success);
        let completed_stages: Vec<ProcessStage> = events
            .iter()
            .filter_map(|e| match e {
                StageEvent::StageCompleted { stage } => Some(*stage),
                _ => None,
            })
            .collect();
        assert_eq!(completed_stages, ProcessStage::ALL.to_vec());

        let enc_path = enc_res.output_path.unwrap();
        let (_, dec_res) = run_fast(
            enc_path.clone(),
            "test-key-123",
            CryptoMode::SuperEncryption,
            false,
        );
        assert!(dec_res.success);
        assert_eq!(enc_res.sha256_in, dec_res.sha256_out);

        let dec_path = dec_res.output_path.unwrap();
        let _ = std::fs::remove_file(src_path);
        let _ = std::fs::remove_file(enc_path);
        let _ = std::fs::remove_file(dec_path);
    }

    #[test]
    fn build_output_path_preserves_all_media_extensions() {
        let cases = [
            ("clip.mp4", true, "clip_encrypted.mp4"),
            ("clip_encrypted.mp4", false, "clip_decrypted.mp4"),
            ("movie.mkv", true, "movie_encrypted.mkv"),
            ("movie_encrypted.mkv", false, "movie_decrypted.mkv"),
            ("song.mp3", true, "song_encrypted.mp3"),
            ("song_encrypted.mp3", false, "song_decrypted.mp3"),
            ("audio.wav", true, "audio_encrypted.wav"),
            ("photo.png", true, "photo_encrypted.png"),
            ("photo_encrypted.png", false, "photo_decrypted.png"),
            ("picture.jpg", true, "picture_encrypted.jpg"),
            ("doc.pdf", true, "doc_encrypted.pdf"),
            ("plain_secret.png", false, "plain_secret_decrypted.png"),
            ("vidéo_ENCRYPTED.mp4", false, "vidéo_decrypted.mp4"),
            ("rawblob", true, "rawblob_encrypted"),
            ("rawblob_encrypted", false, "rawblob_decrypted"),
        ];

        for (input, encrypt, expected) in cases {
            let out = build_output_path(Path::new(input), encrypt);
            assert_eq!(out, PathBuf::from(expected));
        }
    }

    #[test]
    fn worker_round_trip_non_video_media_preserves_extension_and_locks_header() {
        let temp_dir = std::env::temp_dir().join("video_crypto_gui_media_test");
        let _ = std::fs::create_dir_all(&temp_dir);

        let png_header: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let mp3_header: &[u8] = b"ID3\x03\x00\x00\x00\x00\x00\x00";

        for (filename, magic) in [("sample_image.png", png_header), ("sample_audio.mp3", mp3_header)]
        {
            let src_path = temp_dir.join(filename);
            let mut payload = magic.to_vec();
            payload.extend((0..64_000).map(|i| ((i * 29 + 11) & 0xFF) as u8));
            std::fs::write(&src_path, &payload).unwrap();

            let (_, enc_res) = run_fast(
                src_path.clone(),
                "MediaKey2026!",
                CryptoMode::SuperEncryption,
                true,
            );
            assert!(enc_res.success);
            let enc_path = enc_res.output_path.unwrap();
            assert_eq!(enc_path.extension(), src_path.extension());

            let enc_bytes = std::fs::read(&enc_path).unwrap();
            assert_ne!(&enc_bytes[..magic.len()], magic);

            let (_, dec_res) = run_fast(
                enc_path.clone(),
                "MediaKey2026!",
                CryptoMode::SuperEncryption,
                false,
            );
            assert!(dec_res.success);
            let dec_path = dec_res.output_path.unwrap();
            assert_eq!(dec_path.extension(), src_path.extension());
            assert_eq!(enc_res.sha256_in, dec_res.sha256_out);

            let dec_bytes = std::fs::read(&dec_path).unwrap();
            assert_eq!(dec_bytes, payload);

            let _ = std::fs::remove_file(src_path);
            let _ = std::fs::remove_file(enc_path);
            let _ = std::fs::remove_file(dec_path);
        }
    }

    #[test]
    fn worker_interactive_step_advances_stage_by_stage() {
        let temp_dir = std::env::temp_dir().join("video_crypto_gui_step_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let src_path = temp_dir.join("step_demo.png");
        std::fs::write(&src_path, b"\x89PNG\r\n\x1a\nDEMO_PAYLOAD").unwrap();

        let (tx_p, _rx_p) = mpsc::channel();
        let (tx_l, _rx_l) = mpsc::channel();
        let (tx_s, rx_s) = mpsc::channel();
        let (tx_r, rx_r) = mpsc::channel();
        let (tx_step, rx_step) = mpsc::channel();
        let cancel_flag = Arc::new(AtomicBool::new(false));

        let src_clone = src_path.clone();
        let handle = std::thread::spawn(move || {
            run_crypto_task(
                CryptoTaskConfig {
                    input_path: src_clone,
                    key: "StepKey!".to_string(),
                    mode: CryptoMode::SuperEncryption,
                    encrypt: true,
                    pace: ExecutionPace::InteractiveStep,
                },
                CryptoTaskChannels {
                    tx_progress: tx_p,
                    tx_log: tx_l,
                    tx_stage: tx_s,
                    tx_result: tx_r,
                    rx_step: Some(rx_step),
                    cancel_flag,
                    repaint_ctx: None,
                },
            );
        });

        let mut waiting_stages = Vec::new();
        loop {
            match rx_s.recv_timeout(Duration::from_secs(2)) {
                Ok(StageEvent::WaitingForStep { stage, .. }) => {
                    waiting_stages.push(stage);
                    tx_step.send(()).unwrap();
                }
                Ok(StageEvent::StageCompleted {
                    stage: ProcessStage::HashVerification,
                }) => break,
                Ok(_) => continue,
                Err(e) => panic!("Unexpected channel timeout/error: {}", e),
            }
        }

        let res = rx_r.recv_timeout(Duration::from_secs(2)).unwrap();
        handle.join().unwrap();
        assert!(res.success);
        assert_eq!(
            waiting_stages,
            vec![
                ProcessStage::KeyDerivation,
                ProcessStage::SampleInspection,
                ProcessStage::CipherTransform,
                ProcessStage::ChunkStreaming,
            ]
        );

        let _ = std::fs::remove_file(src_path);
        if let Some(out) = res.output_path {
            let _ = std::fs::remove_file(out);
        }
    }
}
