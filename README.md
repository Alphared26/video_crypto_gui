# Video Cryptography Engine (`video_crypto_gui`)

Aplikasi desktop Rust (`eframe` / `egui`) untuk enkripsi dan dekripsi file video lossless berbasis chunk 1 MB dengan verifikasi integritas SHA-256 on-the-fly.

## Fitur Utama
- Tiga mode algoritma:
  - Extended Vigenere (Mod 256) dengan `global_byte_offset` terjaga antar-chunk.
  - Stream Cipher XOR (LCG PRNG) dengan seed FNV-1a 64-bit dari kunci.
  - Super Enkripsi (kaskade Vigenere lalu Stream XOR dalam satu pass memori).
- Chunked Buffered I/O 1 MB (`1_048_576` bytes) di worker thread terpisah (`std::thread` + `mpsc`).
- Pemantauan log real-time (`[START]`, `[INIT]`, `[CHUNK X/Y]`, `[HASH]`, `[SUCCESS]`, `[ERROR]`).
- Verifikasi SHA-256 input/output serta perbandingan otomatis saat dekripsi.
- Pemilihan mode operasi (`Enkripsi` / `Dekripsi`) dengan proteksi agar file video asli tidak diproses ulang.

## Nama File Output
- `video.mkv` dienkripsi menjadi `video.mkv.enc`, lalu didekripsi menjadi `video_decrypted.mkv`. Titik tambahan dan kapitalisasi ekstensi dipertahankan.
- Sumber dan output yang sudah ada tidak ditimpa. Pindahkan output lama sebelum mengulang proses.
- File lama `nama_encrypted.mp4` tetap dapat didekripsi dengan kunci dan algoritma yang sama. Nama lama tidak menyimpan ekstensi sumber: aplikasi menggunakan `.mp4` sebagai fallback, bukan mendeteksi format. Jika sumbernya bukan MP4 dan ekstensi aslinya diketahui, ubah nama file lama menjadi `nama.<ekstensi-asli>.enc` sebelum dekripsi.

## Struktur Proyek
- `src/main.rs`: Entry point dan konfigurasi window `eframe`.
- `src/app.rs`: State UI, tema Dark Mode, layout 2 kolom, dan polling channel non-blocking.
- `src/crypto.rs`: Implementasi 3 mode cipher dan unit test multi-chunk.
- `src/worker.rs`: Pipeline I/O 1 MB, SHA-256 streaming, dan pelaporan progres/log.
- `src/types.rs`: Definisi struct data (`CryptoMode`, `LogEntry`, `ProgressReport`, `TaskResult`).
- `DESIGN.md`: Spesifikasi desain UI/UX dan verifikasi kontras WCAG AA.
- `docs/COPY_AND_LOGS.md`: Katalog teks UI dan format log.

## Menjalankan & Build
Pastikan Rust toolchain (`rustc` dan `cargo`) sudah terpasang:

```bash
cargo test
cargo run
cargo build --release
```

Binary release tersedia di `target/release/video_crypto_gui.exe` (Windows).

## Kontribusi
Lihat `CONTRIBUTING.md` untuk panduan branch, formatting, dan pengujian sebelum membuat Pull Request.
