# Panduan Kontribusi

Proyek ini terbuka untuk kontribusi dan perapihan kode/UI oleh tim.

## Alur Kerja
1. Fork repositori ini atau buat branch baru dari `main` (jika sudah ditambahkan sebagai collaborator):
   ```bash
   git checkout -b feat/nama-perubahan
   ```
2. Lakukan perubahan pada kode atau desain UI (`src/app.rs`, `DESIGN.md`).
3. Pastikan kode rapi dan seluruh test lulus sebelum commit:
   ```bash
   cargo fmt --check
   cargo test
   cargo build --release
   ```
4. Commit dengan pesan yang jelas dan push ke branch Anda, lalu buka Pull Request ke `main`.

## Catatan Desain & Kode
- Palet warna dan aturan kontras ada di `DESIGN.md`.
- Hindari pemakaian blocking I/O di dalam `eframe::App::update`.
- Pertahankan pemisahan modul: logika cipher di `src/crypto.rs`, file I/O di `src/worker.rs`, tampilan di `src/app.rs`.
