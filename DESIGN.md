# Design Specification: Video Cryptography Engine (`video_crypto_gui`)

Design Read: Aplikasi utilitas kriptografi video desktop untuk pengguna teknis, dalam gaya antarmuka instrumen gelap yang presisi (Operate Mode: high density, scanability, quiet chrome, one bright action).

## 1. Dials & Liveliness
- **ENERGY 1 (Calm):** Antarmuka utilitas teknis mengutamakan keterbacaan angka, preview input-output, hash SHA-256, dan log eksekusi tanpa elemen dekorasi kosong atau gradien neon.
- **RHYTHM 2 (Consistent with structural breaks):**
  - **Top Bar:** Judul aplikasi, subtitle ringkas, dan segmented mode switcher (`Enkripsi` | `Dekripsi`).
  - **Source Dropzone:** Kartu pemilihan file dengan dukungan drag-and-drop (border highlight saat file diseret di atas jendela) dan tombol cepat `Pakai Hasil Enkripsi Terakhir` saat mode Dekripsi.
  - **Two-Column Workspace:** Kolom kiri untuk `Kunci & Algoritma` (input kunci + toggle tampilkan + 3 pilihan cipher), kolom kanan untuk `Ringkasan & Eksekusi` (preview Input -> Output, algoritma aktif, tombol aksi tunggal, dan status kontekstual).
  - **Telemetry & Verification:** Progress bar per-chunk, metrik real-time (`waktu | MB/s | bytes`), dan hash `SHA-256 Input` / `SHA-256 Output` responsif dengan tombol salin.
  - **Execution Console:** Monitor log real-time membentang penuh (`#0F172A`) dengan toolbar `Auto-scroll`, `Bersihkan`, dan `Buka Folder Hasil`.
- **MOTION 1 (Hover states & functional feedback only):** Transisi hover border, highlight dropzone saat drag-over, spinner saat worker aktif, dan pembaruan progress bar per-chunk tanpa animasi loop dekoratif.

## 2. Palette & Contrast (WCAG AA Verified)
| Peran | Hex | Pasangan Teks | Rasio Kontras | Alasan |
|---|---|---|---|---|
| Base / Console BG | `#0F172A` | `#F8FAFC` / `#94A3B8` | 17.4:1 / 6.96:1 | Latar gelap solid memisahkan area konsol log dari kartu kontrol. |
| Card Surface | `#1E293B` | `#F8FAFC` / `#94A3B8` | 13.98:1 / 5.56:1 | Elevasi permukaan kartu 1 tingkat di atas base dengan border `1px` `#334155`. |
| Surface Alt / Input | `#162032` | `#F8FAFC` / `#94A3B8` | 15.6:1 / 6.24:1 | Latar field input, dropzone, dan tombol sekunder. |
| Primary Button (Encrypt) | `#2563EB` | `#FFFFFF` | 5.17:1 | Aksen biru gelap memenuhi WCAG AA 4.5:1 untuk tombol aksi Enkripsi. |
| Decrypt Button | `#0F766E` | `#FFFFFF` | 5.37:1 | Teal gelap memenuhi WCAG AA 4.5:1 dan membedakan mode Dekripsi secara jelas. |
| Accent / Focus | `#3B82F6` | `#0F172A` | 4.85:1 | Penanda fokus keyboard, border aktif, drag-over highlight, dan fill progress bar. |
| Success | `#4ADE80` | `#0F172A` | 10.25:1 | Menandai verifikasi hash SHA-256 identik dan penyelesaian pipeline tanpa error. |
| Warning | `#F59E0B` | `#0F172A` | 8.7:1 | Menandai input belum lengkap (file/kunci kosong). |
| Error | `#F87171` | `#0F172A` | 6.45:1 | Menandai kegagalan I/O atau file sumber tidak sesuai mode. |

## 3. UX Flow & Pencegahan Salah File
- **Single-Action Button + Segmented Mode:** Pengguna memilih mode `Enkripsi` atau `Dekripsi` terlebih dahulu. Tombol eksekusi utama hanya 1 dan berubah fungsi serta labelnya (`Mulai Enkripsi Video` atau `Mulai Dekripsi Video`).
- **Auto-Guard Pergantian Mode:** Dekripsi otomatis memilih hasil enkripsi terakhir jika masih tersedia. Pilihan yang tidak sesuai mode direset. Dekripsi menerima `.enc` dan `*_decrypted.<ext>` output preservation.
- **Responsive Layout:** Lebar field SHA-256, tombol aksi, dan dua kolom tengah menyesuaikan `available_width()` agar tidak terpotong pada ukuran jendela minimum (`760x660`).
