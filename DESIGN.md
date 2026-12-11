# Design Specification: Media Cryptography Engine (`video_crypto_gui`)

Design Read: Aplikasi utilitas kriptografi media desktop (*Obsidian Carbon Studio*) untuk enkripsi dan dekripsi lossless semua jenis media (video, audio, gambar, dokumen, dan file biner lainnya) berbasis streaming chunk 1 MB.

## 1. Dials & Liveliness
- **ENERGY 1 (Calm Precision):** Antarmuka instrumen gelap non-generik yang memprioritaskan keterbacaan file, badge tipe media, preview pipeline input-output, hash SHA-256, dan konsol eksekusi tanpa dekorasi berlebihan.
- **RHYTHM 2 (Two-Column Workspace + Console):** Top command bar memuat status pill dinamis dan segmented mode switcher (`Enkripsi` | `Dekripsi`), workspace tengah membagi target media & cipher (kiri) dengan pipeline eksekusi & verifikasi SHA-256 (kanan), sedangkan konsol eksekusi membentang penuh di bagian bawah (`#090B0E`).
- **MOTION 1 (Functional Feedback Only):** Hover highlight pada kartu algoritma, dashed dropzone aktif saat *drag-and-drop*, spinner saat worker berjalan, dan pembaruan progress bar per chunk 1 MB.

## 2. Palette & Contrast (Obsidian Carbon)
| Peran | Hex | Pasangan Teks | Kegunaan |
|---|---|---|---|
| Base Canvas | `#0B0D10` | `#F3F5F8` / `#949EB0` | Latar belakang utama jendela aplikasi. |
| Elevated Surface | `#13161C` | `#F3F5F8` / `#949EB0` | Panel kontrol dengan border tipis `#222731`. |
| Recessed Well | `#090B0E` | `#F3F5F8` / `#646E80` | Dropzone, field SHA-256, dan konsol log eksekusi. |
| Encrypt Accent | `#2563EB` / `#3B82F6` | `#FFFFFF` | Identitas tombol utama, seleksi kartu, dan progress bar saat mode Enkripsi. |
| Decrypt Accent | `#059669` / `#10B981` | `#FFFFFF` | Identitas tombol utama, seleksi kartu, dan progress bar saat mode Dekripsi. |
| Verified / Success | `#34D399` | `#090B0E` | Penanda penyelesaian proses dan badge `SHA-256 MATCH`. |
| Warning | `#FBBF24` | `#090B0E` | Peringatan input belum lengkap dan badge media gambar. |
| Error | `#F87171` | `#090B0E` | Penanda kegagalan I/O atau validasi input. |

## 3. Dukungan Semua Media & Alur UX
- **Universal Media Support + Ekstensi Asli Dipertahankan:** Mendukung seluruh ekstensi media umum (**Video:** `.mp4`, `.mkv`, `.avi`, `.mov`, `.webm`, dll.; **Audio:** `.mp3`, `.wav`, `.flac`, `.aac`, `.ogg`, dll.; **Gambar:** `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, dll.; **Dokumen/Arsip & Semua File:** `.pdf`, `.docx`, `.zip`, dll.). Saat dienkripsi, output mempertahankan ekstensi asli (`<nama>_encrypted.<ext>`) sehingga tetap dikenali ekstensinya namun tidak bisa dibuka/diputar hingga didekripsi kembali (`<nama>_decrypted.<ext>`).
- **Auto-Guard Pergantian Mode:** Berpindah dari `Enkripsi` ke `Dekripsi` otomatis mereset pilihan file jika `file_stem` tidak berakhiran `_encrypted`, dan sebaliknya. Tersedia tombol cepat `Pakai Hasil Terakhir` setelah enkripsi selesai.
- **Drag & Drop + File Picker:** Mendukung seret-lepas file apa pun langsung ke jendela aplikasi serta dialog pemilihan file dengan filter utama `Semua File & Media (*)` dan filter kategori khusus.
- **Visualisasi 5 Tahap & Mode Presentasi:** Proses dibagi eksplisit ke dalam 5 tahap (`1. Kunci & Seed` $\rightarrow$ `2. Sampel Header` $\rightarrow$ `3. Proses Cipher` $\rightarrow$ `4. Stream Chunk` $\rightarrow$ `5. SHA-256`) dengan 3 pilihan alur (`Cepat`, `Bertahap (Auto)`, dan `Presentasi (Klik Lanjut)`) serta tab khusus **Bedah Proses** untuk menampilkan penurunan kunci FNV-1a, rumus nyata Byte #0, tabel transformasi 8 byte pertama, dan perbandingan header input vs output.
