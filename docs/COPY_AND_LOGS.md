# Katalog Teks UI & Template Log (`video_crypto_gui`)

Semua teks menggunakan bahasa Indonesia teknis yang lugas, bebas em dash, bebas emoji dekoratif, dan bebas buzzword. Setiap tahap proses dilaporkan secara eksplisit ke UI dan log agar pengguna dapat memantau eksekusi dari awal hingga selesai.

## 1. Label Antarmuka & Kontrol
- **Judul Aplikasi:** `Video Cryptography Engine`
- **Subjudul:** `Enkripsi dan dekripsi file video berbasis chunk 1 MB dengan verifikasi SHA-256`
- **Bagian 1:** `1. Sumber File Video`
  - Tombol: `Pilih File Video...`
  - Empty state path: `Belum ada file dipilih. Format didukung: .mp4, .mkv, .avi, .mov`
  - Info file terisi: `{nama_file} ({ukuran_human} | {total_chunks} chunk @ 1 MB)`
- **Bagian 2:** `2. Konfigurasi Kriptografi`
  - Label kunci: `Kunci Rahasia`
  - Placeholder kunci: `Masukkan kunci enkripsi/dekripsi...`
  - Checkbox/toggle: `Tampilkan Kunci`
  - Pilihan mode:
    - `Extended Vigenere (Mod 256)`: `Substitusi byte modulo 256 dengan offset global antar-chunk.`
    - `Stream Cipher XOR (LCG)`: `XOR keystream PRNG LCG dengan seed FNV-1a 64-bit dari kunci.`
    - `Super Enkripsi (Vigenere + Stream XOR)`: `Kaskade Vigenere lalu Stream XOR dalam satu pass memori.`
- **Bagian 3:** `3. Eksekusi`
  - Tombol utama: `Proses Enkripsi` dan `Proses Dekripsi`
  - Status validasi tombol nonaktif: `Pilih file video dan isi kunci untuk mengaktifkan proses.`
- **Bagian 4:** `4. Status & Metrik`
  - Label status idle: `Siap memproses`
  - Label status proses: `Memproses chunk {current}/{total} ({percent}%)`
  - Label metrik: `Waktu Eksekusi`, `Throughput`, `Data Diproses`, `SHA-256 Input`, `SHA-256 Output`
  - Tombol utilitas hash: `Salin`
- **Bagian 5:** `5. Execution Log Monitor (Real-time Feed)`
  - Checkbox: `Auto-scroll Log`
  - Tombol: `Bersihkan Log`, `Buka Folder Hasil`

## 2. Template Log Real-time
Format setiap baris: `[{HH:MM:SS}] [{LEVEL}] {pesan}`

- **Validasi & Mulai:**
  - `[INFO] Aplikasi siap. Pilih file video dan masukkan kunci untuk memulai.`
  - `[INFO] File dipilih: {path} ({size_bytes} bytes, {total_chunks} chunk 1 MB).`
  - `[INFO] [START] Memulai proses {ENKRIPSI|DEKRIPSI} | Mode: {mode_name}`
  - `[INFO] File input: {input_path}`
  - `[INFO] File output: {output_path}`
- **Inisialisasi Engine:**
  - `[INFO] [INIT] Membuka file stream dan menyiapkan buffer I/O 1 MB (1048576 bytes).`
  - `[INFO] [INIT] Menginisialisasi hasher SHA-256 input/output dan state {mode_name} (panjang kunci: {key_len} byte).`
- **Progres Per-Chunk:**
  - `[PROGRESS] [CHUNK {current}/{total}] Diproses: {processed_mb:.2} / {total_mb:.2} MB ({percent:.1}%) | Kecepatan: {speed:.2} MB/s`
- **Finalisasi & Verifikasi:**
  - `[INFO] [HASH] Melakukan flush output dan finalisasi digest SHA-256...`
  - `[SUCCESS] [HASH] SHA-256 Input : {sha256_in}`
  - `[SUCCESS] [HASH] SHA-256 Output: {sha256_out}`
  - `[SUCCESS] [SUCCESS] {Enkripsi|Dekripsi} selesai dalam {elapsed_s:.2} detik ({avg_speed:.2} MB/s). Output tersimpan di: {output_path}`
- **Peringatan & Error:**
  - `[INFO] [WARN] Kunci enkripsi wajib diisi.`
  - `[ERROR] [ERROR] File input tidak ditemukan atau tidak dapat diakses: {path}`
  - `[ERROR] [ERROR] Kunci tidak boleh kosong.`
  - `[ERROR] [ERROR] Kegagalan I/O saat memproses chunk {chunk}: {err_detail}. Proses dibatalkan tanpa mengubah file sumber.`
