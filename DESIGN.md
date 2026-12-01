# Design Specification: Video Cryptography Engine (`video_crypto_gui`)

Design Read: Reading this as: Aplikasi utilitas kriptografi video desktop untuk pengguna teknis, dalam gaya antarmuka instrumen gelap yang presisi, dial ENERGY 1 / RHYTHM 2 / MOTION 1.

## 1. Dials & Liveliness
- **ENERGY 1 (Calm):** Antarmuka utilitas teknis mengutamakan keterbacaan angka, preview input-output, hash, dan log eksekusi tanpa elemen dekorasi kosong.
- **RHYTHM 2 (Consistent with structural breaks):** Header memuat pemilih Operasi (`Enkripsi` | `Dekripsi`), area tengah membagi konfigurasi dan panel eksekusi dalam dua kolom proporsional, sedangkan monitor log di bagian bawah membentang penuh (`#0F172A`).
- **MOTION 1 (Hover states & functional feedback only):** Transisi hover tombol, spinner saat worker aktif, dan pembaruan progress bar per-chunk tanpa animasi loop dekoratif.

## 2. Palette & Contrast (WCAG AA Verified)
| Peran | Hex | Pasangan Teks | Rasio Kontras | Alasan (R-31) |
|---|---|---|---|---|
| Base / Console BG | `#0F172A` | `#F8FAFC` / `#94A3B8` | 17.4:1 / 6.96:1 | Latar gelap solid memisahkan area konsol log dari kartu kontrol. |
| Card Surface | `#1E293B` | `#F8FAFC` / `#94A3B8` | 13.98:1 / 5.56:1 | Elevasi permukaan kartu 1 tingkat di atas base tanpa drop shadow berlebih. |
| Primary Button | `#2563EB` | `#FFFFFF` | 5.17:1 | Aksen biru gelap memenuhi WCAG AA 4.5:1 untuk tombol aksi Enkripsi. |
| Decrypt Button | `#0D9488` | `#FFFFFF` | 3.74:1 (Large/Bold) / `#0F766E` `#FFFFFF` 5.37:1 | Gunakan `#0F766E` untuk tombol Dekripsi agar kontras teks putih > 4.5:1 dan membedakan mode operasi secara jelas. |
| Accent / Focus | `#3B82F6` | `#0F172A` | 4.85:1 | Penanda fokus keyboard, border aktif, dan fill progress bar. |
| Success | `#4ADE80` | `#0F172A` | 10.25:1 | Menandai verifikasi hash dan penyelesaian pipeline tanpa error. |
| Warning | `#F59E0B` | `#0F172A` | 8.7:1 | Menandai file tidak sesuai mode operasi atau input belum lengkap. |
| Error | `#F87171` | `#0F172A` | 6.45:1 | Menandai kegagalan I/O atau file sumber tidak ditemukan. |

## 3. UX Flow & Pencegahan Salah File
- **Single-Action Button + Segmented Mode:** Pengguna memilih mode `Enkripsi` atau `Dekripsi` terlebih dahulu. Tombol eksekusi utama hanya 1 dan berubah fungsi serta labelnya (`Mulai Enkripsi Video` atau `Mulai Dekripsi Video`).
- **Auto-Guard Pergantian Mode:** Saat berpindah dari `Enkripsi` ke `Dekripsi`, jika file yang terpilih bukan file terenkripsi (`*_encrypted.mp4`), pilihan file otomatis direset agar video asli tidak diproses ulang secara tidak sengaja. Jika baru saja menyelesaikan enkripsi, tersedia tombol pintas `Gunakan Hasil Enkripsi Terakhir`.
- **Preview Input -> Output:** Sebelum tombol diklik, panel eksekusi menampilkan nama file input dan nama file output yang akan dihasilkan.
- **Drag & Drop + File Picker:** Mendukung klik `Pilih File Video...` maupun seret-lepas file langsung ke jendela aplikasi.
