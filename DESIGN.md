# Design Specification: Video Cryptography Engine (`video_crypto_gui`)

Design Mode: **OPERATE** (`frontend-director` 6-Phase Pipeline — Industrial Cryptographic Workstation).
High-density, scanable, zero-slop desktop instrument with quiet chrome and a single high-contrast primary action per mode.

## 1. 6-Phase Pipeline (`frontend-director`)
1. **Slop Audit (`unslop`):** Removed generic stacked Tailwind-dark boxes, clunky checkboxes, plain radio lists, and decorative clutter.
2. **Copywriting (`humanizer`):** Concise technical Indonesian labels, concrete action verbs (`Enkripsi Video`, `Dekripsi Video`, `Pilih File...`, `Salin`), tabular telemetry.
3. **Visual System (`frontend-design` + `ui-ux-pro-max`):** Industrial Obsidian-Charcoal palette (`#0B0D10` canvas, `#12151B` rail, `#171B22` cards, `#0E1116` recessed wells) with Cobalt (`#2563EB`) for Encrypt and Emerald (`#059669`) for Decrypt.
4. **Architecture:** Two-zone Workstation Split Layout:
   - **Top Command Bar:** Title, engine spec pill (`1 MB CHUNK • SHA-256`), live status badge, and segmented `Enkripsi | Dekripsi` switcher.
   - **Left Control Rail (330px):** Interactive Source Dropzone, Secret Key input with inline visibility toggle, 3 selectable Cipher Cards, and full-width Primary CTA.
   - **Right Main Stage:** Input → Output Pipeline Preview, 4-column Live Telemetry KPIs (`PROGRESS`, `CHUNK`, `THROUGHPUT`, `DURASI`) + progress bar, SHA-256 Integrity Verification card with copy actions, and recessed Execution Console.
5. **Tactile Motion & Polish:** Hover border highlights, drag-over dropzone accent, active mode pill, and per-chunk progress updates.
6. **Quality Gate:** WCAG AA+ contrast, responsive at `880x760` and minimum `760x660`, zero blocking I/O in `eframe::App::update`.

## 2. Palette & Contrast
| Role | Hex | Text | Contrast |
|---|---|---|---|
| Canvas Base | `#0B0D10` | `#F1F5F9` / `#94A3B8` | 17.8:1 / 7.2:1 |
| Control Rail | `#12151B` | `#F1F5F9` / `#94A3B8` | 16.5:1 / 6.7:1 |
| Card Surface | `#171B22` | `#F1F5F9` / `#94A3B8` | 15.2:1 / 6.1:1 |
| Recessed Well | `#0E1116` | `#F1F5F9` / `#94A3B8` | 17.2:1 / 6.9:1 |
| Border Subtle | `#252B36` | — | 1px crisp hairline |
| Encrypt Accent | `#2563EB` | `#FFFFFF` | 5.17:1 |
| Decrypt Accent | `#059669` | `#FFFFFF` | 4.62:1 |
| Verified / Success | `#22C55E` | `#0B0D10` | 9.4:1 |
| Warning | `#F59E0B` | `#0B0D10` | 9.1:1 |
| Error | `#EF4444` | `#0B0D10` | 5.6:1 |
