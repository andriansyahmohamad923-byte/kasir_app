# Skenario Uji SAST/SCA — Kasir App

Repositori ini **sengaja dibuat rentan** untuk menguji kemampuan tools SAST/SCA.
Jangan pernah di-deploy ke lingkungan produksi.

## Komponen

| Direktori | Bahasa | Fungsi dalam pengujian |
|---|---|---|
| `src/` | Rust (axum + rusqlite) | Backend kasir — SQLi, XSS, Command Injection, Path Traversal, hardcoded secret |
| `web/` | Node.js (Express) | Antarmuka web — alur data 3 lapis untuk Attack Vector & Best Fix Location; `package.json` untuk SCA |
| `reporting/` | Python (Flask) | Modul laporan — alur data 3 lapis; `requirements.txt` untuk SCA |

## Peta kerentanan yang ditanam

| Kelas kerentanan | Rust | Node.js | Python |
|---|---|---|---|
| SQL Injection | `src/db.rs:71` | `web/services/catalog.js` | `reporting/services/report_builder.py` |
| Cross-Site Scripting (XSS) | `src/handlers.rs:268,291` | `web/routes/products.js` | `reporting/app.py` (`render_template_string`) |
| Command Injection | `src/handlers.rs:284` | `web/services/backupService.js` | `reporting/app.py` (`os.system`) |
| Path Traversal | `src/handlers.rs:307` | `web/services/backupService.js` | `reporting/util.py` |
| Hardcoded Credentials | `src/db.rs:9-11` | `web/server.js`, `web/db/mysqlClient.js` | `reporting/app.py`, `reporting/db.py` |
| Weak Cryptography (MD5) | — | `web/routes/admin.js` | `reporting/app.py` |
| SSRF | — | `web/routes/admin.js` | — |
| Insecure Deserialization | — | — | `reporting/app.py` (`yaml.load`) |
| Open Redirect | — | `web/routes/admin.js` | — |
| Log Forging | — | `web/routes/admin.js` | `reporting/util.py` |
| Debug Mode Enabled | — | — | `reporting/app.py` |
| Dependency rentan (SCA) | tidak didukung (Cargo) | `web/package.json` | `reporting/requirements.txt` |

## Alur data berlapis (untuk menguji Best Fix Location)

**Node.js**
```
routes/products.js  (SOURCE: req.query.q)
      -> services/catalog.js: normalizeKeyword()
      -> services/catalog.js: buildSearchQuery()   <-- titik perbaikan paling efektif
      -> db/mysqlClient.js: runQuery()             (SINK)
```

**Python**
```
app.py              (SOURCE: request.args.get)
      -> services/report_builder.py: bersihkan_input()
      -> services/report_builder.py: susun_filter()   <-- titik perbaikan paling efektif
      -> db.py: jalankan_query()                       (SINK)
```

Memperbaiki satu fungsi perakit query menutup beberapa jalur sekaligus
(`ambil_penjualan`, `ambil_ringkasan_kasir`, `searchProducts`, `findProductById`).

## Catatan konfigurasi scanner

- **Preset**: untuk mencakup kode Rust, gunakan preset yang memuat Rust
  (mis. `Checkmarx Default` atau `Base Preset`). Preset default `ASA Premium`
  belum tentu memuat query Rust.
- **Fast Scan**: matikan agar seluruh alur data ditelusuri.
- **SCA**: hanya `web/package.json` (NPM) dan `reporting/requirements.txt` (PIP)
  yang dikenali. `Cargo.toml` tidak termasuk package manager yang didukung.

## Skenario perbandingan scan (New / Resolved / Recurring)

1. **Scan ke-1** — scan repositori apa adanya, catat jumlah temuan.
2. **Perbaiki satu kerentanan** — di `reporting/services/report_builder.py`,
   ganti isi `susun_filter()` menjadi query berparameter:
   ```python
   def susun_filter(cabang, tanggal):
       return (
           "SELECT id, cabang, total, waktu FROM penjualan "
           "WHERE cabang = ? AND DATE(waktu) = ?"
       )
   ```
3. **Tambahkan satu kerentanan baru** — di `web/routes/admin.js`, tambahkan rute:
   ```js
   router.get('/jalankan', function (req, res) {
     require('child_process').exec(req.query.cmd, function (e, out) {
       res.send('<pre>' + out + '</pre>');
     });
   });
   ```
4. **Scan ke-2** pada branch yang sama, **tanpa mengubah konfigurasi scan**
   (mengubah preset membuat temuan berstatus *Not Evaluated*, bukan *Resolved*).
5. Bandingkan kedua scan → harus muncul temuan **New**, **Resolved**, dan **Recurring**.
