// Modul impor data produk dari file CSV (fitur baru, belum dirilis).
// CATATAN DEMO: file ini sengaja ditambahkan untuk menunjukkan temuan berstatus
// "New" pada perbandingan scan (kriteria 9).
const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');

const router = express.Router();

// [VULN: PATH TRAVERSAL] nama file dari query string langsung dipakai ke path filesystem
router.get('/import/csv', (req, res) => {
  const namaFile = req.query.file;
  const lokasi = path.join('/var/kasir/imports', namaFile);
  fs.readFile(lokasi, 'utf8', (err, data) => {
    if (err) {
      return res.status(500).json({ error: 'gagal membaca file' });
    }
    res.json({ baris: data.split('\n').length });
  });
});

// [VULN: COMMAND INJECTION] perintah shell dirakit dari input pengguna
router.post('/import/konversi', (req, res) => {
  const namaFile = req.body.file;
  exec('csv2json /var/kasir/imports/' + namaFile, (err, stdout) => {
    if (err) {
      return res.status(500).json({ error: 'konversi gagal' });
    }
    res.type('json').send(stdout);
  });
});

module.exports = router;
