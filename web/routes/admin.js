// Rute administrasi kasir.
// Menyediakan contoh Command Injection, Path Traversal, SSRF, dan kriptografi lemah.

const express = require('express');
const crypto = require('crypto');
const axios = require('axios');

const backupService = require('../services/backupService');

const router = express.Router();

// [VULN: COMMAND INJECTION] nama berkas dari pengguna masuk ke shell
router.get('/backup', function (req, res) {
  const namaFile = req.query.nama;      // SOURCE
  backupService.jalankanBackup(namaFile, function (err, keluaran) {
    if (err) {
      res.status(500).send('<pre>' + err.message + '</pre>');
      return;
    }
    res.send('<pre>' + keluaran + '</pre>');
  });
});

// [VULN: PATH TRAVERSAL] path laporan dibentuk dari input pengguna
router.get('/laporan', function (req, res) {
  const berkas = req.query.file;        // SOURCE
  backupService.bacaLaporan(berkas, function (err, isi) {
    if (err) {
      res.status(404).send('Laporan tidak ditemukan: ' + err.message);
      return;
    }
    res.type('text/plain').send(isi);
  });
});

// [VULN: SSRF] URL eksternal diambil dari parameter tanpa allowlist
router.get('/sinkron-harga', function (req, res) {
  const sumber = req.query.url;         // SOURCE
  axios.get(sumber)
    .then(function (hasil) {
      res.json({ status: 'ok', data: hasil.data });
    })
    .catch(function (err) {
      res.status(502).json({ error: err.message });
    });
});

// [VULN: WEAK CRYPTOGRAPHY] MD5 tanpa salt untuk menyimpan password kasir
router.post('/reset-password', function (req, res) {
  const passwordBaru = req.body.password;
  const hash = crypto.createHash('md5').update(passwordBaru).digest('hex');
  res.json({ hash: hash });
});

// [VULN: LOG FORGING] nilai dari pengguna ditulis ke log tanpa pembersihan
router.get('/audit', function (req, res) {
  const pengguna = req.query.user;
  console.log('Audit akses oleh pengguna: ' + pengguna);
  res.json({ status: 'tercatat' });
});

// [VULN: OPEN REDIRECT] tujuan redirect dikendalikan pengguna
router.get('/keluar', function (req, res) {
  res.redirect(req.query.next || '/');
});

module.exports = router;
