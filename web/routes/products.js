// Rute katalog produk.
// Titik masuk (SOURCE) untuk alur SQL Injection & XSS berantai:
//   products.js (source) -> services/catalog.js (hop) -> db/mysqlClient.js (sink)

const express = require('express');
const catalog = require('../services/catalog');

const router = express.Router();

// [VULN: SQL INJECTION + XSS] input pengguna mengalir 3 lapis sampai ke query database
router.get('/cari', function (req, res) {
  const keyword = req.query.q;          // SOURCE: parameter query dari pengguna
  const urutan = req.query.sort;        // SOURCE: dipakai untuk ORDER BY

  catalog.searchProducts(keyword, urutan, function (err, rows) {
    if (err) {
      // [VULN: INFORMATION EXPOSURE] detail error database dikirim ke browser
      res.status(500).send('<pre>DB ERROR: ' + err.message + '</pre>');
      return;
    }

    // [VULN: REFLECTED XSS] keyword dirender tanpa encoding
    let html = '<h3>Hasil pencarian untuk: ' + keyword + '</h3><ul>';
    rows.forEach(function (row) {
      html += '<li>' + row.nama + ' - Rp ' + row.harga + '</li>';
    });
    html += '</ul>';
    res.send(html);
  });
});

// [VULN: SQL INJECTION] id produk tidak divalidasi sebelum dipakai di query
router.get('/detail', function (req, res) {
  const id = req.query.id;              // SOURCE
  catalog.findProductById(id, function (err, row) {
    if (err) {
      res.status(500).json({ error: err.message });
      return;
    }
    res.json(row);
  });
});

// [VULN: MASS ASSIGNMENT] seluruh body request dipakai apa adanya
router.post('/simpan', function (req, res) {
  catalog.saveProduct(req.body, function (err, result) {
    if (err) {
      res.status(500).json({ error: err.message });
      return;
    }
    res.json({ status: 'ok', result: result });
  });
});

module.exports = router;
