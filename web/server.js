// Antarmuka web Kasir App — SENGAJA RENTAN untuk pengujian SAST.
// Modul ini melengkapi backend Rust (src/) dengan jalur data multi-hop
// supaya Attack Vector dan Best Fix Location terlihat jelas saat scanning.

const express = require('express');
const jwt = require('jsonwebtoken');

const productRoutes = require('./routes/products');
const adminRoutes = require('./routes/admin');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// [VULN: HARDCODED SECRET] kunci penandatangan token ditanam di source code
const JWT_SECRET = 'kasir-app-jwt-secret-2024';
const DB_PASSWORD = 'P@ssw0rdKasir123';
const PAYMENT_API_KEY = 'pk_live_kasirapp_0a9f8b7c6d5e4f3a';

app.get('/', (req, res) => {
  res.send('<h1>Kasir App Web</h1><p>Gunakan /produk/cari atau /admin/*</p>');
});

// [VULN: INSECURE SESSION] token tidak punya expiry dan memakai secret statis
app.post('/login', (req, res) => {
  const username = req.body.username;
  const token = jwt.sign({ user: username, role: 'cashier' }, JWT_SECRET);
  res.json({ token: token, db_hint: DB_PASSWORD });
});

app.use('/produk', productRoutes);
app.use('/admin', adminRoutes);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  // [VULN: INFORMATION EXPOSURE] kredensial dicetak ke log aplikasi
  console.log('Kasir web berjalan di port ' + PORT + ' (api key: ' + PAYMENT_API_KEY + ')');
});

module.exports = app;
