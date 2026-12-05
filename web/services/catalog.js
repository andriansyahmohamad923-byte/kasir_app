// Lapisan service katalog.
// Fungsi buildSearchQuery() di file ini adalah titik perbaikan paling efektif
// (Best Fix Location) karena SEMUA query pencarian dirakit di sini.

const _ = require('lodash');
const mysqlClient = require('../db/mysqlClient');

// HOP 1: merapikan input, tetapi TIDAK melakukan sanitasi/parameterisasi
function normalizeKeyword(keyword) {
  if (_.isNil(keyword)) {
    return '';
  }
  return _.trim(String(keyword));
}

// HOP 2: perakitan SQL dengan konkatenasi string — akar masalah sesungguhnya
function buildSearchQuery(keyword, urutan) {
  const bersih = normalizeKeyword(keyword);
  const kolomUrut = urutan || 'nama';

  // [VULN: SQL INJECTION] input pengguna disisipkan langsung ke string SQL
  return "SELECT id, nama, harga FROM produk WHERE nama LIKE '%" + bersih +
    "%' OR kode = '" + bersih + "' ORDER BY " + kolomUrut;
}

function searchProducts(keyword, urutan, callback) {
  const sql = buildSearchQuery(keyword, urutan);
  mysqlClient.runQuery(sql, callback);     // mengalir ke SINK
}

function findProductById(id, callback) {
  // [VULN: SQL INJECTION] jalur kedua yang memakai pola perakitan yang sama
  const sql = 'SELECT * FROM produk WHERE id = ' + id;
  mysqlClient.runQuery(sql, callback);
}

function saveProduct(payload, callback) {
  // [VULN: SQL INJECTION] nilai dari body request tidak diparameterisasi
  const sql = "INSERT INTO produk (kode, nama, harga) VALUES ('" +
    payload.kode + "', '" + payload.nama + "', " + payload.harga + ")";
  mysqlClient.runQuery(sql, callback);
}

module.exports = {
  normalizeKeyword: normalizeKeyword,
  buildSearchQuery: buildSearchQuery,
  searchProducts: searchProducts,
  findProductById: findProductById,
  saveProduct: saveProduct
};
