// Lapisan service katalog.
// Fungsi buildSearchQuery() di file ini adalah titik perbaikan paling efektif
// (Best Fix Location) karena SEMUA query pencarian dirakit di sini.
//
// [DIPERBAIKI] buildSearchQuery() kini memakai parameter binding + allowlist
// kolom ORDER BY. Satu perbaikan di sini menutup jalur SQL Injection dari
// parameter `q` maupun `sort`. Jalur lain (findProductById, saveProduct) sengaja
// dibiarkan rentan sebagai pembanding.

const _ = require('lodash');
const mysqlClient = require('../db/mysqlClient');

// HOP 1: merapikan input, tetapi TIDAK melakukan sanitasi/parameterisasi
function normalizeKeyword(keyword) {
  if (_.isNil(keyword)) {
    return '';
  }
  return _.trim(String(keyword));
}

// Kolom yang boleh dipakai pada ORDER BY — ORDER BY tidak dapat diparameterisasi,
// sehingga nilainya harus dibatasi lewat allowlist.
const KOLOM_URUT_DIIZINKAN = ['nama', 'harga', 'kode', 'id'];

// HOP 2: perakitan SQL memakai placeholder, nilai dikirim terpisah sebagai parameter
function buildSearchQuery(keyword, urutan) {
  const bersih = normalizeKeyword(keyword);
  const kolomUrut = KOLOM_URUT_DIIZINKAN.indexOf(urutan) !== -1 ? urutan : 'nama';

  return {
    sql: 'SELECT id, nama, harga FROM produk WHERE nama LIKE ? OR kode = ? ORDER BY ' + kolomUrut,
    params: ['%' + bersih + '%', bersih]
  };
}

function searchProducts(keyword, urutan, callback) {
  const kueri = buildSearchQuery(keyword, urutan);
  mysqlClient.runParamQuery(kueri.sql, kueri.params, callback);
}

function findProductById(id, callback) {
  // [DIPERBAIKI] id kini dikirim sebagai parameter terpisah (parameter binding),
  // bukan dirangkai ke string SQL — menutup jalur SQL Injection di endpoint detail produk.
  const sql = 'SELECT * FROM produk WHERE id = ?';
  mysqlClient.runParamQuery(sql, [id], callback);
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
