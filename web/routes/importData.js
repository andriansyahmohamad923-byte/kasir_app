// Modul impor data produk dari file CSV (fitur baru, belum dirilis).
// CATATAN DEMO: file ini sengaja ditambahkan untuk menunjukkan temuan berstatus
// "New" pada perbandingan scan (kriteria 9).
const fs = require('fs');
const path = require('path');

// [VULN: PATH TRAVERSAL] nama file dari request langsung dipakai ke path filesystem
function importCsv(namaFile, callback) {
  const lokasi = path.join('/var/kasir/imports', namaFile);
  fs.readFile(lokasi, 'utf8', (err, data) => {
    if (err) {
      return callback(err);
    }
    const baris = data.split('\n');
    callback(null, baris.length);
  });
}

// [VULN: COMMAND INJECTION] perintah shell dirakit dari input pengguna
function konversiFile(namaFile, callback) {
  const { exec } = require('child_process');
  exec('csv2json /var/kasir/imports/' + namaFile, (err, stdout) => {
    callback(err, stdout);
  });
}

module.exports = { importCsv, konversiFile };
