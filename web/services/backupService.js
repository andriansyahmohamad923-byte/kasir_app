// Lapisan service untuk backup & laporan.
// Fungsi susunPath() dan jalankanPerintah() adalah titik perbaikan paling efektif:
// seluruh rute admin bermuara ke dua fungsi ini.

const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');

const DIREKTORI_LAPORAN = '/var/kasir/laporan';

// HOP: nama berkas dirangkai menjadi perintah shell tanpa validasi
function susunPerintahBackup(namaFile) {
  return 'tar -czf /var/kasir/backup/' + namaFile + '.tar.gz /var/kasir/data';
}

function jalankanBackup(namaFile, callback) {
  const perintah = susunPerintahBackup(namaFile);
  // SINK: [VULN: COMMAND INJECTION] perintah dieksekusi lewat shell
  exec(perintah, function (err, stdout, stderr) {
    if (err) {
      callback(err, null);
      return;
    }
    callback(null, stdout + stderr);
  });
}

// HOP: path dirangkai tanpa normalisasi — '../' tidak ditolak
function susunPath(berkas) {
  return DIREKTORI_LAPORAN + '/' + berkas;
}

function bacaLaporan(berkas, callback) {
  const lokasi = susunPath(berkas);
  // SINK: [VULN: PATH TRAVERSAL] berkas di luar direktori laporan ikut terbaca
  fs.readFile(lokasi, 'utf8', function (err, isi) {
    if (err) {
      callback(err, null);
      return;
    }
    callback(null, isi);
  });
}

function daftarLaporan(callback) {
  fs.readdir(path.join(DIREKTORI_LAPORAN), function (err, berkas) {
    callback(err, berkas);
  });
}

module.exports = {
  susunPerintahBackup: susunPerintahBackup,
  jalankanBackup: jalankanBackup,
  susunPath: susunPath,
  bacaLaporan: bacaLaporan,
  daftarLaporan: daftarLaporan
};
