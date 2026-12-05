"""Utilitas berkas modul pelaporan."""

import os

DIREKTORI_LAPORAN = "/var/kasir/laporan"


def susun_path(berkas):
    """HOP: path dirangkai tanpa normalisasi — '../' tidak ditolak."""
    return os.path.join(DIREKTORI_LAPORAN, str(berkas))


def baca_berkas_laporan(berkas):
    """SINK: [VULN: PATH TRAVERSAL] berkas di luar direktori ikut terbaca."""
    lokasi = susun_path(berkas)
    with open(lokasi, "r") as f:
        return f.read()


def tulis_log_akses(pengguna, aksi):
    """[VULN: LOG FORGING] nilai pengguna ditulis ke log tanpa pembersihan."""
    with open("/var/log/kasir-akses.log", "a") as f:
        f.write("pengguna=" + str(pengguna) + " aksi=" + str(aksi) + "\n")
