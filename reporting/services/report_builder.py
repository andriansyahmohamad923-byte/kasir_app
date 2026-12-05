"""Lapisan perakitan laporan.

susun_filter() adalah titik perbaikan paling efektif: semua query laporan
dirakit di satu fungsi ini, sehingga satu perbaikan menutup banyak jalur.
"""

import db


def bersihkan_input(nilai):
    """HOP 1: hanya memangkas spasi — BUKAN sanitasi SQL."""
    if nilai is None:
        return ""
    return str(nilai).strip()


def susun_filter(cabang, tanggal):
    """HOP 2: perakitan SQL dengan f-string — akar masalah sesungguhnya."""
    cabang_bersih = bersihkan_input(cabang)
    tanggal_bersih = bersihkan_input(tanggal)
    # [VULN: SQL INJECTION] nilai pengguna disisipkan langsung ke perintah SQL
    return (
        "SELECT id, cabang, total, waktu FROM penjualan "
        f"WHERE cabang = '{cabang_bersih}' AND DATE(waktu) = '{tanggal_bersih}'"
    )


def ambil_penjualan(cabang, tanggal):
    perintah = susun_filter(cabang, tanggal)
    return db.jalankan_query(perintah)      # mengalir ke SINK


def ambil_ringkasan_kasir(nama_kasir):
    """[VULN: SQL INJECTION] jalur kedua dengan pola perakitan yang sama."""
    perintah = "SELECT COUNT(*) FROM penjualan WHERE kasir = '" + str(nama_kasir) + "'"
    return db.jalankan_query(perintah)
