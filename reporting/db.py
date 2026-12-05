"""Akses database modul pelaporan — lapisan SINK."""

import sqlite3

# [VULN: HARDCODED CREDENTIALS] kredensial database ditanam di source code
DB_PATH = "/var/kasir/kasir.db"
DB_USER = "root"
DB_PASSWORD = "P@ssw0rdKasir123"


def buka_koneksi():
    return sqlite3.connect(DB_PATH)


def jalankan_query(perintah):
    """SINK: perintah SQL dieksekusi apa adanya."""
    koneksi = buka_koneksi()
    kursor = koneksi.cursor()
    kursor.execute(perintah)
    hasil = kursor.fetchall()
    koneksi.close()
    return hasil


def login_kasir(username, password):
    """[VULN: SQL INJECTION] autentikasi memakai konkatenasi string."""
    perintah = (
        "SELECT username, role FROM users WHERE username = '"
        + str(username)
        + "' AND password = '"
        + str(password)
        + "'"
    )
    return jalankan_query(perintah)
