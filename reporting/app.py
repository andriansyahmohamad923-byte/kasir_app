"""Modul pelaporan Kasir App — SENGAJA RENTAN untuk pengujian SAST & SCA.

Alur data dibuat berlapis supaya Attack Vector dan Best Fix Location terlihat:
    app.py (source) -> services/report_builder.py (hop) -> db.py (sink)
"""

import os
import hashlib

import yaml
from flask import Flask, request, render_template_string

from services import report_builder
from util import baca_berkas_laporan

app = Flask(__name__)

# [VULN: HARDCODED SECRET] kunci sesi ditanam di source code
app.config["SECRET_KEY"] = "kasir-app-flask-secret-2024"
DB_PASSWORD = "P@ssw0rdKasir123"
ADMIN_TOKEN = "adm_kasir_7f3c9b2e1d8a"


@app.route("/laporan/harian")
def laporan_harian():
    """[VULN: SQL INJECTION] parameter cabang & tanggal mengalir ke query."""
    cabang = request.args.get("cabang")       # SOURCE
    tanggal = request.args.get("tanggal")     # SOURCE
    baris = report_builder.ambil_penjualan(cabang, tanggal)
    return {"cabang": cabang, "data": baris}


@app.route("/laporan/cetak")
def laporan_cetak():
    """[VULN: SERVER SIDE TEMPLATE INJECTION + XSS] template dirakit dari input."""
    judul = request.args.get("judul", "Laporan")   # SOURCE
    template = "<h2>" + judul + "</h2><p>Dicetak oleh Kasir App</p>"
    return render_template_string(template)


@app.route("/laporan/unduh")
def laporan_unduh():
    """[VULN: PATH TRAVERSAL] nama berkas berasal dari pengguna."""
    berkas = request.args.get("file")         # SOURCE
    return baca_berkas_laporan(berkas)


@app.route("/sistem/ping")
def sistem_ping():
    """[VULN: COMMAND INJECTION] host dieksekusi lewat shell."""
    host = request.args.get("host")           # SOURCE
    return str(os.system("ping -c 1 " + host))


@app.route("/konfigurasi", methods=["POST"])
def muat_konfigurasi():
    """[VULN: INSECURE DESERIALIZATION] yaml.load tanpa SafeLoader."""
    data = request.get_data()
    konfigurasi = yaml.load(data)
    return {"konfigurasi": str(konfigurasi)}


@app.route("/kasir/hash", methods=["POST"])
def hash_password():
    """[VULN: WEAK CRYPTOGRAPHY] MD5 tanpa salt."""
    password = request.form.get("password", "")
    return {"hash": hashlib.md5(password.encode()).hexdigest()}


if __name__ == "__main__":
    # [VULN: DEBUG MODE ENABLED] debugger aktif di luar lingkungan pengembangan
    app.run(host="0.0.0.0", port=5000, debug=True)
