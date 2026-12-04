// src/main.rs
// Aplikasi Kasir SEDERHANA — SENGAJA RENTAN untuk testing SAST.
// JANGAN gunakan di produksi / jaringan publik.
mod db;
mod handlers;

use axum::{
    routing::{get, post},
    Router,
};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let conn = db::init();
    let state = Arc::new(db::AppState {
        conn: std::sync::Mutex::new(conn),
    });

    // buat folder reports + file contoh untuk demo path traversal
    let _ = std::fs::create_dir_all("reports");
    let _ = std::fs::write("reports/laporan.txt", "Laporan penjualan harian: Rp 1.250.000\n");

    let app = Router::new()
        .route("/", get(|| async { axum::response::Redirect::to("/login") }))
        .route("/login", get(handlers::login_form).post(handlers::login_submit))
        .route("/dashboard", get(handlers::dashboard))
        .route("/products", post(handlers::add_product))
        .route("/checkout", post(handlers::checkout))
        .route("/transactions/:id", get(handlers::view_transaction))
        .route("/receipt", get(handlers::receipt))
        .route("/report", get(handlers::report))
        .route("/admin", get(handlers::admin))
        .with_state(state);

    // [VULN: BINDS 0.0.0.0] dengar di semua interface
    let addr = "0.0.0.0:8080";
    println!("Kasir app (VULNERABLE) jalan di http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
