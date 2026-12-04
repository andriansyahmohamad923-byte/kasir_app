// src/db.rs
// Lapisan database. SENGAJA RENTAN untuk testing SAST.
use rusqlite::Connection;
use std::sync::Mutex;

// [VULN: HARDCODED SECRET] Kredensial & secret di-hardcode dalam source code.
pub const DB_PATH: &str = "data/kasir.db";
pub const ADMIN_USER: &str = "admin";
pub const ADMIN_PASSWORD: &str = "admin123";              // hardcoded admin password
pub const SESSION_SECRET: &str = "s3cr3t-k4sir-2024";     // hardcoded "secret"
pub const API_KEY: &str = "sk_live_51KasirAppHardcodedKeyDoNotUse";

pub struct AppState {
    pub conn: Mutex<Connection>,
}

pub fn init() -> Connection {
    let conn = Connection::open(DB_PATH).expect("gagal buka db");
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,          -- [VULN] password disimpan PLAINTEXT
            role     TEXT
        );
        CREATE TABLE IF NOT EXISTS products (
            id    INTEGER PRIMARY KEY AUTOINCREMENT,
            name  TEXT,
            price INTEGER,
            stock INTEGER
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            owner    TEXT,
            item     TEXT,
            qty      INTEGER,
            total    INTEGER
        );
        ",
    )
    .expect("gagal init schema");

    // Seed data (idempotent-ish untuk demo)
    let _ = conn.execute(
        "INSERT OR IGNORE INTO users (username, password, role) VALUES (?1, ?2, ?3)",
        rusqlite::params![ADMIN_USER, ADMIN_PASSWORD, "admin"],
    );
    let _ = conn.execute(
        "INSERT OR IGNORE INTO users (username, password, role) VALUES (?1, ?2, ?3)",
        rusqlite::params!["kasir1", "password", "cashier"],
    );
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM products", [], |r| r.get(0))
        .unwrap_or(0);
    if count == 0 {
        let _ = conn.execute_batch(
            "INSERT INTO products (name, price, stock) VALUES ('Kopi Susu', 18000, 50);
             INSERT INTO products (name, price, stock) VALUES ('Roti Bakar', 15000, 30);
             INSERT INTO products (name, price, stock) VALUES ('Es Teh', 8000, 100);",
        );
    }
    conn
}

// =====================================================================
// [VULN: SQL INJECTION #1] Login — input user dirangkai langsung ke query.
// =====================================================================
pub fn login_insecure(conn: &Connection, username: &str, password: &str) -> Option<String> {
    let query = format!(
        "SELECT username, role FROM users WHERE username = '{}' AND password = '{}'",
        username, password
    );
    // query_row memakai string yang sudah tercemar input mentah.
    let mut stmt = conn.prepare(&query).ok()?;
    let row = stmt
        .query_row([], |r| {
            let u: String = r.get(0)?;
            let role: String = r.get(1)?;
            Ok(format!("{}|{}", u, role))
        })
        .ok();
    row
}

// =====================================================================
// [VULN: SQL INJECTION #2] Pencarian produk — q dirangkai ke LIKE.
// Mengembalikan baris + juga membocorkan error DB mentah (info disclosure).
// =====================================================================
pub fn search_products_insecure(
    conn: &Connection,
    q: &str,
) -> Result<Vec<(i64, String, i64, i64)>, String> {
    let query = format!(
        "SELECT id, name, price, stock FROM products WHERE name LIKE '%{}%'",
        q
    );
    let mut stmt = conn.prepare(&query).map_err(|e| e.to_string())?; // error mentah ke caller
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

// =====================================================================
// [VULN: SQL INJECTION #3] Tambah produk — nama produk dirangkai mentah.
// =====================================================================
pub fn add_product_insecure(conn: &Connection, name: &str, price: &str) {
    let query = format!(
        "INSERT INTO products (name, price, stock) VALUES ('{}', {}, 0)",
        name, price
    );
    let _ = conn.execute_batch(&query); // execute_batch mengizinkan multi-statement!
}

// =====================================================================
// [VULN: IDOR] Ambil transaksi berdasarkan id TANPA cek kepemilikan.
// =====================================================================
pub fn get_transaction_any(conn: &Connection, id: &str) -> Result<Option<String>, String> {
    let query = format!(
        "SELECT owner, item, qty, total FROM transactions WHERE id = {}",
        id
    );
    let mut stmt = conn.prepare(&query).map_err(|e| e.to_string())?;
    let r = stmt
        .query_row([], |row| {
            Ok(format!(
                "owner={} item={} qty={} total={}",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?
            ))
        })
        .ok();
    Ok(r)
}

pub fn record_transaction(conn: &Connection, owner: &str, item: &str, qty: i64, total: i64) {
    let _ = conn.execute(
        "INSERT INTO transactions (owner, item, qty, total) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![owner, item, qty, total],
    );
}
