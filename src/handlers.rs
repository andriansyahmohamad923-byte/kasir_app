// src/handlers.rs
// Handler HTTP. SENGAJA RENTAN untuk testing SAST.
use crate::db::{self, AppState};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect},
};
use serde::Deserialize;
use std::process::Command;
use std::sync::Arc;

// ---------- Util session (SENGAJA LEMAH) ----------
// [VULN: INSECURE SESSION] Token sesi = username mentah, tidak ditandatangani,
// mudah ditebak/dipalsukan. Cookie TANPA HttpOnly / Secure / SameSite.
fn make_session_cookie(username: &str) -> String {
    format!(
        "session={}; Path=/",
        username // tidak ada signing, tidak ada flag keamanan
    )
}

fn current_user(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("session=") {
            return Some(v.to_string());
        }
    }
    None
}

// ---------- Halaman login ----------
pub async fn login_form() -> Html<String> {
    Html(
        r#"<!doctype html><html><head><title>Kasir - Login</title></head><body>
        <h2>Login Kasir</h2>
        <form method="post" action="/login">
          <input name="username" placeholder="username"><br>
          <input name="password" type="password" placeholder="password"><br>
          <button type="submit">Masuk</button>
        </form>
        <p>coba: admin / admin123</p>
        </body></html>"#
            .to_string(),
    )
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

// [VULN: SQL INJECTION] memanggil db::login_insecure
// [VULN: NO CSRF] form login & semua POST tidak punya token anti-CSRF
pub async fn login_submit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    let _ = &headers;
    let form = parse_urlencoded::<LoginForm>(&body);
    let (username, password) = match form {
        Some(f) => (f.username, f.password),
        None => return (StatusCode::BAD_REQUEST, "form tidak valid").into_response(),
    };

    let conn = state.conn.lock().unwrap();
    match db::login_insecure(&conn, &username, &password) {
        Some(ident) => {
            let who = ident.split('|').next().unwrap_or("user").to_string();
            let mut h = HeaderMap::new();
            h.insert(
                header::SET_COOKIE,
                make_session_cookie(&who).parse().unwrap(),
            );
            (h, Redirect::to("/dashboard")).into_response()
        }
        None => (StatusCode::UNAUTHORIZED, "login gagal").into_response(),
    }
}

// ---------- Dashboard + pencarian ----------
#[derive(Deserialize)]
pub struct SearchQ {
    q: Option<String>,
}

// [VULN: REFLECTED XSS] parameter q dicetak ke HTML tanpa escaping.
// [VULN: SQL INJECTION] via db::search_products_insecure
// [VULN: INFO DISCLOSURE] error DB mentah ditampilkan ke user.
pub async fn dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(sq): Query<SearchQ>,
) -> impl IntoResponse {
    let user = current_user(&headers).unwrap_or_else(|| "tamu".to_string());
    let q = sq.q.unwrap_or_default();

    let conn = state.conn.lock().unwrap();
    let mut body = String::new();
    body.push_str(&format!("<h2>Dashboard Kasir — halo {}</h2>", user)); // XSS via cookie juga
    body.push_str(
        r#"<form method="get" action="/dashboard">
           <input name="q" placeholder="cari produk">
           <button>Cari</button></form>"#,
    );
    // Pantulkan query mentah -> XSS
    body.push_str(&format!("<p>Hasil pencarian untuk: {}</p>", q));

    match db::search_products_insecure(&conn, &q) {
        Ok(rows) => {
            body.push_str("<table border=1><tr><th>ID</th><th>Nama</th><th>Harga</th><th>Stok</th></tr>");
            for (id, name, price, stock) in rows {
                // [VULN: STORED XSS] name produk dicetak tanpa escaping
                body.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    id, name, price, stock
                ));
            }
            body.push_str("</table>");
        }
        Err(e) => {
            // bocorkan error SQL mentah
            body.push_str(&format!("<pre style='color:red'>DB ERROR: {}</pre>", e));
        }
    }

    body.push_str(
        r#"<hr><h3>Tambah Produk</h3>
        <form method="post" action="/products">
          <input name="name" placeholder="nama produk">
          <input name="price" placeholder="harga">
          <button>Tambah</button>
        </form>
        <h3>Cetak Struk (debug)</h3>
        <form method="get" action="/receipt">
          <input name="note" placeholder="catatan struk">
          <button>Cetak</button>
        </form>"#,
    );
    Html(format!("<!doctype html><html><body>{}</body></html>", body)).into_response()
}

// ---------- Tambah produk ----------
#[derive(Deserialize)]
pub struct ProductForm {
    name: String,
    price: String,
}

// [VULN: CSRF] POST state-changing tanpa token.
// [VULN: SQL INJECTION] via db::add_product_insecure
// [VULN: MISSING AUTHZ] tidak cek role/login sama sekali.
pub async fn add_product(
    State(state): State<Arc<AppState>>,
    body: String,
) -> impl IntoResponse {
    if let Some(f) = parse_urlencoded::<ProductForm>(&body) {
        let conn = state.conn.lock().unwrap();
        db::add_product_insecure(&conn, &f.name, &f.price);
    }
    Redirect::to("/dashboard")
}

// ---------- Lihat transaksi (IDOR) ----------
// [VULN: IDOR] id apapun bisa dilihat tanpa cek kepemilikan.
pub async fn view_transaction(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let conn = state.conn.lock().unwrap();
    match db::get_transaction_any(&conn, &id) {
        Ok(Some(s)) => Html(format!("<pre>{}</pre>", s)).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "tidak ada").into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

// ---------- Cetak struk => COMMAND INJECTION ----------
#[derive(Deserialize)]
pub struct ReceiptQ {
    note: Option<String>,
}

// [VULN: COMMAND INJECTION] 'note' dimasukkan ke perintah shell.
pub async fn receipt(Query(q): Query<ReceiptQ>) -> impl IntoResponse {
    let note = q.note.unwrap_or_else(|| "struk".to_string());
    let cmd = format!("echo 'STRUK: {}'", note);
    let output = Command::new("sh")
        .arg("-c")
        .arg(&cmd) // input user langsung ke shell -c
        .output();
    match output {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout).to_string();
            Html(format!("<pre>{}</pre>", out)).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// ---------- Unduh laporan => PATH TRAVERSAL ----------
#[derive(Deserialize)]
pub struct ReportQ {
    file: Option<String>,
}

// [VULN: PATH TRAVERSAL] 'file' dipakai apa adanya untuk baca file.
pub async fn report(Query(q): Query<ReportQ>) -> impl IntoResponse {
    let file = q.file.unwrap_or_else(|| "laporan.txt".to_string());
    let path = format!("reports/{}", file); // ../ tidak difilter
    match std::fs::read_to_string(&path) {
        Ok(content) => (
            [(header::CONTENT_TYPE, "text/plain")],
            content,
        )
            .into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            format!("gagal baca {}: {}", path, e), // bocorkan path & error
        )
            .into_response(),
    }
}

// ---------- Admin panel (hardcoded cred) ----------
#[derive(Deserialize)]
pub struct AdminQ {
    key: Option<String>,
}

// [VULN: HARDCODED CRED / AUTH BYPASS] akses admin dengan key hardcoded di query.
pub async fn admin(Query(q): Query<AdminQ>) -> impl IntoResponse {
    let key = q.key.unwrap_or_default();
    if key == db::SESSION_SECRET || key == db::API_KEY {
        Html(format!(
            "<h1>ADMIN</h1><p>api_key={}</p><p>admin_pw={}</p>",
            db::API_KEY,
            db::ADMIN_PASSWORD
        ))
        .into_response()
    } else {
        (StatusCode::FORBIDDEN, "butuh ?key=...").into_response()
    }
}

pub async fn checkout(State(state): State<Arc<AppState>>, headers: HeaderMap, body: String) -> impl IntoResponse {
    // [VULN: CSRF] checkout state-changing tanpa token
    let user = current_user(&headers).unwrap_or_else(|| "anon".to_string());
    if let Some(f) = parse_urlencoded::<ProductForm>(&body) {
        let conn = state.conn.lock().unwrap();
        let qty = 1;
        let total: i64 = f.price.parse().unwrap_or(0);
        db::record_transaction(&conn, &user, &f.name, qty, total);
    }
    Redirect::to("/dashboard")
}

// ---------- parser form sederhana (tanpa dependency ekstra) ----------
fn parse_urlencoded<T: for<'de> Deserialize<'de>>(body: &str) -> Option<T> {
    let mut map = serde_json::Map::new();
    for pair in body.split('&') {
        let mut it = pair.splitn(2, '=');
        let k = it.next()?;
        let v = it.next().unwrap_or("");
        map.insert(k.to_string(), serde_json::Value::String(url_decode(v)));
    }
    serde_json::from_value(serde_json::Value::Object(map)).ok()
}

fn url_decode(s: &str) -> String {
    let bytes = s.replace('+', " ");
    let b = bytes.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(n) = u8::from_str_radix(&bytes[i + 1..i + 3], 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
