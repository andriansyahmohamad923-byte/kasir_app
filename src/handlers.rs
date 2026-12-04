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

// ---------- Tampilan (CSS) ----------
// Catatan: mempercantik UI TIDAK mengubah kerentanan. Output tetap dirangkai
// via format! tanpa HTML-escaping (XSS tetap hidup), form tetap tanpa token CSRF.
const STYLE: &str = r#"
:root{--bg:#0f1420;--card:#171e2e;--card2:#1e273a;--line:#2a3550;--txt:#e7ecf5;
--muted:#93a1c0;--brand:#6366f1;--brand2:#8b5cf6;--ok:#22c55e;--danger:#ef4444;--radius:14px}
*{box-sizing:border-box}
body{margin:0;font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:
radial-gradient(1200px 600px at 80% -10%,#1b2440 0,transparent 60%),var(--bg);color:var(--txt);min-height:100vh}
a{color:var(--brand2);text-decoration:none}
.topbar{display:flex;align-items:center;justify-content:space-between;padding:14px 22px;
background:rgba(23,30,46,.8);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:20px}
.brand .logo{width:38px;height:38px;display:grid;place-items:center;border-radius:11px;
background:linear-gradient(135deg,var(--brand),var(--brand2));font-size:20px}
.brand span{color:var(--brand2)}
.chip{font-size:13px;color:var(--muted);background:var(--card2);border:1px solid var(--line);padding:6px 12px;border-radius:999px}
.wrap{max-width:1040px;margin:0 auto;padding:22px 16px 60px}
.grid{display:grid;grid-template-columns:1fr;gap:18px}
@media(min-width:820px){.grid{grid-template-columns:1.6fr 1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:20px;
box-shadow:0 10px 30px rgba(0,0,0,.25)}
.card h2,.card h3{margin:0 0 14px}
h2{font-size:22px}h3{font-size:16px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}
.muted{color:var(--muted)}
label{display:block;font-size:13px;color:var(--muted);margin-bottom:12px}
input{width:100%;margin-top:6px;padding:11px 13px;border-radius:10px;border:1px solid var(--line);
background:var(--card2);color:var(--txt);font-size:14px;outline:none}
input:focus{border-color:var(--brand)}
.btn{cursor:pointer;border:0;border-radius:10px;padding:11px 18px;font-size:14px;font-weight:600;color:#fff;
background:var(--card2);border:1px solid var(--line)}
.btn-primary{background:linear-gradient(135deg,var(--brand),var(--brand2));border:0;width:100%}
.btn-sm{padding:8px 14px}
.row{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.row input{flex:1;min-width:120px}
table{width:100%;border-collapse:collapse;margin-top:6px;font-size:14px}
th{text-align:left;color:var(--muted);font-weight:600;padding:10px 12px;border-bottom:1px solid var(--line)}
td{padding:11px 12px;border-bottom:1px solid var(--line)}
tr:hover td{background:var(--card2)}
.price{color:var(--ok);font-weight:600}
.searchbox{display:flex;gap:10px;margin-bottom:14px}
.searchbox input{flex:1}
.pill{display:inline-block;font-size:12px;color:var(--muted);background:var(--card2);
border:1px solid var(--line);padding:3px 9px;border-radius:999px}
pre{background:#2a0f14;color:#fca5a5;border:1px solid #512;padding:12px;border-radius:10px;overflow:auto;white-space:pre-wrap}
code{background:var(--card2);border:1px solid var(--line);padding:2px 7px;border-radius:6px;font-size:13px}
.auth{min-height:100vh;display:grid;place-items:center;padding:16px}
.auth-card{width:100%;max-width:380px}
.auth .brand{justify-content:center;font-size:26px;margin-bottom:6px}
.auth .brand .logo{width:46px;height:46px;font-size:24px}
.foot{margin-top:18px;text-align:center;font-size:12px;color:var(--muted)}
"#;

fn render_page(title: &str, inner: &str) -> String {
    format!(
        "<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{title}</title><style>{STYLE}</style></head><body>{inner}</body></html>"
    )
}

// ---------- Halaman login ----------
pub async fn login_form() -> Html<String> {
    let inner = r#"
    <div class="auth">
      <div class="card auth-card">
        <div class="brand"><span class="logo">🛒</span>Kasir<span>POS</span></div>
        <p class="muted" style="text-align:center;margin-top:0">Masuk untuk memulai transaksi</p>
        <form method="post" action="/login">
          <label>Username<input name="username" placeholder="username" autocomplete="off"></label>
          <label>Password<input name="password" type="password" placeholder="••••••••"></label>
          <button class="btn btn-primary" type="submit">Masuk</button>
        </form>
        <p class="foot">Demo: <code>admin</code> / <code>admin123</code></p>
      </div>
    </div>"#;
    Html(render_page("Kasir POS — Login", inner))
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
    // Topbar — [VULN: REFLECTED/STORED XSS] username dari cookie dicetak mentah
    body.push_str(&format!(
        r#"<div class="topbar">
             <div class="brand"><span class="logo">🛒</span>Kasir<span>POS</span></div>
             <div><span class="chip">👤 {}</span> &nbsp; <a class="pill" href="/login">keluar</a></div>
           </div>
           <div class="wrap"><div class="grid">"#,
        user
    ));

    // ----- Kolom kiri: pencarian + daftar produk -----
    body.push_str(
        r#"<div class="card">
        <h2>Daftar Produk</h2>
        <form class="searchbox" method="get" action="/dashboard">
          <input name="q" placeholder="🔍 cari produk...">
          <button class="btn btn-primary" style="width:auto" type="submit">Cari</button>
        </form>"#,
    );
    // [VULN: REFLECTED XSS] q dipantulkan mentah ke HTML
    if !q.is_empty() {
        body.push_str(&format!(
            r#"<p class="muted">Hasil pencarian untuk: <b>{}</b></p>"#,
            q
        ));
    }

    match db::search_products_insecure(&conn, &q) {
        Ok(rows) => {
            body.push_str("<table><tr><th>ID</th><th>Nama</th><th>Harga</th><th>Stok</th><th></th></tr>");
            for (id, name, price, stock) in rows {
                // [VULN: STORED XSS] nama produk dicetak tanpa escaping (body & atribut value)
                body.push_str(&format!(
                    r#"<tr><td>{}</td><td>{}</td><td class="price">Rp {}</td><td>{}</td>
                       <td><form method="post" action="/checkout" style="margin:0">
                         <input type="hidden" name="name" value="{}">
                         <input type="hidden" name="price" value="{}">
                         <button class="btn btn-sm" type="submit">+ Jual</button>
                       </form></td></tr>"#,
                    id, name, price, stock, name, price
                ));
            }
            body.push_str("</table>");
        }
        Err(e) => {
            // [VULN: INFO DISCLOSURE] bocorkan error SQL mentah
            body.push_str(&format!("<pre>DB ERROR: {}</pre>", e));
        }
    }
    body.push_str("</div>"); // tutup card kiri

    // ----- Kolom kanan: aksi (tanpa token CSRF, tanpa cek otorisasi) -----
    body.push_str(
        r#"<div class="card">
        <h3>Tambah Produk</h3>
        <form method="post" action="/products">
          <label>Nama<input name="name" placeholder="nama produk"></label>
          <label>Harga<input name="price" placeholder="harga (angka)"></label>
          <button class="btn btn-primary" type="submit">Tambah Produk</button>
        </form>
        <h3 style="margin-top:24px">Cetak Struk <span class="pill">debug</span></h3>
        <form method="get" action="/receipt">
          <label>Catatan<input name="note" placeholder="catatan struk"></label>
          <button class="btn" type="submit" style="width:100%">Cetak Struk</button>
        </form>
      </div>"#,
    );

    body.push_str("</div></div>"); // tutup grid + wrap
    Html(render_page("Kasir POS — Dashboard", &body)).into_response()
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
