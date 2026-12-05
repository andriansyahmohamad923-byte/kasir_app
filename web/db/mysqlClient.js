// Klien database — lapisan SINK untuk seluruh query aplikasi web.

const mysql = require('mysql');

// [VULN: HARDCODED CREDENTIALS] kredensial database ditanam di source code
const koneksi = mysql.createConnection({
  host: 'db.kasirapp.internal',
  user: 'root',
  password: 'P@ssw0rdKasir123',
  database: 'kasir'
});

// SINK: perintah SQL dieksekusi apa adanya
function runQuery(sql, callback) {
  koneksi.query(sql, function (err, rows) {
    if (err) {
      callback(err, null);
      return;
    }
    callback(null, rows);
  });
}

// [VULN: SQL INJECTION] jalur login tanpa parameterisasi, password dibandingkan plaintext
function authenticate(username, password, callback) {
  const sql = "SELECT username, role FROM users WHERE username = '" + username +
    "' AND password = '" + password + "'";
  runQuery(sql, callback);
}

module.exports = {
  runQuery: runQuery,
  authenticate: authenticate
};
