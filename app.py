import hmac
import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path

from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


def create_app(test_config=None):
    app = Flask(__name__)
    data_dir = Path(os.environ.get("DATA_DIR", "data"))
    app.config.update(
        DATABASE=str(data_dir / "ruangkita.db"),
        APP_VERSION=os.environ.get("APP_VERSION", "1.0.0"),
        MAX_CONTENT_LENGTH=16 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    if test_config:
        app.config.update(test_config)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(app.config["DATABASE"], timeout=10)) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d', 'now'))
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY, value TEXT NOT NULL
            );
        """)
        db.execute("INSERT OR IGNORE INTO settings VALUES ('secret', ?)",
                   (secrets.token_hex(32),))
        # Keep the signing key in the volume so restarting does not reset sessions.
        app.secret_key = os.environ.get("APP_SECRET") or db.execute(
            "SELECT value FROM settings WHERE key = 'secret'"
        ).fetchone()[0]

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.before_request
    def protect_forms():
        if request.method == "POST":
            expected = session.get("csrf_token", "")
            supplied = request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                return render_template("error.html", message="Sesi formulir berakhir. Muat ulang halaman lalu coba lagi."), 400

    @app.context_processor
    def template_context():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)
        return {"csrf_token": session["csrf_token"], "version": app.config["APP_VERSION"]}

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return redirect(url_for("dashboard" if session.get("user_id") else "login"))

    @app.route("/daftar", methods=["GET", "POST"])
    def register():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        error = None
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if not 2 <= len(name) <= 60:
                error = "Nama harus berisi 2–60 karakter."
            elif len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
                error = "Masukkan alamat email yang valid."
            elif not 8 <= len(password) <= 128:
                error = "Kata sandi harus berisi 8–128 karakter."
            elif password != request.form.get("confirm_password"):
                error = "Konfirmasi kata sandi belum sama."
            else:
                db = get_db()
                try:
                    db.execute("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                               (name, email, generate_password_hash(password)))
                    db.commit()
                except sqlite3.IntegrityError:
                    db.rollback()
                    error = "Email sudah terdaftar. Silakan masuk dengan akunmu."
                else:
                    flash("Akun berhasil dibuat. Sekarang masuk dengan email dan kata sandimu.")
                    return redirect(url_for("login"))
        return render_template("auth.html", registering=True, error=error), 400 if error else 200

    @app.route("/masuk", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        error = None
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if len(password) > 128 or user is None or not check_password_hash(user["password_hash"], password):
                error = "Email atau kata sandi belum sesuai. Coba lagi."
            else:
                session.clear()
                session["user_id"] = user["id"]
                session.permanent = True
                return redirect(url_for("dashboard"))
        return render_template("auth.html", registering=False, error=error), 401 if error else 200

    @app.get("/beranda")
    def dashboard():
        user = get_db().execute("SELECT id, name, email, created_at FROM users WHERE id = ?",
                                (session.get("user_id"),)).fetchone()
        if user is None:
            session.clear()
            return redirect(url_for("login"))
        return render_template("dashboard.html", user=user)

    @app.post("/keluar")
    def logout():
        session.clear()
        flash("Kamu sudah keluar. Sampai jumpa lagi!")
        return redirect(url_for("login"))

    @app.get("/health")
    def health():
        get_db().execute("SELECT 1 FROM users LIMIT 1").fetchone()
        return {"status": "ok", "version": app.config["APP_VERSION"]}

    return app
