"""Inisialisasi & migrasi schema otomatis saat aplikasi start.

Menggantikan entrypoint.sh lama yang tidak pernah dieksekusi (Dockerfile CMD
langsung `python app.py`) dan schema-nya sudah basi (tanpa updated_at /
system_logs). Semua pernyataan idempotent — aman dijalankan tiap restart.
"""
import os
import secrets
import sys
import time

import psycopg2
from werkzeug.security import generate_password_hash

from db_config import DB_URI, ADMIN_USER

SCHEMA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")


def _apply_schema(cur):
    with open(SCHEMA_FILE, "r", encoding="utf-8") as fh:
        cur.execute(fh.read())


def _admin_password():
    """Password admin baru: dari env RTBH_ADMIN_PASSWORD, atau acak (sekali cetak)."""
    return os.environ.get("RTBH_ADMIN_PASSWORD") or secrets.token_urlsafe(12)


def _ensure_admin(cur):
    cur.execute("SELECT 1 FROM users WHERE username = %s", (ADMIN_USER,))
    if cur.fetchone() is None:
        pw = _admin_password()
        cur.execute(
            "INSERT INTO users (username, password) VALUES (%s, %s)",
            (ADMIN_USER, generate_password_hash(pw)),
        )
        print(f"[schema] user '{ADMIN_USER}' dibuat — password: {pw} (set RTBH_ADMIN_PASSWORD utk fix)")
        return
    cur.execute("SELECT password FROM users WHERE username = %s", (ADMIN_USER,))
    row = cur.fetchone()
    if not row or not row[0]:
        pw = _admin_password()
        cur.execute(
            "UPDATE users SET password = %s WHERE username = %s",
            (generate_password_hash(pw), ADMIN_USER),
        )
        print(f"[schema] password '{ADMIN_USER}' kosong -> reset ke {pw}")


def _dedupe_feeds(cur):
    """Hapus feed nama duplikat SEBELUM index unik dibuat (kalau ada)."""
    cur.execute("SELECT to_regclass('public.feed_urls')")
    if cur.fetchone()[0] is None:
        return  # tabel belum ada (fresh DB)
    cur.execute(
        "DELETE FROM feed_urls a USING feed_urls b WHERE a.id > b.id AND a.name = b.name"
    )
    if cur.rowcount > 0:
        print(f"[schema] hapus {cur.rowcount} feed duplikat")


def _backfill_sources(cur):
    """Isi blackhole_sources dari reason 'Feed: <nama>' untuk data lama."""
    cur.execute(
        """
        INSERT INTO blackhole_sources (prefix, feed_name)
        SELECT prefix, substring(reason from 7)
        FROM blackholes
        WHERE reason LIKE 'Feed: %'
        ON CONFLICT DO NOTHING
        """
    )
    if cur.rowcount > 0:
        print(f"[schema] backfill blackhole_sources: {cur.rowcount} baris")


def _backfill_feed_version(cur):
    """Feed lama tanpa version -> default ipv4 supaya tetap muncul di UI."""
    cur.execute(
        "UPDATE feed_urls SET version = 'ipv4' WHERE version IS NULL OR version = ''"
    )
    if cur.rowcount > 0:
        print(f"[schema] backfill version feed: {cur.rowcount} baris -> ipv4")


def _cleanup_orphan_sources(cur):
    cur.execute(
        """
        DELETE FROM blackhole_sources s
        WHERE NOT EXISTS (SELECT 1 FROM blackholes b WHERE b.prefix = s.prefix)
        """
    )
    if cur.rowcount > 0:
        print(f"[schema] hapus {cur.rowcount} sumber yatim (prefix sudah tidak ada)")


def ensure_schema(retries=10, delay=3):
    """Jalankan DDL + backfill. Retry karena DB mungkin belum siap saat start."""
    last = None
    for attempt in range(retries):
        try:
            conn = psycopg2.connect(DB_URI)
            try:
                with conn:  # commit/rollback otomatis
                    cur = conn.cursor()
                    _dedupe_feeds(cur)          # SEBELUM index unik dibuat
                    _apply_schema(cur)
                    _ensure_admin(cur)
                    _backfill_sources(cur)
                    _backfill_feed_version(cur)
                    _cleanup_orphan_sources(cur)
                    cur.close()
            finally:
                conn.close()
            print("[schema] OK — schema sinkron")
            return True
        except Exception as exc:
            last = exc
            print(f"[schema] percobaan {attempt + 1}/{retries} gagal: {exc}", file=sys.stderr)
            time.sleep(delay)
    print(f"[schema] GAGAL setelah {retries} percobaan: {last}", file=sys.stderr)
    return False


if __name__ == "__main__":
    sys.exit(0 if ensure_schema() else 1)
