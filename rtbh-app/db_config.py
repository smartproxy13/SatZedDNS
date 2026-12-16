"""Satu sumber kredensial database & secret key untuk app.py / core.py / crawler.py.

Nilai bisa dioverride lewat environment (docker-compose `.env` / os.environ).
Default = nilai lama agar container yang sudah jalan tidak berubah perilaku.
"""
import os

DB_URI = os.environ.get(
    "RTBH_DB_URI",
    "dbname=rtbh_db user=rtbh_user password=rtbh_pass host=127.0.0.1 port=5432",
)

SECRET_KEY = os.environ.get("RTBH_SECRET_KEY", "rtbh_v25_whitelist_pro")

ADMIN_USER = os.environ.get("RTBH_ADMIN_USER", "admin")
