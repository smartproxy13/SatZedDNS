"""Satu sumber kredensial database untuk app.py / core.py / crawler.py.

Nilai bisa dioverride lewat environment (/etc/default/rtbh-app di server).
Default mengarah ke PostgreSQL lokal (127.0.0.1).
"""
import os

DB_URI = os.environ.get(
    "RTBH_DB_URI",
    "dbname=rtbh_db user=rtbh_user password=rtbh_pass host=127.0.0.1 port=5432",
)


