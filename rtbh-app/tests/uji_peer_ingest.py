"""Uji jalur ingest Komdigi -> DB -> BIRD -> export, tanpa menunggu sesi BGP.

Memakai prefix TEST-NET IPv4 (198.51.100.0/24) supaya tidak ada pengumuman nyata:
peer IPv4 PEER-RO-OMDT masih Active, jadi rute tidak keluar ke upstream.
Jalankan: python uji_komdigi_ingest.py apply|clean
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["RTBH_DISABLE_SCHEDULER"] = "1"

import core  # noqa: E402
import crawler  # noqa: E402
from app import get_db  # noqa: E402

SOURCE = "UJI-PEER-INGEST"
PREFIXES = {"198.51.100.201/32", "198.51.100.202/32"}


def sisa_prefix():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT count(*) FROM blackhole_sources WHERE feed_name = %s", (SOURCE,))
        return cur.fetchone()[0]
    finally:
        cur.close()
        conn.close()


def apply():
    conn = get_db()
    cur = conn.cursor()
    try:
        added, deleted = crawler.apply_prefix_set(cur, SOURCE, PREFIXES)
        conn.commit()
    finally:
        cur.close()
        conn.close()
    print(f"apply: +{added} / -{deleted} | sumber {SOURCE} = {sisa_prefix()}")
    print("sync_bird:", core.sync_bird())


def clean():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM blackhole_sources WHERE feed_name = %s", (SOURCE,))
        print(f"hapus relasi sumber: {cur.rowcount}")
        src, bh = crawler.reconcile_feed_blocks(cur)
        conn.commit()
        print(f"reconcile: -{src} sumber, -{bh} blackholes")
    finally:
        cur.close()
        conn.close()
    print("sync_bird:", core.sync_bird())
    print(f"sumber {SOURCE} sekarang = {sisa_prefix()}")


if __name__ == "__main__":
    {"apply": apply, "clean": clean}[sys.argv[1]]()
