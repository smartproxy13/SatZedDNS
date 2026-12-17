"""RTBH NMS — modul layanan + worker.

UI dipindahkan ke dashboard ZetDNS (`dnstrust-admin-lite`); proses ini hanya:
  * menyajikan API v1 (blueprint `api_v1`) yang dipanggil dashboard, dan
  * menjalankan worker: APScheduler (sync per feed + global) dan snapshot statistik.

Tidak ada Jinja, session, CSRF, upload, atau 2FA di sini — semuanya sudah dipensiunkan.
"""
import os

from datetime import datetime, timedelta

import psutil
import requests
from flask import Flask

import crawler
from db_config import DB_URI
from schema_init import ensure_schema

app = Flask(__name__)

DISABLE_SCHEDULER = os.environ.get("RTBH_DISABLE_SCHEDULER", "0") == "1"


# --- DB / CONFIG HELPERS ---
def get_db():
    import psycopg2
    import psycopg2.extras

    # lock_timeout mencegah request API menggantung tanpa batas saat ada transaksi
    # lain memegang lock (mis. whitelist ASN besar); statement_timeout batas atas.
    return psycopg2.connect(
        DB_URI,
        cursor_factory=psycopg2.extras.DictCursor,
        options="-c lock_timeout=5000 -c statement_timeout=180000",
    )


def get_conf():
    """Ambil seluruh baris `settings` (dipakai worker + API)."""
    conf = {}
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT key, value FROM settings")
        for row in cur.fetchall():
            conf[row["key"]] = row["value"]
        cur.close()
        conn.close()
    except Exception:
        pass
    return conf


def write_log(level, action, message):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO system_logs (level, action, message) VALUES (%s, %s, %s)",
            (level, action, message),
        )
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Gagal menulis log: {e}")


# --- AUTO-SYNC PER FEED HELPERS ---
# Semantik feed_urls.sync_interval (MENIT): NULL = ikut default global (settings.sync_interval, jam),
# 0 = manual only, N > 0 = job sendiri tiap N menit.
def _parse_interval(raw):
    """'' -> None (ikut default global), '0' -> 0 (manual only), angka lain -> MENIT."""
    raw = (raw or "").strip()
    if raw == "" or not raw.isdigit():
        return None
    v = int(raw)
    return v if 0 <= v <= 10080 else None  # maks 7 hari (10080 menit)


def _record_feed_result(name, status, added, deleted):
    """Simpan hasil sync terakhir untuk satu feed + tulis log sistem."""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE feed_urls
               SET last_sync_at = NOW(), last_status = %s,
                   last_added = %s, last_deleted = %s
             WHERE name = %s
        """,
            (status.upper(), added, deleted, name),
        )
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Gagal mencatat status feed {name}: {e}")
    lvl = "SUCCESS" if status == "ok" else ("WARNING" if status in ("locked", "empty") else "ERROR")
    write_log(lvl, f"Sync Feed: {name}", f"status={status} +{added} -{deleted}")


def _sync_feed_by_name(name):
    added, deleted, status = crawler.run_crawler(name)
    _record_feed_result(name, status, added, deleted)
    return added, deleted, status


def _record_batch_feed_results(names, status):
    """Update last_sync_at + last_status untuk batch feed (tanpa detail added/deleted)."""
    if not names:
        return
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "UPDATE feed_urls SET last_sync_at = NOW(), last_status = %s WHERE name = ANY(%s)",
            (status.upper(), list(names)),
        )
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Gagal mencatat status batch feed: {e}")


def _sync_feed_by_id(feed_id):
    """Entry point job APScheduler: id stabil walau nama feed berubah."""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT name, enabled, sync_interval FROM feed_urls WHERE id = %s", (feed_id,))
        row = cur.fetchone()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[scheduler] gagal baca feed id {feed_id}: {e}")
        return
    if not row or not row["enabled"]:
        return
    if not row["sync_interval"]:  # NULL atau 0 -> bukan urusan job ini
        return
    _sync_feed_by_name(row["name"])


def _default_feed_names():
    """Feed yang ikut jadwal global: sync_interval IS NULL dan enabled."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT name FROM feed_urls WHERE enabled AND sync_interval IS NULL ORDER BY name")
    names = [r["name"] for r in cur.fetchall()]
    cur.close()
    conn.close()
    return names


def _apply_feed_job(feed_id, name, interval, enabled, start_delay=0):
    """Sinkronkan job APScheduler dengan kolom sync_interval feed ini (menit)."""
    job_id = f"feed_sync_{feed_id}"
    try:
        scheduler.remove_job(job_id)
    except Exception:
        pass
    if not enabled or not interval:  # NULL / 0 -> tidak ada job
        return
    kw = {}
    if start_delay:
        kw["next_run_time"] = datetime.now() + timedelta(seconds=start_delay)
    scheduler.add_job(
        func=_sync_feed_by_id,
        args=[feed_id],
        trigger="interval",
        minutes=max(1, int(interval)),
        id=job_id,
        coalesce=True,
        max_instances=1,
        misfire_grace_time=3600,
        **kw,
    )


def register_feed_jobs():
    """Daftarkan job per-feed — dipanggil setelah ensure_schema, sebelum scheduler.start()."""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id, name, sync_interval, enabled FROM feed_urls WHERE sync_interval > 0")
        rows = cur.fetchall()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[scheduler] gagal memuat jadwal feed: {e}")
        return
    for i, r in enumerate(rows):
        _apply_feed_job(r["id"], r["name"], r["sync_interval"], r["enabled"], start_delay=i * 15)
        print(f"[scheduler] feed '{r['name']}' -> tiap {r['sync_interval']} menit")


def ensure_feed_jobs():
    """Pastikan setiap feed ber-interval punya job. Self-heal bila job hilang
    (mis. setelah exception scheduler atau perubahan manual di DB)."""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id, name, sync_interval, enabled FROM feed_urls WHERE sync_interval > 0")
        rows = cur.fetchall()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[scheduler] watchdog gagal baca feed: {e}")
        return
    ada = {job.id for job in scheduler.get_jobs()} if scheduler.running else set()
    for row in rows:
        job_id = f"feed_sync_{row['id']}"
        kalau_aktif = bool(row["enabled"]) and int(row["sync_interval"]) > 0
        if kalau_aktif and job_id not in ada:
            _apply_feed_job(row["id"], row["name"], row["sync_interval"], True, start_delay=20)
            print(f"[scheduler] watchdog: job {job_id} ({row['name']}) dipulihkan")
        elif not kalau_aktif and job_id in ada:
            try:
                scheduler.remove_job(job_id)
            except Exception:
                pass


def _asn_prefixes(asn):
    """Ambil daftar prefix yang diumumkan sebuah ASN dari RIPEstat (gratis, no auth)."""
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
    r = requests.get(url, timeout=20)
    r.raise_for_status()
    data = r.json()
    return [p["prefix"] for p in data.get("data", {}).get("prefixes", []) if p.get("prefix")]


def _remove_feed_blocks(cur, name):
    """Cabut block milik feed: relasi sumber + prefix yang tidak lagi punya sumber lain.

    Keanggotaan feed ditentukan blackhole_sources, BUKAN label reason: reason hanya
    label feed PERTAMA yang meng-INSERT (ON CONFLICT DO NOTHING), jadi bisa menunjuk
    feed lain dan membuat prefix tertinggal saat bypass. Return baris blackholes dibuang.
    """
    label = f"Feed: {name}"
    # 1) Prefix yang sumbernya hanya feed ini -> baris blackholes harus hilang.
    cur.execute(
        """
        DELETE FROM blackholes b
         USING (SELECT DISTINCT prefix FROM blackhole_sources WHERE feed_name = %s) t
         WHERE b.prefix = t.prefix
           AND (b.reason IS NULL OR b.reason LIKE 'Feed: %%')
           AND NOT EXISTS (
                 SELECT 1 FROM blackhole_sources s
                  WHERE s.prefix = b.prefix AND s.feed_name <> %s)
        """,
        (name, name),
    )
    removed = cur.rowcount
    # 2) Lepas relasi sumber feed ini.
    cur.execute("DELETE FROM blackhole_sources WHERE feed_name = %s", (name,))
    # 3) Label basi: baris yang masih diblok feed LAIN tapi berlabel feed ini.
    cur.execute(
        """
        UPDATE blackholes b
           SET reason = 'Feed: ' || sub.feed_name
          FROM (SELECT s.prefix, min(s.feed_name) AS feed_name
                  FROM blackhole_sources s
                 WHERE s.prefix IN (SELECT prefix FROM blackholes WHERE reason = %s)
                 GROUP BY s.prefix) sub
         WHERE b.prefix = sub.prefix
           AND b.reason = %s
           AND b.reason IS DISTINCT FROM 'Feed: ' || sub.feed_name
        """,
        (label, label),
    )
    return removed


# ==========================================
# WORKER: snapshot statistik + auto-sync global
# ==========================================
import time  # noqa: E402

# Snapshot statistik (grafik Mitigation trends): per 15 menit, retensi 120 hari.
STATS_INTERVAL = max(60, int(os.environ.get("RTBH_STATS_SNAPSHOT_INTERVAL", "900")))
STATS_RETENTION_DAYS = max(1, int(os.environ.get("RTBH_STATS_RETENTION_DAYS", "120")))
# Log aktivitas (menu Logs) berretensi 24 jam — seragam dengan Activity log dashboard.
LOG_RETENTION_HOURS = max(1, int(os.environ.get("RTBH_LOG_RETENTION_HOURS", "24")))

os.environ["TZ"] = "Asia/Jakarta"
try:
    time.tzset()
except Exception:
    pass


def prune_stats_history(days=None):
    """Buang snapshot lebih tua dari retensi supaya tabel tidak tumbuh tanpa batas."""
    days = STATS_RETENTION_DAYS if days is None else max(1, int(days))
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "DELETE FROM stats_history WHERE captured_at < now() - (%s || ' days')::interval",
            (str(days),),
        )
        removed = cur.rowcount
        conn.commit()
        cur.close()
        conn.close()
        if removed:
            print(f"[stats] {removed} snapshot lama dihapus (retensi {days} hari)")
        return removed
    except Exception as e:
        print(f"[stats] gagal pruning: {e}")
        return 0


def prune_system_logs(hours=None):
    """Buang system_logs lebih tua dari retensi (default 24 jam)."""
    hours = LOG_RETENTION_HOURS if hours is None else max(1, int(hours))
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "DELETE FROM system_logs WHERE timestamp < now() - (%s || ' hours')::interval",
            (str(hours),),
        )
        removed = cur.rowcount
        conn.commit()
        cur.close()
        conn.close()
        if removed:
            print(f"[logs] {removed} baris log lebih tua dari {hours} jam dihapus")
        return removed
    except Exception as e:
        print(f"[logs] gagal pruning system_logs: {e}")
        return 0


def record_stats_snapshot():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM blackholes")
        total = cur.fetchone()[0]
        cur.execute("INSERT INTO stats_history (total) VALUES (%s)", (total,))
        cur.execute("DELETE FROM stats_history WHERE captured_at < NOW() - interval '30 days'")
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Gagal snapshot statistik: {e}")


def scheduled_auto_sync():
    """Jadwal DEFAULT global: HANYA feed dengan sync_interval IS NULL."""
    with app.app_context():
        ts = datetime.now().strftime("%d %b %Y %H:%M:%S")
        try:
            names = _default_feed_names()
            if not names:
                print(f"[{ts}] AUTO-SYNC: tidak ada feed dengan jadwal default — dilewati.")
                return
            print(f"[{ts}] AUTO-SYNC ({len(names)} feed default) MEMULAI PENARIKAN FEED...")
            added, deleted, status = crawler.run_crawler(names)
            _record_batch_feed_results(names, status)
            msg = f"Auto-Sync default {len(names)} feed ({status}). +{added} Baru, -{deleted} Dihapus."
            write_log("SUCCESS" if status == "ok" else "WARNING", "Auto Sync", msg)
            if status == "ok":
                record_stats_snapshot()
            print(f"[{ts}] {msg}")
        except Exception as e:
            err_msg = f"Auto-Sync Gagal dijalankan: {e}"
            write_log("ERROR", "Auto Sync", err_msg)
            print(f"[{ts}] {err_msg}")


try:
    interval_jam = int(get_conf().get("sync_interval", 1))
except Exception:
    interval_jam = 1

from apscheduler.schedulers.background import BackgroundScheduler  # noqa: E402
import atexit  # noqa: E402

# misfire_grace_time HARUS di level job: BackgroundScheduler(misfire_grace_time=...) tidak dipakai
# APScheduler (job_defaults default 1s) sehingga run saat startup akan di-SKIP.
scheduler = BackgroundScheduler(misfire_grace_time=3600)
scheduler.add_job(
    func=scheduled_auto_sync,
    trigger="interval",
    hours=interval_jam,
    next_run_time=datetime.now(),
    id="auto_sync_job",
    misfire_grace_time=3600,
    coalesce=True,
    max_instances=1,
)
atexit.register(lambda: scheduler.running and scheduler.shutdown())

# Inisialisasi schema + warm-up psutil (jalan juga saat di-import oleh gunicorn)
ensure_schema()
psutil.cpu_percent(interval=None)  # warm-up: panggilan pertama interval=None selalu 0
try:
    record_stats_snapshot()
except Exception:
    pass

# Mulai scheduler SETELAH schema siap — hindari deadlock startup (ensure_schema vs auto-sync).
# Job per-feed didaftarkan SEBELUM start() supaya tidak race dengan job global.
if not DISABLE_SCHEDULER:
    register_feed_jobs()
    # Ingest rute peer BGP yang policy-nya `filter-in = all` ke DB (seperti feed).
    # Aktif secara default; matikan dengan RTBH_PEER_INGEST_ENABLE=0.
    if os.environ.get("RTBH_PEER_INGEST_ENABLE", "1") == "1":
        import peer_ingest

        scheduler.add_job(
            func=lambda: peer_ingest.sync(apply=True),
            trigger="interval",
            seconds=max(30, int(os.environ.get("RTBH_PEER_INGEST_INTERVAL", "60"))),
            next_run_time=datetime.now() + timedelta(seconds=30),
            id="peer_ingest_job",
            coalesce=True,
            max_instances=1,
            misfire_grace_time=300,
        )
        print("[scheduler] job ingest peer accept-all aktif")

    def _stats_job():
        record_stats_snapshot()
        prune_stats_history()
        prune_system_logs()

    scheduler.add_job(
        func=_stats_job,
        trigger="interval",
        seconds=STATS_INTERVAL,
        next_run_time=datetime.now() + timedelta(seconds=45),
        id="stats_snapshot_job",
        coalesce=True,
        max_instances=1,
        misfire_grace_time=600,
    )
    print(f"[scheduler] snapshot statistik tiap {STATS_INTERVAL} detik (retensi {STATS_RETENTION_DAYS} hari); "
          f"log aktivitas retensi {LOG_RETENTION_HOURS} jam")

    scheduler.add_job(
        func=ensure_feed_jobs,
        trigger="interval",
        minutes=1,
        id="feed_watchdog_job",
        coalesce=True,
        max_instances=1,
        misfire_grace_time=300,
    )
    print("[scheduler] watchdog jadwal feed tiap 1 menit")
    scheduler.start()
else:
    print("[scheduler] dinonaktifkan (RTBH_DISABLE_SCHEDULER=1)")

# API v1 (satu-satunya jalur tulis; dashboard ZetDNS memanggil ini).
from api_v1 import bp as api_v1_bp  # noqa: E402

app.register_blueprint(api_v1_bp)
