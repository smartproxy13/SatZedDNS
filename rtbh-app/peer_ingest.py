"""Serap rute BGP dari peer ber-policy `filter-in = all` ke tabel `blackholes`.

Aturan: **setiap** peer yang di-set menerima semua prefix diperlakukan seperti URL
feed — prefix yang diumumkan peer masuk DB lebih dulu (sumber = nama peer), lalu
`sync_bird()` menuliskannya sebagai rute statis `blackhole`; rute statis itulah
yang diekspor ke peer lain. Tidak ada peer yang di-hardcode.

Dua mode (env `RTBH_PEER_INGEST_MERGE`):
  * `1` (default) — SEMUA peer accept-all digabung jadi satu sumber bernama
    `RTBH_PEER_INGEST_SOURCE` (default `RTBH_PDN`). Prefix = gabungan peer yang
    sedang `up`; kalau salah satu peer down lama, update dari peer lain tetap
    dipakai dan prefix yang hanya berasal dari peer yang down ikut ditarik.
  * `0` — mode lama: satu sumber per nama peer (`RTBH_PDN-1`, `RTBH_PDN-2`, …).

Konsekuensi yang disengaja:
  * peer dengan filter-in berupa daftar prefix / kosong TIDAK diserap,
  * tidak ada satu pun peer `up` / tidak ada prefix -> DB tidak diubah
    (tidak pernah menghapus blokir massal karena semua sesi sedang flap),
  * batch melebihi `RTBH_PEER_INGEST_MAX` dibatalkan (DB tidak diubah),
  * sumber milik peer yang policy-nya dicabut / peer dihapus ikut dibersihkan,
    kecuali namanya juga dipakai sebagai feed URL.

Jalankan manual:
    python -m peer_ingest --dry-run
    python -m peer_ingest
"""
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime

# CLI (`python -m peer_ingest`) tidak boleh menyalakan APScheduler milik app.py.
# Aman dipaksa: saat app.py yang meng-import modul ini scheduler sudah berjalan.
os.environ["RTBH_DISABLE_SCHEDULER"] = "1"

import crawler  # noqa: E402
import iputil  # noqa: E402
from app import get_db, write_log  # noqa: E402


def _birdc_path():
    for candidate in (os.environ.get("RTBH_BIRDC"), "/usr/sbin/birdc", "/usr/bin/birdc"):
        if candidate and os.path.exists(candidate):
            return candidate
    return shutil.which("birdc") or "/usr/sbin/birdc"


BIRDC = _birdc_path()
SOCKET = os.environ.get("RTBH_BIRD_SOCKET", "/run/bird/bird.ctl")
MAX_PREFIX = int(os.environ.get("RTBH_PEER_INGEST_MAX", "300000"))
# Gabungkan semua peer accept-all jadi satu sumber di DB (default aktif).
MERGE = os.environ.get("RTBH_PEER_INGEST_MERGE", "1") == "1"
# Tolak prefix agregat (lebih pendek dari /32 IPv4 atau /128 IPv6) dari peer:
# memblokir satu /24 berarti ikut memblokir seluruh alamat di dalamnya.
REJECT_AGGREGATE = os.environ.get("RTBH_PEER_INGEST_REJECT_AGGREGATE", "1") == "1"
MERGE_SOURCE = os.environ.get("RTBH_PEER_INGEST_SOURCE", "RTBH_PDN")


def _env_int(name, default, lo, hi):
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default
    return value if lo <= value <= hi else default


# Pengaman penurunan jumlah prefix (analog MAX_SHRINK_PERCENT di updater DNS):
# tolak apply bila himpunan baru < (100 - X)% dari isi sumber saat ini, supaya
# pembacaan birdc yang gagal/parsial atau peer yang tiba-tiba hanya mengumumkan
# sebagian kecil tidak langsung menarik blokir massal. 0 = nonaktif.
MAX_SHRINK_PERCENT = _env_int("RTBH_PEER_INGEST_MAX_SHRINK_PERCENT", 20, 0, 99)
# Guard hanya berlaku bila isi lama >= nilai ini (bootstrap awal tetap jalan).
SHRINK_MIN_BASE = _env_int("RTBH_PEER_INGEST_SHRINK_MIN_BASE", 1000, 0, 10**9)

_ROUTE_RE = re.compile(r"^([0-9a-fA-F:.]+/\d+)\s")

# Status run terakhir (dipakai /api/v1/health)
LAST_RUN: dict = {"at": None, "status": None, "targets": [], "added": 0, "deleted": 0,
                  "skipped": [], "error": None}

# Peringatan guard yang sudah ditulis, supaya WARNING tidak diulang tiap 60 detik
# selama kondisi yang sama berlangsung.
_LAST_GUARD: dict = {}


def protocol_name(peer_name):
    """Sama dengan clean_name di core.build_peer_config (huruf/angka saja)."""
    return "".join(ch for ch in (peer_name or "") if ch.isalnum()) or "peer"


# Prefix agregat terakhir yang dilaporkan per sumber, supaya peringatan tidak
# ditulis ulang setiap putaran (60 detik).
_LAST_AGGREGATES: dict = {}


def split_host_prefixes(prefixes):
    """Pisahkan host route (/32, /128) dari agregat. Return (host, agregat)."""
    host, aggregates = set(), set()
    for item in prefixes:
        net = iputil.parse_net(item)
        if net is None:
            continue
        text = str(net)
        if net.prefixlen == net.max_prefixlen:
            host.add(text)
        else:
            aggregates.add(text)
    return host, aggregates


def _warn_once(key, message):
    """Tulis WARNING (system_logs + stdout) hanya saat pesan berubah."""
    if _LAST_GUARD.get(key) == message:
        return
    _LAST_GUARD[key] = message
    write_log("WARNING", "Ingest Peer", message)
    print(f"[ingest] {message}")


def _clear_warn(key):
    _LAST_GUARD.pop(key, None)


def shrink_exceeded(previous, new, max_percent=None, min_base=None):
    """True bila `new` turun melebihi ambang dari `previous` (persen)."""
    pct = MAX_SHRINK_PERCENT if max_percent is None else max_percent
    base = SHRINK_MIN_BASE if min_base is None else min_base
    if pct <= 0 or base <= 0 or previous < base or previous <= 0:
        return False
    minimum = previous * (100 - pct) // 100
    return new < minimum


def _source_count(cur, source):
    cur.execute("SELECT count(*) FROM blackhole_sources WHERE feed_name = %s", (source,))
    row = cur.fetchone()
    return int(row[0]) if row else 0


def report_aggregates(source, aggregates, total):
    """Catat prefix agregat yang ditolak (hanya bila berubah). Return jumlahnya."""
    if not aggregates:
        _LAST_AGGREGATES.pop(source, None)
        return 0
    if _LAST_AGGREGATES.get(source) == aggregates:
        return len(aggregates)
    _LAST_AGGREGATES[source] = set(aggregates)
    contoh = ", ".join(sorted(aggregates)[:5])
    pesan = (f"{source}: {len(aggregates)} dari {total} prefix adalah agregat "
             f"(bukan /32 atau /128) — ditolak, contoh: {contoh}")
    write_log("WARNING", "Ingest Peer", pesan)
    print(f"[ingest] {pesan}")
    return len(aggregates)


def discover_targets(cur):
    """Peer dengan filter_in 'all' -> daftar {proto, source, neighbor}."""
    cur.execute("SELECT name, neighbor_ip, filter_in, COALESCE(enabled, TRUE) AS enabled"
                " FROM bgp_peers ORDER BY name")
    targets = []
    for row in cur.fetchall():
        if not row["enabled"]:
            continue  # peer dinonaktifkan: tidak diserap, sumbernya ikut sweep
        if (row["filter_in"] or "").strip().lower() != "all":
            continue
        targets.append({
            "proto": protocol_name(row["name"]),
            "source": row["name"] or protocol_name(row["name"]),
            "neighbor": row["neighbor_ip"],
        })
    return targets


def _protocol_state(proto):
    """State protokol BIRD ('up'/'start'/…) atau None kalau protokol tidak ada."""
    try:
        out = subprocess.check_output(
            [BIRDC, "-s", SOCKET, "show", "protocols", proto],
            stderr=subprocess.STDOUT, timeout=15).decode()
    except subprocess.SubprocessError:
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0] == proto:
            return parts[3]
    return None


def read_prefixes(proto):
    """Semua prefix yang diumumkan satu protokol peer (tanpa filter community).

    Return set prefix, atau None bila birdc gagal/timeout. Error dibedakan dari
    himpunan kosong supaya kegagalan baca sementara tidak dianggap "peer tidak
    mengumumkan apa pun" lalu menghapus prefix milik peer itu dari union.
    """
    try:
        out = subprocess.check_output(
            [BIRDC, "-s", SOCKET, "show", "route", "protocol", proto],
            stderr=subprocess.STDOUT, timeout=60).decode()
    except subprocess.SubprocessError as exc:
        print(f"[ingest] gagal baca {proto}: {exc}")
        return None
    prefixes = set()
    for line in out.splitlines():
        match = _ROUTE_RE.match(line)
        if match:
            prefixes.add(match.group(1))
    return prefixes


def _cleanup_stale(cur, active):
    """Hapus sumber ingest yang peer-nya sudah tidak ber-policy accept-all.

    `active` = himpunan nama sumber yang masih dipakai. Nama yang juga dipakai
    feed URL tidak disentuh.
    """
    cur.execute("SELECT name FROM feed_urls")
    feeds = {row["name"] for row in cur.fetchall()}
    cur.execute("SELECT DISTINCT feed_name FROM blackhole_sources")
    sources = {row["feed_name"] for row in cur.fetchall()}
    stale = [name for name in sources if name not in active and name not in feeds]
    removed = 0
    for name in stale:
        cur.execute("DELETE FROM blackhole_sources WHERE feed_name = %s", (name,))
        removed += cur.rowcount
        print(f"[ingest] sumber '{name}' tidak lagi punya peer accept-all — dibersihkan")
        write_log("WARNING", "Ingest Peer", f"sumber '{name}' dibersihkan (peer tidak lagi accept-all)")
    if stale:
        # Buang baris blackholes yatim supaya sync_bird() benar-benar menghapus rutenya
        # (aturan keamanan reconcile: baris manual reason bukan 'Feed: ...' tidak disentuh).
        _, orphan = crawler.reconcile_feed_blocks(cur)
        removed += orphan
        print(f"[ingest] {orphan} baris blackholes yatim ikut dihapus")
    return removed


def _relabel(cur, source):
    """Samakan label `blackholes.reason` dengan aturan min(feed_name) untuk prefix
    milik sumber gabungan (mis. 'Feed: RTBH_PDN-1' -> 'Feed: RTBH_PDN')."""
    cur.execute(
        """
        UPDATE blackholes b
           SET reason = 'Feed: ' || sub.feed_name
          FROM (SELECT prefix, min(feed_name) AS feed_name
                  FROM blackhole_sources
                 WHERE prefix IN (SELECT prefix FROM blackhole_sources WHERE feed_name = %s)
                 GROUP BY prefix) sub
         WHERE b.prefix = sub.prefix
           AND b.reason LIKE 'Feed: %%'
           AND b.reason IS DISTINCT FROM 'Feed: ' || sub.feed_name
        """,
        (source,),
    )
    return cur.rowcount


def sync(apply=True):
    """Tarik prefix semua peer accept-all ke DB. Return dict ringkas."""
    started = datetime.now()
    conn = get_db()
    cur = conn.cursor()
    result = {"at": started.isoformat(timespec="seconds"), "status": None, "targets": [],
              "added": 0, "deleted": 0, "skipped": [], "error": None,
              "reject_aggregate": REJECT_AGGREGATE, "aggregates": 0,
              "read_errors": [], "shrink_rejected": [], "union_size": None}

    try:
        targets = discover_targets(cur)
        result["targets"] = [f"{t['source']}({t['proto']})" for t in targets]

        if not targets:
            result["status"] = "no_target"
            cleaned = _cleanup_stale(cur, set()) if apply else 0
            conn.commit()
            if cleaned:
                import core

                core.sync_bird()
            print("[ingest] tidak ada peer dengan filter-in=all")
            return result

        changed = 0
        # Kumpulkan prefix per peer yang benar-benar `up`.
        collected = {}
        for target in targets:
            proto, source = target["proto"], target["source"]
            state = _protocol_state(proto)
            if state is None:
                result["skipped"].append(f"{source}: protokol tidak ada")
                continue
            if state.lower() != "up":
                result["skipped"].append(f"{source}: state {state}")
                continue
            prefixes = read_prefixes(proto)
            if prefixes is None:
                result["skipped"].append(f"{source}: gagal baca rute")
                result["read_errors"].append(source)
                continue
            if not prefixes:
                result["skipped"].append(f"{source}: tidak ada prefix")
                continue
            if len(prefixes) > MAX_PREFIX:
                result["skipped"].append(f"{source}: {len(prefixes)} > batas {MAX_PREFIX}")
                write_log("ERROR", "Ingest Peer",
                          f"{source}: {len(prefixes)} prefix melebihi batas {MAX_PREFIX} — dilewati")
                continue
            if REJECT_AGGREGATE:
                host, aggregates = split_host_prefixes(prefixes)
                rejected = report_aggregates(source, aggregates, len(prefixes))
                result["aggregates"] = result.get("aggregates", 0) + rejected
                if not host:
                    result["skipped"].append(f"{source}: semua prefix agregat — dilewati")
                    continue
                prefixes = host
            collected[source] = prefixes

        result["mode"] = "merged" if MERGE else "per_peer"
        result["source"] = MERGE_SOURCE if MERGE else None
        if MERGE:
            # Satu sumber gabungan: prefix = gabungan semua peer yang up. Peer yang
            # down otomatis tidak menyumbang -> update dari peer lain tetap masuk
            # dan prefix yang hanya dimiliki peer down ditarik (tidak basi).
            result["up"] = sorted(collected)
            result["down"] = [t2["source"] for t2 in targets if t2["source"] not in collected]
            sets = [collected[name] for name in sorted(collected)]
            union = set().union(*sets) if sets else set()
            if len(union) > MAX_PREFIX:
                write_log("ERROR", "Ingest Peer",
                          f"gabungan {len(union)} prefix melebihi batas {MAX_PREFIX} — dilewati")
                result["skipped"].append(f"gabungan: {len(union)} > batas {MAX_PREFIX}")
                union = set()
            result["union_size"] = len(union)
            if not union:
                # Jangan pernah menebak: daftar lama dipertahankan supaya flap sesi
                # tidak menarik blokir massal, tetapi status dibuat eksplisit
                # (bukan "ok") + WARNING sekali agar kondisi macet ini terlihat.
                result["status"] = "empty-kept"
                _warn_once("empty-merged",
                           f"gabungan peer kosong (up: {', '.join(result['up']) or '-'} | "
                           f"down: {', '.join(result['down']) or '-'} | "
                           f"gagal baca: {', '.join(result['read_errors']) or '-'}) — "
                           f"daftar lama dipertahankan (perlu dicek manual)")
            elif not apply:
                cur.execute("SELECT prefix FROM blackhole_sources WHERE feed_name = %s", (MERGE_SOURCE,))
                current = {row["prefix"] for row in cur.fetchall()}
                add, minus = len(union - current), len(current - union)
                result["added"] += add
                result["deleted"] += minus
                print(f"[dry-run] {MERGE_SOURCE}: bird={len(union)} db={len(current)} tambah={add} hapus={minus}"
                      f" (up: {', '.join(result['up']) or '-'} | down: {', '.join(result['down']) or '-'})")
            else:
                previous_count = _source_count(cur, MERGE_SOURCE)
                if shrink_exceeded(previous_count, len(union)):
                    result["status"] = "shrink-rejected"
                    result["shrink_rejected"].append(MERGE_SOURCE)
                    _warn_once("shrink",
                               f"gabungan {len(union)} prefix < {100 - MAX_SHRINK_PERCENT}% dari "
                               f"{previous_count} yang terpasang — apply dilewati "
                               f"(RTBH_PEER_INGEST_MAX_SHRINK_PERCENT={MAX_SHRINK_PERCENT}; "
                               f"up: {', '.join(result['up']) or '-'} | "
                               f"down: {', '.join(result['down']) or '-'})")
                else:
                    _clear_warn("empty-merged")
                    _clear_warn("shrink")
                    added, deleted = crawler.apply_prefix_set(cur, MERGE_SOURCE, union)
                    result["added"] += added
                    result["deleted"] += deleted
                    # Label disamakan hanya saat ada perubahan; kalau tidak, UPDATE
                    # 102k baris tiap 60 detik = beban sia-sia yang memblokir API.
                    result["relabeled"] = _relabel(cur, MERGE_SOURCE) if (added or deleted) else 0
                    changed += added + deleted
        else:
            for source in sorted(collected):
                prefixes = collected[source]
                if not apply:
                    cur.execute("SELECT prefix FROM blackhole_sources WHERE feed_name = %s", (source,))
                    current = {row["prefix"] for row in cur.fetchall()}
                    add, minus = len(prefixes - current), len(current - prefixes)
                    result["added"] += add
                    result["deleted"] += minus
                    print(f"[dry-run] {source}: bird={len(prefixes)} db={len(current)} tambah={add} hapus={minus}")
                    continue
                previous_count = _source_count(cur, source)
                if shrink_exceeded(previous_count, len(prefixes)):
                    result["status"] = "shrink-rejected"
                    result["shrink_rejected"].append(source)
                    _warn_once("shrink:" + source,
                               f"sumber {source}: {len(prefixes)} prefix < {100 - MAX_SHRINK_PERCENT}% dari "
                               f"{previous_count} yang terpasang — apply dilewati "
                               f"(RTBH_PEER_INGEST_MAX_SHRINK_PERCENT={MAX_SHRINK_PERCENT})")
                    continue
                _clear_warn("shrink:" + source)
                added, deleted = crawler.apply_prefix_set(cur, source, prefixes)
                result["added"] += added
                result["deleted"] += deleted
                changed += added + deleted

        if apply:
            changed += _cleanup_stale(cur, {MERGE_SOURCE} if MERGE else set(collected))
        conn.commit()

        if not apply:
            result["status"] = "dry_run"
            print(f"[dry-run] total tambah={result['added']} hapus={result['deleted']}")
        else:
            if result["status"] is None:
                result["status"] = "ok"
            if changed:
                import core

                synced = core.sync_bird()
                result["synced"] = synced
                write_log("SUCCESS" if synced else "ERROR", "Ingest Peer",
                          f"peer accept-all: +{result['added']} / -{result['deleted']} prefix "
                          f"(BIRD sync {'ok' if synced else 'GAGAL'})")
            else:
                # Retry sync BIRD yang tertunda: bila `birdc configure` gagal
                # setelah DB berubah, siklus berikutnya tidak melihat perubahan
                # (union == DB) sehingga tanpa ini BIRD bisa tertinggal.
                import core

                if core.bird_sync_pending():
                    synced = core.sync_bird()
                    result["synced"] = synced
                    result["bird_retry"] = True
                    write_log("SUCCESS" if synced else "ERROR", "Ingest Peer",
                              f"retry sync BIRD tertunda: {'ok' if synced else 'GAGAL'}")
            print(f"[ingest] selesai: {result['status']} +{result['added']} / -{result['deleted']} "
                  f"dari {len(targets)} peer (skip {len(result['skipped'])})")
    except Exception as exc:  # noqa: BLE001 - dicatat ke log sistem
        conn.rollback()
        result["status"], result["error"] = "error", str(exc)
        write_log("ERROR", "Ingest Peer", f"gagal menyerap prefix: {exc}")
        print(f"[ingest] gagal: {exc}")
        return result
    finally:
        cur.close()
        conn.close()
        LAST_RUN.update(result)

    return result


if __name__ == "__main__":
    dry = "--dry-run" in sys.argv
    outcome = sync(apply=not dry)
    sys.exit(0 if outcome["status"] in ("ok", "dry_run", "no_target") else 1)
