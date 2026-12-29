"""API v1 RTBH — satu-satunya jalur TULIS untuk dashboard ZetDNS.

Semua perubahan data (blacklist, whitelist, feed, peer, settings) lewat sini supaya
invariant Python tetap satu implementasi: `_remove_feed_blocks`, containment whitelist
(trigger DB + pembersihan eksplisit), dan `core.sync_bird()`.

Auth: header `X-RTBH-Token` == env RTBH_API_TOKEN (timing-safe). /api/v1/health
diizinkan tanpa token HANYA dari loopback (systemd/monitoring lokal).
"""
import hmac
import ipaddress
import os
import re
import threading
import urllib.parse
from datetime import datetime

from flask import Blueprint, jsonify, request

import core
import crawler
import iputil
from app import (
    _apply_feed_job,
    _asn_prefixes,
    _parse_interval,
    _record_feed_result,
    _remove_feed_blocks,
    _sync_feed_by_name,
    get_conf,
    get_db,
    write_log,
)

bp = Blueprint("rtbh_api_v1", __name__, url_prefix="/api/v1")

API_TOKEN = os.environ.get("RTBH_API_TOKEN", "")
VERSION = "1.0.0"

# Status sync manual (dipakai dashboard untuk polling)
_sync_state = {"running": False, "scope": None, "started_at": None, "last": None}
_sync_lock = threading.Lock()


# --- GUARD ---
@bp.before_request
def _require_token():
    if request.path == "/api/v1/health" and request.remote_addr in ("127.0.0.1", "::1"):
        return None
    if not API_TOKEN:
        return jsonify({"error": "server belum dikonfigurasi (RTBH_API_TOKEN kosong)"}), 503
    sent = request.headers.get("X-RTBH-Token", "")
    if not hmac.compare_digest(sent, API_TOKEN):
        return jsonify({"error": "token tidak valid"}), 401
    return None


def _body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else request.form.to_dict(flat=True)


def _as_list(value):
    """Terima list atau string multi-baris/koma."""
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    raw = str(value or "")
    out = []
    for line in raw.replace(",", "\n").splitlines():
        line = line.strip()
        if line:
            out.append(line)
    return out


def _ok(**payload):
    payload.setdefault("ok", True)
    return jsonify(payload)


def _bad(msg, code=400):
    return jsonify({"error": str(msg)}), code


# --- HEALTH ---
@bp.get("/health")
def health():
    out = {"ok": True, "version": VERSION, "time": datetime.now().isoformat(timespec="seconds")}
    # DB
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "SELECT (SELECT count(*) FROM blackholes) bh,"
            " (SELECT count(*) FROM feed_urls) feeds,"
            " (SELECT count(*) FROM bgp_peers) peers,"
            " (SELECT count(*) FROM whitelist) wl"
        )
        row = cur.fetchone()
        cur.close()
        conn.close()
        out["db"] = {"ok": True, "blackholes": row["bh"], "feeds": row["feeds"],
                     "peers": row["peers"], "whitelist": row["wl"]}
    except Exception as e:
        out["ok"] = False
        out["db"] = {"ok": False, "error": str(e)}
    # BIRD
    try:
        protocols = core.get_bird_status()
        routes = core.get_peer_route_counts()
        for name, info in protocols.items():
            if name in routes:
                info.update(routes[name])
        out["bird"] = {"ok": True, "protocols": protocols}
    except Exception as e:
        out["bird"] = {"ok": False, "error": str(e)}
    # Sistem
    try:
        import psutil

        out["sys"] = {
            "cpu_percent": psutil.cpu_percent(interval=None),
            "mem_percent": psutil.virtual_memory().percent,
            "load1": round(os.getloadavg()[0], 2),
        }
    except Exception:
        out["sys"] = {}
    # Scheduler + sync manual
    try:
        from app import scheduler

        out["scheduler"] = {
            "running": bool(scheduler.running),
            "jobs": [j.id for j in scheduler.get_jobs()],
        }
    except Exception:
        out["scheduler"] = {"running": False, "jobs": []}
    out["sync"] = dict(_sync_state)
    # Ingest peer accept-all (filter-in = all) — tiap peer jadi sumber seperti feed
    try:
        import peer_ingest

        out["peer_ingest"] = {
            "enabled": os.environ.get("RTBH_PEER_INGEST_ENABLE", "1") == "1",
            "interval": int(os.environ.get("RTBH_PEER_INGEST_INTERVAL", "60")),
            "max_prefix": peer_ingest.MAX_PREFIX,
            "merge": peer_ingest.MERGE,
            "source": peer_ingest.MERGE_SOURCE if peer_ingest.MERGE else None,
            "last": dict(peer_ingest.LAST_RUN),
        }
    except Exception as e:  # modul opsional
        out["peer_ingest"] = {"enabled": False, "error": str(e)}
    return jsonify(out)


# --- BLACKLIST ---
@bp.post("/blacklist/add")
def blacklist_add():
    data = _body()
    items = _as_list(data.get("prefixes") or data.get("prefix") or data.get("ips"))
    if not items:
        return _bad("prefixes kosong")
    reason = (data.get("reason") or "Manual").strip()[:255]

    # Blokir manual DIKUNCI host-only: /32 (IPv4) dan /128 (IPv6). Parameter
    # `min_prefixlen` sengaja diabaikan supaya aturan ini tidak bisa dilemahkan
    # lewat API. Whitelist tetap bebas (boleh /24 dan seterusnya).
    valid, invalid = [], []
    for item in items:
        net = iputil.parse_net(item)
        if net is None or not iputil.passes_prefix_filter(net, None):
            invalid.append(item)
            continue
        valid.append(str(net))
    if not valid:
        return _bad(
            "tidak ada prefix valid — blokir manual hanya menerima host (/32 IPv4, /128 IPv6)"
            + (f"; {len(invalid)} entri ditolak" if invalid else "")
        )

    conn = get_db()
    cur = conn.cursor()
    try:
        inserted = 0
        for i in range(0, len(valid), 5000):
            chunk = valid[i:i + 5000]
            cur.execute(
                "INSERT INTO blackholes (prefix, reason) SELECT unnest(%s::text[]), %s"
                " ON CONFLICT (prefix) DO NOTHING",
                (chunk, reason),
            )
            inserted += cur.rowcount
        conn.commit()
    finally:
        cur.close()
        conn.close()

    synced = core.sync_bird() if inserted else True
    write_log("SUCCESS" if synced else "WARNING", "Tambah Blacklist",
              f"{inserted} prefix baru (dari {len(valid)} valid, {len(invalid)} ditolak){'' if synced else ' — sync BIRD GAGAL'}")
    return _ok(inserted=inserted, valid=len(valid), invalid=len(invalid),
               invalid_items=invalid[:50], synced=synced)


@bp.post("/blacklist/delete")
def blacklist_delete():
    data = _body()
    items = _as_list(data.get("prefixes") or data.get("prefix"))
    if not items:
        return _bad("prefixes kosong")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM blackholes WHERE prefix = ANY(%s)", (items,))
        deleted = cur.rowcount
        cur.execute("DELETE FROM blackhole_sources WHERE prefix = ANY(%s)", (items,))
        conn.commit()
    finally:
        cur.close()
        conn.close()
    synced = core.sync_bird() if deleted else True
    write_log("WARNING", "Hapus Blacklist", f"{deleted} prefix dihapus manual")
    return _ok(deleted=deleted, synced=synced)


@bp.post("/blacklist/clear")
def blacklist_clear():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT count(*) FROM blackholes")
        before = cur.fetchone()[0]
        cur.execute("DELETE FROM blackhole_sources")
        cur.execute("DELETE FROM blackholes")
        conn.commit()
    finally:
        cur.close()
        conn.close()
    synced = core.sync_bird()
    write_log("WARNING", "Kosongkan Blacklist",
              f"{before} prefix dihapus; feed akan mengisi ulang pada sync berikutnya")
    return _ok(deleted=before, synced=synced)


def _purge_whitelisted(cur, nets):
    """Cabut blackhole yang tercakup `nets` + bersihkan relasi sumber yatim.

    Dijalankan per-net supaya memakai index GiST `idx_blackholes_prefix_gist`.
    Versi join containment penuh (164k baris x N net) butuh 15-25 detik, menahan
    transaksi dan menghabiskan thread gunicorn (penyebab menu RTBH macet "Memuat").
    """
    removed = 0
    for net in nets:
        cur.execute("DELETE FROM blackholes WHERE prefix::cidr <<= %s::cidr", (str(net),))
        removed += cur.rowcount
    cur.execute(
        "DELETE FROM blackhole_sources s WHERE NOT EXISTS"
        " (SELECT 1 FROM blackholes b WHERE b.prefix = s.prefix)"
    )
    return removed


# --- WHITELIST ---
@bp.post("/whitelist/add")
def whitelist_add():
    data = _body()
    items = _as_list(data.get("prefixes") or data.get("prefix"))
    if not items:
        return _bad("prefixes kosong")
    reason = (data.get("reason") or "Manual").strip()[:255]
    nets = [str(n) for n in (iputil.parse_net(i) for i in items) if n is not None]
    if not nets:
        return _bad("tidak ada prefix valid")

    conn = get_db()
    cur = conn.cursor()
    try:
        added = 0
        for idx, net in enumerate(nets, 1):
            cur.execute(
                "INSERT INTO whitelist (prefix, reason) VALUES (%s, %s) ON CONFLICT (prefix) DO NOTHING",
                (net, reason),
            )
            added += cur.rowcount
        # Containment: cabut blok yang berada di dalam whitelist baru (termasuk feed-sourced).
        removed = _purge_whitelisted(cur, nets)
        conn.commit()
    finally:
        cur.close()
        conn.close()

    synced = core.sync_bird() if removed else True
    write_log("SUCCESS", "Tambah Whitelist", f"{added} entri baru, {removed} blok dicabut")
    return _ok(added=added, removed_blackholes=removed, synced=synced)


@bp.post("/whitelist/delete")
def whitelist_delete():
    data = _body()
    prefix = iputil.normalize(data.get("prefix") or "")
    if prefix is None:
        return _bad("prefix tidak valid")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM whitelist WHERE prefix = %s", (prefix,))
        deleted = cur.rowcount
    finally:
        conn.commit()
        cur.close()
        conn.close()
    write_log("WARNING", "Hapus Whitelist", f"{prefix} dicabut dari whitelist")
    return _ok(deleted=deleted)


@bp.post("/whitelist/asn/add")
def whitelist_asn_add():
    data = _body()
    try:
        asn = core.parse_local_as(data.get("asn"))
    except ValueError as e:
        return _bad(e)
    note = (data.get("note") or f"AS{asn}").strip()[:255]
    aggregate = str(data.get("aggregate", "1")).lower() not in ("0", "false", "no", "")

    try:
        prefixes = _asn_prefixes(asn)
    except Exception as e:
        return _bad(f"gagal ambil prefix AS{asn}: {e}", 502)
    if not prefixes:
        return _bad(f"AS{asn} tidak mengumumkan prefix", 404)
    if aggregate:
        prefixes = iputil.aggregate_prefixes(prefixes)

    conn = get_db()
    cur = conn.cursor()
    try:
        # Klik ganda / request paralel untuk ASN yang sama: yang kedua langsung
        # ditolak (409) daripada menunggu row lock sampai menahan thread gunicorn.
        cur.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s)) AS got", (f"asn:{asn}",))
        if not cur.fetchone()["got"]:
            return _bad(f"AS{asn} sedang diproses permintaan lain — tunggu sebentar", 409)
        cur.execute(
            "INSERT INTO whitelist_asn (asn, note) VALUES (%s, %s)"
            " ON CONFLICT (asn) DO UPDATE SET note = EXCLUDED.note",
            (asn, note),
        )
        added = 0
        for i in range(0, len(prefixes), 5000):
            cur.execute(
                "INSERT INTO whitelist (prefix, reason) SELECT p, %s FROM unnest(%s::text[]) AS p"
                " ON CONFLICT (prefix) DO NOTHING",
                (f"ASN {asn}", prefixes[i:i + 5000]),
            )
            added += cur.rowcount
        removed = _purge_whitelisted(cur, prefixes)
        conn.commit()
    finally:
        cur.close()
        conn.close()

    synced = core.sync_bird() if removed else True
    write_log("SUCCESS", "Whitelist ASN", f"AS{asn}: {added} prefix dilindungi, {removed} blok dicabut")
    return _ok(asn=asn, prefixes=len(prefixes), added=added, removed_blackholes=removed, synced=synced)


@bp.post("/whitelist/asn/delete")
def whitelist_asn_delete():
    data = _body()
    try:
        asn = core.parse_local_as(data.get("asn"))
    except ValueError as e:
        return _bad(e)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM whitelist_asn WHERE asn = %s", (asn,))
        deleted = cur.rowcount
        cur.execute("DELETE FROM whitelist WHERE reason = %s", (f"ASN {asn}",))
        entries = cur.rowcount
        conn.commit()
    finally:
        cur.close()
        conn.close()
    write_log("WARNING", "Hapus Whitelist ASN", f"AS{asn}: {entries} entri whitelist dicabut")
    return _ok(deleted=deleted, entries=entries)


# Label grup ASN di DB boleh berbentuk "ASN 13335" (data lama) atau "AS 13335".
_ASN_LABEL_RE = re.compile(r"^AS(?:N)?[\s:]*(\d+)$", re.IGNORECASE)


def _asn_from_label(label):
    """'ASN 13335' / 'AS 13335' -> 13335; label lain -> None."""
    match = _ASN_LABEL_RE.match((label or "").strip())
    return int(match.group(1)) if match else None


@bp.get("/whitelist/groups")
def whitelist_groups():
    """Kelompok entri whitelist per label (ASN 13335, Manual, Feed: …).

    Dipakai halaman RTBH whitelist untuk menghapus satu grup sekaligus, termasuk
    grup ASN lama yang tidak (lagi) punya baris di tabel `whitelist_asn`.
    """
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT COALESCE(NULLIF(TRIM(reason), ''), '(tanpa label)') AS label,
                   count(*) AS total
              FROM whitelist
             GROUP BY 1
             ORDER BY total DESC, label
            """
        )
        rows = [
            {"label": r["label"], "total": r["total"], "asn": _asn_from_label(r["label"])}
            for r in cur.fetchall()
        ]
    finally:
        cur.close()
        conn.close()
    return jsonify({"items": rows})


@bp.post("/whitelist/group/delete")
def whitelist_group_delete():
    """Hapus seluruh entri whitelist dengan label tertentu (mis. satu grup ASN)."""
    data = _body()
    label = (data.get("label") or data.get("reason") or "").strip()
    if not label:
        return _bad("label wajib")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "DELETE FROM whitelist"
            " WHERE COALESCE(NULLIF(TRIM(reason), ''), '(tanpa label)') = %s",
            (label,),
        )
        entries = cur.rowcount
        asn = _asn_from_label(label)
        if asn is not None:
            cur.execute("DELETE FROM whitelist_asn WHERE asn = %s", (asn,))
        conn.commit()
    finally:
        cur.close()
        conn.close()
    write_log("WARNING", "Hapus Grup Whitelist", f"{label}: {entries} entri dicabut")
    return _ok(label=label, entries=entries, asn=asn)


# --- FEEDS ---
def _validate_feed_url(url):
    """URL feed harus http(s) dan bukan host internal (cegah SSRF)."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL feed wajib http(s)://")
    host = parsed.hostname.strip().lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError(f"host feed tidak diizinkan: {host}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not ip.is_global:
        raise ValueError(f"alamat feed tidak diizinkan: {host}")
    return url


@bp.post("/feeds")
def feed_save():
    data = _body()
    name = (data.get("name") or "").strip()[:100]
    url = (data.get("url") or "").strip()
    version = (data.get("version") or "ipv4").strip()
    feed_id = data.get("id")
    if not name or not url:
        return _bad("name dan url wajib")
    try:
        url = _validate_feed_url(url)
    except ValueError as e:
        return _bad(e)
    if version not in ("ipv4", "ipv6"):
        return _bad("version harus ipv4 atau ipv6")

    # URL feed juga DIKUNCI host-only: hanya /32 (IPv4) dan /128 (IPv6) yang masuk.
    # Parameter `min_prefixlen` dari klien diabaikan (kolom tetap ada untuk data lama,
    # selalu ditulis NULL supaya crawler memakai aturan host-only).
    min_prefixlen = None
    interval = _parse_interval(str(data.get("sync_interval", "")))
    enabled = str(data.get("enabled", "1")).lower() not in ("0", "false", "no", "off", "")

    conn = get_db()
    cur = conn.cursor()
    try:
        if feed_id:
            cur.execute(
                "UPDATE feed_urls SET name=%s, url=%s, version=%s, min_prefixlen=%s,"
                " sync_interval=%s, enabled=%s WHERE id=%s RETURNING id",
                (name, url, version, min_prefixlen, interval, enabled, feed_id),
            )
            row = cur.fetchone()
            if not row:
                return _bad("feed tidak ditemukan", 404)
            fid = row["id"]
        else:
            cur.execute(
                "INSERT INTO feed_urls (name, url, version, min_prefixlen, sync_interval, enabled)"
                " VALUES (%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (name) DO UPDATE SET url=EXCLUDED.url, version=EXCLUDED.version,"
                " min_prefixlen=EXCLUDED.min_prefixlen, sync_interval=EXCLUDED.sync_interval,"
                " enabled=EXCLUDED.enabled RETURNING id",
                (name, url, version, min_prefixlen, interval, enabled),
            )
            fid = cur.fetchone()["id"]
        conn.commit()
    finally:
        cur.close()
        conn.close()

    _apply_feed_job(fid, name, interval, enabled, start_delay=0)
    write_log("SUCCESS", "Simpan Feed", f"{name} ({version}, interval={'global' if interval is None else interval})")
    return _ok(id=fid, sync_interval=interval)


@bp.post("/feeds/toggle")
def feed_toggle():
    data = _body()
    feed_id = data.get("id")
    if not feed_id:
        return _bad("id wajib")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "UPDATE feed_urls SET enabled = NOT enabled WHERE id = %s"
            " RETURNING id, name, enabled, sync_interval",
            (feed_id,),
        )
        row = cur.fetchone()
        if not row:
            return _bad("feed tidak ditemukan", 404)
        removed = 0
        if not row["enabled"]:
            removed = _remove_feed_blocks(cur, row["name"])
            crawler.reconcile_feed_blocks(cur)
        conn.commit()
    finally:
        cur.close()
        conn.close()

    _apply_feed_job(row["id"], row["name"], row["sync_interval"], row["enabled"])
    synced = core.sync_bird() if removed else True
    state = "aktif" if row["enabled"] else "bypass"
    write_log("WARNING" if not row["enabled"] else "SUCCESS", "Toggle Feed",
              f"{row['name']} -> {state}" + (f", {removed} blok dicabut" if removed else ""))
    return _ok(id=row["id"], enabled=bool(row["enabled"]), removed=removed, synced=synced)


@bp.post("/feeds/delete")
def feed_delete():
    data = _body()
    feed_id = data.get("id")
    if not feed_id:
        return _bad("id wajib")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, name FROM feed_urls WHERE id = %s", (feed_id,))
        row = cur.fetchone()
        if not row:
            return _bad("feed tidak ditemukan", 404)
        removed = _remove_feed_blocks(cur, row["name"])
        cur.execute("DELETE FROM feed_urls WHERE id = %s", (feed_id,))
        crawler.reconcile_feed_blocks(cur)
        conn.commit()
    finally:
        cur.close()
        conn.close()

    try:
        from app import scheduler

        scheduler.remove_job(f"feed_sync_{feed_id}")
    except Exception:
        pass
    synced = core.sync_bird() if removed else True
    write_log("WARNING", "Hapus Feed", f"{row['name']} dihapus, {removed} blok dicabut")
    return _ok(deleted=row["name"], removed=removed, synced=synced)


def _run_sync(names, scope):
    with _sync_lock:
        _sync_state.update(running=True, scope=scope, started_at=datetime.now().isoformat(timespec="seconds"))
    try:
        if names and len(names) == 1:
            added, deleted, status = _sync_feed_by_name(names[0])
        else:
            added, deleted, status = crawler.run_crawler(names or None)
            if names:
                for n in names:
                    _record_feed_result(n, status, 0, 0)
    except Exception as e:
        added, deleted, status = 0, 0, f"error: {e}"
    finally:
        with _sync_lock:
            _sync_state.update(
                running=False,
                last={"scope": scope, "added": added, "deleted": deleted,
                      "status": status, "finished_at": datetime.now().isoformat(timespec="seconds")},
            )


@bp.post("/feeds/sync")
def feed_sync():
    data = _body()
    raw = data.get("name")
    names = _as_list(raw) if raw else []
    with _sync_lock:
        if _sync_state["running"]:
            return jsonify({"error": "sync lain sedang berjalan", "sync": dict(_sync_state)}), 409
    scope = ",".join(names) if names else "semua feed"
    threading.Thread(target=_run_sync, args=(names, scope), daemon=True).start()
    return _ok(started=True, scope=scope)


@bp.get("/feeds/sync/status")
def feed_sync_status():
    return jsonify(dict(_sync_state))


# --- PEERS ---
def _peer_payload(data):
    payload = {
        "name": (data.get("name") or "").strip()[:100],
        "neighbor_ip": (data.get("neighbor_ip") or data.get("ip") or "").strip(),
        "remote_as": data.get("remote_as"),
        "filter_in": data.get("filter_in"),
        "filter_out": data.get("filter_out"),
        "communities": data.get("communities"),
        "multihop": data.get("multihop"),
        "source_address": data.get("source_address"),
    }
    net = iputil.parse_net(payload["neighbor_ip"])
    if net is None or net.prefixlen != net.max_prefixlen:
        raise ValueError("neighbor_ip harus alamat host yang valid")
    payload["neighbor_ip"] = str(net.network_address)
    payload["remote_as"] = core.parse_local_as(payload["remote_as"])
    if not payload["name"]:
        payload["name"] = payload["neighbor_ip"]
    core.validate_peer_policy(
        payload["neighbor_ip"], payload["filter_in"], payload["filter_out"],
        payload["communities"], multihop=payload["multihop"],
        source_address=payload["source_address"],
    )
    payload["multihop"] = core.parse_multihop(payload["multihop"])
    payload["source_address"] = core.parse_source_address(payload["source_address"], payload["neighbor_ip"])
    return payload


@bp.post("/peers/add")
def peer_add():
    try:
        p = _peer_payload(_body())
    except ValueError as e:
        return _bad(e)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO bgp_peers (name, neighbor_ip, remote_as, filter_in, filter_out,"
            " communities, multihop, source_address) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)"
            " ON CONFLICT (neighbor_ip) DO UPDATE SET name=EXCLUDED.name,"
            " remote_as=EXCLUDED.remote_as, filter_in=EXCLUDED.filter_in,"
            " filter_out=EXCLUDED.filter_out, communities=EXCLUDED.communities,"
            " multihop=EXCLUDED.multihop, source_address=EXCLUDED.source_address RETURNING id",
            (p["name"], p["neighbor_ip"], p["remote_as"], p["filter_in"], p["filter_out"],
             p["communities"], p["multihop"], p["source_address"]),
        )
        pid = cur.fetchone()["id"]
        conn.commit()
    finally:
        cur.close()
        conn.close()
    synced = core.sync_bird()
    write_log("SUCCESS" if synced else "WARNING", "Simpan Peer",
              f"{p['name']} neighbor {p['neighbor_ip']} AS{p['remote_as']}")
    return _ok(id=pid, synced=synced)


@bp.post("/peers/policy")
def peer_policy():
    """Ubah policy peer secara PARSIAL.

    Hanya field yang benar-benar dikirim yang diubah; field yang tidak ada di body
    dipertahankan. Dulu endpoint ini menulis kelima kolom sekaligus, sehingga satu
    request yang hanya mengirim `filter_in` menghapus `multihop` + `source address`
    dan membuat sesi BGP mati (kejadian 2026-12-16 23:47 pada RTBH_PDN-1).
    """
    data = _body()
    peer_id = data.get("id")
    if not peer_id:
        return _bad("id wajib")
    fields = ("filter_in", "filter_out", "communities", "multihop", "source_address")
    provided = [name for name in fields if name in data]
    if not provided:
        return _bad("tidak ada field policy yang dikirim")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id, name, neighbor_ip, filter_in, filter_out, communities,"
            " multihop, source_address FROM bgp_peers WHERE id = %s",
            (peer_id,),
        )
        row = cur.fetchone()
        if not row:
            return _bad("peer tidak ditemukan", 404)
        merged = {name: row[name] for name in fields}
        merged.update({name: data[name] for name in provided})
        try:
            core.validate_peer_policy(
                row["neighbor_ip"], merged["filter_in"], merged["filter_out"],
                merged["communities"], multihop=merged["multihop"],
                source_address=merged["source_address"],
            )
            mh = core.parse_multihop(merged["multihop"])
            src = core.parse_source_address(merged["source_address"], row["neighbor_ip"])
        except ValueError as e:
            return _bad(e)
        cur.execute(
            "UPDATE bgp_peers SET filter_in=%s, filter_out=%s, communities=%s,"
            " multihop=%s, source_address=%s WHERE id=%s",
            (merged["filter_in"], merged["filter_out"], merged["communities"], mh, src, peer_id),
        )
        conn.commit()
    finally:
        cur.close()
        conn.close()
    synced = core.sync_bird()
    write_log("SUCCESS" if synced else "WARNING", "Policy Peer",
              f"{row['name']}: {', '.join(provided)}")
    return _ok(id=peer_id, changed=provided, synced=synced)


@bp.post("/peers/local-as")
def peer_local_as():
    try:
        local_as = core.parse_local_as(_body().get("local_as"))
    except ValueError as e:
        return _bad(e)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO settings (key, value) VALUES ('bgp_local_as', %s)"
            " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            (str(local_as),),
        )
        conn.commit()
    finally:
        cur.close()
        conn.close()
    synced = core.sync_bird()
    write_log("SUCCESS" if synced else "WARNING", "Local AS", f"local as BIRD -> {local_as}")
    return _ok(local_as=local_as, synced=synced)


@bp.post("/peers/delete")
def peer_delete():
    data = _body()
    peer_id = data.get("id")
    ip = (data.get("neighbor_ip") or data.get("ip") or "").strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        if peer_id:
            cur.execute("DELETE FROM bgp_peers WHERE id=%s RETURNING name, neighbor_ip", (peer_id,))
        elif ip:
            cur.execute("DELETE FROM bgp_peers WHERE neighbor_ip=%s RETURNING name, neighbor_ip", (ip,))
        else:
            return _bad("id atau neighbor_ip wajib")
        row = cur.fetchone()
        if not row:
            return _bad("peer tidak ditemukan", 404)
        conn.commit()
    finally:
        cur.close()
        conn.close()
    synced = core.sync_bird()
    write_log("WARNING", "Hapus Peer", f"{row['name']} ({row['neighbor_ip']}) dihapus")
    return _ok(deleted=row["name"], synced=synced)


@bp.post("/peers/toggle")
def peer_toggle():
    """Aktifkan/nonaktifkan peer. Nonaktif = blok BGP tidak ditulis ke peers.conf.

    Body: {"id": 12} (balik nilai) atau {"id": 12, "enabled": true/false}.
    """
    data = _body()
    peer_id = data.get("id")
    if not peer_id:
        return _bad("id wajib")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name, COALESCE(enabled, TRUE) AS enabled FROM bgp_peers WHERE id=%s", (peer_id,))
        row = cur.fetchone()
        if not row:
            return _bad("peer tidak ditemukan", 404)
        wanted = data.get("enabled")
        enabled = (not row["enabled"]) if wanted is None else bool(wanted)
        cur.execute("UPDATE bgp_peers SET enabled=%s WHERE id=%s", (enabled, peer_id))
        conn.commit()
    finally:
        cur.close()
        conn.close()
    synced = core.sync_bird()
    write_log("INFO" if enabled else "WARNING", "Toggle Peer",
              f"{row['name']} {'diaktifkan' if enabled else 'dinonaktifkan'}"
              f" (sync BIRD {'ok' if synced else 'GAGAL'})")
    return _ok(id=peer_id, name=row["name"], enabled=enabled, synced=synced)


# --- SETTINGS / LOGS / BIRD ---
@bp.post("/settings")
def settings_save():
    data = _body()
    changed = {}
    conn = get_db()
    cur = conn.cursor()
    try:
        raw_interval = str(data.get("sync_interval") or "").strip()
        if raw_interval:
            if not raw_interval.isdigit() or not (1 <= int(raw_interval) <= 168):
                return _bad("sync_interval harus 1..168 jam")
            cur.execute(
                "INSERT INTO settings (key, value) VALUES ('sync_interval', %s)"
                " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                (raw_interval,),
            )
            changed["sync_interval"] = int(raw_interval)
        if str(data.get("bgp_local_as") or "").strip():
            try:
                local_as = core.parse_local_as(data.get("bgp_local_as"))
            except ValueError as e:
                return _bad(e)
            cur.execute(
                "INSERT INTO settings (key, value) VALUES ('bgp_local_as', %s)"
                " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                (str(local_as),),
            )
            changed["bgp_local_as"] = local_as
        conn.commit()
    finally:
        cur.close()
        conn.close()

    if "sync_interval" in changed:
        try:
            from app import scheduler

            scheduler.reschedule_job("auto_sync_job", trigger="interval", hours=changed["sync_interval"])
        except Exception as e:
            write_log("WARNING", "Settings", f"gagal reschedule auto-sync: {e}")
    synced = core.sync_bird() if "bgp_local_as" in changed else True
    write_log("SUCCESS", "Settings", f"diubah: {', '.join(changed) or 'tidak ada'}")
    return _ok(changed=changed, synced=synced)


@bp.post("/logs/clear")
def logs_clear():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT count(*) FROM system_logs")
        before = cur.fetchone()[0]
        cur.execute("DELETE FROM system_logs")
        conn.commit()
    finally:
        cur.close()
        conn.close()
    write_log("WARNING", "Bersihkan Log", f"{before} baris log dihapus")
    return _ok(deleted=before)


@bp.post("/bird/sync")
def bird_sync():
    started = datetime.now()
    ok = core.sync_bird()
    counts = {}
    for version, path in (("ipv4", "/etc/bird/rtbh/prefix4.conf"), ("ipv6", "/etc/bird/rtbh/prefix6.conf")):
        try:
            with open(path) as f:
                counts[version] = sum(1 for line in f if line.strip())
        except OSError as e:
            counts[version] = f"gagal baca: {e}"
    elapsed = round((datetime.now() - started).total_seconds(), 2)
    write_log("SUCCESS" if ok else "ERROR", "Sync BIRD",
              f"configure {'sukses' if ok else 'GAGAL'} dalam {elapsed}s — {counts}")
    return _ok(synced=ok, elapsed=elapsed, counts=counts)


# ==========================================================================
# READ (GET) — dipakai dashboard ZetDNS. Dashboard tidak membuka koneksi DB
# sendiri: semua baca/tulis lewat API ini supaya hanya ada satu sumber logika.
# ==========================================================================
def _paging():
    try:
        page = max(1, int(request.args.get("page", 1)))
    except (TypeError, ValueError):
        page = 1
    try:
        per = int(request.args.get("per", 50))
    except (TypeError, ValueError):
        per = 50
    per = max(1, min(per, 500))
    return page, per, (page - 1) * per


@bp.get("/blacklist")
def blacklist_list():
    page, per, offset = _paging()
    q = (request.args.get("q") or "").strip()
    reason = (request.args.get("reason") or "").strip()
    where, params = [], []
    if q:
        where.append("(prefix ILIKE %s OR reason ILIKE %s)")
        params += [f"%{q}%", f"%{q}%"]
    if reason:
        where.append("reason = %s")
        params.append(reason)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT count(*) FROM blackholes{clause}", params)
        total = cur.fetchone()[0]
        cur.execute(
            f"SELECT prefix, reason, created_at FROM blackholes{clause}"
            " ORDER BY prefix LIMIT %s OFFSET %s",
            params + [per, offset],
        )
        rows = [
            {"prefix": r["prefix"], "reason": r["reason"],
             "created_at": r["created_at"].isoformat(timespec="seconds") if r["created_at"] else None}
            for r in cur.fetchall()
        ]
        cur.execute("SELECT reason, count(*) AS n FROM blackholes GROUP BY reason ORDER BY n DESC LIMIT 12")
        by_reason = [{"reason": r["reason"] or "(tanpa label)", "count": r["n"]} for r in cur.fetchall()]
    finally:
        cur.close()
        conn.close()
    return jsonify({"items": rows, "total": total, "page": page, "per": per,
                    "pages": max(1, -(-total // per)), "by_reason": by_reason})


@bp.get("/whitelist")
def whitelist_list():
    page, per, offset = _paging()
    q = (request.args.get("q") or "").strip()
    where, params = "", []
    if q:
        where = " WHERE (prefix ILIKE %s OR reason ILIKE %s)"
        params = [f"%{q}%", f"%{q}%"]
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT count(*) FROM whitelist{where}", params)
        total = cur.fetchone()[0]
        cur.execute(
            f"SELECT prefix, reason, created_at FROM whitelist{where} ORDER BY prefix LIMIT %s OFFSET %s",
            params + [per, offset],
        )
        rows = [
            {"prefix": r["prefix"], "reason": r["reason"],
             "created_at": r["created_at"].isoformat(timespec="seconds") if r["created_at"] else None}
            for r in cur.fetchall()
        ]
    finally:
        cur.close()
        conn.close()
    return jsonify({"items": rows, "total": total, "page": page, "per": per,
                    "pages": max(1, -(-total // per))})


@bp.get("/whitelist/asn")
def whitelist_asn_list():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT a.id, a.asn, a.note, a.created_at,
                   (SELECT count(*) FROM whitelist w WHERE w.reason = 'ASN ' || a.asn) AS entries
              FROM whitelist_asn a ORDER BY a.asn
            """
        )
        rows = [
            {"id": r["id"], "asn": r["asn"], "note": r["note"], "entries": r["entries"],
             "created_at": r["created_at"].isoformat(timespec="seconds") if r["created_at"] else None}
            for r in cur.fetchall()
        ]
    finally:
        cur.close()
        conn.close()
    return jsonify({"items": rows})


@bp.get("/feeds")
def feeds_list():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT f.id, f.name, f.url, f.version, f.min_prefixlen, f.sync_interval, f.enabled,
                   f.last_sync_at, f.last_status, f.last_added, f.last_deleted, f.last_feed_size,
                   (SELECT count(*) FROM blackhole_sources s WHERE s.feed_name = f.name) AS blocks
              FROM feed_urls f ORDER BY f.name
            """
        )
        rows = [
            {
                "id": r["id"], "name": r["name"], "url": r["url"], "version": r["version"],
                "min_prefixlen": r["min_prefixlen"], "sync_interval": r["sync_interval"],
                "enabled": r["enabled"], "blocks": r["blocks"],
                "last_status": r["last_status"], "last_added": r["last_added"],
                "last_deleted": r["last_deleted"], "last_feed_size": r["last_feed_size"],
                "last_sync_at": r["last_sync_at"].isoformat(timespec="seconds") if r["last_sync_at"] else None,
            }
            for r in cur.fetchall()
        ]
        cfg = get_conf()
    finally:
        cur.close()
        conn.close()
    # Jadwal berikutnya per feed: bukti cepat bahwa job APScheduler benar-benar
    # terdaftar (bukan hanya nilai interval di DB).
    try:
        from app import scheduler

        jobs = {job.id: job for job in scheduler.get_jobs()}
    except Exception:
        jobs = {}
    for row in rows:
        job = jobs.get(f"feed_sync_{row['id']}")
        nxt = getattr(job, "next_run_time", None) if job else None
        row["next_run_at"] = nxt.isoformat(timespec="seconds") if nxt else None
    return jsonify({"items": rows, "global_interval": cfg.get("sync_interval"), "sync": dict(_sync_state)})


@bp.get("/peers")
def peers_list():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id, name, neighbor_ip, remote_as, filter_in, filter_out, communities,"
            " multihop, source_address, COALESCE(enabled, TRUE) AS enabled"
            " FROM bgp_peers ORDER BY name"
        )
        rows = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT value FROM settings WHERE key = 'bgp_local_as'")
        row = cur.fetchone()
        local_as = row["value"] if row else None
    finally:
        cur.close()
        conn.close()

    states = core.get_bird_status()
    routes = core.get_peer_route_counts()
    for peer in rows:
        proto = "".join(filter(str.isalnum, peer["name"] or "")) or "peer"
        info = states.get(proto, {})
        peer["protocol"] = proto
        # Peer nonaktif tidak punya blok di peers.conf: jangan laporkan DOWN,
        # supaya tidak disangka sesi bermasalah.
        peer["state"] = info.get("state", "DOWN") if peer["enabled"] else "DISABLED"
        peer["since"] = info.get("since", "-") if peer["enabled"] else "-"
        peer["imported"] = routes.get(proto, {}).get("imported", 0) if peer["enabled"] else 0
        peer["exported"] = routes.get(proto, {}).get("exported", 0) if peer["enabled"] else 0
        # iBGP bila remote AS == local AS (satu AS), selain itu eBGP.
        try:
            same_as = local_as is not None and int(peer["remote_as"]) == int(local_as)
        except (TypeError, ValueError):
            same_as = False
        peer["type"] = "iBGP" if same_as else "eBGP"
    return jsonify({"items": rows, "local_as": local_as})


@bp.get("/logs")
def logs_list():
    page, per, offset = _paging()
    level = (request.args.get("level") or "").strip().upper()
    q = (request.args.get("q") or "").strip()
    where, params = [], []
    if level and level != "ALL":
        where.append("level = %s")
        params.append(level)
    if q:
        where.append("(action ILIKE %s OR message ILIKE %s)")
        params += [f"%{q}%", f"%{q}%"]
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT count(*) FROM system_logs{clause}", params)
        total = cur.fetchone()[0]
        cur.execute(
            f"SELECT id, timestamp, level, action, message FROM system_logs{clause}"
            " ORDER BY id DESC LIMIT %s OFFSET %s",
            params + [per, offset],
        )
        rows = [
            {"id": r["id"], "level": r["level"], "action": r["action"], "message": r["message"],
             "timestamp": r["timestamp"].isoformat(timespec="seconds") if r["timestamp"] else None}
            for r in cur.fetchall()
        ]
    finally:
        cur.close()
        conn.close()
    return jsonify({"items": rows, "total": total, "page": page, "per": per,
                    "pages": max(1, -(-total // per))})


@bp.get("/stats")
def stats_list():
    try:
        days = max(1, min(int(request.args.get("days", 7)), 30))
    except (TypeError, ValueError):
        days = 7
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT count(*) FROM blackholes")
        current = cur.fetchone()[0]
        # Resolusi grafik mengikuti rentang: 1 hari -> 15 menit, 7 hari -> 1 jam,
        # lebih lama -> 6 jam. Snapshot sendiri dibuat tiap 15 menit.
        span = 900 if days <= 1 else (3600 if days <= 7 else 21600)
        # date_bin menjaga zona waktu kolom TIMESTAMP apa adanya. to_timestamp()
        # sempat menggeser bucket +7 jam (epoch dianggap UTC).
        cur.execute(
            """
            SELECT date_bin(make_interval(secs => %s), captured_at,
                            TIMESTAMP '2000-01-01 00:00:00') AS bucket,
                   max(total) AS total
              FROM stats_history
             WHERE captured_at > now() - (%s || ' days')::interval
             GROUP BY 1 ORDER BY 1
            """,
            (span, str(days)),
        )
        series = [{"t": r["bucket"].isoformat(timespec="minutes"), "total": r["total"]} for r in cur.fetchall()]
        cur.execute("SELECT count(*) FROM feed_urls WHERE enabled")
        feeds_on = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM blackhole_sources")
        sources = cur.fetchone()[0]
        cur.execute("SELECT max(captured_at) FROM stats_history")
        last = cur.fetchone()[0]
    finally:
        cur.close()
        conn.close()
    return jsonify({"current": current, "series": series, "feeds_enabled": feeds_on,
                    "sources": sources, "days": days,
                    "last_snapshot": last.isoformat(timespec="seconds") if last else None})


@bp.get("/settings")
def settings_get():
    cfg = get_conf()
    return jsonify({"sync_interval": cfg.get("sync_interval"), "bgp_local_as": cfg.get("bgp_local_as")})


@bp.get("/inspect")
def inspect_ip():
    """Cari IP di database blacklist: prefix yang mencakupnya + sumber (feed/peer).

    Dipakai halaman RTBH inspector: satu IP masuk, keluar status blokir, prefix
    yang paling spesifik, label, waktu, dan daftar sumber (feed URL atau peer BGP).
    """
    raw = (request.args.get("ip") or "").strip()
    if not raw:
        return _bad("parameter ip wajib")
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return _bad(f"IP tidak valid: {raw}")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM feed_urls")
        feed_names = {row["name"] for row in cur.fetchall()}

        def kind_of(name):
            """Sumber berasal dari feed URL atau dari ingest peer BGP."""
            return "feed" if name in feed_names else "peer"

        cur.execute(
            """
            SELECT b.prefix, b.reason, b.created_at, b.updated_at,
                   (SELECT array_agg(s.feed_name ORDER BY s.feed_name)
                      FROM blackhole_sources s WHERE s.prefix = b.prefix) AS sources
              FROM blackholes b
             WHERE b.prefix::cidr >>= %s::inet
             ORDER BY masklen(b.prefix::cidr) DESC
             LIMIT 25
            """,
            (str(addr),),
        )
        matches = [
            {
                "prefix": r["prefix"],
                "reason": r["reason"],
                "sources": [{"name": s, "kind": kind_of(s)} for s in (r["sources"] or [])],
                "created_at": r["created_at"].isoformat(timespec="seconds") if r["created_at"] else None,
                "updated_at": r["updated_at"].isoformat(timespec="seconds") if r["updated_at"] else None,
            }
            for r in cur.fetchall()
        ]
        cur.execute(
            """
            SELECT prefix, reason, created_at
              FROM whitelist
             WHERE prefix::cidr >>= %s::inet
             ORDER BY masklen(prefix::cidr) DESC
             LIMIT 25
            """,
            (str(addr),),
        )
        whitelist = [
            {
                "prefix": r["prefix"],
                "reason": r["reason"],
                "created_at": r["created_at"].isoformat(timespec="seconds") if r["created_at"] else None,
            }
            for r in cur.fetchall()
        ]
    finally:
        cur.close()
        conn.close()

    return jsonify({
        "ip": str(addr),
        "version": addr.version,
        "blocked": bool(matches),
        "whitelisted": bool(whitelist),
        "matches": matches,
        "whitelist": whitelist,
        "sources": sorted({src["name"] for m in matches for src in m["sources"]}),
    })


@bp.get("/sources")
def sources_list():
    """Jumlah prefix per sumber: feed URL maupun peer accept-all (is_feed=false)."""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT s.feed_name AS name, count(*) AS total,"
            " EXISTS (SELECT 1 FROM feed_urls f WHERE f.name = s.feed_name) AS is_feed"
            " FROM blackhole_sources s GROUP BY s.feed_name ORDER BY 2 DESC, 1"
        )
        rows = [{"name": r["name"], "total": r["total"], "is_feed": bool(r["is_feed"])}
                for r in cur.fetchall()]
    finally:
        cur.close()
        conn.close()
    return jsonify({"items": rows})

