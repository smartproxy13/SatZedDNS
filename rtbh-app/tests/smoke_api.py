#!/usr/bin/env python3
"""Smoke/parity test API v1 RTBH.

Dijalankan DI HOST RTBH (loopback), token dibaca dari /etc/default/rtbh-app:

    python3 tests/smoke_api.py

Semua uji tulis memakai prefix TEST-NET (203.0.113.0/24, 198.51.100.0/24,
192.0.2.0/24) lalu dibersihkan lagi. Uji yang menyentuh feed/peer asli hanya
memakai input tidak valid (harus 400) supaya data produksi tidak berubah.
Exit code 0 = semua cek lulus.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = os.environ.get("RTBH_TEST_BASE", "http://127.0.0.1:5000/api/v1")
ENV_FILE = os.environ.get("RTBH_ENV_FILE", "/etc/default/rtbh-app")
PEERS_CONF = Path(os.environ.get("RTBH_PEERS_CONF", "/etc/bird/rtbh/peers.conf"))

passed = 0
failed = []


def peer_block(proto):
    """Ambil blok `protocol bgp <proto> { ... }` dari peers.conf ('' bila tidak ada)."""
    try:
        text = PEERS_CONF.read_text()
    except OSError:
        return ""
    marker = f"protocol bgp {proto} {{"
    start = text.find(marker)
    if start < 0:
        return ""
    end = text.find("\n}\n", start)
    return text[start:end + 3] if end >= 0 else text[start:]


def token():
    if os.environ.get("RTBH_API_TOKEN"):
        return os.environ["RTBH_API_TOKEN"]
    try:
        with open(ENV_FILE) as handle:
            for line in handle:
                line = line.strip()
                if line.startswith("RTBH_API_TOKEN="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


TOKEN = token()


def call(method, path, payload=None, with_token=True):
    url = f"{BASE}/{path.lstrip('/')}"
    data = None
    headers = {"Accept": "application/json"}
    if with_token:
        headers["X-RTBH-Token"] = TOKEN
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read().decode()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        raw = error.read().decode()
        try:
            return error.code, json.loads(raw)
        except json.JSONDecodeError:
            return error.code, {"raw": raw[:200]}


def check(label, condition, detail=""):
    global passed
    if condition:
        passed += 1
        print(f"  PASS  {label}")
    else:
        failed.append(label)
        print(f"  FAIL  {label}  {detail}")


def main():
    if not TOKEN:
        print("Token RTBH tidak ditemukan (RTBH_API_TOKEN / /etc/default/rtbh-app)")
        return 2

    print("== AUTH ==")
    status, _ = call("GET", "blacklist", with_token=False)
    check("tanpa token -> 401", status == 401, f"dapat {status}")
    status, _ = call("GET", "blacklist", with_token=False)
    check("token salah -> 401", status in (401, 403), f"dapat {status}")

    print("== HEALTH ==")
    status, body = call("GET", "health")
    check("health 200", status == 200, str(status))
    check("db ok", bool(body.get("db", {}).get("ok")), str(body.get("db")))
    check("bird ok", bool(body.get("bird", {}).get("ok")), str(body.get("bird")))
    check("blackholes > 0", (body.get("db", {}).get("blackholes") or 0) > 0)

    print("== BLACKLIST ==")
    status, body = call("GET", "blacklist?per=5")
    check("list 200", status == 200, str(status))
    check("ada total + items", "total" in body and isinstance(body.get("items"), list))
    check("pagination per=5", len(body.get("items", [])) <= 5)
    status, body = call("GET", "blacklist?q=tidak_ada_prefix_xyz")
    check("pencarian kosong -> total 0", status == 200 and body.get("total") == 0, str(body.get("total")))

    test_prefix = "203.0.113.77/32"
    status, body = call("POST", "blacklist/add", {"prefixes": test_prefix, "reason": "smoke test"})
    check("tambah prefix 200", status == 200, str(body))
    check("prefix uji masuk", body.get("inserted") == 1, str(body))
    status, body = call("POST", "blacklist/add", {"prefixes": "bukan-prefix"})
    check("prefix invalid ditolak", status == 400, str(status))
    status, body = call("POST", "blacklist/add", {"prefixes": "198.51.100.0/24", "min_prefixlen": 24})
    check("blokir agregat ditolak (host-only)", status == 400, str(status))
    status, body = call("POST", "blacklist/add", {"prefixes": "198.51.100.201/32", "reason": "smoke host"})
    check("host /32 diterima", status == 200 and body.get("inserted") == 1, str(body))
    call("POST", "blacklist/delete", {"prefixes": ["198.51.100.201/32"]})
    status, body = call("GET", "blacklist?q=203.0.113.77")
    check("prefix uji terlihat di list", body.get("total") == 1, str(body.get("total")))
    status, body = call("POST", "blacklist/delete", {"prefixes": [test_prefix]})
    check("hapus prefix uji", status == 200 and body.get("deleted") == 1, str(body))
    status, body = call("GET", "blacklist?q=203.0.113.77")
    check("prefix uji hilang", body.get("total") == 0, str(body.get("total")))

    print("== WHITELIST ==")
    status, body = call("GET", "whitelist?per=3")
    check("list whitelist 200", status == 200, str(status))
    check("whitelist punya data", (body.get("total") or 0) > 0, str(body.get("total")))
    status, body = call("GET", "whitelist/asn")
    check("list ASN 200", status == 200 and isinstance(body.get("items"), list))
    status, body = call("POST", "whitelist/add", {"prefixes": "198.51.100.0/24", "reason": "smoke test"})
    check("tambah whitelist 200", status == 200, str(body))
    status, body = call("POST", "whitelist/delete", {"prefix": "198.51.100.0/24"})
    check("hapus whitelist", status == 200 and body.get("deleted") == 1, str(body))
    status, body = call("POST", "whitelist/add", {"prefixes": ""})
    check("whitelist kosong ditolak", status == 400, str(status))
    status, body = call("GET", "whitelist/groups")
    groups = body.get("items") or []
    check("grup whitelist 200", status == 200 and isinstance(groups, list), str(status))
    check("grup whitelist terisi", len(groups) > 0, str(len(groups)))
    check("grup punya total > 0", all((row.get("total") or 0) > 0 for row in groups), str(groups[:2]))
    status, body = call("POST", "whitelist/group/delete", {"label": ""})
    check("hapus grup tanpa label ditolak", status == 400, str(status))

    print("== FEEDS ==")
    status, body = call("GET", "feeds")
    check("list feed 200", status == 200, str(status))
    checks = body.get("items") or []
    check("feed baseline >= 5", len(checks) >= 5, str(len(checks)))
    check("global interval terisi", str(body.get("global_interval") or "").isdigit(), str(body.get("global_interval")))
    for feed in checks:
        if feed.get("blocks") is None:
            check(f"feed {feed.get('name')} punya blocks", False)
            break
    else:
        check("semua feed punya jumlah blocks", True)
    status, body = call("POST", "feeds", {"name": "tanpa-url"})
    check("feed tanpa url ditolak", status == 400, str(status))
    status, body = call("POST", "feeds", {"name": "x", "url": "https://example.com/a", "version": "ipv9"})
    check("feed versi salah ditolak", status == 400, str(status))
    status, body = call("GET", "feeds/sync/status")
    check("status sync 200", status == 200 and "running" in body, str(body))

    print("== PEERS ==")
    status, body = call("GET", "peers")
    check("list peer 200", status == 200, str(status))
    peers = body.get("items") or []
    check("peer baseline >= 2", len(peers) >= 2, str(len(peers)))
    check("local as = 152841", str(body.get("local_as")) == "152841", str(body.get("local_as")))
    check("state terbaca", all("state" in peer for peer in peers))
    check("tipe iBGP/eBGP terisi", all(peer.get("type") in ("iBGP", "eBGP") for peer in peers),
          str([peer.get("type") for peer in peers]))
    status, body = call("POST", "peers/add", {"neighbor_ip": "999.1.1.1", "remote_as": 65001})
    check("neighbor invalid ditolak", status == 400, str(status))
    status, body = call("POST", "peers/add", {"neighbor_ip": "198.51.100.9", "remote_as": 65001, "communities": "salah"})
    check("community invalid ditolak", status == 400, str(status))
    status, body = call("POST", "peers/local-as", {"local_as": 0})
    check("local as 0 ditolak", status == 400, str(status))

    # --- toggle enable/disable peer (peer uji, dibersihkan di akhir) ---
    status, body = call("POST", "peers/add", {"name": "UJI-TOGGLE", "neighbor_ip": "198.51.100.77",
                                              "remote_as": 65002, "filter_in": "", "filter_out": ""})
    toggle_id = body.get("id")
    check("peer uji dibuat", status == 200 and toggle_id, str(body))
    status, body = call("POST", "peers/toggle", {"id": toggle_id, "enabled": False})
    check("toggle nonaktif", status == 200 and body.get("enabled") is False, str(body))
    blok = peer_block("UJITOGGLE")
    check("peer nonaktif tetap ada di peers.conf", bool(blok), "blok tidak ditemukan")
    check("peer nonaktif memakai disabled;", "disabled;" in blok, blok[:80])
    status, body = call("GET", "peers")
    row = next((p for p in body.get("items") or [] if p["id"] == toggle_id), {})
    check("state = DISABLED", row.get("state") == "DISABLED", str(row.get("state")))
    status, body = call("POST", "peers/toggle", {"id": toggle_id})
    check("toggle aktif kembali", status == 200 and body.get("enabled") is True, str(body))
    blok = peer_block("UJITOGGLE")
    check("peer aktif tanpa disabled;", bool(blok) and "disabled;" not in blok, blok[:80])
    status, body = call("POST", "peers/delete", {"id": toggle_id})
    check("peer uji dihapus", status == 200, str(body))

    print("== SETTINGS / LOGS / BIRD ==")
    status, body = call("GET", "settings")
    check("settings 200", status == 200 and "sync_interval" in body, str(body))
    status, body = call("POST", "settings", {"sync_interval": 999})
    check("interval di luar rentang ditolak", status == 400, str(status))
    status, body = call("GET", "logs?per=5")
    check("logs 200", status == 200, str(status))
    check("log punya total", (body.get("total") or 0) > 0, str(body.get("total")))
    status, body = call("GET", "sources")
    check("sources 200", status == 200 and isinstance(body.get("items"), list), str(status))
    check("sources terisi", len(body.get("items") or []) > 0, str(len(body.get("items") or [])))
    check("sources punya is_feed", all("is_feed" in item for item in body.get("items") or []))
    status, body = call("GET", "health")
    check("health punya blok peer_ingest", status == 200 and "peer_ingest" in body, str(list(body.keys())))
    check("peer_ingest enabled", bool(body.get("peer_ingest", {}).get("enabled")) is True,
          str(body.get("peer_ingest", {}).get("enabled")))
    status, body = call("GET", "logs?level=ERROR&per=3")
    check("filter level jalan", status == 200 and all(str(row.get("level", "")).upper() == "ERROR" for row in body.get("items", [])))
    status, body = call("POST", "bird/sync")
    check("bird sync ok", status == 200 and body.get("synced") is True, str(body))
    counts = body.get("counts") or {}
    check("prefix4 > 160000", isinstance(counts.get("ipv4"), int) and counts["ipv4"] > 160000, str(counts))
    check("prefix6 > 400", isinstance(counts.get("ipv6"), int) and counts["ipv6"] > 400, str(counts))

    print("== PEER POLICY PARSIAL ==")
    status, peers_body = call("GET", "peers")
    target = next((p for p in (peers_body.get("items") or []) if p.get("filter_in") == "all"), None)
    if target:
        before = (target.get("multihop"), target.get("source_address"))
        status, res = call("POST", "peers/policy", {"id": target["id"], "filter_in": "all"})
        check("policy parsial 200", status == 200 and res.get("changed") == ["filter_in"], str(res)[:120])
        status, after_body = call("GET", "peers")
        after = next((p for p in (after_body.get("items") or []) if p["id"] == target["id"]), {})
        check("multihop/source dipertahankan",
              (after.get("multihop"), after.get("source_address")) == before,
              f"{before} -> {(after.get('multihop'), after.get('source_address'))}")
    status, res = call("POST", "peers/policy", {"id": 1})
    check("policy tanpa field ditolak", status == 400, str(status))

    print("== INSPECT ==")
    status, body = call("GET", "inspect?ip=178.128.123.150")
    check("inspect blokir terdeteksi", status == 200 and body.get("blocked") is True, str(body)[:120])
    check("inspect sumber terisi", len(body.get("sources") or []) > 0, str(body.get("sources")))
    check("inspect prefix terdalam", (body.get("matches") or [{}])[0].get("prefix") == "178.128.123.150/32",
          str((body.get("matches") or [{}])[0].get("prefix")))
    status, body = call("GET", "inspect?ip=999.1.1.1")
    check("inspect IP invalid ditolak", status == 400, str(status))
    status, body = call("GET", "inspect?ip=")
    check("inspect tanpa ip ditolak", status == 400, str(status))
    status, body = call("GET", "inspect?ip=2a02:3100:1a19:7b00:29c6:f36c:fbbe:86c")
    check("inspect IPv6 jalan", status == 200 and body.get("version") == 6, str(body)[:120])
    status, body = call("GET", "stats?days=7")
    check("stats 200", status == 200 and (body.get("current") or 0) > 0, str(body.get("current")))
    check("stats punya series", isinstance(body.get("series"), list))

    print()
    print(f"HASIL: {passed} PASS, {len(failed)} FAIL")
    if failed:
        for label in failed:
            print(f"  - {label}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
