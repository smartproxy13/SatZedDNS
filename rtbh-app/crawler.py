import urllib.request
import urllib.parse
import http.client
import ipaddress
import socket
import psycopg2
from psycopg2.extras import execute_values
import re
import time
import concurrent.futures

import core
import iputil
from db_config import DB_URI

# Kunci advisory lock Postgres: cegah sync bersamaan (auto-sync vs manual)
ADVISORY_LOCK_KEY = 424242


def _resolve_public_ip(url):
    """Validasi URL feed http(s) dan kembalikan satu IP publik hasil resolve.

    IP ini dipakai untuk koneksi (connection pinning) sehingga resolusi DNS
    kedua tidak bisa diarahkan ke jaringan internal (DNS rebinding/TOCTOU).
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"URL feed tidak didukung: {url}")
    host = parsed.hostname.strip().lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError(f"host feed tidak diizinkan: {host}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"host feed tidak dapat di-resolve: {host} ({exc})")
    chosen = None
    for info in infos:
        addr = info[4][0].split("%")[0]
        ip = ipaddress.ip_address(addr)
        if not ip.is_global:
            raise ValueError(f"alamat feed {addr} tidak diizinkan (loopback/privat/link-local)")
        if chosen is None:
            chosen = addr
    if chosen is None:
        raise ValueError(f"host feed tidak memiliki alamat publik: {host}")
    return chosen


def validate_fetch_url(url):
    """Pastikan URL feed http(s) dan semua IP hasil resolve publik (anti-SSRF)."""
    _resolve_public_ip(url)
    return url


class _PinnedHTTPConnection(http.client.HTTPConnection):
    pinned_ip = ""

    def connect(self):
        if self._tunnel_host:
            # Tidak memakai proxy (ProxyHandler({})), tetapi jaga-jaga.
            raise OSError("HTTP proxy tidak didukung untuk fetch dengan IP terpin")
        self.sock = socket.create_connection(
            (self.pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    pinned_ip = ""

    def connect(self):
        if self._tunnel_host:
            raise OSError("HTTP proxy tidak didukung untuk fetch dengan IP terpin")
        sock = socket.create_connection(
            (self.pinned_ip, self.port), self.timeout, self.source_address)
        # SNI + verifikasi sertifikat memakai hostname asli, koneksi TCP memakai
        # IP yang sudah divalidasi.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        ip = _resolve_public_ip(req.full_url)
        conn = type("_PinnedHTTP", (_PinnedHTTPConnection,), {"pinned_ip": ip})
        return self.do_open(conn, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        ip = _resolve_public_ip(req.full_url)
        conn = type("_PinnedHTTPS", (_PinnedHTTPSConnection,), {"pinned_ip": ip})
        return self.do_open(conn, req, context=self._context)


class _FeedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validasi ulang URL tiap redirect supaya tidak bisa diarahkan ke jaringan internal."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_fetch_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _bulk_insert_values(cur, sql, rows, chunk=5000):
    """Bulk insert sejati via execute_values (satu INSERT multi-baris per chunk).

    executemany() psycopg2 = INSERT per-baris (150rb baris ~ 8 menit).
    execute_values = satu statement VALUES (..),(..) — jauh lebih cepat.
    Chunk menghindari batas 65535 parameter PostgreSQL.
    """
    for i in range(0, len(rows), chunk):
        execute_values(cur, sql, rows[i:i + chunk], page_size=chunk)


def _fetch(url, timeout=45):
    """Download feed -> teks. Dipanggil paralel lewat ThreadPoolExecutor.

    `timeout` jadi deadline TOTAL (bukan hanya per-read): server yang trickle
    (kirim data pelan-pelan) tidak boleh menggantung crawler selamanya.
    """
    validate_fetch_url(url)
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (RTBH NMS)'})
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler(),
        _PinnedHTTPSHandler(),
        _FeedRedirectHandler(),
    )
    with opener.open(req, timeout=timeout) as response:
        chunks = []
        deadline = time.time() + timeout
        while True:
            if time.time() > deadline:
                raise TimeoutError(f"{url} melebihi {timeout}s")
            chunk = response.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b''.join(chunks).decode('utf-8')


def apply_prefix_set(cur, name, prefixes):
    """Terapkan satu himpunan prefix sebagai sumber `name`. Return (added, deleted).

    Dipakai dua jalur: feed HTTP (crawler._process_feed) dan ingest rute BGP
    (komdigi_rtbh). Baseline SELALU blackhole_sources milik sumber ini, bukan
    `blackholes.reason` — reason hanya label sumber PERTAMA yang meng-INSERT,
    jadi diff berbasis reason memunculkan "-N Dihapus" palsu.
    """
    reason_label = f"Feed: {name}"
    current = set(prefixes)
    if not current:
        return 0, 0

    cur.execute("SELECT prefix FROM blackhole_sources WHERE feed_name = %s", (name,))
    db_ips = {r[0] for r in cur.fetchall()}

    ips_to_delete = db_ips - current
    ips_to_add = current - db_ips

    if ips_to_delete:
        deleted_list = list(ips_to_delete)
        # Hapus relasi sumber ini, lalu hapus baris blackholes hanya kalau
        # tidak ada lagi sumber lain. Baris manual (reason bukan 'Feed: ...') aman.
        cur.execute(
            "DELETE FROM blackhole_sources WHERE feed_name = %s AND prefix = ANY(%s)",
            (name, deleted_list),
        )
        cur.execute(
            """
            DELETE FROM blackholes b
            WHERE b.prefix = ANY(%s)
              AND (b.reason IS NULL OR b.reason LIKE 'Feed: %%')
              AND NOT EXISTS (SELECT 1 FROM blackhole_sources s WHERE s.prefix = b.prefix)
            """,
            (deleted_list,),
        )
        # Label reason ikut sumber yang tersisa: jangan tinggalkan 'Feed: <lama>'
        # pada prefix yang sekarang hanya dicantumkan sumber lain.
        cur.execute(
            """
            UPDATE blackholes b
               SET reason = 'Feed: ' || sub.feed_name
              FROM (SELECT s.prefix, min(s.feed_name) AS feed_name
                      FROM blackhole_sources s
                     WHERE s.prefix = ANY(%s)
                     GROUP BY s.prefix) sub
             WHERE b.prefix = sub.prefix
               AND b.reason LIKE 'Feed: %%'
               AND b.reason IS DISTINCT FROM 'Feed: ' || sub.feed_name
            """,
            (deleted_list,),
        )

    # Whitelist blocking ditangani trigger DB (RETURN NULL, cepat via GiST).
    # Jangan filter di Python: O(whitelist) per IP = sangat lambat saat whitelist besar.
    to_add = list(ips_to_add)
    inserted = 0
    if to_add:
        _bulk_insert_values(
            cur,
            "INSERT INTO blackholes (prefix, reason) VALUES %s ON CONFLICT (prefix) DO NOTHING",
            [(net, reason_label) for net in to_add],
        )
        # Sumber HANYA untuk prefix yang benar-benar ada di blackholes.
        # Prefix yang ditolak trigger whitelist tidak boleh masuk blackhole_sources:
        # baris yatim bikin hitungan menggelembung lalu dihapus saat restart,
        # dan membuat prefix tidak pernah di-insert ulang setelah whitelist dicabut.
        # `inserted` = jumlah sumber yang BENAR-BENAR masuk; dipakai sebagai angka
        # "added" supaya prefix yang ditolak whitelist (mis. kiriman peer BGP) tidak
        # dilaporkan sebagai penambahan baru pada setiap run.
        for i in range(0, len(to_add), 5000):
            chunk = to_add[i:i + 5000]
            cur.execute(
                """
                INSERT INTO blackhole_sources (prefix, feed_name)
                SELECT p, %s FROM unnest(%s::text[]) AS p
                 WHERE EXISTS (SELECT 1 FROM blackholes b WHERE b.prefix = p)
                ON CONFLICT DO NOTHING
                """,
                (name, chunk),
            )
            inserted += cur.rowcount

    print(f" [+] {name}: +{inserted} | -{len(ips_to_delete)} (sumber {len(current)}).")
    return inserted, len(ips_to_delete)


def _process_feed(cur, text, name, version, min_prefixlen):
    """Parse + diff + bulk insert untuk satu feed. Return (added, deleted)."""
    current_ips_in_feed = set()
    for line in text.splitlines():
        clean_line = line.split('#')[0].strip()
        if not clean_line:
            continue
        parts = re.split(r'[, \t]+', clean_line)
        net_obj = iputil.parse_net(parts[0])
        if net_obj is None:
            continue
        # Filter versi IP sesuai kolom version feed (ipv4/ipv6)
        if version == 'ipv4' and net_obj.version != 4:
            continue
        if version == 'ipv6' and net_obj.version != 6:
            continue
        if not iputil.passes_prefix_filter(net_obj, min_prefixlen):
            continue
        current_ips_in_feed.add(str(net_obj))

    # Pengaman: feed kosong/gagal parse -> lewati, jangan hapus DB
    if not current_ips_in_feed:
        print(f" [!] Feed {name} kosong/format tidak dikenal. Melewati...")
        return 0, 0

    # Terapkan diff terhadap sumber ini (dipakai juga oleh ingest BGP Komdigi).
    added, deleted = apply_prefix_set(cur, name, current_ips_in_feed)

    # Simpan ukuran feed (setelah filter versi/prefixlen) untuk halaman Feeds:
    # selisihnya dengan jumlah blok = prefix yang ditolak whitelist.
    cur.execute("UPDATE feed_urls SET last_feed_size = %s WHERE name = %s",
                (len(current_ips_in_feed), name))

    return added, deleted


def reconcile_feed_blocks(cur):
    """Rekonsiliasi: buang sumber milik feed nonaktif + baris blackholes yatim.

    Dipanggil setelah bypass/delete feed, DAN sekali sebelum run_crawler() commit:
    run yang sedang berjalan membaca kolom `enabled` di awal (bisa berjalan menit),
    jadi bisa meng-INSERT lagi block feed yang baru di-bypass. Tanpa langkah ini
    block itu 'hidup lagi' dan tidak pernah dibersihkan karena sync berikutnya
    melewati feed nonaktif.
    Return (sumber_dihapus, blackholes_dihapus).
    """
    cur.execute(
        """
        DELETE FROM blackhole_sources s
         USING feed_urls f
         WHERE f.name = s.feed_name AND NOT f.enabled
        """
    )
    src = cur.rowcount
    # Baris manual (reason bukan 'Feed: ...' dan bukan NULL) tidak disentuh.
    cur.execute(
        """
        DELETE FROM blackholes b
         WHERE (b.reason IS NULL OR b.reason LIKE 'Feed: %%')
           AND NOT EXISTS (SELECT 1 FROM blackhole_sources s WHERE s.prefix = b.prefix)
        """
    )
    return src, cur.rowcount


def run_crawler(feed_names=None):
    """Sync sebagian/semua feed.

    feed_names: None = semua feed, str = satu feed, list = subset.
    Return (added, deleted, status) dengan status: 'ok' | 'locked' | 'empty' | 'error'.
    """
    if isinstance(feed_names, str):
        feed_names = [feed_names]
    total_added = 0
    total_deleted = 0
    conn = None
    cur = None
    locked = False
    try:
        conn = psycopg2.connect(DB_URI)
        cur = conn.cursor()

        # Serialize: cegah sync bersamaan (auto-sync vs manual). Retry singkat
        # karena job ber-interval MENIT sering bertumpuk — jangan langsung skip.
        for _ in range(20):                       # ~60s total
            cur.execute("SELECT pg_try_advisory_lock(%s)", (ADVISORY_LOCK_KEY,))
            if cur.fetchone()[0]:
                locked = True
                break
            time.sleep(3)
        if not locked:
            print("[!] Sync lain sedang berjalan — dilewati.")
            return 0, 0, 'locked'

        if feed_names:
            cur.execute("SELECT name, url, version, min_prefixlen, enabled FROM feed_urls WHERE name = ANY(%s)",
                        (list(feed_names),))
        else:
            cur.execute("SELECT name, url, version, min_prefixlen, enabled FROM feed_urls")
        feeds = cur.fetchall()

        active = []
        for name, url, version, min_prefixlen, enabled in feeds:
            if not enabled:
                print(f" [~] Feed {name} di-bypass (nonaktif) — dilewati.")
                continue
            active.append((name, url, version, min_prefixlen))

        if not active:
            print(" [!] Tidak ada feed aktif.")
            return 0, 0, 'empty'

        # Dedupe URL: feed dgn URL sama (BlockListDE IPv4+IPv6) download SEKALI.
        # Download tiap URL unik secara PARALEL.
        unique = {}
        for name, url, version, min_prefixlen in active:
            unique.setdefault(url, []).append((name, version, min_prefixlen))

        print(f"[*] Mengunduh {len(unique)} URL unik ({len(active)} feed) secara paralel...")
        texts = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(unique)) as pool:
            futs = {pool.submit(_fetch, url): url for url in unique}
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=90):
                    url = futs[fut]
                    try:
                        texts[url] = fut.result()
                    except Exception as e:
                        print(f" [X] Gagal ambil {url}: {e}")
                        texts[url] = None
            except concurrent.futures.TimeoutError:
                # Download menggantung (mis. DNS lambat) — tandai gagal, lanjut.
                for url in unique:
                    if url not in texts:
                        print(f" [X] Gagal ambil {url}: timeout (download menggantung)")
                        texts[url] = None

        # Proses tiap feed (IPv4 & IPv6 berbagi teks download yang sama)
        for url, feed_list in unique.items():
            text = texts.get(url)
            if text is None:
                for name, version, min_prefixlen in feed_list:
                    print(f" [X] {name}: download gagal, dilewati.")
                continue
            for name, version, min_prefixlen in feed_list:
                a, d = _process_feed(cur, text, name, version, min_prefixlen)
                total_added += a
                total_deleted += d

        # Tutup race bypass-disaat-sync: buang apa pun yang masih bersumber dari
        # feed nonaktif (feed bisa di-bypass setelah daftar `enabled` dibaca di atas).
        r_src, r_bh = reconcile_feed_blocks(cur)
        if r_src or r_bh:
            print(f" [~] Rekonsiliasi: -{r_src} sumber, -{r_bh} blok (feed nonaktif)")
            total_deleted += r_bh

        conn.commit()

        if total_added > 0 or total_deleted > 0 or core.bird_sync_pending():
            print(" [*] Mensinkronisasi ulang ke router BIRD...")
            core.sync_bird()

        return total_added, total_deleted, 'ok'

    except Exception as e:
        print(f" [!] Fatal Error: {e}")
        return 0, 0, 'error'
    finally:
        if cur is not None:
            if locked:
                try:
                    cur.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_LOCK_KEY,))
                except Exception:
                    pass
            try:
                cur.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


if __name__ == "__main__":
    print("[*] Memulai proses sinkronisasi...")
    added, deleted, status = run_crawler()
    print(f"[*] Selesai ({status})! +{added} Baru, -{deleted} Dihapus.")
