import subprocess
import re
import os
import fcntl
from datetime import datetime, timedelta

import psycopg2

import iputil

from db_config import DB_URI

# Community BGP: format "AS:VAL" (mis. 65001:100)
_COMM_RE = re.compile(r"^(\d{1,10}):(\d{1,5})$")
# Default community kalau field kosong: RFC 7999 BLACKHOLE (65535:666)
DEFAULT_COMMUNITIES = "65535:666"
# Default local AS BIRD kalau setting `bgp_local_as` belum diisi
DEFAULT_LOCAL_AS = 65001

# Penanda bila `birdc configure` terakhir gagal. Siklus ingest berikutnya
# (walau DB tidak berubah) memeriksa penanda ini dan mengulang sync_bird()
# supaya BIRD tidak tertinggal dari DB tanpa batas waktu.
BIRD_SYNC_PENDING = os.environ.get("RTBH_BIRD_SYNC_PENDING", "/var/lib/rtbh/bird-sync.pending")


def bird_sync_pending():
    """True bila sync_bird() terakhir gagal dan belum ada sync sukses sesudahnya."""
    return os.path.exists(BIRD_SYNC_PENDING)


def _mark_bird_pending(detail=""):
    try:
        os.makedirs(os.path.dirname(BIRD_SYNC_PENDING), exist_ok=True)
        with open(BIRD_SYNC_PENDING, "w") as handle:
            handle.write(f"{datetime.now().isoformat(timespec='seconds')} {detail}"[:300] + "\n")
    except OSError as exc:
        print(f"[sync_bird] gagal menulis penanda pending: {exc}")


def _clear_bird_pending():
    try:
        os.remove(BIRD_SYNC_PENDING)
    except OSError:
        pass

AS_MIN = 1
AS_MAX = 4294967295


def parse_local_as(raw):
    """Validasi AS number BIRD (1..4294967295). Return int, raise ValueError."""
    try:
        asn = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError("AS number harus angka")
    if not (AS_MIN <= asn <= AS_MAX):
        raise ValueError(f"AS number harus di antara {AS_MIN} dan {AS_MAX}")
    return asn


def parse_source_address(raw, peer_ip):
    """'' -> None; selain itu IP host (tanpa /subnet) seversi dengan neighbor."""
    raw = str(raw or '').strip()
    if not raw:
        return None
    net = iputil.parse_net(raw)
    if net is None or net.prefixlen != net.max_prefixlen:
        raise ValueError("source address harus alamat host (tanpa /subnet)")
    peer = iputil.parse_net(str(peer_ip))
    if peer is not None and net.version != peer.version:
        raise ValueError(f"source address harus IPv{peer.version} (sama dengan neighbor)")
    return str(net.network_address)


def parse_multihop(raw):
    """'' / None / 1 -> None (direct). 2..255 -> int TTL. Raise ValueError."""
    raw = str(raw if raw is not None else '').strip()
    if not raw:
        return None
    try:
        ttl = int(raw)
    except (TypeError, ValueError):
        raise ValueError("multihop TTL harus angka")
    if ttl == 1:
        return None
    if not (2 <= ttl <= 255):
        raise ValueError("multihop TTL harus 2..255 (isi 1/kosong = direct)")
    return ttl


def _split_tokens(raw):
    return [t for t in re.split(r"[,\s]+", (raw or "").strip()) if t]


def _parse_prefix_set(raw, version):
    """'10.0.0.0/8+, 192.0.2.0/24' -> (['10.0.0.0/8+', ...], False).

    Token 'all' (sendirian) -> ([], True) = wildcard (terima/umumkan semua).
    Raise ValueError kalau ada prefix tidak valid / versi tidak cocok.
    """
    tokens = _split_tokens(raw)
    if any(t.lower() == 'all' for t in tokens):
        if len(tokens) > 1:
            raise ValueError("'all' harus sendirian, tidak boleh dicampur prefix")
        return [], True
    items = []
    for token in tokens:
        plus = token.endswith('+')
        base = token[:-1] if plus else token
        net = iputil.parse_net(base)
        if net is None:
            raise ValueError(f"prefix tidak valid: {token}")
        if net.version != version:
            raise ValueError(f"{token} bukan IPv{version} (peer ini IPv{version})")
        items.append(f"{net}{'+' if plus else ''}")
    return items, False


def _parse_communities(raw):
    """Communities yang ditempel saat export.

    kosong -> DEFAULT_COMMUNITIES (65535:666, standar blackhole RFC 7999)
    'none' -> [] (tanpa community)
    selain itu -> daftar AS:VAL (raise ValueError kalau format salah)
    """
    raw = (raw or '').strip()
    if not raw:
        raw = DEFAULT_COMMUNITIES
    if raw.lower() == 'none':
        return []
    out = []
    for token in _split_tokens(raw):
        m = _COMM_RE.match(token)
        if not m:
            raise ValueError(f"community tidak valid: {token} (format AS:VAL, contoh 65001:100)")
        asn, val = int(m.group(1)), int(m.group(2))
        if asn > 4294967295 or val > 65535:
            raise ValueError(f"community di luar rentang: {token}")
        out.append(f"({asn},{val})")
    return out


def build_peer_config(name, ip, asn, filter_in=None, filter_out=None, communities=None,
                      local_as=None, multihop=None, source_address=None, enabled=True):
    """Susun satu blok `protocol bgp` lengkap dengan filter in/out + communities.

    Default aman (kosong): filter-in REJECT, filter-out REJECT, community 65535:666.
    filter_in  : '' = reject semua | 'all' = terima semua | daftar prefix = allow-list
    filter_out : '' = reject semua | 'all' = umumkan semua prefix RTBH | daftar prefix
    communities: '' = 65535:666 | 'none' = tanpa community | daftar AS:VAL
    local_as   : AS BIRD (None = DEFAULT_LOCAL_AS)
    multihop   : TTL 2..255 (None/1 = direct/ebgp single-hop)
    source_address: IP asal sesi (harus host, seversi dengan neighbor)
    enabled    : False = tulis `disabled;` (protokol tetap terdaftar di BIRD tapi
                 tidak dijalankan: tanpa sesi, tanpa import/export)
    Raise ValueError kalau ada prefix/community/AS/address tidak valid.
    """
    clean_name = "".join(filter(str.isalnum, name)) or "peer"
    local_as = parse_local_as(local_as if local_as not in (None, '') else DEFAULT_LOCAL_AS)
    version = 6 if ':' in str(ip) else 4
    chan = "ipv6" if version == 6 else "ipv4"
    mh = parse_multihop(multihop)
    src = parse_source_address(source_address, ip)
    in_set, in_all = _parse_prefix_set(filter_in, version)
    out_set, out_all = _parse_prefix_set(filter_out, version)
    coms = _parse_communities(communities)

    if in_all:
        imp = "import all;"
    elif in_set:
        imp = ("import filter {\n"
               f"            if net ~ [ {', '.join(in_set)} ] then accept;\n"
               "            reject;\n"
               "        };")
    else:
        # default deny: tidak ada route dari peer yang diterima
        imp = ("import filter {\n"
               "            reject;\n"
               "        };")

    proto_check = f'proto = "rtbh_v{version}"'
    adds = "".join(f"\n                    bgp_community.add({c});" for c in coms)
    if out_all:
        if coms:
            exp = ("export filter {\n"
                   f"            if {proto_check} then {{{adds}\n"
                   "                accept;\n"
                   "            }\n"
                   "            reject;\n"
                   "        };")
        else:
            exp = f'export filter {{ if {proto_check} then accept; reject; }};'
    elif out_set:
        if coms:
            exp = ("export filter {\n"
                   f"            if {proto_check} then {{\n"
                   f"                if net ~ [ {', '.join(out_set)} ] then {{{adds}\n"
                   "                    accept;\n"
                   "                }\n"
                   "                reject;\n"
                   "            }\n"
                   "            reject;\n"
                   "        };")
        else:
            exp = ("export filter {\n"
                   f"            if {proto_check} then {{\n"
                   f"                if net ~ [ {', '.join(out_set)} ] then accept;\n"
                   "                reject;\n"
                   "            }\n"
                   "            reject;\n"
                   "        };")
    else:
        # default deny: tidak mengumumkan apa pun ke peer
        exp = ("export filter {\n"
               "            reject;\n"
               "        };")

    extra = ""
    if not enabled:
        extra += "    disabled;\n"
    if mh:
        extra += f"    multihop {mh};\n"
    if src:
        extra += f"    source address {src};\n"

    return (f"protocol bgp {clean_name} {{\n"
            f"    local as {local_as};\n"
            f"    neighbor {ip} as {asn};\n"
            f"{extra}"
            f"    {chan} {{\n"
            f"        {imp}\n"
            f"        {exp}\n"
            f"    }};\n"
            f"}}\n")


def validate_peer_policy(ip, filter_in=None, filter_out=None, communities=None,
                        multihop=None, source_address=None):
    """Raise ValueError kalau policy tidak bisa dirender ke config BIRD."""
    build_peer_config("validate", ip, 1, filter_in, filter_out, communities,
                      multihop=multihop, source_address=source_address)


def calculate_uptime_duration(since_str):
    if not since_str or since_str == "-":
        return "-"
    try:
        now = datetime.now()
        start_time = None

        # Format birdc bisa "HH:MM:SS", "HH:MM", atau timestamp penuh
        # "YYYY-MM-DD HH:MM:SS(.mmm)" (Task 15).
        clean = since_str.split('.')[0].strip()

        try:
            start_time = datetime.strptime(clean, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            start_time = None

        if start_time is None and ":" in clean:
            try:
                t = datetime.strptime(clean, "%H:%M:%S").time()
            except ValueError:
                t = datetime.strptime(clean, "%H:%M").time()
            start_time = datetime.combine(now.date(), t)
            if start_time > now:
                start_time -= timedelta(days=1)
        elif start_time is None and "-" in clean:
            start_time = datetime.strptime(clean, "%Y-%m-%d")

        if start_time is None:
            return since_str

        diff = now - start_time
        secs = int(diff.total_seconds())
        if secs < 0:
            secs = 0

        d = secs // 86400
        h = (secs % 86400) // 3600
        m = (secs % 3600) // 60
        s = secs % 60

        if d > 0:
            return f"{d} Hari, {h} Jam {m} Menit"
        return f"{h:02d} Jam {m:02d} Menit {s:02d} Dtk"
    except Exception:
        return since_str


def get_bird_status():
    stats = {}
    try:
        output = subprocess.check_output("birdc -s /run/bird/bird.ctl show protocols", shell=True).decode()
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[1] == "BGP":
                name = parts[0]
                state = parts[3]
                raw_since = parts[4]

                uptime_duration = "-"
                if state.lower() == "up":
                    state = "Established"
                    uptime_duration = calculate_uptime_duration(raw_since)
                elif state.lower() in ["down", "stop", "start", "active"]:
                    state = "DOWN"
                else:
                    state = state.capitalize()

                stats[name] = {"state": state, "since": uptime_duration}
    except Exception:
        pass
    return stats


_ROUTES_RE = re.compile(r"Routes:\s+(\d+)\s+imported,\s+(\d+)\s+exported", re.I)


def parse_protocol_routes(text):
    """Parse output `birdc show protocols all` -> {PROTO: {'imported': n, 'exported': n}}.

    Satu baris 'Routes: X imported, Y exported, ...' muncul per channel; nilai
    dijumlahkan kalau satu peer punya lebih dari satu channel (ipv4 + ipv6).
    """
    counts = {}
    current = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith((' ', '\t')):
            parts = line.split()
            if len(parts) >= 2 and parts[1] == 'BGP':
                current = parts[0]
                counts.setdefault(current, {'imported': 0, 'exported': 0})
            else:
                current = None
            continue
        if current is None:
            continue
        m = _ROUTES_RE.search(line)
        if m:
            counts[current]['imported'] += int(m.group(1))
            counts[current]['exported'] += int(m.group(2))
    return counts


def get_peer_route_counts():
    """{NAMA_PROTO: {'imported': n, 'exported': n}} dari BIRD (kosong kalau gagal)."""
    try:
        out = subprocess.check_output(
            ["birdc", "-s", "/run/bird/bird.ctl", "show", "protocols", "all"],
            stderr=subprocess.STDOUT, timeout=10).decode()
        return parse_protocol_routes(out)
    except Exception as e:
        print(f"[peer_routes] gagal baca BIRD: {e}")
        return {}


def sync_bird():
    """Tulis ulang konfigurasi BIRD secara atomik (tmp + os.replace) dengan
    lock file (flock) supaya sync bersamaan tidak korup (Task 14)."""
    path = "/etc/bird/rtbh"
    os.makedirs(path, exist_ok=True)
    lock_path = f"{path}/.sync.lock"
    try:
        with open(lock_path, "w") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX)

            with psycopg2.connect(DB_URI) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT prefix FROM blackholes")
                    ips = [r[0] for r in cur.fetchall()]

                    tmp4 = f"{path}/prefix4.conf.tmp"
                    tmp6 = f"{path}/prefix6.conf.tmp"
                    with open(tmp4, "w") as f4, open(tmp6, "w") as f6:
                        for ip in ips:
                            if ':' in ip:
                                f6.write(f"route {ip} blackhole;\n")
                            else:
                                f4.write(f"route {ip} blackhole;\n")
                    os.replace(tmp4, f"{path}/prefix4.conf")
                    os.replace(tmp6, f"{path}/prefix6.conf")

                    cur.execute("SELECT value FROM settings WHERE key = 'bgp_local_as'")
                    row_as = cur.fetchone()
                    local_as = parse_local_as(row_as[0]) if row_as and str(row_as[0]).strip() else DEFAULT_LOCAL_AS

                    cur.execute("SELECT name, neighbor_ip, remote_as, filter_in, filter_out, communities,"
                                " multihop, source_address, enabled FROM bgp_peers")
                    peers = cur.fetchall()
                    tmpp = f"{path}/peers.conf.tmp"
                    with open(tmpp, "w") as f:
                        for name, ip, asn, fin, fout, comm, mh, src, enabled in peers:
                            active = enabled is not False
                            try:
                                f.write(build_peer_config(name, ip, asn, fin, fout, comm, local_as,
                                                          multihop=mh, source_address=src,
                                                          enabled=active))
                            except ValueError as e:
                                # Policy tidak valid: peer tetap ditulis dengan default
                                # supaya sesi BGP tidak hilang gara-gara input salah.
                                print(f"[sync_bird] policy peer {name} diabaikan: {e}")
                                f.write(build_peer_config(name, ip, asn, local_as=local_as,
                                                          enabled=active))
                    os.replace(tmpp, f"{path}/peers.conf")

            try:
                subprocess.run(["birdc", "-s", "/run/bird/bird.ctl", "configure"],
                               check=True, capture_output=True, timeout=15)
            except subprocess.CalledProcessError as e:
                err = e.stderr.decode() if e.stderr else str(e)
                print(f"[sync_bird] birdc configure GAGAL: {err}")
                _mark_bird_pending("configure: " + err.strip())
                return False
            _clear_bird_pending()
            return True
    except Exception as e:
        print(f"[sync_bird] GAGAL: {e}")
        _mark_bird_pending("error: " + str(e))
        return False
