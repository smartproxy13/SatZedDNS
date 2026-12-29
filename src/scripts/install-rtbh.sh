#!/bin/bash
# Install RTBH NMS native di host zet-dns (tanpa Docker).
#
#   sudo bash src/scripts/install-rtbh.sh [--source /path/ke/rtbh-app]
#
# Yang dipasang: PostgreSQL (db rtbh_db + role rtbh_user), BIRD 2
# (unit rtbh-bird), worker API v1 + scheduler (unit rtbh-app, gunicorn :5000).
#
# PENTING: script ini TIDAK menyentuh unbound. Dashboard dnstrust-admin-lite
# bergantung pada unbound (Requires=), jadi jangan pernah restart unbound di
# sini. Semua layanan RTBH memakai port berbeda (5432, 179, 5000).
set -euo pipefail

APP_DIR=/opt/rtbh-app
ENV_FILE=/etc/default/rtbh-app
BIRD_DIR=/etc/bird/rtbh
SOURCE_DIR=""
ADMIN_TOKEN_HINT=""

while [ $# -gt 0 ]; do
    case "$1" in
        --source) SOURCE_DIR="${2:-}"; shift 2 ;;
        *) echo "argumen tidak dikenal: $1" >&2; exit 2 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "jalankan sebagai root" >&2
    exit 1
fi

SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd)
if [ -z "$SOURCE_DIR" ]; then
    for candidate in "$SCRIPT_DIR/../../rtbh-app" "$SCRIPT_DIR/../rtbh-app" "$(pwd)/rtbh-app"; do
        if [ -f "$candidate/app.py" ]; then SOURCE_DIR=$(cd -- "$candidate" && pwd); break; fi
    done
fi
if [ ! -f "${SOURCE_DIR:-}/app.py" ]; then
    echo "sumber rtbh-app tidak ditemukan; pakai --source /path/ke/rtbh-app" >&2
    exit 1
fi

HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") {print $(i + 1); exit}}')
HOST_IP=${HOST_IP:-$(hostname -I | awk '{print $1}')}
if [ -z "$HOST_IP" ]; then
    echo "IP host tidak terdeteksi" >&2
    exit 1
fi
echo "==> Host IP: $HOST_IP"

guard_dns() {
    if command -v unbound-control >/dev/null 2>&1 && systemctl is-active --quiet dnstrust-unbound; then
        echo "    unbound tetap aktif (time.up $(unbound-control -c /etc/unbound/unbound.conf stats_noreset 2>/dev/null | awk -F= '/^time\.up/{print int($2)}')s)"
    else
        echo "    (unbound tidak terdeteksi — lewati guard)"
    fi
}

echo "==> 1/8 Paket sistem"
NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get update -qq
NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    -o Dpkg::Options::="--force-confold" \
    postgresql-17 postgresql-client-17 bird2 python3-venv python3-dev libpq-dev build-essential ca-certificates rsync
guard_dns

echo "==> 2/8 Kredensial + database"
install -m 0600 /dev/null "$ENV_FILE"
if ! grep -q '^RTBH_API_TOKEN=' "$ENV_FILE" 2>/dev/null; then
    DB_PASS=$(openssl rand -hex 16)
    API_TOKEN=$(openssl rand -hex 32)
    cat > "$ENV_FILE" <<EOF
RTBH_DB_URI="dbname=rtbh_db user=rtbh_user password=$DB_PASS host=127.0.0.1 port=5432"
RTBH_API_TOKEN="$API_TOKEN"
RTBH_DISABLE_SCHEDULER=0
RTBH_PEER_INGEST_ENABLE=1
RTBH_PEER_INGEST_INTERVAL=60
RTBH_PEER_INGEST_MAX=300000
RTBH_PEER_INGEST_MERGE=1
RTBH_PEER_INGEST_REJECT_AGGREGATE=1
RTBH_PEER_INGEST_SOURCE=RTBH_PDN
RTBH_STATS_SNAPSHOT_INTERVAL=900
RTBH_STATS_RETENTION_DAYS=120
RTBH_LOG_RETENTION_HOURS=24
EOF
    echo "    kredensial baru dibuat di $ENV_FILE"
    ADMIN_TOKEN_HINT="ya"
else
    echo "    $ENV_FILE sudah ada — kredensial dipertahankan"
fi
chmod 0600 "$ENV_FILE"
set -a; . "$ENV_FILE"; set +a
DB_PASS=$(printf '%s' "$RTBH_DB_URI" | sed -n 's/.*password=\([^ ]*\).*/\1/p')

su - postgres -c "psql -v ON_ERROR_STOP=1 -v pw='$DB_PASS' <<'SQL'
SELECT format('CREATE ROLE rtbh_user LOGIN PASSWORD %L', :'pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rtbh_user')\gexec
SELECT format('ALTER ROLE rtbh_user LOGIN PASSWORD %L', :'pw')\gexec
SQL" >/dev/null
FRESH_DB=0
if su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='rtbh_db'\"" | grep -q 1; then
    echo "    database rtbh_db sudah ada — data dipertahankan"
else
    su - postgres -c "createdb -O rtbh_user rtbh_db"
    FRESH_DB=1
    echo "    database rtbh_db dibuat baru (tanpa peer/feed bawaan)"
fi

echo "==> 3/8 Batasi memori PostgreSQL (lindungi unbound)"
install -d -m 0755 /etc/postgresql/17/main/conf.d
cat > /etc/postgresql/17/main/conf.d/rtbh.conf <<'EOF'
# Sizing untuk host resolver: jangan menekan RSS unbound (~2 GB).
listen_addresses = '127.0.0.1'
shared_buffers = 512MB
work_mem = 16MB
maintenance_work_mem = 128MB
max_connections = 50
effective_cache_size = 1GB
EOF
systemctl restart postgresql
guard_dns

echo "==> 4/8 Konfigurasi BIRD (peer kosong; diisi worker)"
install -d -m 0755 "$BIRD_DIR" /run/bird
touch "$BIRD_DIR/prefix4.conf" "$BIRD_DIR/prefix6.conf" "$BIRD_DIR/peers.conf"
if [ "$FRESH_DB" -eq 1 ]; then
    # Instalasi baru = tanpa peer BGP. Jangan pernah mengosongkan peers.conf pada
    # instalasi ulang/upgrade: itu akan memutus semua sesi yang sudah berjalan.
    : > "$BIRD_DIR/peers.conf"
    echo "    peers.conf dikosongkan (default: belum ada peer BGP)"
fi
cat > /etc/bird/bird.conf <<EOF
log "/var/log/bird.log" all;
router id $HOST_IP;

protocol device {
    scan time 10;
}

protocol static rtbh_v4 {
    ipv4;
    include "$BIRD_DIR/prefix4.conf";
}

protocol static rtbh_v6 {
    ipv6;
    include "$BIRD_DIR/prefix6.conf";
}

include "$BIRD_DIR/peers.conf";
EOF
install -m 0644 /dev/stdin /etc/systemd/system/rtbh-bird.service <<'EOF'
[Unit]
Description=RTBH BIRD BGP speaker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/bin/mkdir -p /etc/bird/rtbh /run/bird
ExecStartPre=/bin/touch /etc/bird/rtbh/prefix4.conf /etc/bird/rtbh/prefix6.conf /etc/bird/rtbh/peers.conf
ExecStartPre=/usr/bin/rm -f /run/bird/bird.ctl
ExecStartPre=/usr/sbin/bird -p -c /etc/bird/bird.conf
ExecStart=/usr/sbin/bird -f -c /etc/bird/bird.conf
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
# BIRD dari paket (unit `bird`) memakai config default; matikan supaya tidak dobel.
systemctl stop bird 2>/dev/null || true
systemctl disable bird 2>/dev/null || true
systemctl mask bird 2>/dev/null || true
systemctl daemon-reload
systemctl enable rtbh-bird >/dev/null

echo "==> 5/8 Salin aplikasi ke $APP_DIR"
install -d -m 0755 "$APP_DIR"
rsync -rlpt --delete \
    --exclude='.git/' --exclude='.venv/' --exclude='__pycache__/' --exclude='*.pyc' \
    --exclude='.hermes/' --exclude='Bootstrap-Admin-Template/' --exclude='.DS_Store' \
    "$SOURCE_DIR/" "$APP_DIR/"

echo "==> 6/8 Virtualenv + dependensi"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install -q --upgrade pip
"$APP_DIR/.venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"

echo "==> 7/8 Unit worker (gunicorn :5000)"
install -m 0644 /dev/stdin /etc/systemd/system/rtbh-app.service <<'EOF'
[Unit]
Description=RTBH NMS API + worker (headless)
After=network.target postgresql.service
Wants=postgresql.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/rtbh-app
EnvironmentFile=/etc/default/rtbh-app
ExecStart=/opt/rtbh-app/.venv/bin/gunicorn --worker-class gthread --workers 1 --threads 4 --timeout 180 --bind 127.0.0.1:5000 wsgi:app
Restart=on-failure
RestartSec=5s
UMask=0027
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable rtbh-app >/dev/null
systemctl restart rtbh-bird
systemctl restart rtbh-app
sleep 5
guard_dns

if [ "$FRESH_DB" -eq 1 ]; then
    echo "==> 7a/8 Data awal RTBH (server baru: bersih)"
    # Instalasi baru = netral: tanpa blokir, tanpa peer BGP, tanpa log.
    # Yang dipertahankan hanya whitelist pelindung: IP bogon (RFC 5735/6890,
    # private, CGNAT, dokumentasi, multicast/reserved) + daftar ASN tepercaya.
    # Skema dibuat oleh aplikasi saat start (ensure_schema) sehingga blok ini
    # dijalankan setelah rtbh-app restart.
    su - postgres -c "psql -v ON_ERROR_STOP=1 -d rtbh_db" <<'SQL' >/dev/null
TRUNCATE TABLE blackhole_sources, blackholes, bgp_peers, system_logs, stats_history RESTART IDENTITY;
DELETE FROM whitelist;
DELETE FROM whitelist_asn;
INSERT INTO whitelist (prefix, reason) VALUES
    ('0.0.0.0/8',        'bogon'),
    ('10.0.0.0/8',       'bogon'),
    ('100.64.0.0/10',    'bogon'),
    ('127.0.0.0/8',      'bogon'),
    ('169.254.0.0/16',   'bogon'),
    ('172.16.0.0/12',    'bogon'),
    ('192.0.0.0/24',     'bogon'),
    ('192.0.2.0/24',     'bogon'),
    ('192.168.0.0/16',   'bogon'),
    ('198.18.0.0/15',    'bogon'),
    ('198.51.100.0/24',  'bogon'),
    ('203.0.113.0/24',   'bogon'),
    ('224.0.0.0/4',      'bogon'),
    ('240.0.0.0/4',      'bogon'),
    ('::/128',           'bogon'),
    ('::1/128',          'bogon'),
    ('100::/64',         'bogon'),
    ('2001:10::/28',     'bogon'),
    ('2001:db8::/32',    'bogon'),
    ('fc00::/7',         'bogon'),
    ('fe80::/10',        'bogon'),
    ('ff00::/8',         'bogon')
ON CONFLICT (prefix) DO NOTHING;
INSERT INTO whitelist_asn (asn, note) VALUES
    (13335,  'Cloudflare'),
    (15169,  'Google'),
    (20940,  'Akamai'),
    (32934,  'Meta')
ON CONFLICT (asn) DO NOTHING;
SQL
    WL=$(su - postgres -c "psql -tAc \"SELECT count(*) FROM rtbh_db.whitelist\"" | tr -d ' ')
    ASN=$(su - postgres -c "psql -tAc \"SELECT count(*) FROM rtbh_db.whitelist_asn\"" | tr -d ' ')
    echo "    blackholes/peers/log kosong; whitelist ${WL} bogon + ${ASN} ASN bawaan"
fi

echo "==> 7b/8 Aktifkan RTBH di dashboard (config.json)"
DASH_CFG=/etc/dnstrust-admin/config.json
if [ -f "$DASH_CFG" ]; then
    python3 - "$DASH_CFG" "$ENV_FILE" <<'PYJSON'
import json, os, sys
path, token_file = sys.argv[1], sys.argv[2]
cfg = json.load(open(path))
cfg["rtbh_enabled"] = True
cfg["rtbh_api_url"] = cfg.get("rtbh_api_url") or "http://127.0.0.1:5000"
cfg["rtbh_token_file"] = token_file
json.dump(cfg, open(path + ".tmp", "w"), indent=2)
os.chmod(path + ".tmp", 0o640)  # berisi password_hash + session_key; jangan turun ke 0644
os.replace(path + ".tmp", path)
print("    dashboard:", {k: cfg[k] for k in ("rtbh_enabled", "rtbh_api_url", "rtbh_token_file")})
PYJSON
    systemctl try-restart dnstrust-admin-lite 2>/dev/null || true
else
    echo "    dashboard belum terpasang — lewati (pasang install-dashboard.sh lalu ulangi script ini)"
fi

echo "==> 8/8 Verifikasi"
systemctl is-active rtbh-app rtbh-bird postgresql | tr '\n' ' '; echo
PEER_COUNT=$(su - postgres -c "psql -tAc \"SELECT count(*) FROM rtbh_db.bgp_peers\"" 2>/dev/null | tr -d ' ' || true)
PEER_COUNT=${PEER_COUNT:-0}
BGP_PROTO=$(birdc -s /run/bird/bird.ctl show protocols 2>/dev/null | grep -c 'BGP' || true)
echo "    peer BGP di database: $PEER_COUNT, protokol BGP di BIRD: ${BGP_PROTO:-0}"
if [ "$FRESH_DB" -eq 1 ]; then
    su - postgres -c "psql -d rtbh_db -Atc \"SELECT 'blackholes='||count(*) FROM blackholes\"" 2>/dev/null
    su - postgres -c "psql -d rtbh_db -Atc \"SELECT 'whitelist='||count(*)||' (bogon)' FROM whitelist\"" 2>/dev/null
    su - postgres -c "psql -d rtbh_db -Atc \"SELECT 'whitelist_asn='||count(*) FROM whitelist_asn\"" 2>/dev/null
    su - postgres -c "psql -d rtbh_db -Atc \"SELECT 'logs='||count(*) FROM system_logs\"" 2>/dev/null
fi
printf '    token: %s\n' "$ENV_FILE"
if curl -sf http://127.0.0.1:5000/api/v1/health >/dev/null; then
    echo "    health API OK"
else
    echo "    !! health API gagal — cek: journalctl -u rtbh-app -n 40" >&2
fi

cat <<EOF

Selesai.

  API v1        : http://127.0.0.1:5000/api/v1 (header X-RTBH-Token)
  Token         : $ENV_FILE (RTBH_API_TOKEN)  — 0600, jangan di-commit
  BIRD          : /etc/bird/bird.conf + $BIRD_DIR/{prefix4,prefix6,peers}.conf
  Unit          : rtbh-app.service, rtbh-bird.service
  Dashboard     : otomatis diaktifkan (rtbh_enabled=true, api 127.0.0.1:5000, token file)

Langkah berikutnya:
  1. Panel ZetDNS > RTBH feeds: tambahkan feed (default konfigurasi awal sudah ada
     bila database direstore dari dump .46).
  2. Halaman RTBH peers: belum ada peer pada instalasi baru — tambahkan peer
     (mis. eBGP AS 152841, multihop sesuai jarak) sebelum mengharapkan sesi BGP.
  3. Router: izinkan neighbor $HOST_IP (IPv4/IPv6) dengan multihop=yes.
  4. birdc show protocols untuk memastikan sesi Established.
EOF
if [ -n "$ADMIN_TOKEN_HINT" ]; then
    echo "  Catatan: token dibuat baru — dashboard membaca berkas yang sama, tidak perlu disalin."
fi
