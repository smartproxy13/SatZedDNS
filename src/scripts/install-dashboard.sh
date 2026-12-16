#!/bin/sh
set -eu

test "$(id -u)" -eq 0 || {
    echo "install.sh harus dijalankan sebagai root" >&2
    exit 1
}

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BUNDLE_DIR=${1:-"$SCRIPT_DIR"}
ARTIFACT_ROOT=$BUNDLE_DIR/src

artifact_path() {
    name=$1
    for dir in bin scripts systemd etc/unbound etc; do
        if [ -f "$ARTIFACT_ROOT/$dir/$name" ]; then
            printf '%s/%s/%s\n' "$ARTIFACT_ROOT" "$dir" "$name"
            return 0
        fi
    done
    return 1
}

DASHBOARD_HEALTH_URL=${DASHBOARD_HEALTH_URL:-}
BACKUP_DIR=/var/backups/dnstrust-admin-lite-preinstall-$(date -u +%Y%m%dT%H%M%SZ)
TLS_DIR=/etc/dnstrust-admin/tls
TLS_CERT=$TLS_DIR/server.crt
TLS_KEY=$TLS_DIR/server.key

for file in dnstrust-admin-lite dnstrust-admin-lite.service config.json rpz.safesearch; do
    test -s "$(artifact_path "$file")" || {
        echo "artifact tidak ditemukan: $file" >&2
        exit 1
    }
done

install -d -m 0700 "$BACKUP_DIR"
for file in \
    /etc/unbound/unbound.conf \
    /etc/unbound/whitelist.conf \
    /etc/unbound/acl.conf \
    /etc/unbound/hosts.conf \
    /etc/unbound/forwarder.conf \
    /etc/unbound/safesearch.conf \
    /etc/unbound/rpz.safesearch \
    /etc/unbound/module-config.conf \
    /etc/unbound/module-config-ecs.conf \
    /etc/unbound/ratelimit.conf \
    /etc/dnstrust-admin/config.json \
    /etc/systemd/system/unbound-blacklist-update.timer.d/dashboard.conf \
    /var/lib/systemd/timers/stamp-unbound-blacklist-update.timer \
    "$TLS_CERT" \
    "$TLS_KEY"; do
    if test -f "$file"; then
        cp -a "$file" "$BACKUP_DIR/$(printf '%s' "$file" | tr '/' '_')"
    fi
done

install -d -o root -g root -m 0750 /var/lib/dnstrust-admin /var/lib/dnstrust-admin-lite
install -o root -g root -m 0755 "$(artifact_path dnstrust-admin-lite)" /usr/local/sbin/dnstrust-admin-lite

# Config: pertahankan nilai lama, field baru diisi default oleh binary.
if test ! -f /etc/dnstrust-admin/config.json; then
    install -d -o root -g root -m 0750 /etc/dnstrust-admin
    install -o root -g root -m 0640 "$(artifact_path config.json)" /etc/dnstrust-admin/config.json
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl diperlukan untuk HTTPS otomatis" >&2
    exit 1
fi
install -d -o root -g root -m 0750 "$TLS_DIR"
if test ! -s "$TLS_CERT" || test ! -s "$TLS_KEY"; then
    san='DNS:localhost,IP:127.0.0.1'
    for ip in $(hostname -I 2>/dev/null || true); do
        case "$ip" in
            *.*) san="$san,IP:$ip" ;;
            *:*) san="$san,IP:$ip" ;;
        esac
    done
    openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
        -keyout "$TLS_KEY" \
        -out "$TLS_CERT" \
        -subj "/CN=dns-admin" \
        -addext "subjectAltName=$san" >/dev/null 2>&1
    chmod 0640 "$TLS_KEY"
    chmod 0644 "$TLS_CERT"
fi

config_tmp=$(mktemp)
sed \
    -e 's|\("tls_cert_file"[[:space:]]*:[[:space:]]*\)"[^"]*"|\1"/etc/dnstrust-admin/tls/server.crt"|' \
    -e 's|\("tls_key_file"[[:space:]]*:[[:space:]]*\)"[^"]*"|\1"/etc/dnstrust-admin/tls/server.key"|' \
    /etc/dnstrust-admin/config.json > "$config_tmp"
/usr/local/sbin/dnstrust-admin-lite -config "$config_tmp" validate-config >/dev/null
install -o root -g root -m 0640 "$config_tmp" /etc/dnstrust-admin/config.json
rm -f "$config_tmp"

install -o root -g root -m 0644 \
    "$(artifact_path dnstrust-admin-lite.service)" /etc/systemd/system/dnstrust-admin-lite.service

# Upgrade dashboard-only tetap harus membawa unit timer terbaru: unit lama memakai
# Persistent=true yang stamp-nya membuat jadwal hilang setelah boot (timer jadi
# active (elapsed), NextElapseUSecMonotonic=infinity).
if timer_unit=$(artifact_path unbound-blacklist-update.timer); then
    install -o root -g root -m 0644 "$timer_unit" /etc/systemd/system/unbound-blacklist-update.timer
    rm -f /var/lib/systemd/timers/stamp-unbound-blacklist-update.timer
fi

# Unit dashboard lama (service penuh, collector 1 menit, worker path) sudah tidak
# dipakai — lite punya sampler metrik sendiri. Dibersihkan supaya tidak ada unit
# mati yang tertinggal di host.
for stale in dnstrust-admin.service dnstrust-admin-collect.timer \
             dnstrust-admin-collect.service dnstrust-admin-worker.path \
             dnstrust-admin-worker.service; do
    systemctl disable --now "$stale" 2>/dev/null || true
    rm -f "/etc/systemd/system/$stale"
done

systemctl daemon-reload
systemctl enable dnstrust-admin-lite.service
# `enable --now` TIDAK merestart service yang sudah aktif: binary baru terpasang
# tapi proses lama tetap jalan (aset web ikut ter-embed, jadi UI tetap versi
# lama). Restart eksplisit supaya kode yang dipasang benar-benar aktif.
systemctl restart dnstrust-admin-lite.service
if timer_unit=$(artifact_path unbound-blacklist-update.timer); then
    systemctl restart unbound-blacklist-update.timer
    if systemctl show unbound-blacklist-update.timer -p NextElapseUSecMonotonic --value | grep -qi 'infinity'; then
        echo "WARN: timer belum punya jadwal berikutnya; memicu satu update untuk membentuk basis jadwal." >&2
        systemctl start --no-block unbound-blacklist-update.service
    fi
fi

sleep 1
systemctl is-active --quiet dnstrust-admin-lite.service
systemctl is-active --quiet dnstrust-unbound.service
if test -n "$DASHBOARD_HEALTH_URL"; then
    curl --insecure --silent --show-error --fail --max-time 5 "$DASHBOARD_HEALTH_URL/login" >/dev/null
fi

printf 'DNS Trust Admin Lite installed. Backup: %s\n' "$BACKUP_DIR"
