#!/bin/sh
set -eu

test "$(id -u)" -eq 0 || {
    echo "uninstall.sh harus dijalankan sebagai root" >&2
    exit 1
}

ASSUME_YES=0
PURGE_RTBH=0
for arg in "$@"; do
    case "$arg" in
        --yes) ASSUME_YES=1 ;;
        --purge-rtbh) PURGE_RTBH=1 ;;
        *) echo "argumen tidak dikenal: $arg" >&2; exit 2 ;;
    esac
done

if test "$ASSUME_YES" -ne 1; then
    printf 'Ketik REMOVE DNS TRUST untuk melanjutkan penghapusan: '
    IFS= read -r answer
    test "$answer" = "REMOVE DNS TRUST" || {
        echo "dibatalkan" >&2
        exit 1
    }
fi

BACKUP=/var/backups/dnstrust-uninstall-$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0700 "$BACKUP"

# Data RTBH diselamatkan sebagai dump logis (bukan menyalin direktori cluster
# PostgreSQL mentah: ukurannya besar dan tidak bisa dipulihkan tanpa versi sama).
if command -v pg_dump >/dev/null 2>&1; then
    if su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='rtbh_db'\"" 2>/dev/null | grep -q 1; then
        if su - postgres -c "pg_dump -Fc rtbh_db" > "$BACKUP/rtbh_db.dump" 2>/dev/null; then
            echo "dump rtbh_db -> $BACKUP/rtbh_db.dump"
        else
            rm -f "$BACKUP/rtbh_db.dump"
            echo "PERINGATAN: gagal pg_dump rtbh_db" >&2
        fi
    fi
fi
for path in \
    /etc/unbound /var/lib/dnstrust /etc/default/unbound-blacklist-update \
    /var/lib/systemd/timers/stamp-unbound-blacklist-update.timer \
    /etc/nftables.conf /etc/ssh/sshd_config.d/99-dnstrust-clean.conf \
    /etc/systemd/resolved.conf.d/disable-stub.conf \
    /etc/dnstrust-admin /var/lib/dnstrust-admin /var/lib/dnstrust-admin-lite \
    /etc/systemd/system/dnstrust-unbound.service \
    /etc/systemd/system/unbound-blacklist-update.service \
    /etc/systemd/system/unbound-blacklist-update.timer \
    /etc/systemd/system/unbound-blacklist-update.timer.d \
    /etc/systemd/system/dnstrust-komdigi-sync.service \
    /etc/systemd/system/dnstrust-komdigi-sync.timer \
    /etc/systemd/system/dnstrust-komdigi-full.service \
    /etc/systemd/system/dnstrust-komdigi-full.timer \
    /etc/systemd/system/unbound-blacklist-manual.service \
    /etc/systemd/system/dnstrust-alias-resolver.service \
    /etc/systemd/system/dnstrust-admin.service \
    /etc/systemd/system/dnstrust-admin-collect.service \
    /etc/systemd/system/dnstrust-admin-collect.timer \
    /etc/systemd/system/dnstrust-admin-worker.service \
    /etc/systemd/system/dnstrust-admin-worker.path \
    /etc/default/rtbh-app /opt/rtbh-app /etc/bird \
    /etc/postgresql/17/main/conf.d/rtbh.conf \
    /etc/systemd/system/rtbh-app.service \
    /etc/systemd/system/rtbh-bird.service; do
    if test -e "$path"; then
        dest="$BACKUP/$(printf '%s' "$path" | tr '/' '_')"
        cp -a "$path" "$dest" 2>/dev/null || true
    fi
done

for unit in \
    dnstrust-admin.service dnstrust-admin-collect.timer \
    dnstrust-admin-worker.path dnstrust-unbound.service \
    unbound-blacklist-update.timer unbound-blacklist-update.service \
    unbound-blacklist-manual.service \
    dnstrust-komdigi-sync.timer dnstrust-komdigi-sync.service \
    dnstrust-komdigi-full.timer dnstrust-komdigi-full.service \
    dnstrust-alias-resolver.service nftables.service \
    rtbh-app.service rtbh-bird.service; do
    systemctl disable --now "$unit" 2>/dev/null || true
done

# Lepas alias loopback IP DNS publik (helper dihapus oleh rm -f di bawah).
if test -x /usr/local/libexec/dnstrust-alias-resolver; then
    /usr/local/libexec/dnstrust-alias-resolver stop >/dev/null 2>&1 || true
fi

# remove_path tidak menggagalkan seluruh uninstall bila sebuah path tidak bisa
# dihapus (mis. direktori data dipasang sebagai mount terpisah).
remove_path() {
    if test ! -e "$1"; then
        return 0
    fi
    if rm -rf "$1" 2>/dev/null; then
        return 0
    fi
    if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$1" 2>/dev/null; then
        umount "$1" 2>/dev/null && rmdir "$1" 2>/dev/null && return 0
        echo "PERINGATAN: $1 adalah mount point aktif; lepaskan manual lalu hapus." >&2
        return 0
    fi
    echo "PERINGATAN: gagal menghapus $1 (dilewati)." >&2
    return 0
}

rm -f \
    /usr/local/sbin/unbound /usr/local/sbin/unbound-checkconf \
    /usr/local/sbin/unbound-control /usr/local/sbin/update-dnstrust-blacklist \
    /usr/local/sbin/dnstrust-komdigi-sync \
    /usr/local/sbin/dnstrust-control /usr/local/sbin/verify-dnstrust-hot-remap \
    /usr/local/sbin/dnstrust-admin /usr/local/sbin/dnstrust-admin-lite \
    /usr/local/libexec/dnstrust-unbound \
    /usr/local/libexec/dnstrust-alias-resolver \
    /usr/local/libexec/dnstrust-activity.sh \
    /usr/local/bin/blcreate \
    /usr/local/lib/libcdb.so.1 /etc/default/unbound-blacklist-update \
    /etc/nftables.conf \
    /etc/ssh/sshd_config.d/99-dnstrust-clean.conf \
    /etc/systemd/resolved.conf.d/disable-stub.conf
remove_path /etc/dnstrust-admin
remove_path /var/lib/dnstrust-admin
remove_path /var/lib/dnstrust-admin-lite
remove_path /var/lib/dnstrust
rm -f /etc/systemd/system/dnstrust-*.service \
    /etc/systemd/system/dnstrust-*.timer \
    /etc/systemd/system/dnstrust-*.path \
    /etc/systemd/system/unbound-blacklist-update.service \
    /etc/systemd/system/unbound-blacklist-update.timer \
    /etc/systemd/system/unbound-blacklist-manual.service
# Drop-in jadwal dari dashboard + stamp Persistent=true lama ikut dibersihkan,
# kalau tidak sisa jadwalnya tertinggal setelah uninstall.
rm -rf /etc/systemd/system/unbound-blacklist-update.timer.d
rm -f /var/lib/systemd/timers/stamp-unbound-blacklist-update.timer
remove_path /etc/unbound

# --- RTBH NMS (native) -----------------------------------------------------
# Unit, kode aplikasi, token, konfigurasi BIRD, dan tuning PostgreSQL ikut
# dibersihkan. Data DB diselamatkan sebagai dump di $BACKUP sebelum ini.
rm -f /etc/systemd/system/rtbh-app.service /etc/systemd/system/rtbh-bird.service
remove_path /opt/rtbh-app
rm -f /etc/default/rtbh-app
remove_path /etc/bird
rm -rf /run/bird 2>/dev/null || true
rm -f /var/log/bird.log /var/log/bird.log.1 2>/dev/null || true
rm -f /etc/postgresql/17/main/conf.d/rtbh.conf
if test "$PURGE_RTBH" -eq 1; then
    su - postgres -c "psql -tAc \"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='rtbh_db'\"" >/dev/null 2>&1 || true
    su - postgres -c "dropdb --if-exists rtbh_db" >/dev/null 2>&1 || true
    su - postgres -c "psql -tAc \"DROP ROLE IF EXISTS rtbh_user; DROP ROLE IF EXISTS rtbh_ro;\"" >/dev/null 2>&1 || true
    echo "database & role RTBH dihapus (--purge-rtbh)"
else
    echo "database rtbh_db dibiarkan; tambahkan --purge-rtbh untuk menghapusnya"
fi
# Kembalikan unit BIRD bawaan paket (installer me-mask-nya agar tidak dobel).
systemctl unmask bird 2>/dev/null || true
systemctl restart postgresql 2>/dev/null || true

userdel dnstrust-admin 2>/dev/null || true
userdel dnstrust 2>/dev/null || true
systemctl daemon-reload
systemctl restart systemd-resolved.service 2>/dev/null || true
systemctl reload ssh.service 2>/dev/null || true

echo "DNS Trust, dashboard, dan RTBH dihapus. Backup (termasuk dump rtbh_db bila ada): $BACKUP"
