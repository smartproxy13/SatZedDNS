#!/bin/sh
set -eu

test "$(id -u)" -eq 0 || {
    echo "uninstall.sh harus dijalankan sebagai root" >&2
    exit 1
}

if test "${1:-}" != "--yes"; then
    printf 'Ketik REMOVE DNS TRUST untuk melanjutkan penghapusan: '
    IFS= read -r answer
    test "$answer" = "REMOVE DNS TRUST" || {
        echo "dibatalkan" >&2
        exit 1
    }
fi

BACKUP=/var/backups/dnstrust-uninstall-$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0700 "$BACKUP"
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
    /etc/systemd/system/unbound-blacklist-manual.service \
    /etc/systemd/system/dnstrust-alias-resolver.service \
    /etc/systemd/system/dnstrust-admin.service \
    /etc/systemd/system/dnstrust-admin-collect.service \
    /etc/systemd/system/dnstrust-admin-collect.timer \
    /etc/systemd/system/dnstrust-admin-worker.service \
    /etc/systemd/system/dnstrust-admin-worker.path \
    /etc/default/rtbh-app /opt/rtbh-app /etc/bird \
    /var/lib/postgresql/17/main/base \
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

userdel dnstrust-admin 2>/dev/null || true
userdel dnstrust 2>/dev/null || true
systemctl daemon-reload
systemctl restart systemd-resolved.service 2>/dev/null || true
systemctl reload ssh.service 2>/dev/null || true

echo "DNS Trust dan dashboard dihapus. Backup konfigurasi: $BACKUP"
