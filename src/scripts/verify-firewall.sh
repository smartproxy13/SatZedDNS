#!/bin/sh
# Verifikasi konfigurasi firewall host tanpa membuat instalasi mustahil.
#
# Masalah nyata di lapangan: /etc/nftables.conf bisa memuat `include` ke berkas
# yang sudah tidak ada (sisa instalasi lama). `nft -c` lalu gagal dan installer
# berhenti — padahal bila nftables.service tidak aktif, konfigurasi itu tidak
# dipakai sama sekali sehingga tidak ada aturan yang berisiko.
#
# Aturan:
#   - konfigurasi valid            -> exit 0, tanpa output
#   - tidak valid + service mati   -> PERINGATAN (berisi daftar file hilang), exit 0
#   - tidak valid + service aktif  -> ERROR, exit 1 (jangan biarkan host dengan
#                                     aturan firewall rusak setelah reload)
set -eu

CONFIG=${1:-/etc/nftables.conf}
NFT=${NFT:-/usr/sbin/nft}
SERVICE=${NFTABLES_SERVICE:-nftables.service}

[ -f "$CONFIG" ] || exit 0
command -v "$NFT" >/dev/null 2>&1 || {
    echo "PERINGATAN: $NFT tidak tersedia; verifikasi firewall dilewati." >&2
    exit 0
}

if out=$("$NFT" -c -f "$CONFIG" 2>&1); then
    exit 0
fi

printf '%s\n' "$out" >&2

missing=$(printf '%s\n' "$out" | sed -n 's/.*File not found: \(.*\)$/\1/p' | sort -u)
if [ -n "$missing" ]; then
    echo "PERINGATAN: $CONFIG memuat include yang tidak ada:" >&2
    printf '%s\n' "$missing" | while IFS= read -r path; do
        [ -n "$path" ] || continue
        printf '  - %s\n' "$path" >&2
    done
fi

if systemctl is-active --quiet "$SERVICE"; then
    echo "ERROR: $SERVICE aktif dan konfigurasinya tidak valid; instalasi dihentikan." >&2
    exit 1
fi

echo "PERINGATAN: $SERVICE tidak aktif, jadi konfigurasi firewall yang tidak valid tidak memblokir instalasi." >&2
echo "Perbaiki manual (hapus baris include yang menunjuk file hilang, atau buat file-nya)," >&2
echo "lalu uji ulang dengan: nft -c -f $CONFIG" >&2
exit 0
