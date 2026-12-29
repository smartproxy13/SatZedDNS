#!/bin/sh
# Sematkan sumber feed HaGeZi (hagezi/dns-blocklists via jsDelivr) ke commit
# tetap dan tulis SOURCE_SHA256. URL @latest bergerak; setelah dipin, update
# hanya terjadi saat script ini dijalankan lagi (commit baru + hash baru).
#
# Usage: pin-hagezi-feeds.sh [--sources DIR] [--commit SHA]
#   --sources DIR  direktori *.conf sumber (default /etc/unbound/blacklist-sources.d)
#   --commit SHA   commit GitHub hagezi/dns-blocklists (default: HEAD terbaru)
set -eu

SOURCES_DIR=${SOURCES_DIR:-/etc/unbound/blacklist-sources.d}
STATE_DIR=${SOURCES_STATE:-/var/lib/dnstrust/sources}
COMMIT=${HAGEZI_COMMIT:-}

usage() {
    cat <<'EOF'
Usage: pin-hagezi-feeds.sh [--sources DIR] [--commit SHA]

Menyematkan semua sumber dengan URL cdn.jsdelivr.net/gh/hagezi/dns-blocklists@*
ke commit tetap dan menulis SOURCE_SHA256 hasil unduhan. Cache ETag sumber
tersebut dihapus supaya fetch berikutnya mengunduh ulang dan memverifikasi hash.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --sources)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            SOURCES_DIR=$2
            shift 2
            ;;
        --commit)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            COMMIT=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'argumen tidak dikenal: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[ -d "$SOURCES_DIR" ] || { printf 'direktori sumber tidak ada: %s\n' "$SOURCES_DIR" >&2; exit 1; }
for command in curl sha256sum awk sed; do
    command -v "$command" >/dev/null 2>&1 || { printf 'command diperlukan: %s\n' "$command" >&2; exit 1; }
done

if [ -z "$COMMIT" ]; then
    COMMIT=$(curl -fsSL --max-time 30 "https://api.github.com/repos/hagezi/dns-blocklists/commits?per_page=1" \
        | sed -n 's/.*"sha"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{40\}\)".*/\1/p' | head -n 1)
fi
case "$COMMIT" in
    *[!0-9a-f]*) printf 'commit tidak valid: %s\n' "$COMMIT" >&2; exit 2 ;;
esac
[ "${#COMMIT}" -eq 40 ] || { printf 'commit harus 40 karakter hex: %s\n' "$COMMIT" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

changed=0
for conf in "$SOURCES_DIR"/*.conf; do
    [ -f "$conf" ] || continue
    url=$(sed -n 's/^SOURCE_URL=//p' "$conf" | head -n 1)
    case "$url" in
        https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@*) ;;
        *) continue ;;
    esac
    path=${url#https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@*/}
    name=$(sed -n 's/^SOURCE_NAME=//p' "$conf" | head -n 1)
    [ -n "$name" ] || name=$(basename "$conf" .conf)
    # Nama dipakai sebagai nama berkas sementara/ETag; batasi ke satu komponen aman.
    case "$name" in
        *[!a-z0-9_-]*)
            printf 'nama sumber tidak valid (%s) di %s; dilewati\n' "$name" "$conf" >&2
            continue
            ;;
    esac
    pinned="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@$COMMIT/$path"
    raw="$work/$name.raw"
    printf 'fetch %s (%s)...\n' "$name" "$pinned"
    if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 300 -o "$raw" "$pinned"; then
        printf 'GAGAL unduh %s; konfigurasi %s tidak diubah\n' "$pinned" "$conf" >&2
        continue
    fi
    [ -s "$raw" ] || { printf 'GAGAL: hasil unduhan kosong untuk %s\n' "$name" >&2; continue; }
    sha=$(sha256sum "$raw" | awk '{print $1}')
    tmp="$conf.tmp"
    grep -v -E '^(SOURCE_URL|SOURCE_SHA256)=' "$conf" > "$tmp"
    {
        printf 'SOURCE_URL=%s\n' "$pinned"
        printf 'SOURCE_SHA256=%s\n' "$sha"
    } >> "$tmp"
    chmod --reference="$conf" "$tmp" 2>/dev/null || true
    chown --reference="$conf" "$tmp" 2>/dev/null || true
    mv "$tmp" "$conf"
    rm -f "$STATE_DIR/$name.etag"
    printf 'pinned %s -> %s sha256=%s\n' "$name" "$COMMIT" "$sha"
    changed=$((changed + 1))
done

printf 'selesai: %d sumber dipin ke commit %s\n' "$changed" "$COMMIT"
[ "$changed" -gt 0 ] || { printf 'tidak ada sumber HaGeZi yang ditemukan di %s\n' "$SOURCES_DIR" >&2; exit 1; }
