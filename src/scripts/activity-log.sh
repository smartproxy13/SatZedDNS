#!/bin/sh
# Penulis event Activity log untuk proses di luar dashboard (systemd: update feed
# terjadwal, sinkronisasi Komdigi). Dashboard membaca berkas yang sama
# (activity-events.jsonl) lalu memangkasnya dengan retensi 24 jam.
#
# Format satu baris JSON per event; penulisan dilindungi flock pada <file>.lock
# supaya tidak bertabrakan dengan dashboard saat memangkas berkas.
ACTIVITY_LOG=${ACTIVITY_LOG:-/var/lib/dnstrust-admin-lite/activity-events.jsonl}

activity_event() {
    action=${1:-update_blacklist}
    status=${2:-success}
    message=${3:-}
    detail=${4:-}

    dir=$(dirname "$ACTIVITY_LOG")
    [ -d "$dir" ] || return 0

    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    nanos=$(date +%s%N 2>/dev/null || date +%s)
    id="$nanos-$$"

    escape() {
        printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
    }

    exec 6>>"$ACTIVITY_LOG.lock" 2>/dev/null || return 0
    flock -x 6 2>/dev/null || true
    printf '{"id":"%s","origin":"system","action":"%s","status":"%s","message":"%s","detail":"%s","started":"%s","finished":"%s"}\n' \
        "$id" "$(escape "$action")" "$(escape "$status")" "$(escape "$message")" \
        "$(escape "$detail")" "$ts" "$ts" >> "$ACTIVITY_LOG" 2>/dev/null || true
    flock -u 6 2>/dev/null || true
    exec 6>&-
    return 0
}
