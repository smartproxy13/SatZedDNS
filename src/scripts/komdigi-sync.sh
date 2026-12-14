#!/bin/sh
# Sinkronisasi daftar blokir Komdigi lewat AXFR zona RPZ.
#
# Alur:
#   1. query SOA setiap master (tanpa AXFR) → serial + RTT per master
#   2. serial tidak berubah? selesai (tanpa unduh apa pun)
#   3. serial berubah → AXFR dari master pertama yang menjawab, ambil apex saja
#      (wildcard `*.domain` dibuang karena CDB mencocokkan sufiks)
#   4. serahkan ke update-blacklist.sh --ingest=komdigi --build-only untuk
#      validasi (TLD IANA, shrink guard) + blcreate + hot-remap
#
# Tidak ada jalur HTTP: satu-satunya sumber adalah AXFR ke master BIND9.
set -eu

PATH=${PATH_OVERRIDE:-/etc/unbound/tool:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}
export PATH

DBDIR=${DBDIR:-/var/lib/dnstrust}
STATE=${STATE_DIR:-$DBDIR/sources}
MASTERS_FILE=${KOMDIGI_MASTERS_FILE:-/etc/unbound/komdigi-masters.conf}
ZONE=${KOMDIGI_ZONE:-trustpositifkominfo}
# Nama variabel sengaja BUKAN LOCK_FILE: variabel itu dipakai
# update-blacklist.sh, dan menimpa nilai yang diekspor membuat anak proses
# menunggu lock yang justru dipegang script ini (deadlock).
SYNC_LOCK=${KOMDIGI_LOCK:-/etc/unbound/run/komdigi-sync.lock}
UPDATE_SCRIPT=${UPDATE_SCRIPT:-/usr/local/sbin/update-dnstrust-blacklist}
DIG=${DIG:-dig}
MIN_DOMAINS=${KOMDIGI_MIN_DOMAINS:-9000000}
AXFR_TIMEOUT=${KOMDIGI_AXFR_TIMEOUT:-300}
PERMIT_TIMEOUT=${KOMDIGI_PERMIT_TIMEOUT:-8}
DEGRADED_AFTER=${KOMDIGI_DEGRADED_AFTER:-3}
# ixfr: ambil delta bila salinan dasar tersedia (master otomatis menjawab AXFR
# penuh bila journal delta tidak ada). axfr: selalu tarik zona penuh.
TRANSFER=${KOMDIGI_TRANSFER:-ixfr}
DEFAULT_MASTERS="139.255.196.202 182.23.79.202"

# Event Activity log (lib dipasang installer bersama update-blacklist.sh).
ACTIVITY_LIB=${ACTIVITY_LIB:-/usr/local/libexec/dnstrust-activity.sh}
if [ -r "$ACTIVITY_LIB" ]; then
    # shellcheck disable=SC1090
    . "$ACTIVITY_LIB"
else
    activity_event() { :; }
fi

META="$STATE/komdigi.meta"
MASTERS_STATUS="$STATE/komdigi.masters"
SERIAL_FILE="$STATE/komdigi.serial"
APPLIED_SERIAL="$STATE/komdigi.applied_serial"
APPLIED_SHA="$STATE/komdigi.applied_sha256"
APPLIED_AT="$STATE/komdigi.applied_at"
FAILCOUNT="$STATE/komdigi.failcount"
INGEST="$STATE/komdigi.ingest"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

mkdir -p "$STATE" "$(dirname "$SYNC_LOCK")"
exec 8>"$SYNC_LOCK"
if ! flock -n 8; then
    log "sync Komdigi sudah berjalan, keluar"
    exit 0
fi

masters=""
if [ -n "${KOMDIGI_MASTERS:-}" ]; then
    masters=$(printf '%s' "$KOMDIGI_MASTERS" | tr ',;' '  ')
elif [ -s "$MASTERS_FILE" ]; then
    masters=$(sed -e 's/#.*$//' -e 's/[[:space:]]*$//' "$MASTERS_FILE" | awk 'NF {print $1}' | tr '\n' ' ')
fi
[ -n "$(printf '%s' "$masters" | tr -d '[:space:]')" ] || masters=$DEFAULT_MASTERS

cleanup() {
    rm -f "$INGEST.tmp" "$INGEST.tmp.sorted" "$STATE/.soa.err" "$STATE/.apex.pending" \
        "$STATE/.xfer.all" "$STATE/.xfer.del" "$STATE/.xfer.add" "$STATE/.xfer.soa" \
        "$STATE/.xfer.soa.rec" 2>/dev/null || true
}
trap cleanup EXIT

soa_serial() { # $1=master -> prints serial (kosong bila gagal)
    "$DIG" +time=3 +tries=1 @"$1" "$ZONE" SOA 2>/dev/null \
        | awk '$4=="SOA" && $7 ~ /^[0-9]+$/ {print $7; exit}'
}

soa_rtt() { # $1=master -> ms
    "$DIG" +time=3 +tries=1 @"$1" "$ZONE" SOA 2>/dev/null \
        | awk '/Query time:/ {print $4; exit}'
}

# Uji izin AXFR dengan biaya kecil: baca sampai record SOA pertama lalu putus.
# Jangan memakai `head`, karena tiga baris pertama dig adalah header komentar
# (`; <<>> DiG`, `;; global options`) sehingga izin AXFR yang sah terlihat gagal.
axfr_permit() { # $1=master -> 1/0
    timeout "$PERMIT_TIMEOUT" "$DIG" +noidnout +time=3 +tries=1 @"$1" "$ZONE" AXFR 2>/dev/null \
        | grep -m1 -q "IN[[:space:]]*SOA"
}

write_meta() { # pasangan key=value lewat argumen
    tmp="$META.tmp"
    : > "$tmp"
    for line in "$@"; do
        printf '%s\n' "$line" >> "$tmp"
    done
    mv "$tmp" "$META"
}

bump_failure() { # $1=result, $2=pesan ; selalu exit 1
    count=0
    [ -s "$FAILCOUNT" ] && count=$(sed -n '1p' "$FAILCOUNT" | tr -cd '0-9')
    [ -n "$count" ] || count=0
    count=$((count + 1))
    printf '%s\n' "$count" > "$FAILCOUNT"
    status=failed
    [ "$count" -ge "$DEGRADED_AFTER" ] && status=degraded
    serial_seen=""
    [ -s "$SERIAL_FILE" ] && serial_seen=$(sed -n '1p' "$SERIAL_FILE")
    applied=""
    [ -s "$APPLIED_SERIAL" ] && applied=$(sed -n '1p' "$APPLIED_SERIAL")
    write_meta \
        "serial=${serial_seen:-unknown}" \
        "applied_serial=${applied:-unknown}" \
        "master=unknown" \
        "mode=axfr" \
        "result=$1" \
        "status=$status" \
        "failures=$count" \
        "message=$2" \
        "finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    log "GAGAL ($1): $2 (kegagalan berturut-turut: $count)"
    activity_event komdigi_sync error "$1: $2" "kegagalan=$count master=${chosen:-unknown}"
    exit 1
}

status_lines=""
chosen=""
chosen_serial=""
chosen_rtt=""
any_soa=0

for master in $masters; do
    serial=$(soa_serial "$master" || true)
    rtt=$(soa_rtt "$master" || true)
    if [ -n "$serial" ]; then
        any_soa=1
        [ -n "$chosen" ] || { chosen=$master; chosen_serial=$serial; chosen_rtt=$rtt; }
        soa_ok=1
    else
        soa_ok=0
        serial=""
        rtt=""
    fi
    status_lines="$status_lines$master|$soa_ok|${serial:-}|${rtt:-}|pending|0|0|$(date -u +%Y-%m-%dT%H:%M:%SZ)|
"
done

[ "$any_soa" -eq 1 ] || bump_failure probe-failed "tidak ada master yang menjawab SOA $ZONE"

log "SOA $ZONE: serial=$chosen_serial master=$chosen (rtt ${chosen_rtt:-?} ms)"

previous=""
[ -s "$SERIAL_FILE" ] && previous=$(sed -n '1p' "$SERIAL_FILE")
applied_serial=""
[ -s "$APPLIED_SERIAL" ] && applied_serial=$(sed -n '1p' "$APPLIED_SERIAL")

if [ "$chosen_serial" = "$previous" ] && [ "$chosen_serial" = "$applied_serial" ]; then
    # Isi sudah terpasang. Tetap uji izin AXFR semua master supaya status kedua IP
    # terlihat di dashboard, tanpa mentransfer zona penuh.
    final=""
    for master in $masters; do
        permit=0
        axfr_permit "$master" && permit=1
        line=$(printf '%s\n' "$status_lines" | awk -F'|' -v m="$master" -v p="$permit" '$1==m {print $2"|"$3"|"$4"|"p; exit}')
        soa_ok=$(printf '%s' "$line" | cut -d'|' -f1)
        serial=$(printf '%s' "$line" | cut -d'|' -f2)
        rtt=$(printf '%s' "$line" | cut -d'|' -f3)
        final="$final$master|$soa_ok|$serial|$rtt|$permit|0|0|$(date -u +%Y-%m-%dT%H:%M:%SZ)|
"
    done
    printf '%s' "$final" | sed '/^$/d' > "$MASTERS_STATUS"
    rm -f "$MASTERS_STATUS.tmp"
    printf '%s\n' "0" > "$FAILCOUNT"
    sha=$(sed -n '1p' "$APPLIED_SHA" 2>/dev/null || true)
    write_meta \
        "serial=$chosen_serial" \
        "applied_serial=$chosen_serial" \
        "master=$chosen" \
        "mode=axfr" \
        "result=serial-unchanged" \
        "status=ok" \
        "failures=0" \
        "domains=$(wc -l < "$STATE/komdigi.list" 2>/dev/null || echo 0)" \
        "sha256=${sha:-}" \
        "finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    log "serial tidak berubah ($chosen_serial), tidak ada transfer"
    exit 0
fi

# ---- Transfer: IXFR bila punya salinan dasar, AXFR bila belum / diminta ----
# IXFR memakai serial yang kita pegang (applied) sebagai titik awal. Bila master
# tidak punya journal delta untuk serial itu, jawabannya otomatis berupa AXFR
# penuh (RFC 1995) — jalur itu tetap ditangani di bawah.
APEX="$STATE/komdigi.apex"
transfer_mode=$TRANSFER
if [ "$transfer_mode" = "ixfr" ]; then
    case "$applied_serial" in
        ''|*[!0-9]*) transfer_mode=axfr ;;
    esac
    [ -s "$APEX" ] || transfer_mode=axfr
    [ "$transfer_mode" = "ixfr" ] || log "IXFR dilewati (salinan dasar belum ada / serial dasar tidak valid), memakai AXFR"
fi

counted="$INGEST.count"
all_names="$STATE/.xfer.all"
del_names="$STATE/.xfer.del"
add_names="$STATE/.xfer.add"
soa_count_file="$STATE/.xfer.soa"

for master in $masters; do
    serial=$(soa_serial "$master" || true)
    [ -n "$serial" ] || continue
    rm -f "$all_names" "$del_names" "$add_names" "$soa_count_file"
    # awk hanya membuat file tujuan saat ada baris yang ditulis; sentuh dulu supaya
    # `cat` pada daftar tambah yang kosong (delta tanpa penambahan) tidak gagal.
    : > "$all_names"; : > "$del_names"; : > "$add_names"

    if [ "$transfer_mode" = "ixfr" ]; then
        log "IXFR $ZONE dari $master (dari serial $applied_serial ke $serial)"
        query="IXFR=$applied_serial"
        started=$(date +%s)
        "$DIG" +noidnout +time=5 +tries=1 @"$master" "$ZONE" "$query" 2>"$STATE/.soa.err" \
            | awk -v suffix=".$ZONE." -v allf="$all_names" -v delf="$del_names" -v addf="$add_names" -v soaf="$soa_count_file" '
                $4=="SOA" { soa++; next }
                $4=="CNAME" {
                    records++
                    d=tolower($1)
                    if (d ~ /^\*/) next
                    if (length(d) > length(suffix) && substr(d, length(d)-length(suffix)+1) == suffix) {
                        d=substr(d, 1, length(d)-length(suffix))
                    }
                    if (d == "") next
                    print d >> allf
                    if (soa >= 1) {
                        # SOA ke-1,3,5... membuka daftar HAPUS; SOA ke-2,4... membuka daftar TAMBAH.
                        if (soa % 2 == 1) print d >> delf
                        else print d >> addf
                    }
                }
                END { printf "%d\n", soa+0 > soaf; printf "%d\n", records+0 > (soaf ".rec") }
            '
    else
        log "AXFR $ZONE dari $master (serial $serial)"
        started=$(date +%s)
        "$DIG" +noidnout +time=5 +tries=1 @"$master" "$ZONE" AXFR 2>"$STATE/.soa.err" \
            | awk -v suffix=".$ZONE." -v allf="$all_names" -v soaf="$soa_count_file" '
                $4=="SOA" { soa++ }
                $4=="CNAME" {
                    records++
                    d=tolower($1)
                    if (d ~ /^\*/) next
                    if (length(d) > length(suffix) && substr(d, length(d)-length(suffix)+1) == suffix) {
                        d=substr(d, 1, length(d)-length(suffix))
                    }
                    if (d != "") print d >> allf
                }
                END { printf "%d\n", soa+0 > soaf; printf "%d\n", records+0 > (soaf ".rec") }
            '
    fi

    if [ -s "$STATE/.soa.err" ] && grep -qiE "failed|refused|timed out|communications error" "$STATE/.soa.err"; then
        log "transfer dari $master melaporkan error: $(tr '\n' ' ' < "$STATE/.soa.err" | cut -c1-200)"
        continue
    fi
    soa_seen=$(sed -n '1p' "$soa_count_file" 2>/dev/null | tr -cd '0-9')
    [ -n "$soa_seen" ] || soa_seen=0
    finished=$(date +%s)
    if [ ! -s "$all_names" ]; then
        log "transfer dari $master tidak menghasilkan record, master dilewati"
        continue
    fi

    if [ "$transfer_mode" = "ixfr" ] && [ "$soa_seen" -ge 3 ]; then
        # Jawaban benar-benar delta: terapkan hapus/tambah ke salinan dasar.
        deletes=$(wc -l < "$del_names" 2>/dev/null || echo 0)
        adds=$(wc -l < "$add_names" 2>/dev/null || echo 0)
        log "IXFR selesai: soa=$soa_seen hapus=$deletes tambah=$adds detik=$((finished - started))"
        records=$adds
        if [ -s "$del_names" ]; then
            if ! awk 'FILENAME==ARGV[1] { del[$0]=1; next } !($0 in del) { print }' \
                    "$del_names" "$APEX" > "$INGEST.tmp"; then
                log "penerapan delta IXFR gagal, master $master dilewati"
                rm -f "$INGEST.tmp"
                continue
            fi
        else
            cp "$APEX" "$INGEST.tmp"
        fi
        if [ -s "$add_names" ]; then
            cat "$add_names" >> "$INGEST.tmp"
        fi
    else
        # AXFR penuh (termasuk fallback dari IXFR): salinan dasar diganti total.
        records=$(sed -n '1p' "$soa_count_file.rec" 2>/dev/null | tr -cd '0-9')
        [ -n "$records" ] || records=0
        log "AXFR selesai: soa=$soa_seen records=$records detik=$((finished - started))"
        cp "$all_names" "$INGEST.tmp"
    fi

    LC_ALL=C sort -u "$INGEST.tmp" > "$INGEST.tmp.sorted"
    rm -f "$INGEST.tmp"
    domains=$(wc -l < "$INGEST.tmp.sorted")
    if [ "$domains" -lt "$MIN_DOMAINS" ]; then
        log "jumlah domain $domains < minimum $MIN_DOMAINS, master $master diabaikan"
        rm -f "$INGEST.tmp.sorted"
        continue
    fi
    # Guard penyusutan: delta yang salah terap bisa menghapus sebagian besar daftar.
    if [ -s "$APEX" ]; then
        previous_apex=$(wc -l < "$APEX")
        minimum_apex=$((previous_apex * 95 / 100))
        if [ "$domains" -lt "$minimum_apex" ] && [ "$previous_apex" -ge "$MIN_DOMAINS" ]; then
            log "hasil transfer menyusut $previous_apex -> $domains (<95%), master $master diabaikan"
            rm -f "$INGEST.tmp.sorted"
            continue
        fi
    fi
    mv "$INGEST.tmp.sorted" "$INGEST"
    # Salinan dasar untuk IXFR berikutnya hanya dipromosikan setelah build sukses.
    cp "$INGEST" "$STATE/.apex.pending"
    chosen=$master
    chosen_serial=$serial
    axfr_seconds=$((finished - started))
    break
done

rm -f "$all_names" "$del_names" "$add_names" "$soa_count_file" "$soa_count_file.rec"

[ -s "$INGEST" ] || bump_failure axfr-failed "transfer IXFR/AXFR gagal di semua master"

sha=$(sha256sum "$INGEST" | awk '{print $1}')
domains=$(wc -l < "$INGEST")
previous_sha=$(sed -n '1p' "$APPLIED_SHA" 2>/dev/null || true)

final=""
for master in $masters; do
    line=$(printf '%s\n' "$status_lines" | awk -F'|' -v m="$master" '$1==m {print $2"|"$3"|"$4; exit}')
    soa_ok=$(printf '%s' "$line" | cut -d'|' -f1)
    serial=$(printf '%s' "$line" | cut -d'|' -f2)
    rtt=$(printf '%s' "$line" | cut -d'|' -f3)
    if [ "$master" = "$chosen" ]; then
        final="$final$master|${soa_ok:-1}|${serial:-$chosen_serial}|${rtt:-}|1|1|${axfr_seconds:-0}|$(date -u +%Y-%m-%dT%H:%M:%SZ)|
"
    else
        permit=0
        axfr_permit "$master" && permit=1
        final="$final$master|${soa_ok:-0}|${serial:-}|${rtt:-}|$permit|0|0|$(date -u +%Y-%m-%dT%H:%M:%SZ)|
"
    fi
done
printf '%s' "$final" | sed '/^$/d' > "$MASTERS_STATUS"
rm -f "$MASTERS_STATUS.tmp" "$counted"

printf '%s\n' "$chosen_serial" > "$SERIAL_FILE"

log "sha daftar=$sha applied=${previous_sha:-<belum ada>}"
if [ -n "$previous_sha" ] && [ "$sha" = "$previous_sha" ]; then
    printf '%s\n' "0" > "$FAILCOUNT"
    [ -s "$STATE/.apex.pending" ] && mv "$STATE/.apex.pending" "$APEX"
    write_meta \
        "serial=$chosen_serial" \
        "applied_serial=$chosen_serial" \
        "master=$chosen" \
        "mode=axfr" \
        "transfer=$transfer_mode" \
        "records=$records" \
        "domains=$domains" \
        "sha256=$sha" \
        "result=content-unchanged" \
        "status=ok" \
        "failures=0" \
        "finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    rm -f "$INGEST"
    log "isi zona sama dengan yang terpasang (serial $chosen_serial), build dilewati"
    activity_event komdigi_sync success "Komdigi serial $chosen_serial (isi sama, $transfer_mode)" \
        "master=$chosen transfer=$transfer_mode domains=$domains"
    exit 0
fi

log "menyerahkan $domains domain ke update-blacklist.sh (ingest)"
cache_file="$STATE/komdigi.list"
cache_before=$(stat -c %Y "$cache_file" 2>/dev/null || echo 0)
if DBDIR="$DBDIR" "$UPDATE_SCRIPT" --ingest=komdigi --build-only; then
    # Exit 0 belum membuktikan daftar terpasang: update-blacklist.sh juga keluar 0
    # saat lock dipegang proses lain ("update already running") tanpa menjalankan
    # ingest. Tanpa pemeriksaan ini applied_sha256 terisi padahal CDB tidak berubah,
    # dan siklus berikutnya (serial sama) akan melewati build selamanya.
    cache_after=$(stat -c %Y "$cache_file" 2>/dev/null || echo 0)
    cache_count=0
    [ -f "$cache_file" ] && cache_count=$(wc -l < "$cache_file" 2>/dev/null || echo 0)
    [ -n "$cache_count" ] || cache_count=0
    if [ "$cache_after" -le "$cache_before" ] || [ "$cache_count" -lt "$MIN_DOMAINS" ]; then
        bump_failure build-not-applied "update-blacklist.sh keluar 0 tetapi cache tidak diperbarui (mungkin update lain sedang berjalan)"
    fi
    printf '%s\n' "$chosen_serial" > "$APPLIED_SERIAL"
    printf '%s\n' "$sha" > "$APPLIED_SHA"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$APPLIED_AT"
    printf '%s\n' "0" > "$FAILCOUNT"
    [ -s "$STATE/.apex.pending" ] && mv "$STATE/.apex.pending" "$APEX"
    write_meta \
        "serial=$chosen_serial" \
        "applied_serial=$chosen_serial" \
        "master=$chosen" \
        "mode=axfr" \
        "transfer=$transfer_mode" \
        "records=$records" \
        "domains=$domains" \
        "sha256=$sha" \
        "result=updated" \
        "status=ok" \
        "failures=0" \
        "finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    log "aktivasi selesai: serial=$chosen_serial domains=$domains"
    activity_event komdigi_sync success "Komdigi serial $chosen_serial via $transfer_mode" \
        "master=$chosen transfer=$transfer_mode domains=$domains records=$records"
    exit 0
fi

bump_failure build-failed "update-blacklist.sh menolak daftar (lihat trust.metadata)"
