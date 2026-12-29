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
SYNC_LOCK=${KOMDIGI_LOCK:-${DNSTRUST_ROOT_STATE:-/var/lib/dnstrust-root}/komdigi-sync.lock}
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

# --full: rekonsiliasi penuh (lewati gerbang serial, paksa AXFR). Dipakai oleh
# dnstrust-komdigi-full.timer (harian) dan tombol "Sinkron penuh (AXFR)" di
# dashboard. Tanpa --full perilaku tetap: serial sama = selesai, serial beda = IXFR.
FULL_SYNC=${KOMDIGI_FORCE_FULL:-0}
for arg in "$@"; do
    case "$arg" in
        --full) FULL_SYNC=1 ;;
        -h|--help)
            printf 'usage: %s [--full]\n  --full  paksa AXFR penuh (lewati gerbang serial) untuk rekonsiliasi\n' "$0"
            exit 0
            ;;
        *)
            printf 'argumen tidak dikenal: %s\n' "$arg" >&2
            exit 2
            ;;
    esac
done
if [ "$FULL_SYNC" = "1" ]; then TRIGGER=full; else TRIGGER=tick; fi

mkdir -p "$STATE" "$(dirname "$SYNC_LOCK")"
exec 8>"$SYNC_LOCK"
if [ "$FULL_SYNC" = "1" ]; then
    # Jadwal harian tidak boleh terlewat hanya karena bertabrakan dengan siklus
    # 15 menit: tunggu lock (default 15 menit) sampai siklus itu selesai.
    if ! flock -w "${KOMDIGI_LOCK_WAIT:-900}" 8; then
        log "sync Komdigi sedang berjalan; menunggu lock timeout"
        exit 1
    fi
elif ! flock -n 8; then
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
        "$STATE/.xfer.soa.rec" "$STATE/.xfer.soa.kind" "$STATE/.xfer.pipe" \
        "$STATE/.xfer.ops" "$STATE/.xfer.ops.final" 2>/dev/null || true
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

parse_transfer() { # $1=master $2=target serial $3=base serial $4=mode $5=query
    master=$1
    target_serial=$2
    base_serial=$3
    parse_mode=$4
    query=$5
    fifo="$STATE/.xfer.pipe"
    rm -f "$fifo"
    mkfifo "$fifo" || return 1

    # Read through a FIFO so we can retain streaming behavior without buffering a
    # multi-hundred-megabyte AXFR, while still checking the producer's exit code.
    timeout "$AXFR_TIMEOUT" "$DIG" +noidnout +tcp +time=5 +tries=1 \
        @"$master" "$ZONE" "$query" > "$fifo" 2>"$STATE/.soa.err" &
    producer_pid=$!
    if awk -v zone="$ZONE" -v target="$target_serial" -v base="$base_serial" \
        -v mode="$parse_mode" -v allf="$all_names" -v delf="$del_names" \
        -v addf="$add_names" -v opsf="$ops_names" -v soaf="$soa_count_file" '
            function fail() { invalid=1 }
            $3 == "IN" && NF >= 4 {
                rr++
                type=$4
                if (rr == 1) first_type=type
                if (rr == 2) second_type=type
                last_type=type
                if (type == "SOA") {
                    soa++
                    owner=tolower($1)
                    zone_owner=tolower(zone)
                    if (substr(zone_owner, length(zone_owner), 1) != ".") zone_owner=zone_owner "."
                    if (owner != zone_owner || $7 !~ /^[0-9]+$/ || $7 > 4294967295) fail()
                    serials[soa]=$7
                    next
                }
                if (type != "CNAME") next
                records++
                d=tolower($1)
                suffix="." tolower(zone) "."
                if (length(d) <= length(suffix) || substr(d, length(d)-length(suffix)+1) != suffix) {
                    fail()
                    next
                }
                d=substr(d, 1, length(d)-length(suffix))
                if (d == "" || d ~ /^\*/) next
                print d >> allf
                if (soa >= 2) {
                    if (soa % 2 == 0) {
                        print d >> delf
                        print "-" d >> opsf
                    } else {
                        print d >> addf
                        print "+" d >> opsf
                    }
                }
            }
            END {
                kind=""
                if (invalid || soa < 1 || first_type != "SOA" || last_type != "SOA") exit 1
                if (mode == "axfr") {
                    if (soa != 2 || serials[1] != target || serials[2] != target) exit 1
                    kind="axfr"
                } else if (soa == 1) {
                    if (rr != 1 || serials[1] != target || target != base) exit 1
                    kind="nochange"
                } else if (soa == 2) {
                    if (serials[1] != target || serials[2] != target) exit 1
                    kind="axfr"
                } else {
                    if (soa < 4 || soa % 2 != 0 || first_type != "SOA" || second_type != "SOA" || serials[1] != target || serials[2] != base) exit 1
                    i=3
                    complete=0
                    while (i < soa) {
                        version=serials[i]
                        if (version == serials[i-1]) exit 1
                        if (version == target) {
                            if (i+1 != soa || serials[i+1] != target) exit 1
                            complete=1
                            break
                        }
                        if (i+2 > soa || serials[i+1] != version) exit 1
                        i+=2
                    }
                    if (!complete) exit 1
                    kind="ixfr"
                }
                printf "%d\n", soa+0 > soaf
                printf "%d\n", records+0 > (soaf ".rec")
                printf "%s\n", kind > (soaf ".kind")
            }
        ' < "$fifo"; then
        parser_status=0
    else
        parser_status=$?
    fi
    if wait "$producer_pid"; then
        producer_status=0
    else
        producer_status=$?
    fi
    rm -f "$fifo"
    [ "$parser_status" -eq 0 ] && [ "$producer_status" -eq 0 ]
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

# Jangan memilih sembarang replika bila master yang merespons mengiklankan serial
# berbeda; menunggu konsistensi lebih aman daripada meminta delta ke master stale.
serial_versions=$(printf '%s\n' "$status_lines" | awk -F'|' '$2 == 1 { print $3 }' | LC_ALL=C sort -u | wc -l | tr -d ' ')
[ "$serial_versions" -le 1 ] || bump_failure serial-disagreement "master Komdigi mengiklankan serial berbeda"

log "SOA $ZONE: serial=$chosen_serial master=$chosen (rtt ${chosen_rtt:-?} ms)"

previous=""
[ -s "$SERIAL_FILE" ] && previous=$(sed -n '1p' "$SERIAL_FILE")
applied_serial=""
[ -s "$APPLIED_SERIAL" ] && applied_serial=$(sed -n '1p' "$APPLIED_SERIAL")

if [ "$FULL_SYNC" != "1" ] && [ "$chosen_serial" = "$previous" ] && [ "$chosen_serial" = "$applied_serial" ]; then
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
        "trigger=$TRIGGER" \
        "finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    log "serial tidak berubah ($chosen_serial), tidak ada transfer"
    # Tetap catat di Activity log supaya siklus 15 menit terlihat di dashboard
    # walau tidak ada transfer (sebelumnya hanya stdout/journal yang terisi).
    activity_event komdigi_sync success "Cek serial Komdigi $chosen_serial: tidak berubah" \
        "master=$chosen trigger=$TRIGGER rtt=${chosen_rtt:-?}"
    exit 0
fi

# ---- Transfer: IXFR bila punya salinan dasar, AXFR bila belum / diminta ----
# IXFR memakai serial yang kita pegang (applied) sebagai titik awal. Bila master
# tidak punya journal delta untuk serial itu, jawabannya otomatis berupa AXFR
# penuh (RFC 1995) — jalur itu tetap ditangani di bawah.
APEX="$STATE/komdigi.apex"
transfer_mode=$TRANSFER
if [ "$FULL_SYNC" = "1" ]; then
    transfer_mode=axfr
    log "mode --full: rekonsiliasi penuh, AXFR dipaksa (gerbang serial dilewati)"
elif [ "$transfer_mode" = "ixfr" ]; then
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
ops_names="$STATE/.xfer.ops"
soa_count_file="$STATE/.xfer.soa"

for master in $masters; do
    serial=$(soa_serial "$master" || true)
    [ -n "$serial" ] || continue
    if [ "$serial" != "$chosen_serial" ]; then
        log "serial master $master berubah sejak probe ($chosen_serial -> $serial), master dilewati"
        continue
    fi
    rm -f "$all_names" "$del_names" "$add_names" "$ops_names" "$ops_names.final" \
        "$soa_count_file" "$soa_count_file.rec" "$soa_count_file.kind" "$STATE/.soa.err"
    : > "$all_names"; : > "$del_names"; : > "$add_names"; : > "$ops_names"

    if [ "$transfer_mode" = "ixfr" ]; then
        log "IXFR $ZONE dari $master (dari serial $applied_serial ke $serial)"
        query="IXFR=$applied_serial"
    else
        log "AXFR $ZONE dari $master (serial $serial)"
        query=AXFR
    fi
    started=$(date +%s)
    if ! parse_transfer "$master" "$serial" "$applied_serial" "$transfer_mode" "$query"; then
        error_text=$(tr '\n' ' ' < "$STATE/.soa.err" 2>/dev/null | cut -c1-200)
        log "transfer dari $master gagal atau framing/serial tidak valid${error_text:+: $error_text}"
        continue
    fi
    soa_seen=$(sed -n '1p' "$soa_count_file" 2>/dev/null | tr -cd '0-9')
    [ -n "$soa_seen" ] || soa_seen=0
    transfer_kind=$(sed -n '1p' "$soa_count_file.kind" 2>/dev/null || true)
    finished=$(date +%s)
    if [ "$transfer_kind" = "axfr" ] && [ ! -s "$all_names" ]; then
        log "transfer dari $master tidak menghasilkan CNAME, master dilewati"
        continue
    fi

    if [ "$transfer_kind" = "ixfr" ]; then
        # Jawaban delta tervalidasi lengkap: SOA lama membuka delete, SOA baru add.
        deletes=$(wc -l < "$del_names" 2>/dev/null || echo 0)
        adds=$(wc -l < "$add_names" 2>/dev/null || echo 0)
        log "IXFR selesai: soa=$soa_seen hapus=$deletes tambah=$adds detik=$((finished - started))"
        records=$adds
        # Terapkan delta berurutan sesuai urutan IXFR (delta tertua dulu).
        # Satu nama bisa ditambah lalu dihapus (atau sebaliknya) dalam batch
        # yang sama; hanya operasi TERAKHIR yang menentukan status akhirnya.
        # Versi lama menggabungkan semua hapus lalu semua tambah, sehingga
        # nama yang dihapus di delta terakhir tetap "hidup" (mis. google.com
        # pada batch 26121103->26122105).
        if [ -s "$ops_names" ]; then
            if ! awk '{ op[NR]=$0 } END { for (i=NR; i>=1; i--) { n=substr(op[i],2); if (seen[n]++) continue; print op[i] } }' \
                    "$ops_names" > "$ops_names.final" \
                || ! awk '
                    FILENAME==ARGV[1] { op=substr($0,1,1); n=substr($0,2); if (op=="-") del[n]=1; else add[n]=1; next }
                    { if (!($0 in del)) print }
                    ' "$ops_names.final" "$APEX" > "$INGEST.tmp" \
                || ! awk 'FILENAME==ARGV[1] { if (substr($0,1,1)=="+") print substr($0,2); next }' \
                    "$ops_names.final" >> "$INGEST.tmp"; then
                log "penerapan delta IXFR gagal, master $master dilewati"
                rm -f "$INGEST.tmp" "$ops_names.final"
                continue
            fi
        else
            cp "$APEX" "$INGEST.tmp"
        fi
    elif [ "$transfer_kind" = "nochange" ]; then
        cp "$APEX" "$INGEST.tmp"
        records=0
    else
        # AXFR penuh atau fallback IXFR: salinan dasar diganti total.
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

rm -f "$all_names" "$del_names" "$add_names" "$soa_count_file" "$soa_count_file.rec" \
    "$ops_names" "$ops_names.final"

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
    # Hash cocok dengan data yang sudah aktif: delta valid, tetapi daftar efektif
    # tidak berubah. Barukan serial dasar hanya setelah pemeriksaan ini.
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
        "result=content-unchanged" \
        "trigger=$TRIGGER" \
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
        "trigger=$TRIGGER" \
        "status=ok" \
        "failures=0" \
        "finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    log "aktivasi selesai: serial=$chosen_serial domains=$domains"
    activity_event komdigi_sync success "Komdigi serial $chosen_serial via $transfer_mode" \
        "master=$chosen transfer=$transfer_mode domains=$domains records=$records"
    exit 0
fi

bump_failure build-failed "update-blacklist.sh menolak daftar (lihat trust.metadata)"
