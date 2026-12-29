#!/bin/sh
set -eu

PATH=${PATH_OVERRIDE:-/etc/unbound/tool:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}
export PATH

SOURCE_URL=${SOURCE_URL:-https://trustpositif.komdigi.go.id/assets/db/domains_isp}
SOURCE_NAME=${SOURCE_NAME:-domains_isp}
DBDIR=${DBDIR:-/var/lib/dnstrust}
# ROOT_STATE menyimpan berkas kendali milik root (lock, stage, pending).
# Direktori ini HARUS dimiliki root (0700) dan TIDAK boleh writable oleh user
# service `dnstrust`: kalau tidak, user tersebut bisa mengganti lock/stage
# dengan symlink dan membuat script root menulis/menghapus berkas sembarang.
ROOT_STATE=${DNSTRUST_ROOT_STATE:-/var/lib/dnstrust-root}
SOURCES_DIR=${SOURCES_DIR:-/etc/unbound/blacklist-sources.d}
UPDATE_MODE=${UPDATE_MODE:-feed}
MANUAL_FILE=${MANUAL_FILE:-$DBDIR/manual-blacklist.tsv}
MANUAL_MAX_ENTRIES=${MANUAL_MAX_ENTRIES:-5000}
MANUAL_LOCK_WAIT_SECONDS=${MANUAL_LOCK_WAIT_SECONDS:-900}
MIN_BYTES=${MIN_BYTES:-50000000}
MIN_DOMAINS=${MIN_DOMAINS:-1000000}
MIN_FREE_BYTES=${MIN_FREE_BYTES:-1500000000}
MAX_SHRINK_PERCENT=${MAX_SHRINK_PERCENT:-20}
RELATIVE_CHECK_MIN_DOMAINS=${RELATIVE_CHECK_MIN_DOMAINS:-100000}
MAX_REJECTED_LINES=${MAX_REJECTED_LINES:-10000}
# Batalkan download bila kecepatan di bawah ambang selama N detik. Saat server
# sumber throttle (mis. Komdigi turun ke ~100 KB/s), curl lama menunggu max-time
# 900s penuh lalu fallback ke cache. speed-limit membuatnya fail-fast ke cache
# dalam ~60s, sehingga manual refresh tidak tertahan 15 menit.
SPEED_LIMIT_BYTES=${SPEED_LIMIT_BYTES:-200000}
SPEED_TIME_SECONDS=${SPEED_TIME_SECONDS:-60}
HEALTHCHECK_SERVER=${HEALTHCHECK_SERVER:-127.0.0.1}
HEALTHCHECK_PORT=${HEALTHCHECK_PORT:-53}
HEALTHCHECK_DOMAIN=${HEALTHCHECK_DOMAIN:-}
HEALTHCHECK_ALLOWED_DOMAIN=${HEALTHCHECK_ALLOWED_DOMAIN:-}
HEALTHCHECK_ALLOWED_EXPECTED=${HEALTHCHECK_ALLOWED_EXPECTED:-}
# Validasi TLD terhadap daftar resmi IANA (teknik "sunat-trustpositif"):
# membuang domain dengan TLD tidak ada, termasuk alamat IPv4/IPv6 yang lolos
# pemeriksaan sintaks. Fail-open: bila daftar TLD tidak bisa diunduh, validasi
# TLD dilewati (update tetap jalan) dan dicatat sebagai WARN.
TLD_VALIDATE=${TLD_VALIDATE:-1}
TLD_LIST_FILE=${TLD_LIST_FILE:-$DBDIR/iana-tlds.txt}
TLD_LIST_URL=${TLD_LIST_URL:-https://data.iana.org/TLD/tlds-alpha-by-domain.txt}
TLD_REFRESH_DAYS=${TLD_REFRESH_DAYS:-7}
DN_COMMAND=${DN_COMMAND:-/usr/local/sbin/dnstrust-control}
BLCREATE_COMMAND=${BLCREATE_COMMAND:-blcreate}
LOCK_HOLD_SECONDS=${LOCK_HOLD_SECONDS:-0}
FAULT_POINT=${FAULT_POINT:-}

ACTIVE_CDB="$DBDIR/blacklist.db"
ACTIVE_RAW="$DBDIR/trust.txt.raw"
ACTIVE_FEED="$DBDIR/trust.feed"
ACTIVE_LIST="$DBDIR/trust.txt"
ACTIVE_REJECTED="$DBDIR/trust.rejected"
ACTIVE_METADATA="$DBDIR/trust.metadata"
ACTIVE_COUNT="$DBDIR/trust.count"
ACTIVE_ETAG="$DBDIR/domains_isp.etag"
ACTIVE_LASTCHECK="$DBDIR/trust.lastcheck"
ACTIVE_MANUAL_REJECTED="$DBDIR/manual-blacklist.rejected"

PREVIOUS_CDB="$DBDIR/blacklist.db.previous"
PREVIOUS_RAW="$DBDIR/trust.txt.raw.previous"
PREVIOUS_FEED="$DBDIR/trust.feed.previous"
PREVIOUS_LIST="$DBDIR/trust.txt.previous"
PREVIOUS_REJECTED="$DBDIR/trust.rejected.previous"
PREVIOUS_METADATA="$DBDIR/trust.metadata.previous"
PREVIOUS_COUNT="$DBDIR/trust.count.previous"
PREVIOUS_ETAG="$DBDIR/domains_isp.etag.previous"
PREVIOUS_LASTCHECK="$DBDIR/trust.lastcheck.previous"
PREVIOUS_MANUAL_REJECTED="$DBDIR/manual-blacklist.rejected.previous"

# Generasi kedua: dipakai bila generasi pertama (previous) ternyata tidak sehat.

PENDING="$ROOT_STATE/.activation.pending"
MANUAL_PENDING="$DBDIR/.manual.pending"
MANUAL_STATUS="$DBDIR/manual-blacklist.status"
LOCK=${LOCK_FILE:-$ROOT_STATE/update-blacklist.lock}
STAGE="$ROOT_STATE/.update-stage.$$"
MERGE_RAW="$STAGE/feed.raw"
LIST_NEW="$STAGE/trust.feed"
MERGED_NEW="$STAGE/trust.txt"
REJECTED_NEW="$STAGE/trust.rejected"
METADATA_NEW="$STAGE/trust.metadata"
COUNT_NEW="$STAGE/trust.count"
ETAG_NEW="$STAGE/domains_isp.etag"
CDB_NEW="$STAGE/blacklist.db"
MANUAL_RAW="$STAGE/manual.raw"
MANUAL_LIST="$STAGE/manual.domains"
MANUAL_REJECTED_NEW="$STAGE/manual.rejected"
SOURCES_STATE="$DBDIR/sources"
SOURCES_LIST="$STAGE/sources.list"

log() {
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

write_manual_status() {
    status=$1
    shift
    [ -d "$DBDIR" ] || return 0
    {
        printf 'result=%s\n' "$status"
        printf 'mode=%s\n' "$UPDATE_MODE"
        printf 'finished_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        for line in "$@"; do
            printf '%s\n' "$line"
        done
    } > "$MANUAL_STATUS.tmp"
    mv "$MANUAL_STATUS.tmp" "$MANUAL_STATUS"
}

# Event Activity log untuk proses systemd (lib dipasang installer).
ACTIVITY_LIB=${ACTIVITY_LIB:-/usr/local/libexec/dnstrust-activity.sh}
if [ -r "$ACTIVITY_LIB" ]; then
    # shellcheck disable=SC1090
    . "$ACTIVITY_LIB"
else
    activity_event() { :; }
fi

fail() {
    log "ERROR: $*" >&2
    if [ "$UPDATE_MODE" = "manual" ]; then
        write_manual_status error "message=$*"
        activity_event manual_blacklist error "$*" "trigger=${TRIGGER:-manual}"
    else
        activity_event update_blacklist error "$*" "trigger=${TRIGGER:-unknown}"
    fi
    exit 1
}

# ---- Argumen ----
# Tanpa argumen perilaku lama dipertahankan: fetch semua sumber lalu bangun CDB.
#   --sources=all|other|NAME[,NAME]  batasi sumber yang di-fetch; sumber lain
#                                    memakai cache last-known-good
#   --build-only                     lewati fetch, bangun CDB dari cache
#   --ingest=NAME                    validasi $DBDIR/sources/NAME.ingest lalu
#                                    jadikan cache NAME.list, lalu build
FETCH_SOURCES=""
BUILD_ONLY=0
INGEST_SOURCE=""
for arg in "$@"; do
    case "$arg" in
        --sources=*) FETCH_SOURCES=${arg#*=} ;;
        --build-only) BUILD_ONLY=1 ;;
        --ingest=*) INGEST_SOURCE=${arg#*=} ;;
        -h|--help)
            printf 'usage: %s [--sources=all|other|NAME[,NAME]] [--build-only] [--ingest=NAME]\n' "$0"
            exit 0
            ;;
        *)
            printf 'argumen tidak dikenal: %s\n' "$arg" >&2
            exit 2
            ;;
    esac
done
if [ -n "$INGEST_SOURCE" ]; then
    BUILD_ONLY=1
fi
if [ "$BUILD_ONLY" -eq 1 ]; then
    TRIGGER=build-only
elif [ -n "$FETCH_SOURCES" ]; then
    TRIGGER=fetch-$FETCH_SOURCES
else
    TRIGGER=fetch-all
fi

validate_uint() {
    variable_name=$1
    variable_value=$2
    case "$variable_value" in
        ''|*[!0-9]*) fail "$variable_name must be an unsigned integer" ;;
    esac
}

cleanup_stage() {
    stage_dir=$1
    case "$stage_dir" in
        "$ROOT_STATE"/.update-stage.*) ;;
        *) return ;;
    esac
    # Tolak path dengan komponen `..` atau subdirektori: glob `*` pada case
    # mencocokkan `/`, sehingga stage palsu (dari berkas pending yang bisa
    # ditulis pihak lain) bisa menunjuk ke luar ROOT_STATE.
    case "$stage_dir" in
        *..*|*//*) return ;;
    esac
    stage_suffix=${stage_dir#"$ROOT_STATE"/.update-stage.}
    case "$stage_suffix" in
        ""|*/*) return ;;
    esac
    rm -f "$stage_dir"/*.raw "$stage_dir"/*.parsed "$stage_dir"/*.domains \
        "$stage_dir"/*.headers "$stage_dir"/*.rejected "$stage_dir"/*.curl.err \
        "$stage_dir"/*.sorted "$stage_dir/sources.list" "$stage_dir/trust.feed" \
        "$stage_dir/trust.txt" "$stage_dir/trust.rejected" "$stage_dir/trust.metadata" \
        "$stage_dir/trust.count" "$stage_dir/domains_isp.etag" "$stage_dir/blacklist.db" \
        "$stage_dir/blacklist.db.tmp" "$stage_dir/manual.raw" "$stage_dir/manual.raw.capped" \
        "$stage_dir/manual.domains" "$stage_dir/manual.rejected" 2>/dev/null || true
    rmdir "$stage_dir" 2>/dev/null || true
}

cleanup() {
    rm -f "$PENDING.tmp" "$ACTIVE_LASTCHECK.tmp" "$MANUAL_STATUS.tmp"
    cleanup_stage "$STAGE"
}
trap cleanup EXIT HUP INT TERM

restore_file() {
    active=$1
    previous=$2
    rm -f "$active"
    if [ -f "$previous" ]; then
        mv "$previous" "$active"
    fi
}

# set_pair_paths PAIR: set active/previous/previous2 tanpa eval.
set_pair_paths() {
    case "$1" in
        CDB)            active=$ACTIVE_CDB;            previous=$PREVIOUS_CDB ;;
        RAW)            active=$ACTIVE_RAW;            previous=$PREVIOUS_RAW ;;
        FEED)           active=$ACTIVE_FEED;           previous=$PREVIOUS_FEED ;;
        LIST)           active=$ACTIVE_LIST;           previous=$PREVIOUS_LIST ;;
        REJECTED)       active=$ACTIVE_REJECTED;       previous=$PREVIOUS_REJECTED ;;
        METADATA)       active=$ACTIVE_METADATA;       previous=$PREVIOUS_METADATA ;;
        COUNT)          active=$ACTIVE_COUNT;          previous=$PREVIOUS_COUNT ;;
        ETAG)           active=$ACTIVE_ETAG;           previous=$PREVIOUS_ETAG ;;
        LASTCHECK)      active=$ACTIVE_LASTCHECK;      previous=$PREVIOUS_LASTCHECK ;;
        MANUAL_REJECTED) active=$ACTIVE_MANUAL_REJECTED; previous=$PREVIOUS_MANUAL_REJECTED ;;
        *)              return 1 ;;
    esac
    previous2="${previous}.previous2"
}

# Naikkan generasi: previous -> previous2, aktif -> previous. Dipanggil tepat
# sebelum file aktif diganti, sehingga sebelumnya SIMPAN dua generasi terakhir.
rotate_previous_generation() {
    for pair in CDB RAW FEED LIST REJECTED METADATA COUNT ETAG LASTCHECK MANUAL_REJECTED; do
        set_pair_paths "$pair" || continue
        rm -f "$previous2"
        if [ -f "$previous" ]; then
            mv "$previous" "$previous2"
        fi
        if [ -f "$active" ]; then
            mv "$active" "$previous"
        fi
    done
}

# Pulihkan generasi dari previous2 bila previous tidak ada / rusak.
restore_previous2() {
    if [ ! -s "$PREVIOUS_CDB.previous2" ]; then
        return 1
    fi
    log "previous generation tidak sehat; memakai cadangan kedua"
    # Aktif sekarang sudah tidak dipakai; simpan sebagai failed.
    rm -f "$DBDIR/blacklist.db.failed"
    if [ -f "$ACTIVE_CDB" ]; then
        mv "$ACTIVE_CDB" "$DBDIR/blacklist.db.failed"
    fi
    for pair in CDB RAW FEED LIST REJECTED METADATA COUNT ETAG LASTCHECK MANUAL_REJECTED; do
        set_pair_paths "$pair" || continue
        # Only touch pairs yang punya cadangan kedua; file lain (mis. feed yang
        # sengaja kosong) tidak boleh ikut dihapus.
        if [ ! -f "$previous2" ]; then
            continue
        fi
        rm -f "$active"
        mv "$previous2" "$active"
        rm -f "$previous"
    done
    return 0
}

rollback_previous() {
    reason=$1
    if [ ! -f "$PREVIOUS_CDB" ]; then
        # Belum ada generasi pertama; coba langsung cadangan kedua.
        if restore_previous2; then
            if "$DN_COMMAND" refresh && health_check; then
                log "rollback memakai cadangan kedua berhasil"
                rm -f "$PENDING"
                return 0
            fi
        fi
        fail "rollback unavailable: $reason"
    fi
    log "rolling back activation: $reason"
    rm -f "$DBDIR/blacklist.db.failed"
    if [ -f "$ACTIVE_CDB" ]; then
        mv "$ACTIVE_CDB" "$DBDIR/blacklist.db.failed"
    fi
    mv "$PREVIOUS_CDB" "$ACTIVE_CDB"

    restore_file "$ACTIVE_RAW" "$PREVIOUS_RAW"
    restore_file "$ACTIVE_FEED" "$PREVIOUS_FEED"
    restore_file "$ACTIVE_LIST" "$PREVIOUS_LIST"
    restore_file "$ACTIVE_REJECTED" "$PREVIOUS_REJECTED"
    restore_file "$ACTIVE_METADATA" "$PREVIOUS_METADATA"
    restore_file "$ACTIVE_COUNT" "$PREVIOUS_COUNT"
    restore_file "$ACTIVE_ETAG" "$PREVIOUS_ETAG"
    restore_file "$ACTIVE_LASTCHECK" "$PREVIOUS_LASTCHECK"
    restore_file "$ACTIVE_MANUAL_REJECTED" "$PREVIOUS_MANUAL_REJECTED"

    # Cadangan generasi kedua digulirkan oleh rotate_previous_generation pada
    # aktivasi berikutnya; di sini previous sudah dipakai.

    if ! "$DN_COMMAND" refresh; then
        if restore_previous2 "$reason"; then
            if "$DN_COMMAND" refresh && health_check; then
                log "rollback memakai cadangan kedua berhasil"
                rm -f "$PENDING"
                return 0
            fi
        fi
        fail "rollback file selesai tetapi dnstrust-unbound refresh gagal"
    fi
    if ! health_check; then
        if restore_previous2 "rollback health check gagal"; then
            if "$DN_COMMAND" refresh && health_check; then
                log "rollback memakai cadangan kedua berhasil"
                rm -f "$PENDING"
                return 0
            fi
        fi
        log "WARN rollback aktif tetapi health check masih gagal"
    fi
    pending_stage=$(sed -n 's/^stage=//p' "$PENDING" 2>/dev/null || true)
    rm -f "$PENDING"
    if [ -n "$pending_stage" ]; then
        cleanup_stage "$pending_stage"
    fi
    log "rollback completed"
}

recover_pending_activation() {
    [ -f "$PENDING" ] || return 0
    log "unfinished activation marker found"

    if [ -f "$PREVIOUS_CDB" ]; then
        rollback_previous "recovery after interrupted updater"
    else
        pending_stage=$(sed -n 's/^stage=//p' "$PENDING" 2>/dev/null || true)
        rm -f "$PENDING"
        if [ -n "$pending_stage" ]; then
            cleanup_stage "$pending_stage"
        fi
        log "marker cleared; active database had not been replaced"
    fi
}

read_blacklist_counter() {
    "$DN_COMMAND" stats_noreset \
        | awk -F= '/^total[.]num[.]blacklist=/{print $2; exit}'
}

health_check() {
    check_domain=$HEALTHCHECK_DOMAIN
    if [ -z "$check_domain" ]; then
        check_domain=$(head -n 1 "$ACTIVE_LIST")
    fi
    [ -n "$check_domain" ] || return 1

    before=$(read_blacklist_counter)
    case "$before" in
        ''|*[!0-9]*) return 1 ;;
    esac

    answer=$(dig +short +time=3 +tries=1 \
        "@$HEALTHCHECK_SERVER" -p "$HEALTHCHECK_PORT" \
        "$check_domain" A 2>/dev/null)
    if [ -z "$answer" ]; then
        log "health check: tidak ada jawaban untuk $check_domain"
        return 1
    fi

    after=$(read_blacklist_counter)
    case "$after" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$after" -gt "$before" ] || return 1

    if [ -n "$HEALTHCHECK_ALLOWED_DOMAIN" ]; then
        allowed_answer=$(dig +short +time=3 +tries=1 \
            "@$HEALTHCHECK_SERVER" -p "$HEALTHCHECK_PORT" \
            "$HEALTHCHECK_ALLOWED_DOMAIN" A)
        [ -n "$allowed_answer" ] || return 1
        if [ -n "$HEALTHCHECK_ALLOWED_EXPECTED" ]; then
            [ "$allowed_answer" = "$HEALTHCHECK_ALLOWED_EXPECTED" ] || return 1
        fi
    fi

    log "health check passed: $check_domain -> $(printf '%s' "$answer" | tr '\n' ',')"
}

# ensure_tld_list memastikan daftar TLD resmi IANA tersedia dan masih segar.
# Gagal mengunduh BUKAN alasan menggagalkan update: validasi TLD dilewati.
ensure_tld_list() {
    [ "$TLD_VALIDATE" = "1" ] || return 0
    if [ -s "$TLD_LIST_FILE" ]; then
        age_days=$(( ( $(date +%s) - $(stat -c %Y "$TLD_LIST_FILE" 2>/dev/null || echo 0) ) / 86400 ))
        if [ "$age_days" -lt "$TLD_REFRESH_DAYS" ]; then
            return 0
        fi
    fi
    tmp="$TLD_LIST_FILE.tmp"
    if curl -fsSL --retry 3 --retry-delay 3 --retry-max-time 60 --retry-all-errors \
        --connect-timeout 15 --max-time 120 -o "$tmp" "$TLD_LIST_URL" 2>/dev/null \
        && grep -qi '^[a-z]' "$tmp"; then
        tr 'A-Z' 'a-z' < "$tmp" | grep -v '^#' | grep -v '^[[:space:]]*$' | LC_ALL=C sort -u > "$TLD_LIST_FILE"
        rm -f "$tmp"
        log "daftar TLD IANA diperbarui: $(wc -l < "$TLD_LIST_FILE") TLD"
    else
        rm -f "$tmp"
        if [ -s "$TLD_LIST_FILE" ]; then
            log "WARN gagal memperbarui daftar TLD; memakai cache $(wc -l < "$TLD_LIST_FILE") TLD"
        else
            log "WARN daftar TLD tidak tersedia; validasi TLD dilewati"
            TLD_VALIDATE=0
        fi
    fi
}

# Normalisasi domain: aturan yang sama dipakai feed dan entri manual.
validate_domains() {
    input=$1
    output=$2
    rejected=$3
    : > "$rejected"
    LC_ALL=C awk -v rejected="$rejected" -v tlds_file="$TLD_LIST_FILE" -v tld_validate="$TLD_VALIDATE" '
    BEGIN {
        tld_count = 0
        if (tld_validate == 1 && tlds_file != "") {
            while ((getline line < tlds_file) > 0) {
                gsub(/\r/, "", line)
                if (line ~ /^[[:space:]]*$/ || line ~ /^#/) continue
                tlds[tolower(line)] = 1
                tld_count++
            }
            close(tlds_file)
        }
    }
    {
        original=$0
        domain=tolower($0)
        sub(/\r$/, "", domain)
        reason=""

        if (length(domain) == 0) reason="empty"
        else if (length(domain) > 253) reason="domain-too-long"
        else if (domain ~ /[^a-z0-9._-]/) reason="invalid-character"
        else if (domain ~ /^\./ || domain ~ /\.$/ || domain ~ /\.\./) reason="empty-label"
        else if (domain ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) reason="ip-literal"

        if (reason == "") {
            labels=split(domain, label, ".")
            for (i=1; i<=labels; i++) {
                if (length(label[i]) > 63) {
                    reason="label-too-long"
                    break
                }
                if (label[i] ~ /^-/ || label[i] ~ /-$/) {
                    reason="hyphen-edge"
                    break
                }
            }
            # Validasi TLD resmi IANA (teknik sunat-trustpositif). Hanya aktif
            # kalau daftar TLD berhasil dimuat, supaya kegagalan unduh tidak
            # mengosongkan blacklist.
            if (reason == "" && tld_count > 0) {
                tld = label[labels]
                if (!(tld in tlds)) reason = "invalid-tld"
            }
        }

        if (reason != "") {
            printf "%d\t%s\t%s\n", NR, reason, original >> rejected
        } else {
            print domain
        }
    }' "$input" > "$output"
}

parse_source() {
    format=$1
    input=$2
    output=$3
    case "$format" in
        domains)
            # Sebagian daftar memakai wildcard (`*.domain`) atau baris komentar.
            # CDB tidak mengenal pola, jadi prefix "*." dibuang (blokir domain
            # beserta subdomain) dan komentar/baris kosong tidak diteruskan
            # supaya tidak dihitung sebagai domain tidak valid.
            awk '{
                line=$0
                sub(/\r$/, "", line)
                sub(/^[[:space:]]*/, "", line)
                sub(/[[:space:]].*$/, "", line)
                sub(/^\*\./, "", line)
                sub(/^\./, "", line)
                if (line != "" && line !~ /^[#!;]/) print line
            }' "$input" > "$output"
            ;;
        hosts)
            awk '$1 ~ /^(0\.0\.0\.0|127\.0\.0\.1|::|::0)$/ && $2 != "" && $2 !~ /^#/ {print $2}' \
                "$input" > "$output"
            ;;
        adblock)
            awk '!/^[[:space:]]*[#!]/ && !/^\[/ {
                line=$0
                sub(/\r$/, "", line)
                sub(/^[[:space:]]*/, "", line)
                if (line ~ /^\|\|/) sub(/^\|\|/, "", line)
                sub(/\^.*$/, "", line)
                sub(/[[:space:]].*$/, "", line)
                if (line != "") print line
            }' "$input" > "$output"
            ;;
        rpz)
            awk '!/^[[:space:]]*;/ && NF >= 2 {print $1}' "$input" > "$output"
            ;;
        urls)
            awk '{
                line=$0
                sub(/\r$/, "", line)
                sub(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "", line)
                sub(/^[^\/]*@/, "", line)
                sub(/[\/?#].*$/, "", line)
                sub(/:[0-9]+$/, "", line)
                if (line != "") print line
            }' "$input" > "$output"
            ;;
        auto)
            if grep -q '^||' "$input" 2>/dev/null; then
                parse_source adblock "$input" "$output"
            elif awk 'NR==1 {exit !($1 ~ /^(0\.0\.0\.0|127\.0\.0\.1)$/)}' "$input" 2>/dev/null; then
                parse_source hosts "$input" "$output"
            else
                parse_source domains "$input" "$output"
            fi
            ;;
        *)
            fail "format sumber tidak dikenal: $format"
            ;;
    esac
}

# Nama sumber aktif dibaca dari blacklist-sources.d. Satu sumber aturan untuk
# jalur fetch maupun jalur cache-only, supaya keduanya tidak pernah berbeda.
collect_sources() {
    : > "$SOURCES_LIST"
    enabled=0
    if [ -d "$SOURCES_DIR" ]; then
        for conf in "$SOURCES_DIR"/*.conf; do
            [ -f "$conf" ] || continue
            SOURCE_NAME=""
            SOURCE_URL=""
            SOURCE_FORMAT="auto"
            SOURCE_ENABLED=1
            SOURCE_KIND="http"
            SOURCE_MIN_DOMAINS=""
            SOURCE_MIN_BYTES=""
            SOURCE_SHA256=""
            # shellcheck disable=SC1090
            . "$conf"
            [ "$SOURCE_ENABLED" = "1" ] || continue
            [ -n "$SOURCE_URL" ] || fail "sumber $conf tidak punya SOURCE_URL"
            name=${SOURCE_NAME:-$(basename "$conf" .conf)}
            case "$name" in
                *[!a-z0-9_-]*) fail "nama sumber tidak valid: $name" ;;
            esac
            # Hash pin opsional: bila diisi wajib sha256 hex 64 karakter.
            case "$SOURCE_SHA256" in
                "") ;;
                *[!a-f0-9]*) fail "SOURCE_SHA256 $name mengandung karakter tidak valid" ;;
                *)
                    [ "${#SOURCE_SHA256}" -eq 64 ] || fail "SOURCE_SHA256 $name harus 64 karakter hex"
                    ;;
            esac
            printf '%s|%s|%s|%s|%s|%s|%s\n' \
                "$name" "$SOURCE_URL" "${SOURCE_FORMAT:-auto}" \
                "${SOURCE_MIN_DOMAINS:-}" "${SOURCE_MIN_BYTES:-}" \
                "${SOURCE_KIND:-http}" "$SOURCE_SHA256" >> "$SOURCES_LIST"
            enabled=$((enabled + 1))
        done
    fi

    # Backward compatible: tidak ada sumber aktif -> pakai env global (perilaku lama).
    if [ "$enabled" -eq 0 ]; then
        printf '%s|%s|domains|%s|%s\n' \
            "$SOURCE_NAME" "$SOURCE_URL" "$MIN_DOMAINS" "$MIN_BYTES" >> "$SOURCES_LIST"
    fi
}

# Gabungkan cache per-sumber (last-known-good) ke MERGE_RAW. MERGE_COUNT diisi
# jumlah baris cache; gagal bila cache tidak ada.
merge_source_cache() {
    cache="$SOURCES_STATE/$1.list"
    MERGE_COUNT=0
    [ -s "$cache" ] || return 1
    cat "$cache" >> "$MERGE_RAW"
    MERGE_COUNT=$(wc -l < "$cache")
    RAW_BYTES_TOTAL=$((RAW_BYTES_TOTAL + $(wc -c < "$cache")))
    RAW_DOMAINS_TOTAL=$((RAW_DOMAINS_TOTAL + MERGE_COUNT))
    return 0
}

# --build-only: bangun CDB dari cache per-sumber tanpa menyentuh jaringan.
reuse_feed() {
    : > "$MERGE_RAW"
    : > "$REJECTED_NEW"
    RAW_BYTES_TOTAL=0
    RAW_DOMAINS_TOTAL=0
    REJECTED_TOTAL=0
    SOURCES_OK=0
    SOURCES_FAILED=0
    PRIMARY_HTTP_CODE=200
    PRIMARY_ETAG=$(sed -n 's/^etag=//p' "$ACTIVE_METADATA" 2>/dev/null || true)
    PRIMARY_LAST_MODIFIED=$(sed -n 's/^last_modified=//p' "$ACTIVE_METADATA" 2>/dev/null || true)
    PRIMARY_SHA256=$(sed -n 's/^source_sha256=//p' "$ACTIVE_METADATA" 2>/dev/null || true)
    SOURCE_METADATA_LINES=""
    SOURCE_STATUS_LINES=""

    collect_sources

    while IFS='|' read -r name url format _src_min_domains _src_min_bytes _kind _sha; do
        [ -n "$name" ] || continue
        merge_source_cache "$name" || fail "cache sumber $name tidak ada; jalankan update penuh sekali"
        SOURCES_OK=$((SOURCES_OK + 1))
        SOURCE_METADATA_LINES="$SOURCE_METADATA_LINES
source.$name.url=$url
source.$name.format=$format
source.$name.count=$MERGE_COUNT
source.$name.status=cached
source.$name.fetched_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        SOURCE_STATUS_LINES="$SOURCE_STATUS_LINES
source.$name.status=cached"
    done < "$SOURCES_LIST"

    LC_ALL=C sort -u "$MERGE_RAW" > "$LIST_NEW"
    FEED_DOMAINS=$(wc -l < "$LIST_NEW")
    if [ "$FEED_DOMAINS" -lt "$MIN_DOMAINS" ]; then
        fail "normalized list rejected: $FEED_DOMAINS domains, minimum $MIN_DOMAINS"
    fi
    log "feed dari cache: sources=$SOURCES_OK domains=$FEED_DOMAINS (build-only)"
}

# --ingest=NAME: validasi daftar mentah (mis. hasil AXFR komdigi-sync), simpan
# sebagai cache per-sumber, lalu CDB dibangun lewat jalur build-only.
ingest_feed() {
    # Nama sumber hanya boleh satu komponen aman; tanpa ini `--ingest=../../x`
    # membuat script root menulis/memindahkan berkas di luar direktori state.
    case "$INGEST_SOURCE" in
        ""|*[!a-z0-9_-]*) fail "nama ingest tidak valid: $INGEST_SOURCE" ;;
    esac
    ingest="$SOURCES_STATE/$INGEST_SOURCE.ingest"
    [ -s "$ingest" ] || fail "file ingest kosong: $ingest"
    mkdir -p "$SOURCES_STATE"
    validate_domains "$ingest" "$STAGE/ingest.domains" "$STAGE/ingest.rejected"
    LC_ALL=C sort -u "$STAGE/ingest.domains" > "$SOURCES_STATE/$INGEST_SOURCE.list.new"
    count=$(wc -l < "$SOURCES_STATE/$INGEST_SOURCE.list.new")
    rejected=$(wc -l < "$STAGE/ingest.rejected")
    minimum=${INGEST_MIN_DOMAINS:-$MIN_DOMAINS}
    if [ "$count" -lt "$minimum" ]; then
        rm -f "$SOURCES_STATE/$INGEST_SOURCE.list.new"
        fail "ingest $INGEST_SOURCE ditolak: $count domain < minimum $minimum"
    fi
    mv "$SOURCES_STATE/$INGEST_SOURCE.list.new" "$SOURCES_STATE/$INGEST_SOURCE.list"
    cp "$STAGE/ingest.rejected" "$SOURCES_STATE/$INGEST_SOURCE.rejected" 2>/dev/null || true
    {
        printf 'name=%s\n' "$INGEST_SOURCE"
        printf 'format=rpz\n'
        printf 'enabled=1\n'
        printf 'count=%s\n' "$count"
        printf 'status=ok\n'
        printf 'fetched_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf 'error=\n'
    } > "$SOURCES_STATE/$INGEST_SOURCE.status"
    rm -f "$ingest"
    log "ingest $INGEST_SOURCE: domains=$count rejected=$rejected"
}

fetch_feed() {
    : > "$MERGE_RAW"
    : > "$REJECTED_NEW"
    RAW_BYTES_TOTAL=0
    RAW_DOMAINS_TOTAL=0
    REJECTED_TOTAL=0
    SOURCES_OK=0
    SOURCES_FAILED=0
    PRIMARY_HTTP_CODE=200
    PRIMARY_ETAG=""
    PRIMARY_LAST_MODIFIED=""
    PRIMARY_SHA256=""
    SOURCE_METADATA_LINES=""
    SOURCE_STATUS_LINES=""

    collect_sources

    while IFS='|' read -r name url format src_min_domains src_min_bytes kind src_sha256; do
        [ -n "$name" ] || continue
        [ -n "$format" ] || format=auto
        [ -n "$src_min_domains" ] || src_min_domains=0
        [ -n "$src_min_bytes" ] || src_min_bytes=0
        [ -n "$kind" ] || kind=http
        [ -n "$src_sha256" ] || src_sha256=""

        # Sumber berjenis axfr tidak pernah diunduh di sini: isinya berasal dari
        # dnstrust-komdigi-sync (SOA serial + AXFR) yang menulis cache per-sumber.
        if [ "$kind" = "axfr" ]; then
            log "source $name kind=axfr, memakai cache hasil dnstrust-komdigi-sync"
            if ! merge_source_cache "$name"; then
                # Instalasi baru: cache belum ada karena sync pertama belum jalan.
                # Jangan gagalkan update feed lain; CDB baru tetap ditolak guard
                # jumlah domain sampai daftar Komdigi tersedia.
                log "WARN cache sumber $name belum ada; menunggu dnstrust-komdigi-sync"
                SOURCE_STATUS_LINES="$SOURCE_STATUS_LINES
source.$name.status=missing"
                SOURCES_FAILED=$((SOURCES_FAILED + 1))
                continue
            fi
            SOURCE_METADATA_LINES="$SOURCE_METADATA_LINES
source.$name.url=$url
source.$name.format=$format
source.$name.count=$MERGE_COUNT
source.$name.status=cached
source.$name.kind=axfr
source.$name.fetched_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            SOURCE_STATUS_LINES="$SOURCE_STATUS_LINES
source.$name.status=cached"
            continue
        fi

        # Sumber yang tidak diminta tetap masuk daftar gabungan lewat cache,
        # supaya CDB tidak pernah kehilangan sumber hanya karena jadwalnya beda.
        fetch_this=1
        if [ -n "$FETCH_SOURCES" ]; then
            fetch_this=0
            case ",$FETCH_SOURCES," in
                *,all,*) fetch_this=1 ;;
                *,other,*) [ "$name" = "komdigi" ] || fetch_this=1 ;;
            esac
            case ",$FETCH_SOURCES," in
                *,"$name",*) fetch_this=1 ;;
            esac
        fi
        if [ "$fetch_this" -eq 0 ]; then
            log "source $name dilewati (--sources=$FETCH_SOURCES), memakai cache"
            merge_source_cache "$name" || fail "cache sumber $name tidak ada; jalankan update penuh sekali"
            SOURCE_METADATA_LINES="$SOURCE_METADATA_LINES
source.$name.url=$url
source.$name.format=$format
source.$name.count=$MERGE_COUNT
source.$name.status=cached
source.$name.fetched_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            SOURCE_STATUS_LINES="$SOURCE_STATUS_LINES
source.$name.status=cached"
            continue
        fi

        raw="$STAGE/$name.raw"
        parsed="$STAGE/$name.parsed"
        domains="$STAGE/$name.domains"
        headers="$STAGE/$name.headers"
        curl_err="$STAGE/$name.curl.err"
        rejected="$STAGE/$name.rejected"
        etag="$SOURCES_STATE/$name.etag"
        cache="$SOURCES_STATE/$name.list"
        status_file="$SOURCES_STATE/$name.status"
        mkdir -p "$SOURCES_STATE"

        # Etag lama hanya berguna kalau cache per-sumber sudah ada. Tanpa cache,
        # HTTP 304 tidak bisa dipakai dan sumber akan dianggap gagal.
        if [ ! -s "$etag" ] && [ -s "$cache" ] && [ "$name" = "$SOURCE_NAME" ] && [ -s "$ACTIVE_ETAG" ]; then
            cp "$ACTIVE_ETAG" "$etag"
        fi

        log "fetch source: $name ($url)"
        http_code=000
        fetch_error=""
        set -- curl \
            --silent --show-error --location --fail \
            --retry 5 --retry-delay 3 --retry-max-time 180 --retry-all-errors \
            --connect-timeout 20 --max-time 900 \
            --speed-limit "$SPEED_LIMIT_BYTES" --speed-time "$SPEED_TIME_SECONDS" \
            --dump-header "$headers" \
            --etag-save "$etag.tmp" \
            --output "$raw" \
            --write-out '%{http_code}'
        if [ -s "$etag" ] && [ -s "$cache" ]; then
            set -- "$@" --etag-compare "$etag"
        fi
        if ! http_code=$("$@" "$url" 2>"$curl_err"); then
            fetch_error=$(tr '\n' ' ' < "$curl_err" | cut -c1-300)
            http_code=000
        fi
        rm -f "$curl_err"

        source_ok=0
        count=0
        if [ "$http_code" = "304" ]; then
            log "source $name unchanged"
            if [ -s "$cache" ]; then
                cat "$cache" >> "$MERGE_RAW"
                count=$(wc -l < "$cache")
                RAW_BYTES_TOTAL=$((RAW_BYTES_TOTAL + $(wc -c < "$cache")))
                RAW_DOMAINS_TOTAL=$((RAW_DOMAINS_TOTAL + count))
                source_ok=1
                if [ "$name" = "$SOURCE_NAME" ] || [ -z "$PRIMARY_SHA256" ]; then
                    PRIMARY_HTTP_CODE=304
                    PRIMARY_ETAG=$(sed -n '1p' "$etag" 2>/dev/null || true)
                    PRIMARY_LAST_MODIFIED=$(awk 'BEGIN{IGNORECASE=1} /^last-modified:/{sub(/^[^:]*:[[:space:]]*/,""); sub(/\r$/,""); print; exit}' "$headers")
                    PRIMARY_SHA256=$(sha256sum "$cache" | awk '{print $1}')
                fi
            else
                fetch_error="HTTP 304 tanpa cache"
            fi
        elif [ "$http_code" = "200" ]; then
            raw_bytes=$(wc -c < "$raw")
            raw_domains=$(wc -l < "$raw")
            raw_sha256=$(sha256sum "$raw" | awk '{print $1}')
            # Diagnostik: sumber ter-unduh tapi tertahan guard harus kelihatan jelas.
            log "source $name downloaded: bytes=$raw_bytes lines=$raw_domains min_bytes=$src_min_bytes"
            # Integritas: bila SOURCE_SHA256 diisi, isi unduhan wajib cocok
            # persis. Mismatch memakai cache last-known-good (status degraded)
            # dan tidak pernah mengganti cache dengan isi yang tidak terverifikasi.
            if [ -n "$src_sha256" ] && [ "$raw_sha256" != "$src_sha256" ]; then
                fetch_error="sha256 mismatch: expected $src_sha256 got $raw_sha256"
            elif [ "$raw_bytes" -lt "$src_min_bytes" ]; then
                fetch_error="download $raw_bytes bytes < minimum $src_min_bytes"
            elif head -c 4096 "$raw" | grep -Eiq '<html|<!doctype|access denied'; then
                fetch_error="response looks like HTML"
            else
                parse_source "$format" "$raw" "$parsed"
                validate_domains "$parsed" "$domains" "$rejected"
                parsed_rejected=$(wc -l < "$rejected")
                LC_ALL=C sort -u "$domains" > "$domains.sorted"
                count=$(wc -l < "$domains.sorted")
                if [ "$count" -lt "$src_min_domains" ]; then
                    fetch_error="normalized $count domains < minimum $src_min_domains"
                elif [ "$parsed_rejected" -gt "$MAX_REJECTED_LINES" ]; then
                    fetch_error="too many rejected lines: $parsed_rejected"
                else
                    mv "$domains.sorted" "$cache"
                    cat "$cache" >> "$MERGE_RAW"
                    cat "$rejected" >> "$REJECTED_NEW"
                    RAW_BYTES_TOTAL=$((RAW_BYTES_TOTAL + raw_bytes))
                    RAW_DOMAINS_TOTAL=$((RAW_DOMAINS_TOTAL + raw_domains))
                    REJECTED_TOTAL=$((REJECTED_TOTAL + parsed_rejected))
                    if [ -n "$src_sha256" ]; then
                        log "source $name sha256 verified ($raw_sha256)"
                    fi
                    if [ -s "$etag.tmp" ]; then
                        mv "$etag.tmp" "$etag"
                    fi
                    source_ok=1
                    if [ "$name" = "$SOURCE_NAME" ] || [ -z "$PRIMARY_SHA256" ]; then
                        PRIMARY_HTTP_CODE=200
                        PRIMARY_ETAG=$(sed -n '1p' "$etag" 2>/dev/null || true)
                        PRIMARY_LAST_MODIFIED=$(awk 'BEGIN{IGNORECASE=1} /^last-modified:/{sub(/^[^:]*:[[:space:]]*/,""); sub(/\r$/,""); print; exit}' "$headers")
                        PRIMARY_SHA256=$(sha256sum "$raw" | awk '{print $1}')
                    fi
                fi
            fi
        else
            fetch_error=${fetch_error:-"HTTP $http_code"}
        fi

        rm -f "$etag.tmp" "$domains.sorted" 2>/dev/null || true

        if [ "$source_ok" -eq 0 ]; then
            if [ -s "$cache" ]; then
                log "source $name degraded, memakai cache: $fetch_error"
                cat "$cache" >> "$MERGE_RAW"
                count=$(wc -l < "$cache")
                RAW_BYTES_TOTAL=$((RAW_BYTES_TOTAL + $(wc -c < "$cache")))
                RAW_DOMAINS_TOTAL=$((RAW_DOMAINS_TOTAL + count))
                status=degraded
                SOURCES_FAILED=$((SOURCES_FAILED + 1))
            else
                log "source $name gagal tanpa cache: $fetch_error"
                status=error
                SOURCES_FAILED=$((SOURCES_FAILED + 1))
                count=0
            fi
        else
            status=ok
            SOURCES_OK=$((SOURCES_OK + 1))
        fi

        {
            printf 'name=%s\n' "$name"
            printf 'url=%s\n' "$url"
            printf 'format=%s\n' "$format"
            printf 'enabled=1\n'
            printf 'count=%s\n' "$count"
            printf 'status=%s\n' "$status"
            printf 'fetched_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            printf 'error=%s\n' "${fetch_error:-}"
        } > "$status_file.tmp"
        mv "$status_file.tmp" "$status_file"

        SOURCE_METADATA_LINES="$SOURCE_METADATA_LINES
source.$name.url=$url
source.$name.format=$format
source.$name.count=$count
source.$name.status=$status
source.$name.fetched_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        SOURCE_STATUS_LINES="$SOURCE_STATUS_LINES
source.$name.status=$status"
    done < "$SOURCES_LIST"

    if [ "$SOURCES_OK" -eq 0 ] && [ "$SOURCES_FAILED" -gt 0 ]; then
        fail "semua sumber gagal dan tidak ada cache yang valid"
    fi

    LC_ALL=C sort -u "$MERGE_RAW" > "$LIST_NEW"
    FEED_DOMAINS=$(wc -l < "$LIST_NEW")
    if [ "$FEED_DOMAINS" -lt "$MIN_DOMAINS" ]; then
        fail "normalized list rejected: $FEED_DOMAINS domains, minimum $MIN_DOMAINS"
    fi
    if [ "$RAW_BYTES_TOTAL" -lt "$MIN_BYTES" ]; then
        fail "download rejected: $RAW_BYTES_TOTAL bytes, minimum $MIN_BYTES"
    fi
    if [ "$REJECTED_TOTAL" -gt "$MAX_REJECTED_LINES" ]; then
        fail "normalized list rejected: $REJECTED_TOTAL invalid lines"
    fi
    log "feed merged: sources_ok=$SOURCES_OK failed=$SOURCES_FAILED domains=$FEED_DOMAINS"
}

# Mode manual: ulangi sampai isi TSV stabil, supaya klik ganda / edit saat run
# berjalan tetap menghasilkan satu aktivasi yang memuat versi terakhir.
if [ "$UPDATE_MODE" = "manual" ] && [ "${MANUAL_LOOP:-1}" = "1" ]; then
    [ -f "$MANUAL_FILE" ] || fail "manual list not found: $MANUAL_FILE"
    previous=""
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        current=$(sha256sum "$MANUAL_FILE" | awk '{print $1}')
        [ "$current" = "$previous" ] && break
        previous=$current
        attempts=$((attempts + 1))
        MANUAL_LOOP=0 UPDATE_MODE=manual "$0" || exit $?
    done
    if [ "$attempts" -ge 5 ]; then
        log "WARN manual list masih berubah; menyisakan marker pending"
    fi
    rm -f "$MANUAL_PENDING"
    log "manual blacklist apply finished"
    exit 0
fi

mkdir -p "$DBDIR" "$ROOT_STATE" "$(dirname "$LOCK")"
chmod 0700 "$ROOT_STATE" 2>/dev/null || true
validate_uint MIN_BYTES "$MIN_BYTES"
validate_uint MIN_DOMAINS "$MIN_DOMAINS"
validate_uint MIN_FREE_BYTES "$MIN_FREE_BYTES"
validate_uint MAX_SHRINK_PERCENT "$MAX_SHRINK_PERCENT"
validate_uint RELATIVE_CHECK_MIN_DOMAINS "$RELATIVE_CHECK_MIN_DOMAINS"
validate_uint MAX_REJECTED_LINES "$MAX_REJECTED_LINES"
validate_uint HEALTHCHECK_PORT "$HEALTHCHECK_PORT"
validate_uint LOCK_HOLD_SECONDS "$LOCK_HOLD_SECONDS"
validate_uint MANUAL_MAX_ENTRIES "$MANUAL_MAX_ENTRIES"
validate_uint MANUAL_LOCK_WAIT_SECONDS "$MANUAL_LOCK_WAIT_SECONDS"
if [ "$MAX_SHRINK_PERCENT" -gt 99 ]; then
    fail "MAX_SHRINK_PERCENT must be between 0 and 99"
fi

exec 9>"$LOCK"
if [ "$UPDATE_MODE" = "manual" ]; then
    if ! flock -w "$MANUAL_LOCK_WAIT_SECONDS" 9; then
        fail "manual apply lock timeout setelah ${MANUAL_LOCK_WAIT_SECONDS}s"
    fi
else
    # Build-only dipicu oleh perubahan sumber yang lain (mis. serial Komdigi).
    # Menunggu lock sejenak lebih baik daripada run yang dibuang, tetapi tetap
    # dibatasi supaya timer tidak menumpuk.
    build_lock_wait=0
    if [ "$BUILD_ONLY" -eq 1 ]; then
        build_lock_wait=${BUILD_ONLY_LOCK_WAIT_SECONDS:-300}
    fi
    if ! flock -w "$build_lock_wait" 9; then
        log "update already running"
        exit 0
    fi
fi

if [ "$LOCK_HOLD_SECONDS" -gt 0 ]; then
    sleep "$LOCK_HOLD_SECONDS"
fi

recover_pending_activation

free_kb=$(df -Pk "$DBDIR" | awk 'NR==2 {print $4}')
case "$free_kb" in
    ''|*[!0-9]*) fail "unable to determine free disk space" ;;
esac
db_fstype=$(findmnt -n -o FSTYPE -T "$DBDIR" 2>/dev/null || true)
if [ "$free_kb" -eq 0 ] && [ "$db_fstype" = "tmpfs" ]; then
    free_kb=$(awk '/^MemAvailable:/{print $2; exit}' /proc/meminfo)
    case "$free_kb" in
        ''|*[!0-9]*) fail "unable to determine available memory for tmpfs" ;;
    esac
fi
free_bytes=$((free_kb * 1024))
if [ "$free_bytes" -lt "$MIN_FREE_BYTES" ]; then
    fail "insufficient free space: $free_bytes bytes, minimum $MIN_FREE_BYTES"
fi

mkdir "$STAGE"
started_at=$(date +%s)

# Daftar TLD resmi IANA dipakai validate_domains untuk membuang domain dengan
# TLD tidak ada (fail-open bila gagal diunduh).
ensure_tld_list

if [ -n "$INGEST_SOURCE" ]; then
    ingest_feed
    reuse_feed
elif [ "$BUILD_ONLY" -eq 1 ]; then
    reuse_feed
elif [ "$UPDATE_MODE" = "feed" ]; then
    fetch_feed
else
    [ -s "$ACTIVE_FEED" ] || fail "trust.feed missing; jalankan update feed sekali"
    cp "$ACTIVE_FEED" "$LIST_NEW"
    FEED_DOMAINS=$(wc -l < "$LIST_NEW")
    : > "$REJECTED_NEW"
    RAW_BYTES_TOTAL=0
    RAW_DOMAINS_TOTAL=0
    REJECTED_TOTAL=0
    PRIMARY_HTTP_CODE=200
    PRIMARY_ETAG=$(sed -n 's/^etag=//p' "$ACTIVE_METADATA" 2>/dev/null || true)
    PRIMARY_LAST_MODIFIED=$(sed -n 's/^last_modified=//p' "$ACTIVE_METADATA" 2>/dev/null || true)
    PRIMARY_SHA256=$(sed -n 's/^source_sha256=//p' "$ACTIVE_METADATA" 2>/dev/null || true)
    SOURCE_METADATA_LINES=""
    SOURCE_STATUS_LINES=""
fi

if [ "$FAULT_POINT" = "after-download" ]; then
    fail "injected fault after download"
fi

# ---- Entri manual (Phase 3C) ----
if [ -f "$MANUAL_FILE" ]; then
    awk -F '\t' 'NF >= 1 { print $1 }' "$MANUAL_FILE" > "$MANUAL_RAW"
else
    : > "$MANUAL_RAW"
fi
MANUAL_INPUT=$(awk 'NF { n++ } END { print n+0 }' "$MANUAL_RAW")
if [ "$MANUAL_INPUT" -gt "$MANUAL_MAX_ENTRIES" ]; then
    if [ "$UPDATE_MODE" = "manual" ]; then
        fail "manual entries exceed $MANUAL_MAX_ENTRIES"
    fi
    log "WARN manual entries exceed limit; hanya $MANUAL_MAX_ENTRIES pertama dipakai"
    head -n "$MANUAL_MAX_ENTRIES" "$MANUAL_RAW" > "$MANUAL_RAW.capped"
    mv "$MANUAL_RAW.capped" "$MANUAL_RAW"
fi
validate_domains "$MANUAL_RAW" "$MANUAL_LIST" "$MANUAL_REJECTED_NEW"
MANUAL_COUNT=$(wc -l < "$MANUAL_LIST")

if [ -s "$MANUAL_LIST" ]; then
    cat "$LIST_NEW" "$MANUAL_LIST" | LC_ALL=C sort -u > "$MERGED_NEW"
else
    cp "$LIST_NEW" "$MERGED_NEW"
fi
ACTIVE_DOMAINS=$(wc -l < "$MERGED_NEW")
REJECTED_DOMAINS=$(wc -l < "$REJECTED_NEW")
MANUAL_REJECTED=$(wc -l < "$MANUAL_REJECTED_NEW")

# Deduplikasi terjadi di dua tempat: gabungan antar-sumber ($LIST_NEW) dan
# gabungan feed+manual ($MERGED_NEW). Hitung berapa yang benar-benar dibuang
# supaya laporan tidak lagi selalu 0.
FEED_DUPLICATES=$((RAW_DOMAINS_TOTAL - FEED_DOMAINS))
if [ "$FEED_DUPLICATES" -lt 0 ]; then
    FEED_DUPLICATES=0
fi
MANUAL_DUPLICATES=$((MANUAL_COUNT + FEED_DOMAINS - ACTIVE_DOMAINS))
if [ "$MANUAL_DUPLICATES" -lt 0 ]; then
    MANUAL_DUPLICATES=0
fi
DUPLICATE_DOMAINS=$((FEED_DUPLICATES + MANUAL_DUPLICATES))
log "duplikat dibuang: feed=$FEED_DUPLICATES manual=$MANUAL_DUPLICATES total=$DUPLICATE_DOMAINS (raw=$RAW_DOMAINS_TOTAL aktif=$ACTIVE_DOMAINS)"

FEED_SHA256=$(sha256sum "$LIST_NEW" | awk '{print $1}')
MANUAL_SHA256=$(sha256sum "$MANUAL_FILE" 2>/dev/null | awk '{print $1}' || true)
ACTIVE_FEED_SHA256=$(sed -n 's/^feed_sha256=//p' "$ACTIVE_METADATA" 2>/dev/null || true)
ACTIVE_MANUAL_SHA256=$(sed -n 's/^manual_sha256=//p' "$ACTIVE_METADATA" 2>/dev/null || true)

if [ -s "$ACTIVE_CDB" ] && [ -s "$ACTIVE_LIST" ] \
    && [ "$FEED_SHA256" = "$ACTIVE_FEED_SHA256" ] \
    && [ "$MANUAL_SHA256" = "$ACTIVE_MANUAL_SHA256" ]; then
    cat > "$ACTIVE_LASTCHECK.tmp" <<EOF
checked_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
source_url=$SOURCE_URL
http_status=$PRIMARY_HTTP_CODE
etag=$PRIMARY_ETAG
last_modified=$PRIMARY_LAST_MODIFIED
source_sha256=$PRIMARY_SHA256
result=unchanged-by-content-hash
manual_domains=$MANUAL_COUNT
EOF
    mv "$ACTIVE_LASTCHECK.tmp" "$ACTIVE_LASTCHECK"
    rm -f "$DBDIR/blacklist.db.failed"
    log "content unchanged: feed_sha256=$FEED_SHA256 manual_sha256=$MANUAL_SHA256"
    activity_event update_blacklist success "Tidak ada perubahan daftar (sha256 sama)" \
        "trigger=$TRIGGER active=$ACTIVE_DOMAINS feed=$FEED_DOMAINS"
    exit 0
fi

previous_count=0
if [ -s "$ACTIVE_COUNT" ]; then
    previous_count=$(sed -n '1p' "$ACTIVE_COUNT")
elif [ -s "$ACTIVE_LIST" ]; then
    previous_count=$(wc -l < "$ACTIVE_LIST")
fi
case "$previous_count" in
    ''|*[!0-9]*) previous_count=0 ;;
esac

if [ "$previous_count" -ge "$RELATIVE_CHECK_MIN_DOMAINS" ]; then
    minimum_relative=$((previous_count * (100 - MAX_SHRINK_PERCENT) / 100))
    if [ "$ACTIVE_DOMAINS" -lt "$minimum_relative" ]; then
        fail "list shrank from $previous_count to $ACTIVE_DOMAINS; minimum allowed $minimum_relative"
    fi
fi

printf '%s\n' "$ACTIVE_DOMAINS" > "$COUNT_NEW"
build_started=$(date +%s)
(
    cd "$STAGE"
    "$BLCREATE_COMMAND" < trust.txt
)
build_finished=$(date +%s)
[ -s "$CDB_NEW" ] || fail "blcreate did not produce blacklist.db"
chmod 0644 "$CDB_NEW"

if [ "$FAULT_POINT" = "after-build" ]; then
    fail "injected fault after build"
fi

finished_at=$(date +%s)
if [ "$UPDATE_MODE" = "manual" ] && [ -s "$ACTIVE_METADATA" ]; then
    grep -v -E '^(active_domains|rejected_domains|duplicate_domains|feed_duplicates|manual_duplicates|cdb_bytes|blcreate_seconds|feed_domains|feed_sha256|manual_domains|manual_input_entries|manual_rejected|manual_sha256|manual_applied_at|mode|raw_bytes|raw_domains|download_validate_build_seconds)=' \
        "$ACTIVE_METADATA" > "$METADATA_NEW" || true
else
    : > "$METADATA_NEW"
    {
        printf 'source_name=%s\n' "$SOURCE_NAME"
        printf 'source_url=%s\n' "$SOURCE_URL"
        printf 'updated_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf 'http_status=%s\n' "$PRIMARY_HTTP_CODE"
        printf 'etag=%s\n' "$PRIMARY_ETAG"
        printf 'last_modified=%s\n' "$PRIMARY_LAST_MODIFIED"
        printf 'source_sha256=%s\n' "$PRIMARY_SHA256"
        printf '%s\n' "$SOURCE_METADATA_LINES"
    } >> "$METADATA_NEW"
fi
cat >> "$METADATA_NEW" <<EOF
mode=$UPDATE_MODE
trigger=$TRIGGER
raw_bytes=$RAW_BYTES_TOTAL
raw_domains=$RAW_DOMAINS_TOTAL
feed_domains=$FEED_DOMAINS
feed_sha256=$FEED_SHA256
active_domains=$ACTIVE_DOMAINS
rejected_domains=$REJECTED_DOMAINS
duplicate_domains=$DUPLICATE_DOMAINS
feed_duplicates=$FEED_DUPLICATES
manual_duplicates=$MANUAL_DUPLICATES
manual_domains=$MANUAL_COUNT
manual_input_entries=$MANUAL_INPUT
manual_rejected=$MANUAL_REJECTED
manual_sha256=$MANUAL_SHA256
manual_applied_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cdb_bytes=$(wc -c < "$CDB_NEW")
download_validate_build_seconds=$((finished_at - started_at))
blcreate_seconds=$((build_finished - build_started))
EOF

cat > "$PENDING.tmp" <<EOF
stage=$STAGE
started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
mv "$PENDING.tmp" "$PENDING"

rotate_previous_generation

mv "$CDB_NEW" "$ACTIVE_CDB"
if [ "$UPDATE_MODE" = "feed" ]; then
    mv "$MERGE_RAW" "$ACTIVE_RAW"
else
    [ -f "$ACTIVE_RAW" ] || : > "$ACTIVE_RAW"
fi
mv "$LIST_NEW" "$ACTIVE_FEED"
mv "$MERGED_NEW" "$ACTIVE_LIST"
mv "$REJECTED_NEW" "$ACTIVE_REJECTED"
mv "$METADATA_NEW" "$ACTIVE_METADATA"
mv "$COUNT_NEW" "$ACTIVE_COUNT"
mv "$MANUAL_REJECTED_NEW" "$ACTIVE_MANUAL_REJECTED"

if [ "$FAULT_POINT" = "after-activate" ]; then
    log "injecting hard crash after activation"
    kill -9 $$
fi

if ! "$DN_COMMAND" refresh; then
    rollback_previous "dnstrust-unbound refresh failed"
    fail "new database activation failed"
fi

if ! health_check; then
    rollback_previous "post-refresh health check failed"
    fail "new database failed health check"
fi

if [ -s "$ETAG_NEW" ]; then
    mv "$ETAG_NEW" "$ACTIVE_ETAG"
fi
rm -f "$DBDIR/blacklist.db.failed"
cat > "$ACTIVE_LASTCHECK.tmp" <<EOF
checked_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
source_url=$SOURCE_URL
http_status=$PRIMARY_HTTP_CODE
etag=$PRIMARY_ETAG
last_modified=$PRIMARY_LAST_MODIFIED
source_sha256=$PRIMARY_SHA256
result=activated
manual_domains=$MANUAL_COUNT$SOURCE_STATUS_LINES
EOF
mv "$ACTIVE_LASTCHECK.tmp" "$ACTIVE_LASTCHECK"
rm -f "$PENDING"

if [ "$UPDATE_MODE" = "manual" ]; then
    write_manual_status success "manual_domains=$MANUAL_COUNT" "message=activated"
fi

log "blacklist activated: mode=$UPDATE_MODE feed=$FEED_DOMAINS manual=$MANUAL_COUNT active=$ACTIVE_DOMAINS rejected=$REJECTED_DOMAINS bytes=$RAW_BYTES_TOTAL"
# Jawaban lama (termasuk cache per-subnet karena ECS) harus dibuang supaya domain
# yang baru masuk daftar langsung terblokir untuk semua klien.
if "$DN_COMMAND" flush >/dev/null 2>&1; then
    log "cache resolver dibersihkan setelah aktivasi"
else
    log "PERINGATAN: flush cache resolver gagal (dilewati)"
fi
if [ "$UPDATE_MODE" = "manual" ]; then
    activity_event manual_blacklist success "Daftar manual diterapkan: $MANUAL_COUNT entri" \
        "trigger=$TRIGGER active=$ACTIVE_DOMAINS feed=$FEED_DOMAINS"
else
    activity_event update_blacklist success "CDB diperbarui: $ACTIVE_DOMAINS domain" \
        "trigger=$TRIGGER feed=$FEED_DOMAINS manual=$MANUAL_COUNT detik=$((finished_at - started_at))"
fi
