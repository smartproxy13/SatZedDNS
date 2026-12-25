#!/bin/bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMPDIR=${TMPDIR:-/tmp}
TEST_ROOT=$(mktemp -d "$TMPDIR/komdigi-sync-test.XXXXXX")
trap 'rm -rf "$TEST_ROOT"' EXIT

mkdir -p "$TEST_ROOT/bin"
cat > "$TEST_ROOT/bin/flock" <<'MOCK_FLOCK'
#!/bin/sh
exit 0
MOCK_FLOCK
cat > "$TEST_ROOT/bin/dig" <<'MOCK_DIG'
#!/bin/sh
last=
master=
has_tcp=0
for arg in "$@"; do
    case "$arg" in
        @*) master=${arg#@} ;;
        +tcp) has_tcp=1 ;;
    esac
    last=$arg
done
if [ "$has_tcp" -eq 1 ] && [ -n "${MOCK_DIG_LOG:-}" ]; then
    printf '%s\n' "$last" >> "$MOCK_DIG_LOG"
fi
if [ "$has_tcp" -eq 1 ] && [ "${MOCK_SLEEP:-0}" -gt 0 ]; then
    sleep "$MOCK_SLEEP"
fi
case "$last" in
    SOA)
        soa_serial=${MOCK_SERIAL:-11}
        if [ "$master" = "${MOCK_SECOND_MASTER:-backup.example}" ]; then
            soa_serial=${MOCK_SECOND_SERIAL:-$soa_serial}
        fi
        printf '%s\n' "trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. $soa_serial 3600 600 86400 60"
        printf '%s\n' ';; Query time: 1 msec'
        ;;
    AXFR)
        cat "$MOCK_AXFR_FILE"
        ;;
    IXFR=*)
        cat "$MOCK_XFER_FILE"
        ;;
    *)
        echo "unexpected mock dig query for $master: $last" >&2
        exit 2
        ;;
esac
exit "${MOCK_DIG_EXIT:-0}"
MOCK_DIG
cat > "$TEST_ROOT/bin/update-blacklist" <<'MOCK_UPDATE'
#!/bin/sh
sleep 1
cp "$STATE_DIR/komdigi.ingest" "$STATE_DIR/komdigi.list"
MOCK_UPDATE
chmod +x "$TEST_ROOT/bin/flock" "$TEST_ROOT/bin/dig" "$TEST_ROOT/bin/update-blacklist"

fail() { echo "FAIL: $*" >&2; exit 1; }

prepare_state() {
    TEST_CASE=$1
    TEST_DIR="$TEST_ROOT/$TEST_CASE"
    mkdir -p "$TEST_DIR/state" "$TEST_DIR/db/sources"
    printf '%s\n' keep.example gone.example | LC_ALL=C sort > "$TEST_DIR/state/komdigi.apex"
    cp "$TEST_DIR/state/komdigi.apex" "$TEST_DIR/state/komdigi.list"
    printf '10\n' > "$TEST_DIR/state/komdigi.serial"
    printf '10\n' > "$TEST_DIR/state/komdigi.applied_serial"
    sha256sum "$TEST_DIR/state/komdigi.list" | awk '{print $1}' > "$TEST_DIR/state/komdigi.applied_sha256"
    printf 'master.example\n' > "$TEST_DIR/masters"
}

snapshot_state() {
    sha256sum "$TEST_DIR/state/komdigi.apex" "$TEST_DIR/state/komdigi.applied_serial" \
        "$TEST_DIR/state/komdigi.applied_sha256" "$TEST_DIR/state/komdigi.serial" \
        "$TEST_DIR/state/komdigi.list" | awk '{print $1}' > "$TEST_DIR/state.snapshot"
}

assert_state_unchanged() {
    sha256sum "$TEST_DIR/state/komdigi.apex" "$TEST_DIR/state/komdigi.applied_serial" \
        "$TEST_DIR/state/komdigi.applied_sha256" "$TEST_DIR/state/komdigi.serial" \
        "$TEST_DIR/state/komdigi.list" | awk '{print $1}' > "$TEST_DIR/state.actual"
    diff -u "$TEST_DIR/state.snapshot" "$TEST_DIR/state.actual" || fail 'failed transfer changed active state'
}

run_sync() {
    PATH_OVERRIDE="$TEST_ROOT/bin:$PATH" \
    PATH="$TEST_ROOT/bin:$PATH" \
    STATE_DIR="$TEST_DIR/state" \
    DBDIR="$TEST_DIR/db" \
    KOMDIGI_LOCK="$TEST_DIR/lock" \
    KOMDIGI_MASTERS_FILE="$TEST_DIR/masters" \
    KOMDIGI_MASTERS=${TEST_MASTERS:-master.example} \
    KOMDIGI_MIN_DOMAINS=1 \
    KOMDIGI_AXFR_TIMEOUT=${TEST_TIMEOUT:-3} \
    KOMDIGI_PERMIT_TIMEOUT=1 \
    DIG="$TEST_ROOT/bin/dig" \
    UPDATE_SCRIPT="$TEST_ROOT/bin/update-blacklist" \
    MOCK_SERIAL=${TEST_SERIAL:-11} \
    MOCK_SECOND_MASTER=backup.example \
    MOCK_SECOND_SERIAL=${TEST_SECOND_SERIAL:-${TEST_SERIAL:-11}} \
    MOCK_DIG_EXIT=${TEST_DIG_EXIT:-0} \
    MOCK_SLEEP=${TEST_SLEEP:-0} \
    MOCK_DIG_LOG="$TEST_DIR/dig.log" \
    MOCK_XFER_FILE="$TEST_DIR/transfer.txt" \
    MOCK_AXFR_FILE="$TEST_DIR/transfer.txt" \
    sh "$ROOT/src/scripts/komdigi-sync.sh" "$@"
}

test_ixfr_applies_deletes_then_adds() {
    prepare_state ixfr-delete-add
    cat > "$TEST_DIR/transfer.txt" <<'IXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
new.example.trustpositifkominfo. 60 IN CNAME new-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
IXFR
    run_sync > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'one-delta IXFR should succeed'; }
    printf '%s\n' keep.example new.example > "$TEST_DIR/expected"
    diff -u "$TEST_DIR/expected" "$TEST_DIR/state/komdigi.apex" || fail 'IXFR delete/add order produced the wrong apex list'
    [ "$(cat "$TEST_DIR/state/komdigi.applied_serial")" = 11 ] || fail 'applied serial did not advance to 11'
    echo 'PASS: IXFR deletes then adds records'
}

test_serial_only_ixfr_advances_applied_serial() {
    prepare_state serial-only
    cat > "$TEST_DIR/transfer.txt" <<'IXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
IXFR
    run_sync > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'serial-only IXFR should succeed'; }
    [ "$(cat "$TEST_DIR/state/komdigi.applied_serial")" = 11 ] || fail 'content-unchanged did not advance applied_serial'
    [ "$(cat "$TEST_DIR/state/komdigi.serial")" = 11 ] || fail 'serial metadata did not advance'
    diff -u <(printf '%s\n' keep.example gone.example | LC_ALL=C sort) "$TEST_DIR/state/komdigi.apex" || fail 'serial-only IXFR changed the base list'
    : > "$TEST_DIR/dig.log"
    run_sync > "$TEST_DIR/nochange.log" 2>&1 || { cat "$TEST_DIR/nochange.log" >&2; fail 'unchanged cycle should succeed'; }
    [ ! -s "$TEST_DIR/dig.log" ] || fail 'unchanged cycle started a transfer'
    echo 'PASS: serial-only IXFR advances state and next cycle skips transfer'
}

test_ixfr_single_soa_nochange() {
    prepare_state ixfr-nochange
    printf '11\n' > "$TEST_DIR/state/komdigi.applied_serial"
    cat > "$TEST_DIR/transfer.txt" <<'IXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
IXFR
    run_sync > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'single-SOA no-change response should succeed'; }
    [ "$(cat "$TEST_DIR/state/komdigi.applied_serial")" = 11 ] || fail 'single-SOA response changed the applied serial incorrectly'
    diff -u <(printf '%s\n' keep.example gone.example | LC_ALL=C sort) "$TEST_DIR/state/komdigi.apex" || fail 'single-SOA response changed the base list'
    echo 'PASS: RFC single-SOA no-change response'
}

test_multiple_ixfr_deltas_apply_in_order() {
    prepare_state multiple-deltas
    TEST_SERIAL=12
    cat > "$TEST_DIR/transfer.txt" <<'IXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 12 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
mid.example.trustpositifkominfo. 60 IN CNAME mid-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
keep.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 12 3600 600 86400 60
final.example.trustpositifkominfo. 60 IN CNAME final-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 12 3600 600 86400 60
IXFR
    run_sync > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'multi-delta IXFR should succeed'; }
    printf '%s\n' final.example mid.example > "$TEST_DIR/expected"
    diff -u "$TEST_DIR/expected" "$TEST_DIR/state/komdigi.apex" || fail 'multi-delta IXFR did not apply deltas oldest-first'
    [ "$(cat "$TEST_DIR/state/komdigi.applied_serial")" = 12 ] || fail 'multi-delta applied serial did not advance'
    unset TEST_SERIAL
    echo 'PASS: multi-delta IXFR applies deltas oldest-first'
}

test_ixfr_add_then_delete_same_batch_is_absent() {
    prepare_state add-then-delete
    TEST_SERIAL=12
    cat > "$TEST_DIR/transfer.txt" <<'IXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 12 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
fresh.example.trustpositifkominfo. 60 IN CNAME new-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
fresh.example.trustpositifkominfo. 60 IN CNAME new-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 12 3600 600 86400 60
final.example.trustpositifkominfo. 60 IN CNAME final-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 12 3600 600 86400 60
IXFR
    run_sync > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'add-then-delete IXFR should succeed'; }
    printf '%s\n' final.example keep.example > "$TEST_DIR/expected"
    diff -u "$TEST_DIR/expected" "$TEST_DIR/state/komdigi.apex" || fail 'a name added then deleted in the same IXFR batch must not survive'
    [ "$(cat "$TEST_DIR/state/komdigi.applied_serial")" = 12 ] || fail 'add-then-delete applied serial did not advance'
    unset TEST_SERIAL
    echo 'PASS: name added then deleted in same IXFR batch stays absent'
}

test_full_mode_forces_axfr_when_serial_unchanged() {
    prepare_state full-mode-reconcile
    TEST_SERIAL=10
    cat > "$TEST_DIR/transfer.txt" <<'AXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
recovered.example.trustpositifkominfo. 60 IN CNAME target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
AXFR
    run_sync --full > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'full mode AXFR should succeed'; }
    grep -qx 'AXFR' "$TEST_DIR/dig.log" || fail '--full did not force a full AXFR despite unchanged serial'
    printf '%s\n' recovered.example > "$TEST_DIR/expected"
    diff -u "$TEST_DIR/expected" "$TEST_DIR/state/komdigi.apex" || fail '--full did not replace the list with the AXFR content'
    grep -qx 'trigger=full' "$TEST_DIR/state/komdigi.meta" || fail '--full meta did not record trigger=full'
    grep -qx 'transfer=axfr' "$TEST_DIR/state/komdigi.meta" || fail '--full meta did not record transfer=axfr'
    unset TEST_SERIAL
    echo 'PASS: --full forces AXFR even when serial is unchanged'
}

test_full_mode_same_content_keeps_list() {
    prepare_state full-mode-nochange
    TEST_SERIAL=10
    cat > "$TEST_DIR/transfer.txt" <<'AXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
keep.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
AXFR
    run_sync --full > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'full mode nochange AXFR should succeed'; }
    grep -qx 'AXFR' "$TEST_DIR/dig.log" || fail '--full did not request AXFR'
    diff -u <(printf '%s\n' gone.example keep.example | LC_ALL=C sort) "$TEST_DIR/state/komdigi.apex" || fail '--full with identical content changed the list'
    grep -qx 'result=content-unchanged' "$TEST_DIR/state/komdigi.meta" || fail '--full identical content should report content-unchanged'
    unset TEST_SERIAL
    echo 'PASS: --full with identical content skips rebuild'
}

test_ixfr_axfr_fallback() {
    prepare_state ixfr-axfr-fallback
    cat > "$TEST_DIR/transfer.txt" <<'AXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
fallback.example.trustpositifkominfo. 60 IN CNAME target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
AXFR
    run_sync > "$TEST_DIR/run.log" 2>&1 || { cat "$TEST_DIR/run.log" >&2; fail 'IXFR fallback AXFR should succeed'; }
    printf '%s\n' fallback.example > "$TEST_DIR/expected"
    diff -u "$TEST_DIR/expected" "$TEST_DIR/state/komdigi.apex" || fail 'AXFR fallback did not replace the base list'
    [ "$(cat "$TEST_DIR/state/komdigi.applied_serial")" = 11 ] || fail 'fallback AXFR serial did not advance'
    echo 'PASS: IXFR full-transfer fallback'
}

test_bad_transfers_do_not_mutate_state() {
    prepare_state truncated-transfer
    cat > "$TEST_DIR/transfer.txt" <<'TRUNCATED'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
new.example.trustpositifkominfo. 60 IN CNAME new-target.example.
TRUNCATED
    snapshot_state
    if run_sync > "$TEST_DIR/run.log" 2>&1; then fail 'truncated IXFR was accepted'; fi
    assert_state_unchanged

    prepare_state bad-framing
    cat > "$TEST_DIR/transfer.txt" <<'BADFRAMING'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
stray.example.trustpositifkominfo. 60 IN CNAME target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
new.example.trustpositifkominfo. 60 IN CNAME new-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
BADFRAMING
    snapshot_state
    if run_sync > "$TEST_DIR/run.log" 2>&1; then fail 'non-adjacent opening IXFR SOAs were accepted'; fi
    assert_state_unchanged

    prepare_state producer-failure
    cat > "$TEST_DIR/transfer.txt" <<'IXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
new.example.trustpositifkominfo. 60 IN CNAME new-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
IXFR
    snapshot_state
    TEST_DIG_EXIT=7
    if run_sync > "$TEST_DIR/run.log" 2>&1; then fail 'nonzero dig exit was accepted'; fi
    unset TEST_DIG_EXIT
    assert_state_unchanged

    prepare_state timed-out-transfer
    cat > "$TEST_DIR/transfer.txt" <<'IXFR'
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 10 3600 600 86400 60
gone.example.trustpositifkominfo. 60 IN CNAME old-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
new.example.trustpositifkominfo. 60 IN CNAME new-target.example.
trustpositifkominfo. 60 IN SOA ns.example. hostmaster.example. 11 3600 600 86400 60
IXFR
    snapshot_state
    TEST_TIMEOUT=1
    TEST_SLEEP=3
    if run_sync > "$TEST_DIR/run.log" 2>&1; then fail 'timed-out transfer was accepted'; fi
    unset TEST_TIMEOUT TEST_SLEEP
    assert_state_unchanged
    echo 'PASS: truncated, malformed, failed, and timed-out transfers preserve state'
}

test_master_serial_disagreement_stops_sync() {
    prepare_state serial-disagreement
    snapshot_state
    TEST_MASTERS='master.example backup.example'
    TEST_SECOND_SERIAL=12
    if run_sync > "$TEST_DIR/run.log" 2>&1; then fail 'different master serials were accepted'; fi
    unset TEST_MASTERS TEST_SECOND_SERIAL
    assert_state_unchanged
    [ ! -s "$TEST_DIR/dig.log" ] || fail 'transfer started despite master serial disagreement'
    echo 'PASS: inconsistent upstream serials stop synchronization'
}

test_ixfr_applies_deletes_then_adds
test_serial_only_ixfr_advances_applied_serial
test_ixfr_single_soa_nochange
test_multiple_ixfr_deltas_apply_in_order
test_ixfr_add_then_delete_same_batch_is_absent
test_full_mode_forces_axfr_when_serial_unchanged
test_full_mode_same_content_keeps_list
test_ixfr_axfr_fallback
test_bad_transfers_do_not_mutate_state
test_master_serial_disagreement_stops_sync

