#!/usr/bin/env python3
"""Uji unit guard ingest peer RTBH (tanpa menulis DB / BIRD produksi).

Jalankan di host RTBH dengan env /etc/default/rtbh-app dimuat:

    set -a; . /etc/default/rtbh-app; set +a
    /opt/rtbh-app/.venv/bin/python tests/uji_guard_peer_ingest.py
"""
import os
import subprocess
import sys
import tempfile
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["RTBH_DISABLE_SCHEDULER"] = "1"
_TMPDIR = tempfile.mkdtemp(prefix="rtbh-guard-")
os.environ["RTBH_BIRD_SYNC_PENDING"] = os.path.join(_TMPDIR, "bird-sync.pending")

# Stub modul app: import `app` menjalankan ensure_schema() + record_stats_snapshot()
# ke DB produksi. Unit test ini tidak boleh menyentuh DB/BIRD.
_fake_app = types.ModuleType("app")


def _no_db():
    raise RuntimeError("DB tidak boleh dipakai di unit test guard")


_fake_app.get_db = _no_db
_fake_app.write_log = lambda *args, **kwargs: None
sys.modules["app"] = _fake_app

import core  # noqa: E402
import peer_ingest  # noqa: E402

PASSED = 0


def check(condition, message):
    global PASSED
    if not condition:
        raise AssertionError(message)
    PASSED += 1


def test_shrink_exceeded():
    check(not peer_ingest.shrink_exceeded(100000, 90000, 20, 1000), "turun 10% harus lolos")
    check(not peer_ingest.shrink_exceeded(100000, 80000, 20, 1000), "turun tepat 20% harus lolos")
    check(peer_ingest.shrink_exceeded(100000, 79999, 20, 1000), "turun >20% harus ditolak")
    check(not peer_ingest.shrink_exceeded(999, 1, 20, 1000), "bootstrap < min_base bebas guard")
    check(not peer_ingest.shrink_exceeded(100000, 1, 0, 1000), "guard 0% = nonaktif")
    check(not peer_ingest.shrink_exceeded(0, 0, 20, 1000), "sumber kosong bukan shrink")


def test_read_prefixes_error_vs_empty():
    original = peer_ingest.subprocess.check_output
    calls = {"n": 0}

    def fake(cmd, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise subprocess.TimeoutExpired(cmd, 60)
        if calls["n"] == 2:
            return b""
        return (b"1.2.3.4/32 via 10.0.0.1 [RTBHPDN1 2026-12-25] * (100) [AS65535i]\n"
                b"5.6.7.8/32 via 10.0.0.1 [RTBHPDN1 2026-12-25] * (100) [AS65535i]\n")

    peer_ingest.subprocess.check_output = fake
    try:
        check(peer_ingest.read_prefixes("RTBHPDN1") is None, "timeout birdc harus None")
        check(peer_ingest.read_prefixes("RTBHPDN1") == set(), "output kosong harus set kosong")
        check(peer_ingest.read_prefixes("RTBHPDN1") == {"1.2.3.4/32", "5.6.7.8/32"}, "parse rute")
    finally:
        peer_ingest.subprocess.check_output = original


def test_bird_pending_marker():
    core._clear_bird_pending()
    check(not core.bird_sync_pending(), "awal tidak ada penanda")
    core._mark_bird_pending("configure: test")
    check(core.bird_sync_pending(), "penanda tertulis")
    core._clear_bird_pending()
    check(not core.bird_sync_pending(), "penanda terhapus")

    original = core.psycopg2.connect

    def boom(*args, **kwargs):
        raise RuntimeError("db down")

    core.psycopg2.connect = boom
    try:
        ok = core.sync_bird()
    finally:
        core.psycopg2.connect = original
    check(ok is False and core.bird_sync_pending(), "sync_bird gagal harus menandai pending")
    core._clear_bird_pending()


def test_env_int():
    check(peer_ingest._env_int("RTBH_TEST_TIDAK_ADA", 7, 0, 10) == 7, "default env")
    os.environ["RTBH_TEST_ANGKA"] = "abc"
    try:
        check(peer_ingest._env_int("RTBH_TEST_ANGKA", 5, 0, 10) == 5, "nilai invalid -> default")
    finally:
        os.environ.pop("RTBH_TEST_ANGKA", None)


if __name__ == "__main__":
    try:
        test_shrink_exceeded()
        test_read_prefixes_error_vs_empty()
        test_bird_pending_marker()
        test_env_int()
    finally:
        try:
            for name in os.listdir(_TMPDIR):
                os.remove(os.path.join(_TMPDIR, name))
            os.rmdir(_TMPDIR)
        except OSError:
            pass
    print(f"PASS: {PASSED} cek guard peer ingest")
