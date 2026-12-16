-- =============================================================================
-- RTBH NMS — schema idempotent (dijalankan otomatis oleh schema_init.ensure_schema)
-- Semua pernyataan aman diulang (IF NOT EXISTS / OR REPLACE / ON CONFLICT).
-- =============================================================================

CREATE TABLE IF NOT EXISTS whitelist (
    prefix      VARCHAR(50) UNIQUE,
    reason      VARCHAR(255),
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS whitelist_asn (
    id          SERIAL PRIMARY KEY,
    asn         INTEGER UNIQUE,
    note        VARCHAR(255),
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS blackholes (
    prefix      VARCHAR(50) UNIQUE,
    reason      VARCHAR(255),
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Kolom yang dipakai app.py tapi tidak ada di schema lama entrypoint.sh
ALTER TABLE blackholes ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE blackholes ADD COLUMN IF NOT EXISTS reason VARCHAR(255);

-- Relasi prefix <-> feed: satu prefix boleh berasal dari beberapa feed.
-- Baris blackholes baru dihapus kalau sumber terakhirnya hilang.
CREATE TABLE IF NOT EXISTS blackhole_sources (
    prefix      VARCHAR(50) NOT NULL,
    feed_name   VARCHAR(100) NOT NULL,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (prefix, feed_name)
);

CREATE INDEX IF NOT EXISTS idx_blackhole_sources_feed ON blackhole_sources (feed_name);
CREATE INDEX IF NOT EXISTS idx_blackholes_reason ON blackholes (reason);
CREATE INDEX IF NOT EXISTS idx_blackholes_updated ON blackholes (updated_at);
-- GiST di whitelist: percepat trigger containment (NEW <<= whitelist.prefix) saat
-- whitelist membesar (ribuan prefix ASN). Tabel whitelist jarang ditulis -> aman.
CREATE INDEX IF NOT EXISTS idx_whitelist_prefix_gist ON whitelist USING gist ((prefix::cidr) inet_ops);
-- GiST di blackholes: dipakai saat mencabut blok yang tercakup whitelist
-- (per-net <<=). Tanpa index ini, satu request whitelist ASN memakan 15-25 detik
-- dan menahan transaksi sampai thread gunicorn habis (menu RTBH macet "Memuat").
CREATE INDEX IF NOT EXISTS idx_blackholes_prefix_gist ON blackholes USING gist ((prefix::cidr) inet_ops);

CREATE TABLE IF NOT EXISTS bgp_peers (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(100),
    neighbor_ip VARCHAR(50) UNIQUE,
    remote_as   INTEGER
);

-- Policy per peer (BGP filter in/out + communities). Kosong/NULL = perilaku default.
ALTER TABLE bgp_peers ADD COLUMN IF NOT EXISTS filter_in   TEXT;
ALTER TABLE bgp_peers ADD COLUMN IF NOT EXISTS filter_out  TEXT;
ALTER TABLE bgp_peers ADD COLUMN IF NOT EXISTS communities TEXT;
-- eBGP multihop (TTL 2..255; NULL = direct) + source address sesi
ALTER TABLE bgp_peers ADD COLUMN IF NOT EXISTS multihop       INTEGER;
ALTER TABLE bgp_peers ADD COLUMN IF NOT EXISTS source_address VARCHAR(50);
-- Enable/disable peer: FALSE = blok BGP tidak ditulis ke peers.conf (sesi mati,
-- rute ditarik) tapi konfigurasi tetap tersimpan untuk dinyalakan lagi.
ALTER TABLE bgp_peers ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS feed_urls (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(100),
    url         TEXT,
    version     VARCHAR(10)
);

ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS min_prefixlen INTEGER;

ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS enabled BOOLEAN DEFAULT TRUE;

-- Auto-sync per feed dalam MENIT: NULL = ikut default global (settings.sync_interval, jam),
-- 0 = manual only, N = jadwal sendiri tiap N menit (3 jam disimpan sebagai 180).
ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS sync_interval INTEGER;

-- Hasil sync terakhir (diisi app.py setiap kali feed ini disinkronkan)
ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS last_sync_at TIMESTAMP;
ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS last_status  VARCHAR(20);   -- OK | LOCKED | EMPTY | ERROR
ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS last_added   INTEGER;
ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS last_deleted INTEGER;
-- Jumlah prefix valid yang dicantumkan feed pada sync terakhir (termasuk yang ditolak whitelist)
ALTER TABLE feed_urls ADD COLUMN IF NOT EXISTS last_feed_size INTEGER;

CREATE UNIQUE INDEX IF NOT EXISTS idx_feed_urls_name ON feed_urls (name);

CREATE TABLE IF NOT EXISTS settings (
    key         VARCHAR(50) UNIQUE,
    value       TEXT
);

CREATE TABLE IF NOT EXISTS system_logs (
    id          SERIAL PRIMARY KEY,
    timestamp   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    level       VARCHAR(20),
    action      VARCHAR(100),
    message     TEXT
);

CREATE INDEX IF NOT EXISTS idx_system_logs_ts ON system_logs (timestamp DESC);

-- Riwayat jumlah prefix aktif untuk grafik "Mitigation Trends"
CREATE TABLE IF NOT EXISTS stats_history (
    id          SERIAL PRIMARY KEY,
    captured_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    total       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_stats_history_ts ON stats_history (captured_at);

-- Trigger: prefix yang terlindungi whitelist tidak boleh masuk blackholes.
-- Pakai containment (cidr <<= cidr) supaya 10.0.0.0/24 melindungi 10.0.0.5/32.
CREATE OR REPLACE FUNCTION check_whitelist_before_insert() RETURNS trigger AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM whitelist w
        WHERE family(NEW.prefix::cidr) = family(w.prefix::cidr)
          AND (NEW.prefix::cidr <<= w.prefix::cidr)
    ) THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS prevent_whitelisted_blackhole ON blackholes;
CREATE TRIGGER prevent_whitelisted_blackhole
    BEFORE INSERT ON blackholes
    FOR EACH ROW EXECUTE FUNCTION check_whitelist_before_insert();
