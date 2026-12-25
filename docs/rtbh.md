# RTBH NMS (blackhole prefix via BGP)

[← README](../README.md) · [Dokumentasi](index.md)

> Prefix blackhole lewat BGP, feed, whitelist, peer, inspector.

RTBH berjalan **native** di host yang sama dengan resolver (tanpa Docker) dan tampil sebagai
halaman sendiri di dashboard: grup **RTBH** (`#rtbh-overview`, `#rtbh-blacklist`, `#rtbh-feeds`,
`#rtbh-whitelist`, `#rtbh-peers`) plus **RTBH inspector** dan **Logs** di grup Operate.

| Halaman | Isi |
|---|---|
| RTBH overview | grafik *Mitigation trends* (snapshot tiap 15 menit), ringkasan feed/peer, sync manual |
| RTBH blacklist | tambah prefix manual (**hanya host**: `/32` IPv4, `/128` IPv6), cari, hapus, filter label |
| RTBH feeds | CRUD URL feed (**host-only**), sync manual, interval per feed + jadwal berikutnya (`next HH:MM:SS`), toggle aktif/bypass |
| RTBH whitelist | prefix terlindungi + **grup whitelist** (hapus per Label/Catatan), whitelist ASN (dikelola per grup), **bebas** `/24` dan lebih pendek |
| RTBH peers | kartu status sesi per peer BGP (2 kolom), tambah/ubah peer, enable/disable lewat `disabled;` di BIRD |
| RTBH inspector (Operate) | masukkan IP → prefix `/32` yang mencakup, nama feed/peer sumber, dan status whitelist |
| Logs (Operate) | riwayat aksi RTBH + `WARNING` (mis. prefix agregat dari peer ditolak) |

Endpoint API v1 (header `X-RTBH-Token`): `health`, `stats?days=N`, `blacklist` (+`add`/`delete`),
`feeds` (+`sync`/`toggle`), `whitelist` (+ASN/grup), `peers` (+`toggle`), `settings`, `inspect?ip=`.
Penjadwalan: ingest peer 60 detik, feed sesuai `sync_interval` (watchdog 1 menit memulihkan job
yang hilang), snapshot statistik 15 menit, dan auto-sync global mengikuti `settings.sync_interval`
(jam) untuk feed yang intervalnya kosong.

```sh
# sekali saja di server (idempotent; tidak menyentuh unbound)
cd /opt/dnstrust-release && bash src/scripts/install-rtbh.sh --source /opt/rtbh-app
```

| Komponen | Keterangan |
|---|---|
| `rtbh-app.service` | gunicorn `--workers 1` di `127.0.0.1:5000`; API v1 + APScheduler (sync feed, snapshot) |
| `rtbh-bird.service` | BIRD 2, config `/etc/bird/bird.conf` + `/etc/bird/rtbh/{prefix4,prefix6,peers}.conf` |
| `postgresql` | DB `rtbh_db` + role `rtbh_user` (tulis) & `rtbh_ro` (baca) |
| `/etc/default/rtbh-app` | kredensial + `RTBH_API_TOKEN` (0600, **tidak** ikut rsync/commit) |

- Dashboard **tidak** membuka koneksi DB sendiri: seluruh baca/tulis lewat API v1
  (`X-RTBH-Token`), jadi containment whitelist, relasi feed, dan `sync_bird()` hanya punya
  satu implementasi. Aktifkan dengan `"rtbh_enabled": true` di `/etc/dnstrust-admin/config.json`
  (token dibaca dari `rtbh_token_file`, default `/etc/default/rtbh-app`).
- Deploy kode RTBH memakai **`./deploy.sh`** di root repo (dulu ada `rtbh-app/deploy.sh`):
  bundle dan aplikasi RTBH dikirim dalam satu perintah. `rtbh-app/` sekarang bagian dari repo
  ini (bukan repo terpisah), jadi satu commit mencakup resolver dan RTBH.
- **Snapshot statistik** untuk grafik *Mitigation trends*: job `stats_snapshot_job` menyimpan
  jumlah prefix aktif tiap `RTBH_STATS_SNAPSHOT_INTERVAL` detik (default 900 = 15 menit) dengan
  retensi `RTBH_STATS_RETENTION_DAYS` (default 120 hari). Endpoint `/api/v1/stats?days=N`
  memilih resolusi otomatis: 1 hari → 15 menit, ≤7 hari → 1 jam, lebih lama → 6 jam.
- Unit lama (`dnstrust-admin.service`, `dnstrust-admin-collect.*`, `dnstrust-admin-worker.*`)
  sudah dihapus, bukan hanya didisable: dashboard lite punya sampler metrik sendiri
  (`/var/lib/dnstrust-admin-lite/metrics.json`) sehingga collector 1 menit tidak diperlukan.
- **Aturan panjang prefix: semua jalur blokir host-only** (`/32` IPv4, `/128` IPv6).
  Blokir manual dan URL feed **dikunci** — parameter `min_prefixlen` diabaikan pada kedua endpoint
  (kolom `feed_urls.min_prefixlen` selalu ditulis NULL, data lama tetap dibaca). Peer BGP: prefix
  agregat ditolak (`RTBH_PEER_INGEST_REJECT_AGGREGATE=1`), dicatat `WARNING` di Logs dan dihitung
  di `health.peer_ingest.last.aggregates`. Whitelist **tetap bebas** (boleh /24 dan lebih pendek)
  karena bersifat melindungi, bukan memblokir.
- **Ingest peer digabung menjadi satu sumber** (`RTBH_PEER_INGEST_MERGE=1`, nama
  `RTBH_PEER_INGEST_SOURCE=RTBH_PDN`): prefix dari semua peer `filter-in=all` digabung jadi
  satu sumber di DB, sehingga label di UI `Feed: RTBH_PDN` (bukan per peer). Kalau salah satu
  peer down lama, update dari peer lain tetap masuk dan prefix yang hanya dimiliki peer yang
  down ikut ditarik — tidak ada data basi. Set `RTBH_PEER_INGEST_MERGE=0` untuk kembali ke
  satu sumber per peer (`RTBH_PDN-1`, `RTBH_PDN-2`, …).
- **Guard ingest peer** (melindungi dari pembacaan `birdc` yang gagal / perubahan mendadak):
  `birdc` error/timeout dibedakan dari "peer tidak mengumumkan prefix" (`read_errors` di
  health) sehingga peer itu tidak dianggap kosong. Penurunan jumlah prefix lebih dari
  `RTBH_PEER_INGEST_MAX_SHRINK_PERCENT` (default 20%, 0 = nonaktif; hanya berlaku bila isi
  lama ≥ `RTBH_PEER_INGEST_SHRINK_MIN_BASE`, default 1000) ditolak dengan status
  `shrink-rejected` + WARNING sekali, daftar lama dipertahankan. Bila gabungan semua peer
  kosong, status menjadi `empty-kept` + WARNING sekali (daftar lama tidak dihapus otomatis).
  Bila `birdc configure` gagal setelah DB berubah, penanda `/var/lib/rtbh/bird-sync.pending`
  ditulis dan siklus ingest/crawler berikutnya otomatis mengulang `sync_bird()` sampai sukses
  (field `bird_retry` di health); tombol **Sinkronisasi BIRD** tetap tersedia manual.
- Sesi BGP hanya terbentuk setelah router mengizinkan neighbor host ini (`multihop=yes`, AS 152841).
  Selama itu `birdc show protocols` menampilkan `Active` dan tidak ada prefix yang diumumkan.
- RTBH di host ini adalah **speaker kedua**: server lama tidak dihentikan dan tidak diubah, jadi
  tidak ada cutover/downtime. Jangan pernah `systemctl restart dnstrust-unbound` untuk RTBH —
  dashboard bergantung pada unbound.
- `install-dashboard.sh` melakukan `systemctl enable` + **restart** service; `enable --now`
  saja tidak me-reload proses yang sudah berjalan.

