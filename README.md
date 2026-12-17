# SatZed-DNS

DNS filter dan RTBH untuk daftar **Komdigi Trust Positif** (±10,4 juta domain apex) memakai Unbound fork
dengan `filter-database` (CDB) — bukan RPZ — plus dashboard admin HTTPS dan **RTBH NMS**
(blackhole prefix via BGP) native di host yang sama.

- CDB hot-remap tanpa reload/restart: cache, uptime, dan statistik tetap utuh.
- Sumber ganda: Komdigi (AXFR/IXFR serial SOA), feed HTTP, dan blacklist manual — digabung + dedupe.
- Whitelist domain, halaman blokir + SafeSearch, ACL klien, rate limit per IP/domain, ECS,
  DNSSEC, alias resolver, flush cache tanpa restart.
- Retensi log: Activity log & `system_logs` RTBH **24 jam**, `stats_history` 120 hari, metrics 30 hari/366 hari.
- RTBH: prefix host-only (`/32`, `/128`), URL feed, whitelist bogon + ASN, peer BGP dengan
  ingest accept-all, RTBH inspector, dan grafik mitigation.

**Dokumentasi lengkap ada di [`docs/`](docs/index.md).**

## Mulai cepat

```sh
git clone https://github.com/smartproxy13/SatZedDNS
cd zet-dns
./install.sh          # sebagai root; diminta password dashboard (min. 12 karakter)
```

Selesai — buka `https://<IP-server>:9080/` (peringatan sertifikat self-signed bisa dilewati).
Syarat & detail dependensi: [docs/instalasi.md](docs/instalasi.md).

## Dokumentasi

| Halaman | Isi |
|---|---|
| [Instalasi](docs/instalasi.md) | Syarat sistem, dependensi, langkah `install.sh` |
| [Dashboard, status, jaringan](docs/dashboard.md) | Login, status layanan, activity log, migrasi IP host, kartu IPv4/IPv6 |
| [Komdigi & transfer zona](docs/komdigi.md) | Uji AXFR/IXFR dari dashboard, sinkronisasi 15 menit |
| [Firewall nftables](docs/firewall.md) | Port terbuka dan cara menambah aturan |
| [Resolver & kebijakan](docs/resolver.md) | Rate limit, kapasitas klien, flush cache, blacklist manual, ECS, alias |
| [Deploy & upgrade](docs/deploy.md) | `deploy.sh` satu pintu (dashboard + RTBH), data awal server baru |
| [RTBH NMS](docs/rtbh.md) | Halaman RTBH, endpoint API v1, aturan prefix, peer, inspector |
| [Perawatan](docs/perawatan.md) | Uninstall dan uji instalasi Docker |

## Peringatan operasional

- **Jangan `systemctl restart dnstrust-unbound` untuk RTBH** — dashboard bergantung pada resolver;
  restart hanya lewat tombol **Restart Unbound** (dengan validasi konfigurasi).
- `.deploy.env` (target SSH) dan `/etc/default/rtbh-app` (token/DB) **tidak** ikut repo; jaga 0600.
- Rate limit default **nonaktif**; angka sizing ada di [docs/resolver.md](docs/resolver.md).
