# Deploy & upgrade

[← README](../README.md) · [Dokumentasi](index.md)

> Satu perintah `deploy.sh` untuk dashboard, RTBH, dan installer.

## Deploy & upgrade dari laptop

**Satu perintah** mengurus semuanya: build dashboard, kirim bundle installer, deploy aplikasi
RTBH, lalu restart layanan yang berubah. Resolver (`unbound`) **tidak** pernah direstart.

```sh
# sekali saja: isi target deploy (berkas ini di-.gitignore, tidak ikut repo)
printf 'VPS_HOST=203.0.113.10\nVPS_PORT=2244\nVPS_USER=root\nREMOTE_DIR=/opt/dnstrust-release\n' > .deploy.env

./deploy.sh --dry-run       # lihat file yang akan dikirim
./deploy.sh                 # bundle + rtbh-app + restart dashboard & rtbh-app
./deploy.sh --bundle-only   # hanya kirim bundle installer (tanpa menyentuh layanan)
./deploy.sh --no-rtbh       # lewati deploy rtbh-app
./deploy.sh --no-dashboard  # lewati install binary + restart dashboard
./deploy.sh --delete        # sinkron penuh, hapus file stale di bundle
```

Yang dilakukan `deploy.sh`:

1. build `dnstrust-admin-lite` (linux/amd64) dari folder `dnstrust-admin-lite/`;
2. `py_compile` modul RTBH supaya kode yang tidak valid tidak terkirim;
3. rsync bundle (`install.sh`, `uninstall.sh`, `src/`, `rtbh-app/`) ke `REMOTE_DIR`;
4. rsync `rtbh-app/` ke `RTBH_DIR` (default `/opt/rtbh-app`), `pip install`, restart `rtbh-app`
   dan cek `/api/v1/health` — dilewati otomatis kalau host belum punya RTBH;
5. pasang binary dashboard, bump `version` di `/etc/dnstrust-admin/config.json` (cache-bust aset),
   restart `dnstrust-admin-lite`, cek halaman login.

Pemasangan awal (di server, sekali per host):

```sh
cd /opt/dnstrust-release && ./install.sh                  # DNS + dashboard (+ RTBH bila sumbernya ada)
# hanya dashboard:
sh src/scripts/install-dashboard.sh /opt/dnstrust-release
# RTBH saja (idempotent, tidak menyentuh unbound):
bash src/scripts/install-rtbh.sh --source /opt/dnstrust-release/rtbh-app
```

- Installer mem-**backup** berkas runtime ke `/var/backups/dnstrust-install-*` dan
  `/var/backups/dnstrust-admin-lite-preinstall-*` sebelum menimpa.
- Berkas yang **tidak** ditimpa saat upgrade (hanya dibuat kalau belum ada):
  `whitelist.conf`, `acl.conf`, `ratelimit.conf`, `alias-resolver.ips`, `komdigi-masters.conf`,
  `/etc/dnstrust-admin/config.json`.
- **Server baru (database `rtbh_db` belum ada)** — `install-rtbh.sh` menulis data awal yang netral:
  `blackholes`, `blackhole_sources`, `bgp_peers`, `system_logs`, `stats_history` **kosong**;
  `whitelist` hanya **22 prefix bogon** (RFC 5735/6890: private, CGNAT 100.64/10, link-local,
  dokumentasi, multicast/reserved, ditambah `::/128`, `::1/128`, `100::/64`, `2001:10::/28`,
  `2001:db8::/32`, `fc00::/7`, `fe80::/10`, `ff00::/8`) dan `whitelist_asn` berisi 4 ASN bawaan
  (13335 Cloudflare, 15169 Google, 20940 Akamai, 32934 Meta).
  Upgrade (DB sudah ada) **tidak menyentuh** data apa pun.

