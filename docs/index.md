# Zet-DNS — dokumentasi

[← README](../README.md)

DNS Server untuk Memfilter/memblokir situs negatif dari daftar **Komdigi Trust Positif**, menggunakan Unbound sebagai resolver rekursif yang dilengkapi dashboard admin berbasis web, mesin DNS ini meniru perilaku dnstrust-ng komdigi yang deprecated tidak menerima update daftar block lagi.

zetDNS tidak menggunakan RPZ untuk memblokir situs dari daftar domain Komdigi yang jumlahnya sudah
mencapai sekitar **10,4 juta domain apex**, tetapi memakai `filter-database` (CDB) di dalam
Unbound — pencocokan sufiks O(1) yang jauh lebih ringan daripada RPZ untuk daftar sebesar itu.

**Fitur utama:**

*Pemblokiran & daftar domain*

- Filter daftar **Komdigi Trust Positif** (±10,4 juta domain apex) lewat CDB `filter-database`
  di Unbound — bukan RPZ, jadi lookup tetap cepat walau daftar berisi jutaan domain.
- Sumber ganda: Komdigi (AXFR/IXFR), feed HTTP (Hagezi tif/pro/multipro, gambling, spam-TLD,
  DoH), dan **blacklist manual** dari dashboard — semuanya digabung + dedupe ke satu CDB.
- **Hot-remap CDB tanpa reload/restart**: cache, uptime, dan statistik kumulatif tetap utuh.
- **Whitelist per domain** (710 domain bawaan) yang diprioritaskan di atas blacklist.
- **Halaman blokir** dengan IP tujuan bisa diubah, plus **SafeSearch** untuk Google (398 domain),
  Bing, DuckDuckGo, dan Yandex.
- **Blacklist manual** (`/api/manual-blacklist`): tambah domain/URL, dedupe, apply, hapus —
  langsung berlaku lewat hot-remap; input tidak valid masuk daftar `rejected`.
- Validasi sumber sebelum aktivasi (batas jumlah domain, batas penyusutan, health check) dan
  **rollback otomatis** kalau aktivasi gagal.

*Resolver (Unbound fork 1.25.1, binary disertakan)*

- **DNSSEC validation** on/off, **IPv6** on/off, **EDNS Client Subnet** (subnetcache),
  forward-zone, local DNS records, dan **ACL** klien rekursif.
- **Rate limit per IP klien dan per domain** (default nonaktif; 5000/s per IP, 2000/s per
  domain, faktor lonjakan 10, backoff opsional) + **event di Activity log** setiap ada query
  yang ditolak rate limit.
- **Alias resolver**: hijack IP DNS publik (mis. 8.8.8.8/1.1.1.1) lewat alias loopback +
  static route, diatur dari dashboard.
- Tombol **Flush cache DNS** (reload + kosongkan cache tanpa restart) dan **Restart Unbound**
  (validasi konfigurasi dulu) di halaman Operations.

*Dashboard admin (14 halaman, HTTPS :9080)*

| Halaman | Isi |
|---|---|
| Overview | KPI resolver, grafik cache hit/latency, status layanan, ringkasan blokir |
| Metrics explorer | Statistik Unbound: rcode, tipe query, DNSSEC, proteksi (rate limit, cookie, queue) |
| Blacklist source | Interval sinkronisasi, kartu Komdigi AXFR + tombol uji SOA/AXFR/IXFR |
| Block response | IP halaman blokir |
| SafeSearch | Pilih mesin pencari yang dipaksa SafeSearch |
| Whitelist | Daftar domain pengecualian (710 bawaan) |
| Client access | ACL jaringan klien rekursif |
| Resolver options | ECS, IPv6, DNSSEC, forward-zone, alias resolver, **rate limit** |
| Network interfaces | Editor `/etc/network/interfaces` + migrasi IP host + sertifikat |
| DNS inspector | Uji domain (blocked / whitelist / normal) langsung dari resolver |
| Operations | Refresh blacklist, **Flush cache DNS**, Restart Unbound |
| Activity log | Riwayat aksi dashboard + event systemd + **rate limit** (retensi 24 jam/200 entri) |
| Security | Ganti password administrator |
| Network interfaces | Kartu **IPv4 host** (static/dhcp) dan **IPv6 host** (auto/SLAAC atau static) — tanpa editor berkas mentah |

*Keamanan & ketahanan penulisan konfigurasi*

- **Guard penghapusan massal**: menyimpan daftar yang menghapus >20 domain whitelist (atau >1
  network ACL) sekaligus ditolak sampai dikonfirmasi — mencegah snapshot browser basi
  menghapus ratusan entri.
- **Backup otomatis** `<file>.bak-<timestamp>` (maksimum 10) sebelum setiap penulisan
  whitelist/ACL; penulisan dengan isi identik di-skip.
- Semua perubahan konfigurasi lewat alur tulis → `unbound-checkconf` → reload, dengan rollback
  otomatis kalau validasi gagal.
- Password dashboard disimpan sebagai hash (PBKDF2/bcrypt), session cookie bertanda tangan,
  CSRF token wajib untuk semua POST.

*Operasional*

- Installer `install.sh` (DNS) + `install-dashboard.sh` (dashboard), `uninstall.sh`,
  `deploy.sh` untuk mengirim bundle dari laptop ke server (rsync over SSH).
- Unit systemd: `dnstrust-unbound`, `dnstrust-admin-lite`, `dnstrust-komdigi-sync.timer`,
  `unbound-blacklist-update.timer`, `unbound-blacklist-manual.service`,
  `dnstrust-alias-resolver.service`.
- Firewall nftables (template + `verify-firewall.sh`), smoke test Docker (`test/docker/test.sh`).


## Halaman

| Halaman | Isi |
|---|---|
| [Instalasi](instalasi.md) | Syarat sistem, dependensi, dan `install.sh` |
| [Dashboard, status, jaringan](dashboard.md) | Login, status layanan, activity log, migrasi IP, kartu IPv4/IPv6 |
| [Komdigi & transfer zona](komdigi.md) | Uji AXFR/IXFR, siklus sinkronisasi 15 menit |
| [Firewall nftables](firewall.md) | Port terbuka dan cara menambah aturan |
| [Resolver & kebijakan](resolver.md) | Rate limit, kapasitas klien, flush cache, blacklist manual, ECS, alias |
| [Deploy & upgrade](deploy.md) | `deploy.sh` untuk dashboard + RTBH |
| [RTBH NMS](rtbh.md) | Blackhole prefix via BGP: halaman, API, data awal server baru |
| [Perawatan](perawatan.md) | Uninstall dan uji instalasi Docker |
