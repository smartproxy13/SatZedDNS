# Zet-DNS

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

## Syarat (Sebelum Instalasi)

> **Status dukungan sistem operasi:** project ini diuji berjalan di **Debian 13 (trixie)**
> 64-bit. Debian 12 (bookworm) dan distro lain **belum diuji** — secara teori bisa jalan
> (binary Unbound disertakan, hanya butuh glibc + libssl3 + libevent + libcdb), tetapi
> nama paket dan perilaku systemd bisa berbeda. Kalau memakai selain Debian 13, anggap
> konfigurasi paket di bawah sebagai contoh dan sesuaikan.

**OS**

- **Debian 13 (trixie)** 64-bit (x86_64) — versi yang diuji
- Server dijalankan sebagai **root**
- Berjalan pada bare metal atau VM VMware, KVM/Proxmox, Hyper-V, dan
  VirtualBox. Guest agent hypervisor bersifat opsional dan tidak dibutuhkan
  oleh DNS.
- Untuk container/LXC, `nftables` wajib bisa dipakai dan container harus
  mempunyai capability `NET_ADMIN`.

**Dependensi yang harus sudah terpasang** di server:

| Paket | Fungsi |
|---|---|
| `systemd` | Menjalankan layanan otomatis |
| `openssh-server` | Akses SSH |
| `nftables` | Firewall |
| `unbound-anchor` | Keamanan DNSSEC |
| `bind9-dnsutils` | Alat tes DNS (`dig`) — paket `dnsutils` hanya nama transisi |
| `curl` dan `openssl` | Download & sertifikat |
| `git` | Untuk clone repository |

Cara menginstal dependensi di Debian:

```sh
apt update
apt install -y systemd openssh-server nftables unbound-anchor \
    bind9-dnsutils curl openssl ca-certificates libevent-2.1-7t64 git
```

Untuk Debian 12 nama paket libevent masih `libevent-2.1-7` (tanpa `t64`).

> Catatan: `blcreate`, `unbound`, `unbound-checkconf`, `unbound-control`, dan
> `dnstrust-admin-lite` sudah disertakan dalam project ini; tidak perlu diinstal manual.

## Cara Install

### 1. Ambil Project

Bisa lewat `git clone`:

```sh
git clone https://github.com/smartproxy13/SatZedDNS
cd zet-dns
```

Atau salin folder project ini ke server (misalnya `/root/zet-dns`), lalu masuk ke folder tersebut.

### 2. Jalankan Installer

Sebagai root:

```sh
./install.sh
```

1. Akan diminta **password dashboard** (minimal 12 karakter). Kosongkan saja jika ingin dibuatkan password acak.
2. Tunggu sampai muncul pesan:

   ```
   DNS Trust installation completed successfully.
   Dashboard: https://<IP-server>:9080/
   ```

Instalasi selesai. Server DNS langsung aktif dan dashboard bisa dibuka.

Installer tidak mengubah target boot, console/getty, atau guest agent. Pada
VMware, `open-vm-tools` boleh dipasang untuk integrasi hypervisor tetapi bukan
syarat ZetDNS. Pada KVM/Proxmox hal yang sama berlaku untuk
`qemu-guest-agent`.

Jika `/etc/nftables.conf` sudah ada, installer mempertahankan file tersebut.
Pada sistem fresh tanpa file itu, template ZetDNS hanya disalin. Installer
tidak mengaktifkan, mematikan, atau me-reload firewall host. Pastikan firewall
milik server mengizinkan UDP/TCP 53, TCP 9080, serta SSH dari jaringan
administrator.


## Cara Menggunakan

### Dashboard Admin

Buka di browser: `https://<IP-server>:9080/`

- Login dengan password yang dimasukkan saat instalasi.
- Peringatan sertifikat di browser bisa dilewati (klik **Advanced → Continue**).

### Screenshot:

![Langkah 1](src/images/1.png)
![Langkah 2](src/images/2.png)
![Langkah 3](src/images/3.png)
![Langkah 4](src/images/4.png)
![Langkah 5](src/images/5.png)
![Langkah 6](src/images/6.png)
![Langkah 7](src/images/7.png)
![Langkah 8](src/images/8.png)
![Langkah 9](src/images/9.png)
![Langkah 10](src/images/10.png)
![Langkah 11](src/images/11.png)
![Langkah 12](src/images/12.png)
![Langkah 13](src/images/13.png)
![Langkah 14](src/images/14.png)


### Cek Apakah DNS Berjalan

Dari server:

```sh
systemctl is-active dnstrust-unbound
# hasil: active
```

### Status dan Layanan

| Perintah | Fungsi |
|---|---|
| `systemctl status dnstrust-unbound` | Status server DNS |
| `systemctl status dnstrust-admin-lite` | Status dashboard |
| `systemctl restart dnstrust-admin-lite` | Muat ulang proses dashboard (perubahan binary/aset) |
| `systemctl status unbound-blacklist-update.timer` | Jadwal pembaruan feed (HTTP) |
| `systemctl status dnstrust-komdigi-sync.timer` | Jadwal cek serial AXFR Komdigi (15 menit) |
| `systemctl status dnstrust-alias-resolver` | Helper alias loopback (hijack DNS publik) |
| `sudo /usr/local/sbin/dnstrust-komdigi-sync` | Jalankan satu siklus sinkronisasi Komdigi manual |
| `sudo /usr/local/sbin/update-dnstrust-blacklist` | Jalankan satu siklus update feed manual |
| `sudo /usr/local/sbin/dnstrust-control status` | Statistik Unbound (`stats`, `stats_noreset`, `uptime`) |
| `sudo /usr/local/sbin/dnstrust-control refresh` | Beri tahu worker bahwa CDB sudah diganti (hot-remap) |
| `sudo /usr/local/sbin/verify-dnstrust-hot-remap` | Verifikasi pergantian CDB tanpa reload resolver |
| `sudo /usr/local/sbin/unbound-checkconf /etc/unbound/unbound.conf` | Validasi konfigurasi Unbound |

**Reset password dashboard tanpa plaintext lama** (tidak ada subcommand khusus; pakai alur ini):

```sh
read -r -s -p "Password baru: " PW; echo
HASH=$(printf '%s' "$PW" | /usr/local/sbin/dnstrust-admin-lite hash-password)
python3 - "$HASH" <<'PY'
import json, sys
p = "/etc/dnstrust-admin/config.json"
cfg = json.load(open(p))
cfg["password_hash"] = sys.argv[1]
json.dump(cfg, open(p, "w"), indent=2)
PY
systemctl restart dnstrust-admin-lite
```

Catatan: `dnstrust-control flush` memakai `flush_zone .`; pada build ini perintah itu **tidak**
mengosongkan seluruh cache (flush per nama domain bekerja). Untuk mengosongkan cache total
pakai tombol **Flush cache DNS** di dashboard (memakai `reload`) atau
`unbound-control -c /etc/unbound/unbound.conf reload`.

Daftar situs blokir diperbarui otomatis sesuai pengaturan interval.

**Activity log** menyimpan riwayat maksimum **24 jam** (dan maksimum 200 entri).
Entri yang lebih tua dipangkas saat service start, saat aksi baru dibuat, dan saat
daftar dibaca, jadi file `actions.json` tidak tumbuh terus. Aksi yang masih
berjalan tidak pernah dibuang; aksi yang terputus karena restart ditandai gagal
lalu ikut dipangkas setelah 24 jam.

Jenis event yang dicatat:

| Aksi | Arti |
|---|---|
| `whitelist_change`, `acl_change`, `host_records_change`, `block_ips_change`, `forward_zones_change`, `safesearch_change`, `alias_resolver_ips_change`, `komdigi_masters_change`, `update_interval_minutes_change`, `rate_limit_change` | Perubahan konfigurasi dari dashboard, lengkap dengan diff (mis. `whitelist 711 → 710 entri · −1: contoh.com`) |
| `apply_settings`, `ecs_toggle`, `ipv6_toggle`, `dnssec_toggle` | Penyimpanan menyeluruh / toggle modul |
| `update_blacklist`, `komdigi_sync`, `komdigi_probe` | Feed terjadwal, transfer AXFR/IXFR Komdigi, dan uji master dari dashboard (label `systemd` bila berasal dari unit) |
| `flush_cache` | Tombol Flush cache DNS (detail: jumlah entri cache sebelum → sesudah + durasi) |
| `restart_unbound` | Restart resolver (pesan akhir memverifikasi unbound benar-benar aktif) |
| `rate_limit_hit` | Unbound menolak query karena rate limit (detail: jumlah query ditolak per IP / per domain). Dibatasi satu event per 5 menit agar serangan panjang tidak membanjiri log |
| `network_interfaces_change`, `network_interfaces_restore` | Edit/pulihkan `/etc/network/interfaces` |
| `login_success`, `login_failed` | Login dashboard (IP + user-agent) |

Setiap **login dashboard** juga dicatat: `login_success` dan `login_failed`
dengan alamat IP klien dan user-agent di kolom detail. Login gagal dibatasi satu
entri per IP per 30 detik agar percobaan brute-force tidak membanjiri log.
`X-Forwarded-For`/`X-Real-IP` hanya dipakai bila permintaan datang dari proxy
lokal (loopback/privat); dari klien langsung, IP diambil dari koneksi TCP.

### Migrasi IP host (satu menu dengan Network interfaces)

Halaman **Network interfaces** menangani konfigurasi ifupdown sekaligus IP host
dan sertifikat dashboard — tidak perlu dua langkah:

1. Edit isi `/etc/network/interfaces`, biarkan opsi **"Sekali klik: set IP host,
   buat ulang sertifikat, dan tambah subnet ke Client access"** tercentang.
2. Klik **Simpan + sertifikat** (berlaku setelah reboot) atau
   **Simpan, terapkan + sertifikat** (langsung restart `networking.service`).
3. Dalam satu permintaan, dashboard: memvalidasi isi, membuat backup, menulis
   berkas, mendeteksi alamat interface bergateway sebagai IP host, menyimpan
   `host_ip`, membuat ulang sertifikat dengan SAN `localhost`/`127.0.0.1`/`::1`/
   semua IP aktif/IP tujuan, menambah subnet tujuan ke `acl.conf` bila perlu,
   lalu me-restart dirinya agar sertifikat baru dipakai.
4. Kartu menampilkan IP host + SAN aktif dan status **Menunggu reboot** bila IP
   tujuan belum muncul di interface.

**Whitelist tidak disentuh** oleh proses ini (ada regression test
`TestSyncHostDoesNotTouchWhitelist`), dan installer hanya membuat
`/etc/unbound/whitelist.conf` bila berkasnya belum ada — jadi **710 domain** bawaan
aman saat ganti IP host maupun upgrade.

Yang tidak perlu diubah: `unbound.conf` memakai `interface-automatic: yes`, jadi
listener mengikuti IP baru otomatis (cukup restart unbound setelah IP berubah).
Ingat juga allowlist AXFR Komdigi bersifat per-IP: minta Komdigi menambah IP baru
sebelum migrasi agar `dnstrust-komdigi-sync` tetap berjalan.

### Konfigurasi jaringan (`/etc/network/interfaces`)

Halaman **Network interfaces** mengedit berkas ifupdown langsung dari dashboard
(Debian 13 memakai `networking.service` + ifupdown). Alurnya:

1. Isi berkas divalidasi sebelum ditulis: keyword top-level (`auto`,
   `allow-hotplug`, `iface`, `source`, …), format `iface <nama> inet|inet6
   static|dhcp|manual|loopback`, `address` wajib CIDR, `gateway`/`netmask`/
   `dns-nameservers` wajib IP. Baris bermasalah dilaporkan dengan nomor baris dan
   berkas tidak disentuh.
2. Setiap penyimpanan membuat backup `interfaces.bak.<YYYYMMDD-HHMMSS>`
   (maksimum 10, nama unik walau dalam detik yang sama).
3. **Simpan + sertifikat** menulis berkas (berlaku setelah reboot) dan sekaligus
   memperbarui IP host + sertifikat. **Simpan, terapkan + sertifikat** juga
   me-restart `networking.service`, lalu memeriksa statusnya — kalau gagal naik,
   isi lama otomatis dipulihkan dan layanan direstart ulang.
4. Mengubah alamat/gateway interface yang sedang membawa default route ditolak
   dengan HTTP 409 (`force_required`) sampai dikonfirmasi, karena sesi
   SSH/dashboard bisa langsung terputus.
5. Daftar backup di sisi kanan bisa dipulihkan satu klik (isi saat ini
   dibackup lebih dulu). Semua aksi tercatat sebagai
   `network_interfaces_change` / `network_interfaces_restore` di Activity log.

Kalau `NetworkManager` atau `systemd-networkd` aktif, kartu menampilkan peringatan
bahwa perubahan ifupdown bisa diabaikan.

### Uji transfer Komdigi dari dashboard

Kartu **Komdigi AXFR** punya tombol **Uji AXFR/IXFR** (`POST /api/komdigi/test`)
yang menjalankan uji nyata ke setiap master secara paralel:

1. **SOA** — serial + RTT (`dig +time=3`).
2. **Izin AXFR** — membaca record SOA pertama dari transfer lalu mematikan `dig`
   (streaming di Go, bukan `head`/`grep`), jadi tidak pernah mengunduh ±20 juta
   record. Waktu tunggu record pertama ditampilkan.
3. **IXFR** — query `IXFR=<serial terpasang>` (TCP), maksimal 500 baris untuk
   diklasifikasi: `delta`, `delta-nochange`, `full` (master fallback ke AXFR),
   atau `refused`.
4. Ringkasan: `axfr_ok`, `ixfr_ok`, `ixfr_delta`, serial upstream vs terpasang,
   dan `update_available`.

Setiap uji tercatat sebagai `komdigi_probe` di Activity log. Normalnya selesai
<1 detik; kalau satu master tidak menjawab, uji dibatasi timeout per tahap
(6/12/20 detik) sehingga tombol tidak menggantung.

Semua pengecualian domain, termasuk kebutuhan operator/internal, dikelola dari
satu halaman **Whitelist**. Saat upgrade dari versi yang masih memakai Local
overrides, installer otomatis menggabungkan isinya ke Whitelist sebelum
menghapus file konfigurasi lama.

Ketika sumber Komdigi berubah, updater membangun CDB baru dan menggantinya
secara atomik. Worker Unbound mendeteksi inode baru dan melakukan hot-remap;
proses Unbound tidak di-reload dan statistik tidak direset. Perintah verifikasi
di atas aman dijalankan setelah instalasi atau upgrade karena menggunakan
salinan CDB dengan isi identik, bukan mengubah daftar blokir.

### Sinkronisasi Komdigi (serial SOA + IXFR/AXFR)

Daftar Komdigi **tidak** lagi diunduh lewat HTTP. `dnstrust-komdigi-sync.timer`
menjalankan satu siklus setiap 15 menit:

1. query SOA `trustpositifkominfo` ke master BIND9 yang terdaftar di
   `/etc/unbound/komdigi-masters.conf` (dua master bawaan, satu primer + satu cadangan).
   Alamat master dikelola dari dashboard **Blacklist synchronization → Komdigi AXFR** dan
   sengaja tidak ditulis di dokumentasi ini; minta daftar master resmi ke Komdigi atau lihat
   berkas tersebut di server yang sudah terpasang;
2. bila serial sama dengan yang terpasang, selesai tanpa transfer apa pun;
3. bila berubah, zona diambil lewat **IXFR** dari serial yang kita pegang
   (delta; terukur 1 record/1 detik). Bila master tidak punya journal untuk
   serial itu, jawabannya otomatis berupa **AXFR** penuh (±312 MB, 90–115 detik);
4. hanya record apex yang dipakai (wildcard `*.domain` dibuang karena CDB
   mencocokkan sufiks), lalu divalidasi (sintaks, TLD IANA, guard jumlah
   minimum/penyusutan 95%) dan `blcreate` membangun CDB baru + hot-remap.

Salinan dasar untuk IXFR disimpan di `/var/lib/dnstrust/sources/komdigi.apex`
(±234 MB); total direktori `sources` ±484 MB. Tidak ada fallback HTTP: bila
kedua master tidak bisa dihubungi, CDB lama tetap melayani dan status ditandai
`degraded` di dashboard (setelah 3 siklus gagal). Status juga menampilkan metode
transfer terakhir (`ixfr`/`axfr`).

Master bisa diubah dari dashboard (**Blacklist synchronization → Komdigi AXFR**)
dan disimpan ke `/etc/unbound/komdigi-masters.conf`. Halaman yang sama
menampilkan status per master: hasil SOA, serial, RTT, izin AXFR, dan hasil
transfer terakhir. Feed lain tetap memakai aturan lama (HTTP + ETag, interval
12 jam) dan tidak terpengaruh kegagalan sinkronisasi Komdigi.

### Panduan Singkat nftables

Server dilindungi firewall **nftables**. Secara default hanya port berikut yang dibuka untuk jaringan privat (10/8, 172.16/12, 192.168/16):

| Port | Layanan |
|---|---|
| 53 | DNS (UDP & TCP) |
| 22 | SSH |
| 9080 | Dashboard |

#### Melihat aturan yang aktif

```sh
nft list ruleset
```

#### Menambah port yang diizinkan

File aturan ada di `/etc/nftables.conf`. Contoh membuka port 80:

1. Buka file:

   ```sh
   nano /etc/nftables.conf
   ```

2. Tambahkan baris di bagian `chain input` (di samping aturan `tcp dport 9080`):

   ```
   ip saddr @ssh_admins_v4 tcp dport 80 accept
   ```

3. Simpan, lalu terapkan:

   ```sh
   systemctl restart nftables
   ```

4. Cek apakah sudah aktif:

   ```sh
   nft list chain inet filter input
   ```

> Perhatian: aturan `policy drop` membuat semua koneksi lain ditolak. Pastikan port SSH (22) dan DNS (53) tidak dihapus dari file, dan selalu tes dari terminal lain sebelum meninggalkan sesi SSH.

### Rate limit (per IP klien & per domain)

Ada di **Resolver options → Rate limit**. Default **nonaktif**; angka di bawah adalah sizing
untuk **maksimum 5.000 pelanggan**, diturunkan dari beban terukur (rata-rata 96,8 qps selama
53 jam, p50 ~840 qps, p99 ~1.366 qps, max 1.568 qps pada uji beban, top talker 96 qps per IP
dari 589 qps inbound / 508 sumber unik):

| Field | Direktif | Nilai |
|---|---|---|
| Batas per IP klien | `ip-ratelimit` | 1000 query/detik |
| Faktor lonjakan per IP | `ip-ratelimit-factor` | 10 |
| Backoff klien pelanggar | `ip-ratelimit-backoff` | no |
| Batas per domain | `ratelimit` | 2000 query/detik |
| Faktor lonjakan per domain | `ratelimit-factor` | 10 |

- Disimpan di `/etc/unbound/ratelimit.conf` (di-include dari blok `server:` pada
  `unbound.conf`; include ditambahkan otomatis kalau belum ada). Nilai pilihan operator
  tetap tersimpan di komentar `# values:` saat fitur dimatikan, jadi form tidak kosong.
- Aktif/nonaktif berlaku lewat `reload` — **tidak perlu restart** Unbound.
- Saat ada query ditolak, Activity log mencatat **`rate_limit_hit`** (mis.
  `31.092 query ditolak dalam 30s (per IP 31.092 · per domain 0)`), dan metrik
  **Protection → IP rate limited** di halaman Operations ikut naik.
- Rasional `ip-ratelimit` 1000: top talker terukur ~96 qps per IP, jadi 1000 = ~10x headroom
  untuk klien terberat, sekaligus 71% puncak agregat (1.400 qps) — satu IP tidak bisa menelan
  seluruh kapasitas resolver. Kalau di kemudian hari satu IP publik dipakai bersama banyak
  pelanggan (CGNAT pool besar), ukur dulu top talker per IP dengan
  `tcpdump -nn -q "udp dst port 53 and dst host <IP-resolver>"` lalu hitung `qps` per sumber;
  jangan turunkan batas per IP di bawah ~5x top talker.

Verifikasi manual:

```sh
unbound-control -c /etc/unbound/unbound.conf get_option ip-ratelimit
unbound-control -c /etc/unbound/unbound.conf get_option ratelimit
unbound-control -c /etc/unbound/unbound.conf stats_noreset | grep ratelimit
```

### Kapasitas klien (sizing 5.000 pelanggan)

Rate limit hanya membatasi laju; kapasitas bersamaan diatur direktif lain di
`src/etc/unbound/unbound.conf`:

| Direktif | Nilai | Arti |
|---|---|---|
| `num-threads` | 4 | thread worker (8 core → 4 sudah cukup untuk ~1.400 qps) |
| `incoming-num-tcp` | 200 | buffer TCP **per thread** → 4×200 = ~800 koneksi TCP bersamaan (16% pelanggan) |
| `outgoing-num-tcp` | 100 | buffer TCP keluar **per thread** → 4×100 = 400 koneksi ke server authoritative (TC=1 + DNSSEC) |
| `num-queries-per-thread` | 2048 | 4×2048 = 8.192 query in-flight (aman walau upstream lambat 5 detik) |

`incoming-num-tcp` dibaca saat worker init, jadi **hanya berlaku setelah restart** (`reload` tidak
cukup). Default 10/thread (40 koneksi) terlalu kecil: `edns-buffer-size: 1232` memicu TC=1 pada
jawaban besar sehingga klien fallback ke TCP. Uji: 200 `dig +tcp` paralel harus semuanya terjawab,
dan `ss -tn state established "( sport = :53 )" | wc -l` kembali rendah setelah selesai.
Memori tambahan ~200 × 4 × 64 KB ≈ 51 MB.

Catatan uji: `ip-ratelimit` **tidak** berlaku untuk `127.0.0.1` (loopback selalu lolos), jadi
menguji dari server sendiri harus memakai source IP lain, misalnya `s.bind(("203.0.113.10",0))`.

### Flush cache DNS (Operations)

Tombol **Flush cache DNS** menjalankan: validasi konfigurasi (`unbound-checkconf`) →
`unbound-control reload` → catat jumlah entri cache sebelum/sesudah ke Activity log
(`Cache DNS dibersihkan · cache pesan 7.727 → 0 · rrset 13.446 → 0 · 18 ms · unbound tetap jalan`).

- Tidak me-restart proses, jadi DNS tidak putus dan dashboard tetap hidup.
- `flush_zone <nama>` bekerja per domain, tetapi `flush_zone .` pada build ini **tidak**
  mengosongkan seluruh cache — karena itu tombol ini memakai `reload`.
- Setelah flush, cache hit turun dan trafik upstream naik 1–2 menit; itu normal.

### Proteksi penulisan konfigurasi

- **Guard penghapusan massal**: menyimpan daftar yang menghapus lebih dari 20 domain whitelist
  (atau lebih dari 1 network ACL) sekaligus akan ditolak (HTTP 422 `mass_removal`) sampai
  operator mengonfirmasi. Tujuannya menahan snapshot browser basi / payload API kosong.
- **Backup otomatis**: sebelum menulis, `whitelist.conf` dan `acl.conf` disalin ke
  `<file>.bak-<YYYYMMDD-HHMMSS>` (maksimum 10 salinan terbaru). Penulisan dengan isi identik
  di-skip, jadi tidak ada backup/reload sia-sia.
- Semua penyimpanan memakai urutan tulis → `unbound-checkconf` → reload, dengan rollback
  otomatis ke kondisi sebelumnya kalau validasi gagal.

### Blacklist manual (domain/URL)

Kartu di halaman **Blacklist source**: tambah domain atau URL (path diabaikan, host dipakai),
lihat status pending/aktif, **dedupe** entri kembar, **apply** (bangun CDB + hot-remap), dan
hapus entri. Input yang tidak valid (IP mentah, `localhost`, karakter aneh) masuk daftar
`rejected`; domain yang sudah ada di whitelist ditolak dengan HTTP 409 agar tidak saling
bertabrakan.

### EDNS Client Subnet (ECS)

Toggle **ECS** di Resolver options mengaktifkan modul `subnetcache` sehingga subnet klien
diteruskan ke upstream dan jawaban CDN/geo-DNS lebih dekat ke klien. Direktifnya ada di
`/etc/unbound/ecs.conf`:

```
client-subnet-zone: .
client-subnet-always-forward: yes
send-client-subnet: 0.0.0.0/0
```

- Privasi: `/0` mengirim prefix penuh klien. Perkecil (mis. `0.0.0.0/24`) untuk mengurangi
  presisi yang dikirim ke upstream.
- Kalau klien mencapai resolver lewat IP privat/CGNAT, ECS membawa subnet privat yang tidak
  bisa dipakai CDN — hasilnya tetap "edge terdekat server", bukan terdekat pelanggan.
- Uji: `dig @127.0.0.1 <domain-cdn> A +short` vs `dig @127.0.0.1 <domain-cdn> A +subnet=<klien>/24 +short`.
  IP yang berbeda = ECS diteruskan dan CDN menyesuaikan.

### Alias resolver (hijack DNS publik)

Halaman **Resolver options → Alias resolver** mengelola daftar IP publik (mis. `8.8.8.8`,
`1.1.1.1`) yang di-hijack: helper `/usr/local/libexec/dnstrust-alias-resolver` membuat alias
loopback di server dan (di router MikroTik) static route ke IP tersebut. Satu IP per baris;
**menghapus baris = IP itu dikecualikan dari hijack**. Setiap perubahan daftar memicu
penyesuaian alias dan restart Unbound agar listener mengikuti.

### Deploy & upgrade dari laptop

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

## RTBH NMS (blackhole prefix via BGP)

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
- Sesi BGP hanya terbentuk setelah router mengizinkan neighbor host ini (`multihop=yes`, AS 152841).
  Selama itu `birdc show protocols` menampilkan `Active` dan tidak ada prefix yang diumumkan.
- RTBH di host ini adalah **speaker kedua**: server lama tidak dihentikan dan tidak diubah, jadi
  tidak ada cutover/downtime. Jangan pernah `systemctl restart dnstrust-unbound` untuk RTBH —
  dashboard bergantung pada unbound.
- `install-dashboard.sh` melakukan `systemctl enable` + **restart** service; `enable --now`
  saja tidak me-reload proses yang sudah berjalan.

## Cara Menghapus (Uninstall)

```sh
./uninstall.sh
```

Ketik `REMOVE DNS TRUST` saat diminta konfirmasi. Semua data lama di-backup ke `/var/backups/` sebelum dihapus.

## Tes Instalasi di Docker (Opsional)

Bisa dicoba dulu tanpa server fisik:

```sh
./test/docker/test.sh
```

Script ini menyalakan server uji, menjalankan instalasi, lalu memeriksa hasilnya secara otomatis.
