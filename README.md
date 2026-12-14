# Zet-DNS

DNS Server untuk Memfilter/memblokir situs negatif dari daftar **Komdigi Trust Positif**, menggunakan Unbound sebagai resolver rekursif yang dilengkapi dashboard admin berbasis web, mesin DNS ini meniru perilaku dnstrust-ng komdigi yang deprecated tidak menerima update daftar block lagi.

zetDNS tidak menggunakan RPZ untuk memblokir situs dari daftar domain komdigi yang jumlahnya sudah mencapai sekitar 9 jutaan lebih, tetapi menggunakan cara khusus yang lebih cepat di Unbound resolver dns untuk memblokir daftar domain.

**Fitur utama:**

- Memfilter situs dari daftar Trust Positif (otomatis diperbarui)
- Toggle DNSSEC validation dari dashboard
- Set interval update daftar domain trust+ komdigi
- Dashboard admin untuk mengelola aturan
- SafeSearch otomatis untuk mesin pencari
- Firewall yang mengamankan server
- Halaman blokir
- Whitelist domain
- Sumber blacklist ganda (feed domains/hosts/adblock/RPZ/URL) yang digabung ke satu CDB
- Blacklist manual: tambah URL/domain dari dashboard, langsung berlaku lewat hot-remap
- Local DNS
- DNSSEC
- ACL / Access control list pelanggan
- DNS inspector
- Activity log
- Pembaruan CDB dengan hot-remap tanpa reload resolver, sehingga cache, uptime,
  dan statistik kumulatif tetap terjaga

## Syarat (Sebelum Instalasi)

**OS**

- Debian 12 (bookworm) versi 64-bit (x86_64)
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
| `dnsutils` | Alat tes DNS (`dig`) |
| `curl` dan `openssl` | Download & sertifikat |
| `git` | Untuk clone repository |

Cara menginstal dependensi di Debian:

```sh
apt update
apt install -y systemd openssh-server nftables unbound-anchor \
    dnsutils curl openssl ca-certificates libevent-2.1-7 git
```

> Catatan: `blcreate`, `unbound`, dan `dnstrust-admin` sudah disertakan dalam project ini, tidak perlu diinstal manual.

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
| `systemctl status dnstrust-admin` | Status dashboard |
| `systemctl status unbound-blacklist-update.timer` | Status pembaruan daftar blokir (feed lain) |
| `systemctl status dnstrust-komdigi-sync.timer` | Status cek serial AXFR Komdigi (15 menit) |
| `sudo /usr/local/sbin/dnstrust-komdigi-sync` | Jalankan satu siklus sinkronisasi Komdigi manual |
| `sudo /usr/local/sbin/dnstrust-admin reload` | Reload dashboard |
| `sudo /usr/local/sbin/dnstrust-admin reset-password` | Reset password dashbaord |
| `sudo /usr/local/sbin/verify-dnstrust-hot-remap` | Verifikasi pergantian CDB tanpa reload resolver |

Daftar situs blokir diperbarui otomatis sesuai pengaturan interval.

**Activity log** menyimpan riwayat maksimum **24 jam** (dan maksimum 200 entri).
Entri yang lebih tua dipangkas saat service start, saat aksi baru dibuat, dan saat
daftar dibaca, jadi file `actions.json` tidak tumbuh terus. Aksi yang masih
berjalan tidak pernah dibuang; aksi yang terputus karena restart ditandai gagal
lalu ikut dipangkas setelah 24 jam.

Log ini juga mencatat **semua perubahan konfigurasi dari dashboard** (interval
sinkronisasi, whitelist, client access, SafeSearch, IP block page, local DNS,
forward zones, alias resolver, toggle ECS/IPv6/DNSSEC, dan daftar master Komdigi)
serta **event dari systemd** yang ditulis ke `activity-events.jsonl`:
`update_blacklist` (feed terjadwal, termasuk "tidak ada perubahan") dan
`komdigi_sync` (IXFR/AXFR, hanya saat ada transfer atau kegagalan). Event systemd
diberi label `systemd` di UI.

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
`/etc/unbound/whitelist.conf` bila berkasnya belum ada — jadi 682 domain default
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

1. query SOA `trustpositifkominfo` ke master BIND9 (default
   `139.255.196.202`, cadangan `182.23.79.202`);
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
