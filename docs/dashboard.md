# Dashboard, status, dan jaringan

[← README](../README.md) · [Dokumentasi](index.md)

> Login, status layanan, activity log, migrasi IP host, dan kartu IPv4/IPv6.

## Cara Menggunakan

### Dashboard Admin

Buka di browser: `https://<IP-server>:9080/`

- Login dengan password yang dimasukkan saat instalasi.
- Peringatan sertifikat di browser bisa dilewati (klik **Advanced → Continue**).

### Screenshot:

![Langkah 1](../src/images/1.png)
![Langkah 2](../src/images/2.png)
![Langkah 3](../src/images/3.png)
![Langkah 4](../src/images/4.png)
![Langkah 5](../src/images/5.png)
![Langkah 6](../src/images/6.png)
![Langkah 7](../src/images/7.png)
![Langkah 8](../src/images/8.png)
![Langkah 9](../src/images/9.png)
![Langkah 10](../src/images/10.png)
![Langkah 11](../src/images/11.png)
![Langkah 12](../src/images/12.png)
![Langkah 13](../src/images/13.png)
![Langkah 14](../src/images/14.png)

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

Halaman **Network interfaces** (grup **Operate**) menangani konfigurasi ifupdown sekaligus IP
host dan sertifikat dashboard:

1. Isi kolom pada kartu **IPv4 host** (`static`/`dhcp` + address/gateway/DNS) dan/atau
   **IPv6 host** (`auto` SLAAC atau `static`).
2. Biarkan opsi **"Perbarui IP host, sertifikat, dan subnet Client access"** tercentang pada
   kartu IPv4, lalu klik **Simpan IPv4** (berlaku setelah reboot) atau centang
   **Terapkan sekarang** untuk langsung me-restart `networking.service`.
3. Dalam satu permintaan, dashboard: memvalidasi isian, membuat backup, menulis blok
   `iface` yang bersangkutan, mendeteksi alamat interface bergateway sebagai IP host,
   menyimpan `host_ip`, membuat ulang sertifikat dengan SAN `localhost`/`127.0.0.1`/`::1`/
   semua IP aktif/IP tujuan, menambah subnet tujuan ke `acl.conf` bila perlu, lalu
   me-restart dirinya agar sertifikat baru dipakai.
4. Kartu menampilkan IP host + SAN aktif dan status **Menunggu reboot** bila IP tujuan belum
   muncul di interface.

**Whitelist tidak disentuh** oleh proses ini (ada regression test
`TestSyncHostDoesNotTouchWhitelist`), dan installer hanya membuat
`/etc/unbound/whitelist.conf` bila berkasnya belum ada — jadi **710 domain** bawaan
aman saat ganti IP host maupun upgrade.

Yang tidak perlu diubah: `unbound.conf` memakai `interface-automatic: yes`, jadi
listener mengikuti IP baru otomatis (cukup restart unbound setelah IP berubah).
Ingat juga allowlist AXFR Komdigi bersifat per-IP: minta Komdigi menambah IP baru
sebelum migrasi agar `dnstrust-komdigi-sync` tetap berjalan.

### Konfigurasi jaringan (kartu IPv4 & IPv6)

Halaman **Network interfaces** (grup **Operate**) tidak lagi menampilkan berkas
`/etc/network/interfaces` mentah. Yang tersedia dua kartu:

| Kartu | Mode | Isi |
|---|---|---|
| IPv4 host | `static` / `dhcp` | address (CIDR), gateway, DNS nameservers |
| IPv6 host | `auto` (SLAAC/RA) / `static` | address (CIDR), gateway |

Alurnya:

1. Isian divalidasi sebelum ditulis: address wajib CIDR dan sesuai keluarga (IPv4 di kartu
   IPv4, IPv6 di kartu IPv6), gateway wajib IP, `dns-nameservers` wajib IP. Baris bermasalah
   ditolak dan berkas tidak disentuh.
2. Setiap penyimpanan membuat backup `interfaces.bak.<YYYYMMDD-HHMMSS>`
   (maksimum 10, nama unik walau dalam detik yang sama).
3. **Simpan** menulis berkas (berlaku setelah reboot/`ifup`); **Terapkan sekarang** juga
   me-restart `networking.service`, lalu memeriksa alamatnya benar-benar aktif — kalau gagal,
   isi lama otomatis dipulihkan dan layanan direstart ulang.
4. Mengubah alamat interface yang sedang aktif (membawa default route) ditolak dengan HTTP 409
   (`force_required`) sampai dikonfirmasi, karena sesi SSH/dashboard bisa langsung terputus.
5. Daftar backup di sisi kanan bisa dipulihkan satu klik (isi saat ini dibackup lebih dulu).
   Semua aksi tercatat sebagai `network_interfaces_change` / `network_interfaces_restore`
   di Activity log.

Kartu IPv6 mode `auto` menulis `iface <nama> inet6 auto` + `accept_ra 2`; mode `static`
menulis `address`/`gateway` IPv6. IPv4 mode `dhcp` menulis `iface <nama> inet dhcp` tanpa
address. Keduanya hanya mengubah blok `inet`/`inet6` milik interface itu — blok lain
(termasuk `dns-nameservers` lama) tetap.

Kalau `NetworkManager` atau `systemd-networkd` aktif, kartu menampilkan peringatan
bahwa perubahan ifupdown bisa diabaikan.


