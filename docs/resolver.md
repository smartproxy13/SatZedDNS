# Resolver & kebijakan

[← README](../README.md) · [Dokumentasi](index.md)

> Rate limit, kapasitas klien, flush cache, whitelist/blacklist manual, ECS, alias resolver.

## Rate limit (per IP klien & per domain)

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

## Kapasitas klien (sizing 5.000 pelanggan)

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

## Flush cache DNS (Operations)

Tombol **Flush cache DNS** menjalankan: validasi konfigurasi (`unbound-checkconf`) →
`unbound-control reload` → catat jumlah entri cache sebelum/sesudah ke Activity log
(`Cache DNS dibersihkan · cache pesan 7.727 → 0 · rrset 13.446 → 0 · 18 ms · unbound tetap jalan`).

- Tidak me-restart proses, jadi DNS tidak putus dan dashboard tetap hidup.
- `flush_zone <nama>` bekerja per domain, tetapi `flush_zone .` pada build ini **tidak**
  mengosongkan seluruh cache — karena itu tombol ini memakai `reload`.
- Setelah flush, cache hit turun dan trafik upstream naik 1–2 menit; itu normal.

## Proteksi penulisan konfigurasi

- **Guard penghapusan massal**: menyimpan daftar yang menghapus lebih dari 20 domain whitelist
  (atau lebih dari 1 network ACL) sekaligus akan ditolak (HTTP 422 `mass_removal`) sampai
  operator mengonfirmasi. Tujuannya menahan snapshot browser basi / payload API kosong.
- **Backup otomatis**: sebelum menulis, `whitelist.conf` dan `acl.conf` disalin ke
  `<file>.bak-<YYYYMMDD-HHMMSS>` (maksimum 10 salinan terbaru). Penulisan dengan isi identik
  di-skip, jadi tidak ada backup/reload sia-sia.
- Semua penyimpanan memakai urutan tulis → `unbound-checkconf` → reload, dengan rollback
  otomatis ke kondisi sebelumnya kalau validasi gagal.

## Integritas sumber blacklist (pin commit + SHA-256)

Sumber di `/etc/unbound/blacklist-sources.d/*.conf` bisa memuat
`SOURCE_SHA256=<64 hex>`. Bila diisi, `update-dnstrust-blacklist` menghitung
SHA-256 file yang baru diunduh dan **menolak** isi yang tidak cocok; sumber
ditandai `degraded` dan tetap memakai cache last-known-good. Hash tidak valid
(selain hex 64 karakter) membuat proses gagal saat memuat konfigurasi sumber.

Feed HaGeZi (`cdn.jsdelivr.net/gh/hagezi/dns-blocklists@...`) dipin ke commit
tetap (bukan `@latest`) supaya URL dan hash-nya imutabel. Untuk mengambil
pembaruan HaGeZi:

```sh
/usr/local/sbin/dnstrust-pin-hagezi            # commit HEAD terbaru + hash baru
/usr/local/sbin/dnstrust-pin-hagezi --commit <sha-40-hex>
systemctl start unbound-blacklist-update.service
```

Script menghapus ETag sumber yang dipin sehingga fetch berikutnya mengunduh
ulang dan memverifikasi hash. Jika sumber diedit lewat dashboard dan URL-nya
berubah, pin SHA-256 lama otomatis dilepas dan perlu dipin ulang.

## Blacklist manual (domain/URL)

Kartu di halaman **Blacklist source**: tambah domain atau URL (path diabaikan, host dipakai),
lihat status pending/aktif, **dedupe** entri kembar, **apply** (bangun CDB + hot-remap), dan
hapus entri. Input yang tidak valid (IP mentah, `localhost`, karakter aneh) masuk daftar
`rejected`; domain yang sudah ada di whitelist ditolak dengan HTTP 409 agar tidak saling
bertabrakan.

## EDNS Client Subnet (ECS)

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

## Alias resolver (hijack DNS publik)

Halaman **Resolver options → Alias resolver** mengelola daftar IP publik (mis. `8.8.8.8`,
`1.1.1.1`) yang di-hijack: helper `/usr/local/libexec/dnstrust-alias-resolver` membuat alias
loopback di server dan (di router MikroTik) static route ke IP tersebut. Satu IP per baris;
**menghapus baris = IP itu dikecualikan dari hijack**. Setiap perubahan daftar memicu
penyesuaian alias dan restart Unbound agar listener mengikuti.

