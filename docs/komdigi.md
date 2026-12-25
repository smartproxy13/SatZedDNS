# Komdigi & transfer zona

[← README](../README.md) · [Dokumentasi](index.md)

> Uji AXFR/IXFR dari dashboard dan siklus sinkronisasi 15 menit.

## Uji transfer Komdigi dari dashboard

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

## Sinkronisasi Komdigi (serial SOA + IXFR/AXFR)

Daftar Komdigi **tidak** lagi diunduh lewat HTTP. `dnstrust-komdigi-sync.timer`
menjalankan satu siklus setiap 15 menit:

1. query SOA `trustpositifkominfo` ke master BIND9 yang terdaftar di
   `/etc/unbound/komdigi-masters.conf` (dua master bawaan, satu primer + satu cadangan).
   Alamat master dikelola dari dashboard **Blacklist synchronization → Komdigi AXFR** dan
   sengaja tidak ditulis di dokumentasi ini; minta daftar master resmi ke Komdigi atau lihat
   berkas tersebut di server yang sudah terpasang;
2. bila serial sama dengan yang terpasang, selesai tanpa transfer apa pun; siklus
   tetap dicatat di Activity log (`Cek serial Komdigi <serial>: tidak berubah`) supaya
   jadwal 15 menit terlihat di dashboard;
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

### Rekonsiliasi penuh harian + tombol manual

Gerbang serial saja tidak bisa mendeteksi drift (daftar lokal berbeda dari zona
master tanpa perubahan serial). Untuk itu tersedia mode `--full` di
`dnstrust-komdigi-sync`:

- `dnstrust-komdigi-full.timer` menjalankan `dnstrust-komdigi-sync --full` sekali
  sehari pukul 02:30 waktu lokal (`RandomizedDelaySec=600`, `Persistent=true`
  supaya jadwal yang terlewat saat server mati dikejar setelah boot). Mode ini
  melewati gerbang serial, memaksa AXFR penuh (±312 MB, 2–3 menit), dan menunggu
  lock hingga 15 menit bila bertabrakan dengan siklus 15 menit.
- Tombol **Sinkron penuh (AXFR)** di kartu Komdigi AXFR memicu unit yang sama
  (`POST /api/komdigi/full-axfr` → `systemctl start --no-block
  dnstrust-komdigi-full.service`). UI menunggu sampai `finished_at` berubah dan
  meta mencatat `trigger=full`; klik saat unit masih aktif tidak mengantrekan
  run kedua.
- Hasil AXFR dibandingkan dengan daftar aktif lewat sha256: bila sama,
  `result=content-unchanged` dan CDB tidak di-rebuild; bila berbeda, jalur
  ingest + blcreate + hot-remap biasa berjalan sehingga entri hantu hilang dan
  entri yang tertinggal ikut masuk. `komdigi.meta` mencatat `trigger=tick|full`.
- Hasil transfer tetap divalidasi seperti biasa (guard jumlah minimum, penyusutan
  95%, validasi TLD); kegagalan tidak mengubah CDB aktif.

Master bisa diubah dari dashboard (**Blacklist synchronization → Komdigi AXFR**)
dan disimpan ke `/etc/unbound/komdigi-masters.conf`. Halaman yang sama
menampilkan status per master: hasil SOA, serial, RTT, izin AXFR, dan hasil
transfer terakhir. Feed lain tetap memakai aturan lama (HTTP + ETag, interval
12 jam) dan tidak terpengaruh kegagalan sinkronisasi Komdigi.

