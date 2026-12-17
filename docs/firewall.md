# Firewall nftables

[← README](../README.md) · [Dokumentasi](index.md)

> Port yang dibuka dan cara menambah aturan.

## Panduan Singkat nftables

Server dilindungi firewall **nftables**. Secara default hanya port berikut yang dibuka untuk jaringan privat (10/8, 172.16/12, 192.168/16):

| Port | Layanan |
|---|---|
| 53 | DNS (UDP & TCP) |
| 22 | SSH |
| 9080 | Dashboard |

### Melihat aturan yang aktif

```sh
nft list ruleset
```

### Menambah port yang diizinkan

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

