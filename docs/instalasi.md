# Instalasi

[← README](../README.md) · [Dokumentasi](index.md)

> Syarat sistem, dependensi, dan langkah `install.sh`.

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

