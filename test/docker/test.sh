#!/bin/sh
set -eu

# DNS Trust installer smoke test in Docker.
#
# The bundle ships x86-64 ELF binaries, so the container runs on linux/amd64
# (emulated automatically on Apple Silicon / arm64 hosts).
#
# Usage:  test/docker/test.sh
#
# Environment overrides:
#   IMAGE            image name           (default: dnstrust-test)
#   CONTAINER        container name       (default: dnstrust-test)
#   ADMIN_PASSWORD   dashboard password   (default: DockerTest123)
#   KEEP=1           keep container+image after the run

PROJECT_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
IMAGE=${IMAGE:-dnstrust-test}
CONTAINER=${CONTAINER:-dnstrust-test}
ADMIN_PASSWORD=${ADMIN_PASSWORD:-}
if [ -z "$ADMIN_PASSWORD" ]; then
    ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | cut -c1-16)
fi
KEEP=${KEEP:-0}

cd "$PROJECT_ROOT/test/docker"

echo "==> Building image"
docker build --platform linux/amd64 -t "$IMAGE" .

echo "==> Starting container"
docker rm -f "$CONTAINER" 2>/dev/null || true
docker run -d --name "$CONTAINER" \
    --platform linux/amd64 \
    --privileged \
    --cgroupns=host \
    --tmpfs /run \
    --tmpfs /run/lock \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    "$IMAGE"

echo "==> Waiting for systemd"
ready=0
for _ in $(seq 1 30); do
    if docker exec "$CONTAINER" systemctl is-system-running 2>/dev/null |
        grep -qE '^(running|degraded)$'; then
        ready=1
        break
    fi
    sleep 1
done
test "$ready" -eq 1 || { echo "systemd did not come up" >&2; exit 1; }

echo "==> Copying bundle"
docker exec "$CONTAINER" rm -rf /tmp/dnstrust-release
docker cp "$PROJECT_ROOT" "$CONTAINER:/tmp/dnstrust-release"

echo "==> Seeding a host-owned firewall configuration"
docker exec "$CONTAINER" sh -c '
printf "%s\n" "#!/usr/sbin/nft -f" "# host-owned-firewall-sentinel" > /etc/nftables.conf
systemctl disable --now nftables.service >/dev/null 2>&1 || true
'

echo "==> Seeding a legacy Local overrides entry"
docker exec "$CONTAINER" sh -c '
mkdir -p /etc/unbound
printf "%s\n" '\''local-zone: "legacy-override.example." whitelist'\'' > /etc/unbound/local.conf
'

echo "==> Running install.sh"
if ! docker exec -e ADMIN_PASSWORD="$ADMIN_PASSWORD" "$CONTAINER" sh -c \
    'cd /tmp/dnstrust-release && printf "%s\n" "$ADMIN_PASSWORD" | script -qec "./install.sh" /dev/null'; then
    echo "install.sh FAILED" >&2
    docker logs --tail 50 "$CONTAINER" 2>&1 || true
    exit 1
fi

echo "==> Verifying services and behavior"
# Heredoc kutip tunggal: isi blok dikirim apa adanya ke container, sehingga
# tanda kutip di dalam perintah tidak perlu di-escape.
docker exec -i -e ADMIN_PASSWORD="$ADMIN_PASSWORD" "$CONTAINER" sh -s <<'EOS'
set -eu
test ! -e /lib/systemd/system/qemu-guest-agent.service || {
    echo "test image unexpectedly contains qemu-guest-agent" >&2
    exit 1
}
for u in dnstrust-unbound.service dnstrust-admin-lite.service \
         unbound-blacklist-update.timer; do
    systemctl is-active "$u" >/dev/null || { echo "service not active: $u" >&2; exit 1; }
done
# Timer tanpa jadwal berikutnya (NextElapseUSecMonotonic=infinity) berarti update
# blacklist tidak akan pernah jalan walau service-nya "active".
systemctl show unbound-blacklist-update.timer -p NextElapseUSecMonotonic --value | grep -qi infinity && {
    echo "timer tidak punya jadwal berikutnya (infinity)" >&2
    exit 1
}
systemctl is-active --quiet dnstrust-admin.service && {
    echo "dashboard lama masih aktif" >&2
    exit 1
}
grep -q "host-owned-firewall-sentinel" /etc/nftables.conf || {
    echo "host firewall configuration was overwritten" >&2
    exit 1
}
systemctl is-active --quiet nftables.service && {
    echo "inactive host firewall service was unexpectedly activated" >&2
    exit 1
}
IP=$(hostname -I | awk "{print \$1}")
/usr/local/sbin/dnstrust-admin-lite -config /etc/dnstrust-admin/config.json validate-config >/dev/null || {
    echo "dashboard config tidak valid" >&2
    exit 1
}
# +cd (checking disabled) so the smoke test does not depend on DNSSEC
# validation, which fails in environments where outbound DNS is intercepted
# or the container clock is skewed. Resolver behaviour is still exercised.
dig @"$IP" example.com A +cd +short +time=5 +tries=1 | grep -q . || { echo "dns resolution failed" >&2; exit 1; }
code=$(curl -sk -o /dev/null -w "%{http_code}" "https://$IP:9080/login")
test "$code" = 200 || { echo "dashboard unreachable (http $code)" >&2; exit 1; }
/usr/local/sbin/verify-dnstrust-hot-remap | grep -q "^PASS hot-remap " || {
    echo "CDB hot-remap verification failed" >&2
    exit 1
}
grep -Fqx 'local-zone: "legacy-override.example." whitelist' /etc/unbound/whitelist.conf || {
    echo "legacy Local overrides entry was not migrated" >&2
    exit 1
}
# Whitelist bawaan diseed saat berkas belum ada; isinya daftar domain produksi.
grep -Fqx 'local-zone: "bankmandiri.co.id" whitelist' /etc/unbound/whitelist.conf || {
    echo "default whitelist tidak terpasang" >&2
    exit 1
}
test ! -e /etc/unbound/local.conf || {
    echo "retired local.conf still exists" >&2
    exit 1
}
! grep -q '/etc/unbound/local.conf' /etc/unbound/unbound.conf || {
    echo "retired local.conf is still included" >&2
    exit 1
}
# ---- Phase 3C: blacklist manual URL ----
COOKIE=/tmp/lite-cookie.txt
curl -sk -c "$COOKIE" -o /dev/null -X POST -d "password=$ADMIN_PASSWORD" "https://$IP:9080/login"
csrf=$(curl -sk -b "$COOKIE" "https://$IP:9080/" | sed -n "s/.*name=\"csrf-token\" content=\"\\([^\"]*\\)\".*/\\1/p")
test -n "$csrf" || { echo "CSRF token tidak ditemukan" >&2; exit 1; }
api() { curl -sk -b "$COOKIE" -H "X-CSRF-Token: $csrf" -H "Content-Type: application/json" "$@"; }

add=$(api -X POST -d "{\"urls\":\"https://contoh-manual-a.example/promo\\nhttp://contoh-manual-b.example:8080/x\",\"note\":\"tes\"}" "https://$IP:9080/api/manual-blacklist")
echo "$add" | grep -q "\"added\":2" || { echo "manual add gagal: $add" >&2; exit 1; }
grep -q "contoh-manual-a.example" /var/lib/dnstrust/manual-blacklist.tsv || { echo "TSV tidak berisi domain" >&2; exit 1; }

applied=0
for _ in $(seq 1 60); do
    state=$(api "https://$IP:9080/api/manual-blacklist")
    if echo "$state" | grep -q "\"pending\":false" && echo "$state" | grep -q "\"job_active\":false"; then applied=1; break; fi
    sleep 1
done
test "$applied" -eq 1 || { echo "manual apply timeout: $state" >&2; exit 1; }
test "$(cat /var/lib/dnstrust/trust.count)" = "3" || { echo "trust.count salah: $(cat /var/lib/dnstrust/trust.count)" >&2; exit 1; }
dig @"$IP" contoh-manual-a.example A +short +time=5 +tries=1 | grep -qx "127.0.0.1" || { echo "domain manual tidak diblokir" >&2; exit 1; }
dig @"$IP" sub.contoh-manual-a.example A +short +time=5 +tries=1 | grep -qx "127.0.0.1" || { echo "subdomain manual tidak diblokir" >&2; exit 1; }

api -X POST -d "{\"domain\":\"contoh-manual-a.example\"}" "https://$IP:9080/api/manual-blacklist/delete" >/dev/null
applied=0
for _ in $(seq 1 60); do
    state=$(api "https://$IP:9080/api/manual-blacklist")
    if echo "$state" | grep -q "\"pending\":false" && echo "$state" | grep -q "\"job_active\":false"; then applied=1; break; fi
    sleep 1
done
test "$applied" -eq 1 || { echo "delete apply timeout" >&2; exit 1; }
test "$(cat /var/lib/dnstrust/trust.count)" = "2" || { echo "trust.count setelah hapus salah" >&2; exit 1; }
dig @"$IP" contoh-manual-b.example A +short +time=5 +tries=1 | grep -qx "127.0.0.1" || { echo "entri lain ikut hilang" >&2; exit 1; }

code=$(api -o /dev/null -w "%{http_code}" -X POST -d "{\"urls\":\"sub.google.com\",\"note\":\"\"}" "https://$IP:9080/api/manual-blacklist")
test "$code" = 409 || { echo "konflik whitelist bukan 409: $code" >&2; exit 1; }
rej=$(api -X POST -d "{\"urls\":\"1.2.3.4\\nlocalhost\",\"note\":\"\"}" "https://$IP:9080/api/manual-blacklist")
echo "$rej" | grep -q "\"rejected\"" || { echo "input invalid tidak dilaporkan: $rej" >&2; exit 1; }

# Sumber blacklist: komdigi default terdaftar
api "https://$IP:9080/api/sources" | grep -q "komdigi" || { echo "sumber default tidak terdaftar" >&2; exit 1; }

# Komdigi lewat AXFR: timer tersendiri aktif, berkas master ada, API status
# melaporkan mode axfr, dan master bisa diubah dari dashboard.
systemctl is-active --quiet dnstrust-komdigi-sync.timer || { echo "timer sync Komdigi tidak aktif" >&2; exit 1; }
# Jadwal serial wajib ada: "infinity" berarti probe SOA tidak akan pernah jalan.
if systemctl show dnstrust-komdigi-sync.timer -p NextElapseUSecMonotonic --value | grep -qi 'infinity'; then
    echo "timer sync Komdigi tanpa jadwal berikutnya (infinity)" >&2; exit 1
fi
test -s /etc/unbound/komdigi-masters.conf || { echo "komdigi-masters.conf tidak ada" >&2; exit 1; }
api "https://$IP:9080/api/komdigi" | grep -q '"mode":"axfr"' || { echo "status komdigi bukan axfr" >&2; exit 1; }
api -X POST -d '{"items":["139.255.196.202","182.23.79.202"]}' "https://$IP:9080/api/komdigi/masters" | grep -q '139.255.196.202' || { echo "simpan master gagal" >&2; exit 1; }
grep -q "182.23.79.202" /etc/unbound/komdigi-masters.conf || { echo "master tidak tertulis ke berkas" >&2; exit 1; }
code=$(api -o /dev/null -w "%{http_code}" -X POST -d '{"items":["1.2.3.4;reboot"]}' "https://$IP:9080/api/komdigi/masters")
test "$code" = 422 || { echo "master tidak valid tidak ditolak: $code" >&2; exit 1; }

# IP host & sertifikat: endpoint tersedia, IP tidak valid ditolak, dan host_ip
# tersimpan di config tanpa mengubah IP host yang sedang aktif.
api "https://$IP:9080/api/host-ip" | grep -q '"current_ips"' || { echo "/api/host-ip tidak tersedia" >&2; exit 1; }
code=$(api -o /dev/null -w "%{http_code}" -X POST -d '{"ip":"1.2.3.4;reboot"}' "https://$IP:9080/api/host-ip")
test "$code" = 422 || { echo "IP host tidak valid tidak ditolak: $code" >&2; exit 1; }
api -X POST -d '{"ip":"","add_acl":false}' "https://$IP:9080/api/host-ip" | grep -q '"ok":true' || { echo "siapkan sertifikat gagal" >&2; exit 1; }
openssl x509 -in /etc/dnstrust-admin/tls/server.crt -noout -ext subjectAltName | grep -q "IP Address:127.0.0.1" || { echo "SAN sertifikat kehilangan loopback" >&2; exit 1; }

# ECS toggle menulis module-config
api -X POST -d "{\"enabled\":false}" "https://$IP:9080/api/ecs" >/dev/null
grep -q "respip validator iterator" /etc/unbound/module-config-ecs.conf || { echo "ECS off tidak tertulis" >&2; exit 1; }
api -X POST -d "{\"enabled\":true}" "https://$IP:9080/api/ecs" >/dev/null
grep -q "subnetcache" /etc/unbound/module-config-ecs.conf || { echo "ECS on tidak tertulis" >&2; exit 1; }

echo "ALL CHECKS PASSED"
EOS

if [ "$KEEP" -ne 1 ]; then
    echo "==> Cleaning up"
    docker rm -f "$CONTAINER" >/dev/null
    docker rmi "$IMAGE" >/dev/null 2>&1 || true
fi

echo "OK"
