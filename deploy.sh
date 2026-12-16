#!/bin/sh
# Deploy zet-dns bundle ke VPS via rsync over SSH.
#
# Usage:
#   ./deploy.sh              # sinkron bundle (install.sh, uninstall.sh, src/)
#   ./deploy.sh --dry-run    # lihat daftar file tanpa mengirim apa pun
#   ./deploy.sh --delete     # hapus file stale di remote (re-deploy)
#
# Tujuan deploy TIDAK disimpan di repo. Script membaca (urutan prioritas):
#   1. environment variable saat dijalankan
#   2. berkas .deploy.env di root repo (sudah masuk .gitignore)
#
# Isi .deploy.env (contoh):
#   VPS_HOST=203.0.113.10
#   VPS_PORT=2244
#   VPS_USER=root
#   REMOTE_DIR=/opt/dnstrust-release
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ -f "$REPO_ROOT/.deploy.env" ]; then
    # shellcheck disable=SC1091
    . "$REPO_ROOT/.deploy.env"
fi

VPS_HOST=${VPS_HOST:-}
VPS_PORT=${VPS_PORT:-22}
VPS_USER=${VPS_USER:-root}
REMOTE_DIR=${REMOTE_DIR:-/opt/dnstrust-release}

if [ -z "$VPS_HOST" ]; then
    cat >&2 <<'MSG'
Target VPS belum diset.
Buat berkas .deploy.env di root repo (berkas ini di-.gitignore):
    VPS_HOST=<ip-atau-host>
    VPS_PORT=<port-ssh>
Atau jalankan sekali jalan:
    VPS_HOST=<ip> VPS_PORT=<port> ./deploy.sh
MSG
    exit 2
fi

# Binary dashboard lite dibangun untuk linux/amd64 supaya bundle langsung bisa
# dipasang di VPS (Docker lokal tidak diperlukan).
if command -v go >/dev/null 2>&1; then
    echo "==> Building dashboard lite (linux/amd64)"
    (
        cd "$REPO_ROOT/dnstrust-admin-lite"
        GOOS=linux GOARCH=amd64 go build -o "$REPO_ROOT/src/bin/dnstrust-admin-lite" .
    )
else
    echo "WARN: go tidak ditemukan; memakai binary src/bin/dnstrust-admin-lite yang ada" >&2
fi

DRY_RUN=0
DELETE=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --delete)  DELETE=1 ;;
        *) echo "unknown arg: $arg" >&2; exit 2 ;;
    esac
done

RSYNC_OPTS="-avz"
[ "$DRY_RUN" -eq 1 ] && RSYNC_OPTS="$RSYNC_OPTS -n"
[ "$DELETE" -eq 1 ]  && RSYNC_OPTS="$RSYNC_OPTS --delete"

SSH_CMD="ssh -p ${VPS_PORT} -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"

echo "==> rsync $RSYNC_OPTS  ->  ${VPS_USER}@${VPS_HOST}:${REMOTE_DIR}/"
cd "$REPO_ROOT"
rsync $RSYNC_OPTS \
    -e "$SSH_CMD" \
    --exclude='.git/' \
    --exclude='.hermes/' \
    --exclude='.deploy.env' \
    --exclude='test/' \
    --exclude='.gitignore' \
    --exclude='README.md' \
    --exclude='deploy.sh' \
    --exclude='rtbh-app/' \
    --exclude='dnstrust-admin-lite/' \
    ./ \
    "${VPS_USER}@${VPS_HOST}:${REMOTE_DIR}/"

echo
echo "==> Selesai. Bundle ada di ${REMOTE_DIR} pada ${VPS_HOST}."
echo "==> Install (jalankan di VPS sebagai root):"
echo "    ssh -p ${VPS_PORT} ${VPS_USER}@${VPS_HOST}"
echo "    cd ${REMOTE_DIR} && ./install.sh"
