#!/bin/sh
# Satu pintu deploy: bundle resolver/dashboard + aplikasi RTBH.
#
#   ./deploy.sh                 # build dashboard, kirim bundle, deploy rtbh-app, restart layanan
#   ./deploy.sh --dry-run       # lihat apa yang akan dikirim/diubah
#   ./deploy.sh --delete        # sinkron penuh (hapus file stale di bundle)
#   ./deploy.sh --bundle-only   # hanya kirim bundle installer (tanpa menyentuh layanan)
#   ./deploy.sh --no-rtbh       # lewati deploy rtbh-app
#   ./deploy.sh --no-dashboard  # lewati install binary dashboard + restart
#
# Target dibaca (urutan prioritas): environment variable, lalu .deploy.env (git-ignored):
#   VPS_HOST=160.22.217.7
#   VPS_PORT=2244
#   VPS_USER=root
#   REMOTE_DIR=/opt/dnstrust-release     # lokasi bundle installer
#   RTBH_DIR=/opt/rtbh-app               # lokasi aplikasi RTBH di server
#
# Yang TIDAK dilakukan: restart/hentikan unbound. Resolver tidak boleh mati hanya
# karena deploy; dashboard bergantung pada unbound (Requires=).
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ -f "$REPO_ROOT/.deploy.env" ]; then
    # shellcheck disable=SC1091
    . "$REPO_ROOT/.deploy.env"
fi
if [ -f "$REPO_ROOT/rtbh-app/.deploy.env" ]; then
    # kompatibilitas: konfigurasi lama RTBH_HOST/RTBH_PORT
    # shellcheck disable=SC1091
    . "$REPO_ROOT/rtbh-app/.deploy.env"
fi

VPS_HOST=${VPS_HOST:-${RTBH_HOST:-}}
VPS_PORT=${VPS_PORT:-${RTBH_PORT:-22}}
VPS_USER=${VPS_USER:-${RTBH_USER:-root}}
REMOTE_DIR=${REMOTE_DIR:-/opt/dnstrust-release}
RTBH_DIR=${RTBH_DIR:-/opt/rtbh-app}

if [ -z "$VPS_HOST" ]; then
    cat >&2 <<'MSG'
Target VPS belum diset.
Buat .deploy.env di root repo (git-ignored):
    VPS_HOST=<ip-atau-host>
    VPS_PORT=<port-ssh>
Atau sekali jalan:
    VPS_HOST=<ip> VPS_PORT=<port> ./deploy.sh
MSG
    exit 2
fi

DRY_RUN=0
DELETE=0
BUNDLE_ONLY=0
DEPLOY_RTBH=1
DEPLOY_DASHBOARD=1
for arg in "$@"; do
    case "$arg" in
        --dry-run)      DRY_RUN=1 ;;
        --delete)       DELETE=1 ;;
        --bundle-only)  BUNDLE_ONLY=1 ;;
        --no-rtbh)      DEPLOY_RTBH=0 ;;
        --no-dashboard) DEPLOY_DASHBOARD=0 ;;
        *) echo "argumen tidak dikenal: $arg" >&2; exit 2 ;;
    esac
done
if [ "$BUNDLE_ONLY" -eq 1 ]; then
    DEPLOY_RTBH=0
    DEPLOY_DASHBOARD=0
fi

RSYNC_OPTS="-rlptz"
[ "$DRY_RUN" -eq 1 ] && RSYNC_OPTS="$RSYNC_OPTS -n"
[ "$DELETE" -eq 1 ]  && RSYNC_OPTS="$RSYNC_OPTS --delete"

SSH_CMD="ssh -p ${VPS_PORT} -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"
REMOTE="${VPS_USER}@${VPS_HOST}"

# --- 1. Build dashboard (linux/amd64) -------------------------------------
# Selalu dibangun kalau Go tersedia: bundle installer memuat src/bin, jadi
# binary harus segar walau tahap install/restart dashboard dilewati (--no-dashboard).
if command -v go >/dev/null 2>&1; then
    echo "==> Build dashboard lite (linux/amd64)"
    (
        cd "$REPO_ROOT/dnstrust-admin-lite"
        GOOS=linux GOARCH=amd64 go build -o "$REPO_ROOT/src/bin/dnstrust-admin-lite" .
    )
else
    echo "WARN: go tidak ditemukan; memakai src/bin/dnstrust-admin-lite yang ada" >&2
fi

# --- 2. Uji import kode RTBH sebelum dikirim ------------------------------
if [ "$DEPLOY_RTBH" -eq 1 ]; then
    echo "==> py_compile rtbh-app"
    python3 -m py_compile \
        "$REPO_ROOT/rtbh-app/app.py" "$REPO_ROOT/rtbh-app/api_v1.py" \
        "$REPO_ROOT/rtbh-app/core.py" "$REPO_ROOT/rtbh-app/crawler.py" \
        "$REPO_ROOT/rtbh-app/peer_ingest.py" "$REPO_ROOT/rtbh-app/iputil.py" \
        "$REPO_ROOT/rtbh-app/schema_init.py"
fi

# --- 3. Kirim bundle installer (install.sh, uninstall.sh, src/, rtbh-app/) -
echo "==> rsync $RSYNC_OPTS bundle -> ${REMOTE}:${REMOTE_DIR}/"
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
    --exclude='dnstrust-admin-lite/' \
    --exclude='rtbh-app/.git/' \
    --exclude='rtbh-app/.venv/' \
    --exclude='rtbh-app/.deploy.env' \
    --exclude='rtbh-app/__pycache__/' \
    --exclude='rtbh-app/*/__pycache__/' \
    --exclude='*.pyc' \
    ./ "${REMOTE}:${REMOTE_DIR}/"

if [ "$DRY_RUN" -eq 1 ]; then
    echo "==> dry-run: berhenti sebelum mengubah layanan"
    exit 0
fi

if [ "$BUNDLE_ONLY" -eq 1 ]; then
    echo
    echo "==> Bundle terkirim ke ${REMOTE_DIR} di ${VPS_HOST}."
    echo "    Install di server: ssh -p ${VPS_PORT} ${REMOTE} 'cd ${REMOTE_DIR} && ./install.sh'"
    exit 0
fi

# --- 4. Deploy aplikasi RTBH (kalau sudah terpasang di server) ------------
if [ "$DEPLOY_RTBH" -eq 1 ]; then
    if $SSH_CMD "$REMOTE" "test -d ${RTBH_DIR}"; then
        echo "==> rsync $RSYNC_OPTS rtbh-app -> ${REMOTE}:${RTBH_DIR}/"
        rsync $RSYNC_OPTS \
            -e "$SSH_CMD" \
            --exclude='.git/' --exclude='.venv/' --exclude='__pycache__/' \
            --exclude='*.pyc' --exclude='.hermes/' --exclude='.DS_Store' \
            --exclude='.deploy.env' \
            "$REPO_ROOT/rtbh-app/" "${REMOTE}:${RTBH_DIR}/"
        echo "==> pip install + restart rtbh-app"
        $SSH_CMD "$REMOTE" "
            set -e
            ${RTBH_DIR}/.venv/bin/pip install -q -r ${RTBH_DIR}/requirements.txt
            systemctl restart rtbh-app
            sleep 4
            systemctl is-active rtbh-app
            curl -sf http://127.0.0.1:5000/api/v1/health >/dev/null && echo 'rtbh health OK'
        "
    else
        echo "WARN: ${RTBH_DIR} belum ada di server — lewati deploy rtbh-app" >&2
        echo "      pasang dulu: bash src/scripts/install-rtbh.sh --source ${REMOTE_DIR}/rtbh-app" >&2
    fi
fi

# --- 5. Pasang binary dashboard + bump versi aset -------------------------
if [ "$DEPLOY_DASHBOARD" -eq 1 ]; then
    echo "==> install binary dashboard + restart dnstrust-admin-lite"
    $SSH_CMD "$REMOTE" "
        set -e
        test -f ${REMOTE_DIR}/src/bin/dnstrust-admin-lite
        install -m 0755 ${REMOTE_DIR}/src/bin/dnstrust-admin-lite /usr/local/sbin/dnstrust-admin-lite
        python3 - <<'PY'
import json, os, re
path = '/etc/dnstrust-admin/config.json'
if os.path.exists(path):
    cfg = json.load(open(path))
    cur = str(cfg.get('version') or '0.0.0-lite')
    m = re.match(r'^(\\d+)\\.(\\d+)\\.(\\d+)(.*)$', cur)
    if m:
        cfg['version'] = f\"{m.group(1)}.{m.group(2)}.{int(m.group(3)) + 1}{m.group(4)}\"
    json.dump(cfg, open(path + '.tmp', 'w'), indent=2)
    os.replace(path + '.tmp', path)
    print('versi dashboard:', cfg.get('version'))
PY
        systemctl restart dnstrust-admin-lite
        sleep 3
        systemctl is-active dnstrust-admin-lite
        curl -sfk https://127.0.0.1:9080/login >/dev/null && echo 'dashboard OK'
    "
fi

echo
echo "==> Selesai."
echo "    Bundle : ${VPS_HOST}:${REMOTE_DIR}"
echo "    RTBH   : ${VPS_HOST}:${RTBH_DIR} (rtbh-app + rtbh-bird tidak disentuh)"
echo "    Log    : ssh -p ${VPS_PORT} ${REMOTE} 'journalctl -u rtbh-app -u dnstrust-admin-lite -f'"
echo "    Catatan: unbound TIDAK direstart oleh deploy."
