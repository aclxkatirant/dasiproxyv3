#!/usr/bin/env bash
# dasiiproxy installer and updater for Linux (systemd).
#
#   curl -fsSL https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/install.sh -o install.sh
#   less install.sh            # read it first
#   sudo bash install.sh       # install, or update an existing install
#
# Options (environment variables):
#   DASIIPROXY_REPO     git URL            (default: https://github.com/mcnkc/dasiproxyv3.git)
#   DASIIPROXY_REF      tag/branch/commit  (default: main; pin a release tag in production)
#   DASIIPROXY_COMMIT   expected full commit hash; the install aborts if HEAD differs
#   DASIIPROXY_YES=1    do not ask for confirmation
#
# Layout: code in /opt/dasiiproxy, data in /var/lib/dasiiproxy (never deleted),
# backups in /var/backups/dasiiproxy. Runs as the "dasiiproxy" system user.
# Messages are Turkish (user-facing); comments are English.

set -euo pipefail

REPO="${DASIIPROXY_REPO:-https://github.com/mcnkc/dasiproxyv3.git}"
REF="${DASIIPROXY_REF:-main}"
CODE_DIR=/opt/dasiiproxy
DATA_DIR=/var/lib/dasiiproxy
BACKUP_DIR=/var/backups/dasiiproxy
SVC_USER=dasiiproxy
UNIT=/etc/systemd/system/dasiiproxy.service
MIN_NODE_MAJOR=22

say()  { printf '%s\n' "$*"; }
fail() { printf 'Hata: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "bu betik root olarak çalışmalı (sudo bash install.sh)."
command -v git >/dev/null    || fail "git kurulu değil."
command -v node >/dev/null   || fail "Node.js kurulu değil (en az v${MIN_NODE_MAJOR} gerekli)."
command -v npm >/dev/null    || fail "npm kurulu değil."
command -v systemctl >/dev/null || fail "systemd bulunamadı."
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge "$MIN_NODE_MAJOR" ] || fail "Node.js v${NODE_MAJOR} çok eski; en az v${MIN_NODE_MAJOR} gerekli."

MODE=install
[ -d "$CODE_DIR/.git" ] && MODE=update

say "--- dasiiproxy kurulumu ---"
say "Yapılacaklar:"
say "  kip:            $([ "$MODE" = update ] && echo güncelleme || echo yeni kurulum)"
say "  kaynak:         $REPO ($REF)"
say "  kod dizini:     $CODE_DIR"
say "  veri dizini:    $DATA_DIR (korunur, silinmez)"
say "  servis:         systemd, kullanıcı '$SVC_USER', yalnızca CAP_NET_BIND_SERVICE"
if [ "${DASIIPROXY_YES:-0}" != 1 ] && [ -r /dev/tty ]; then
    printf 'Devam edilsin mi? (e/H): ' > /dev/tty
    read -r answer < /dev/tty || answer=""
    case "$answer" in e|E|evet|y|Y) ;; *) say "İptal edildi."; exit 0 ;; esac
fi

# 1. Service user and directories.
if ! id "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SVC_USER"
fi
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$DATA_DIR"
install -d -m 0700 -o root -g root "$BACKUP_DIR"

run_as_svc() { runuser -u "$SVC_USER" -- "$@"; }

checkout() {
    run_as_svc git -C "$CODE_DIR" fetch --quiet --tags origin
    run_as_svc git -C "$CODE_DIR" checkout --quiet --force "$1"
    if git -C "$CODE_DIR" show-ref --verify --quiet "refs/remotes/origin/$1"; then
        run_as_svc git -C "$CODE_DIR" reset --quiet --hard "origin/$1"
    fi
}

verify_commit() {
    if [ -n "${DASIIPROXY_COMMIT:-}" ]; then
        local head
        head="$(git -C "$CODE_DIR" rev-parse HEAD)"
        [ "$head" = "$DASIIPROXY_COMMIT" ] || fail "commit uyuşmuyor: beklenen $DASIIPROXY_COMMIT, gelen $head"
    fi
}

PREV_COMMIT=""
if [ "$MODE" = install ]; then
    install -d -m 0755 -o "$SVC_USER" -g "$SVC_USER" "$CODE_DIR"
    say "Depo indiriliyor..."
    run_as_svc git clone --quiet "$REPO" "$CODE_DIR"
    checkout "$REF"
else
    PREV_COMMIT="$(git -C "$CODE_DIR" rev-parse HEAD)"
    STAMP="$(date +%Y%m%d-%H%M%S)"
    say "Veriler yedekleniyor: $BACKUP_DIR/data-$STAMP.tar.gz"
    tar -czf "$BACKUP_DIR/data-$STAMP.tar.gz" -C "$(dirname "$DATA_DIR")" "$(basename "$DATA_DIR")"
    chmod 0600 "$BACKUP_DIR/data-$STAMP.tar.gz"
    say "Kod güncelleniyor..."
    checkout "$REF"
fi
verify_commit

# v2 kept state next to the code; move it into the data dir once.
for f in config.json secrets.json vhosts.json blacklist.json dpsessions.json visit_stats.json priority_sites.json; do
    if [ -f "$CODE_DIR/$f" ] && [ ! -f "$DATA_DIR/$f" ]; then
        mv "$CODE_DIR/$f" "$DATA_DIR/$f"
        chown "$SVC_USER:$SVC_USER" "$DATA_DIR/$f"
        chmod 0600 "$DATA_DIR/$f"
    fi
done
if [ ! -f "$DATA_DIR/config.json" ]; then
    install -m 0600 -o "$SVC_USER" -g "$SVC_USER" "$CODE_DIR/config.example.json" "$DATA_DIR/config.json"
fi

say "Bağımlılıklar yükleniyor (npm ci --omit=dev)..."
run_as_svc env HOME="$DATA_DIR" npm ci --omit=dev --no-audit --no-fund --prefix "$CODE_DIR" >/dev/null

install -m 0644 "$CODE_DIR/deploy/dasiiproxy.service" "$UNIT"
systemctl daemon-reload

if [ "$MODE" = install ]; then
    say "Yapılandırma sihirbazı başlatılıyor..."
    if [ -r /dev/tty ]; then
        run_as_svc env DASIIPROXY_DATA_DIR="$DATA_DIR" node "$CODE_DIR/setup.js" < /dev/tty
    else
        run_as_svc env DASIIPROXY_DATA_DIR="$DATA_DIR" node "$CODE_DIR/setup.js" --non-interactive
        say "Panel şifresi için: sudo -u $SVC_USER DASIIPROXY_DATA_DIR=$DATA_DIR node $CODE_DIR/bin/dasiiproxy.js set-password"
    fi
fi

# PM2 installs from v2 must not keep a second copy running on port 80.
if command -v pm2 >/dev/null 2>&1 && pm2 describe dasiiproxy >/dev/null 2>&1; then
    say "Eski PM2 süreci durduruluyor..."
    pm2 delete dasiiproxy >/dev/null || true
    pm2 save >/dev/null || true
fi

systemctl enable --quiet dasiiproxy
systemctl restart dasiiproxy
sleep 3
if ! systemctl is-active --quiet dasiiproxy; then
    if [ -n "$PREV_COMMIT" ]; then
        say "Yeni sürüm başlamadı; önceki sürüme ($PREV_COMMIT) geri dönülüyor..."
        run_as_svc git -C "$CODE_DIR" checkout --quiet --force "$PREV_COMMIT"
        run_as_svc env HOME="$DATA_DIR" npm ci --omit=dev --no-audit --no-fund --prefix "$CODE_DIR" >/dev/null
        systemctl restart dasiiproxy
        sleep 3
        systemctl is-active --quiet dasiiproxy && fail "güncelleme geri alındı; ayrıntı: journalctl -u dasiiproxy"
    fi
    fail "servis başlatılamadı; ayrıntı: journalctl -u dasiiproxy"
fi

say "--- Kurulum tamamlandı ---"
say "Panel yalnızca sunucunun kendisinden açılır: ssh -L 8081:127.0.0.1:8081 <sunucu>, sonra http://127.0.0.1:8081"
say "Güvenlik: 80/443 portlarını yalnızca Cloudflare IP aralıklarına açın (docs/security.md)."
