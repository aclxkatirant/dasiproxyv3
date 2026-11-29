#!/usr/bin/env bash
# dasiiproxy installer and updater for Linux (systemd).
#
#   curl -fsSL https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/linux/install.sh -o install.sh
#   less install.sh            # read it first
#   sudo bash install.sh       # install, or update an existing install
#
# It also sets up the update agent (dasiiproxy-update.path/.service), which
# lets the dashboard install another release tag; see docs/updates.md.
#
# Options (environment variables):
#   DASIIPROXY_REPO     git URL            (default: https://github.com/mcnkc/dasiproxyv3.git)
#   DASIIPROXY_REF      tag/branch/commit  (default: main; pin a release tag in production)
#   DASIIPROXY_COMMIT   expected full commit hash; the install aborts if HEAD differs
#   DASIIPROXY_YES=1    do not ask for confirmation
#
# Layout: code in /opt/dasiiproxy (owned by root, read-only for the service),
# data in /var/lib/dasiiproxy (owned by the service user, never deleted),
# backups in /var/backups/dasiiproxy. Runs as the "dasiiproxy" system user.
# Root never writes into the data dir or follows links the service user
# could have planted; those writes run as the service user.
# Messages are Turkish (user-facing); comments are English.

set -euo pipefail

REPO="${DASIIPROXY_REPO:-https://github.com/mcnkc/dasiproxyv3.git}"
REF="${DASIIPROXY_REF:-main}"
CODE_DIR=/opt/dasiiproxy
DATA_DIR=/var/lib/dasiiproxy
BACKUP_DIR=/var/backups/dasiiproxy
SVC_USER=dasiiproxy
UNIT=/etc/systemd/system/dasiiproxy.service
UNIT_DIR=/etc/systemd/system
AGENT=/usr/local/libexec/dasiiproxy/update-agent
MIN_NODE_MAJOR=22

say()  { printf '%s\n' "$*"; }
fail() { printf 'Hata: %s\n' "$*" >&2; exit 1; }
# True only when a terminal can really be opened. "[ -r /dev/tty ]" is also
# true without a controlling terminal (Docker, CI, cron), where opening fails.
has_tty() { ( : < /dev/tty ) 2>/dev/null; }

[ "$(id -u)" -eq 0 ] || fail "bu betik root olarak çalışmalı (sudo bash installers/linux/install.sh)."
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
if [ "${DASIIPROXY_YES:-0}" != 1 ] && has_tty; then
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

# git as root never runs repo hooks or fsmonitor and always fetches from
# $REPO, not from a URL stored in .git/config.
G() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c protocol.file.allow=never -C "$CODE_DIR" "$@"; }

checkout() {
    G fetch --quiet --tags --force "$REPO" "+refs/heads/*:refs/remotes/origin/*"
    G checkout --quiet --force "$1"
    if G show-ref --verify --quiet "refs/remotes/origin/$1"; then
        G reset --quiet --hard "origin/$1"
    fi
    # Remove anything not in the commit (e.g. a planted .npmrc).
    G clean -ffdxq
}

# npm runs as root inside the root-owned code dir; --ignore-scripts so no
# package can run install hooks with root rights.
npm_install() {
    (cd "$CODE_DIR" && HOME=/root npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null)
    chmod -R go-w "$CODE_DIR"
}

verify_commit() {
    if [ -n "${DASIIPROXY_COMMIT:-}" ]; then
        local head
        head="$(G rev-parse HEAD)"
        [ "$head" = "$DASIIPROXY_COMMIT" ] || fail "commit uyuşmuyor: beklenen $DASIIPROXY_COMMIT, gelen $head"
    fi
}

# v2 kept state next to the code (root-owned /opt); move it into the data
# dir once, before "git clean" removes untracked files. Root opens the
# source (no symlinks followed); the service user writes the destination.
migrate_state() {
    for f in config.json secrets.json vhosts.json blacklist.json dpsessions.json visit_stats.json priority_sites.json; do
        src="$CODE_DIR/$f"
        [ -L "$src" ] && continue
        if [ -f "$src" ] && [ ! -e "$DATA_DIR/$f" ] && [ ! -L "$DATA_DIR/$f" ]; then
            run_as_svc sh -c 'umask 077 && cat > "$1"' sh "$DATA_DIR/$f" < "$src"
            rm -f -- "$src"
        fi
    done
}

PREV_COMMIT=""
if [ "$MODE" = install ]; then
    say "Depo indiriliyor..."
    git clone --quiet "$REPO" "$CODE_DIR"
    checkout "$REF"
    MODE=install
else
    # A code dir not owned by root may have been modified by someone else:
    # set it aside and clone fresh instead of trusting its .git.
    if [ "$(stat -c %u "$CODE_DIR")" != 0 ] || [ -n "$(find "$CODE_DIR" -not -user root -print -quit)" ]; then
        UNTRUSTED="$CODE_DIR.untrusted-$(date +%Y%m%d-%H%M%S)"
        say "Uyarı: $CODE_DIR root'a ait değil; kenara alınıyor: $UNTRUSTED"
        mv "$CODE_DIR" "$UNTRUSTED"
        chmod 0700 "$UNTRUSTED"
        git clone --quiet "$REPO" "$CODE_DIR"
        MODE=install-fresh
    fi
    PREV_COMMIT="$(G rev-parse HEAD)"
    STAMP="$(date +%Y%m%d-%H%M%S)"
    say "Veriler yedekleniyor: $BACKUP_DIR/data-$STAMP.tar.gz"
    tar -czf "$BACKUP_DIR/data-$STAMP.tar.gz" -C "$(dirname "$DATA_DIR")" "$(basename "$DATA_DIR")"
    chmod 0600 "$BACKUP_DIR/data-$STAMP.tar.gz"
    [ "$MODE" = update ] && migrate_state
    say "Kod güncelleniyor..."
    checkout "$REF"
fi
verify_commit
if [ ! -e "$DATA_DIR/config.json" ]; then
    run_as_svc sh -c 'umask 077 && cat > "$1"' sh "$DATA_DIR/config.json" < "$CODE_DIR/config.example.json"
fi


say "Bağımlılıklar yükleniyor (npm ci --omit=dev)..."
npm_install

# The units come from the root-owned checkout of the verified commit
# (releases before 3.5.0 kept the service unit in deploy/).
UNIT_SRC="$CODE_DIR/installers/linux/dasiiproxy.service"
[ -f "$UNIT_SRC" ] || UNIT_SRC="$CODE_DIR/deploy/dasiiproxy.service"
install -m 0644 -o root -g root "$UNIT_SRC" "$UNIT"

# Update agent: a root-owned copy outside the code dir (the code dir is
# checked out again while the agent runs), started by a path unit when the
# dashboard writes update/request.json. agent.json tells the dashboard it
# is there. Releases without the agent leave an installed one in place.
if [ -f "$CODE_DIR/installers/linux/update-agent.sh" ]; then
    install -d -m 0755 -o root -g root "$(dirname "$AGENT")"
    install -m 0755 -o root -g root "$CODE_DIR/installers/linux/update-agent.sh" "$AGENT"
    install -m 0644 -o root -g root "$CODE_DIR/installers/linux/dasiiproxy-update.path" "$UNIT_DIR/dasiiproxy-update.path"
    install -m 0644 -o root -g root "$CODE_DIR/installers/linux/dasiiproxy-update.service" "$UNIT_DIR/dasiiproxy-update.service"
    AGENT_JSON="{\"kind\":\"linux-systemd\",\"installedAt\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}"
    printf '%s\n' "$AGENT_JSON" | run_as_svc sh -c 'umask 077 && mkdir -p "$1" && cat > "$1/agent.json.tmp" && mv -f "$1/agent.json.tmp" "$1/agent.json"' sh "$DATA_DIR/update"
    AGENT_READY=1
fi
systemctl daemon-reload
if [ "${AGENT_READY:-0}" = 1 ]; then
    systemctl enable --quiet --now dasiiproxy-update.path
fi

if [ "$MODE" = install ] || [ "$MODE" = install-fresh ]; then
    say "Yapılandırma sihirbazı başlatılıyor..."
    if has_tty; then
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
        G checkout --quiet --force "$PREV_COMMIT"
        npm_install
        systemctl restart dasiiproxy
        sleep 3
        systemctl is-active --quiet dasiiproxy && fail "güncelleme geri alındı; ayrıntı: journalctl -u dasiiproxy"
    fi
    fail "servis başlatılamadı; ayrıntı: journalctl -u dasiiproxy"
fi

say "--- Kurulum tamamlandı ---"
say "Panel yalnızca sunucunun kendisinden açılır: ssh -L 8081:127.0.0.1:8081 <sunucu>, sonra http://127.0.0.1:8081"
say "Güvenlik: 80/443 portlarını yalnızca Cloudflare IP aralıklarına açın (docs/security.md)."
