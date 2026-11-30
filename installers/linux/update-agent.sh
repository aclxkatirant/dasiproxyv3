#!/usr/bin/env bash
# dasiiproxy update agent for Linux (systemd). Installed by install.sh to
# /usr/local/libexec/dasiiproxy/update-agent and started as root by
# dasiiproxy-update.service whenever the dashboard writes
# /var/lib/dasiiproxy/update/request.json (dasiiproxy-update.path).
#
# The service itself stays unprivileged and its code dir read-only; this
# agent only takes a release tag from the request, checks it against a
# strict pattern and runs the installer an admin would run by hand
# (backup, checkout of the tag, npm ci, restart, rollback on failure):
#
#   DASIIPROXY_REF=<tag> DASIIPROXY_YES=1 bash installers/linux/install.sh
#
# Files in the data dir belong to the service user, so root never opens
# them directly: reads, writes and deletes there run as that user (the same
# rule as install.sh). Messages are Turkish (shown in the dashboard).

set -euo pipefail

DATA_DIR=/var/lib/dasiiproxy
UPD_DIR="$DATA_DIR/update"
CODE_DIR=/opt/dasiiproxy
SVC_USER=dasiiproxy
LOCK=/run/dasiiproxy-update.lock
# Same pattern as src/update/releases.js (TAG_RE).
TAG_RE='^v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$'
# Oldest release that ships this agent (MIN_TARGET in src/update/manager.js).
# Checked here too: the request file is written by the unprivileged service
# user, so the dashboard's checks alone do not bind root.
MIN_MAJOR=3 MIN_MINOR=5

run_as_svc() { runuser -u "$SVC_USER" -- "$@"; }

exec 9>"$LOCK"
flock -n 9 || exit 0

[ -d "$UPD_DIR" ] || exit 0
REQ="$(run_as_svc sh -c 'test -f "$1" && ! test -L "$1" && head -c 4096 -- "$1"' sh "$UPD_DIR/request.json" || true)"
# The request is removed only after status.json says what happened to it
# (below), so the dashboard never sees neither a request nor a running job.
take_request() { run_as_svc rm -f -- "$UPD_DIR/request.json"; }
[ -n "$REQ" ] || { take_request; exit 0; }

# One field out of a small JSON object, without trusting it to be valid.
field() { printf '%s' "$REQ" | tr -d '\n' | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -c 64; }
TAG="$(field tag)"
ID="$(field id)"
[[ "$ID" =~ ^[a-f0-9]{1,32}$ ]] || ID=""
FROM="v$(node -p 'require("/opt/dasiiproxy/package.json").version' 2>/dev/null || echo '?')"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LOG="$(mktemp /tmp/dasiiproxy-update.XXXXXX)"
trap 'rm -f "$LOG" "${INSTALLER:-}"' EXIT

# status.json for the dashboard, built by node (proper JSON escaping) and
# written atomically by the service user.
write_status() { # state message
    local json
    json="$(node -e '
        const [id, tag, from, state, startedAt, message, logFile] = process.argv.slice(1);
        let log = [];
        try { log = require("fs").readFileSync(logFile, "utf8").split("\n").filter(Boolean).slice(-60); } catch {}
        const done = state !== "running";
        process.stdout.write(JSON.stringify({ id, tag, from, state, startedAt, finishedAt: done ? new Date().toISOString() : null, message, log }));
    ' "$ID" "$TAG" "$FROM" "$1" "$STARTED" "$2" "$LOG")"
    printf '%s' "$json" | run_as_svc sh -c 'umask 077 && cat > "$1.tmp" && mv -f "$1.tmp" "$1"' sh "$UPD_DIR/status.json"
}

if ! [[ "$TAG" =~ $TAG_RE ]]; then
    TAG="v0.0.0"
    write_status failed "Geçersiz sürüm etiketi; istek yok sayıldı."
    take_request
    exit 1
fi
IFS=. read -r MAJ MIN _ <<<"${TAG#v}"
if (( 10#$MAJ < MIN_MAJOR || (10#$MAJ == MIN_MAJOR && 10#$MIN < MIN_MINOR) )); then
    write_status failed "$TAG güncelleme aracısını içermiyor; en az v$MIN_MAJOR.$MIN_MINOR.0 kurulabilir."
    take_request
    exit 1
fi

write_status running "Kuruluyor: $TAG"
take_request
# systemd stops the run at TimeoutStartSec (SIGTERM to the whole unit): the
# dashboard is told instead of showing a run that never ends.
trap 'write_status failed "Güncelleme zaman aşımına uğradı ya da durduruldu; ayrıntı: journalctl -u dasiiproxy-update"; exit 1' TERM INT

# The installer is copied out of the code dir first: it checks out another
# commit of that same dir while it runs.
INSTALLER="$(mktemp /tmp/dasiiproxy-install.XXXXXX)"
SRC="$CODE_DIR/installers/linux/install.sh"
[ -f "$SRC" ] || SRC="$CODE_DIR/install.sh"
install -m 0700 -o root -g root "$SRC" "$INSTALLER"

# fd 9 (the lock) is closed for the installer: anything it starts in the
# background (a restarted service, git) would otherwise hold the lock and
# make every later agent run exit at the flock above.
set +e
DASIIPROXY_REF="$TAG" DASIIPROXY_YES=1 bash "$INSTALLER" </dev/null >"$LOG" 2>&1 9>&-
CODE=$?
set -e

if [ "$CODE" -eq 0 ]; then
    write_status "done" "$FROM -> $TAG kuruldu."
elif grep -q "geri alındı" "$LOG"; then
    write_status rolledBack "$TAG başlamadı; $FROM sürümüne geri dönüldü."
else
    write_status failed "$(grep -m1 '^Hata:' "$LOG" || echo "Kurulum başarısız oldu (çıkış kodu $CODE).")"
fi
