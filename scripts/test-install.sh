#!/usr/bin/env bash
# End-to-end test of installers/linux/install.sh in a clean ubuntu:24.04 container.
#
#   bash scripts/test-install.sh          # needs Docker; tests the committed HEAD
#
# The container has no running systemd, so a small systemctl shim starts the
# service the way the unit would (same user, same environment, port 8080
# instead of 80 because the shim cannot grant CAP_NET_BIND_SERVICE). The real
# unit file is still installed and checked with `systemd-analyze verify`.
# Checked: fresh install, file owners and modes, hashed password, the
# service answering as the unprivileged user, then an update run (backup,
# data kept, service back up), then the update agent: a request written the
# way the dashboard writes it is installed, a malformed tag is refused.

set -euo pipefail

if [ "${1:-}" != "--inside" ]; then
    command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
    ROOT="$(cd "$(dirname "$0")/.." && pwd)"
    exec docker run --rm -v "$ROOT":/src:ro ubuntu:24.04 bash /src/scripts/test-install.sh --inside
fi

# ---------------------------------------------------------------- inside
export DEBIAN_FRONTEND=noninteractive
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
check() { # check "description" command...
    local what="$1"; shift
    if "$@" >/dev/null 2>&1; then printf 'ok   %s\n' "$what"; else die "$what"; fi
}

step "packages"
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl git systemd xz-utils >/dev/null
curl -fsSL https://deb.nodesource.com/setup_22.x | bash - >/dev/null 2>&1
apt-get install -y -qq --no-install-recommends nodejs >/dev/null
node --version

step "local git remote (git://) holding the commit under test"
git config --global --add safe.directory '*'
git clone --quiet /src /tmp/repo
git -C /tmp/repo branch -f main HEAD >/dev/null 2>&1 || true
git daemon --reuseaddr --base-path=/tmp --export-all --detach --listen=127.0.0.1 /tmp/repo
sleep 1

step "systemctl shim (no systemd in the container)"
mv /usr/bin/systemctl /usr/bin/systemctl.real 2>/dev/null || true
cat > /usr/local/bin/systemctl <<'SHIM'
#!/usr/bin/env bash
# Minimal stand-in: runs the service as the unit would, minus capabilities.
PIDFILE=/run/dasiiproxy.pid
UNIT=/etc/systemd/system/dasiiproxy.service
args=()
for a in "$@"; do case "$a" in --quiet|-q) ;; *) args+=("$a") ;; esac; done
case "${args[0]:-}" in
    daemon-reload|enable) exit 0 ;;
    restart|start)
        [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null && sleep 1
        user="$(sed -n 's/^User=//p' "$UNIT")"
        dir="$(sed -n 's/^WorkingDirectory=//p' "$UNIT")"
        envs=()
        while IFS= read -r line; do envs+=("$line"); done < <(sed -n 's/^Environment=//p' "$UNIT")
        cmd="$(sed -n 's/^ExecStart=//p' "$UNIT")"
        cd "$dir"
        # shellcheck disable=SC2086
        runuser -u "$user" -- env "${envs[@]}" DASIIPROXY_PROXY_PORT=8080 $cmd >/var/log/dasiiproxy.log 2>&1 &
        echo $! > "$PIDFILE"
        exit 0 ;;
    is-active) [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null ;;
    *) exit 0 ;;
esac
SHIM
chmod +x /usr/local/bin/systemctl
hash -r

run_install() {
    DASIIPROXY_REPO=git://127.0.0.1/repo DASIIPROXY_REF=main DASIIPROXY_YES=1 \
        DASIIPROXY_ADMIN_PASSWORD='Kurulum-Testi-Parola-2026' bash /src/installers/linux/install.sh
}
owner_mode() { stat -c '%U %a' "$1"; }
healthy() { curl -fsS --max-time 3 http://127.0.0.1:8081/healthz | grep -q '"ok"'; }

step "fresh install"
run_install || { cat /var/log/dasiiproxy.log 2>/dev/null; die "install.sh failed"; }

step "checks after install"
check "code dir is owned by root" test "$(stat -c %U /opt/dasiiproxy)" = root
check "no file in the code dir is writable by group or others" test -z "$(find /opt/dasiiproxy -perm /022 -not -type l -print -quit)"
check "no file in the code dir belongs to another user" test -z "$(find /opt/dasiiproxy -not -user root -print -quit)"
check "data dir is dasiiproxy 700" test "$(owner_mode /var/lib/dasiiproxy)" = "dasiiproxy 700"
check "config.json is dasiiproxy 600" test "$(owner_mode /var/lib/dasiiproxy/config.json)" = "dasiiproxy 600"
check "secrets.json is dasiiproxy 600" test "$(owner_mode /var/lib/dasiiproxy/secrets.json)" = "dasiiproxy 600"
check "password is stored as a scrypt hash" grep -q '"dashboardPasswordHash": *"scrypt\$' /var/lib/dasiiproxy/secrets.json
check "plaintext password is nowhere in the data dir" bash -c '! grep -rq "Kurulum-Testi-Parola" /var/lib/dasiiproxy'
check "backup dir is root 700" test "$(owner_mode /var/backups/dasiiproxy)" = "root 700"
check "unit file is root 644" test "$(owner_mode /etc/systemd/system/dasiiproxy.service)" = "root 644"
check "unit runs as the unprivileged user" grep -q '^User=dasiiproxy$' /etc/systemd/system/dasiiproxy.service
check "unit grants only CAP_NET_BIND_SERVICE" grep -q '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' /etc/systemd/system/dasiiproxy.service
if command -v systemd-analyze >/dev/null; then
    systemd-analyze verify /etc/systemd/system/dasiiproxy.service 2>&1 | tee /tmp/verify.log || true
    check "systemd-analyze reports no unit errors" bash -c '! grep "dasiiproxy.service" /tmp/verify.log | grep -Ei "unknown (key|lvalue|section)|failed to parse|not executable|invalid"'
fi
sleep 2
ps -eo user,pid,args | grep -E "node|runuser" | grep -v grep || true
check "a node process runs as dasiiproxy" pgrep -u dasiiproxy -x node
check "no node process runs as root" bash -c '! pgrep -u root -x node'
check "dashboard answers /healthz" healthy || { cat /var/log/dasiiproxy.log; exit 1; }
check "dashboard listens on loopback only" bash -c '! curl -fsS --max-time 2 "http://$(hostname -I | cut -d" " -f1):8081/healthz"'
check "proxy refuses a direct (non-Cloudflare) request with 403" test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: x.test' http://127.0.0.1:8080/)" = 403

step "state written before the update"
runuser -u dasiiproxy -- env DASIIPROXY_DATA_DIR=/var/lib/dasiiproxy node /opt/dasiiproxy/bin/dasiiproxy.js add keep.example.com 3000 >/dev/null
check "route saved" grep -q 'keep.example.com' /var/lib/dasiiproxy/vhosts.json

step "update run (same commit)"
run_install || { cat /var/log/dasiiproxy.log 2>/dev/null; die "update run failed"; }
check "a data backup exists with mode 600" test "$(stat -c %a "$(ls /var/backups/dasiiproxy/data-*.tar.gz | head -1)")" = 600
check "route survived the update" grep -q 'keep.example.com' /var/lib/dasiiproxy/vhosts.json
check "password hash survived the update" grep -q 'scrypt\$' /var/lib/dasiiproxy/secrets.json
check "code dir still root-owned and not writable" test -z "$(find /opt/dasiiproxy -not -user root -print -quit)$(find /opt/dasiiproxy -perm /022 -not -type l -print -quit)"
sleep 2
check "service is back after the update" healthy

step "update agent"
check "agent is root 755 outside the code dir" test "$(owner_mode /usr/local/libexec/dasiiproxy/update-agent)" = "root 755"
check "agent units installed" test -f /etc/systemd/system/dasiiproxy-update.path -a -f /etc/systemd/system/dasiiproxy-update.service
check "agent unit runs the installed agent" grep -q '^ExecStart=/usr/local/libexec/dasiiproxy/update-agent$' /etc/systemd/system/dasiiproxy-update.service
check "path unit watches the request file" grep -q '^PathExists=/var/lib/dasiiproxy/update/request.json$' /etc/systemd/system/dasiiproxy-update.path
check "agent.json tells the dashboard" grep -q '"kind":"linux-systemd"' /var/lib/dasiiproxy/update/agent.json
check "agent.json belongs to the service user" test "$(owner_mode /var/lib/dasiiproxy/update/agent.json)" = "dasiiproxy 600"
# A release tag on the commit under test, requested like the dashboard does.
git -C /tmp/repo tag -f v99.0.0 HEAD >/dev/null
request() { printf '%s' "$1" | runuser -u dasiiproxy -- sh -c 'umask 077 && cat > /var/lib/dasiiproxy/update/request.json'; }
run_agent() { DASIIPROXY_REPO=git://127.0.0.1/repo /usr/local/libexec/dasiiproxy/update-agent; }
request '{"id":"ab12","tag":"v99.0.0","reason":"manual"}'
run_agent || { cat /var/lib/dasiiproxy/update/status.json; die "agent run failed"; }
check "request was taken" test ! -e /var/lib/dasiiproxy/update/request.json
check "status says done" grep -q '"state":"done"' /var/lib/dasiiproxy/update/status.json
check "status carries the request id" grep -q '"id":"ab12"' /var/lib/dasiiproxy/update/status.json
check "status.json belongs to the service user" test "$(owner_mode /var/lib/dasiiproxy/update/status.json)" = "dasiiproxy 600"
check "the code is at the requested tag" bash -c 'git -C /opt/dasiiproxy tag --points-at HEAD | grep -qx v99.0.0'
check "code dir still root-owned after the agent" test -z "$(find /opt/dasiiproxy -not -user root -print -quit)"
sleep 2
check "service is back after the agent run" healthy
request '{"id":"cd34","tag":"v1.0.0;touch /tmp/pwned"}'
run_agent || true
check "a malformed tag is refused" grep -q '"state":"failed"' /var/lib/dasiiproxy/update/status.json
check "nothing from the tag ran" test ! -e /tmp/pwned
check "the refused request is gone" test ! -e /var/lib/dasiiproxy/update/request.json
request '{"id":"ef56","tag":"v3.4.2"}'
run_agent || true
check "a tag older than the agent is refused" grep -q '"state":"failed"' /var/lib/dasiiproxy/update/status.json
check "the refusal names the tag" grep -q '"tag":"v3.4.2"' /var/lib/dasiiproxy/update/status.json
check "the code stayed at the requested tag" bash -c 'git -C /opt/dasiiproxy tag --points-at HEAD | grep -qx v99.0.0'
check "the old-tag request is gone" test ! -e /var/lib/dasiiproxy/update/request.json

printf '\nALL INSTALLER CHECKS PASSED\n'
