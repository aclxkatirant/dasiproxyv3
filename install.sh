#!/usr/bin/env bash
# The Linux installer moved to installers/linux/install.sh (3.5.0). This
# stub keeps old commands working: inside a checkout it runs the new one,
# alone (downloaded by its old URL) it prints the new command.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$HERE/installers/linux/install.sh" ]; then
    exec bash "$HERE/installers/linux/install.sh" "$@"
fi
cat >&2 <<'MSG'
Yükleyici taşındı: installers/linux/install.sh
  curl -fsSL https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/linux/install.sh -o install.sh
  less install.sh
  sudo bash install.sh
MSG
exit 1
