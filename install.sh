#!/bin/sh
set -eu
if [ "$(uname -s)" != Linux ]; then
    echo 'This executable requires Linux on Raspberry Pi 5 / ARM64.' >&2
    exit 1
fi
case "$(uname -m)" in
    aarch64|arm64) ;;
    *) echo 'This executable requires ARM64.' >&2; exit 1 ;;
esac
if [ "$(id -u)" != 0 ]; then
    echo 'Run: sudo sh install.sh' >&2
    exit 1
fi
project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$project_dir"
sha256sum -c SHA256SUMS
install -d -m 0755 /usr/local/bin
install -m 0755 bin/vpnctl-linux-arm64 /usr/local/bin/vpnctl
echo 'Installed /usr/local/bin/vpnctl. First install/start official Tailscale, then run:'
echo 'sudo vpnctl setup --apply'
