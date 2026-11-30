#!/bin/sh
# Best-effort UDP GRO optimization; unsupported drivers must not prevent boot.
if ! command -v ethtool >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
    echo 'UDP GRO: ethtool/ip unavailable; skipped.'
    exit 0
fi
interfaces=$(
    { ip -4 -o route get 1.1.1.1; ip -6 -o route get 2606:4700:4700::1111; } 2>/dev/null |
    awk '{for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}' | sort -u
)
for interface in $interfaces; do
    ethtool -K "$interface" rx-udp-gro-forwarding on rx-gro-list off ||
        echo "UDP GRO: $interface does not support requested features; skipped."
done
exit 0
