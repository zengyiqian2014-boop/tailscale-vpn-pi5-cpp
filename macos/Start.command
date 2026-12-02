#!/bin/sh
set -eu
resources=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
app_parent=$(CDPATH='' cd -- "$resources/../../.." && pwd)
exec "$resources/bin/pvpn" menu --config "$app_parent/PureVPN-Profile/config.json"
