#!/bin/bash
set -euo pipefail
SOURCE=$(cd "$(dirname "$0")/.." && pwd)
CORE=${1:?Usage: build-app.sh PATH_TO_SING_BOX OUTPUT_APP_PATH}
APP=${2:?Usage: build-app.sh PATH_TO_SING_BOX OUTPUT_APP_PATH}
BUILD="$SOURCE/build-macos"
cmake -S "$SOURCE" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build "$BUILD" -j2
ctest --test-dir "$BUILD" --output-on-failure
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/bin"
cp "$BUILD/pvpn-gui" "$APP/Contents/MacOS/PureVPN"
cp "$BUILD/pvpn" "$BUILD/pvpn-service" "$CORE" "$APP/Contents/Resources/bin/"
cp "$SOURCE/config.example.json" "$SOURCE/config.tls.example.json" "$SOURCE/config.quic.example.json" "$SOURCE/README.md" "$APP/Contents/Resources/"
cp "$SOURCE/macos/Info.plist" "$APP/Contents/Info.plist"
cp -R "$SOURCE/third_party" "$SOURCE/server" "$APP/Contents/Resources/"
chmod 755 "$APP/Contents/MacOS/PureVPN" "$APP/Contents/Resources/bin/"*
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"
echo "Built $APP (no private profile included)"
