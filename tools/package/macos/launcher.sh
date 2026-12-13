#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
#
# Build just the Finder entry point. Its icon comes from the same artwork as
# the installed web app and the Linux application menu.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$1/Applications/Kanhe.app"
VERSION="$2"
ICON="$HERE/../../../apps/console/web/kanhe.svg"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$WORK/Kanhe.iconset"
sed "s/@VERSION@/$VERSION/g" "$HERE/Info.plist.in" > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" > /dev/null
xcrun clang -fobjc-arc -Wall -Wextra -Werror -Os -framework AppKit \
    "$HERE/launcher.m" -o "$APP/Contents/MacOS/Kanhe"
for size in 16 32 128 256 512; do
    name="$WORK/Kanhe.iconset/icon_${size}x${size}"
    sips -s format png -z "$size" "$size" "$ICON" --out "$name.png" > /dev/null
    double=$((size * 2))
    sips -s format png -z "$double" "$double" "$ICON" --out "$name@2x.png" > /dev/null
done
iconutil -c icns "$WORK/Kanhe.iconset" -o "$APP/Contents/Resources/Kanhe.icns"
