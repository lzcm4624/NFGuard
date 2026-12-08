#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VER=$(sed -n 's/^version=//p' "$ROOT/module/module.prop")
OUT="$ROOT/out"
STAGE="$OUT/stage"

cmake --build "$ROOT/build" -j4 >/dev/null

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/webroot" "$STAGE/etc" "$STAGE/META-INF/com/google/android"
cp "$ROOT/build/nfguard" "$STAGE/bin/nfguard"
chmod 755 "$STAGE/bin/nfguard"
# 读 APK 里的应用名（管理器 API 拿不到系统应用名字时兜底）
cp "$ROOT/bin/aapt" "$STAGE/bin/aapt"
chmod 755 "$STAGE/bin/aapt"
cp "$ROOT/module/module.prop" "$STAGE/"
cp "$ROOT/README.md" "$STAGE/README.md"
cp "$ROOT/TESTING.md" "$STAGE/TESTING.md"
cp "$ROOT/CHANGELOG.md" "$STAGE/CHANGELOG.md"
if [ -f "$ROOT/LICENSE" ]; then cp "$ROOT/LICENSE" "$STAGE/LICENSE"; fi
chmod 644 "$STAGE/module.prop" "$STAGE/README.md" "$STAGE/TESTING.md" "$STAGE/CHANGELOG.md"
if [ -f "$STAGE/LICENSE" ]; then chmod 644 "$STAGE/LICENSE"; fi
cp "$ROOT/module/customize.sh" "$STAGE/"
cp "$ROOT/module/service.sh" "$STAGE/"
cp "$ROOT/module/uninstall.sh" "$STAGE/"
chmod 755 "$STAGE/customize.sh" "$STAGE/service.sh" "$STAGE/uninstall.sh"
cp -R "$ROOT/webroot/." "$STAGE/webroot/"
chmod 644 "$STAGE/webroot/hyalite.js" "$STAGE/webroot/hyalite-LICENSE.txt"
cp "$ROOT/etc/cacert.pem" "$STAGE/etc/cacert.pem"
chmod 644 "$STAGE/etc/cacert.pem"
printf '#MAGISK\n' > "$STAGE/META-INF/com/google/android/updater-script"
cp "$ROOT/module/update-binary" "$STAGE/META-INF/com/google/android/update-binary"
chmod 755 "$STAGE/META-INF/com/google/android/update-binary"

cd "$STAGE"
rm -f "$OUT/NFGuard-$VER.zip"
zip -qr9 "$OUT/NFGuard-$VER.zip" .
echo "$OUT/NFGuard-$VER.zip"
ls -lh "$OUT/NFGuard-$VER.zip"
