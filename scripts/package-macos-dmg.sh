#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <magpie-desktop-binary> <version-tag> <arch-suffix> [output-dir]" >&2
  exit 1
fi

BIN_PATH="$1"
TAG="$2"
ARCH_SUFFIX="$3"
OUT_DIR="${4:-dist}"

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "Desktop binary not found or not executable: ${BIN_PATH}" >&2
  exit 1
fi

SHORT_VER="${TAG#v}"
BUNDLE_VER="${SHORT_VER%%-*}"
if [[ -z "${BUNDLE_VER}" ]]; then
  BUNDLE_VER="2.0.0"
fi

mkdir -p "${OUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/magpie-dmg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

APP_DIR="${WORK_DIR}/Magpie.app"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

cp "${BIN_PATH}" "${APP_DIR}/Contents/MacOS/Magpie"
chmod 755 "${APP_DIR}/Contents/MacOS/Magpie"

# Generate crisp geometric Magpie app icon (.iconset -> AppIcon.icns) using Python stdlib + iconutil.
ICONSET_DIR="${WORK_DIR}/AppIcon.iconset"
mkdir -p "${ICONSET_DIR}"

python3 - "${ICONSET_DIR}" <<'PY'
import os
import struct
import sys
import zlib

out_dir = sys.argv[1]


def write_png(path: str, size: int) -> None:
    rows = []
    inv = 1.0 / size
    for y in range(size):
        row = bytearray([0])
        ny = (y + 0.5) * inv
        for x in range(size):
            nx = (x + 0.5) * inv

            # Rounded macOS squircle-like outer badge [0.08..0.92], r=0.20
            bx0, bx1, br = 0.08, 0.92, 0.20
            in_badge = False
            if bx0 <= nx <= bx1 and bx0 <= ny <= bx1:
                cx = min(max(nx, bx0 + br), bx1 - br)
                cy = min(max(ny, bx0 + br), bx1 - br)
                dx = nx - cx
                dy = ny - cy
                in_badge = (dx * dx + dy * dy) <= (br * br)

            if not in_badge:
                row.extend((0, 0, 0, 0))
                continue

            # Bold clean geometric "M" monogram centered inside badge
            left_stem = (0.27 <= nx <= 0.365) and (0.27 <= ny <= 0.73)
            right_stem = (0.635 <= nx <= 0.73) and (0.27 <= ny <= 0.73)

            t_left = min(max((nx - 0.315) / 0.185, 0.0), 1.0)
            y_left = 0.30 + t_left * 0.235
            diag_left = (0.295 <= nx <= 0.515) and (abs(ny - y_left) <= 0.056)

            t_right = min(max((0.685 - nx) / 0.185, 0.0), 1.0)
            y_right = 0.30 + t_right * 0.235
            diag_right = (0.485 <= nx <= 0.705) and (abs(ny - y_right) <= 0.056)

            # Small royal blue accent dot under the V notch
            adx = nx - 0.50
            ady = ny - 0.675
            in_accent = (adx * adx + ady * ady) <= (0.045 * 0.045)

            if left_stem or right_stem or diag_left or diag_right:
                row.extend((255, 255, 255, 255))
            elif in_accent:
                row.extend((15, 76, 204, 255))
            else:
                row.extend((10, 13, 18, 255))
        rows.append(bytes(row))

    raw = b"".join(rows)

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, level=6))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


specs = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]
for name, sz in specs:
    write_png(os.path.join(out_dir, name), sz)
PY

/usr/bin/iconutil -c icns "${ICONSET_DIR}" -o "${APP_DIR}/Contents/Resources/AppIcon.icns"

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Magpie</string>
  <key>CFBundleExecutable</key>
  <string>Magpie</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>io.github.magpie-items.magpie</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Magpie</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${SHORT_VER}</string>
  <key>CFBundleVersion</key>
  <string>${BUNDLE_VER}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

SIGN_IDENTITY="${APPLE_SIGN_IDENTITY:--}"
/usr/bin/codesign --force --deep --sign "${SIGN_IDENTITY}" "${APP_DIR}"

# Export clean .app bundle alongside the .dmg for local install convenience.
rm -rf "${OUT_DIR}/Magpie.app"
cp -R "${APP_DIR}" "${OUT_DIR}/Magpie.app"

DMG_STAGE="${WORK_DIR}/dmg-stage"
mkdir -p "${DMG_STAGE}"
cp -R "${APP_DIR}" "${DMG_STAGE}/Magpie.app"
ln -s /Applications "${DMG_STAGE}/Applications"

DMG_NAME="Magpie-${TAG}-${ARCH_SUFFIX}.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"
rm -f "${DMG_PATH}"

/usr/bin/hdiutil create \
  -volname "Magpie" \
  -srcfolder "${DMG_STAGE}" \
  -ov \
  -format UDZO \
  "${DMG_PATH}"

ls -lh "${DMG_PATH}"
