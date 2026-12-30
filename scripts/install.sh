#!/usr/bin/env sh
# Verified installer for Magpie v2 (macOS arm64/x86_64 and Linux x86_64).
# Always verifies SHA-256 against SHA256SUMS.txt before extracting or installing.
set -eu

REPO="magpie-items/magpie-v2"
INSTALL_DIR="${MAGPIE_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${MAGPIE_VERSION:-latest}"

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required command '$1' was not found." >&2
        exit 1
    fi
}

require_cmd curl
require_cmd tar
require_cmd uname
require_cmd mktemp

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}:${ARCH}" in
    Darwin:arm64)
        TARGET="aarch64-apple-darwin"
        ;;
    Darwin:x86_64)
        TARGET="x86_64-apple-darwin"
        ;;
    Linux:x86_64|Linux:amd64)
        TARGET="x86_64-unknown-linux-gnu"
        ;;
    *)
        echo "Error: unsupported platform ${OS}/${ARCH}. Build from source with 'cargo build --release'." >&2
        exit 1
        ;;
esac

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *) TAG="v${VERSION}" ;;
    esac
    case "$TAG" in
        *[!A-Za-z0-9._-]*)
            echo "Error: invalid MAGPIE_VERSION '${VERSION}'." >&2
            exit 1
            ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

ARCHIVE="magpie-v2-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

echo "Downloading ${ARCHIVE} and SHA256SUMS.txt..."
curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '$2 == file || $2 == ("*" file) { print tolower($1); exit }' "${TMP_DIR}/SHA256SUMS.txt")"
case "$EXPECTED_SHA" in
    *[!0-9a-f]*)
        echo "Error: invalid SHA-256 format in SHA256SUMS.txt." >&2
        exit 1
        ;;
esac
if [ "${#EXPECTED_SHA}" -ne 64 ]; then
    echo "Error: valid 64-char SHA-256 entry for ${ARCHIVE} missing from SHA256SUMS.txt." >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print tolower($1) }')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print tolower($1) }')"
else
    echo "Error: neither sha256sum nor shasum is installed; refusing unverified binary." >&2
    exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "Error: SHA-256 mismatch for ${ARCHIVE}!" >&2
    echo "  Expected: ${EXPECTED_SHA}" >&2
    echo "  Actual  : ${ACTUAL_SHA}" >&2
    exit 1
fi
echo "SHA-256 verified (${ACTUAL_SHA})."

mkdir -p "${TMP_DIR}/unpack"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/unpack" magpie-v2
if [ ! -f "${TMP_DIR}/unpack/magpie-v2" ] || [ -L "${TMP_DIR}/unpack/magpie-v2" ]; then
    echo "Error: expected regular magpie-v2 binary inside archive." >&2
    exit 1
fi

mkdir -p "$INSTALL_DIR"
chmod 755 "${TMP_DIR}/unpack/magpie-v2"
mv -f "${TMP_DIR}/unpack/magpie-v2" "${INSTALL_DIR}/magpie-v2"

echo ""
echo "Installed magpie-v2 to ${INSTALL_DIR}/magpie-v2"
"${INSTALL_DIR}/magpie-v2" --version || true

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*)
        ;;
    *)
        echo ""
        echo "Add ${INSTALL_DIR} to your PATH:"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

echo ""
echo "Next step — run guided setup:"
echo "  ${INSTALL_DIR}/magpie-v2 --setup"
