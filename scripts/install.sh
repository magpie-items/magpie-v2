#!/usr/bin/env sh
# Verified installer for Magpie v2 (macOS arm64/x86_64 and Linux x86_64).
# Always verifies SHA-256 against SHA256SUMS.txt and tests the staged binary before installing.
set -eu

main() {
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
    require_cmd awk
    require_cmd sed
    require_cmd tr

    OS="$(uname -s)"
    ARCH="$(uname -m)"
    case "${OS}:${ARCH}" in
        Darwin:arm64)
            ASSET_SUFFIX="macos-arm64"
            ;;
        Darwin:x86_64)
            ASSET_SUFFIX="macos-x86_64"
            ;;
        Linux:x86_64|Linux:amd64)
            ASSET_SUFFIX="linux-x86_64"
            ;;
        *)
            echo "Error: unsupported platform ${OS}/${ARCH}. Build from source with 'cargo build --release'." >&2
            exit 1
            ;;
    esac

    extract_tag_name() {
        tr ',' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
    }

    if [ "$VERSION" = "latest" ]; then
        API_JSON="$(curl -fsSL --proto '=https' --tlsv1.2 \
            -H "Accept: application/vnd.github+json" \
            -H "User-Agent: magpie-v2-installer" \
            "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null || true)"
        TAG="$(printf '%s' "$API_JSON" | extract_tag_name)"
        if [ -z "$TAG" ]; then
            API_JSON="$(curl -fsSL --proto '=https' --tlsv1.2 \
                -H "Accept: application/vnd.github+json" \
                -H "User-Agent: magpie-v2-installer" \
                "https://api.github.com/repos/${REPO}/releases?per_page=1")"
            TAG="$(printf '%s' "$API_JSON" | extract_tag_name)"
        fi
        if [ -z "$TAG" ]; then
            echo "Error: could not resolve latest release tag for ${REPO}." >&2
            exit 1
        fi
    else
        case "$VERSION" in
            v*) TAG="$VERSION" ;;
            *) TAG="v${VERSION}" ;;
        esac
    fi

    case "$TAG" in
        v*[!A-Za-z0-9._-]*|*..*|""|v)
            echo "Error: invalid release tag '${TAG}'." >&2
            exit 1
            ;;
        v*)
            ;;
        *)
            echo "Error: invalid release tag '${TAG}'." >&2
            exit 1
            ;;
    esac

    ARCHIVE_BASENAME="magpie-v2-${TAG}-${ASSET_SUFFIX}"
    ARCHIVE="${ARCHIVE_BASENAME}.tar.gz"
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

    TMP_DIR="$(mktemp -d)"
    STAGED_BIN=""
    cleanup() {
        rm -rf "$TMP_DIR"
        if [ -n "$STAGED_BIN" ] && [ -e "$STAGED_BIN" ]; then
            rm -f "$STAGED_BIN"
        fi
    }
    trap cleanup EXIT INT TERM

    echo "Downloading ${ARCHIVE} and SHA256SUMS.txt (${TAG})..."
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
    INNER_BIN="${ARCHIVE_BASENAME}/magpie-v2"
    tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/unpack" "${INNER_BIN}"
    if [ ! -f "${TMP_DIR}/unpack/${INNER_BIN}" ] || [ -L "${TMP_DIR}/unpack/${INNER_BIN}" ]; then
        echo "Error: expected regular magpie-v2 binary inside archive." >&2
        exit 1
    fi

    if [ -L "$INSTALL_DIR" ] || { [ -e "$INSTALL_DIR" ] && [ ! -d "$INSTALL_DIR" ]; }; then
        echo "Error: install directory '${INSTALL_DIR}' must be a regular non-symlink directory." >&2
        exit 1
    fi
    mkdir -p "$INSTALL_DIR"
    DEST_BIN="${INSTALL_DIR}/magpie-v2"
    if [ -L "$DEST_BIN" ] || [ -d "$DEST_BIN" ]; then
        echo "Error: refusing to overwrite symlink or directory at '${DEST_BIN}'." >&2
        exit 1
    fi

    STAGED_BIN="$(mktemp "${INSTALL_DIR}/.magpie-v2.XXXXXX")"
    cp "${TMP_DIR}/unpack/${INNER_BIN}" "$STAGED_BIN"
    chmod 755 "$STAGED_BIN"
    VER_OUT="$("$STAGED_BIN" --version)"
    EXPECTED_VER="${TAG#v}"
    case "$VER_OUT" in
        *"${EXPECTED_VER}"*)
            ;;
        *)
            echo "Error: staged binary version '${VER_OUT}' does not match expected '${EXPECTED_VER}'." >&2
            exit 1
            ;;
    esac
    mv -f "$STAGED_BIN" "$DEST_BIN"
    STAGED_BIN=""

    echo ""
    echo "Installed magpie-v2 to ${DEST_BIN}"
    echo "${VER_OUT}"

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
    echo "Next step — launch browser GUI setup:"
    echo "  \"${DEST_BIN}\" --setup"
}

main "$@"
