#!/bin/sh
# Install a prebuilt mcpgate release binary from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/hjlee83/mcpgate/main/scripts/install.sh | sh
#
# Environment:
#   MCPGATE_VERSION      release tag to install, such as v0.1.0 (default: latest)
#   MCPGATE_INSTALL_DIR  destination directory (default: /usr/local/bin when
#                        writable, otherwise $HOME/.local/bin)
#
# The archive is checked against its .sha256 file before anything is installed.
set -eu

REPO="hjlee83/mcpgate"
VERSION="${MCPGATE_VERSION:-latest}"
INSTALL_DIR="${MCPGATE_INSTALL_DIR:-}"

die() {
  printf 'install.sh: %s\n' "$*" >&2
  exit 1
}

# fetch URL DEST: download URL to the file DEST.
fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  else
    wget -qO "$2" "$1"
  fi
}

check_tools() {
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 \
    || die "curl or wget is required"
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 \
    || die "sha256sum or shasum is required to verify the download"
  command -v tar >/dev/null 2>&1 || die "tar is required"
}

detect_target() {
  case "$(uname -s)" in
    Linux) os="unknown-linux-gnu" ;;
    Darwin) os="apple-darwin" ;;
    *) die "unsupported OS: $(uname -s) (supported: Linux, Darwin)" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch="x86_64" ;;
    arm64 | aarch64) arch="aarch64" ;;
    *) die "unsupported architecture: $(uname -m) (supported: x86_64, arm64)" ;;
  esac
  TARGET="${arch}-${os}"
}

# Resolve the release tag. Only validated tags reach a URL.
resolve_tag() {
  if [ "$VERSION" = "latest" ]; then
    fetch "https://api.github.com/repos/${REPO}/releases/latest" "$TMP/release.json" \
      || die "could not query the latest release of ${REPO}"
    TAG=$(sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP/release.json" | head -n 1)
  else
    TAG="$VERSION"
  fi
  printf '%s\n' "$TAG" | grep -Eq '^v[0-9][0-9A-Za-z.+-]*$' \
    || die "invalid release tag: '${TAG}'"
}

install_dir_writable() {
  d="$1"
  while [ ! -e "$d" ]; do
    d=$(dirname "$d")
  done
  [ -w "$d" ]
}

choose_install_dir() {
  if [ -z "$INSTALL_DIR" ]; then
    if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
      INSTALL_DIR="/usr/local/bin"
    else
      INSTALL_DIR="${HOME:?HOME is not set}/.local/bin"
    fi
  fi
  SUDO=""
  if ! install_dir_writable "$INSTALL_DIR"; then
    command -v sudo >/dev/null 2>&1 \
      || die "${INSTALL_DIR} is not writable and sudo is not available"
    SUDO="sudo"
  fi
}

check_tools
detect_target

printf '%s\n' "$VERSION" | grep -Eq '^(latest|v[0-9][0-9A-Za-z.+-]*)$' \
  || die "invalid MCPGATE_VERSION: '${VERSION}' (expected latest or a tag such as v0.1.0)"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

resolve_tag

ARCHIVE="mcpgate-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
printf 'downloading %s\n' "${BASE_URL}/${ARCHIVE}"
fetch "${BASE_URL}/${ARCHIVE}" "$TMP/${ARCHIVE}" \
  || die "download failed: ${BASE_URL}/${ARCHIVE}"
fetch "${BASE_URL}/${ARCHIVE}.sha256" "$TMP/${ARCHIVE}.sha256" \
  || die "download failed: ${BASE_URL}/${ARCHIVE}.sha256"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP" && sha256sum -c "${ARCHIVE}.sha256") \
    || die "checksum mismatch for ${ARCHIVE}; nothing was installed"
else
  (cd "$TMP" && shasum -a 256 -c "${ARCHIVE}.sha256") \
    || die "checksum mismatch for ${ARCHIVE}; nothing was installed"
fi

tar -xzf "$TMP/${ARCHIVE}" -C "$TMP" mcpgate \
  || die "could not extract ${ARCHIVE}"
[ -f "$TMP/mcpgate" ] || die "archive ${ARCHIVE} does not contain mcpgate"

choose_install_dir

DEST="${INSTALL_DIR}/mcpgate"
if [ -n "$SUDO" ]; then
  sudo mkdir -p "$INSTALL_DIR"
  sudo install -m 755 "$TMP/mcpgate" "$DEST"
else
  mkdir -p "$INSTALL_DIR"
  install -m 755 "$TMP/mcpgate" "$DEST"
fi

printf 'installed mcpgate %s to %s\n' "$TAG" "$DEST"
if "$DEST" --version >/dev/null 2>&1; then
  "$DEST" --version
fi
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) printf 'note: %s is not on PATH\n' "$INSTALL_DIR" ;;
esac
