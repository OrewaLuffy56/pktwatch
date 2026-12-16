#!/usr/bin/env sh
set -eu

REPO="${PKTWATCH_REPO:-OrewaLuffy56/pktwatch}"
VERSION="${PKTWATCH_VERSION:-latest}"

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Linux)
    case "$ARCH_RAW" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *)
        echo "Unsupported Linux architecture: $ARCH_RAW" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH_RAW" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64) TARGET="x86_64-apple-darwin" ;;
      *)
        echo "Unsupported macOS architecture: $ARCH_RAW" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "Unsupported OS for install.sh: $OS_RAW (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

ARCHIVE="pktwatch-${TARGET}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v${VERSION}" ;;
  esac
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

if [ -n "${PKTWATCH_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$PKTWATCH_INSTALL_DIR"
elif [ -w "/usr/local/bin" ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="$HOME/.local/bin"
fi

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "Neither curl nor wget is installed." >&2
    exit 1
  fi
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "Neither sha256sum nor shasum found for verification." >&2
    exit 1
  fi
}

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

echo "Downloading ${ARCHIVE} (${BASE_URL})..."
download_file "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
download_file "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*" f {print $1; exit}' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "Checksum entry for ${ARCHIVE} missing from SHA256SUMS.txt" >&2
  exit 1
fi
ACTUAL_SHA="$(compute_sha256 "${TMP_DIR}/${ARCHIVE}")"
if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "SHA256 mismatch for ${ARCHIVE}!" >&2
  echo "Expected: $EXPECTED_SHA" >&2
  echo "Actual:   $ACTUAL_SHA" >&2
  exit 1
fi
echo "SHA256 verified (${ACTUAL_SHA})."

mkdir -p "${TMP_DIR}/unpack" "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/unpack"
install_bin="${INSTALL_DIR}/pktwatch"
cp "${TMP_DIR}/unpack/pktwatch" "$install_bin"
chmod 755 "$install_bin"

echo ""
echo "Installed pktwatch to ${install_bin}"
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to PATH (e.g. export PATH=\"${INSTALL_DIR}:\$PATH\")"
    ;;
esac

echo ""
if [ "$OS_RAW" = "Linux" ]; then
  echo "For non-root live packet capture on Linux, run:"
  echo "  sudo setcap cap_net_raw,cap_net_admin=eip ${install_bin}"
  echo "Then verify setup with:"
  echo "  pktwatch doctor"
else
  echo "On macOS, verify /dev/bpf permissions (Wireshark ChmodBPF or sudo) and setup with:"
  echo "  pktwatch doctor"
fi
