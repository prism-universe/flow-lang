#!/usr/bin/env sh
# Flow single-binary installer for Linux / macOS
# Supports local build install OR remote GitHub Release download with SHA-256 verification.
set -eu

INSTALL_DIR="${FLOW_INSTALL_DIR:-$HOME/.local/bin}"
SRC_BIN="${1:-$(dirname "$0")/../target/release/flow}"
REPO="${FLOW_REPO:-prism-universe/flow-lang}"
VERSION="${FLOW_VERSION:-}"

mkdir -p "$INSTALL_DIR"

if [ -f "$SRC_BIN" ]; then
  cp "$SRC_BIN" "$INSTALL_DIR/flow"
  chmod +x "$INSTALL_DIR/flow"
  echo "Installed local flow to $INSTALL_DIR/flow"
  exit 0
fi

if [ -z "$REPO" ]; then
  echo "Local binary not found at $SRC_BIN and FLOW_REPO not set." >&2
  echo "Usage: FLOW_REPO=owner/flow ./install.sh" >&2
  exit 1
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS-$ARCH" in
  Linux-x86_64)  TARGET="x86_64-unknown-linux-gnu" ;;
  Darwin-arm64)  TARGET="aarch64-apple-darwin" ;;
  Darwin-x86_64) TARGET="x86_64-apple-darwin" ;;
  *) echo "Unsupported platform: $OS-$ARCH" >&2; exit 1 ;;
esac

TAG="${VERSION:-$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)}"
ASSET="flow-${TAG}-${TARGET}.tar.gz"
BASE="https://github.com/$REPO/releases/download/$TAG"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsSL "$BASE/$ASSET" -o "$TMP/$ASSET"
curl -fsSL "$BASE/SHA256SUMS.txt" -o "$TMP/SHA256SUMS.txt"

EXPECTED="$(grep " $ASSET\$" "$TMP/SHA256SUMS.txt" | awk '{print $1}')"
ACTUAL="$( (sha256sum "$TMP/$ASSET" 2>/dev/null || shasum -a 256 "$TMP/$ASSET") | awk '{print $1}')"
if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "SHA-256 verification failed! expected=$EXPECTED actual=$ACTUAL" >&2
  exit 1
fi

tar -C "$TMP" -xzf "$TMP/$ASSET"
cp "$TMP/flow-${TAG}-${TARGET}/flow" "$INSTALL_DIR/flow"
chmod +x "$INSTALL_DIR/flow"
echo "Verified SHA-256 and installed flow $TAG to $INSTALL_DIR/flow"
