#!/usr/bin/env sh
# Flow single-binary installer for Linux / macOS
# Supports local build install OR remote GitHub Release download with SHA-256 verification.
# Use `--full` (or FLOW_VARIANT=full) to install the build with http, regex, sqlite, and wasm enabled.
set -eu

INSTALL_DIR="${FLOW_INSTALL_DIR:-$HOME/.local/bin}"
REPO="${FLOW_REPO:-prism-universe/flow-lang}"
VERSION="${FLOW_VERSION:-}"
VARIANT="${FLOW_VARIANT:-slim}"
SRC_BIN=""

for arg in "$@"; do
  case "$arg" in
    --full) VARIANT="full" ;;
    --slim) VARIANT="slim" ;;
    *) SRC_BIN="$arg" ;;
  esac
done

if [ -z "$SRC_BIN" ] && [ -n "${0:-}" ] && [ -f "$(dirname "$0")/../target/release/flow" ]; then
  SRC_BIN="$(dirname "$0")/../target/release/flow"
fi

PREFIX="flow"
if [ "$VARIANT" = "full" ]; then
  PREFIX="flow-full"
fi

mkdir -p "$INSTALL_DIR"

if [ -n "$SRC_BIN" ] && [ -f "$SRC_BIN" ]; then
  cp "$SRC_BIN" "$INSTALL_DIR/flow"
  chmod +x "$INSTALL_DIR/flow"
  echo "Installed local flow to $INSTALL_DIR/flow"
  exit 0
fi

if [ -z "$REPO" ]; then
  echo "Local binary not found and FLOW_REPO not set." >&2
  echo "Usage: FLOW_REPO=owner/flow ./install.sh [--full]" >&2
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
ASSET="${PREFIX}-${TAG}-${TARGET}.tar.gz"
BASE="https://github.com/$REPO/releases/download/$TAG"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Downloading $BASE/$ASSET ..."
curl -fsSL "$BASE/$ASSET" -o "$TMP/$ASSET"
curl -fsSL "$BASE/SHA256SUMS.txt" -o "$TMP/SHA256SUMS.txt"

EXPECTED="$(grep " $ASSET\$" "$TMP/SHA256SUMS.txt" | awk '{print $1}')"
ACTUAL="$( (sha256sum "$TMP/$ASSET" 2>/dev/null || shasum -a 256 "$TMP/$ASSET") | awk '{print $1}')"
if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "SHA-256 verification failed! expected=$EXPECTED actual=$ACTUAL" >&2
  exit 1
fi

tar -C "$TMP" -xzf "$TMP/$ASSET"
cp "$TMP/${PREFIX}-${TAG}-${TARGET}/flow" "$INSTALL_DIR/flow"
chmod +x "$INSTALL_DIR/flow"
echo "Verified SHA-256 and installed $PREFIX $TAG to $INSTALL_DIR/flow"
