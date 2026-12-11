#!/bin/sh
# Package built artifacts into release tarballs plus SHA256SUMS.
# Usage: scripts/package-artifacts.sh <version> [outdir]
# Packages whichever of these exist: rust binaries, cpp client, panel client, web/dist.
set -eu
VERSION=${1:?usage: package-artifacts.sh <version> [outdir]}
OUT=${2:-dist}
ROOT=$(cd "$(dirname "$0")/.." && pwd)

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=macos ;;
  MINGW*|MSYS*|CYGWIN*) OS=windows ;;
  *) OS=$(uname -s | tr 'A-Z' 'a-z') ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  arm64|aarch64) ARCH=aarch64 ;;
  armv7l) ARCH=armv7 ;;
  i386|i686) ARCH=x86 ;;
  *) ARCH=$(uname -m) ;;
esac

OS=${PACKAGE_OS:-$OS}
HOST_ARCH=$ARCH
TARGET_ARCH=${PACKAGE_ARCH:-}
ARCH=${TARGET_ARCH:-$ARCH}
ONLY=${PACKAGE_ONLY:-"rust cpp panel web"}

wanted() {
  case " $ONLY " in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

EXE=""
[ "$OS" = "windows" ] && EXE=".exe"

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

package() {
  name=$1
  staged="$WORK/$name"
  mkdir -p "$staged"
  shift
  for file in "$@"; do
    [ -e "$file" ] || continue
    cp "$file" "$staged/"
  done
  tar -czf "$OUT/$name.tar.gz" -C "$WORK" "$name"
  echo "  $name.tar.gz"
}

RUST_BINS=""
for bin in telekilo telekilo-relay telekilo-bridge; do
  candidate="$ROOT/core/target/release/$bin$EXE"
  [ -f "$candidate" ] && RUST_BINS="$RUST_BINS $candidate"
done
if [ -n "$RUST_BINS" ] && wanted rust; then
  # shellcheck disable=SC2086
  package "telekilo-$VERSION-$OS-$ARCH" $RUST_BINS "$ROOT/LICENSE" "$ROOT/README.md" \
    "$ROOT/THIRD_PARTY.md" "$ROOT/docs/PROTOCOL.md" "$ROOT/docs/SECURITY.md"
fi

if [ -f "$ROOT/clients/cpp/build/kilo" ] && wanted cpp; then
  package "telekilo-cpp-$VERSION-$OS-$ARCH" "$ROOT/clients/cpp/build/kilo" "$ROOT/LICENSE" \
    "$ROOT/THIRD_PARTY.md" "$ROOT/clients/cpp/third_party/LICENCE.md"
fi

PANEL_DIR="$ROOT/clients/embedded-c"
if wanted panel; then
  if [ -n "$TARGET_ARCH" ]; then
    panel_bin="$PANEL_DIR/kilo-panel-$TARGET_ARCH"
    [ -f "$panel_bin" ] || panel_bin="$PANEL_DIR/kilo-panel"
    if [ -f "$panel_bin" ]; then
      package "telekilo-panel-$VERSION-$OS-$TARGET_ARCH" "$panel_bin" \
        "$ROOT/LICENSE" "$ROOT/THIRD_PARTY.md"
    fi
  else
    if [ -f "$PANEL_DIR/kilo-panel" ]; then
      package "telekilo-panel-$VERSION-$OS-$HOST_ARCH" "$PANEL_DIR/kilo-panel" \
        "$ROOT/LICENSE" "$ROOT/THIRD_PARTY.md"
    fi
    if [ -f "$PANEL_DIR/kilo-panel-armv7" ]; then
      package "telekilo-panel-$VERSION-$OS-armv7" "$PANEL_DIR/kilo-panel-armv7" \
        "$ROOT/LICENSE" "$ROOT/THIRD_PARTY.md"
    fi
  fi
fi

if [ -d "$ROOT/web/dist" ] && wanted web; then
  staged="$WORK/telekilo-web-$VERSION"
  mkdir -p "$staged"
  cp -R "$ROOT/web/dist/." "$staged/"
  tar -czf "$OUT/telekilo-web-$VERSION.tar.gz" -C "$WORK" "telekilo-web-$VERSION"
  echo "  telekilo-web-$VERSION.tar.gz"
fi

cd "$OUT"
if ls ./*.tar.gz >/dev/null 2>&1; then
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum ./*.tar.gz | sed 's|  \./|  |' > SHA256SUMS
  else
    shasum -a 256 ./*.tar.gz | sed 's|  \./|  |' > SHA256SUMS
  fi
  echo "checksums: $OUT/SHA256SUMS"
else
  echo "nothing to package" >&2
  exit 1
fi
