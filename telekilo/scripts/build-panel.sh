#!/bin/sh
# Build the embedded panel client. Pass "arm" to cross-compile a static ARMv7 binary.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TARGET=${1:-native}
OUT="$ROOT/clients/embedded-c/kilo-panel"

CFLAGS="-Os -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wno-unused-parameter"
SOURCES="$ROOT/clients/embedded-c/src/kilo_panel.c $ROOT/clients/embedded-c/third_party/monocypher/monocypher.c"
INCLUDES="-I$ROOT/clients/embedded-c/third_party/monocypher"

case "$(uname -s)" in
  Darwin) LDFLAGS="" ;;
  *) LDFLAGS="-Wl,--gc-sections" ;;
esac

if [ "$TARGET" = "arm" ]; then
  CC_BIN=${ARM_CC:-arm-linux-gnueabihf-gcc}
  OUT="$ROOT/clients/embedded-c/kilo-panel-armv7"
  LDFLAGS="-static -Wl,--gc-sections"
else
  CC_BIN=${CC:-cc}
  CFLAGS="$CFLAGS -ffunction-sections -fdata-sections"
fi

# shellcheck disable=SC2086
"$CC_BIN" $CFLAGS $INCLUDES $SOURCES -o "$OUT" $LDFLAGS

if [ "$TARGET" != "arm" ]; then
  "$OUT" --selftest "$ROOT/vectors/interop.flat"
fi
echo "panel client ($TARGET): $OUT"
