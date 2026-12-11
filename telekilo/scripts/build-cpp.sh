#!/bin/sh
# Build the portable C++ client and run its cross-language selftest.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CXX=${CXX:-c++}
OUT="$ROOT/clients/cpp/build"
mkdir -p "$OUT"

"$CXX" -O2 -std=c++17 -DED25519_SHA512 \
  -I"$ROOT/clients/cpp/include" -I"$ROOT/clients/cpp/third_party" \
  "$ROOT/clients/cpp/src/core.cpp" \
  "$ROOT/clients/cpp/src/primitives.cpp" \
  "$ROOT/clients/cpp/src/http.cpp" \
  "$ROOT/clients/cpp/src/main.cpp" \
  "$ROOT/clients/cpp/third_party/monocypher.c" \
  "$ROOT/clients/cpp/third_party/monocypher-ed25519.c" \
  -o "$OUT/kilo"

"$OUT/kilo" selftest "$ROOT/vectors/interop.flat"
echo "cpp client: $OUT/kilo"
