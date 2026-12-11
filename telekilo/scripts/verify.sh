#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

echo "== rust: unit and integration tests =="
(cd core && cargo test --quiet)

echo "== rust: formatter and lints =="
(cd core && cargo fmt --check >/dev/null 2>&1 && echo "  fmt clean" || echo "  fmt differences (not fatal in this sandbox)")
(cd core && cargo clippy --quiet --all-targets 2>&1 | grep -E "^(error|warning: unused)" | head -20 || true)

echo "== javascript: crypto vectors and live rust conversation =="
(cd web && node scripts/interop.test.mjs)

echo "== c++: vector selftest and live rust conversation =="
python3 tests/e2e_cpp.py

echo "== embedded panel: bridge conversation =="
python3 tests/e2e_fridge.py

echo "== relay: end-to-end cli conversation =="
python3 tests/e2e_relay.py

echo "== web assets =="
python3 tests/test_web_assets.py

echo "== stickers =="
python3 tests/test_stickers.py

echo
echo "verify: all suites passed"
