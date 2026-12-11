SHELL := /bin/sh
CORE := core
WEB := web
CARGO := cargo
NODE := node

.PHONY: all core release vectors web cpp panel stickers relay web-serve package test verify clean

all: core vectors web cpp panel stickers

core:
	cd $(CORE) && $(CARGO) build -p telekilo-relay -p telekilo-cli -p telekilo-bridge

release:
	cd $(CORE) && $(CARGO) build --release -p telekilo-relay -p telekilo-cli -p telekilo-bridge

vectors: core
	cd $(CORE) && ./target/debug/telekilo --store /tmp/telekilo-vectors.tkv gen-vectors --out ../vectors/interop.json

web:
	cd $(WEB) && npm ci --no-audit --no-fund && npm run build && node scripts/build-site.mjs

cpp:
	mkdir -p clients/cpp/build && cd clients/cpp && \
	  g++ -O2 -std=c++17 -DED25519_SHA512 -Iinclude -Ithird_party \
	    src/core.cpp src/primitives.cpp src/http.cpp src/main.cpp \
	    third_party/monocypher.c third_party/monocypher-ed25519.c -o build/kilo

panel:
	$(MAKE) -C clients/embedded-c

stickers:
	python3 stickers/generate.py
	python3 tests/test_stickers.py

package: release cpp panel web
	rm -rf dist
	./scripts/package-artifacts.sh 0.1.0 dist

relay: core
	cd $(CORE) && ./target/debug/telekilo-relay --port 8080 --web-root $(CURDIR)/web/dist

web-serve: web
	cd $(WEB)/dist && python3 -m http.server 8000

test: core panel
	cd $(CORE) && $(CARGO) test
	cd $(WEB) && $(NODE) scripts/interop.test.mjs
	cd clients/embedded-c && ./kilo-panel --selftest ../../vectors/interop.flat
	python3 tests/test_stickers.py
	python3 tests/test_web_assets.py

verify: core vectors panel cpp
	./scripts/verify.sh

clean:
	cd $(CORE) && $(CARGO) clean
	rm -rf $(WEB)/dist $(WEB)/node_modules clients/cpp/build clients/embedded-c/kilo-panel dist
