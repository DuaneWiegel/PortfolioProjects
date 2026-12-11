# Releasing Telekilo

## How a release is produced

Two workflows live at the repository root, because GitHub only runs workflows
from `.github/workflows/`:

| Workflow | Trigger | What it does |
| --- | --- | --- |
| `telekilo-ci.yml` | pull requests and pushes touching `telekilo/**`, manual run | Rust, JavaScript, C++, embedded, sticker and web-asset suites, plus a packaging dry run |
| `telekilo-release.yml` | tag push matching `v*`, or a manual run with a tag | Builds every artifact on a matrix, checksums them, and publishes a GitHub Release |

`telekilo/` itself stays self-contained; the two workflow files are the only
files outside it.

## Cutting a release

```sh
git checkout main
git pull
git tag v0.1.0
git push origin v0.1.0
```

That is the whole process. The release workflow then:

1. builds the Rust binaries on `ubuntu-latest`, `macos-latest` and `windows-latest`
2. builds the C++ client and the panel client on Linux and macOS
3. cross-compiles a static ARMv7 panel client (best effort; skipped if the
   toolchain is unavailable, without failing the release)
4. builds the web bundle, and fails if the committed `web/vendor/noble.js`
   differs from a clean rebuild
5. merges every tarball, regenerates `SHA256SUMS`, and publishes

Re-running on an existing tag re-uploads assets with `--clobber` instead of
failing.

You can also run it from the Actions tab (`workflow_dispatch`) with a tag such
as `v0.1.0`; the tag is created at the dispatched commit if it does not exist.

## Artifacts

| Asset | Contents |
| --- | --- |
| `telekilo-<version>-<os>-<arch>.tar.gz` | `telekilo`, `telekilo-relay`, `telekilo-bridge`, LICENSE, README, protocol and security docs |
| `telekilo-cpp-<version>-<os>-<arch>.tar.gz` | `kilo` portable client, LICENSE, third-party notices |
| `telekilo-panel-<version>-<os>-<arch>.tar.gz` | `kilo-panel` embedded client |
| `telekilo-panel-<version>-linux-armv7.tar.gz` | static ARMv7 `kilo-panel` |
| `telekilo-web-<version>.tar.gz` | static web client (`index.html`, `app/`, `css/`, `vendor/`, `stickers/`, `build-info.json`) |
| `SHA256SUMS` | checksums for everything above |

Targets built: `linux-x86_64`, `macos-aarch64` (Apple silicon runners),
`windows-x86_64`. Intel macOS and Linux ARM64 are not built; add them to the
matrix if you need them (`macos-13`, `ubuntu-24.04-arm`).

## Build the same artifacts locally

```sh
cd telekilo
cd core && cargo build --release -p telekilo-cli -p telekilo-relay -p telekilo-bridge && cd ..
./scripts/build-cpp.sh
./scripts/build-panel.sh native
(cd web && npm ci && npm run build && node scripts/build-site.mjs)
./scripts/package-artifacts.sh 0.1.0 dist
```

`package-artifacts.sh` picks up whichever outputs exist and writes
`dist/SHA256SUMS`. `PACKAGE_ONLY` selects which client families to package
(`rust cpp panel web` by default) and `PACKAGE_OS` overrides the detected OS.
Setting `PACKAGE_ARCH` marks a cross build: only the binary for that target is
packaged, and the asset is named after it. Without `PACKAGE_ARCH`, a native
`kilo-panel` is packaged under the host arch and a cross-built
`kilo-panel-armv7`, when present, is packaged as `linux-armv7` next to it.

Makefile shortcuts: `make release` (release binaries), `make package`
(everything plus tarballs), `make verify` (all suites).

## Verifying a download

```sh
sha256sum -c SHA256SUMS          # Linux
shasum -a 256 -c SHA256SUMS      # macOS
```

Each tarball is reproducible in the sense that its contents come from the tag's
commit plus the pinned toolchains; the archives themselves are not bit-for-bit
reproducible because they embed timestamps and compression is not pinned.

## Caveats you should repeat in the release notes

- Binaries are unsigned: macOS Gatekeeper needs
  `xattr -dr com.apple.quarantine <path>`, Windows SmartScreen may prompt.
- No third-party security audit; `docs/SECURITY.md` lists known weaknesses.
- The C++ and panel clients speak plain HTTP to a relay over the local link;
  terminate TLS in front of a remote relay.
- The panel and BlackBerry clients rely on `telekilo-bridge` for the ratchet, so
  plaintext crosses a loopback socket.
