# Building

Use Go 1.27.4 or 1.27.5 with CGO, a C/C++ toolchain, CMake, Git, protobuf
compiler and headers, Clang and rustup. The submodule pins the Rust compiler
and supplies the generated C header. Run the following from the repo root.

```sh
git submodule update --init build/libsignal
# Linux amd64
sudo apt-get install build-essential cmake clang llvm libclang-dev musl-tools protobuf-compiler libprotobuf-dev
rustup toolchain install "$(cat build/libsignal/rust-toolchain)" --profile minimal --target x86_64-unknown-linux-musl
# On macOS ARM64 use brew install cmake protobuf llvm and the aarch64-apple-darwin target instead.
make deps
make test
make signal-cli
```

For macOS to Linux cross builds install Homebrew musl-cross, add the Linux
Rust target and run `make deps-linux-amd64`. Native Linux uses musl-gcc and
g++. The macOS deployment target is 14.0.

After the matching release is published, `make deps-download` downloads
all three archives and the C header and checks SHA256SUMS before installing.
Use `make deps-download-native` for the current host only.
The checksum file is from the same release and checks transfer integrity.
Use the source build for unpublished versions. Use `make test TEST_FLAGS=-race`
for race detection.

## Linux ARM64

The native target is `aarch64-unknown-linux-gnu` (glibc). Use the same
prerequisites as Linux amd64 with that Rust target. From Linux amd64,
install `gcc-aarch64-linux-gnu g++-aarch64-linux-gnu qemu-user` and run

```sh
make deps-linux-arm64
GOTOOLCHAIN=go1.27.4 GOARCH=arm64 CGO_ENABLED=1 CC=aarch64-linux-gnu-gcc \
  make test TEST_FLAGS='-exec "qemu-aarch64 -L /usr/aarch64-linux-gnu"'
```

Go 1.27.4 rejects embedded LLVM bitcode in CGO archives. Both build paths
use llvm-objcopy to remove the redundant bitcode sections from the linked
native objects. Set OBJCOPY to an explicit llvm-objcopy path if needed.

The cross-build passes build/aarch64-linux-gnu.cmake to BoringSSL. Without
it, CMake can silently select the host assembler and produce an archive
with mixed architectures. If an old build fails with ELF machine 62, run
`(cd build/libsignal && cargo clean --target aarch64-unknown-linux-gnu --release -p boring-sys)`
and rebuild.

## GitHub-hosted native builds

With no inputs, the [native workflow](../.github/workflows/native.yml)
builds libsignal from the pinned source on macOS 15 Apple silicon and
native Ubuntu amd64 and arm64 runners. This mode works before a matching
libsignal-bin release exists. Each platform artifact contains the CLI
tarball, static library, header, source revisions and checksums. Manual
runs never publish releases or use live accounts.

```sh
gh workflow run native.yml --ref main
gh run list --workflow native.yml --event workflow_dispatch
gh run watch "$RUN_ID" --exit-status
gh run download "$RUN_ID" -n signal-cli-darwin-arm64 -D dist/darwin-arm64
(cd dist/darwin-arm64 && shasum -a 256 -c SHA256SUMS)
```

## CLI releases

Push a new signal-go version tag such as `v0.10.0` on a reviewed commit
to release all three binaries. Tags must have three numeric components
and may include a prerelease suffix like `-rc.1`. A prerelease stays off
the latest release link. Use a fresh tag for a new build. The release job
checks that the tag still points to the built commit.

First verify the [libsignal-bin release](update-libsignal.md) exists for
the pinned libsignal revision. Run a read-only preview against the intended
commit, using the proposed tag as the preview input. Choose the run ID
that matches the ref and commit.

```sh
gh workflow run native.yml --ref main -f preview_tag=v0.10.0-rc.1
gh run list --workflow native.yml --event workflow_dispatch
gh run watch "$RUN_ID" --exit-status
gh run download "$RUN_ID" -n release -D dist/preview
(cd dist/preview && shasum -a 256 -c SHA256SUMS)
```

Preview and tag builds verify the libsignal-bin lock against the submodule,
check the downloaded archive digest and compare the header to the pinned
source. Each native job runs tests with vet and ownership checks, builds
the CLI and checks its version. The version is the signal-go tag without
the leading v. Unversioned builds retain the development version.

The packaging job checks source revisions, digests, archive members and
the executable bit. Only a tag push can run the write job. It publishes
`SHA256SUMS` and three archives named `signal-cli-<tag>-<platform>.tar.gz`.
Each archive contains `signal-cli` and `LICENSE`. The v0.10.0 Linux builds
require glibc 2.39 or newer and the C++ runtime. For older Linux systems
use a local source build with the target system's toolchain. The macOS
build targets Apple silicon on macOS 14 or newer and is not notarized.

To verify a single archive, set `platform` to `linux-amd64`, `linux-arm64`
or `darwin-arm64` and run the following in a fresh directory.

```sh
set -e
tag=v0.10.0
platform=linux-amd64
asset=signal-cli-$tag-$platform.tar.gz
gh release download "$tag" -R gwillem/signal-go -p SHA256SUMS -p "$asset"
shasum -a 256 "$asset" | grep -Fx -f SHA256SUMS
tar -xzf "$asset"
./signal-cli --version
```

If GitHub cancels a macOS job before assigning a runner, inspect the job
annotations. For a capacity error, retry the individual job from the same
run and verify the resulting package. Do not move the release tag.

See the [pure Go feasibility review](pure-go.md) for native dependencies.

## Maintainer checks

Use `make test TEST_FLAGS='-tags ffitrack -count=1 -vet=all'` to run the
[ownership check](todo/done/task25-ffi-leak-detection.md) and vet. Native
GitHub builds use this check. Standard builds leave tracking disabled.

`make proto` regenerates every checked-in Go protobuf binding, including
the nested SVR2 package. Install protoc and protoc-gen-go v1.36.11 on PATH
for regeneration. The checked-in files allow ordinary Go builds to skip
this step. Protoc versions can change compiler comments in generated files.
