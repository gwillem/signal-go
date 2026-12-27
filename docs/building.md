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

The manual [native workflow](../.github/workflows/native.yml) builds from
the pinned submodule without a published libsignal-bin release. It uses
macos-15 on Apple silicon and native Ubuntu amd64 and arm64 runners. A local
Mac is unnecessary. The workflow only reads repository contents and uploads
workflow artifacts. It does not publish a release or use Signal accounts.

Once the workflow is on the default branch and remote execution is authorized,
use **Actions → Native signal-cli builds → Run workflow**, or run

```sh
gh workflow run native.yml --ref main
gh run list --workflow native.yml --event workflow_dispatch
gh run watch "$RUN_ID" --exit-status
gh run download "$RUN_ID" -n signal-cli-darwin-arm64 -D dist/darwin-arm64
(cd dist/darwin-arm64 && shasum -a 256 -c SHA256SUMS)
```

Choose the run ID for the reviewed commit. Each platform artifact contains
a tarball preserving the executable bit, the static FFI archive, header,
source revisions and checksums. The macOS executable is not notarized.
The separate libsignal-bin workflow packages the three archives for release.

See the [pure Go feasibility review](pure-go.md) for the current CGO dependencies.

## Maintainer checks

Use `make test TEST_FLAGS='-tags ffitrack -count=1 -vet=all'` to run the
[ownership check](todo/done/task25-ffi-leak-detection.md) and vet. Native
GitHub builds use this check. Standard builds leave tracking disabled.

`make proto` regenerates every checked-in Go protobuf binding, including
the nested SVR2 package. Install protoc and protoc-gen-go v1.36.11 on PATH
for regeneration. The checked-in files allow ordinary Go builds to skip
this step. Protoc versions can change compiler comments in generated files.
