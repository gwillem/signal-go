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
