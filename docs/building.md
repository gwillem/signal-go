# Building

Use Go 1.25.5+ with CGO, a C/C++ toolchain, CMake, Git, protobuf
compiler and headers, Clang and rustup. The submodule pins the Rust compiler
and supplies the generated C header. Run the following from the repo root.

```sh
git submodule update --init build/libsignal
# Linux amd64
sudo apt-get install build-essential cmake clang libclang-dev musl-tools protobuf-compiler libprotobuf-dev
rustup toolchain install "$(cat build/libsignal/rust-toolchain)" --profile minimal --target x86_64-unknown-linux-musl
# On macOS ARM64 use brew install cmake protobuf and the aarch64-apple-darwin target instead.
make deps
make test
```

For macOS to Linux cross builds install Homebrew musl-cross, add the Linux
Rust target and run `make deps-linux-amd64`. Native Linux uses musl-gcc and
g++. The macOS deployment target is 14.0.

After the matching release is published, `make deps-download` downloads
both archives and the C header and checks SHA256SUMS before installing.
The checksum file is from the same release and checks transfer integrity.
Use the source build for unpublished versions. Use `make test TEST_FLAGS=-race`
for race detection.
