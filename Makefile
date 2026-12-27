LIBSIGNAL_SRC     := build/libsignal
LIBSIGNAL_VERSION := v0.110.0
LIBSIGNAL_BIN_URL := https://github.com/gwillem/libsignal-bin/releases/download/$(LIBSIGNAL_VERSION)
LIB_DIR           := internal/libsignal/lib
HEADER        := $(LIB_DIR)/libsignal-ffi.h
OBJCOPY ?= $(shell command -v llvm-objcopy || command -v llvm-objcopy-18 || echo "$$(brew --prefix llvm)/bin/llvm-objcopy")
export PATH := $(HOME)/.cargo/bin:$(PATH)
# Detect current platform
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

ifeq ($(UNAME_S),Darwin)
  ifeq ($(UNAME_M),arm64)
    NATIVE_PLATFORM := darwin-arm64
    NATIVE_TARGET   := aarch64-apple-darwin
  endif
endif
ifeq ($(UNAME_S),Linux)
  ifeq ($(UNAME_M),aarch64)
    NATIVE_PLATFORM := linux-arm64
  endif
  ifeq ($(UNAME_M),x86_64)
    NATIVE_PLATFORM := linux-amd64
    NATIVE_TARGET   := x86_64-unknown-linux-musl
  endif
endif

.PHONY: header deps deps-all deps-download deps-download-native deps-darwin-arm64 deps-linux-amd64 deps-linux-arm64 test clean proto

deps: $(LIBSIGNAL_SRC)/rust/bridge/ffi/Cargo.toml
	$(MAKE) deps-$(NATIVE_PLATFORM)

deps-download: PLATFORMS := darwin-arm64 linux-amd64 linux-arm64
deps-download-native: PLATFORMS := $(NATIVE_PLATFORM)
deps-download deps-download-native:
	@set -eu; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	test -n "$(PLATFORMS)"; \
	curl -fsSL --retry 3 "$(LIBSIGNAL_BIN_URL)/SHA256SUMS" -o "$$tmp/SHA256SUMS"; \
	for asset in libsignal-ffi.h $(foreach platform,$(PLATFORMS),libsignal_ffi-$(platform).a); do \
		curl -fsSL --retry 3 "$(LIBSIGNAL_BIN_URL)/$$asset" -o "$$tmp/$$asset"; \
		(cd "$$tmp" && shasum -a 256 "$$asset" | grep -Fx -f SHA256SUMS); \
	done; \
	for platform in $(PLATFORMS); do \
		mkdir -p "$(LIB_DIR)/$$platform"; \
		cp "$$tmp/libsignal_ffi-$$platform.a" "$(LIB_DIR)/$$platform/libsignal_ffi.a"; \
	done; \
	cp "$$tmp/libsignal-ffi.h" "$(HEADER)"

deps-all: deps-darwin-arm64 deps-linux-amd64 deps-linux-arm64

ifeq ($(UNAME_S),Darwin)
  MUSL_ENV = CMAKE_TOOLCHAIN_FILE=$(CURDIR)/build/x86_64-linux-musl.cmake \
    BINDGEN_EXTRA_CLANG_ARGS="--sysroot=$$(brew --prefix musl-cross)/libexec/x86_64-linux-musl"
else
  MUSL_ENV = CXX_x86_64_unknown_linux_musl=g++
endif

deps-darwin-arm64: TARGET := aarch64-apple-darwin
deps-darwin-arm64: BUILD_ENV := MACOSX_DEPLOYMENT_TARGET=14.0
deps-linux-amd64: TARGET := x86_64-unknown-linux-musl
deps-linux-amd64: BUILD_ENV = $(MUSL_ENV) CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc

deps-linux-arm64: TARGET := aarch64-unknown-linux-gnu
ifeq ($(UNAME_S)-$(UNAME_M),Linux-x86_64)
deps-linux-arm64: BUILD_ENV := CMAKE_TOOLCHAIN_FILE=$(CURDIR)/build/aarch64-linux-gnu.cmake \
 CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
 CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ \
 BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu=--sysroot=/usr/aarch64-linux-gnu
endif

deps-linux-arm64 deps-linux-amd64 deps-darwin-arm64: header
	cd $(LIBSIGNAL_SRC) && $(BUILD_ENV) cargo build --locked --release \
		--target $(TARGET) --manifest-path rust/bridge/ffi/Cargo.toml
	mkdir -p $(LIB_DIR)/$(@:deps-%=%)
	$(OBJCOPY) --remove-section=.llvmbc --remove-section=.llvmcmd \
		--remove-section=__LLVM,__bitcode --remove-section=__LLVM,__cmdline \
		$(LIBSIGNAL_SRC)/target/$(TARGET)/release/libsignal_ffi.a $(LIB_DIR)/$(@:deps-%=%)/libsignal_ffi.a

header: $(LIBSIGNAL_SRC)/rust/bridge/ffi/Cargo.toml
	test "$$(git -C $(LIBSIGNAL_SRC) rev-parse HEAD)" = "$$(git -C $(LIBSIGNAL_SRC) rev-parse '$(LIBSIGNAL_VERSION)^{commit}')"
	mkdir -p $(LIB_DIR)
	cp $(LIBSIGNAL_SRC)/swift/Sources/SignalFfi/signal_ffi.h $(HEADER)

$(LIBSIGNAL_SRC)/rust/bridge/ffi/Cargo.toml:
	git submodule update --init $(LIBSIGNAL_SRC)

proto:
	protoc --go_out=. --go_opt=paths=source_relative internal/proto/*.proto internal/proto/svr2/*.proto

test:
	go test $(TEST_FLAGS) ./... -timeout 60s

clean:
	rm -rf $(LIB_DIR)/darwin-arm64 $(LIB_DIR)/linux-amd64 $(LIB_DIR)/linux-arm64 $(HEADER)

.PHONY: signal-cli
signal-cli:
	go build -trimpath $(if $(CLI_VERSION),-ldflags "-X main.version=$(CLI_VERSION)") -o signal-cli ./cmd/signal-cli
