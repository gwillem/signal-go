# Signal CLI compatibility work log

## 2026-12-26 · Baseline

- Started at signal-go cc5223b and libsignal-bin 58a301b. Both used libsignal v0.87.4. Downloaded the baseline archives and started `make test`.
- Checked out signal-cli v0.14.11 (b948ee6) for the CLI and JSON-RPC contracts and Signal-Android c05596c for protocol behavior. The Go CLI exposed 11 commands and no RPC server. Target native Go, a separate account store with re-linking, and local commits only.
- Selected the latest stable libsignal v0.110.0 (8e12b15). Started a locked Linux musl build with the upstream Rust toolchain. Checked SignalServiceCipher, PreKeyRepository and SignalServiceMessageSender for local and remote address ordering.
