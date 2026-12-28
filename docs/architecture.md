# signal-go architecture

The Go library, native signal-cli executable and older sgnl tool share
one implementation. CGO links the official Rust libsignal archive. No
JVM runs in the client. See [building](building.md), [compatibility](compatibility.md)
and the [pure Go feasibility review](pure-go.md).

## Entry points

- `cmd/signal-cli/main.go` dispatches commands against an account pool.
  The command line and JSON-RPC decode arguments using the same definitions
  in `options.go`. RPC uses named parameters. Stdio, Unix and TCP streams
  support notifications. HTTP separates requests from the SSE event stream.
- `client.go` and the other top-level Go files expose a single-account
  Client. Use `signal.Open` to select an existing device. Use
  `signal.NewClient` with `WithDataDir` for a new link. Close each client
  after its receive loop exits. See the [usage example](../README.md).
- Each linked device has private SQLite state. Account selection and
  staging isolation happen before opening a client. Java installations
  continue to use their own device credentials and data directory.

## Service and transport

The service orchestrates provisioning, registration, contact and group
operations, sending and receiving. The Go transport manages HTTP and
authentication. The WebSocket layer manages framed messages, keep-alive and
reconnection. Libsignal supplies protocol state, group credentials, contact
discovery and authenticated chat operations. Follow Signal-Android for
service behavior and Java signal-cli v0.14.11 for external interfaces.

## Where to make changes

| Component | Source | Responsibility |
|---|---|---|
| CLI and daemon | `cmd/signal-cli` | Account selection, flag parsing, commands, JSON, RPC and subscriptions |
| Native bindings | `internal/libsignal` | FFI ownership, store callbacks, sessions, sender keys and async services |
| Wire types | `internal/proto` | Protobuf sources and generated Go code. Regenerate with `make proto`. |
| Device linking | `internal/provisioncrypto` | Provisioning envelopes and device names |
| Service cryptography | `internal/signalcrypto` | Profiles, storage records, access keys and attachments |
| Network connections | `internal/signalws` | Protobuf frames, keep-alive and reconnection |
| Signal service | `internal/signalservice` | Service endpoints, delivery, retries, sync and group state |
| Persistent state | `internal/store` | SQLite schema and migrations, identity, contacts, sessions and device records |

## Client lifetime and concurrency

Each command resolves one account or an explicit multi-account scope.
The daemon serializes commands for each loaded client and shares its
receive loop across subscribers. Stop the receiver before deleting the
account or replacing its credentials. A one-shot send can finish without
a receiver. Run receive regularly or keep a daemon active to process
syncs, retry requests and delivery receipts.

## Native memory and callbacks

The pinned C header defines callback structs. `bridge.c` unwraps the
by-value C structs before calling exported Go functions in `callbacks.go`.
`pointer.go` stores a runtime/cgo.Handle integer in a C allocation.
Each synchronous store wrapper returns a cleanup function that releases
the handle and the allocation.

Borrowed callback inputs belong to Rust. Stores persist serialized bytes.
A load callback deserializes a fresh object and transfers ownership to
Rust. Elsewhere, callers release owned wrappers with Destroy or Close.
The [ffitrack tests](todo/done/task25-ffi-leak-detection.md) check these
transfers and report missing cleanup.

For asynchronous CDSI requests the C bridge constructs a promise. A
completion callback recovers the waiter, releases its handle and sends
the result over a buffered channel. A late lookup callback destroys
the native result if a timeout already claimed the waiter. The response
callback copies the entries into Go and releases the native list.

## Protocol operations

### Provisioning envelope crypto

The provisioning layer combines libsignal key agreement with Go envelope processing.
- ECDH shared secret → HKDF (info="TextSecure Provisioning Message") → 32-byte AES key + 32-byte MAC key
- Verify HMAC-SHA256, then AES-256-CBC decrypt with PKCS7 unpadding
- See `internal/provisioncrypto` for envelope and device name handling.

### Message sending

A direct send uses one timestamp for the message, envelope and transcript.
The sender fetches a pre-key bundle for each missing session, pads the
serialized Content and encrypts for the destination devices. It sends
the resulting list to `/v1/messages/{destination}`. The shared device retry
helper handles stale and mismatched devices. See Signal-Android's
`SignalServiceMessageSender.java` for the reference behavior.

### Group messaging and sender keys

#### Message types

| Type | Name | Use |
|------|------|-----|
| 2 | Whisper | Regular 1:1 message (established session) |
| 3 | PreKey | 1:1 message establishing new session |
| 7 | SenderKey | Group message encrypted with sender key |
| 8 | Plaintext | Unencrypted (retry receipts only) |

#### Distribution and delivery

The sender distributes a SenderKeyDistributionMessage when a member has
a device that has yet to receive the key. SQLite records sharing by distribution ID and device.
The group message is encrypted once. A group send endorsement authorizes
multi-recipient delivery. When token construction fails, the sender
uses per-recipient sealed messages. Every path uses the original message
timestamp for the encrypted payload and its envelope.

The CLI keeps eligible undelivered content for up to one day. A sender-key
retry clears the affected sharing marker and checks the original device and
current group membership. The individual resend includes the sender-key
distribution. A direct retry may archive a session only when libsignal
confirms the current ratchet key. Archived sessions stay in the record to
decrypt late messages, and the next send establishes a new session. See [retention and opt-out](compatibility.md).

#### Group membership discovery

A group master key can come from encrypted storage records, an incoming
group message or an invitation. The client derives the group ID using
zkgroup and fetches authenticated Groups V2 state. Updating group
membership uses revisioned actions. Storage Service writes remain incomplete.

## Reference sources

| Source | Location | Reference doc |
|---|---|---|
| Signal-Android libsignal-service | `../Signal-Android/lib/libsignal-service/` | [`docs/signal-android.md`](signal-android.md) — service layer index |
| libsignal Rust FFI | `build/libsignal/rust/bridge/ffi/` | [`docs/libsignal.md`](libsignal.md) — FFI architecture index |
| Generated C header | `internal/libsignal/lib/libsignal-ffi.h` | Actual FFI function signatures |
| signalbot | `../signalbot/internal/signal/` | Current use case, target API shape |

## Importing a Java signal-cli account

`ImportSignalCLI` copies credentials, identity keys, the profile key, the
account entropy pool and all pre-keys from a signal-cli data directory into a
new Go store. The account keeps its device ID, so nothing is registered and
safety numbers stay the same. The one-time pre-keys are needed because the
server keeps handing out the ones signal-cli uploaded.

signal-cli numbers ACI and PNI pre-keys separately. The Go store has one ID
space, so the import fails if the ranges overlap. Sessions, contacts,
groups, the block list and identity trust decisions are left behind. Peers with an old session recover through a retry
receipt. Only one program may use the account afterwards.
