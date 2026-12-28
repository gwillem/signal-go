# Signal CLI compatibility work log

## 2026-12-26 · Baseline

- Started at signal-go cc5223b and libsignal-bin 58a301b. Both used libsignal v0.87.4. Downloaded the baseline archives and started `make test`.
- Checked out signal-cli v0.14.11 (b948ee6) for the CLI and JSON-RPC contracts and Signal-Android c05596c for protocol behavior. The Go CLI exposed 11 commands and no RPC server. Target native Go, a separate account store with re-linking, and local commits only.
- Selected the latest stable libsignal v0.110.0 (8e12b15). Started a locked Linux musl build with the upstream Rust toolchain. Checked SignalServiceCipher, PreKeyRepository and SignalServiceMessageSender for local and remote address ordering.

## 2026-12-26 · Release tooling

- Baseline `make test` passed. The old Linux build invoked Homebrew and the release recipe used nightly cbindgen. The new source includes a generated header and pins Rust 1.98.1.
- Committed libsignal-bin 494d66a locally with a two-platform workflow, source lock, checksum manifest and build-only default. actionlint passed. The first Linux build exposed a missing google/protobuf/duration.proto, fixed by installing libprotobuf-dev.
- Added the repository skill and release instructions. The skill passed quick_validate.py. GitHub Actions and publication remain deliberately unrun.

## 2026-12-26 · FFI port

- Built the v0.110.0 static archive on Linux amd64 musl. Ported string, fixed-array, identity key pair and session calls. Updated tests to pass both peers. C now checks the callback initializers against the header.
- The first upgraded test exposed an unpinned Go pointer in callback context setup. Moved cgo.Handle storage to C-owned memory. All packages passed `make test` after that correction.
- Audited the upstream Swift CDSI ownership rules, freed transferred entry lists, and handled late lookup results. Started a second native build through the updated Makefile for a clean test run.

## 2026-12-26 · Account handling

- Native `make deps` completed. A concurrent test overlapped store edits and reported stale imports. A fresh `make test TEST_FLAGS=-count=1` passed across all packages.
- Added read-only number and ACI discovery, explicit data directories, private database creation, busy timeout per SQLite connection and account-scoped callback logging. Partial contact updates preserve profile keys and names. Initialized PNI credentials immediately after registration and linking.
- Split primary registration and verification at the existing session boundary, checked against RegistrationApi.kt. Added offline tests for selector and contact behavior and verification rejection.

## 2026-12-26 · Structured messages

- Checked Signal-Android SignalServiceMessageSender and SignalService.proto for control messages, data messages, edits, self transcripts and admin deletes. Extended the local schema and regenerated its Go binding.
- Fixed a second timestamp in the group sealed sender v1 fallback and removed its registration ID zero fallback. Reused the ordinary sender retry paths for structured content and preserved edit transcripts.
- Added ReceiveEvents alongside text-only Receive. Removed message body previews from diagnostic logs. Added timestamp and transcript regression tests. `make test` passed.

## 2026-12-26 · Platform scope

- Confirmed Go 1.27.4 and Linux amd64, Linux arm64 and Darwin arm64. Installed the exact Go toolchain and started a cross-build using the GNU Linux ARM64 target. Linux amd64 remains musl.
- Added Linux ARM64 CGO flags, build target and download handling. The sibling workflow now builds on a native ARM64 runner and compares all three headers. actionlint passed for libsignal-bin 9c2ad3a.

## 2026-12-26 · CLI and daemon

- Added the signal-cli executable alongside sgnl. The command parser separates global and command flags. JSON-RPC shares dispatch with the CLI, including account selection, named parameters, send variants and local queries.
- Implemented stdin, Unix, TCP and HTTP JSON-RPC, batches, notifications, subscription modes, startLink/finishLink, health checks and SSE replay. Added tests for local accounts and contacts, command scopes, RPC IDs, batches, HTTP replay and Unix shutdown.
- Go 1.27.4 rejected Rust's embedded bitcode. Removed redundant bitcode from native archives with llvm-objcopy in both build paths (libsignal-bin 297348c). The native suite passed with 1.27.4, then the added CLI tests passed with 1.27.5. Both patch versions are acceptable.

## 2026-12-26 · Attachment transport

- Checked Android's attachment padding, encryption stream, CDN service and view-once transcript handling. Added authenticated uploads, bounded downloads, digest verification, account-scoped file storage and getAttachment. JSON-RPC accepts data URIs only so a caller cannot read arbitrary files.
- Added local TLS CDN tests and a regression test that sync transcripts withhold view-once attachment keys. Secondary download and receipt failures are reported without suppressing the event. The native suite passed.

## 2026-12-26 · Usernames and rate limits

- Followed Android UsernameApi and RateLimitChallengeApi and the libsignal chat request definitions. Added username and share-link lookup through libsignal, send and getUserStatus flags, and submitRateLimitChallenge. Lookup requests omit account credentials and redact lookup paths in verbose output.
- Verified request bodies, credentials, malformed input and log redaction with a local server. Native make test passed.

## 2026-12-26 · ARM64 validation

- The first ARM build included x86 BoringSSL objects. Pinned CMake's C, C++ and assembly compilers for Linux cross-builds and rebuilt boring-sys.
- The full Linux ARM64 suite passed under qemu-aarch64 with Go 1.27.5. This covers the cross-build and CGO linkage. Darwin still needs a macOS runner.

## 2026-12-26 · Message formatting

- Compared Android's SignalServiceMessageSender with signal-cli's SendCommand and JSON records. Added message and quote mentions and text styles to the CLI and RPC. Checked UTF-16 offsets, invalid styles, surrogate boundaries and the mentions protocol version. Native tests passed.

## 2026-12-26 · Identity verification

- Checked Signal-Android VerifyDisplayScreenViewModel, IdentityTable and SignalBaseIdentityKeyStore, and signal-cli's direction-specific trust rules. Replaced the legacy sgnl fingerprint implementation with libsignal v2 fingerprints. Added listIdentities, trust, and on-first-use, never and always policies.
- Persist verification and the date of key changes. A changed incoming key cannot overwrite a verified record. Verification matches the precise stored key. Tests exercise stale verification, a replacement key, explicit approval, invalid safety numbers and persistence. The native suite passed with vet enabled.

## 2026-12-26 · Live linked-device validation

- Linked two Go secondary devices to the supplied Java primaries in a separate private data directory. No registration change was needed. Excluded the account notes from Git.
- The first live receive failed with an empty address. Compared the Android cipher and EnvelopeContentValidator against incoming envelopes. Current servers send binary ACI and PNI fields. Added binary ID handling to envelope, transcript and contact decoding, and reject foreign sync content. Updated a real libsignal decryption test to use the binary sender.
- Fixed contact-stream length overflow, preserved profile keys during contact sync, decrypted device labels and removed request body and profile name logging.
- Native tests passed. Sent text from Go to Java. Sent a file and text from Java to Go, then from Go to Java and its linked Go device. Both getAttachment on Java and the Go download yielded the original bytes. Live device listing showed the linked device name. Initial post-link group discovery reported a missing master key.

## 2026-12-26 · Linked account sync

- Android now derives its storage master key from an account entropy pool. Added libsignal derivation at link time and on key sync from the primary. The pool is discarded after derivation.
- Added sendContacts with Android-compatible binary contact records and expanded sendSyncRequest to the four supported sync request types. Received contacts and a keys response from the Java primary. Verified that the Go account gained a storage key. The Java getAttachment output also matched the Go upload byte for byte.
- Added contact stream and key persistence tests. Native tests passed.

## 2026-12-26 · Block and configuration sync

- Added primary-device block, unblock and updateConfiguration commands. Store the block list independently of contact names so a missing or removed contact cannot undo a block. Merge only the configuration fields present in a sync.
- Followed Android MessageContentProcessor and SyncMessageProcessor for filtering, added the timestamped block-list fields alongside the legacy fields, and applied randomized sync padding. Tests cover legacy and current formats, sender and group filtering, and partial settings updates. Both linked accounts now have storage keys.

## 2026-12-26 · Device administration

- Checked LinkDeviceApi, AccountApiV2 and libsignal's chat listener lifecycle. Added authenticated chat operations for updateDevice, removeDevice, unregister and explicit account deletion. Management connections release received messages without acknowledging them.
- Added local deletion with registered-account and active-receiver guards. Account attachments now live in separate per-account directories for cleanup. Added tests using temporary stores and invalid device IDs. Native and vet suites passed.
- Successfully set and retrieved the label on a Go secondary with libsignal chat. Destructive server operations were not exercised on live accounts.

## 2026-12-26 · Daemon subscription lifecycle

- Manual subscriptions now start a receiver only for the requested account. Number and ACI selectors share one connection. Automatic subscriptions include newly linked accounts and stdio registers for events before opening the receiver.
- Added a no-network test for selector aliases and cancellation. The native race suite passed.

## 2026-12-26 · Direct-message transcripts and transport interoperability

- Followed Android's needsSync and multi-device checks. Direct messages now send a non-urgent transcript to linked devices using the original timestamp. Included the PNI identity when addressing a PNI. Added random padding to direct sync content.
- The live daemon answered version over TCP and Unix sockets and the health check over HTTP. An HTTP JSON-RPC send reached the other account's SSE stream with bold formatting. Both Java primaries received their expected copies, including the sending account's transcript.
- Extended the offline delivery test with a second signed pre-key bundle and assertions for transcript timing and urgency. Native tests passed.

## 2026-12-26 · Archive verification and compatibility review

- Added per-member format validation to libsignal-bin 4e261cf. Checked 1,442 Linux amd64 and 1,523 Linux arm64 objects, a small cross-compiled Darwin fixture and the negative mismatch case. actionlint passed. The local sibling dist/linux directory contains both Linux archives, the pinned header and verified checksums.
- Updated the build instructions and upgrade skill. The skill validator passed. Compared the command registry against all 57 v0.14.11 command headings, documented the 42 implemented entry points and 15 missing ones, and corrected the README.

## 2026-12-26 · Hosted builds

- Added a manual, read-only signal-go workflow that builds from source on macos-15, ubuntu-24.04 and ubuntu-24.04-arm. Each job tests its own archive, smoke-tests the CLI and packages both with source IDs and checksums. This is independent of the sibling release workflow.
- actionlint passed. The workflows remain local and have not run on GitHub.

## 2026-12-26 · Scheduled upstream checks

- Added local GitHub Actions automation to libsignal-bin. It resolves stable tags and annotated commits, suppresses duplicate scheduled proposals, builds and tests the Go consumer on all three runners, and proposes a lock change. Failed checks lead to a draft with the exact source revisions and workflow logs. Publication remains manual.
- The live read-only check returned v0.110.0 with the matching commit and no update. Unit tests, actionlint, workflow shell parsing and a dry run of the schedule, duplicate and draft branches using mocked Git and GitHub writes passed. No remote writes were made.

## 2026-12-26 · Sticker packs

- Checked Android StickerResources, StickerTables, PushServiceSocket, AttachmentCipherInputStream and SyncMessageProcessor. Added sticker pack link parsing, authenticated manifest and sticker retrieval with a 1 MiB cap, local pack metadata, install and removal sync, and sending installed stickers.
- Added addStickerPack, listStickerPacks and getSticker. Local manifest, malformed key and sync persistence tests passed. No live pack upload or installation was performed.

## 2026-12-26 · Profiles, avatars and group interoperability

- Checked Android ProfileApi, profile cipher streams, CdnApi multipart uploads, DeviceContactsReader and GroupsV2Operations. Profile patches preserve omitted encrypted fields, payment address and visible badges. Added about, emoji, avatar upload/removal, and contact, profile and group avatar retrieval. Group profile key updates now preserve local names and numbers.
- Added offline tests for preserving privacy and text fields and for a signed CDN form carrying encrypted image data. Native tests passed.
- Created a private two-account test group from the Java primary. Both Go devices discovered the group. Detailed listing returned its two members and admin. After checking both ACIs, sent a group message from Go through the multi-recipient endpoint and confirmed arrival on the peer's Go and Java devices.

## 2026-12-26 · Group write primitives

- The Linux ARM64 suite passed under QEMU including the avatar changes.
- Matched Signal-Android Groups.proto, GroupsV2Operations, ProfileApi and the libsignal ClientZkGroupCipher padding setting. Added encrypted attributes, service IDs and a scoped profile credential exchange. Native tests passed, including round trips and truncated response rejection.

## 2026-12-26 · Pure Go feasibility

- Compiled GoCodeAlone/libsignal-go package exports for all three targets with CGO disabled. Recorded [coverage and blockers](pure-go.md). The full CLI still requires libsignal for zkgroup and networking. No backend or dependency change.

## 2026-12-26 · Groups V2 management

- Added create, modify, join, leave and terminate via CLI and RPC. Checked Android GroupsV2Operations and PushServiceSocket, and signal-cli GroupHelper. Group delivery uses the union of former and current recipients, one timestamp and one sent transcript. Detailed listing includes roles, pending membership, permissions, labels and the invite link. Refresh checks an actual forbidden status before deleting a stale record.
- Passed native tests with vet, including invite validation, attribute encryption, access rules, admin safeguards and recipient selection. Changed the original test group's description from Go and verified it on the peer.
- Created a separate temporary group from Go, joined via JSON-RPC on the second account, reset and disabled the link, confirmed the peer could leave and verified only the creator remained. Terminated that temporary group and confirmed its server state. No test accounts were unregistered.

## 2026-12-26 · Story delivery

- Checked Signal-Android story creation, chat and group authorization, DistributionId and RecipientTable. Added file stories, sync manifests, story-specific authorization, receive filtering and attachment download. Personal delivery uses eligible contacts present both locally and in encrypted storage. Added visibility and HTTP tests and passed the native suite.
- A first group story was accepted but absent from receive. Removed the hard-coded opt-out for CLI connections while preserving the library default. Retested with a 68-byte PNG and verified the group ID, file size and disabled replies on the peer. No personal broadcast was sent.

## 2026-12-26 · Primary device linking

- Checked Android LinkDeviceApi, PrimaryProvisioningCipher and MediaRootBackupKey. Added addDevice to the CLI and RPC for primary accounts, generated persistent primary entropy with libsignal and encrypted the provisioning envelope through its v1 API. Existing primary secrets are never silently replaced.
- Tested the authenticated verification and provisioning requests against a local HTTP server. The secondary decrypted and parsed the resulting envelope, and permission and malformed URI checks passed. Native tests passed. The two live Go devices are secondaries.

## 2026-12-26 · Sticker pack publishing

- Added ZIP and confined directory input, encrypted sticker and manifest uploads, install sync and the share URL. Checked Android sticker decryption, the libsignal gRPC forms API, Swift ownership rules and signal-cli StickerUtils. The FFI callback copies and frees owned form fields and the outer allocation.
- Retrieved two signed upload forms and a pack ID on the live service without publishing files. Local multipart tests decrypted both uploaded files and checked the manifest and cover. Native tests and archive traversal checks passed.

## 2026-12-26 · Registration PIN management

- Matched Android SecureValueRecoveryV2, PinHashUtil, PinString, HmacSIV, Svr2Socket and AccountApi. Added setPin and removePin for primary accounts. The implementation uses libsignal for PIN key derivation, attestation, protected transport and account lock operations. Both production measurements match the current libsignal environment and Java LiveConfig.
- Native tests with vet passed. Covered numeric and Unicode normalization, mock backup, expose and deletion, failed backup ordering, rejection of invalid attestation and linked-device restrictions. No live PIN or registration lock changes. Recovery of a previous account during registration remains separate.

## 2026-12-26 · Locked registration

- Added verify --pin using a server-issued challenge after a verified SMS or voice session. An incorrect PIN ends the attempt. Registration errors no longer echo lock credentials. Reused the verified profile access key and preserved the recovered master key.
- Checked Android RegistrationApiV2 and SecureValueRecoveryV2. Added an offline authenticated record round trip and rejection test. Native suite passed. No live registration, PIN attempts or lock changes.

## 2026-12-26 · Phone number changes

- Checked Android ChangeNumberRepository, AccountApiV2, RegistrationApiV2 and the Java AccountHelper. Added primary-only changes, verified sessions, per-device phone identity messages, shared device retries, staged keys and authenticated reconciliation. Applying an update writes the new account and its signed and Kyber pre-keys in a single transaction. Linked accounts accept updates only from the same account's primary device.
- Native tests with vet passed. The mock service confirmed staged key persistence, correct per-device fields and recovery after a 503 without resubmitting a completed change. No live number changes. Full multi-device rotation and one-time PNI key replenishment remain unverified.
- A comparison of the command registry against signal-cli.1.adoc found 57 of 57 names. The remaining flag and behavior differences are tracked separately.

## 2026-12-26 · Message options

- Compared the Java send command classes, ManagerImpl and Android message builder and protobuf. Added username targets, story contexts, quote group IDs, attachments and thumbnails, preview images, dimensions, BlurHash, voice notes, local end-session behavior and group urgency. RPC image inputs are restricted to data URIs.
- Native suite passed including media metadata parsing, story and quote serialization, URI checks and end-session parsing. The number-change suite passed with vet.

## 2026-12-26 · Contacts and conversation timers

- Compared Android RecipientTable and DataMessageProcessor with Java contact commands. Persist partial name and nickname edits, notes, hidden state and timer versions. Added filtering, local forgetting, contact avatar sync and receive switches for avatars and sticker downloads.
- Native suite passed. Tests cover clearing a note, preserving multi-word given names, hiding and forgetting records, discarding stale timers and removing trust. Internal contact metadata is limited to locally available state.

## 2026-12-26 · Usernames and payment profiles

- Checked Android AccountApi, ProfileCipher, MobileCoinPublicAddressProfileUtil and native libsignal APIs. Added nickname and exact username reservations, links, deletion and signed MobileCoin profile updates. Username hashes and link ciphertext go to the server. Link entropy remains local.
- Native suite passed including real libsignal username candidate generation and link round trips, field length, signature and overlong address rejection. No live account changes.

## 2026-12-26 · Registration recovery

- Checked Android RegistrationApiV2 and MasterKey and Java RegistrationManagerImpl. Added --reregister and ACI-based --recovery-key with optional --totp. Existing identities and profile keys are reused. Atomic registration accepts the signed and last-resort keys in the initial request, eliminating two failure points before local credential storage.
- The mock checked the ACI authorization header, omission of phone discoverability and verification session, TOTP, registration-lock retry, preserved profile key, numberless response, and rejection of malformed recovery keys. Tests passed with vet. Neither live primary was re-registered. Support for accounts without a phone number beyond registration remains partial.

## 2026-12-26 · CLI contract comparison

- Extracted all 57 documented commands and 309 applicable command and option spellings from the v0.14.11 command reference and Java subparsers. Stored the fixture in cmd/signal-cli/testdata and added a Go regression test. Moved aliases into the shared schema. Tested all command help paths.
- Aligned group listings with the Java JSON and plain formats, including access lost to a group. Added multiple targets for message request responses. Native tests passed. The fixture checks names and option availability. Behavioral comparisons remain separate.

## 2026-12-26 · Primary sync responses

- Compared Android SyncMessageProcessor and MultiDeviceKeysUpdateJob. Respond to contact, block list, configuration, sticker and storage key requests only on the primary and only for a linked device on the same account. Persist the synced entropy pool and media key alongside the storage key.
- Native suite passed including configuration and pack pairing, key storage, and rejection of requests from other accounts and invalid devices. Built the updated CLI.

## 2026-12-26 · Global options and proxy

- The live daemon test again passed Unix and TCP RPC, HTTP send, styled SSE delivery, Java sender transcript and Java recipient checks. Native vet, race, Go 1.27.4 and emulated Linux ARM64 tests passed before the transport refactor.
- Checked Android TlsProxySocketFactory and PushServiceSocket, plus libsignal proxy ownership. Shared a per-client transport across provisioning, REST, media, storage and WebSocket reconnects. Configured the corresponding proxy on the native connection manager. Added account aliases, log scrubbing and the send-log opt-out. Go has no persistent resend log.
- Native suite passed including nested TLS over a local proxy, proxy parsing, native manager setup, log-file scrubbing and global option scope. No third-party proxy saw test account traffic.

## 2026-12-26 · Staging isolation

- Checked Android's staging build settings and libsignal environment and attestation constants. Separated the staging CLI store and selected staging chat, media, storage, SVR2, sealed sender trust roots, group parameters and native network environment.
- Native suite passed including public parameter deserialization, endpoint mapping and isolation of a live account from staging listings. No staging registration or messages.

## 2026-12-26 · Receipt handling and delivery retries

- Checked Android MessageContentProcessor, IncomingMessageObserver, ReceiptMessageProcessor and Java MessageSendLogStore. Replaced an unconditional session reset and ad hoc one-minute cutoff with a device check and libsignal ratchet-key comparison. A conditional delete protects a concurrently replaced session.
- Added the CLI send log for ordinary direct messages with a 24-hour retry window. Key changes, forgetting and delivery clear entries. View-once and expiring messages, sync transcripts and groups are excluded. The library remains opt-in. Server receipts are now events, which exposed an old test expecting them to be dropped. Updated it to verify both the receipt and subsequent text.
- Native suite passed including real libsignal retry receipts, wrong-device and stale-session handling, same-timestamp resend, and cleanup. Group sender-key resends are still missing.

## 2026-12-26 · Configuration files

- Followed v0.14.11 ConfigLoader for global defaults. Read system settings then the explicitly selected JSON file or the XDG user file. CLI flags take precedence. Checked explicit false, null, enum normalization, malformed options and data-dir alias precedence.
- Native uncached tests with vet and CLI build passed. Updated the README and normalized the trailing blank line in the sticker proto. Full change-set whitespace check passed.

## 2026-12-26 · Receive event compatibility

- Compared Android LibSignalChatConnection and SignalServiceCipher with Java JsonMessageEnvelope and JsonDataMessage. Preserved server timestamps and sealed-sender status. Expanded JSON output for syncs, edit transcripts, reactions, quotes, polls, group revisions, pins, deletions, previews, shared contacts and payment notifications.
- Uncached native vet suite and CLI build passed. Tested field names, edit nesting, read syncs and omission of profile and attachment keys.

## 2026-12-26 · Reproducible live comparison

- Added scripts/interop.py with exact two-account store matching and an explicit send flag. It starts a local daemon, checks Unix and TCP streams, sends over HTTP and receives over SSE. Then it compares the event against both Java primaries. No account identifiers or credentials are in the harness.
- Live comparison passed. Envelope field sets, message values, styled ranges, timestamp, sender identity and Java sent transcript agreed on this sample.

## 2026-12-26 · Native wrapper ownership

- The documented ffitrack tag had no implementation. Added weak-reference tracking, explicit callback transfers and end-of-suite leak reports. Added it to the native workflow.
- The first run exposed missing cleanup in the protocol, sealed sender and receiver fixtures. Added cleanup for party keys, pre-keys and certificate signing keys. The uncached suite with ffitrack and all vet checks now passes. Temporary raw C allocations remain outside this check.

## 2026-12-26 · Pending group invitations

- Checked Android GroupsV2Operations and Java GroupHelper and GroupV2Helper. Updating a pending group first promotes the local invitation with the correct ACI or PNI presentation. A subsequent edit uses the refreshed revision. Quitting revokes the encrypted invitation without accepting.
- Tested ACI precedence, PNI selection, unrelated invitations, both promotion fields and round-trip decryption of the declined invitation in the tagged native suite. No live invitation changes.

## 2026-12-26 · Verification sync

- Checked Android SignalServiceMessageSender and IdentityUtil plus Java IdentityHelper and IdentityKeyStore. CLI verification now sends a padded null message to the peer and sends the key and state only to other account devices. Shared the Android padding format with retry resets. Kept TrustIdentity local for Go callers.
- Restricted incoming changes to authenticated same-account syncs for another device and a matching stored key. Added tests for padding, key separation, state transitions, stale keys, self-verification and persistence after an offline delivery failure. The tagged suite with vet passed. No live trust decisions changed.

## 2026-12-26 · Sender-key retry handling

- Checked Android MessageContentProcessor, ResendMessageJob, MessageSendLogTables and Java SendHelper. Ordinary group sends use the resendable hint and track only successful destination devices. Stored one shared payload per distribution and timestamp. Delivery, expiry, contact deletion, group deletion and identity replacement remove access. The existing send-log opt-out applies.
- On a sender-key retry, recheck current authenticated group membership before sending an individual copy with fresh sender-key distribution data and the original timestamp and urgency. A missing log entry invalidates the requesting device's sharing marker. Direct sessions stay intact.
- Passed tagged tests with vet, including an actual libsignal sender-key retry receipt, removed member, different device, exact timestamp and delivery cleanup. Tested group deletion cleanup separately. Rechecked the membership of the two-account live test group, then sent a normal message. The Java primary and Go peer received matching content and timestamps. No live retry was induced.

## 2026-12-26 · CLI and RPC failures

- Checked Android PushServiceSocket, SignalServiceMessageSender and RateLimitChallengeApi plus Java JsonSendMessageResult and SignalJsonRpcCommandHandler. Switched common failure paths to structured HTTP and native error codes. Ordinary identifiers containing 429 no longer count as server rate limits.
- Kept partial send responses under error.data.response and exposed the challenge token and retry interval on the affected send result. The token stays out of the error string. Tested a real dispatch against a local missing-recipient endpoint, a rejected CAPTCHA and challenge, CLI exit codes and RPC error data. Uncached ffitrack suite with all vet checks passed.

## 2026-12-26 · Build maintenance and final checks

- Updated architecture notes for the Go service, Rust network APIs, callback ownership and the actual delivery path. Normalized imports. Both make proto and go generate now cover all nine schemas from the project root. Regeneration in a temporary directory matched all bindings apart from protoc version comments.
- Moved SVR2 review ahead of publication in the upgrade skill and included staging. The skill validator passed. Added the tagged ownership check to libsignal-bin candidate builds too. Both workflows passed actionlint. Three updater tests passed, and the live release checker resolved v0.110.0 with no newer stable tag. Both archive checksums and all 1,442 amd64 and 1,523 arm64 object headers passed.
- Native Linux amd64 builds and uncached suites passed on Go 1.27.4 and 1.27.5. Vet, race, tagged FFI checks and the Linux arm64 suite under QEMU passed. The final CLI build reported 0.14.11-go. The live comparison again passed Unix, TCP, HTTP, SSE, Java message and Java transcript checks.
- Verified that the account fixture is ignored and that neither repository's commit patches or pending diffs contained the supplied account identifiers. The two linked devices and the two-person group remain available for repeat tests. The temporary join test group was terminated. No release, remote write or hosted job was performed.
- See compatibility.md for remaining differences, including output and error formats, group edit conflicts, storage writes and PNI pre-key replenishment. No live destructive operations on the Java accounts. Darwin arm64 remains for the native hosted job.

## 2026-12-27 · Release automation

- Confirmed both earlier PRs merged, GitHub Actions was active, and update PR creation was enabled for libsignal-bin. Started build-only runs [52119156710](https://github.com/gwillem/libsignal-bin/actions/runs/52119156710) and [52119159883](https://github.com/gwillem/signal-go/actions/runs/52119159883) against the merged main revisions.
- Added a libsignal-bin release trigger for main changes to libsignal.lock. The write job runs after all platforms and the package checks, validates the current lock, skips existing tags and checks the exact asset list. Passed actionlint, six unit tests and a dry run of the proposal branches with remote writes simulated.
- Added signal-go tag releases and read-only previews. Versioned jobs verify the archive lock and header, build against the matching published FFI, and check the version reported by each executable. The packaging job requires three matching revisions and executable archives. The write job verifies the tag again before publishing.
- Passed six release tests, native Go tests with vet and ffitrack, actionlint, the skill validator, versioned and unversioned CLI builds, and a native archive installation using the local checksum manifest. The test release candidate reported 0.10.0-rc.1 in plain text and JSON.
- Both initial Linux builds passed. Apple Clang rejected anonymous array pointers in the Go bindings during the libsignal-bin macOS consumer test. Canceled the duplicate signal-go run while its Mac job was queued. Reproduced the error using Linux Clang and switched all six affected bindings to the exact fixed-array typedefs from the upstream header. The bytes, sizes and ownership are unchanged.
- The first Clang fix failed the GCC build, so canceled its hosted run and inspected cgo's generated signatures under both compilers. Using the upstream const-pointer typedefs for inputs and array typedefs for outputs passed both CC=clang and CC=gcc with vet and ffitrack. Documented the distinction in libsignal.md.
- [All three native builds passed](https://github.com/gwillem/signal-go/actions/runs/52120815276). Merged [signal-go #3](https://github.com/gwillem/signal-go/pull/3) after checking the PR head, then verified the merge tree matched the tested revision. Downloaded all three artifacts, verified source pins and checksums, and ran both Linux executables locally (arm64 via QEMU).
- Started a [build-only run](https://github.com/gwillem/libsignal-bin/actions/runs/52122446040) for [libsignal-bin #3](https://github.com/gwillem/libsignal-bin/pull/3) with the fixed signal-go consumer on main. The upstream v0.110.0 lock matches the signal-go submodule at `8e12b1526f34313ca1d5a59dcea355e47caecde8`.
- GitHub canceled two macOS 15 jobs before assigning a runner and reported arm64 capacity constraints. Testing the current macOS 26 arm64 image while retaining the macOS 14 deployment target and all three native checks.
- Both Mac images queued. The original build on macOS 15 eventually passed all consumer and packaging checks. The [macOS 26 source build](https://github.com/gwillem/signal-go/actions/runs/52126544386) passed too. Kept the same macOS 15 runner across both release workflows. For a job canceled before runner assignment, check the GitHub annotations and retry only the unstarted job and dependencies.
- Verified all five candidate files, matched the C header to upstream, and checked 1,500 Mach-O arm64, 1,442 ELF amd64 and 1,523 ELF arm64 archive members. Installed the artifacts with make deps-download in an isolated checkout of signal-go main and passed the full suite with an empty Go build cache, vet and ffitrack.
- Merged libsignal-bin #3 and verified its tree matched the tested PR. Checked that no v0.110.0 tag or release existed and dispatched the [bootstrap publication run](https://github.com/gwillem/libsignal-bin/actions/runs/52129069911) on `8f3855d`.
- [libsignal-bin v0.110.0](https://github.com/gwillem/libsignal-bin/releases/tag/v0.110.0) is published at the verified merge commit. All five downloaded files matched the build-only candidate. Verified each archive's architecture, the header, the tag lock and the latest-release link. Reinstalled the public release via make deps-download and passed make test with an empty build cache, vet and ffitrack.
- Started the [v0.10.0 packaging preview](https://github.com/gwillem/signal-go/actions/runs/52131385763) from signal-go main at `bf17944` using the published dependencies.
- Verified preview checksums, archive members, executable bits, file formats and CLI versions. The Linux executables returned 0.10.0 for both --version and JSON version locally. The macOS runner confirmed signal-cli 0.10.0. Pushed v0.10.0 at the exact preview commit after confirming the tag was unused. The [tag workflow](https://github.com/gwillem/signal-go/actions/runs/52131786236) started automatically.
- [signal-go v0.10.0](https://github.com/gwillem/signal-go/releases/tag/v0.10.0) is published. One macOS job needed a retry after the hosted queue timed out. All three native test suites, packaging and publication passed. Downloaded all four assets and compared them byte for byte with the tested tag artifacts. All checksums and licenses matched. The binaries embed the same clean Git revision as the preview. Go recorded the final tag in place of its preview pseudo-version, so preview and tag hashes differ.
- Ran the documented download example and Linux amd64 and arm64 plain text, JSON and JSON-RPC version checks with empty stores. The native Mac runner verified the executable version. Checked glibc and macOS deployment requirements from the final binaries and added those requirements and the separate-store migration warning to the release notes.

## 2026-12-28 · Java account import, polls and profile names

- Added ImportSignalCLI, SendPoll, TerminatePoll and ProfileName to the public API for a bot that runs as the primary device. RefreshPreKeys now uses the key IDs of imported accounts.
- Checked the poll limits in Android EnvelopeContentValidator and DataMessageProcessor: 2 to 10 options, 100 graphemes per option, 200 per question and an explicit allowMultiple. Both accept polls in direct chats.

## 2026-12-28 · Keep archived sessions

- A live test lost readable messages after a session reset. ArchiveSession, EndSessions and ArchiveMatchingSession deleted the whole session record, so late pre-key messages asked for a one-time key that was already used. They now archive the current state in the record, as signal-android does. Sending checks for a usable sender chain, because a record can now hold only archived states.
- Retry receipts were encrypted with a new session since 8378007, a workaround for registration ID 0. They are plaintext content again, as in signal-android SendRetryReceiptJob, now with the registration IDs of the sender path.
- Live check with signal-cli: deleted a session, received an undecryptable message, sent the plaintext retry receipt. signal-cli started a new session and later group messages decrypted.
