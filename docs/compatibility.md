# signal-cli compatibility

The comparison target is the [v0.14.11 command reference](https://github.com/AsamK/signal-cli/blob/v0.14.11/man/signal-cli.1.adoc)
and [JSON-RPC reference](https://github.com/AsamK/signal-cli/blob/v0.14.11/man/signal-cli-jsonrpc.5.adoc).
The Go program runs independently. It cannot open Java accounts. Re-link each
device using a new Go data directory. Library users can take over a Java
account with `ImportSignalCLI`, see [architecture](architecture.md). The old sgnl tool remains available.

## Command inventory

All 57 documented commands have Go handlers. TestCommandSurface checks 309 command and flag combinations from the Java subparsers, including aliases.
Coverage of a name does not imply matching every flag, output value, error
code or server response. Run `./signal-cli COMMAND --help` for option names.

| Commands | Coverage and limits |
| --- | --- |
| version, listAccounts, link | Plain and JSON account listings. Link prints a device URI. Version includes a Go suffix. |
| register, verify | Separate sessions, SMS or voice and CAPTCHA. Supports re-registration, ACI recovery with a recovery key and optional TOTP, and verification with an SVR2 registration-lock PIN. Close active account clients before re-registering. Untested against live registration. |
| unregister, deleteLocalAccountData | Registration guard and explicit override. Server deletion and unregistration have no live destructive tests. |
| listDevices, updateDevice, removeDevice, addDevice | Primary-side v1 device links.  Linked device names, IDs, last seen, rename and primary-only removal. Creation time may be zero for encrypted values. |
| updateAccount, updateConfiguration | Device name and selected privacy and messaging preferences. Username reservation, confirmation, share links and deletion. Remote username changes untested. |
| listIdentities, trust | Version 2 safety numbers, serialized public keys, QR comparison and verification sync for matching ACI keys. The CLI sends a padded null message to the peer. Local trust takes effect even if sync fails. |
| getUserStatus, submitRateLimitChallenge | Phone discovery, username and username link lookup, CAPTCHA submission. |
| listContacts, updateContact, removeContact, block, unblock | Names, nicknames, notes, hiding, local removal, forgetting, synchronized blocking and versioned timers. Profile details and internal flags are partial. |
| sendContacts, sendSyncRequest | Binary contact records with inline avatars and timers. Requests contacts, block lists, settings and keys. Primary devices respond to linked-device requests, including installed stickers. Group discovery uses storage. |
| updateProfile, getAvatar | Names, about text, emoji, avatar upload and removal. Retrieve profile, contact and group avatars. Signed MobileCoin profile addresses tested offline. |
| listGroups | Refreshes membership, admins, description and expiry for listed groups. A forbidden group retains its local name with isMember false. Includes pending and banned members, permissions, labels and active invite links. |
| send | Direct, group, note to self, attachments, view once, editing, quoting, mentions, formatting link previews, private reply quotes, sticker and story contexts, voice notes, dimensions and BlurHash. End-session archives local sessions. Image detection covers PNG, JPEG and GIF. |
| sendTyping, sendReceipt, sendReaction, remoteDelete | Structured messages. |
| sendPollCreate, sendPollVote, sendPollTerminate, sendPinMessage, sendUnpinMessage, sendAdminDelete | Structured data messages. Server permission checks and every recipient combination have not been tested live. |
| sendMessageRequestResponse, sendPaymentNotification | Sync responses and payment receipt payloads. |
| receive, getAttachment | Envelope timestamps, sender metadata, edits, previews, shared contacts, pins, read syncs, block syncs, and local attachment cache. The complete event and plain-text formats differ from Java. |
| jsonRpc, daemon | Named parameters, batches, notifications, startLink and finishLink, receive subscriptions, Unix, TCP, HTTP and SSE. Error mapping and event fields are partial. |
| startChangeNumber, finishChangeNumber | Primary verification, PNI key transition, linked-device payloads, and recovery after a lost response. Offline tests only. One-time PNI key replenishment remains incomplete. |
| setPin, removePin | Primary-only SVR2 backup, expose and delete with libsignal attestation and registration lock. Tested offline only. |
| joinGroup, updateGroup, quitGroup, terminateGroup | Group creation and editing, membership, permissions, link joins, leaving and termination. ACI and PNI invitation acceptance and decline tested offline. Conflict handling and storage-service writes incomplete. |
| listStickerPacks, addStickerPack, getSticker | Authenticated manifest and sticker downloads, install and remove sync, and send --sticker. Pack links contain the decryption key. |
| sendStory | Group files and personal stories. Personal recipients require matching local and synced address book records and exclude hidden and blocked contacts. Only group delivery tested live. |
| uploadStickerPack | Read manifest.json or ZIP. RPC expects a ZIP data URI. Upload forms tested live, encrypted multipart data tested locally. |

## Automation

Global options go before the command. Use `-o json` for JSON output.
For multi-account JSON-RPC include `account` in the named parameters of
account-specific methods. Streams use one JSON document per line. Use
`subscribeReceive` and `unsubscribeReceive` on a manual stream. For example,

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"listAccounts"}' |
  ./signal-cli jsonRpc --receive-mode manual
```

On a partially failed send, inspect `error.data.response.results` before
retrying. Some recipients may have received the message. Rate-limit results
can contain a private challenge token and a retry interval in seconds.

HTTP serves GET /api/v1/check, POST /api/v1/rpc and GET /api/v1/events.
SSE replay is limited to the last 1,000 in-memory events. Use data URIs
for uploads through RPC. Local paths are accepted only from the CLI.
Protect socket access. Running a daemon and a separate CLI receiver on the
same account can interrupt delivery.

Global defaults come from /etc/signal-cli/config.json and then the path in
SIGNAL_CLI_CONFIG, or the user's signal-cli/config.json under XDG_CONFIG_HOME
or ~/.config when the variable is unset. CLI arguments override file values.
If a Java configuration already specifies dataDir, pass -d explicitly to
select your separate Go directory.

The account selector also accepts -u and --username before a command.
--tls-proxy accepts a host, host:port or Signal proxy link. The outer TLS
connection verifies the proxy using system trust, and the inner connection
checks the Signal service certificate. --scrub-log masks common identifiers
and sensitive fields. Inspect logs before sharing them.

The CLI stores serialized direct and group message content in the private SQLite
account file for delivery retries. The retry window is one day. Delivery
receipts remove the corresponding device entry. Expired entries are pruned on
open and insert. Group retries require a matching recipient, device, timestamp and sender-key distribution.
The client refreshes group membership before resending. The last delivery receipt
removes the shared payload. View-once and disappearing messages, stories and
sync transcripts are excluded. Use --disable-send-log to skip new entries
and resends. Go library users must opt in with WithSendLog(true).

The CLI defaults to live. --service-environment staging uses a separate
staging subdirectory under the Go data directory. Staging routes, public
parameters and account isolation are tested offline. Full JSON schema compatibility and exact exception mapping remain open.

## Validation

The [work log](work-log.md) records offline tests and live checks with
two Java primaries and two linked Go devices. These checks cover direct
messaging, bidirectional file transfer, formatting, transcripts, device
names, key sync, group delivery and RPC transports. They do not establish full parity.

### Repeat the live comparison

Use only a dedicated two-account store with both devices already linked,
the matching Java primaries available through signal-cli-java, and no
other receivers running. Set SIGNAL_TEST_FROM and SIGNAL_TEST_TO to the
two E.164 numbers. The harness requires Python 3, sends one styled message
and consumes pending test-account traffic on both implementations. It
runs independently from the offline Go suite and GitHub workflows.

```sh
make signal-cli
python3 scripts/interop.py --store "$TEST_STORE" --send
```

The check compares the direct-message payload, envelope field names, sender,
timestamps and formatting, and checks the Java sender's sync transcript.
