# signal-go

[![Go Reference](https://pkg.go.dev/badge/github.com/gwillem/signal-go.svg)](https://pkg.go.dev/github.com/gwillem/signal-go)

A Go library and native `signal-cli` executable using the official
[libsignal](https://github.com/signalapp/libsignal) through CGO. No Java
runtime is required. The executable targets signal-cli 0.14.11. See the
[compatibility report](docs/compatibility.md) before switching an existing
script. All documented command names are available. Some output formats and service behaviors still differ.

The CLI uses a separate store. Re-link your account before switching.
To opt out of temporary storage of undelivered direct and group messages, pass
`--disable-send-log` before the command.

## Install, build and link

[GitHub releases](https://github.com/gwillem/signal-go/releases) with CLI
binaries include `signal-cli-<tag>-<platform>.tar.gz` for `linux-amd64`,
`linux-arm64` and `darwin-arm64`. Download the matching archive and
`SHA256SUMS`, verify the checksum and extract the archive. Release binaries
report their signal-go version. The compatibility target remains signal-cli
0.14.11. The v0.10.0 Linux binaries require glibc 2.39 or newer and the
C++ runtime. The Apple silicon binary requires macOS 14 or newer and is
not notarized. See [release instructions](docs/building.md#cli-releases).

To build locally, use Go 1.27.4 or 1.27.5. Install the
[build dependencies](docs/building.md). With a matching libsignal-bin
release, `make deps-download-native` can replace the source build in
`make deps`.

```sh
git submodule update --init build/libsignal
make deps
make test
make signal-cli
./signal-cli link -n "Go desktop"
./signal-cli -o json listAccounts
```

**Link again as a secondary device.** Go uses a separate SQLite store in
`$XDG_DATA_HOME/signal-go` (default `~/.local/share/signal-go`). Pass
`-d DIR` before the command to select another Go directory. Keep the
Java data directory separate. The Go databases contain private keys and
downloaded attachments are stored decrypted. Restrict access to the directory.

```sh
./signal-cli -a "$ACCOUNT" send "$RECIPIENT" -m 'Hello'
./signal-cli -a "$ACCOUNT" -o json receive -t 10
./signal-cli -a "$ACCOUNT" jsonRpc --receive-mode manual
./signal-cli daemon --socket "$XDG_RUNTIME_DIR/signal-go.sock"
```

The daemon also accepts `--tcp` and `--http` with optional host and port.
These endpoints can control your accounts without authentication. Use a
private Unix socket or restrict network access to trusted clients.

See the [work log](docs/work-log.md) and
[libsignal upgrade instructions](docs/update-libsignal.md).

## Example

```go
package main

import (
	"context"
	"fmt"
	"log"

	signal "github.com/gwillem/signal-go"
)

func main() {
	ctx := context.Background()
	client := signal.NewClient()
	defer client.Close()

	// 1. Link as secondary device (scan QR code with your phone)
	err := client.Link(ctx, func(uri string) {
		fmt.Println("Scan this with Signal on your phone:")
		fmt.Println(uri)
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Linked to", client.Number())

	// 2. Send a message (by UUID or phone number)
	err = client.Send(ctx, "+31612345678", "Hello from signal-go!")
	if err != nil {
		log.Fatal(err)
	}

	// 3. Receive messages
	for msg, err := range client.Receive(ctx) {
		if err != nil {
			log.Println("Error:", err)
			continue
		}
		fmt.Printf("%s: %s\n", msg.Sender, msg.Body)
	}
}
```

## Notes

**Run a receive loop for group messaging.** Group messages use sender keys distributed via 1:1 sessions. The library tracks which recipients have received the sender key and skips re-sending on subsequent messages. If a recipient's session becomes stale (e.g. they re-installed), the server sends a retry receipt that triggers re-distribution. Without a receive loop (`client.Receive`), these retry receipts are never processed and the recipient won't be able to decrypt group messages.

## License

[AGPL-3.0](LICENSE) (required by libsignal static linking)
