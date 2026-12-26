# Can signal-cli run without CGO?

Keep the Rust library for the full client. On 2026-12-26 I evaluated
[GoCodeAlone/libsignal-go at 8f1583e](https://github.com/GoCodeAlone/libsignal-go/tree/8f1583ec935c1f3f0642bd2aca4f53b32cdb1e6f)
with Go 1.27.5. Its packages compiled with CGO disabled on all three
target configurations. This was a compile check. It says nothing about
interoperability with existing sessions or the live service.

## Coverage

| What signal-go uses | Port coverage and remaining work |
| --- | --- |
| Direct sessions, SPQR, sender keys, sealed sender, safety numbers | Go equivalents exist. Adapt store callbacks and verify both directions, including sessions established before an upgrade. |
| Provisioning, usernames, account keys | Some primitives overlap. Check serialized keys, links, device names and existing account records against fixtures. |
| Groups V2, profile commitments, auth presentations, group send endorsements | The port explicitly excludes zkgroup. Its groups package handles sender keys. Even discovering a group ID from a master key uses zkgroup here. |
| CDSI phone discovery, authenticated chat operations | No matching network layer. See internal/libsignal/cdsi.go, net.go and chat.go. These paths would still link Rust. |

The [port's compatibility notes](https://github.com/GoCodeAlone/libsignal-go/blob/8f1583ec935c1f3f0642bd2aca4f53b32cdb1e6f/README.md#compatibility-staging)
distinguish the v0.96.4 interop baseline from the v0.104.0 Rust harness.
Neither establishes full compatibility with this repo's v0.110.0 pin.
Switching only the sessions would add another implementation to maintain
and leave the native build requirement in place. Revisit when the missing
APIs have maintained implementations and the current version has interop
coverage. Keep the existing backend until stored sessions, group messaging,
device linking, discovery and the two-account live tests all pass.

## Reproduce

From signal-go, inspect the native dependency list and try compiling
dependency exports without CGO. The list showed runtime/cgo, net and
internal/libsignal. The last package fails without its CGO files, starting
with PrivateKey, Address and SessionRecord. SQLite uses a Go driver.

```sh
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./cmd/signal-cli
CGO_ENABLED=0 go list -deps -export ./cmd/signal-cli >/dev/null
```

From an independent checkout of the candidate revision, compile the
packages for each target without changing signal-go's dependencies.

```sh
for target in linux/amd64 linux/arm64 darwin/arm64; do
  CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} \
    go list -deps -export -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./... || exit 1
done
```
