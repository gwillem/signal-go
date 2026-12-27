---
name: update-libsignal-bin
description: Upgrade gwillem/libsignal-bin and signal-go together for a signalapp/libsignal release, port the Go FFI bindings, test archives and prepare or verify a GitHub release.
---

Work from the signal-go root with a sibling checkout of gwillem/libsignal-bin.
Check git status in both repos and the submodule. Preserve unrelated work.
Clone a missing sibling from https://github.com/gwillem/libsignal-bin.git.
Keep changes local unless the user authorizes publication.

## Review an automated proposal

If starting from a libsignal-bin update PR, inspect its exact tag, upstream
commit, tested signal-go SHA and linked workflow run. Look at the first
failure on each affected platform. Distinguish toolchain failures from ABI
changes. Reproduce the failing target locally or on the hosted workflow.
When porting bindings, use the PR's revision even if another tag appeared.
A scheduled check only proposes the bin lock. Update the signal-go pin and
Makefile in a separate commit. After a port lands, rerun the manual update
check to test that new signal-go main revision. Never mark a draft ready,
merge or publish without authorization.

## Resolve one source revision

Use an explicitly requested tag or the latest stable GitHub release. Compare
the resolved tag and commit to the upstream release page and release notes.
Check that the tag is a release version before using it as a ref.

```bash
tag=$(curl -fsSL https://api.github.com/repos/signalapp/libsignal/releases/latest | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
git submodule update --init build/libsignal
git -C build/libsignal fetch origin "refs/tags/$tag:refs/tags/$tag"
git -C build/libsignal checkout --detach "$tag"
commit=$(git -C build/libsignal rev-parse HEAD)
printf '%s %s\n' "$tag" "$commit" > ../libsignal-bin/libsignal.lock
```

Update LIBSIGNAL_VERSION in Makefile to that exact tag. Check the upstream
rust-toolchain, Cargo.lock, rust/bridge/ffi/Cargo.toml, and the header in
swift/Sources/SignalFfi. Compare the old and new header using the old submodule
commit. Check callback field changes, ownership transfers and async promise
types as well as missing symbols. Follow AGENTS.md and Signal-Android when
session or protocol behavior changes.

Check production and staging SVR2 current and fallback measurements in
`rust/net/src/env.rs` and `rust/attest/src/constants.rs`. Compare them with
`internal/signalservice/pin.go` and `internal/signalservice/environment.go`. Review new deployments even when an old
measurement is still present in the Rust source. Run the offline PIN and
attestation tests without changing a live registration lock.

## Validate

Follow docs/building.md for prerequisites. Run `make deps` and
`make test TEST_FLAGS=-count=1`. Also run
`make test TEST_FLAGS='-tags ffitrack -count=1 -vet=all'` to check ownership. Rebuild after ABI changes. If an archive
changed without header changes, clear the Go build cache before testing.
Check the workflow with actionlint in libsignal-bin. Keep workflow target
triples, macOS minimum, toolchain and header path aligned with the Makefile.
Run the sibling verify-archive.sh with each built platform name and archive
path, for example `../libsignal-bin/verify-archive.sh linux-arm64 internal/libsignal/lib/linux-arm64/libsignal_ffi.a`.
Check every member because CMake can silently select the host assembler.
Run the Linux ARM64 suite as described in docs/building.md and use the GitHub-hosted macos-15 job in .github/workflows/native.yml
for Darwin validation. Update docs/work-log.md. Commit the lock and workflow changes in the sibling,
then stage the submodule gitlink, version, bindings, tests and docs here.
Report tests and platforms actually verified.

## Release checks

A lock change on libsignal-bin main starts a release build automatically.
Treat merging that PR or pushing a changed lock to main as publication.
Confirm authorization first. Do not mark drafts ready, merge, or push tags
without authorization.

Follow the sibling README. Inspect the proposal builds or run a build-only
dispatch first. Match run ID, source branch, head SHA and dispatch time
before downloading the release artifact. Verify SHA256SUMS, compare the
header to the pinned source and test the target archive in signal-go.
Identify the failing step before retrying. Stop publication on any mismatch,
failed test, existing tag or missing permission. Never overwrite an existing
release.

Monitor the push workflow for the approved merge commit. For an authorized
bootstrap or recovery with no tag, use the manual publish dispatch on
the tested main revision. Verify the release tag and all five assets.
Run `make deps-download` and repeat `make test TEST_FLAGS=-count=1`
against the published artifacts. Record the release URL and tested platforms.
Use the separate signal-go preview workflow to exercise CLI packaging
without creating a CLI tag.
