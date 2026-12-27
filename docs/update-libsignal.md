# Updating libsignal

Use the repository skill [update-libsignal-bin](../.agents/skills/update-libsignal-bin/SKILL.md)
for release discovery, source pinning, FFI migration and validation. See
[building](building.md) for native prerequisites. The sibling libsignal-bin
repository pins the upstream tag and commit in libsignal.lock and documents
the separate build and publication steps in its README.

## Routine rebuilds

The workflow checks upstream daily at 06:17 UTC. It opens a PR for a
new stable tag after building and testing three native archives against
one revision of signal-go main. Failures produce a draft PR. The workflow
requires permission to open PRs and never approves or merges them.

Review the candidate and the build logs. For a breaking change, use the
skill to port the Go bindings and rerun the update check. Once the candidate
passes, merging a change to libsignal.lock into main triggers another build
and publishes the three archives, header and SHA256SUMS. Existing tags and
superseded locks are skipped. The manual publish input is available for
bootstrap or recovery.

Update the signal-go gitlink and Makefile together for the approved release.
Verify `make deps-download` and `make test TEST_FLAGS=-count=1`. The
[CLI release workflow](building.md#cli-releases) checks that the two repos
pin the same upstream source. A CLI release needs a separate signal-go tag.

Local updater checks can run before either repository is pushed.

```sh
(cd ../libsignal-bin && python3 -m unittest -v && python3 check_update.py)
```
