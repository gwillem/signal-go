# Updating libsignal

Use the repository skill [update-libsignal-bin](../.agents/skills/update-libsignal-bin/SKILL.md)
for release discovery, source pinning, FFI migration and validation. See
[building](building.md) for native prerequisites. The sibling libsignal-bin
repository pins the upstream tag and commit in libsignal.lock and documents
the separate build and publication steps in its README.

The v0.110.0 upgrade is local. Build from source until the corresponding
GitHub release is published. The former workflow input libsignal_version
has been replaced by the lock file and a boolean publish input.

## Routine rebuilds

The local sibling workflow checks upstream daily at 06:17 UTC after
installation on main. See its README for the GitHub Actions PR setting.
A newer stable version builds automatically on all three platforms. The
workflow tests one pinned revision of signal-go main against the candidate
header and archive. It proposes the libsignal-bin lock change and links the
logs. A failure produces a draft. No LLM is needed on the passing path.

Review the new revision and update the signal-go gitlink and Makefile
together. For a failed build, the repository skill explains how to inspect
the ABI change and verify a port. Use the manual update check after the fix
lands. Publication requires a separate authorized dispatch after review.
The local checker and unit tests can run before either repository is pushed.

```sh
(cd ../libsignal-bin && python3 -m unittest -v && python3 check_update.py)
```
