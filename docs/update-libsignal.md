# Updating libsignal

Use the repository skill [update-libsignal-bin](../.agents/skills/update-libsignal-bin/SKILL.md)
for release discovery, source pinning, FFI migration and validation. See
[building](building.md) for native prerequisites. The sibling libsignal-bin
repository pins the upstream tag and commit in libsignal.lock and documents
the separate build and publication steps in its README.

The v0.110.0 upgrade is local. Build from source until the corresponding
GitHub release is published. The former workflow input libsignal_version
has been replaced by the lock file and a boolean publish input.
