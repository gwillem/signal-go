"""Validate signal-go tags and collect the three tested CLI tarballs."""

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

PLATFORMS = ("darwin-arm64", "linux-amd64", "linux-arm64")
NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIER = rf"(?:{NUMBER}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"


def version(tag):
    if not re.fullmatch(rf"v{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{IDENTIFIER}(?:\.{IDENTIFIER})*)?", tag):
        raise ValueError(f"Expected a version tag like v0.10.0 or v0.10.0-rc.1, got {tag!r}")
    return tag[1:]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage(tag, revision, libsignal, artifacts, output):
    """Check provenance and package the archives without executing downloaded code."""
    version(tag)
    output.mkdir()
    checksums = []
    for platform in PLATFORMS:
        name = f"signal-cli-{platform}"
        source = artifacts / name
        for repo, expected in (("signal-go", revision), ("libsignal", libsignal)):
            if (source / f"{repo}.commit").read_text().strip() != expected:
                raise ValueError(f"Unexpected {repo} revision for {platform}")
        tarball = source / f"{name}.tar.gz"
        checksum = digest(tarball)
        if f"{checksum}  {tarball.name}" not in (source / "SHA256SUMS").read_text().splitlines():
            raise ValueError(f"Invalid digest for {platform}")
        with tarfile.open(tarball, "r:gz") as archive:
            if sorted(archive.getnames()) != ["LICENSE", "signal-cli"]:
                raise ValueError(f"Unexpected package contents for {platform}")
            if any(not entry.isfile() or not entry.size for entry in archive):
                raise ValueError(f"Invalid archive member for {platform}")
            if not archive.getmember("signal-cli").mode & 0o111:
                raise ValueError(f"Missing executable bit for {platform}")
        asset = f"signal-cli-{tag}-{platform}.tar.gz"
        shutil.copyfile(tarball, output / asset)
        checksums.append(f"{checksum}  {asset}\n")
    (output / "SHA256SUMS").write_text("".join(checksums))


def publish(tag, revision, output):
    version(tag)
    ref = f"refs/tags/{tag}"
    remote = subprocess.check_output(
        ["git", "ls-remote", "--tags", "origin", ref, ref + "^{}"], text=True
    )
    refs = {name: sha for sha, name in (line.split() for line in remote.splitlines())}
    if refs.get(ref + "^{}", refs.get(ref)) != revision:
        raise ValueError("The tag is missing or moved during the build")
    args = ["gh", "release", "create", tag, "--verify-tag", "--title", f"signal-cli {tag}",
            "--generate-notes"]
    if "-" in tag:
        args += ["--prerelease", "--latest=false"]
    subprocess.run([*args, str(output / "SHA256SUMS"),
                    *(str(output / f"signal-cli-{tag}-{p}.tar.gz") for p in PLATFORMS)],
                   check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["version", "stage", "publish"])
    parser.add_argument("tag")
    args = parser.parse_args()
    if args.command == "version":
        print(version(args.tag))
        return
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if args.command == "stage":
        libsignal = subprocess.check_output(["git", "rev-parse", "HEAD:build/libsignal"], text=True).strip()
        stage(args.tag, revision, libsignal, Path("artifacts"), Path("release"))
    else:
        publish(args.tag, revision, Path("release"))


if __name__ == "__main__":
    main()
