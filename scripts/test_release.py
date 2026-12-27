import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from release import PLATFORMS, digest, publish, stage, version

TAG = "v0.10.0"
HEAD = "a" * 40
LIB = "b" * 40


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "release"
        for platform in PLATFORMS:
            self.archive(platform)

    def archive(self, platform, mode=0o755):
        name = f"signal-cli-{platform}"
        source = self.root / name
        source.mkdir(exist_ok=True)
        (source / "signal-go.commit").write_text(HEAD + "\n")
        (source / "libsignal.commit").write_text(LIB + "\n")
        tarball = source / f"{name}.tar.gz"
        with tarfile.open(tarball, "w:gz") as archive:
            for filename in ("signal-cli", "LICENSE"):
                entry = tarfile.TarInfo(filename)
                entry.mode = mode
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))
        (source / "SHA256SUMS").write_text(f"{digest(tarball)}  {tarball.name}\n")

    def test_versions(self):
        for tag in (TAG, "v1.0.0-beta.3", "v2.0.0-rc1"):
            self.assertEqual(version(tag), tag[1:])
        for tag in ("v1", "v01.1.1", "v1.2.3-00", "v1.2.3-", "v1.2.3/branch",
                    "v1.2.3\nversion=other", "v1.2.3 -X x=y", "v1.2.3-.."):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                version(tag)

    def test_stage_only_three_archives_and_checksums(self):
        stage(TAG, HEAD, LIB, self.root, self.output)
        expected = [f"signal-cli-{TAG}-{p}.tar.gz" for p in PLATFORMS]
        self.assertCountEqual([p.name for p in self.output.iterdir()], expected + ["SHA256SUMS"])
        self.assertEqual((self.output / "SHA256SUMS").read_text().splitlines(),
                         [f"{digest(self.output / name)}  {name}" for name in expected])

    def test_require_matching_revisions(self):
        for head, lib in (("x", LIB), (HEAD, "y")):
            with self.assertRaisesRegex(ValueError, "revision"):
                stage(TAG, head, lib, self.root, self.root / head)

    def test_corrupt_or_missing_archive(self):
        tarball = next(self.root.glob("*/*.tar.gz"))
        tarball.write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "digest"):
            stage(TAG, HEAD, LIB, self.root, self.output)
        tarball.unlink()
        with self.assertRaises(FileNotFoundError):
            stage(TAG, HEAD, LIB, self.root, self.root / "other")

    def test_require_executable(self):
        self.archive("darwin-arm64", mode=0o644)
        with self.assertRaisesRegex(ValueError, "executable bit"):
            stage(TAG, HEAD, LIB, self.root, self.output)

    @patch("release.subprocess.run")
    @patch("release.subprocess.check_output")
    def test_verify_tag_before_publication(self, lookup, run):
        lookup.return_value = f"{LIB}\trefs/tags/{TAG}\n"
        with self.assertRaises(ValueError):
            publish(TAG, HEAD, self.output)
        run.assert_not_called()
        lookup.return_value += f"{HEAD}\trefs/tags/{TAG}^{{}}\n"
        publish(TAG, HEAD, self.output)
        args = run.call_args.args[0]
        self.assertIn("--verify-tag", args)
        self.assertNotIn("--prerelease", args)
        self.assertEqual(sum(name.endswith(".tar.gz") for name in args), 3)
        rc = TAG + "-rc.1"
        lookup.return_value = f"{HEAD}\trefs/tags/{rc}\n"
        publish(rc, HEAD, self.output)
        args = run.call_args.args[0]
        self.assertIn("--prerelease", args)
        self.assertIn("--latest=false", args)
