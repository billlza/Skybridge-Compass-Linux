"""Keep the admitted Linux runtime aligned across install, load, and release docs."""

import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class RuntimeAsset:
    target: str
    archive_sha256: str
    library_sha256: str


@dataclass(frozen=True)
class FileSnapshot:
    device: int
    inode: int
    mode: int
    links: int
    contents: bytes | str | None


class QPeriaptRuntimeDistributionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.installer = (ROOT / "scripts/install_qperiapt_runtime.sh").read_text()
        self.loader = (ROOT / "skybridge-core/src/crypto/qperiapt.rs").read_text()
        self.contract = (
            ROOT / "docs/mac-baseline/qperiapt-abi2-contract.md"
        ).read_text()

    def single_value(self, pattern: str, content: str) -> str:
        matches = re.findall(pattern, content, re.MULTILINE)
        self.assertEqual(len(matches), 1, f"expected one declaration for {pattern}")
        return matches[0]

    def test_release_version_and_tag_match_runtime_admission(self) -> None:
        version = self.single_value(
            r'^const EXPECTED_RUNTIME_VERSION: &str = "([0-9]+\.[0-9]+\.[0-9]+)";$',
            self.loader,
        )
        installed_version = self.single_value(
            r'^readonly release_version="([0-9]+\.[0-9]+\.[0-9]+)"$',
            self.installer,
        )
        release_tag = self.single_value(
            r'^readonly release_tag="([^"]+)"$', self.installer
        )
        self.assertEqual(installed_version, version)
        self.assertEqual(version, "0.2.0")
        self.assertEqual(release_tag, "abi2-platforms-v0.2.0")
        self.assertIn(f"Q-Periapt C ABI2 `{version}` library", self.contract)
        documented_release = self.single_value(
            r"^The verified public release is `([^`]+)`", self.contract
        )
        self.assertEqual(documented_release, release_tag)

    def test_both_architecture_pins_match_installer_loader_and_documentation(
        self,
    ) -> None:
        assets = [
            RuntimeAsset(*fields)
            for fields in re.findall(
                r'target="([^"]+)"\s+'
                r'archive_sha256="([0-9a-f]{64})"\s+'
                r'library_sha256="([0-9a-f]{64})"',
                self.installer,
            )
        ]
        self.assertEqual(len(assets), 2)
        self.assertEqual(
            {asset.target for asset in assets},
            {"aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"},
        )
        for asset in assets:
            with self.subTest(target=asset.target):
                architecture = asset.target.removesuffix("-unknown-linux-gnu")
                library_digest = self.single_value(
                    rf'target_arch = "{architecture}"\)\)\]\s*'
                    r"fn expected_library_sha256\(\)[^{]+\{\s*"
                    r'hex::decode\("([0-9a-f]{64})"\)',
                    self.loader,
                )
                self.assertEqual(library_digest, asset.library_sha256)
                self.assertIn(
                    f"| `{asset.target}` | `{asset.archive_sha256}` | "
                    f"`{asset.library_sha256}` |",
                    self.contract,
                )


class QPeriaptRuntimeInstallerTests(unittest.TestCase):
    """Run the actual installer on Linux with a local, non-native fixture archive."""

    @classmethod
    def setUpClass(cls) -> None:
        if sys.platform != "linux":
            raise RuntimeError(
                "Installer filesystem tests require an actual Linux host"
            )

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="qperiapt-install-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.environment = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "LC_ALL": "C",
            "TMPDIR": str(self.root),
        }
        architecture = platform.machine()
        targets = {
            "aarch64": "aarch64-unknown-linux-gnu",
            "arm64": "aarch64-unknown-linux-gnu",
            "x86_64": "x86_64-unknown-linux-gnu",
            "amd64": "x86_64-unknown-linux-gnu",
        }
        if architecture not in targets:
            raise RuntimeError(f"No installer fixture target for {architecture}")
        self.target = targets[architecture]
        self.library_bytes = b"Local installer fixture; this is not an ELF library.\n"
        self.distribution = self.root / f"q-periapt-c-abi2-0.2.0-{self.target}"
        (self.distribution / "lib").mkdir(parents=True)
        (self.distribution / "lib/libq_periapt_ffi.so.2").write_bytes(
            self.library_bytes
        )
        self.metadata = {
            "LICENSE": b"fixture license\n",
            "README.md": b"fixture revision metadata\n",
            "MANIFEST.json": b'{"fixture":true}\n',
            "SHA256SUMS": b"fixture metadata; not a release receipt\n",
            "LICENSES/nested/notice.txt": b"fixture dependency notice\n",
            "THIRD_PARTY/dependency/LICENSE": b"fixture third party license\n",
        }
        for relative, data in self.metadata.items():
            path = self.distribution / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.archive = self.root / "fixture.tar.gz"
        self.installer = self.root / "install.sh"
        self.prefix = self.root / "prefix"
        self.prepare_installer()
        self.environment["FIXTURE_ARCHIVE"] = str(self.archive)
        # Only the download boundary is substituted. Bash, tar, stat, install,
        # cmp, diff and copy operations below are the real Linux programs.
        self.write_command(
            "curl",
            """
            #!/usr/bin/env bash
            set -euo pipefail
            if [[ $# != 8 || "$1" != --fail || "$2" != --location ||
                  "$3" != --proto || "$4" != =https || "$5" != --tlsv1.2 ||
                  "$6" != --output || "$8" != https://github.com/billlza/q-periapt/releases/download/* ]]; then
              printf 'Unexpected fixture download arguments.\\n' >&2
              exit 2
            fi
            cp -- "$FIXTURE_ARCHIVE" "$7"
            """,
        )

    def write_command(self, name: str, content: str) -> None:
        path = self.bin / name
        path.write_text(textwrap.dedent(content).lstrip())
        path.chmod(0o755)

    def prepare_installer(
        self,
        release_tag: str = "abi2-platforms-v0.2.0",
        *,
        archive_digest: str | None = None,
        library_digest: str | None = None,
    ) -> None:
        with tarfile.open(self.archive, "w:gz") as archive:
            archive.add(self.distribution, arcname=self.distribution.name)
        source = (ROOT / "scripts/install_qperiapt_runtime.sh").read_text()
        source, count = re.subn(
            r'^readonly release_tag="[^"]+"$',
            f'readonly release_tag="{release_tag}"',
            source,
            flags=re.MULTILINE,
        )
        self.assertEqual(count, 1)
        # The private script copy admits exactly this small fixture. The
        # production tag and both production digest pairs remain untouched.
        for field, digest in (
            (
                "archive_sha256",
                archive_digest or hashlib.sha256(self.archive.read_bytes()).hexdigest(),
            ),
            (
                "library_sha256",
                library_digest or hashlib.sha256(self.library_bytes).hexdigest(),
            ),
        ):
            source, count = re.subn(
                rf'    {field}="[0-9a-f]{{64}}"',
                f'    {field}="{digest}"',
                source,
            )
            self.assertEqual(count, 2)
        self.installer.write_text(source)

    def run_installer(
        self, *, prefix: Path | None = None, archive: Path | None = None, error: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        command = ["/bin/bash", str(self.installer), "--prefix", str(prefix or self.prefix)]
        if archive is not None:
            command.extend(["--archive", str(archive)])
        completed = subprocess.run(
            command,
            env=self.environment,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if error is None:
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stderr, "")
            self.assertIn(
                "Installed verified Q-Periapt ABI2 runtime:", completed.stdout
            )
        else:
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn(error, completed.stderr)
            self.assertNotIn("Installed verified", completed.stdout)
        return completed

    def library(self, prefix: Path | None = None) -> Path:
        return (
            prefix or self.prefix
        ) / "lib/skybridge-compass/qperiapt/libq_periapt_ffi.so.2"

    def license_directory(self, revision: str = "0.2.0") -> Path:
        return self.prefix / f"share/licenses/skybridge-compass/qperiapt-{revision}"

    def snapshot(self, root: Path) -> dict[str, FileSnapshot]:
        entries = [root, *sorted(root.rglob("*"))]
        result = {}
        for entry in entries:
            info = entry.lstat()
            data = (
                os.readlink(entry)
                if stat.S_ISLNK(info.st_mode)
                else entry.read_bytes()
                if stat.S_ISREG(info.st_mode)
                else None
            )
            result[str(entry.relative_to(root))] = FileSnapshot(
                info.st_dev,
                info.st_ino,
                info.st_mode,
                info.st_nlink,
                data,
            )
        return result

    def assert_exact_metadata(self) -> None:
        root = self.license_directory()
        files = {
            str(path.relative_to(root)): path.read_bytes()
            for path in root.rglob("*")
            if path.is_file()
        }
        self.assertEqual(files, self.metadata)

    def test_fresh_prefix_installs_exact_selected_metadata(self) -> None:
        completed = self.run_installer()
        self.assertEqual(self.library().read_bytes(), self.library_bytes)
        self.assertEqual(stat.S_IMODE(self.library().stat().st_mode), 0o444)
        self.assert_exact_metadata()
        self.assertIn("Release: abi2-platforms-v0.2.0", completed.stdout)
        self.assertIn(f"Metadata: {self.license_directory()}", completed.stdout)

    def test_offline_install_requires_the_same_authenticated_archive(self) -> None:
        self.write_command("curl", "#!/bin/sh\nexit 97\n")
        self.run_installer(archive=self.archive)
        self.assert_exact_metadata()
        self.assertEqual(self.library().read_bytes(), self.library_bytes)

        altered = self.root / "altered.tar.gz"
        altered.write_bytes(self.archive.read_bytes() + b"altered")
        rejected = self.root / "rejected"
        self.run_installer(prefix=rejected, archive=altered, error="archive digest mismatch")
        self.assertFalse(rejected.exists())

        alias = self.root / "alias.tar.gz"
        alias.symlink_to(self.archive)
        self.run_installer(prefix=rejected, archive=alias, error="non-symlink file")
        self.assertFalse(rejected.exists())

    def test_reinstall_preserves_an_existing_private_runtime_directory(self) -> None:
        self.run_installer()
        self.library().parent.chmod(0o700)
        before = self.snapshot(self.prefix)
        self.run_installer()
        self.assertEqual(self.snapshot(self.prefix), before)

    def test_writable_runtime_directory_is_rejected_without_mutation(self) -> None:
        self.run_installer()
        self.library().parent.chmod(0o777)
        before = self.snapshot(self.prefix)
        self.run_installer(error="unsafe owner or write permissions")
        self.assertEqual(self.snapshot(self.prefix), before)

    def test_same_library_new_revision_and_repeat_preserve_existing_files(self) -> None:
        self.prepare_installer("abi2-platforms-v0.2.0-fixture-preview")
        self.run_installer()
        old_metadata = self.snapshot(self.license_directory("0.2.0-fixture-preview"))
        old_library = self.snapshot(self.library())
        (self.distribution / "README.md").write_bytes(b"new fixture revision\n")
        self.metadata["README.md"] = b"new fixture revision\n"
        self.prepare_installer()
        self.run_installer()
        self.assert_exact_metadata()
        new_metadata = self.snapshot(self.license_directory())
        self.run_installer()
        self.assertEqual(self.snapshot(self.library()), old_library)
        self.assertEqual(self.snapshot(self.license_directory("0.2.0-fixture-preview")), old_metadata)
        self.assertEqual(self.snapshot(self.license_directory()), new_metadata)

    def test_existing_metadata_corruption_is_rejected_without_repair(self) -> None:
        self.run_installer()
        original = self.root / "original-metadata"
        shutil.copytree(self.license_directory(), original)
        variants = (
            "readme",
            "manifest",
            "nested-content",
            "missing-top",
            "missing",
            "extra",
            "extra-directory",
            "partial",
            "file-link",
            "nested-link",
            "directory-link",
            "revision-link",
            "dangling-link",
            "revision-file",
            "extra-root",
        )
        for variant in variants:
            with self.subTest(variant=variant):
                root = self.license_directory()
                if root.is_symlink() or root.is_file():
                    root.unlink()
                else:
                    shutil.rmtree(root)
                shutil.copytree(original, root)
                if variant in {"readme", "manifest"}:
                    name = "README.md" if variant == "readme" else "MANIFEST.json"
                    (root / name).chmod(0o644)
                    (root / name).write_bytes(b"changed metadata\n")
                elif variant == "nested-content":
                    (root / "LICENSES/nested/notice.txt").write_bytes(
                        b"changed notice\n"
                    )
                elif variant == "missing-top":
                    (root / "LICENSE").unlink()
                elif variant == "missing":
                    (root / "LICENSES/nested/notice.txt").unlink()
                elif variant == "extra":
                    (root / "THIRD_PARTY/extra.txt").write_bytes(b"extra\n")
                elif variant == "extra-directory":
                    (root / "LICENSES/empty-extra").mkdir()
                elif variant == "partial":
                    shutil.rmtree(root / "THIRD_PARTY")
                elif variant in {"file-link", "nested-link"}:
                    name = (
                        "README.md"
                        if variant == "file-link"
                        else "LICENSES/nested/notice.txt"
                    )
                    (root / name).unlink()
                    (root / name).symlink_to(original / name)
                elif variant == "directory-link":
                    shutil.rmtree(root / "LICENSES")
                    (root / "LICENSES").symlink_to(original / "LICENSES")
                elif variant in {"revision-link", "dangling-link", "revision-file"}:
                    shutil.rmtree(root)
                    if variant == "revision-file":
                        root.write_bytes(b"not a directory\n")
                    else:
                        root.symlink_to(
                            original
                            if variant == "revision-link"
                            else self.root / "absent"
                        )
                else:
                    (root / ".unexpected").write_bytes(b"extra\n")
                before = self.snapshot(self.prefix)
                self.run_installer(error="Q-Periapt metadata")
                self.assertEqual(self.snapshot(self.prefix), before)

    def test_partial_copy_failure_is_retained_and_cannot_succeed_on_repeat(
        self,
    ) -> None:
        self.write_command(
            "cp",
            """
            #!/usr/bin/env bash
            set -euo pipefail
            if [[ "$1" == -R ]]; then
              /bin/cp -R -- "$2" "$4"
              printf 'Injected copy failure after LICENSES.\\n' >&2
              exit 73
            fi
            exec /bin/cp "$@"
            """,
        )
        self.run_installer(error="partial installation retained")
        self.assertTrue((self.license_directory() / "LICENSES").is_dir())
        self.assertFalse((self.license_directory() / "THIRD_PARTY").exists())
        before = self.snapshot(self.prefix)
        (self.bin / "cp").unlink()
        self.run_installer(error="metadata is incomplete")
        self.assertEqual(self.snapshot(self.prefix), before)

    def test_different_library_is_preserved_and_new_prefix_can_install(self) -> None:
        self.run_installer()
        self.library().chmod(0o644)
        self.library().write_bytes(b"a different pre-existing runtime\n")
        self.library().chmod(0o444)
        before = self.snapshot(self.prefix)
        self.run_installer(error="Refusing to overwrite a different")
        self.assertEqual(self.snapshot(self.prefix), before)
        new_prefix = self.root / "new-prefix"
        self.run_installer(prefix=new_prefix)
        self.assertEqual(self.library(new_prefix).read_bytes(), self.library_bytes)
        self.assertEqual(self.snapshot(self.prefix), before)

    def test_bad_digests_and_incomplete_archive_fail_before_install(self) -> None:
        self.prepare_installer(archive_digest="0" * 64)
        self.run_installer(error="archive digest mismatch")
        self.assertFalse(self.prefix.exists())
        self.prepare_installer(library_digest="0" * 64)
        self.run_installer(error="library digest mismatch")
        self.assertFalse(self.prefix.exists())
        (self.distribution / "MANIFEST.json").unlink()
        self.prepare_installer()
        self.run_installer(error="missing regular metadata file MANIFEST.json")
        self.assertFalse(self.prefix.exists())

    def test_unsafe_runtime_and_unsupported_architecture_are_rejected(self) -> None:
        for variant in ("symlink", "hard-link", "writable"):
            with self.subTest(variant=variant):
                prefix = self.root / f"unsafe-{variant}"
                library = self.library(prefix)
                library.parent.mkdir(parents=True)
                library.parent.chmod(0o700)
                outside = self.root / f"outside-{variant}"
                outside.write_bytes(self.library_bytes)
                outside.chmod(0o444)
                if variant == "symlink":
                    library.symlink_to(outside)
                    error = "Refusing to replace a non-regular"
                elif variant == "hard-link":
                    os.link(outside, library)
                    error = "must have exactly one hard link"
                else:
                    library.write_bytes(self.library_bytes)
                    library.chmod(0o666)
                    error = "must not be group- or world-writable"
                before = self.snapshot(prefix)
                self.run_installer(prefix=prefix, error=error)
                self.assertEqual(self.snapshot(prefix), before)
        self.write_command(
            "uname",
            """
            #!/usr/bin/env bash
            set -euo pipefail
            if [[ "$1" == -s ]]; then printf 'Linux\\n';
            elif [[ "$1" == -m ]]; then printf 'unsupported-fixture-architecture\\n';
            else exit 2; fi
            """,
        )
        self.run_installer(error="has no admitted Linux binary for architecture")
        self.assertFalse(self.prefix.exists())


if __name__ == "__main__":
    unittest.main()
