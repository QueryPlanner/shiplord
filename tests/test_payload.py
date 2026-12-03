from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shiplord.payload import MAX_PAYLOAD_BYTES, PayloadError, discard_upload, receive_payload


def elf(machine=0x3E, body=b"x" * 5000) -> bytes:
    return b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8 + struct.pack("<HH", 3, machine) + body


class PayloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.staging = Path(self.temp.name) / "staging"

    def receive(self, data: bytes, size=None, digest=None, extra=b"", architecture="linux-amd64"):
        return receive_payload(io.BytesIO(data + extra), len(data) if size is None else size,
                               hashlib.sha256(data).hexdigest() if digest is None else digest, self.staging, architecture)

    def test_a_valid_upload_is_published_privately_under_its_checksum(self):
        data = elf()
        path = self.receive(data)
        self.assertEqual(path, self.staging / (hashlib.sha256(data).hexdigest() + ".bin"))
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual((stat.S_IMODE(path.stat().st_mode), stat.S_IMODE(self.staging.stat().st_mode)), (0o600, 0o700))
        self.assertEqual(os.listdir(self.staging), [path.name])

    def test_large_uploads_stream_in_chunks(self):
        data = elf(body=os.urandom(3 * (1 << 20) + 17))
        self.assertEqual(self.receive(data).read_bytes(), data)

    def test_every_violation_is_rejected_and_leaves_nothing_behind(self):
        data = elf()
        cases = {
            "truncated": dict(data=data, size=len(data) + 10, expected="ended before"),
            "too long": dict(data=data, extra=b"more", expected="longer than"),
            "checksum mismatch": dict(data=data, digest="0" * 64, expected="checksum"),
            "not an ELF": dict(data=b"#!/bin/sh\n" + b"x" * 200, expected="not a Linux ELF"),
            "arm64 binary": dict(data=elf(machine=0xB7), expected="another CPU architecture"),
            "zero size": dict(data=data, size=0, expected="size is invalid"),
            "oversize": dict(data=data, size=MAX_PAYLOAD_BYTES + 1, expected="size is invalid"),
            "bool size": dict(data=data, size=True, expected="size is invalid"),
            "bad digest text": dict(data=data, digest="XYZ", expected="checksum is invalid"),
        }
        for label, case in cases.items():
            expected = case.pop("expected")
            with self.subTest(label), self.assertRaisesRegex(PayloadError, expected):
                self.receive(**case)
            self.assertEqual([n for n in os.listdir(self.staging) if n.endswith(".bin")] if self.staging.exists() else [], [])
            self.assertEqual([n for n in os.listdir(self.staging) if n.startswith(".upload")] if self.staging.exists() else [], [])

    def test_a_full_disk_is_refused_before_anything_is_written(self):
        with patch("shiplord.payload.shutil.disk_usage", return_value=type("U", (), {"free": 10})()):
            with self.assertRaisesRegex(PayloadError, "free disk space"):
                self.receive(elf())
        self.assertEqual(os.listdir(self.staging), [])

    def test_a_symlinked_staging_directory_is_not_followed(self):
        target = Path(self.temp.name) / "elsewhere"
        target.mkdir()
        self.staging.symlink_to(target)
        with self.assertRaises(PayloadError):
            self.receive(elf())
        self.assertEqual(os.listdir(target), [])

    def test_uploading_the_same_binary_twice_is_idempotent(self):
        data = elf()
        self.assertEqual(self.receive(data), self.receive(data))
        self.assertEqual(len(os.listdir(self.staging)), 1)

    def test_uploads_nothing_consumed_are_purged_on_the_next_upload_but_recent_ones_are_kept(self):
        import time
        from shiplord.payload import STALE_UPLOAD_SECONDS
        self.staging.mkdir(mode=0o700)
        old, recent, partial = (self.staging / ("a" * 64 + ".bin"), self.staging / ("b" * 64 + ".bin"),
                                self.staging / ".upload-deadbeef")
        for path in (old, recent, partial):
            path.write_bytes(b"x")
        aged = time.time() - STALE_UPLOAD_SECONDS - 60
        for path in (old, partial):
            os.utime(path, (aged, aged))
        (self.staging / "keep.txt").write_text("not an upload")
        os.utime(self.staging / "keep.txt", (aged, aged))
        self.receive(elf())
        names = sorted(os.listdir(self.staging))
        self.assertNotIn(old.name, names)
        self.assertNotIn(partial.name, names)
        self.assertIn(recent.name, names)
        self.assertIn("keep.txt", names)  # only uploads are ever purged

    def test_discard_consumes_exactly_the_declared_bytes(self):
        stream = io.BytesIO(b"x" * 100 + b"after")
        discard_upload(stream, 100)
        self.assertEqual(stream.read(), b"after")
        discard_upload(io.BytesIO(b"short"), 100)  # a short stream does not raise


def make_docker_archive(path: Path, *, configs: list[bytes] | None = None, compress: bool = False,
                        oci_layout: bool = False, raw_manifest: bytes | None = None,
                        tamper_config_digest: bool = False, omit_config_blob: bool = False,
                        index_json: bytes | None = None, index_blob: tuple[str, bytes] | None = None) -> tuple[bytes, str]:
    """Create a minimal valid (or intentionally broken) Docker image tar / tar.gz for testing."""
    import tarfile
    configs = [b'{"architecture":"amd64","os":"linux"}'] if configs is None else configs
    entries = []
    blobs: list[tuple[str, bytes]] = []
    first_digest = ""
    for cfg in configs:
        digest = hashlib.sha256(cfg).hexdigest()
        first_digest = first_digest or digest
        shown = ("0" * 64) if tamper_config_digest else digest
        cfg_name = f"blobs/sha256/{shown}" if oci_layout else f"{shown}.json"
        entries.append({"Config": cfg_name, "RepoTags": [], "Layers": []})
        if not omit_config_blob:
            blobs.append((cfg_name, cfg))
    manifest_bytes = json.dumps(entries).encode() if raw_manifest is None else raw_manifest
    mode = "w:gz" if compress else "w"
    with tarfile.open(path, mode) as tar:
        if raw_manifest != b"__OMIT__":
            info = tarfile.TarInfo("manifest.json")
            info.size = len(manifest_bytes)
            tar.addfile(info, io.BytesIO(manifest_bytes))
        if index_json is not None:
            info = tarfile.TarInfo("index.json")
            info.size = len(index_json)
            tar.addfile(info, io.BytesIO(index_json))
        if index_blob is not None:
            blobs.append(index_blob)
        for name, data in blobs:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    data = path.read_bytes()
    return data, f"sha256:{first_digest}"


class ImageArchivePayloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.staging = self.root / "staging"

    def test_valid_tar_and_gzipped_oci_archives_are_accepted_and_staged(self):
        from shiplord.payload import inspect_image_archive, receive_image_archive

        for compress, oci in ((False, False), (True, True)):
            with self.subTest(compress=compress, oci=oci):
                archive = self.root / f"img-{compress}-{oci}.tar"
                data, image_id = make_docker_archive(archive, compress=compress, oci_layout=oci)
                self.assertEqual(inspect_image_archive(archive), image_id)
                sha = hashlib.sha256(data).hexdigest()
                stored = receive_image_archive(io.BytesIO(data), len(data), sha, self.staging,
                                               expected_image=image_id)
                self.assertEqual(stored, self.staging / f"{sha}.tar")
                self.assertEqual(stored.read_bytes(), data)

        # OCI archive with a verified index.json exposes both config and manifest/index IDs.
        from shiplord.payload import inspect_image_archive_ids

        idx_blob = b'{"schemaVersion":2}'
        idx_hex = hashlib.sha256(idx_blob).hexdigest()
        valid_idx = json.dumps({"manifests": [{"digest": f"sha256:{idx_hex}"}]}).encode()
        p_idx = self.root / "with-index.tar"
        _d, cfg_id = make_docker_archive(p_idx, oci_layout=True, index_json=valid_idx,
                                         index_blob=(f"blobs/sha256/{idx_hex}", idx_blob))
        self.assertEqual(inspect_image_archive_ids(p_idx), (cfg_id, [cfg_id, f"sha256:{idx_hex}"]))

        # Invalid/unverified index.json entries are ignored safely (falling back to config ID only).
        for label, idx_bytes, blob in (
            ("bad json", b"{not-json", None),
            ("multi manifest", json.dumps({"manifests": [{}, {}]}).encode(), None),
            ("bad digest", json.dumps({"manifests": [{"digest": "bad"}]}).encode(), None),
            ("missing blob", valid_idx, None),
            ("tampered blob", valid_idx, (f"blobs/sha256/{idx_hex}", b"tampered")),
        ):
            with self.subTest(index_case=label):
                p_bad_idx = self.root / f"idx-{label.replace(' ', '_')}.tar"
                _d, cid = make_docker_archive(p_bad_idx, oci_layout=True, index_json=idx_bytes, index_blob=blob)
                self.assertEqual(inspect_image_archive_ids(p_bad_idx), (cid, [cid]))

    def test_invalid_or_multi_image_archives_are_refused(self):
        from shiplord.payload import inspect_image_archive, receive_image_archive

        bad_archives = {
            "missing manifest": dict(raw_manifest=b"__OMIT__"),
            "invalid json": dict(raw_manifest=b"{bad"),
            "multi image": dict(configs=[b'{"a":1}', b'{"a":2}']),
            "empty list": dict(configs=[]),
            "no Config": dict(raw_manifest=b'[{"RepoTags":[]}]'),
            "bad config path": dict(raw_manifest=b'[{"Config":"dir/weird.json"}]'),
            "missing config blob": dict(omit_config_blob=True),
            "digest mismatch": dict(tamper_config_digest=True),
        }
        for label, kwargs in bad_archives.items():
            with self.subTest(label=label):
                p = self.root / f"{label.replace(' ', '_')}.tar"
                make_docker_archive(p, **kwargs)
                with self.assertRaises(PayloadError):
                    inspect_image_archive(p)

        garbage = self.root / "garbage.bin"
        garbage.write_bytes(b"not a tar archive")
        with self.assertRaises(PayloadError):
            inspect_image_archive(garbage)

        good_path = self.root / "good.tar"
        data, image_id = make_docker_archive(good_path)
        sha = hashlib.sha256(data).hexdigest()
        other_id = "sha256:" + ("f" * 64)
        for label, stream, size, digest, expected in (
            ("bad size", io.BytesIO(data), 0, sha, image_id),
            ("bad sha", io.BytesIO(data), len(data), "short", image_id),
            ("bad image id", io.BytesIO(data), len(data), sha, "not-a-digest"),
            ("short stream", io.BytesIO(data[:-1]), len(data), sha, image_id),
            ("trailing byte", io.BytesIO(data + b"x"), len(data), sha, image_id),
            ("checksum mismatch", io.BytesIO(data), len(data), "0" * 64, image_id),
            ("image id mismatch", io.BytesIO(data), len(data), sha, other_id),
        ):
            with self.subTest(label=label), self.assertRaises(PayloadError):
                receive_image_archive(stream, size, digest, self.staging, expected_image=expected)

        # Low disk space and untrusted/symlinked staging refused.
        with patch("shiplord.payload.shutil.disk_usage", return_value=type("U", (), {"free": 10})()):
            with self.assertRaisesRegex(PayloadError, "disk space"):
                receive_image_archive(io.BytesIO(data), len(data), sha, self.staging, expected_image=image_id)
        sym = self.root / "sym_staging"
        sym.symlink_to(self.root)
        with self.assertRaisesRegex(PayloadError, "not trusted"):
            receive_image_archive(io.BytesIO(data), len(data), sha, sym, expected_image=image_id)
        with patch("shiplord.payload.os.chmod", side_effect=OSError("perm")):
            with self.assertRaisesRegex(PayloadError, "unavailable"):
                receive_image_archive(io.BytesIO(data), len(data), sha, self.staging, expected_image=image_id)
        with patch("shiplord.payload.os.replace", side_effect=OSError("io")):
            with self.assertRaisesRegex(PayloadError, "could not store"):
                receive_image_archive(io.BytesIO(data), len(data), sha, self.staging, expected_image=image_id)


if __name__ == "__main__":
    unittest.main()
