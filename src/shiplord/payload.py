"""Receive a native binary uploaded after a deploy request, into root-controlled staging.

The stream must carry exactly the declared number of bytes. The file is written to a
private temporary name, checked for its SHA-256 and ELF header, and only then published
under its content-addressed name. Nothing is ever extracted or executed here.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import tarfile
from pathlib import Path
from typing import BinaryIO

from .native import verify_elf
from .runtime import RuntimeFailure

MAX_PAYLOAD_BYTES = 1024 * 1024 * 1024
MAX_ARCHIVE_MANIFEST_BYTES = 1024 * 1024
MAX_ARCHIVE_CONFIG_BYTES = 4 * 1024 * 1024
MIN_FREE_MARGIN_BYTES = 64 * 1024 * 1024
CHUNK = 1 << 20
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")


class PayloadError(ValueError):
    """The upload is invalid; the message is safe to show to the client."""


STALE_UPLOAD_SECONDS = 6 * 3600  # far longer than a queued job can wait for the host lock


def purge_stale(staging: Path, *, now: float | None = None) -> None:
    """Best effort: remove uploads and partial uploads nothing consumed, so staging cannot grow without bound."""
    import time
    cutoff = (now if now is not None else time.time()) - STALE_UPLOAD_SECONDS
    try:
        for entry in staging.iterdir():
            if (entry.name.endswith((".bin", ".tar")) or entry.name.startswith(".upload-")) and not entry.is_symlink() \
                    and entry.stat().st_mtime < cutoff:
                entry.unlink(missing_ok=True)
    except OSError:
        pass


def receive_payload(stream: BinaryIO, size: object, sha256: object, staging: Path, architecture: str) -> Path:
    if type(size) is not int or not 1 <= size <= MAX_PAYLOAD_BYTES:
        raise PayloadError("the declared payload size is invalid")
    if not isinstance(sha256, str) or not _DIGEST.fullmatch(sha256):
        raise PayloadError("the declared checksum is invalid")
    try:
        staging.mkdir(mode=0o700, exist_ok=True)
        if staging.is_symlink() or os.stat(staging).st_uid != os.geteuid():
            raise PayloadError("the staging directory is not trusted")
        os.chmod(staging, 0o700)
        purge_stale(staging)
        if shutil.disk_usage(staging).free < size + MIN_FREE_MARGIN_BYTES:
            raise PayloadError("not enough free disk space for the upload")
    except OSError:
        raise PayloadError("the staging directory is unavailable") from None
    temporary = staging / f".upload-{secrets.token_hex(8)}"
    digest, received, header = hashlib.sha256(), 0, b""
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as file:
            while received < size:
                chunk = stream.read(min(CHUNK, size - received))
                if not chunk:
                    raise PayloadError("the upload ended before the declared size")
                if not header:
                    header = chunk[:64]
                digest.update(chunk)
                file.write(chunk)
                received += len(chunk)
            file.flush()
            os.fsync(file.fileno())
        if stream.read(1):
            raise PayloadError("the upload is longer than the declared size")
        if digest.hexdigest() != sha256:
            raise PayloadError("the upload does not match the declared checksum")
        try:
            verify_elf(header, architecture)
        except RuntimeFailure as failure:
            raise PayloadError(str(failure)) from None
        final = staging / f"{sha256}.bin"
        os.replace(temporary, final)
        return final
    except OSError:
        raise PayloadError("could not store the upload") from None
    finally:
        temporary.unlink(missing_ok=True)


def _tar_member_name(name: str) -> str:
    return name[2:] if name.startswith("./") else name


def _config_digest_from_path(config_path: str) -> str | None:
    """Extract the 64-hex SHA-256 config digest from a Docker save manifest Config entry."""
    normalized = _tar_member_name(config_path)
    if normalized.startswith("blobs/sha256/"):
        candidate = normalized[len("blobs/sha256/"):]
    elif normalized.endswith(".json") and "/" not in normalized:
        candidate = normalized[:-5]
    else:
        return None
    return candidate if _DIGEST.fullmatch(candidate) else None


def inspect_image_archive_ids(path: Path) -> tuple[str, list[str]]:
    """Verify a Docker image archive (.tar or .tar.gz) holds one image.

    Returns ``(config_id, load_candidates)`` where ``config_id`` is the verified ``sha256:<config-digest>``
    and ``load_candidates`` lists the verified content-addressed IDs Docker may register after ``docker load``
    (the config digest on classic graphdriver daemons, and the OCI ``index.json`` manifest digest on
    containerd-backed daemons).
    """
    try:
        with tarfile.open(path, "r:*") as archive:
            members = {_tar_member_name(member.name): member for member in archive.getmembers()}
            manifest_member = members.get("manifest.json")
            if manifest_member is None or not manifest_member.isfile() or manifest_member.size > MAX_ARCHIVE_MANIFEST_BYTES:
                raise PayloadError("the image archive is missing a valid manifest.json")
            raw_manifest = archive.extractfile(manifest_member).read(MAX_ARCHIVE_MANIFEST_BYTES + 1)
            try:
                entries = json.loads(raw_manifest.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise PayloadError("the image archive manifest is not valid JSON") from None
            if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
                raise PayloadError("the image archive must contain exactly one image")
            config_ref = entries[0].get("Config")
            if not isinstance(config_ref, str):
                raise PayloadError("the image archive manifest has no image config")
            config_digest = _config_digest_from_path(config_ref)
            if config_digest is None:
                raise PayloadError("the image archive config reference is not a valid sha256 digest")
            config_member = members.get(_tar_member_name(config_ref))
            if config_member is None or not config_member.isfile() or config_member.size > MAX_ARCHIVE_CONFIG_BYTES:
                raise PayloadError("the image archive is missing its image config blob")
            config_bytes = archive.extractfile(config_member).read(MAX_ARCHIVE_CONFIG_BYTES + 1)
            if len(config_bytes) > MAX_ARCHIVE_CONFIG_BYTES or hashlib.sha256(config_bytes).hexdigest() != config_digest:
                raise PayloadError("the image archive config digest does not match its contents")
            config_id = f"sha256:{config_digest}"
            candidates = [config_id]
            index_member = members.get("index.json")
            if index_member is not None and index_member.isfile() and index_member.size <= MAX_ARCHIVE_MANIFEST_BYTES:
                index_digest = _verified_index_digest(archive, members, index_member)
                if index_digest is not None and index_digest not in candidates:
                    candidates.append(index_digest)
            return config_id, candidates
    except PayloadError:
        raise
    except (tarfile.TarError, OSError, EOFError):
        raise PayloadError("the uploaded file is not a valid Docker image archive") from None


def _verified_index_digest(archive: tarfile.TarFile, members: dict[str, tarfile.TarInfo],
                           index_member: tarfile.TarInfo) -> str | None:
    """Return the verified ``sha256:...`` digest from a single-image OCI ``index.json``, if present and valid."""
    try:
        index = json.loads(archive.extractfile(index_member).read(MAX_ARCHIVE_MANIFEST_BYTES + 1).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    manifests = index.get("manifests") if isinstance(index, dict) else None
    if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
        return None
    digest = manifests[0].get("digest")
    if not isinstance(digest, str) or not _IMAGE_ID.fullmatch(digest):
        return None
    hex_digest = digest.removeprefix("sha256:")
    blob = members.get(f"blobs/sha256/{hex_digest}")
    if blob is None or not blob.isfile() or blob.size > MAX_ARCHIVE_MANIFEST_BYTES:
        return None
    blob_bytes = archive.extractfile(blob).read(MAX_ARCHIVE_MANIFEST_BYTES + 1)
    if hashlib.sha256(blob_bytes).hexdigest() != hex_digest:
        return None
    return digest


def inspect_image_archive(path: Path) -> str:
    """Verify a Docker image archive (.tar or .tar.gz) holds one image and return its ``sha256:<id>``."""
    config_id, _candidates = inspect_image_archive_ids(path)
    return config_id


def receive_image_archive(stream: BinaryIO, size: object, sha256: object, staging: Path, *,
                          expected_image: object) -> Path:
    """Receive, checksum-verify, and inspect a Docker image archive before staging it for ``docker load``."""
    if type(size) is not int or not 1 <= size <= MAX_PAYLOAD_BYTES:
        raise PayloadError("the declared payload size is invalid")
    if not isinstance(sha256, str) or not _DIGEST.fullmatch(sha256):
        raise PayloadError("the declared checksum is invalid")
    if not isinstance(expected_image, str) or not _IMAGE_ID.fullmatch(expected_image):
        raise PayloadError("the declared image digest is invalid")
    try:
        staging.mkdir(mode=0o700, exist_ok=True)
        if staging.is_symlink() or os.stat(staging).st_uid != os.geteuid():
            raise PayloadError("the staging directory is not trusted")
        os.chmod(staging, 0o700)
        purge_stale(staging)
        if shutil.disk_usage(staging).free < size + MIN_FREE_MARGIN_BYTES:
            raise PayloadError("not enough free disk space for the upload")
    except OSError:
        raise PayloadError("the staging directory is unavailable") from None
    temporary = staging / f".upload-{secrets.token_hex(8)}"
    digest, received = hashlib.sha256(), 0
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as file:
            while received < size:
                chunk = stream.read(min(CHUNK, size - received))
                if not chunk:
                    raise PayloadError("the upload ended before the declared size")
                digest.update(chunk)
                file.write(chunk)
                received += len(chunk)
            file.flush()
            os.fsync(file.fileno())
        if stream.read(1):
            raise PayloadError("the upload is longer than the declared size")
        if digest.hexdigest() != sha256:
            raise PayloadError("the upload does not match the declared checksum")
        actual_image = inspect_image_archive(temporary)
        if actual_image != expected_image:
            raise PayloadError("the uploaded archive image ID does not match the request")
        final = staging / f"{sha256}.tar"
        os.replace(temporary, final)
        return final
    except OSError:
        raise PayloadError("could not store the upload") from None
    finally:
        temporary.unlink(missing_ok=True)


def discard_upload(stream: BinaryIO, size: int) -> None:
    """Consume and ignore a declared upload (a repeated request that needs no payload)."""
    remaining = size
    while remaining > 0:
        chunk = stream.read(min(CHUNK, remaining))
        if not chunk:
            return
        remaining -= len(chunk)
