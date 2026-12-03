"""The privileged helper: reached through the dispatcher and sudo, bound to one application.

Read-only actions are answered directly. State-changing actions become idempotent jobs
that a detached worker runs, so a dropped SSH session cannot interrupt a deployment.
"""

from __future__ import annotations

import io
import sys
from typing import TYPE_CHECKING, BinaryIO, Callable

from . import __version__
from .authorization import AuthorizationError, authorize_application
from .framing import read_frame, write_frame
from .host import HostDeadline, extend_deadline, run_timed
from .jobs import MAX_PENDING_JOBS, JobError, valid_job_id
from .native import host_architecture
from .payload import PayloadError, discard_upload, receive_image_archive, receive_payload
from .manifest import GENERIC_DOCKER_FEATURE, ManifestError, RUNTIME_KNOBS_FEATURE
from .protocol import PROTOCOL_VERSION, ProtocolError, validate_request
from .release_state import StateError
from .runtime import (DEFAULT_FOLLOW_SECONDS, MAX_FOLLOW_SECONDS, MAX_LOG_LINES, release_id, validate_follow_timeout,
                      validate_since)
from .shutdown import FEATURE as SHUTDOWN_FEATURE, FORCE_STOP_FEATURE
from .storage import FEATURE as STORAGE_FEATURE

if TYPE_CHECKING:  # the deployment machinery is imported lazily: a capabilities probe must stay light
    from .services import AppSession, HostServices

MAX_NATIVE_BYTES = 1024 * 1024 * 1024
UPLOAD_MINIMUM_RATE = 131072  # bytes per second the upload must sustain to finish in time
UPLOAD_DEADLINE_CAP_SECONDS = 3600
APP_METADATA_FEATURE = "app_metadata_v1"
DIRECT_IMAGE_FEATURE = "docker_direct_v1"
ACTIONS = ["capabilities", "plan", "deploy", "status", "logs", "rollback", "restart", "recover", "backup",
           "restore", "env_keys", "registry_status", "keys_list"]
# Optional features are advertised in the same list: an older client rejects unknown response fields, but accepts any extra name.
FEATURES = [STORAGE_FEATURE, SHUTDOWN_FEATURE, GENERIC_DOCKER_FEATURE, FORCE_STOP_FEATURE, RUNTIME_KNOBS_FEATURE,
            APP_METADATA_FEATURE, DIRECT_IMAGE_FEATURE]


class _UploadRejected(Exception):
    """The uploaded binary failed verification."""


_DEPLOY_ARGUMENTS = {"sequence", "artifact", "configuration", "allow_older"}
_LOG_ARGUMENTS = {"tail", "since", "timestamps", "follow", "timeout"}
FOLLOW_DEADLINE_GRACE_SECONDS = 30


def _arguments(request: dict, allowed: set[str]) -> dict:
    arguments = request["arguments"]
    if set(arguments) - allowed:
        raise ProtocolError("unknown arguments")
    return arguments


def _deploy_request(request: dict) -> dict:
    arguments = _arguments(request, _DEPLOY_ARGUMENTS)
    if "sequence" not in arguments or "artifact" not in arguments or "configuration" not in arguments:
        raise ProtocolError("missing deployment arguments")
    allow_older = arguments.get("allow_older", False)
    if type(allow_older) is not bool:
        raise ProtocolError("allow_older must be a boolean")
    return {"commit": request["commit"], "sequence": arguments["sequence"], "artifact": arguments["artifact"],
            "configuration": arguments["configuration"], "allow_older": allow_older}


_RESTORE_ARGUMENTS = {"archive", "latest"}


def _restore_request(request: dict) -> dict:
    """Validate a restore request before any host state is opened; returns the job payload."""
    if request["commit"] is not None:
        raise ProtocolError("invalid request")
    arguments = _arguments(request, _RESTORE_ARGUMENTS)
    if set(arguments) == {"archive"}:
        from .backup import validate_archive_name
        try:
            name = validate_archive_name(arguments["archive"])
        except ValueError:
            raise ProtocolError("invalid archive name") from None
        return {"archive": name}
    if set(arguments) == {"latest"} and arguments["latest"] is True:
        return {"latest": True}
    raise ProtocolError("a restore needs exactly one of archive and latest")


def job_view(session: AppSession, record: dict) -> dict:
    """A job record as clients see it; a job whose worker vanished is reported as interrupted."""
    state = record["state"]
    if state in ("queued", "running") and not session.services.launcher.is_active(
            session.application_id, record["request_id"]):
        # The worker records its outcome before its unit exits, so the record can be newer than the caller's copy:
        # a finished record means the job ended, not that the worker vanished.
        latest = session.jobs.get(record["request_id"])
        if latest is not None and latest["state"] == "finished":
            record, state = latest, "finished"
        else:
            state = "interrupted"
    return {"request_id": record["request_id"], "action": record["action"], "state": state, "phase": record["phase"],
            "submitted_at": record["submitted_at"], "started_at": record["started_at"],
            "finished_at": record["finished_at"], "outcome": record["outcome"]}


def _submit(session: "AppSession", request: dict, action: str, payload: dict,
            upload: Callable[[], None] | None = None, discard: Callable[[], None] | None = None) -> tuple[dict, int]:
    request_id = request["request_id"]
    # A repeated request ID returns its recorded job, whatever the outcome was (create() rejects changed content).
    existing = session.jobs.get(request_id)
    if existing is not None:
        if discard:
            discard()
        session.jobs.create(request_id, action, payload)
        return {"status": "accepted", "request_id": request_id, "job": job_view(session, existing)}, 0
    if action in ("deploy", "restart"):
        deployer = session.deployer()
        refusal = (deployer.preflight({**payload, "request_id": request_id}) if action == "deploy"
                   else deployer.restart_preflight(request_id))
        if refusal is not None:
            if discard:
                discard()
            outcome = {"status": refusal.status, "exit_code": refusal.exit_code, "detail": refusal.detail}
            return ({"status": "finished", "request_id": request_id, "outcome": outcome},
                    0 if refusal.ok else refusal.exit_code)
    active = [rid for rid in session.jobs.unfinished() if session.services.launcher.is_active(session.application_id, rid)]
    if len(active) >= MAX_PENDING_JOBS:  # a job whose worker vanished does not count; only live ones do
        if discard:
            discard()
        return {"status": "error", "request_id": request_id, "error": "too_many_pending",
                "message": f"{len(active)} operations for this application are already running or queued"}, 1
    if upload:
        upload()  # stage the binary before the job exists, so a failed upload leaves no job behind
    record, created = session.jobs.create(request_id, action, payload)
    if created:
        try:
            session.services.launcher.launch(session.application_id, request_id)
        except JobError:
            session.jobs.start(request_id)
            record = session.jobs.finish(request_id, {"status": "failed", "exit_code": 1,
                                                     "detail": {"error": "launch_failed"}})
            return {"status": "error", "request_id": request_id, "error": "launch_failed",
                    "job": job_view(session, record)}, 1
    return {"status": "accepted", "request_id": request_id, "job": job_view(session, record)}, 0


def _prepare(request: dict, destination: BinaryIO | None = None):
    """Validate every argument without touching the host.

    Returns ``(work, expects_payload)``; ``work(session, source)`` does the host work. A work
    function that streams returns ``(None, code)`` because it has already written its frames.
    """
    action, request_id = request["action"], request["request_id"]

    def ok(result: dict) -> tuple[dict, int]:
        return {"status": "ok", "request_id": request_id, "result": result}, 0

    if action in ("env_keys", "registry_status", "keys_list"):
        _arguments(request, set())
        if request["commit"] is not None:
            raise ProtocolError("invalid request")
        return (lambda session, source: ok(_metadata_action(session, action))), False
    if action == "status":
        job_id = _arguments(request, {"job_id"}).get("job_id")
        if job_id is not None and not valid_job_id(job_id):
            raise ProtocolError("job_id must be a job ID")
        return (lambda session, source: ok({"application": session.deployer().status(),
                                           "job": _job(session, job_id)})), False
    if action == "logs":
        arguments = _arguments(request, _LOG_ARGUMENTS)
        tail = arguments.get("tail", 100)
        if type(tail) is not int or not 1 <= tail <= MAX_LOG_LINES:
            raise ProtocolError("tail must be between 1 and 1000")
        since = arguments.get("since")
        if since is not None:
            try:
                validate_since(since)
            except ValueError:
                raise ProtocolError("since must be a duration such as 30s, 15m or 2h") from None
        timestamps = arguments.get("timestamps", False)
        if type(timestamps) is not bool:
            raise ProtocolError("timestamps must be a boolean")
        follow = arguments.get("follow", False)
        if type(follow) is not bool:
            raise ProtocolError("follow must be a boolean")
        try:
            duration = validate_follow_timeout(arguments.get("timeout", DEFAULT_FOLLOW_SECONDS))
        except ValueError:
            raise ProtocolError(f"timeout must be between 1 and {MAX_FOLLOW_SECONDS} seconds") from None
        if follow:
            if destination is None:
                raise ProtocolError("invalid request")
            return (lambda session, source: _follow_logs(session, request_id, destination, tail=tail, since=since,
                                                         timestamps=timestamps, duration=duration)), False
        return (lambda session, source: ok({"logs": _runtime(session).logs(
            session.registration, _current_release(session), tail, since=since, timestamps=timestamps)})), False
    if action in ("plan", "deploy"):
        payload = _deploy_request(request)
        if action == "plan":
            return (lambda session, source: ok(session.deployer().plan({**payload, "request_id": request_id}))), False
        artifact = payload["artifact"]
        if isinstance(artifact, dict) and artifact.get("kind") == "native":
            return (lambda session, source: _submit_native(session, request, payload, source)), True
        if isinstance(artifact, dict) and artifact.get("kind") == "docker" and artifact.get("source") == "archive":
            return (lambda session, source: _submit_docker_archive(session, request, payload, source)), True
        return (lambda session, source: _submit(session, request, "deploy", payload)), False
    if action == "backup":
        _arguments(request, set())
        if request["commit"] is not None:
            raise ProtocolError("invalid request")
        return (lambda session, source: _submit(session, request, "backup", {})), False
    if action == "restore":
        payload = _restore_request(request)
        return (lambda session, source: _submit(session, request, "restore", payload)), False
    if action == "recover":
        arguments = _arguments(request, {"force_stop"})
        force_stop = arguments.get("force_stop", False)
        if type(force_stop) is not bool:
            raise ProtocolError("force_stop must be a boolean")
        if request["commit"] is not None:
            raise ProtocolError("invalid request")
        payload = {"force_stop": True} if force_stop else {}

        def recover(session, source):
            if force_stop and session.registration["runtime"] != "docker":
                return ({"status": "error", "request_id": request_id, "error": "invalid_request",
                         "message": "a native application has no shutdown policy to force"}, 2)
            return _submit(session, request, action, payload)
        return recover, False
    _arguments(request, set())
    if request["commit"] is not None:
        raise ProtocolError("invalid request")
    return (lambda session, source: _submit(session, request, action, {})), False


def _metadata_action(session: "AppSession", action: str) -> dict:
    """Return read-only, non-secret metadata for the authorized application."""
    from .provision import ProvisionError, manage_environment, manage_key, manage_registry, matching_owner_registry

    layout, app = session.services.layout, session.application_id
    try:
        if action == "env_keys":
            return manage_environment(layout, app, "keys")
        if action == "registry_status":
            result = manage_registry(layout, app, "list")
            owner_login = matching_owner_registry(layout, session.registration.get("image_repository"))
            if owner_login is not None:
                result["owner_registries"] = [owner_login]
            return result
        return manage_key(layout, app, "list")
    except ProvisionError as error:
        raise StateError(str(error)) from None


def _runtime(session: "AppSession"):
    return session.services.runtime_factory(session.services, session.registration)


def _current_release(session: "AppSession") -> dict | None:
    return session.state.read_state()["current"]


def _follow_logs(session: "AppSession", request_id: str, destination: BinaryIO, *, tail: int, since: str | None,
                 timestamps: bool, duration: int) -> tuple[None, int]:
    """Forward the current release's output as bounded frames, then say why the stream stopped."""
    release = _current_release(session)
    # The overall request deadline must outlive the bounded stream; the stream stops itself at ``duration``.
    extend_deadline(duration + FOLLOW_DEADLINE_GRACE_SECONDS)

    def emit(chunk: str) -> None:
        write_frame(destination, {"status": "stream", "request_id": request_id, "chunk": chunk})
        destination.flush()

    stopped = _runtime(session).follow_logs(session.registration, release, tail=tail, since=since,
                                            timestamps=timestamps, duration=duration, emit=emit)
    write_frame(destination, {"status": "ok", "request_id": request_id,
                              "result": {"stopped": stopped, "release": None if release is None else release_id(release)}})
    destination.flush()
    return None, 0


def _submit_native(session: "AppSession", request: dict, payload: dict, source: BinaryIO) -> tuple[dict, int]:
    """A native deploy: the binary follows the request frame on the same stream."""
    artifact = payload["artifact"]
    size = artifact.get("size")
    if type(size) is not int or not 1 <= size <= MAX_NATIVE_BYTES:
        raise ProtocolError("invalid artifact size")
    if artifact.get("architecture") != host_architecture():  # refuse before accepting a large upload
        return ({"status": "error", "request_id": request["request_id"], "error": "invalid_payload",
                 "message": f"this server runs {host_architecture()} binaries, not {artifact.get('architecture')}"}, 2)
    extend_deadline(min(UPLOAD_DEADLINE_CAP_SECONDS, 30 + size / UPLOAD_MINIMUM_RATE))

    def upload() -> None:
        try:
            receive_payload(source, size, artifact.get("sha256"), session.services.layout.app_state
                            / session.application_id / "staging", artifact.get("architecture", "linux-amd64"))
        except PayloadError as error:
            raise _UploadRejected(str(error)) from None

    try:
        return _submit(session, request, "deploy", payload, upload=upload, discard=lambda: discard_upload(source, size))
    except _UploadRejected as error:
        return ({"status": "error", "request_id": request["request_id"], "error": "invalid_payload",
                 "message": str(error)}, 2)


def _submit_docker_archive(session: "AppSession", request: dict, payload: dict, source: BinaryIO) -> tuple[dict, int]:
    """A registry-free Docker deploy: the image archive follows the request frame on the same stream."""
    artifact = payload["artifact"]
    size = artifact.get("size")
    if type(size) is not int or not 1 <= size <= MAX_NATIVE_BYTES:
        raise ProtocolError("invalid artifact size")
    extend_deadline(min(UPLOAD_DEADLINE_CAP_SECONDS, 30 + size / UPLOAD_MINIMUM_RATE))

    def upload() -> None:
        try:
            receive_image_archive(
                source, size, artifact.get("sha256"),
                session.services.layout.app_state / session.application_id / "staging",
                expected_image=artifact.get("image"),
            )
        except PayloadError as error:
            raise _UploadRejected(str(error)) from None

    try:
        return _submit(session, request, "deploy", payload, upload=upload, discard=lambda: discard_upload(source, size))
    except _UploadRejected as error:
        return ({"status": "error", "request_id": request["request_id"], "error": "invalid_payload",
                 "message": str(error)}, 2)


def _job(session: AppSession, job_id: str | None) -> dict | None:
    if job_id is None:
        return None
    record = session.jobs.get(job_id)
    return None if record is None else job_view(session, record)


def dispatch(request: dict, registration: dict, services_factory: Callable[[], HostServices],
             source: BinaryIO | None = None, destination: BinaryIO | None = None) -> tuple[dict | None, int]:
    source = source if source is not None else io.BytesIO(b"")
    if request["action"] == "capabilities":
        if request["commit"] is not None or request["arguments"]:
            raise ProtocolError("invalid capabilities request")
        if source.read(1):
            raise ProtocolError("unexpected trailing input")
        return {"status": "ok", "request_id": request["request_id"], "version": PROTOCOL_VERSION,
                "helper_version": __version__, "actions": ACTIONS + FEATURES}, 0
    work, expects_payload = _prepare(request, destination)  # malformed requests are rejected before host state is opened
    if not expects_payload and source.read(1):
        raise ProtocolError("unexpected trailing input")
    from .services import AppSession
    with AppSession(services_factory(), request["application_id"]) as session:
        return work(session, source)


def _expects_payload(request: dict) -> bool:
    """Native deploys and direct Docker archive deploys send bytes after their request frame."""
    artifact = request["arguments"].get("artifact") if request["action"] == "deploy" else None
    if not isinstance(artifact, dict):
        return False
    return artifact.get("kind") == "native" or (artifact.get("kind") == "docker" and artifact.get("source") == "archive")


def _production_services() -> "HostServices":
    from .worker import production_services
    return production_services()


def serve(source: BinaryIO, destination: BinaryIO, services_factory: Callable[[], HostServices] | None = None) -> int:
    if services_factory is None:
        services_factory = _production_services
    request_id = None
    try:
        request = read_frame(source)
        request = validate_request(request, require_compatible=False)
        request_id = request["request_id"]
        if not _expects_payload(request) and source.read(1):  # refused before any authorization work
            raise ProtocolError("unexpected trailing input")
        registration = authorize_application(request["application_id"])
        if request["version"] != PROTOCOL_VERSION:
            response = {"status": "incompatible", "request_id": request_id, "supported_versions": [PROTOCOL_VERSION]}
            code = 4
        else:
            response, code = dispatch(request, registration, services_factory, source, destination)
    except AuthorizationError:
        response, code = {"status": "error", "error": "access_denied"}, 3
    except (ProtocolError, ManifestError, OSError):
        response, code = {"status": "error", "request_id": request_id, "error": "invalid_request"}, 2
    except StateError as error:
        response, code = {"status": "error", "request_id": request_id, "error": "failed", "message": str(error)}, 1
    except HostDeadline:
        raise  # run_timed answers a deadline with its own exit code
    except Exception:  # noqa: BLE001 - anything unforeseen must not leak a traceback or host paths to the caller
        response, code = {"status": "error", "request_id": request_id, "error": "failed"}, 1
    try:
        if response is not None:  # a streamed response was written frame by frame
            write_frame(destination, response)
            destination.flush()
    except (ProtocolError, OSError):
        return 1
    return code


def main() -> None:
    if len(sys.argv) != 1:
        raise SystemExit(2)
    raise SystemExit(run_timed(serve))


if __name__ == "__main__":
    main()
