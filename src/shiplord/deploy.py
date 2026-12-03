"""The deployment transaction: deploy, rollback, recover, and status for one application.

Every step that changes the host happens between a journal ``begin`` and a verified
``clear``. A failure restores the last committed release (or removes the failed
first release), verifies the restoration, and only then clears the journal. If the
restoration itself fails, the journal stays and the outcome says intervention is
required: nothing here ever reports success it did not verify.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from .probes import ProbeFailure, Probes
from .registry import validate_registration
from .release_state import ReleaseState, StateError, validate_release
from .routing import RouteManager, RoutingError
from .runtime import Runtime, RuntimeFailure, release_id
from .shutdown import ShutdownError, check_budget, check_recovery_budget, policy
from .storage import container_path

MAX_FUTURE_SECONDS = 24 * 3600  # clock skew allowance; a far-future sequence would otherwise freeze the application
CANDIDATE_LOG_LINES = 100  # the tail a failed candidate's crash output needs
CANDIDATE_LOG_BYTES = 16384  # the outcome is stored in a job record bounded by MAX_RECORD_BYTES (64 KiB)
SUCCESS = {"succeeded", "unchanged", "already_applied", "recovered", "nothing_to_recover"}


@dataclass(frozen=True)
class Outcome:
    status: str
    exit_code: int
    detail: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status in SUCCESS


class _StepFailure(Exception):
    def __init__(self, message: str, phase: str, detail: str = ""):
        super().__init__(message)
        self.phase, self.detail = phase, detail


def identity(release: dict | None) -> dict | None:
    if release is None:
        return None
    artifact = release["artifact"]
    return {"commit": release["commit"], "sequence": release["sequence"], "release_id": release_id(release),
            "artifact": artifact.get("image") or artifact.get("sha256")}


class Deployer:
    """Runs transactions for one registered application. The caller holds the host lock."""

    def __init__(self, *, registration: dict, state: ReleaseState, routes: RouteManager, runtime: Runtime,
                 probes: Probes, progress: Callable[[str, dict], None] = lambda phase, info: None,
                 clock: Callable[[], float] = time.time):
        self.registration = validate_registration(registration)
        self.app = self.registration["application_id"]
        self.state, self.routes, self.runtime, self.probes = state, routes, runtime, probes
        self.progress = progress
        self.clock = clock

    # request checks -----------------------------------------------------------
    def _candidate(self, request: dict) -> dict:
        candidate = validate_release({"commit": request.get("commit"), "sequence": request.get("sequence"),
                                      "artifact": request.get("artifact"),
                                      "configuration": request.get("configuration")}, self.app)
        registration = self.registration
        if candidate["sequence"] > self.clock() + MAX_FUTURE_SECONDS:
            raise StateError("the release sequence is in the future; it would block every later release")
        requested = candidate["configuration"]["resources"]["memory_mb"]
        if requested > registration["max_memory_mb"]:
            raise StateError(f"memory_mb {requested} exceeds the {registration['max_memory_mb']} MiB limit registered for "
                             "this application; an administrator can raise it")
        if candidate["artifact"]["kind"] != registration["runtime"]:
            raise StateError("the artifact kind does not match the registered runtime")
        if candidate["configuration"]["http"]["api_domain"] != registration["api_domain"]:
            raise StateError("the hostname differs from the registration; changing it needs an administrator")
        if sorted(candidate["configuration"]["http"].get("hostnames") or []) != sorted(
                registration.get("hostnames") or []):
            raise StateError("the additional hostnames differ from the registration; changing them needs an "
                             "administrator")
        if candidate["artifact"]["kind"] == "docker" and candidate["artifact"].get("source") != "archive":
            if candidate["artifact"]["image"].split("@", 1)[0] != registration["image_repository"]:
                raise StateError("the image repository is not the one registered for this application")
        return candidate

    @staticmethod
    def _stale(request: dict, candidate: dict, current: dict | None) -> Outcome | None:
        if current is not None and not request.get("allow_older") and candidate["sequence"] < current["sequence"]:
            return Outcome("failed", 1, {"error": "stale_release", "current": identity(current),
                                         "message": "a newer release is already deployed; use rollback to go back"})
        return None

    def _gate(self, request_id: str) -> Outcome | None:
        """Refuse work while a transaction is unfinished; recognise repeated request IDs."""
        if self.state.read_journal() is not None:
            return Outcome("failed", 1, {"error": "recovery_required",
                                         "message": "an unfinished transaction exists; run recover first"})
        committed = self.state.read_state()
        if request_id == committed["transaction_id"]:
            return Outcome("already_applied", 0, {"current": identity(committed["current"])})
        if request_id in committed["seen_requests"]:
            return Outcome("rejected", 2, {"error": "request_id_reused"})
        return None

    # operations ---------------------------------------------------------------
    def deploy(self, request: dict) -> Outcome:
        request_id = request.get("request_id")
        try:
            candidate = self._candidate(request)
            refusal = self._gate(request_id)
            if refusal:
                return refusal
            committed = self.state.read_state()
        except StateError as error:
            return Outcome("rejected", 2, {"error": "invalid_request", "message": str(error)})
        current = committed["current"]
        try:
            self._validate_budget(candidate, current)
        except StateError as error:
            return Outcome("rejected", 2, {"error": "invalid_request", "message": str(error)})
        stale = self._stale(request, candidate, current)
        if stale is not None:
            self._abandon(candidate, committed)  # whatever an upload left behind
            return stale
        if current == candidate and self.runtime.is_running(self.registration, current) \
                and self.probes.ready_once(self.registration, current):
            getattr(self.runtime, "forget_upload", lambda registration, release: None)(self.registration, candidate)
            return Outcome("unchanged", 0, {"current": identity(current)})
        return self._transition(request_id, candidate, committed)

    def preflight(self, request: dict) -> Outcome | None:
        """Cheap synchronous checks before a job is created; None means the request may proceed."""
        try:
            candidate = self._candidate(request)
            refusal = self._gate(request.get("request_id"))
            # A release that would be refused anyway is refused before any upload is accepted or stored.
            if refusal:
                return refusal
            current = self.state.read_state()["current"]
            self._validate_budget(candidate, current)
            return self._stale(request, candidate, current)
        except StateError as error:
            return Outcome("rejected", 2, {"error": "invalid_request", "message": str(error)})

    def plan(self, request: dict) -> dict:
        """Report what a deploy would do, without changing anything."""
        refusal = self.preflight(request)
        if refusal is not None:
            return {"action": "none", "reason": refusal.status, **refusal.detail}
        candidate = self._candidate(request)
        current = self.state.read_state()["current"]
        route = self.routes.inspect_route(self.registration)
        base = {"candidate": identity(candidate), "current": identity(current), "route": route,
                "domain": self.registration["api_domain"],
                "hostnames": list(self.registration.get("hostnames") or []),
                "host_port": self.registration["host_port"]}
        if current is not None and not request.get("allow_older") and candidate["sequence"] < current["sequence"]:
            return {"action": "none", "reason": "stale_release", **base}
        if current == candidate and self.runtime.is_running(self.registration, current) \
                and self.probes.ready_once(self.registration, current):
            return {"action": "unchanged", **base}
        storage = {}
        if candidate["artifact"]["kind"] == "docker":
            old, new = (container_path(current["configuration"]) if current else None), container_path(candidate["configuration"])
            storage = {"storage": {"current_path": old, "candidate_path": new, "same_volume": True,
                                   "note": "the application's single volume is mounted at the candidate path; no files are moved "
                                           "and no data is migrated" if old not in (None, new) else "no path change"}}
        shutdown = {}
        if candidate["artifact"]["kind"] == "docker":
            outgoing = policy(current["configuration"]) if current else None
            shutdown = {"shutdown": {"outgoing_policy": None if outgoing is None else {"timeout_seconds": outgoing[0], "action": outgoing[1]},
                                     "candidate_policy": dict(zip(("timeout_seconds", "action"), policy(candidate["configuration"]))),
                                     "note": "the outgoing container's own policy governs its stop; the candidate's applies "
                                             "when it is later replaced"}}
        return {"action": "deploy", "restarts_application": current is not None, **storage, **shutdown,
                "route_change": {"absent": "create", "different": "replace", "identical": "none"}[route], **base}

    def restart(self, request_id: str) -> Outcome:
        """Apply the application's current environment to the committed release, without a new release."""
        try:
            refusal = self._gate(request_id)
            if refusal:
                return refusal
            committed = self.state.read_state()
        except StateError as error:
            return Outcome("failed", 1, {"error": "state_unreadable", "message": str(error)})
        current = committed["current"]
        if current is None:
            return self._nothing_deployed()
        return self._transition(request_id, current, committed, restart=True)

    def restart_preflight(self, request_id: str) -> Outcome | None:
        """Cheap synchronous checks before a restart job is created; None means the request may proceed."""
        try:
            refusal = self._gate(request_id)
            if refusal:
                return refusal
            if self.state.read_state()["current"] is None:
                return self._nothing_deployed()
            return None
        except StateError as error:
            return Outcome("rejected", 2, {"error": "invalid_request", "message": str(error)})

    @staticmethod
    def _nothing_deployed() -> Outcome:
        return Outcome("rejected", 2, {"error": "nothing_deployed",
                                       "message": "no release is deployed, so there is nothing to restart; "
                                                  "deploy a release first"})

    def rollback(self, request_id: str) -> Outcome:
        try:
            refusal = self._gate(request_id)
            if refusal:
                return refusal
            committed = self.state.read_state()
        except StateError as error:
            return Outcome("failed", 1, {"error": "state_unreadable", "message": str(error)})
        if committed["previous"] is None or committed["previous"] == committed["current"]:
            return Outcome("failed", 1, {"error": "no_previous_release"})
        return self._transition(request_id, committed["previous"], committed)

    def recover(self, force_stop: bool = False) -> Outcome:
        if force_stop and self.registration["runtime"] != "docker":
            return Outcome("rejected", 2, {"error": "invalid_request",
                                           "message": "--force-stop applies only to a Docker application"})
        try:
            journal = self.state.read_journal()
            if journal is None:
                if not force_stop:
                    return Outcome("nothing_to_recover", 0, {"current": identity(self.state.read_state()["current"])})
                target = self.state.read_state()["current"]  # report the release that stays recorded, stopped
            else:
                target = self.state.reconciliation_target()
                check_recovery_budget(journal["candidate"], target)
        except StateError as error:
            return Outcome("intervention_required", 6, {"error": "state_inconsistent", "message": str(error)})
        except ShutdownError as error:
            return Outcome("intervention_required", 6, {"error": "recovery_budget_exceeded", "message": str(error)})
        try:
            candidate = None if journal is None else journal["candidate"]
            if force_stop:
                # The explicit escape hatch: kill a process that outlived a `fail` deadline, then leave the
                # application stopped. Restarting the release that ignores its stop signal would block the next
                # deploy or retire on the same deadline.
                forced = self._force_stop()
                self.routes.reconcile(self.app, None)
            else:
                forced = {}
                self._reconcile(target, route=True)
            if journal is not None:
                self.state.clear_after_reconciliation()
            committed = self.state.read_state()
        except (RuntimeFailure, ProbeFailure, RoutingError, _StepFailure, StateError) as failure:
            return Outcome("intervention_required", 6, {"error": "recovery_failed", **self._describe(failure)})
        # The interrupted candidate's artifact goes unless it became the committed release or another one uses it.
        warnings = [] if candidate is None else self._abandon(
            candidate, {"current": committed["current"], "previous": committed["previous"]})
        running = False if target is None else self.runtime.is_running(self.registration, target)
        detail = {"target": identity(target), "warnings": warnings}
        if force_stop:
            detail.update({"running": running, **forced})
        return Outcome("recovered", 0, detail)

    def _force_stop(self) -> dict:
        """Kill whatever runs for the application and report it for the job's audit record."""
        force_stop = getattr(self.runtime, "force_stop", None)
        if force_stop is None:
            raise RuntimeFailure("this runtime cannot stop a process that ignores its signal", "stop")
        force_stop(self.registration, self.state)
        for report in getattr(self.runtime, "stop_report", None) or []:
            if report.get("forced"):
                return {"forced_stop": {"forced": True, "signal": "SIGKILL",
                                        "policy": {"timeout_seconds": report["timeout_seconds"],
                                                   "action": report["action"]},
                                        "stages": list(report["stages"]),
                                        "elapsed_seconds": report.get("elapsed_seconds")}}
        return {}


    def status(self) -> dict:
        committed = self.state.read_state()
        journal = self.state.read_journal()
        current = committed["current"]
        return {"application_id": self.app, "generation": committed["generation"],
                "current": identity(current), "previous": identity(committed["previous"]),
                "unfinished_transaction": None if journal is None else {"request_id": journal["request_id"],
                                                                         "phase": journal["phase"]},
                "running": None if current is None else self.runtime.is_running(self.registration, current),
                "domain": self.registration["api_domain"],
                "hostnames": list(self.registration.get("hostnames") or [])}

    # the transaction ---------------------------------------------------------
    def _transition(self, request_id: str, candidate: dict, before: dict, *, restart: bool = False) -> Outcome:
        try:
            self._validate_budget(candidate, before["current"])
        except StateError as error:
            return Outcome("rejected", 2, {"error": "invalid_request", "message": str(error)})
        self.progress("prepare", {})
        try:
            prepared = self.runtime.prepare(self.registration, candidate)
        except RuntimeFailure as failure:  # nothing has changed yet
            return Outcome("failed", 1, {"error": "prepare_failed", "restored": True, **self._describe(failure),
                                         "warnings": self._abandon(candidate, before)})
        storage_provenance = prepared.pop("storage_provenance", None)
        try:
            self.state.begin(request_id, candidate, storage_provenance=storage_provenance)
        except StateError as error:
            warnings = [] if self._journal_present() else self._abandon(candidate, before)
            return Outcome("failed", 1, {"error": "journal_unavailable", "message": str(error),
                                         "warnings": warnings})
        probes: dict = {}
        try:
            self._advance("runtime-changing")
            self._start_runtime(candidate, storage_provenance, state=self.state)
            probes["local_ready"] = self.probes.wait_ready(
                self.registration, candidate, alive=lambda: self.runtime.is_running(self.registration, candidate))
            self._advance("runtime-ready")
            self._advance("routing-changing")
            routed = self.routes.apply(self.registration)
            probes["route_changed"] = routed.changed
            probes["proxy_routing"] = self.probes.routing(self.registration)
            if probes["proxy_routing"] is None:
                probes["warning"] = ("Caddy's admin API could not be read, so the active routing was not verified; "
                                     "run `shiplord doctor --server <alias> --deep`")
            if probes["proxy_routing"] is False:
                raise _StepFailure("the active Caddy configuration does not route the application's hostnames as "
                                   "rendered", "routing")
            self._advance("routing-ready")
        except (RuntimeFailure, ProbeFailure, RoutingError, _StepFailure, StateError) as failure:
            if isinstance(failure, RuntimeFailure) and failure.intervention_required:
                # The outgoing process was signalled and may still be draining: restoring would restart or remove it.
                return self._intervention(failure, probes)
            if restart:
                return self._restart_failed(failure, probes, candidate)
            return self._restore(failure, probes, candidate, before)
        try:
            committed = self.state.record_commit()
            self.state.clear_after_reconciliation()
        except StateError as error:
            return Outcome("intervention_required", 6, {"error": "commit_unconfirmed", "message": str(error),
                                                       "release": identity(candidate)})
        probes["https"] = self.probes.https(self.registration, candidate)
        probes["dns"] = self.probes.dns(self.registration)
        warnings = self._retire(before, committed)
        return Outcome("succeeded", 0, {"release": identity(candidate), "previous": identity(committed["previous"]),
                                        "image": prepared, "probes": probes, "warnings": warnings, **self._shutdown_report()})

    def _validate_budget(self, candidate: dict, outgoing: dict | None) -> None:
        if candidate["artifact"]["kind"] != "docker":
            return
        explicit = any(key in candidate["configuration"]["deploy"]
                       for key in ("shutdown_timeout_seconds", "shutdown_timeout_action"))
        if outgoing is not None:
            explicit = explicit or any(key in outgoing["configuration"]["deploy"]
                                       for key in ("shutdown_timeout_seconds", "shutdown_timeout_action"))
        if not explicit:
            return  # preserve the existing bounds for releases that predate shutdown policies
        try:
            check_budget(candidate["configuration"], outgoing["configuration"] if outgoing else None)
        except ShutdownError as error:
            raise StateError(str(error)) from None

    def _shutdown_report(self) -> dict:
        report = getattr(self.runtime, "stop_report", None)
        return {"shutdown": list(report)} if report else {}

    def _intervention(self, failure: Exception, probes: dict) -> Outcome:
        """Retain the journal: the stop attempt cannot be retracted, so only a verified recovery may end it."""
        recovery = "run `shiplord recover` once the application has exited"
        if getattr(failure, "kind", "") == "shutdown_timeout":
            recovery += ", or `shiplord recover --force-stop` to kill it"
        return Outcome("intervention_required", 6, {"error": "intervention_required", **self._describe(failure),
                                                     "probes": probes, **self._shutdown_report(),
                                                     "recovery": recovery})

    def _advance(self, phase: str) -> None:
        self.progress(phase, {})
        self.state.advance(phase)

    def _start_runtime(self, release: dict, storage_provenance: dict | None = None, *, state=None) -> None:
        start_with_state = getattr(self.runtime, "start_with_state", None)
        if start_with_state is not None:
            start_with_state(self.registration, release, state or self.state, storage_provenance)
            return
        if storage_provenance is not None:
            start_with_provenance = getattr(self.runtime, "start_with_provenance", None)
            if start_with_provenance is not None:
                start_with_provenance(self.registration, release, storage_provenance)
                return
        self.runtime.start(self.registration, release)

    def _retire(self, before: dict, after: dict) -> list[str]:
        """After success, drop the resource of the release that left the two-release retention window.

        The window is the state this transaction committed: a redeploy of the current release keeps its previous
        release, so that release's resource stays even though ``before["previous"]`` names it.
        """
        dropped = before["previous"]
        if dropped is None or self._shared_resource(dropped, [after["current"], after["previous"]]):
            return []  # never remove a resource a retained release still uses
        try:
            return self.runtime.discard(self.registration, dropped)
        except RuntimeFailure as failure:
            return [str(failure)]

    def _reconcile(self, target: dict | None, *, route: bool) -> None:
        """Make the runtime and routing match ``target`` (None means no release at all)."""
        journal = self.state.read_journal()
        storage_provenance = None if journal is None else journal.get("storage_provenance")
        if target is None:
            stop_with_state = getattr(self.runtime, "stop_with_state", None)
            if stop_with_state is not None:
                stop_with_state(self.registration, self.state)
            else:
                self.runtime.stop(self.registration)
            if route:
                self.routes.reconcile(self.app, None)
            return
        if (journal is None or journal.get("stop") is None) and getattr(
                self.runtime, "stop_in_progress", lambda registration: False)(self.registration):
            # A signalled process is still draining. Declaring the journal reconciled (or recreating the container) would
            # hide or repeat a legacy stop attempt that predates durable stop intent.
            raise RuntimeFailure("a shutdown is still in progress for the application", "stop", intervention_required=True,
                                 kind="shutdown_in_progress")
        stop_pending = journal is not None and journal.get("stop") is not None
        if stop_pending or not (self.runtime.is_running(self.registration, target)
                                and self.probes.ready_once(self.registration, target)):
            self._start_runtime(target, storage_provenance, state=self.state)
            self.probes.wait_ready(self.registration, target,
                                   alive=lambda: self.runtime.is_running(self.registration, target))
        if route:
            self.routes.reconcile(self.app, self.registration)

    def _abandon(self, candidate: dict, before: dict) -> list[str]:
        """Remove what a failed candidate left on the host, unless a retained release uses the same resource."""
        if self._shared_resource(candidate, [before["current"], before["previous"]]):
            return []
        try:
            return self.runtime.discard(self.registration, candidate)
        except RuntimeFailure as failure:
            return [str(failure)]

    def _capture_candidate_logs(self, candidate: dict) -> dict:
        """The failed candidate's last log lines, read before the restore removes its container.

        A candidate with no container reports nothing. A capture that fails is a note in the detail, never a restore
        failure: a rollback that restored service must still report that result.
        """
        read = getattr(self.runtime, "release_logs", None)
        if read is None or candidate["artifact"]["kind"] != "docker":
            return {}
        captured = {"tail": CANDIDATE_LOG_LINES, "max_bytes": CANDIDATE_LOG_BYTES}
        try:
            output = read(self.registration, candidate, CANDIDATE_LOG_LINES, max_bytes=CANDIDATE_LOG_BYTES)
        except RuntimeFailure as failure:
            return {"candidate_logs": {**captured, "error": str(failure)}}
        if output is None:
            return {}
        return {"candidate_logs": {**captured, "output": output}}

    @staticmethod
    def _shared_resource(release: dict, retained: list[dict | None]) -> bool:
        """Whether discarding ``release`` would remove a resource one of the retained releases still uses."""
        if release["artifact"]["kind"] == "native":
            # A native release owns a directory named for its release ID: the same binary under another commit is a
            # separate directory, so the artifact comparison would leave it behind.
            return any(other is not None and release_id(other) == release_id(release) for other in retained)
        return any(other is not None and other["artifact"].get("image") == release["artifact"].get("image")
                   for other in retained)

    def _journal_present(self) -> bool:
        """Whether a journal record may reference the candidate; an unreadable journal counts as present."""
        try:
            return self.state.read_journal() is not None
        except StateError:
            return True

    def _restore(self, failure: Exception, probes: dict, candidate: dict, before: dict) -> Outcome:
        """Return to the last committed release; clear the journal only after verifying that."""
        failed = {"error": "deployment_failed", **self._describe(failure), "probes": probes}
        # The restore stops and removes the candidate's container, so its crash output must be read before that.
        failed.update(self._capture_candidate_logs(candidate))
        try:
            journal = self.state.read_journal()
            target = self.state.reconciliation_target()
            routed = journal is not None and journal["phase"] in ("routing-changing", "routing-ready")
            self._reconcile(target, route=routed)
            self.state.clear_after_reconciliation()
        except (RuntimeFailure, ProbeFailure, RoutingError, _StepFailure, StateError) as restore_failure:
            failed["restore_error"] = self._describe(restore_failure)
            return Outcome("intervention_required", 6, failed)
        failed["restored_release"] = identity(target)
        failed["warnings"] = self._abandon(candidate, before)  # only after a verified restore: never on uncertainty
        if target is None:
            return Outcome("failed", 1, failed)
        return Outcome("rolled_back", 5, failed)

    def _restart_failed(self, failure: Exception, probes: dict, candidate: dict) -> Outcome:
        """A restart that did not come back keeps its journal and asks for a person.

        Restoring the "previous" release would run the same environment file that just failed, so reporting
        ``rolled_back`` would claim a service restoration that did not happen. The runtime may already have been
        replaced, so the journal stays until a verified recovery.
        """
        failed = {"error": "restart_failed", **self._describe(failure), "probes": probes}
        failed.update(self._capture_candidate_logs(candidate))
        failed.update(self._shutdown_report())
        failed["recovery"] = ("the application did not come back with the new environment; fix the value and run "
                              "`shiplord recover`")
        return Outcome("intervention_required", 6, failed)

    @staticmethod
    def _describe(failure: Exception) -> dict:
        info = {"message": str(failure)}
        for attribute in ("phase", "kind"):
            if getattr(failure, attribute, None):
                info[attribute] = getattr(failure, attribute)
        if getattr(failure, "detail", ""):
            info["detail"] = failure.detail
        if getattr(failure, "intervention_required", False):
            info["intervention_required"] = True
        return info
