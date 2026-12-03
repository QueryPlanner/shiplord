"""Root-only administration entry point (``sudo shiplord-admin``).

The request is one protocol frame on stdin and the response one frame on stdout. Nothing
travels in argv, which any local user can read through ``ps``, so requests may carry
secrets. Deployment accounts must never reach this entry point; it refuses callers whose
sudo identity is a registered deployment account, in addition to the sudo policy.
"""

from __future__ import annotations

import os
import sys
from typing import BinaryIO

from .framing import read_frame, write_frame
from .layout import Layout
from .manifest import ManifestError
from .protocol import ADMIN_ACTIONS, ADMIN_HOSTWIDE_ACTIONS, PROTOCOL_VERSION, ProtocolError, validate_request
from .serverdoctor import application_inventory, server_doctor
from .provision import (ProvisionError, deprovision, manage_environment, manage_key, manage_owner_registry,
                        manage_registry, provision)
from .registry import Registry
from .retire import make_retirer
from .release_state import HostLock, StateError
from .routing import RouteManager, RoutingError, SubprocessCaddy
from .system import HostSystem, System
from .uninstall import UninstallError, UninstallRefused, uninstall


class AdminDenied(Exception):
    """The caller is not allowed to administer the host."""


# Enumerated deliberately: an action that changes host state must take the host lock, so a new action is mutating
# unless it is listed here. Read-only actions never take it, so a slow deploy cannot block an operator diagnosing one.
READ_ONLY_ACTIONS = frozenset({"doctor", "apps"})


def parse_request(message: object) -> dict:
    request = validate_request(message, require_compatible=False, actions=ADMIN_ACTIONS)
    hostwide = request["action"] in ADMIN_HOSTWIDE_ACTIONS
    if request["commit"] is not None or (request["application_id"] is None) != hostwide:
        raise ProtocolError("invalid administration request")
    return request


def _check_caller(layout: Layout, lock: HostLock, environ: dict[str, str]) -> None:
    """Refuse registered deployment accounts, in addition to the sudo policy that already excludes them."""
    uid = environ.get("SUDO_UID")
    if uid is None:
        return
    descriptor = os.open(layout.registrations, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if any(str(record["deployment_uid"]) == uid for record in Registry(descriptor, lock).list()):
            raise AdminDenied("deployment accounts cannot administer the host")
    finally:
        os.close(descriptor)


def handle(request: dict, layout: Layout, system: System, lock: HostLock) -> dict:
    """Run one validated administration request. A read-only action takes no host lock; the caller holds it otherwise."""
    app, args, action = request["application_id"], request["arguments"], request["action"]
    if action == "doctor":
        if args:
            raise ProtocolError("unknown arguments")
        return server_doctor(layout, system, lock)
    if action == "apps":
        if args:
            raise ProtocolError("unknown arguments")
        return application_inventory(layout, lock)
    if action == "uninstall":
        if set(args) - {"force"}:
            raise ProtocolError("unknown arguments")
        force = args.get("force", False)
        if not isinstance(force, bool):
            raise ProtocolError("force must be true or false")
        return uninstall(layout, system, lock, SubprocessCaddy(), force=force)
    if action == "server_registry":
        if set(args) - {"operation", "registry", "owner", "username", "token"}:
            raise ProtocolError("unknown arguments")
        return manage_owner_registry(layout, args.get("operation"), registry=args.get("registry"),
                                     owner=args.get("owner"), username=args.get("username"), token=args.get("token"))
    allowed = {"provision": {"runtime", "api_domain", "hostnames", "image_repository", "public_key", "key_label",
                             "max_memory_mb", "update"},
               "keys": {"operation", "label", "public_key"},
               "environment": {"operation", "text", "key", "value", "bytes", "encoding", "if_missing"},
               "registry": {"operation", "registry", "username", "token"},
               "deprovision": {"retire"}}[action]
    if set(args) - allowed:
        raise ProtocolError("unknown arguments")
    if action == "provision":
        required = {"runtime", "api_domain", "image_repository", "public_key", "key_label"}
        if not required <= set(args) or set(args) - required - {"hostnames", "max_memory_mb", "update"}:
            raise ProtocolError("missing arguments")
        if "update" in args and args["update"] is not True:
            raise ProtocolError("update must be true")
        extra = {key: args[key] for key in ("hostnames", "max_memory_mb", "update") if key in args}
        apply_route = None
        if extra.get("update") is True:
            def apply_route(registration: dict):
                try:
                    return RouteManager(layout.caddy_root, lock, SubprocessCaddy()).apply(registration)
                except RoutingError as error:
                    raise ProvisionError(f"could not change the public route: {error}") from None
        return provision(layout, system, lock, application_id=app, runtime=args["runtime"], **extra,
                         api_domain=args["api_domain"], image_repository=args["image_repository"],
                         public_key=args["public_key"], key_label=args["key_label"], apply_route=apply_route)
    if action == "keys":
        return manage_key(layout, app, args.get("operation"), label=args.get("label"),
                          public_key=args.get("public_key"))
    if action == "registry":
        return manage_registry(layout, app, args.get("operation"), registry=args.get("registry"),
                               username=args.get("username"), token=args.get("token"))
    if action == "environment":
        return manage_environment(layout, app, args.get("operation"), text=args.get("text"),
                                  key=args.get("key"), value=args.get("value"), nbytes=args.get("bytes"),
                                  encoding=args.get("encoding", "hex"), if_missing=args.get("if_missing", False))
    retire = None
    if args.get("retire") is True:
        retire = make_retirer(layout, system, lock, SubprocessCaddy())
    elif "retire" in args:
        raise ProtocolError("retire must be true")
    return deprovision(layout, system, lock, app, retire=retire)


def run(message: object, layout: Layout, system: System, environ: dict[str, str]) -> tuple[dict, int]:
    request_id = None
    try:
        request = parse_request(message)
        request_id = request["request_id"]
        if request["version"] != PROTOCOL_VERSION:
            return {"status": "incompatible", "request_id": request_id, "supported_versions": [PROTOCOL_VERSION]}, 4
        descriptor = os.open(layout.var, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            lock = HostLock(descriptor)
            _check_caller(layout, lock, environ)  # a read of the registry: it needs no lock either
            if request["action"] in READ_ONLY_ACTIONS:
                result = handle(request, layout, system, lock)
            else:
                with lock.acquire():
                    result = handle(request, layout, system, lock)
        finally:
            os.close(descriptor)
        return {"status": "ok", "request_id": request_id, "result": result}, 0
    except AdminDenied:
        return {"status": "error", "request_id": request_id, "error": "denied"}, 3
    except (ProtocolError, ManifestError):
        return {"status": "error", "request_id": request_id, "error": "invalid_request"}, 2
    except UninstallRefused as error:
        return {"status": "error", "request_id": request_id, "error": "rejected", "message": str(error)}, 2
    except (UninstallError, ProvisionError, StateError, OSError) as error:
        message = (str(error) if isinstance(error, (UninstallError, ProvisionError, StateError))
                   else "host operation failed")
        return {"status": "error", "request_id": request_id, "error": "failed", "message": message}, 1


def serve(source: BinaryIO, destination: BinaryIO, layout: Layout, system: System, environ: dict[str, str]) -> int:
    try:
        message = read_frame(source)
        if source.read(1):
            raise ProtocolError("unexpected trailing input")
    except ProtocolError:
        response, code = {"status": "error", "request_id": None, "error": "invalid_request"}, 2
    else:
        response, code = run(message, layout, system, environ)
    try:
        write_frame(destination, response)
        destination.flush()
    except (ProtocolError, OSError):
        return 1
    return code


def main() -> None:
    if len(sys.argv) != 1:
        raise SystemExit(2)
    if os.geteuid() != 0:
        write_frame(sys.stdout.buffer, {"status": "error", "request_id": None, "error": "denied"})
        sys.stdout.buffer.flush()
        raise SystemExit(3)
    raise SystemExit(serve(sys.stdin.buffer, sys.stdout.buffer, Layout(), HostSystem(), dict(os.environ)))


if __name__ == "__main__":
    main()
