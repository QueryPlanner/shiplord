"""Offline machine-readable CLI guide and schema for coding agents.

Introspects the registered Typer command tree directly so command names, options, and arguments
cannot drift silently from ``shiplord.cli``. Runs strictly offline without touching SSH, git,
or the filesystem.
"""

from __future__ import annotations

from typing import Any

import typer

from . import __version__
from .protocol import PROTOCOL_VERSION

VALID_AUTH_SCOPES = frozenset({"local", "app", "admin"})

AUTH_SCOPES: dict[str, str] = {
    "agent-guide": "local",
    "apps": "admin",
    "backup": "app",
    "configure": "local",
    "deploy": "app",
    "deprovision": "admin",
    "doctor": "app",
    "env clear": "admin",
    "env diff": "app",
    "env generate": "admin",
    "env keys": "app",
    "env set": "admin",
    "env unset": "admin",
    "github check-ci": "local",
    "github check-pins": "local",
    "github rotate-key": "admin",
    "github setup": "admin",
    "github status": "local",
    "init": "local",
    "keys add": "admin",
    "keys list": "app",
    "keys remove": "admin",
    "logs": "app",
    "plan": "app",
    "provision": "admin",
    "recover": "app",
    "registry login": "admin",
    "registry logout": "admin",
    "registry status": "app",
    "release": "app",
    "restart": "app",
    "restore": "app",
    "rollback": "app",
    "server add": "local",
    "server bootstrap": "admin",
    "server list": "local",
    "server registry login": "admin",
    "server registry logout": "admin",
    "server registry status": "admin",
    "server remove": "local",
    "server rename": "local",
    "server uninstall": "admin",
    "setup": "admin",
    "status": "app",
}

EXIT_CODES: dict[str, dict[str, str]] = {
    "0": {
        "meaning": "succeeded, unchanged, or already_applied",
        "next_action": "Proceed or report the deployed commit, artifact, and URL.",
    },
    "1": {
        "meaning": "refused or failed without changing the running release (e.g. stale_release, "
                   "recovery_required, prepare_failed, dirty tree)",
        "next_action": "Inspect the JSON error (or dirty_paths / recovery_required) and fix the cause; "
                       "ask before --allow-older.",
    },
    "2": {
        "meaning": "invalid input or manifest rejected before host side effects",
        "next_action": "Fix the flags, arguments, or ship.toml; do not retry unchanged.",
    },
    "3": {
        "meaning": "missing prerequisite, SSH access failure, or sudo authorization_required",
        "next_action": "Run `shiplord doctor --json`; if error_code is authorization_required, hand off "
                       "the emitted next_command to the user (or enable --allow-agent-admin once).",
    },
    "4": {
        "meaning": "incompatible protocol or missing server helper feature",
        "next_action": "Upgrade the server helper with `shiplord server bootstrap <alias>` and retry.",
    },
    "5": {
        "meaning": "rolled_back; the candidate failed and the previous release is serving",
        "next_action": "Treat as a failed deploy, inspect logs, fix the release, and redeploy.",
    },
    "6": {
        "meaning": "intervention_required or interrupted transaction",
        "next_action": "Run `shiplord recover`; if recover also exits 6, stop and report to the operator.",
    },
}

AUTH_SCOPE_DESCRIPTIONS: dict[str, str] = {
    "local": "Local files, local tools, or GitHub CLI only; never requires SSH to the server.",
    "app": "Uses the per-application ship-<app> forced-command SSH account (HelperClient); never requires sudo.",
    "admin": "Uses the administrator SSH login and sudo /usr/local/sbin/shiplord-admin (AdminClient). "
             "Non-interactive agents need `shiplord server bootstrap <alias> --allow-agent-admin`, or can hand "
             "off the secret-redacted `next_command` emitted on exit 3 `authorization_required`.",
}

WORKFLOWS: dict[str, list[str]] = {
    "preflight": [
        "shiplord doctor --local --json",
        "shiplord doctor --server <alias> --json",
        "shiplord doctor --json",
    ],
    "google_adk": [
        "shiplord init <app> --template google-adk",
        "shiplord configure --server <alias> --api-domain <domain> --frontend <origin> --image-repository <owner/repo>",
        "shiplord setup --skip-ci --env-file .env.production --json",
        "shiplord release --json",
    ],
    "generic_docker": [
        "shiplord configure --template generic --server <alias> --api-domain <domain> --no-frontend "
        "--container-port 8080 --health-path /health",
        "shiplord provision --image-repository ghcr.io/<owner>/<repo> --json",
        "shiplord env generate APP_SECRET --if-missing --json",
        "shiplord release --json",
    ],
    "direct_docker": [
        "shiplord configure --template generic --server <alias> --api-domain <domain> --no-frontend",
        "shiplord provision --image-repository ghcr.io/<owner>/<repo> --json",
        "shiplord release --direct --json",
    ],
    "native": [
        "shiplord configure --runtime native --server <alias> --api-domain <domain> --no-frontend",
        "shiplord provision --json",
        "shiplord deploy --binary ./dist/<app> --commit <40-hex-sha> --json",
    ],
}


def _walk_commands(command: Any, prefix: tuple[str, ...] = ()) -> list[tuple[str, Any]]:
    subcommands = getattr(command, "commands", None)
    if subcommands:
        entries: list[tuple[str, Any]] = []
        for name in sorted(subcommands):
            entries.extend(_walk_commands(subcommands[name], (*prefix, name)))
        return entries
    return [(" ".join(prefix), command)]


def _describe_command(name: str, command: Any) -> dict[str, Any]:
    options: list[str] = []
    arguments: list[str] = []
    for param in getattr(command, "params", ()):
        if getattr(param, "param_type_name", None) == "argument":
            arguments.append(param.human_readable_name)
        elif getattr(param, "opts", None):
            options.append(max(param.opts, key=len))
    summary = (getattr(command, "help", None) or "").strip().splitlines()[0] if getattr(command, "help", None) else ""
    return {
        "name": name,
        "summary": summary,
        "auth_scope": AUTH_SCOPES[name],
        "arguments": arguments,
        "options": options,
    }


def build_guide(app: typer.Typer) -> dict[str, Any]:
    """Build the complete offline agent guide from the registered Typer application."""
    root = typer.main.get_command(app)
    discovered = _walk_commands(root)
    names = {name for name, _command in discovered}
    missing = sorted(names - set(AUTH_SCOPES))
    extra = sorted(set(AUTH_SCOPES) - names)
    if missing or extra:
        raise RuntimeError(f"agent_guide AUTH_SCOPES drift: missing={missing}, extra={extra}")
    return {
        "ok": True,
        "version": __version__,
        "protocol_version": PROTOCOL_VERSION,
        "exit_codes": EXIT_CODES,
        "auth_scopes": AUTH_SCOPE_DESCRIPTIONS,
        "workflows": WORKFLOWS,
        "commands": [_describe_command(name, cmd) for name, cmd in discovered],
    }
