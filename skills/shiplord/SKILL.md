---
name: shiplord
description: Use when configuring, provisioning, managing secrets or registries, diagnosing, deploying, rolling back, or recovering applications on a Linux server with the shiplord CLI.
---

# Shiplord Agent Skill

Use `shiplord` commands only. Never SSH directly to the server to run Docker, systemctl, Caddy, or sudo, and never edit `/etc/shiplord`, `/etc/caddy/ship`, or `/opt/shiplord`.

Always pass `--json` when parsing command results programmatically. Query the installed binary's exact commands and options offline before guessing flags:

```sh
shiplord agent-guide --json
```

## 1. Preflight Before Changing Anything

Run read-only diagnostics first:

```sh
shiplord doctor --local --json
shiplord doctor --server <alias> --json
shiplord doctor --json
```

Check these JSON fields:
- `doctor --local --json`: `checks.ssh`, `checks.git`, `checks.gh`, `checks.docker`, `checks.docker_buildx`, `checks.docker_registries` (hostnames only).
- `doctor --server <alias> --json`: `helper_version`, `helper_upgrade_recommended` (upgrade with `shiplord server bootstrap <alias>`), `capabilities`, and `admin_noninteractive`.
- `doctor --json` (inside an app repo): `provisioned`, `helper_upgrade_recommended`, `env_key_count`, and `registry_configured`.

## 2. Auth Boundaries (`local` vs `app` vs `admin`)

- **`local`**: `init`, `configure`, `agent-guide`, `server add/list/remove/rename`, `github check-ci/check-pins/status`. No SSH or sudo.
- **`app`** (`HelperClient`, `ship-<app>` forced command, no sudo): `plan`, `deploy`, `release`, `status`, `logs`, `restart`, `rollback`, `recover`, `backup`, `restore`, `doctor`, `env keys`, `env diff`, `registry status`, `keys list`.
- **`admin`** (`AdminClient`, admin SSH + `sudo /usr/local/sbin/shiplord-admin`): `server bootstrap`, `server uninstall`, `server registry login/status/logout`, `apps`, `provision`, `deprovision`, `env set/unset/clear/generate`, `registry login/logout`, `keys add/remove`, `github setup/rotate-key`, `setup`.

If an admin command exits `3` with `"error_code": "authorization_required"`:
- Present the JSON payload's `next_command` directly to the user to run in their terminal (it is already secret-redacted).
- For repeated autonomous onboarding, the operator can enable scoped passwordless `shiplord-admin` once:

```sh
shiplord server bootstrap <alias> --allow-agent-admin
```

- Or hand off local onboarding in one terminal command with `shiplord setup --skip-ci`.

## 3. Onboarding & Release Workflows

### `google-adk` (Docker)

```sh
shiplord init <app> --template google-adk
shiplord configure --server <alias> --api-domain <domain> --frontend <origin> --image-repository <owner/repo>
shiplord setup --skip-ci --env-file .env.production --json
shiplord release --json
```

### `generic` Docker (with registry or CI)

```sh
shiplord configure --template generic --server <alias> --api-domain <domain> --no-frontend --container-port 8080 --health-path /health --storage-path /data --readiness-timeout 120 --shutdown-timeout 30 --shutdown-action force
shiplord provision --image-repository ghcr.io/<owner>/<repo> --json
shiplord github setup --repo <owner/repo> --github-user <account> --json
shiplord release --json
```

### Registry-Free Direct Docker Deploy (`--direct` / `--image-archive`)

When no container registry login is configured, build locally and stream the image archive over SSH:

```sh
shiplord release --direct --json
shiplord deploy --image-archive ./image.tar.gz --commit <40-hex-sha> --json
```

### `native` Linux Binary

```sh
shiplord configure --runtime native --server <alias> --api-domain <domain> --no-frontend
shiplord provision --json
shiplord deploy --binary ./dist/<app> --commit <40-hex-sha> --json
```

### Clean-Tree Refusals on `release`

If `shiplord release` refuses a dirty tree, inspect `dirty_paths` and `dirty_count` in the JSON output. Tracked edits must be committed; untracked local scratch files may be bypassed explicitly with:

```sh
shiplord release --allow-untracked --json
```

## 4. Secrets & Registry Credentials

Never put secret values in `ship.toml`, git commits, logs, or echo output.

- Generate high-entropy secrets server-side (value is never returned):

```sh
shiplord env generate APP_SECRET --bytes 32 --encoding hex --if-missing --json
```

- Upload environment files or inspect key names without values:

```sh
shiplord env diff --from-file .env.production --json
shiplord env set --from-file .env.production --json
shiplord env keys --json
shiplord restart --json
```

- Configure private registry pull logins (per-app or owner-scoped default):

```sh
shiplord registry login --from-gh --github-user <account> --json
shiplord registry login --username <user> --token-file <path> --json
shiplord server registry login <alias> --owner <org> --username <user> --token-file <path> --json
shiplord server registry status <alias> --json
```

## 5. Exit-Code Contract (`0`–`6`)

| Exit | Meaning | Agent Action |
| --- | --- | --- |
| `0` | `succeeded`, `unchanged`, `already_applied` | Done. Report `release.commit`, `release.artifact`, and `url`. |
| `1` | Refused or failed without changing live release (`stale_release`, `recovery_required`, `prepare_failed`, dirty tree) | Inspect JSON error (`dirty_paths`, etc.). Never force `--allow-older` without asking. |
| `2` | `invalid_request` / bad flags or `ship.toml` | Fix input; do not retry unchanged. |
| `3` | Missing prerequisite, SSH error, or `authorization_required` | Run `shiplord doctor --json`; hand off `next_command` when `authorization_required`. |
| `4` | Incompatible protocol or missing helper feature | Run `shiplord server bootstrap <alias>` to upgrade the helper. |
| `5` | `rolled_back` (candidate failed, previous release serving) | Treat as failure; inspect `shiplord logs --tail 100 --json`. |
| `6` | `intervention_required` / `interrupted` | Run `shiplord recover --json`; if it still exits `6`, stop and escalate. |

Never claim a release is live unless `deploy` or `release` exited `0`.
