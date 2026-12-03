from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from shiplord import cli, setup
from shiplord.client import ClientError
from shiplord.commands import CommandError
from shiplord.environment import parse_environment
from shiplord.manifest import load_manifest

TOKEN = "throwaway-fixture-token"  # not a credential: the fake host never contacts a registry
ENVIRONMENT = "EXAMPLE_SETTING=placeholder\n"
TOOLING_REF = "cd" * 20


class FakeHost:
    """A fake server and GitHub behind the operations the real setup steps call.

    It records what each step did, and answers the read-only observations setup uses to decide whether a step is
    already complete. Nothing here opens a connection or runs a command.
    """

    def __init__(self, project: Path):
        self.project = project
        self.calls: list[str] = []
        self.provisioned: set[str] = set()
        self.environment: dict[str, str] = {}
        self.registries: list[dict[str, str]] = []
        self.github_done = False
        self.ci_ok = True
        self.fail: dict[str, Exception] = {}

    def _maybe_fail(self, step: str) -> None:
        if step in self.fail:
            raise self.fail[step]

    def server_applications(self, admin):
        self.calls.append("provision (check)")
        self._maybe_fail("inventory")
        return 0, {"ok": True, "applications": [{"application": name} for name in sorted(self.provisioned)]}

    def provision_application(self, manifest, admin, **options):
        self._maybe_fail("provision")
        self.calls.append("provision")
        self.provision_options = options
        self.provisioned.add(manifest["name"])
        return 0, {"ok": True, "deployment_user": f"ship-{manifest['name']}", "key_label": "local-fixture"}

    def set_environment(self, manifest, admin, operation, text=None):
        if operation == "keys":
            self.calls.append("environment (check)")
            return 0, {"ok": True, "keys": sorted(self.environment)}
        self._maybe_fail("environment")
        self.calls.append("environment")
        self.environment = parse_environment(text or "")
        return 0, {"ok": True, "keys": sorted(self.environment)}

    def registry_other(self, manifest, admin, operation, registry="ghcr.io"):
        self.calls.append("registry (check)")
        return 0, {"ok": True, "registries": list(self.registries)}

    def registry_login(self, manifest, admin, *, registry, username, token):
        self._maybe_fail("registry")
        self.calls.append("registry")
        self.registries = [{"registry": registry, "username": username}]
        return 0, {"ok": True, "registries": list(self.registries)}

    def github_setup(self, manifest, repository, **options):
        self._maybe_fail("github")
        self.calls.append("github")
        self.github_done = True
        text = (self.project / "ship.toml").read_text(encoding="utf-8")
        if "[github]" not in text:
            with (self.project / "ship.toml").open("a", encoding="utf-8") as file:
                file.write(f'\n[github]\nrepository = "{repository}"\ndeployment_branch = "main"\n')
        return {"ok": True, "repository": repository, "steps": {}}

    def setup_complete(self, manifest, *, project, repository, home=None):
        return self.github_done and manifest.get("github", {}).get("repository") == repository

    def check_ci(self, manifest, **options):
        self._maybe_fail("check-ci")
        assert "github" in manifest, "the manifest was not reloaded after github setup"
        self.calls.append("check-ci")
        if self.ci_ok:
            return 0, {"ok": True, "run": "https://github.com/Example/orders/actions/runs/1"}
        return 1, {"ok": False, "run": "https://github.com/Example/orders/actions/runs/2",
                   "error": "the CI key was refused", "hint": "run `shiplord github status --check-server`"}

    def patches(self):
        return [patch("shiplord.commands.server_applications", side_effect=self.server_applications),
                patch("shiplord.commands.provision_application", side_effect=self.provision_application),
                patch("shiplord.commands.set_environment", side_effect=self.set_environment),
                patch("shiplord.commands.registry_other", side_effect=self.registry_other),
                patch("shiplord.commands.registry_login", side_effect=self.registry_login),
                patch("shiplord.github.github_setup", side_effect=self.github_setup),
                patch("shiplord.github.tailscale_credential", return_value=None),
                patch("shiplord.github.setup_complete", side_effect=self.setup_complete),
                patch("shiplord.github.check_ci", side_effect=self.check_ci)]


class FakeHostSequenceTests(unittest.TestCase):
    """Drive the whole `shiplord setup` sequence against the fake host, through the real CLI wiring."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.project = root / "orders"
        self.project.mkdir()
        config = root / "config"
        servers = config / "shiplord" / "servers"
        servers.mkdir(parents=True, mode=0o700)
        for path in (config, servers.parent, servers):
            path.chmod(0o700)
        (servers / "production.json").write_text(json.dumps({"schema_version": 1, "alias": "production",
                                                             "ssh": "admin@example.com"}))
        (servers / "production.json").chmod(0o600)
        self.env = dict(os.environ, XDG_CONFIG_HOME=str(config))
        (self.project / ".env.production").write_text(ENVIRONMENT)
        (self.project / ".env.bad").write_text("NOT A VARIABLE\n")
        (self.project / ".env.empty").write_text("# nothing here\n")
        (self.project / "token").write_text(TOKEN + "\n")
        self.host = FakeHost(self.project)
        current = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, current)

    def run_setup(self, *extra: str, environment: bool = True, registry: bool = True):
        arguments = ["setup", "--server", "production", "--api-domain", "api.example.com", "--no-frontend",
                     "--name", "orders"]
        if environment:
            arguments += ["--env-file", ".env.production"]
        if registry:
            arguments += ["--registry-username", "bot", "--token-file", "token"]
        arguments += ["--repo", "Example/orders", "--tooling-ref", TOOLING_REF]
        with ExitStack() as stack:
            for patcher in self.host.patches():
                stack.enter_context(patcher)
            return CliRunner().invoke(cli.app, [*arguments, *extra], env=self.env)

    def statuses(self, result) -> list[str]:
        return [item["status"] for item in json.loads(result.stdout)["steps"]]

    def ran(self) -> list[str]:
        """The steps that changed the host, without the read-only observations that decided to run them."""
        return [call for call in self.host.calls if not call.endswith("(check)")]

    def test_the_whole_sequence_runs_in_order_against_the_fake_host(self):
        result = self.run_setup("--json")
        self.assertEqual(result.exit_code, 0, result.output)
        data = json.loads(result.stdout)
        self.assertEqual([item["step"] for item in data["steps"]], list(setup.STEP_ORDER))
        self.assertEqual(self.statuses(result), ["ran"] * len(setup.STEP_ORDER))
        self.assertEqual(self.ran(), ["provision", "environment", "registry", "github", "check-ci"])
        self.assertEqual(data["resumed_at"], "configure")
        self.assertEqual(data["application"], "orders")
        self.assertEqual(self.host.provision_options["image_repository"], "ghcr.io/example/orders")
        self.assertEqual(load_manifest(self.project / "ship.toml")["github"]["repository"], "Example/orders")
        self.assertEqual(self.host.environment, {"EXAMPLE_SETTING": "placeholder"})
        self.assertEqual(self.host.registries, [{"registry": "ghcr.io", "username": "bot"}])
        self.assertNotIn(TOKEN, result.stdout)

    def test_a_second_run_resumes_at_the_first_incomplete_step(self):
        self.assertEqual(self.run_setup("--json").exit_code, 0)
        self.host.calls.clear()
        second = self.run_setup("--json")
        self.assertEqual(second.exit_code, 0, second.output)
        self.assertEqual(self.statuses(second), ["already complete"] * (len(setup.STEP_ORDER) - 1) + ["ran"])
        self.assertEqual(self.ran(), ["check-ci"])
        self.assertEqual(json.loads(second.stdout)["resumed_at"], "check-ci")

    def test_a_failure_stops_the_sequence_and_the_next_run_continues_there(self):
        self.host.fail["provision"] = ClientError("the server refused the account", 3)
        failed = self.run_setup("--json")
        self.assertEqual(failed.exit_code, 3, failed.output)
        data = json.loads(failed.stdout)
        self.assertEqual(data["failed_step"], "provision")
        self.assertEqual(self.statuses(failed), ["ran", "failed"])
        self.assertNotIn("github", self.host.calls)
        self.host.fail.clear()
        self.host.calls.clear()
        resumed = self.run_setup("--json")
        self.assertEqual(resumed.exit_code, 0, resumed.output)
        self.assertEqual(self.statuses(resumed), ["already complete", "ran", "ran", "ran", "ran", "ran"])
        self.assertEqual(json.loads(resumed.stdout)["resumed_at"], "provision")
        self.assertEqual(self.ran()[0], "provision")

    def test_a_failed_final_check_exits_non_zero(self):
        self.host.ci_ok = False
        result = self.run_setup("--json")
        self.assertEqual(result.exit_code, 1, result.output)
        data = json.loads(result.stdout)
        self.assertEqual(data["failed_step"], "check-ci")
        self.assertEqual(self.statuses(result)[-1], "failed")
        self.assertIn("the CI key was refused", data["error"])
        self.assertEqual(data["steps"][-1]["result"]["hint"], "run `shiplord github status --check-server`")

    def test_env_and_registry_are_reported_as_not_requested_without_their_inputs(self):
        result = self.run_setup("--json", environment=False, registry=False)
        self.assertEqual(result.exit_code, 0, result.output)
        data = json.loads(result.stdout)
        by_name = {item["step"]: item for item in data["steps"]}
        self.assertEqual(by_name["environment"]["status"], "not requested")
        self.assertEqual(by_name["registry"]["status"], "not requested")
        self.assertNotIn("environment", self.host.calls)
        self.assertNotIn("registry", self.host.calls)
        self.assertEqual(self.host.environment, {})
        self.assertEqual(self.host.registries, [])

    def test_skip_ci_stops_after_the_local_steps(self):
        result = self.run_setup("--json", "--skip-ci")
        self.assertEqual(result.exit_code, 0, result.output)
        by_name = {item["step"]: item for item in json.loads(result.stdout)["steps"]}
        self.assertEqual((by_name["github"]["status"], by_name["check-ci"]["status"]),
                         ("not requested", "not requested"))
        self.assertNotIn("github", self.host.calls)
        self.assertNotIn("check-ci", self.host.calls)

    def test_an_image_repository_can_replace_the_one_derived_from_the_repository(self):
        result = self.run_setup("--json", "--image-repository", "ghcr.io/example/custom")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.host.provision_options["image_repository"], "ghcr.io/example/custom")

    def test_a_generic_application_runs_full_setup_including_ci_and_supports_skip_ci(self):
        result = self.run_setup("--json", "--template", "generic")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(load_manifest(self.project / "ship.toml")["template"], "generic")
        self.assertIn("github", self.host.calls)
        self.assertIn("check-ci", self.host.calls)

    def test_a_generic_application_runs_the_local_steps_with_skip_ci(self):
        result = self.run_setup("--json", "--skip-ci", "--template", "generic",
                                "--storage-path", "/data", "--readiness-timeout", "120",
                                "--shutdown-timeout", "90", "--shutdown-action", "fail")
        self.assertEqual(result.exit_code, 0, result.output)
        written = load_manifest(self.project / "ship.toml")
        self.assertEqual(written["template"], "generic")
        self.assertEqual(written["storage"]["container_path"], "/data")
        self.assertEqual((written["deploy"]["readiness_timeout_seconds"],
                          written["deploy"]["shutdown_timeout_seconds"],
                          written["deploy"]["shutdown_timeout_action"]),
                         (120, 90, "fail"))
        self.assertNotIn("github", self.host.calls)

    def test_rerun_repeats_the_repeatable_steps(self):
        self.assertEqual(self.run_setup("--json").exit_code, 0)
        self.host.calls.clear()
        again = self.run_setup("--json", "--rerun")
        self.assertEqual(again.exit_code, 0, again.output)
        self.assertEqual(self.statuses(again), ["already complete"] + ["ran"] * (len(setup.STEP_ORDER) - 1))
        self.assertEqual(self.ran(), ["provision", "environment", "registry", "github", "check-ci"])

    def test_bad_input_is_rejected_before_anything_is_written(self):
        base = ["setup", "--server", "production", "--api-domain", "api.example.com", "--no-frontend", "--name",
                "orders", "--tooling-ref", TOOLING_REF]
        cases = [
            ([*base, "--repo", "Example/orders", "--token-file", "token", "--json"], 2),
            ([*base, "--json"], 2),
            ([*base, "--repo", "Example/orders", "--env-file", "missing.env", "--json"], 2),
            ([*base, "--repo", "Example/orders", "--env-file", ".env.bad", "--json"], 2),
            ([*base, "--repo", "Example/orders", "--env-file", ".env.empty", "--json"], 2),
            ([*base, "--repo", "Example/orders", "--runtime", "native", "--json"], 2),
            ([*base, "--repo", "Example/orders", "--public-key", "missing.pub", "--json"], 3),
            ([*base, "--skip-ci", "--json"], 2),
        ]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                with ExitStack() as stack:
                    for patcher in self.host.patches():
                        stack.enter_context(patcher)
                    result = CliRunner().invoke(cli.app, arguments, env=self.env)
                self.assertEqual(result.exit_code, expected, result.output)
                self.assertFalse((self.project / "ship.toml").exists())
                self.assertEqual(self.host.calls, [])


class RunSetupTests(unittest.TestCase):
    """The sequencing itself, with injected steps: order, resume, skips, and failure."""

    def step(self, name, *, done=False, result=(0, {"ok": True}), error=None, skip_reason=None):
        calls = []

        def run():
            calls.append(name)
            if error is not None:
                raise error
            return result

        return setup.Step(name, run=run, done=lambda: done, skip_reason=skip_reason), calls

    def test_steps_run_in_order_and_completed_ones_are_skipped(self):
        first, first_calls = self.step("first", done=True)
        second, second_calls = self.step("second")
        third, third_calls = self.step("third")
        code, result = setup.run_setup([first, second, third])
        self.assertEqual(code, 0)
        self.assertEqual((first_calls, second_calls, third_calls), ([], ["second"], ["third"]))
        self.assertEqual([item["status"] for item in result["steps"]],
                         ["already complete", "ran", "ran"])
        self.assertEqual(result["resumed_at"], "second")

    def test_a_not_requested_step_does_not_count_as_resumed(self):
        skipped, skipped_calls = self.step("skipped", skip_reason="not asked for")
        ran, ran_calls = self.step("ran")
        code, result = setup.run_setup([skipped, ran])
        self.assertEqual(code, 0)
        self.assertEqual(skipped_calls, [])
        self.assertEqual(ran_calls, ["ran"])
        self.assertEqual(result["resumed_at"], "ran")
        self.assertEqual(result["steps"][0]["detail"], "not asked for")

    def test_an_unreadable_observation_runs_the_step_again(self):
        def done():
            raise ClientError("the server did not answer", 3)

        calls = []
        step = setup.Step("provision", run=lambda: (calls.append("run"), (0, {}))[1], done=done)
        code, _result = setup.run_setup([step])
        self.assertEqual((code, calls), (0, ["run"]))

    def test_a_failed_step_stops_the_sequence_with_its_exit_code(self):
        first, _ = self.step("first")
        failing, _ = self.step("second", error=CommandError("bad input", 2))
        last, last_calls = self.step("last")
        code, result = setup.run_setup([first, failing, last])
        self.assertEqual(code, 2)
        self.assertEqual(result["failed_step"], "second")
        self.assertEqual(last_calls, [])
        self.assertEqual([item["status"] for item in result["steps"]], ["ran", "failed"])

    def test_a_step_that_reports_failure_without_raising_keeps_its_result(self):
        code, result = setup.run_setup([setup.Step("check-ci", run=lambda: (1, {"ok": False, "error": "no route"}))])
        self.assertEqual(code, 1)
        self.assertEqual(result["error"], "no route")
        self.assertEqual(result["steps"][0]["result"], {"ok": False, "error": "no route"})

    def test_rerun_ignores_what_looks_complete(self):
        step, calls = self.step("first", done=True)
        code, result = setup.run_setup([step], rerun=True)
        self.assertEqual((code, calls), (0, ["first"]))
        self.assertEqual(result["steps"][0]["status"], "ran")

    def test_the_report_names_each_step_as_it_starts(self):
        seen = []
        steps = [self.step("one")[0], self.step("two", done=True)[0]]
        setup.run_setup(steps, report=lambda index, total, name, status: seen.append((index, total, name, status)))
        self.assertEqual(seen, [(1, 2, "one", "running"), (2, 2, "two", "already complete")])


class PreflightTests(unittest.TestCase):
    def test_help_lists_the_steps_and_the_escape_hatches(self):
        result = CliRunner().invoke(cli.app, ["setup", "--help"], color=True)
        self.assertEqual(result.exit_code, 0, result.output)
        output = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
        for value in ("configure, provision, env, registry login, github setup", "check-ci", "--env-file",
                      "--registry-username", "--repo", "--skip-ci", "--rerun", "--json"):
            self.assertIn(value, output.replace("\n", " ").replace("  ", " "))

    def test_a_conflicting_frontend_choice_is_refused(self):
        result = CliRunner().invoke(cli.app, ["setup", "--frontend", "https://example.com", "--no-frontend",
                                              "--skip-ci", "--json"])
        self.assertEqual(result.exit_code, 2)
        self.assertIn("--frontend", json.loads(result.stdout)["error"])

    def test_a_manifest_without_a_repository_needs_repo_unless_ci_is_skipped(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "ship.toml").write_text(
                'schema_version = 1\nname = "orders"\nserver = "production"\ntemplate = "google-adk"\n'
                'runtime = "docker"\n[http]\napi_domain = "api.example.com"\nfrontend_origins = []\n'
                'container_port = 8080\nreadiness_path = "/ready"\n[resources]\nmemory_mb = 512\n'
                '[deploy]\nreadiness_timeout_seconds = 90\nretain_successful_releases = 2\n')
            current = os.getcwd()
            try:
                os.chdir(root)
                refused = CliRunner().invoke(cli.app, ["setup", "--json"])
            finally:
                os.chdir(current)
        self.assertEqual(refused.exit_code, 2)
        self.assertIn("--repo", json.loads(refused.stdout)["error"])


class AuthorizationHandoffAndSkipCiTests(unittest.TestCase):
    """Issue #163: secret-redacted next_command on authorization_required and one-shot setup --skip-ci."""

    AUTH_ERROR = ClientError(
        "sudo authorization is required; run this command from a terminal or configure passwordless sudo",
        3, error_code="authorization_required",
    )

    def _write_server(self, config: Path, alias: str = "production", ssh: str = "admin@example.com") -> None:
        directory = config / "shiplord" / "servers"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        for path in (config, directory.parent, directory):
            path.chmod(0o700)
        file = directory / f"{alias}.json"
        file.write_text(json.dumps({"schema_version": 1, "alias": alias, "ssh": ssh}))
        file.chmod(0o600)

    def test_authorization_required_emits_secret_redacted_next_command_across_admin_commands(self):
        from shiplord import output
        from tests.test_cli import public_key_line

        self.assertIsNone(cli._auth_next_command())  # outside Click context returns None

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "config"
            self._write_server(config, "production", "admin@example.com")
            env = dict(os.environ, XDG_CONFIG_HOME=str(config))
            manifest = {
                "schema_version": 1, "name": "orders", "server": "production", "template": "generic",
                "runtime": "docker", "http": {"api_domain": "api.example.com", "frontend_origins": [],
                                              "container_port": 8080, "readiness_path": "/ready"},
                "resources": {"memory_mb": 512},
                "deploy": {"readiness_timeout_seconds": 90, "retain_successful_releases": 2},
                "image": {"repository": "docker.io/acme/orders"},
            }
            pub = root / "id.pub"
            pub.write_text(public_key_line() + "\n")
            fake_admin = type("AuthFailAdmin", (), {
                "call": lambda _self, *a, **kw: (_ for _ in ()).throw(self.AUTH_ERROR),
                "close": lambda _self: None,
                "__enter__": lambda _self: _self,
                "__exit__": lambda _self, *a: None,
            })()

            # 1. apps single server and --all-servers
            with patch("shiplord.cli.probe_capabilities", return_value={"helper_version": "0.3.0"}), \
                 patch("shiplord.cli.AdminClient", return_value=fake_admin):
                res_apps = CliRunner().invoke(cli.app, ["apps", "production", "--json"], env=env)
                res_all = CliRunner().invoke(cli.app, ["apps", "--all-servers", "--json"], env=env)
            self.assertEqual(res_apps.exit_code, 3)
            self.assertEqual(json.loads(res_apps.stdout)["next_command"], "shiplord apps production")
            self.assertEqual(res_all.exit_code, 3)
            self.assertEqual(json.loads(res_all.stdout)["servers"][0]["next_command"], "shiplord apps production")

            # 2. server bootstrap --allow-agent-admin
            with patch("shiplord.cli.bootstrap_server", side_effect=self.AUTH_ERROR):
                res_boot = CliRunner().invoke(
                    cli.app, ["server", "bootstrap", "production", "--allow-agent-admin", "--json"], env=env)
                res_boot_human = CliRunner().invoke(
                    cli.app, ["server", "bootstrap", "production", "--allow-agent-admin"], env=env)
            self.assertEqual(res_boot.exit_code, 3)
            self.assertEqual(json.loads(res_boot.stdout)["next_command"],
                             "shiplord server bootstrap production --allow-agent-admin")
            self.assertIn("next: shiplord server bootstrap production --allow-agent-admin", res_boot_human.output)

            # 3. provision, env set KEY=SECRET, env set --from-file -, env generate, registry login --token-stdin, keys add
            with patch("shiplord.cli._manifest", return_value=manifest), \
                 patch("shiplord.cli._admin", return_value=fake_admin):
                res_prov = CliRunner().invoke(cli.app, ["provision", "--public-key", str(pub), "--json"], env=env)
                res_env_kv = CliRunner().invoke(cli.app, ["env", "set", "API_KEY=super-secret-value", "--json"], env=env)
                res_env_stdin = CliRunner().invoke(
                    cli.app, ["env", "set", "--from-file", "-", "--json"], input="DB_PASS=my-secret\n", env=env)
                res_env_gen = CliRunner().invoke(
                    cli.app, ["env", "generate", "APP_SECRET", "--bytes", "32", "--json"], env=env)
                res_reg = CliRunner().invoke(
                    cli.app, ["registry", "login", "--username", "bot", "--token-stdin", "--json"],
                    input="ghp_topsecret_token_value\n", env=env)
                res_keys = CliRunner().invoke(
                    cli.app, ["keys", "add", "--label", "ci", "--public-key-file", str(pub), "--json"], env=env)

            self.assertEqual(json.loads(res_prov.stdout)["next_command"], f"shiplord provision --public-key {pub}")
            kv_payload = json.loads(res_env_kv.stdout)
            self.assertEqual(kv_payload["next_command"], "shiplord env set API_KEY=<value>")
            self.assertNotIn("super-secret-value", res_env_kv.stdout)
            stdin_payload = json.loads(res_env_stdin.stdout)
            self.assertEqual(stdin_payload["next_command"], "shiplord env set --from-file <env-file>")
            self.assertNotIn("my-secret", res_env_stdin.stdout)
            self.assertEqual(json.loads(res_env_gen.stdout)["next_command"],
                             "shiplord env generate APP_SECRET --bytes 32")
            reg_payload = json.loads(res_reg.stdout)
            self.assertEqual(reg_payload["next_command"],
                             "shiplord registry login --username bot --token-stdin")
            self.assertNotIn("ghp_topsecret_token_value", res_reg.stdout)
            self.assertIn("shiplord keys add --label ci --public-key-file", json.loads(res_keys.stdout)["next_command"])

            # 4. setup --skip-ci preserves error_code and emits next_command in both JSON and prose (with multi-option)
            project = root / "proj"
            project.mkdir()
            (project / "ship.toml").write_text(
                'schema_version = 1\nname = "orders"\nserver = "production"\ntemplate = "generic"\n'
                'runtime = "docker"\n[image]\nrepository = "docker.io/acme/orders"\n'
                '[http]\napi_domain = "api.example.com"\nfrontend_origins = []\n'
                'container_port = 8080\nreadiness_path = "/ready"\n[resources]\nmemory_mb = 512\n'
                '[deploy]\nreadiness_timeout_seconds = 90\nretain_successful_releases = 2\n')
            host = FakeHost(project)
            host.fail["provision"] = self.AUTH_ERROR
            cwd = os.getcwd()
            try:
                os.chdir(project)
                with ExitStack() as stack:
                    for p in host.patches():
                        stack.enter_context(p)
                    res_setup = CliRunner().invoke(
                        cli.app, ["setup", "--skip-ci", "--frontend", "https://a.example.com", "--json"], env=env)
                    res_setup_human = CliRunner().invoke(
                        cli.app, ["setup", "--skip-ci", "--frontend", "https://a.example.com"], env=env)
            finally:
                os.chdir(cwd)
            self.assertEqual(res_setup.exit_code, 3, res_setup.output)
            setup_data = json.loads(res_setup.stdout)
            self.assertEqual(setup_data["error_code"], "authorization_required")
            self.assertEqual(setup_data["next_command"],
                             "shiplord setup --frontend https://a.example.com --skip-ci")
            self.assertIn("Next: shiplord setup --frontend https://a.example.com --skip-ci", res_setup_human.output)

            # Secondary flag option (e.g. --no-verify-public) is preserved when explicitly passed.
            with patch("shiplord.cli._manifest", return_value=manifest), \
                 patch("shiplord.cli._helper", side_effect=self.AUTH_ERROR), \
                 patch("shiplord.cli.commands.validate_deploy_inputs"), \
                 patch("shiplord.cli.commands.commit_sequence", return_value=1):
                res_flag = CliRunner().invoke(
                    cli.app, ["deploy", "--image", "docker.io/acme/orders@sha256:" + "a" * 64,
                              "--commit", "b" * 40, "--no-verify-public", "--json"], env=env)
            self.assertEqual(res_flag.exit_code, 3)
            self.assertIn("--no-verify-public", json.loads(res_flag.stdout)["next_command"])

    def test_setup_skip_ci_one_shot_across_all_templates_and_existing_image_manifest(self):
        for case, manifest_extra, args in (
            ("google-adk", 'template = "google-adk"\nruntime = "docker"\n',
             ["--repo", "QueryPlanner/orders"]),
            ("generic", 'template = "generic"\nruntime = "docker"\n[image]\nrepository = "docker.io/acme/orders"\n',
             []),
            ("native", 'template = "google-adk"\nruntime = "native"\n', []),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                config = root / "config"
                self._write_server(config, "production", "admin@example.com")
                project = root / "orders"
                project.mkdir()
                (project / "ship.toml").write_text(
                    'schema_version = 1\nname = "orders"\nserver = "production"\n' + manifest_extra
                    + '[http]\napi_domain = "api.example.com"\nfrontend_origins = []\n'
                    + 'container_port = 8080\n'
                    + 'readiness_path = "/ready"\n[resources]\nmemory_mb = 512\n'
                    + '[deploy]\nreadiness_timeout_seconds = 90\nretain_successful_releases = 2\n')
                env_file = root / ".env"
                env_file.write_text(ENVIRONMENT)
                token_file = root / "token"
                token_file.write_text(TOKEN + "\n")
                host = FakeHost(project)
                cwd = os.getcwd()
                try:
                    os.chdir(project)
                    with ExitStack() as stack:
                        for p in host.patches():
                            stack.enter_context(p)
                        res = CliRunner().invoke(
                            cli.app,
                            ["setup", "--skip-ci", "--env-file", str(env_file),
                             "--registry-username", "pullbot", "--token-file", str(token_file),
                             *args, "--json"],
                            env=dict(os.environ, XDG_CONFIG_HOME=str(config)),
                        )
                finally:
                    os.chdir(cwd)
                self.assertEqual(res.exit_code, 0, res.output)
                data = json.loads(res.stdout)
                self.assertTrue(data["ok"])
                self.assertIn("provision", host.calls)
                self.assertIn("environment", host.calls)
                self.assertIn("registry", host.calls)
                self.assertNotIn("github", host.calls)
                if case == "generic":
                    self.assertEqual(host.provision_options["image_repository"], "docker.io/acme/orders")
