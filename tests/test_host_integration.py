"""Bootstrap, provisioning, and the SSH forced-command path on a real Linux host.

This changes /etc, /usr/local, and system accounts, so it runs only when
SHIPLORD_TEST_HOST=1 AND the host is a disposable container or GitHub runner.
Container runs have no systemd: systemctl calls are stubbed, everything else is real.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import shiplord
from shiplord.admin import run as admin_run
from shiplord.client import ClientError, require_server_python
from shiplord.framing import read_frame, write_frame
from shiplord.installer import DEPLOY_GROUP, BootstrapError, bootstrap
from shiplord.layout import Layout, deployment_user
from shiplord.osbaseline import OS_RELEASE, check_os
from shiplord.protocol import PROTOCOL_VERSION
from shiplord.routing import SubprocessCaddy
from shiplord.system import CommandResult, HostSystem

DISPOSABLE = os.path.exists("/.dockerenv") or os.environ.get("GITHUB_ACTIONS") == "true"
ENABLED = (os.environ.get("SHIPLORD_TEST_HOST") == "1" and DISPOSABLE and os.geteuid() == 0
           and shutil.which("caddy") and shutil.which("sshd"))
UNSUPPORTED = os.environ.get("SHIPLORD_TEST_UNSUPPORTED_OS") == "1"
SOURCE = Path(shiplord.__file__).parent
PORT = 2222
CA_PORT = 2223  # a second sshd that trusts an SSH CA and runs an AuthorizedKeysCommand


class NoSystemd(HostSystem):
    """Real commands, except systemctl, which a container cannot run."""

    def __init__(self, units=frozenset({"ssh.service", "sshd.service"})):
        self.units = set(units)
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[0].endswith("systemctl"):
            if argv[1] == "list-unit-files":
                listed = [unit for unit in argv[2:] if unit in self.units]
                return CommandResult(0 if listed else 1, "".join(f"{unit} enabled enabled\n" for unit in listed))
            return CommandResult(0, "")
        return super().run(argv, **kwargs)


class LiveCaddy(SubprocessCaddy):
    """Real validate; reload through the admin API of the Caddy this test started."""

    def reload(self) -> None:
        self._run([self.caddy, "reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"], "reload")


def _port_open(port: int) -> bool:
    import socket
    with socket.socket() as probe:
        probe.settimeout(0.2)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def ssh(key: Path, known_hosts: Path, user: str, *remote: str, stdin: bytes = b"", extra=(), port: int = PORT):
    command = ["ssh", "-p", str(port), "-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
               "-o", f"UserKnownHostsFile={known_hosts}", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
               *extra, f"{user}@127.0.0.1", *remote]
    return subprocess.run(command, input=stdin, capture_output=True, timeout=60)


def effective(user: str, config: Path | None = None) -> dict[str, str]:
    """The sshd configuration sshd itself reports for an account."""
    command = ["sshd", "-T", "-C", f"user={user},host=localhost,addr=127.0.0.1"]
    if config is not None:
        command += ["-f", str(config)]
    output = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    return dict(line.split(" ", 1) for line in output.splitlines() if " " in line)


def capabilities_frame(application_id):
    buffer = io.BytesIO()
    write_frame(buffer, {"version": PROTOCOL_VERSION, "request_id": "probe-1", "action": "capabilities",
                         "application_id": application_id, "commit": None, "arguments": {}})
    return buffer.getvalue()


@unittest.skipUnless(ENABLED, "set SHIPLORD_TEST_HOST=1 in a disposable container or CI runner as root")
class HostIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = Path(cls.temp.name)
        cls.server = subprocess.Popen(["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.server.kill)
        for _ in range(100):
            if subprocess.run(["caddy", "environ"], capture_output=True).returncode == 0 and _port_open(2019):
                break
            time.sleep(0.1)
        subprocess.run(["ssh-keygen", "-A"], check=True, capture_output=True)  # sshd -t needs host keys
        os.makedirs("/run/sshd", exist_ok=True)
        cls.layout = Layout()
        cls.caddy = LiveCaddy(caddy=shutil.which("caddy"))
        cls.system = NoSystemd()
        cls.first = bootstrap(cls.layout, SOURCE, cls.system, cls.caddy)
        cls.client_key = cls.work / "client"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(cls.client_key)], check=True)
        cls.provisioned = cls.admin("provision", "orders", {
            "runtime": "docker", "api_domain": "orders.example.com", "image_repository": "ghcr.io/example/orders",
            "public_key": (cls.work / "client.pub").read_text(), "key_label": "laptop"})
        cls.sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-p", str(PORT), "-o", "ListenAddress=127.0.0.1"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        cls.addClassCleanup(cls.sshd.kill)
        host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()[:2]
        cls.known_hosts = cls.work / "known_hosts"
        cls.known_hosts.write_text(f"[127.0.0.1]:{PORT} {host_key[0]} {host_key[1]}\n")
        for _ in range(50):
            if subprocess.run(["ssh-keyscan", "-p", str(PORT), "127.0.0.1"], capture_output=True).stdout:
                break
            time.sleep(0.1)

    @staticmethod
    def admin_response(action, app, arguments):
        """The response and exit code, so a refused action can be asserted on rather than raising."""
        request = {"version": 1, "request_id": "admin-1", "action": action, "application_id": app, "commit": None,
                   "arguments": arguments}
        return admin_run(request, Layout(), NoSystemd(), {})

    @classmethod
    def admin(cls, action, app, arguments):
        response, code = cls.admin_response(action, app, arguments)
        if code != 0:
            raise AssertionError(f"admin {action} failed: {response}")
        return response["result"]

    def provisioned_files(self, app="orders"):
        """The files a provisioning of this application owns, as bytes; a missing file is reported as None."""
        paths = (self.layout.authorized_keys / deployment_user(app), self.layout.sudoers_dir / f"shiplord-{app}",
                 self.layout.registrations / f"{app}.json")
        return {str(path): (path.read_bytes() if path.exists() else None) for path in paths}

    @staticmethod
    def accounts(app="orders"):
        """The deployment account and the group membership, as the host reports them."""
        passwd = subprocess.run(["getent", "passwd", deployment_user(app)], capture_output=True, text=True)
        group = subprocess.run(["getent", "group", DEPLOY_GROUP], capture_output=True, text=True)
        return passwd.returncode, passwd.stdout, group.stdout

    def login(self, *remote, stdin=b"", extra=(), user="ship-orders"):
        return ssh(self.client_key, self.known_hosts, user, *remote, stdin=stdin, extra=extra)

    def test_bootstrap_installed_a_root_owned_helper_and_wired_caddy_and_sshd(self):
        self.assertTrue(self.first["changed"]["code"] and self.first["changed"]["sshd"])
        for path in (self.layout.host, self.layout.admin, self.layout.dispatch, self.layout.lib / "current"):
            info = path.lstat()
            self.assertEqual(info.st_uid, 0, path)
            if not path.is_symlink():  # a symlink's own mode is always 0777
                self.assertFalse(info.st_mode & 0o022, path)
        self.assertIn("import /etc/caddy/ship/*.caddy", Path("/etc/caddy/Caddyfile").read_text())
        self.assertTrue(subprocess.run(["caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter",
                                        "caddyfile"], capture_output=True).returncode == 0)

    def test_the_interpreter_probe_runs_on_the_real_host(self):
        """The probe's exact command string must work in a shell where the helper will run."""
        commands = []

        def runner(command, payload, timeout):
            commands.append(command)
            result = subprocess.run(["/bin/sh", "-c", command[-1]], input=payload, capture_output=True,
                                    timeout=timeout)
            return result.stdout, result.stderr, result.returncode

        self.assertIsNone(require_server_python(runner, "root@127.0.0.1"))
        self.assertEqual(len(commands), 1)
        self.assertIn("sys.version_info", commands[0][-1])

    def test_an_absent_interpreter_is_refused_before_anything_is_uploaded(self):
        def runner(command, payload, timeout):
            result = subprocess.run(["/bin/sh", "-c", command[-1]], input=payload, capture_output=True,
                                    timeout=timeout)
            return result.stdout, result.stderr, result.returncode

        with mock.patch("shiplord.client.SERVER_PYTHON", "/usr/bin/python3.9"):
            with self.assertRaises(ClientError) as caught:
                require_server_python(runner, "root@127.0.0.1")
        self.assertEqual(caught.exception.code, 3)
        self.assertIn("/usr/bin/python3.9", str(caught.exception))
        self.assertIn("Python 3.11 or later", str(caught.exception))

    def test_bootstrap_discovers_the_installed_sshd_unit(self):
        for unit in ("ssh.service", "sshd.service"):
            with self.subTest(unit):
                self.layout.sshd_dropin.unlink(missing_ok=True)
                system = NoSystemd(units={unit})
                result = bootstrap(self.layout, SOURCE, system, self.caddy)
                self.assertTrue(result["changed"]["sshd"])
                self.assertIn(["/usr/bin/systemctl", "list-unit-files", "--no-legend", "--no-pager",
                               "ssh.service", "sshd.service", "ssh.socket", "sshd.socket"], system.calls)
                self.assertIn(["/usr/bin/systemctl", "try-reload-or-restart", unit], system.calls)

    def test_sshd_match_block_applies_to_deployment_accounts_only(self):
        deployment, other = effective("ship-orders"), effective("someoneelse")
        self.assertEqual(deployment["authorizedkeysfile"], "/etc/shiplord/authorized_keys/%u")
        self.assertEqual((deployment["permittty"], deployment["allowtcpforwarding"], deployment["passwordauthentication"]),
                         ("no", "no", "no"))
        self.assertEqual((deployment["authorizedkeyscommand"], deployment["trustedusercakeys"]), ("none", "none"))
        self.assertNotIn("shiplord", other["authorizedkeysfile"])
        self.assertEqual(other["permittty"], "yes")  # the Match block did not leak into other accounts

    def test_a_human_account_with_the_deployment_prefix_keeps_the_default_policy(self):
        subprocess.run(["useradd", "--system", "--no-create-home", "--user-group", "ship-human"], check=True)
        self.addCleanup(subprocess.run, ["userdel", "ship-human"], check=False)
        policy = effective("ship-human")
        self.assertNotIn("shiplord", policy["authorizedkeysfile"])
        self.assertEqual(policy["permittty"], "yes")
        self.assertNotIn("ship-human", subprocess.run(["getent", "group", DEPLOY_GROUP],
                                                      capture_output=True, text=True).stdout)

    def test_a_hostname_owned_by_another_application_is_refused_without_a_trace(self):
        """A conflict must be found before the account, the key, and the sudoers rule exist."""
        files, accounts = self.provisioned_files(), self.accounts()
        response, code = self.admin_response("provision", "billing", {
            "runtime": "docker", "api_domain": "orders.example.com", "image_repository": "ghcr.io/example/billing",
            "public_key": (self.work / "client.pub").read_text(), "key_label": "laptop"})
        self.assertEqual(code, 1, response)
        self.assertIn("hostname is already registered", response["message"])
        self.assertEqual((self.provisioned_files(), self.accounts()), (files, accounts))
        for path in (self.layout.authorized_keys / "ship-billing", self.layout.sudoers_dir / "shiplord-billing",
                     self.layout.environments / "billing", self.layout.app_state / "billing",
                     self.layout.registrations / "billing.json"):
            self.assertFalse(path.exists(), path)
        self.assertEqual(subprocess.run(["getent", "passwd", "ship-billing"], capture_output=True).returncode, 2)

    def test_a_refused_re_provision_grants_no_access(self):
        """The key handed to a refused re-provision must not be able to deploy, and nothing may change."""
        replacement = self.work / "replacement"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(replacement)], check=True)
        files, accounts = self.provisioned_files(), self.accounts()
        environment = sorted(path.name for path in (self.layout.environments / "orders").iterdir())
        response, code = self.admin_response("provision", "orders", {
            "runtime": "docker", "api_domain": "changed.example.com", "image_repository": "ghcr.io/example/orders",
            "public_key": (self.work / "replacement.pub").read_text(), "key_label": "replacement"})
        self.assertEqual(code, 1, response)
        self.assertIn("differs", response["message"])
        self.assertEqual((self.provisioned_files(), self.accounts()), (files, accounts))
        self.assertEqual(sorted(path.name for path in (self.layout.environments / "orders").iterdir()), environment)
        self.assertNotIn(b"shiplord:replacement", (self.layout.authorized_keys / "ship-orders").read_bytes())
        refused = ssh(replacement, self.known_hosts, "ship-orders", "/usr/local/libexec/shiplord-dispatch",
                      stdin=capabilities_frame("orders"))
        self.assertEqual(refused.returncode, 255, refused.stderr)

    def test_an_account_provisioned_after_bootstrap_is_confined(self):
        """The drop-in is written at bootstrap; this account and its key are created afterwards."""
        key = self.work / "billing"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(key)], check=True)
        self.admin("provision", "billing", {
            "runtime": "docker", "api_domain": "billing.example.com", "image_repository": "ghcr.io/example/billing",
            "public_key": (self.work / "billing.pub").read_text(), "key_label": "laptop"})
        self.addCleanup(self.admin, "deprovision", "billing", {})
        self.assertIn("ship-billing", subprocess.run(["getent", "group", DEPLOY_GROUP],
                                                     capture_output=True, text=True).stdout)
        policy = effective("ship-billing")
        self.assertEqual(policy["authorizedkeysfile"], "/etc/shiplord/authorized_keys/%u")
        self.assertEqual((policy["permittty"], policy["authorizedkeyscommand"], policy["trustedusercakeys"]),
                         ("no", "none", "none"))

    def test_a_host_ca_and_keys_command_cannot_authenticate_a_deployment_account(self):
        """A host that trusts an SSH CA or runs an AuthorizedKeysCommand must not bypass the forced command."""
        work = self.work / "ca"
        work.mkdir()
        authority = work / "authority"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-C", "test-ca", "-f", str(authority)],
                       check=True)
        certified = work / "certified"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(certified)], check=True)
        subprocess.run(["ssh-keygen", "-q", "-s", str(authority), "-I", "deploy", "-n", "ship-orders",
                        f"{certified}.pub"], check=True)
        stranger = work / "stranger"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(stranger)], check=True)
        command = work / "authorized-keys"
        command.write_text(f"#!/bin/sh\ncat {stranger}.pub\n")
        command.chmod(0o755)
        config = work / "sshd_config"
        config.write_text(
            f"Port {CA_PORT}\nListenAddress 127.0.0.1\nHostKey /etc/ssh/ssh_host_ed25519_key\n"
            f"PidFile {work}/sshd.pid\nTrustedUserCAKeys {authority}.pub\n"
            f"AuthorizedKeysCommand {command} %u\nAuthorizedKeysCommandUser root\n"
            "Include /etc/ssh/sshd_config.d/*.conf\n")
        server = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(config)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(server.kill)
        for _ in range(100):
            if _port_open(CA_PORT):
                break
            if server.poll() is not None:
                self.fail("sshd with an SSH CA did not start: " + server.stderr.read().decode())
            time.sleep(0.1)
        else:
            self.fail("sshd with an SSH CA did not listen")

        outside, inside = effective("someoneelse", config), effective("ship-orders", config)
        self.assertEqual(outside["trustedusercakeys"], f"{authority}.pub")  # the host settings are live ...
        self.assertEqual(outside["authorizedkeyscommand"], f"{command} %u")
        self.assertEqual((inside["trustedusercakeys"], inside["authorizedkeyscommand"]), ("none", "none"))

        host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()[:2]
        known_hosts = work / "known_hosts"
        known_hosts.write_text(f"[127.0.0.1]:{CA_PORT} {host_key[0]} {host_key[1]}\n")
        certificate = ssh(certified, known_hosts, "ship-orders", "/usr/local/libexec/shiplord-dispatch",
                          stdin=capabilities_frame("orders"), port=CA_PORT,
                          extra=("-o", f"CertificateFile={certified}-cert.pub"))
        self.assertEqual(certificate.returncode, 255, certificate.stderr)
        keys_command = ssh(stranger, known_hosts, "ship-orders", "/usr/local/libexec/shiplord-dispatch",
                           stdin=capabilities_frame("orders"), port=CA_PORT)
        self.assertEqual(keys_command.returncode, 255, keys_command.stderr)
        allowed = ssh(self.client_key, known_hosts, "ship-orders", "/usr/local/libexec/shiplord-dispatch",
                      stdin=capabilities_frame("orders"), port=CA_PORT)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)  # the port works; only the forced command answers

    def test_repeating_bootstrap_and_provision_changes_nothing(self):
        self.assertFalse(any(bootstrap(self.layout, SOURCE, self.system, self.caddy)["changed"].values()))
        again = self.admin("provision", "orders", {
            "runtime": "docker", "api_domain": "orders.example.com", "image_repository": "ghcr.io/example/orders",
            "public_key": (self.work / "client.pub").read_text(), "key_label": "laptop"})
        self.assertFalse(any(again["created"].values()), again)
        self.assertEqual(again["host_port"], self.provisioned["host_port"])

    def test_admin_apps_inventory_reports_registered_release_state(self):
        result = self.admin("apps", None, {})
        self.assertTrue(result["ok"])
        self.assertEqual(result["applications"], [{
            "application": "orders", "domain": "orders.example.com", "runtime": "docker",
            "host_port": self.provisioned["host_port"], "release_recorded": False,
            "unfinished_transaction": None, "ok": True,
        }])

    def test_forced_command_reaches_the_privileged_helper_for_its_own_application(self):
        result = self.login("/usr/local/libexec/shiplord-dispatch", stdin=capabilities_frame("orders"))
        self.assertEqual(result.returncode, 0, result.stderr)
        response = read_frame(io.BytesIO(result.stdout))
        self.assertEqual(response["status"], "ok")
        self.assertIn("deploy", response["actions"])

    def test_forced_command_exposes_app_scoped_readonly_metadata_without_secrets(self):
        self.admin("environment", "orders", {"operation": "set", "text": "API_KEY=real-secret-value\n"})
        self.admin("registry", "orders", {"operation": "login", "registry": "ghcr.io",
                                          "username": "pullbot", "token": "ghp_real_pull_token"})

        def helper_call(action: str, app: str = "orders"):
            buf = io.BytesIO()
            write_frame(buf, {"version": PROTOCOL_VERSION, "request_id": f"meta-{action}",
                              "action": action, "application_id": app, "commit": None, "arguments": {}})
            return self.login("/usr/local/libexec/shiplord-dispatch", stdin=buf.getvalue())

        env_res = helper_call("env_keys")
        self.assertEqual(env_res.returncode, 0, env_res.stderr)
        self.assertNotIn(b"real-secret-value", env_res.stdout)
        self.assertEqual(read_frame(io.BytesIO(env_res.stdout))["result"]["keys"], ["API_KEY"])

        reg_res = helper_call("registry_status")
        self.assertEqual(reg_res.returncode, 0, reg_res.stderr)
        self.assertNotIn(b"ghp_real_pull_token", reg_res.stdout)
        self.assertEqual(read_frame(io.BytesIO(reg_res.stdout))["result"]["registries"],
                         [{"registry": "ghcr.io", "username": "pullbot"}])

        keys_res = helper_call("keys_list")
        self.assertEqual(keys_res.returncode, 0, keys_res.stderr)
        self.assertEqual([k["label"] for k in read_frame(io.BytesIO(keys_res.stdout))["result"]["keys"]], ["laptop"])

        # Cross-application access must be denied with exit 3.
        other_res = helper_call("env_keys", app="billing")
        self.assertEqual(other_res.returncode, 3, other_res.stderr)

    def test_server_registry_owner_login_persists_with_0600_and_cleans_on_logout(self):
        added = self.admin("server_registry", None, {"operation": "login", "registry": "ghcr.io",
                                                     "owner": "Example", "username": "ownerbot",
                                                     "token": "ghp_owner_real_token"})
        self.assertEqual(added["registries"], [{"registry": "ghcr.io", "owner": "example", "username": "ownerbot"}])
        cfg = self.layout.owner_registry_logins / "ghcr.io" / "example" / "config.json"
        self.assertEqual((cfg.stat().st_uid, cfg.stat().st_mode & 0o777), (0, 0o600))
        removed = self.admin("server_registry", None, {"operation": "logout", "registry": "ghcr.io",
                                                       "owner": "example"})
        self.assertEqual(removed["registries"], [])
        self.assertFalse(self.layout.owner_registry_logins.exists())

    def test_environment_generate_writes_private_secret_on_host_without_returning_value(self):
        created = self.admin("environment", "orders", {"operation": "generate", "key": "SIGNING_KEY",
                                                       "bytes": 32, "encoding": "hex", "if_missing": False})
        self.assertTrue(created["changed"])
        self.assertIn("SIGNING_KEY", created["keys"])
        env_file = self.layout.environments / "orders" / "app.env"
        self.assertEqual((env_file.stat().st_uid, env_file.stat().st_mode & 0o777), (0, 0o600))
        kept = self.admin("environment", "orders", {"operation": "generate", "key": "SIGNING_KEY",
                                                    "bytes": 32, "encoding": "hex", "if_missing": True})
        self.assertFalse(kept["changed"])

    def test_other_applications_and_server_scope_are_denied_by_the_helper(self):
        for application in ("billing", None):
            with self.subTest(application=application):
                result = self.login("/usr/local/libexec/shiplord-dispatch", stdin=capabilities_frame(application))
                self.assertEqual(result.returncode, 3, result.stderr)  # access_denied

    def test_the_client_cannot_run_other_commands_or_get_a_tty(self):
        for command in (["id"], ["sh", "-c", "echo hi"], ["/usr/local/libexec/shiplord-dispatch; id"], ["scp", "-t", "/tmp"]):
            with self.subTest(command=command):
                result = self.login(*command)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"uid=", result.stdout)
        tty = self.login("/usr/local/libexec/shiplord-dispatch", extra=("-tt",))
        self.assertNotIn(b"uid=", tty.stdout)
        forward = self.login("/usr/local/libexec/shiplord-dispatch", stdin=capabilities_frame("orders"),
                             extra=("-R", "19999:127.0.0.1:22", "-o", "ExitOnForwardFailure=yes"))
        self.assertEqual(forward.returncode, 255, forward.stderr)  # the forwarding request is refused

    def test_an_unregistered_key_cannot_log_in(self):
        stranger = self.work / "stranger"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(stranger)], check=True)
        result = ssh(stranger, self.known_hosts, "ship-orders", "/usr/local/libexec/shiplord-dispatch",
                     stdin=capabilities_frame("orders"))
        self.assertEqual(result.returncode, 255)

    def test_the_deployment_account_cannot_change_its_own_access(self):
        def as_account(script):
            return subprocess.run(["su", "-s", "/bin/sh", "ship-orders", "-c", script], capture_output=True, timeout=30)
        for script in ("echo x >> /etc/shiplord/authorized_keys/ship-orders", "echo x > /etc/shiplord/apps/orders.json",
                       "cat /etc/shiplord/apps/orders.json", "echo x > /usr/local/sbin/shiplord-host",
                       "echo x > /etc/sudoers.d/shiplord-orders", "ls /etc/shiplord/env/orders",
                       "ls /var/lib/shiplord/apps/orders"):
            with self.subTest(script=script):
                self.assertNotEqual(as_account(script).returncode, 0)
        self.assertNotEqual(as_account("sudo -n /bin/true").returncode, 0)
        self.assertNotEqual(as_account("sudo -n /usr/local/sbin/shiplord-host --extra").returncode, 0)
        self.assertNotEqual(as_account("sudo -n /usr/local/sbin/shiplord-admin x").returncode, 0)

    def test_y_allow_agent_admin_sudoers_enforces_exact_zero_arg_policy(self):
        # Default bootstrap must not install /etc/sudoers.d/shiplord-admin.
        self.assertFalse(self.layout.admin_sudoers.exists())

        subprocess.run(["useradd", "-m", "-s", "/bin/sh", "agentops"], check=True)
        self.addCleanup(lambda: subprocess.run(["userdel", "-r", "agentops"], capture_output=True))
        subprocess.run(["chpasswd"], input=b"agentops:test-password\n", check=True)
        # Standard Debian/Ubuntu password-required sudo membership (in /etc/sudoers before /etc/sudoers.d).
        subprocess.run(["usermod", "-aG", "sudo", "agentops"], check=True)

        def as_agentops(cmd: str, *, stdin: bytes = b""):
            return subprocess.run(["su", "-s", "/bin/sh", "agentops", "-c", cmd],
                                  input=stdin, capture_output=True, timeout=30)

        # Before opt-in, passwordless shiplord-admin fails.
        self.assertNotEqual(as_agentops("sudo -n /usr/local/sbin/shiplord-admin").returncode, 0)

        uid = subprocess.run(["id", "-u", "agentops"], capture_output=True, text=True, check=True).stdout.strip()
        first = bootstrap(self.layout, SOURCE, self.system, self.caddy, allow_agent_admin=True,
                          environ={"SUDO_USER": "agentops", "SUDO_UID": uid})
        self.assertTrue(first["changed"]["admin_sudoers"])
        info = self.layout.admin_sudoers.stat()
        self.assertEqual((info.st_uid, info.st_mode & 0o777), (0, 0o440))
        self.assertEqual(subprocess.run(["/usr/sbin/visudo", "-cf", str(self.layout.admin_sudoers)],
                                        capture_output=True).returncode, 0)
        # Idempotent on repeat run.
        second = bootstrap(self.layout, SOURCE, self.system, self.caddy, allow_agent_admin=True,
                           environ={"SUDO_USER": "agentops", "SUDO_UID": uid})
        self.assertFalse(second["changed"]["admin_sudoers"])

        # General sudo and extra-arg shiplord-admin MUST still fail without a password.
        self.assertNotEqual(as_agentops("sudo -n /bin/true").returncode, 0)
        self.assertNotEqual(as_agentops("sudo -n /usr/local/sbin/shiplord-admin extra-arg").returncode, 0)

        # Zero-arg shiplord-admin succeeds without a TTY for apps, env keys, and registry list.
        for action, app_id, args in (
            ("apps", None, {}),
            ("environment", "orders", {"operation": "keys"}),
            ("registry", "orders", {"operation": "list"}),
        ):
            payload = io.BytesIO()
            write_frame(payload, {"version": 1, "request_id": f"agent-{action}", "action": action,
                                  "application_id": app_id, "commit": None, "arguments": args})
            res = as_agentops("sudo -n /usr/local/sbin/shiplord-admin", stdin=payload.getvalue())
            self.assertEqual(res.returncode, 0, res.stderr)
            resp = read_frame(io.BytesIO(res.stdout))
            self.assertEqual(resp["status"], "ok", resp)

        # Deep doctor reports admin_sudoers installed and valid.
        doctor = self.admin("doctor", None, {})
        self.assertEqual(doctor["checks"]["admin_sudoers"],
                         {"ok": True, "installed": True, "valid": True, "user": "agentops"})

    def test_zz_deprovision_removes_access_and_leaves_a_clean_account_database(self):
        result = self.admin("deprovision", "orders", {})
        self.assertTrue(result["removed"]["account"] and result["removed"]["registration"])
        self.assertEqual(subprocess.run(["getent", "passwd", "ship-orders"], capture_output=True).returncode, 2)
        login = self.login("/usr/local/libexec/shiplord-dispatch", stdin=capabilities_frame("orders"))
        self.assertEqual(login.returncode, 255)
        self.assertFalse(Path("/etc/sudoers.d/shiplord-orders").exists())


    def test_zzz_uninstall_removes_the_helper_and_keeps_application_data(self):
        second = bootstrap(self.layout, SOURCE, self.system, self.caddy)
        self.assertFalse(any(second["changed"].values()), second)
        self.assertEqual(second["collected"], [])
        data = self.layout.data / "orders" / "keep"
        data.parent.mkdir(parents=True, exist_ok=True)
        data.write_text("application data\n")

        # The admin entry point builds a systemd-backed Caddy runner; the container has no systemd, so use the
        # live Caddy this suite started, exactly as the bootstrap tests do.
        with mock.patch("shiplord.admin.SubprocessCaddy", return_value=self.caddy):
            result = self.admin("uninstall", None, {})
        self.assertEqual(result["status"], "uninstalled")
        self.assertTrue(result["removed"]["admin_sudoers"])
        self.assertFalse(self.layout.admin_sudoers.exists())
        self.assertIn("the state directory that holds the host lock", result["retained"])
        for path in (self.layout.host, self.layout.admin, self.layout.worker, self.layout.dispatch):
            self.assertFalse(path.exists(), path)
        self.assertFalse(self.layout.lib.exists())
        self.assertFalse(self.layout.sshd_dropin.exists())
        self.assertFalse(Path("/etc/shiplord").exists())
        self.assertFalse((self.layout.caddy_root / "ship").exists())
        self.assertNotIn("ship/*.caddy", Path("/etc/caddy/Caddyfile").read_text())
        self.assertEqual(subprocess.run(["caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter",
                                         "caddyfile"], capture_output=True).returncode, 0)
        self.assertEqual(data.read_text(), "application data\n")
        self.assertTrue(self.layout.var.is_dir())

        again = self.admin("uninstall", None, {})
        self.assertEqual(again["removed"]["wrappers"], [])
        self.assertEqual(again["removed"]["versions"], 0)
@unittest.skipUnless(UNSUPPORTED, "set SHIPLORD_TEST_UNSUPPORTED_OS=1 in a host that reports an unsupported OS")
class UnsupportedOsTests(unittest.TestCase):
    """A host outside the supported baseline is refused before anything is created or run."""

    def test_bootstrap_refuses_the_reported_os_before_any_side_effect(self):
        reported = check_os(Path(OS_RELEASE))
        self.assertFalse(reported["ok"], f"this container reports a supported OS: {reported}")

        touched = []

        class NoCommands:
            def run(self, argv, **kwargs):
                touched.append(list(argv))
                raise AssertionError("bootstrap ran a command on an unsupported host")

        class NoCaddy:
            def validate(self, config):
                touched.append(["caddy", "validate"])

            def reload(self):
                touched.append(["caddy", "reload"])

        with self.assertRaises(BootstrapError) as caught:
            bootstrap(Layout(), SOURCE, NoCommands(), NoCaddy())
        message = str(caught.exception)
        self.assertIn("Ubuntu 24.04 or later and Debian 12 or later", message)
        self.assertIn("ubuntu 22.04", message)
        self.assertNotIn("/", message)
        self.assertEqual(touched, [])
        self.assertFalse(Path("/etc/shiplord").exists())
        self.assertFalse(Path("/usr/local/lib/shiplord").exists())


if __name__ == "__main__":
    unittest.main()
