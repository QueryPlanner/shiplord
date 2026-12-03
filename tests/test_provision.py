from __future__ import annotations

import base64
import io
import json
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shiplord.admin import parse_request, run, serve
from shiplord.environment import MAX_VALUE_BYTES
from shiplord.framing import read_frame, write_frame
from shiplord.installer import DEPLOY_GROUP
from shiplord.layout import Layout
from shiplord.protocol import ProtocolError
from shiplord.registry import Registry
from shiplord.provision import ProvisionError, deprovision, manage_environment, manage_key, manage_registry, provision
from shiplord.release_state import HostLock, ReleaseState
from shiplord.system import CommandResult


def release(app: str = "orders", commit: str = "a", image: str = "b") -> dict:
    return {"commit": commit * 40, "sequence": 1000,
            "artifact": {"kind": "docker", "image": f"ghcr.io/example/{app}@sha256:" + image * 64},
            "configuration": {"schema_version": 1, "name": app, "server": "production", "template": "google-adk",
                              "runtime": "docker", "http": {"api_domain": f"{app}.example.com", "frontend_origins": [],
                              "container_port": 8080, "readiness_path": "/ready"}, "resources": {"memory_mb": 512},
                              "deploy": {"readiness_timeout_seconds": 90, "retain_successful_releases": 2}}}


def ed25519(seed: int) -> str:
    def field(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value
    blob = field(b"ssh-ed25519") + field(bytes([seed]) * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + f" comment{seed}"


class FakeSystem:
    """Emulates the account database and visudo; records every command."""

    def __init__(self):
        self.users: dict[str, dict] = {}
        self.groups: dict[str, set[str]] = {DEPLOY_GROUP: set()}  # bootstrap creates the group
        self.calls: list[list[str]] = []
        self.visudo_code = 0
        self.next_uid = 900
        self.fail = set()
        self.fail_membership = False
        self.busy_userdel = 0

    def run(self, argv, *, input=None, timeout=60, max_output=None):
        argv = list(argv)
        self.calls.append(argv)
        tool = argv[0].rsplit("/", 1)[-1]
        if tool in self.fail:
            return CommandResult(1, "failed")
        if tool == "getent" and argv[1] == "group":
            members = self.groups.get(argv[2])
            return CommandResult(2, "") if members is None else CommandResult(
                0, f"{argv[2]}:x:990:{','.join(sorted(members))}\n")
        if tool == "getent":
            if len(argv) == 2:  # the whole passwd database, as bootstrap reads it
                return CommandResult(0, "".join(f"{name}:x:{user['uid']}:{user['uid']}:{user['comment']}:"
                                                f"{user['home']}:{user['shell']}\n"
                                                for name, user in sorted(self.users.items())))
            user = self.users.get(argv[2])
            if user is None:
                return CommandResult(2, "")
            return CommandResult(0, f"{argv[2]}:x:{user['uid']}:{user['uid']}:{user['comment']}:{user['home']}:{user['shell']}\n")
        if tool == "useradd":
            options = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 2) if argv[i].startswith("--") and argv[i + 1][:1] != "-"}
            self.users[argv[-1]] = {"uid": self.next_uid, "comment": options["--comment"], "home": options["--home-dir"],
                                    "shell": options["--shell"], "locked": False, "flags": argv[1:-1]}
            self.next_uid += 1
            return CommandResult(0, "")
        if tool == "usermod":
            if "--groups" in argv:
                if self.fail_membership:
                    return CommandResult(1, "failed")
                self.groups.setdefault(argv[argv.index("--groups") + 1], set()).add(argv[-1])
            else:
                self.users[argv[-1]]["password"] = argv[argv.index("--password") + 1]
            return CommandResult(0, "")
        if tool == "userdel":
            if self.busy_userdel:  # a lingering session: userdel reports "currently logged in" until it ends
                self.busy_userdel -= 1
                return CommandResult(8, "userdel: user is currently used by process 1234")
            return CommandResult(0, "") if self.users.pop(argv[-1], None) else CommandResult(6, "")
        if tool == "loginctl":
            return CommandResult(0, "")
        if tool == "systemctl":
            return CommandResult(0, "")
        if tool == "visudo":
            self.validated = Path(argv[-1]).read_text()
            return CommandResult(self.visudo_code, "")
        raise AssertionError(f"unexpected command {argv}")


class ProvisionTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.layout = Layout(Path(self.temp.name).resolve())
        for directory, mode in ((self.layout.registrations, 0o700), (self.layout.environments, 0o700),
                                (self.layout.authorized_keys, 0o755), (self.layout.var, 0o755),
                                (self.layout.app_state, 0o700), (self.layout.sudoers_dir, 0o755),
                                (self.layout.data, 0o755), (self.layout.releases, 0o755),
                                (self.layout.registry_logins, 0o700)):
            directory.mkdir(parents=True)
            directory.chmod(mode)
        self.fd = os.open(self.layout.var, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.lock = HostLock(self.fd)
        self.system = FakeSystem()

    def provision(self, app="orders", **changes):
        arguments = {"application_id": app, "runtime": "docker", "api_domain": f"{app}.example.com",
                     "image_repository": f"ghcr.io/example/{app}", "public_key": ed25519(1), "key_label": "laptop"}
        arguments.update(changes)
        register = Registry.register

        def register_with_free_fixture_ports(registry, *args, **kwargs):
            return register(registry, *args, probe=lambda _port: True, **kwargs)

        with self.lock.acquire(), patch.object(Registry, "register", register_with_free_fixture_ports):
            return provision(self.layout, self.system, self.lock, **arguments)

    def snapshot(self):
        return {str(p.relative_to(self.layout.prefix)): p.read_bytes()
                for p in self.layout.prefix.rglob("*") if p.is_file() and p.name != "host.lock"}

    def host_state(self):
        """Every file, account, and group membership: what a provisioning can create and a refusal must not."""
        return {"files": self.snapshot(), "users": json.dumps(self.system.users, sort_keys=True),
                "groups": json.dumps({name: sorted(members) for name, members in self.system.groups.items()})}


class ProvisionTests(ProvisionTestCase):
    def test_first_provision_creates_every_resource(self):
        result = self.provision()
        self.assertEqual(result["deployment_user"], "ship-orders")
        self.assertEqual(result["host_port"], 20000)
        self.assertTrue(all(result["created"].values()), result["created"])
        user = self.system.users["ship-orders"]
        self.assertEqual((user["comment"], user["home"], user["shell"], user["password"]),
                         ("shiplord-deploy-orders", "/", "/bin/sh", "*"))
        for flag in ("--system", "--user-group", "--no-create-home"):
            self.assertIn(flag, user["flags"])
        layout = self.layout
        self.assertEqual(stat.S_IMODE((layout.app_state / "orders").stat().st_mode), 0o700)
        self.assertEqual(json.loads((layout.app_state / "orders" / "state.json").read_text())["generation"], 0)
        self.assertEqual(stat.S_IMODE((layout.environments / "orders").stat().st_mode), 0o700)
        keys = (layout.authorized_keys / "ship-orders").read_text()
        self.assertIn('command="/usr/local/libexec/shiplord-dispatch orders",restrict,no-pty ssh-ed25519 ', keys)
        self.assertNotIn("comment1", keys)
        sudoers = layout.sudoers_dir / "shiplord-orders"
        self.assertEqual(sudoers.read_text(), f'ship-orders ALL=(root) NOPASSWD: NOSETENV: {layout.host} ""\n')
        self.assertEqual(stat.S_IMODE(sudoers.stat().st_mode), 0o440)
        self.assertEqual(self.system.validated, sudoers.read_text())
        record = json.loads((layout.registrations / "orders.json").read_text())
        self.assertEqual((record["deployment_uid"], record["deployment_user"], record["host_port"]),
                         (user["uid"], "ship-orders", 20000))
        self.assertEqual([p.name for p in layout.sudoers_dir.iterdir()], ["shiplord-orders"])

    def test_repeating_provision_changes_nothing_and_reuses_the_account(self):
        first = self.provision()
        before, calls = self.snapshot(), len(self.system.calls)
        second = self.provision()
        self.assertFalse(any(second["created"].values()), second["created"])
        self.assertEqual((second["host_port"], second["deployment_user"]), (first["host_port"], first["deployment_user"]))
        self.assertEqual(self.snapshot(), before)
        # Two reads in the pre-check (the account and the registry) and the account lookup that verifies it.
        self.assertEqual([c[0].rsplit("/", 1)[-1] for c in self.system.calls[calls:]], ["getent", "getent", "getent"])

    def test_a_new_deployment_account_joins_the_group_the_sshd_policy_matches(self):
        """An account created after bootstrap must be covered by the drop-in bootstrap already wrote."""
        result = self.provision()
        self.assertTrue(result["created"]["deployment_group"])
        self.assertEqual(self.system.groups[DEPLOY_GROUP], {"ship-orders"})
        self.assertIn(["/usr/sbin/usermod", "--append", "--groups", DEPLOY_GROUP, "ship-orders"], self.system.calls)

    def test_membership_is_set_before_the_account_can_authenticate(self):
        self.system.fail_membership = True
        with self.assertRaisesRegex(ProvisionError, "deployment group"):
            self.provision()
        self.assertFalse((self.layout.authorized_keys / "ship-orders").exists())
        self.assertFalse((self.layout.registrations / "orders.json").exists())
        self.assertEqual(self.system.groups[DEPLOY_GROUP], set())

    def test_second_application_is_isolated(self):
        self.provision("orders")
        other = self.provision("billing", public_key=ed25519(2))
        self.assertEqual((other["host_port"], other["deployment_user"]), (20001, "ship-billing"))
        self.assertNotEqual(self.system.users["ship-orders"]["uid"], self.system.users["ship-billing"]["uid"])
        self.assertNotIn(ed25519(2).split()[1], (self.layout.authorized_keys / "ship-orders").read_text())

    def test_a_foreign_account_with_the_same_name_is_never_adopted(self):
        self.system.users["ship-orders"] = {"uid": 777, "comment": "someone else", "home": "/home/x", "shell": "/bin/bash"}
        before = self.snapshot()
        with self.assertRaisesRegex(ProvisionError, "not a Shiplord"):
            self.provision()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.system.users["ship-orders"]["uid"], 777)

    def test_rejected_sudo_policy_leaves_the_application_inert_and_a_retry_completes(self):
        self.system.visudo_code = 1
        with self.assertRaisesRegex(ProvisionError, "sudo rejected"):
            self.provision()
        self.assertFalse((self.layout.registrations / "orders.json").exists())
        self.assertEqual(list(self.layout.sudoers_dir.iterdir()), [])
        self.system.visudo_code = 0
        result = self.provision()
        self.assertFalse(result["created"]["account"])
        self.assertTrue(result["created"]["sudo_policy"] and result["created"]["registration"])

    def test_registration_conflict_leaves_no_registration(self):
        self.provision("orders")
        with self.assertRaisesRegex(ProvisionError, "registration failed"):
            self.provision("billing", api_domain="orders.example.com", public_key=ed25519(2))
        self.assertFalse((self.layout.registrations / "billing.json").exists())
        self.assertTrue(self.provision("billing", public_key=ed25519(2))["created"]["registration"])

    def test_changing_registered_identity_is_refused(self):
        self.provision()
        for change in ({"api_domain": "other.example.com"}, {"max_memory_mb": 8192},
                       {"runtime": "native", "image_repository": None},
                       {"image_repository": "ghcr.io/example/other"}):
            with self.subTest(change=change), self.assertRaisesRegex(ProvisionError, "differs"):
                self.provision(**change)

    def test_a_refused_re_provision_changes_nothing_on_the_host(self):
        """The key, the account, and the sudoers rule must not exist for a registration that was refused."""
        self.provision()
        before = self.host_state()
        keys = self.layout.authorized_keys / "ship-orders"
        for change in ({"api_domain": "other.example.com"}, {"runtime": "native", "image_repository": None},
                       {"image_repository": "ghcr.io/example/other"}):
            with self.subTest(change=change):
                with self.assertRaisesRegex(ProvisionError, "differs"):
                    self.provision(public_key=ed25519(2), key_label="ci", **change)
                self.assertEqual(self.host_state(), before)
                self.assertNotIn(ed25519(2).split()[1], keys.read_text())  # the new key was never added
                self.assertEqual(list(self.layout.sudoers_dir.iterdir()), [self.layout.sudoers_dir / "shiplord-orders"])

    def test_a_hostname_owned_by_another_application_leaves_nothing_behind(self):
        self.provision("orders")
        before = self.host_state()
        with self.assertRaisesRegex(ProvisionError, "hostname is already registered"):
            self.provision("billing", api_domain="orders.example.com", public_key=ed25519(2))
        self.assertEqual(self.host_state(), before)
        self.assertNotIn("ship-billing", self.system.users)
        self.assertFalse((self.layout.authorized_keys / "ship-billing").exists())
        self.assertFalse((self.layout.sudoers_dir / "shiplord-billing").exists())
        self.assertFalse((self.layout.environments / "billing").exists())
        self.assertFalse((self.layout.app_state / "billing").exists())
        self.assertFalse((self.layout.registrations / "billing.json").exists())
        self.assertEqual(self.system.groups[DEPLOY_GROUP], {"ship-orders"})

    def test_invalid_inputs_are_rejected_before_creating_accounts(self):
        before_calls = len(self.system.calls)
        bad = [{"public_key": 'command="x" ' + ed25519(1)}, {"public_key": "ssh-ed25519 AAAA"}, {"key_label": "A B"},
               {"runtime": "vm"}, {"api_domain": "BAD"}, {"image_repository": None}]
        for change in bad:
            with self.subTest(change=str(change)[:40]), self.assertRaises(Exception):
                self.provision(**change)
        with self.assertRaises(ValueError):
            self.provision("../x")
        self.assertEqual([c for c in self.system.calls[before_calls:] if "useradd" in c[0]], [])
        self.assertEqual(self.system.users, {})

    def test_useradd_failure_is_reported_without_further_steps(self):
        self.system.fail = {"useradd"}
        with self.assertRaisesRegex(ProvisionError, "useradd failed"):
            self.provision()
        self.assertEqual(list(self.layout.app_state.iterdir()), [])

    def test_requires_the_host_lock(self):
        with self.assertRaisesRegex(ProvisionError, "lock"):
            provision(self.layout, self.system, self.lock, application_id="orders", runtime="docker",
                      api_domain="orders.example.com", image_repository="ghcr.io/example/orders",
                      public_key=ed25519(1), key_label="laptop")
        self.assertEqual(self.system.calls, [])

    def test_unbootstrapped_host_is_reported(self):
        import shutil
        shutil.rmtree(self.layout.registrations)
        with self.assertRaisesRegex(ProvisionError, "bootstrapped"):
            self.provision()


class UpdateProvisionTests(ProvisionTestCase):
    def deploy_one(self):
        state_fd = os.open(self.layout.app_state / "orders", os.O_RDONLY | os.O_DIRECTORY)
        try:
            store = ReleaseState("orders", state_fd, self.lock)
            with self.lock.acquire():
                store.begin("request-1", release())
                for phase in ("runtime-changing", "runtime-ready", "routing-changing", "routing-ready"):
                    store.advance(phase)
                store.record_commit()
                store.clear_after_reconciliation()
        finally:
            os.close(state_fd)

    def test_update_applies_a_new_hostname_and_ceiling_and_keeps_state_environment_and_keys(self):
        first = self.provision()
        self.deploy_one()
        manage_environment(self.layout, "orders", "set", text="DATABASE_URL=postgres://example/db\n")
        manage_key(self.layout, "orders", "add", label="ci", public_key=ed25519(2))
        before = self.snapshot()
        calls = len(self.system.calls)
        applied = []
        result = self.provision(update=True, api_domain="new.example.com", max_memory_mb=8192,
                                apply_route=applied.append)
        record = json.loads((self.layout.registrations / "orders.json").read_text())
        self.assertEqual((record["api_domain"], record["max_memory_mb"]), ("new.example.com", 8192))
        self.assertEqual((record["host_port"], record["deployment_uid"], record["deployment_user"]),
                         (first["host_port"], self.system.users["ship-orders"]["uid"], "ship-orders"))
        self.assertEqual([entry["api_domain"] for entry in applied], ["new.example.com"])
        self.assertEqual((applied[0]["host_port"], applied[0]["max_memory_mb"]), (first["host_port"], 8192))
        self.assertTrue(result["updated"] and result["route_changed"])
        self.assertEqual(result["changes"], {"api_domain": {"from": "orders.example.com", "to": "new.example.com"},
                                             "max_memory_mb": {"from": 4096, "to": 8192}})
        self.assertFalse(any(result["created"].values()), result["created"])
        after = self.snapshot()
        self.assertEqual({key for key in after if before.get(key) != after[key]}, {"etc/shiplord/apps/orders.json"})
        tools = [call[0].rsplit("/", 1)[-1] for call in self.system.calls[calls:]]
        self.assertEqual(set(tools), {"getent"})  # an update only reads; it creates and changes nothing

    def test_update_with_the_same_settings_changes_nothing(self):
        self.provision()
        before = self.snapshot()
        result = self.provision(update=True)
        self.assertFalse(result["updated"])
        self.assertEqual(result["changes"], {})
        self.assertEqual(self.snapshot(), before)

    def test_update_without_a_ceiling_keeps_a_custom_ceiling(self):
        self.provision(max_memory_mb=2048)
        self.deploy_one()
        applied = []
        result = self.provision(update=True, api_domain="new.example.com", apply_route=applied.append)
        record = json.loads((self.layout.registrations / "orders.json").read_text())
        self.assertEqual(record["max_memory_mb"], 2048)
        self.assertEqual(result["changes"], {"api_domain": {"from": "orders.example.com", "to": "new.example.com"}})
        self.assertEqual([entry["max_memory_mb"] for entry in applied], [2048])
        again = self.provision(update=True, api_domain="new.example.com", apply_route=applied.append)
        self.assertFalse(again["updated"])
        self.assertEqual(json.loads((self.layout.registrations / "orders.json").read_text())["max_memory_mb"], 2048)

    def test_update_refuses_a_runtime_or_repository_change_before_any_side_effect(self):
        self.provision()
        manage_environment(self.layout, "orders", "set", text="KEEP=1\n")
        manage_key(self.layout, "orders", "add", label="ci", public_key=ed25519(2))
        before = self.snapshot()
        calls = len(self.system.calls)
        for change in ({"runtime": "native", "image_repository": None},
                       {"image_repository": "ghcr.io/example/other"}):
            with self.subTest(change=change), self.assertRaisesRegex(ProvisionError, "cannot change it"):
                self.provision(update=True, **change)
        self.assertEqual(self.snapshot(), before)
        tools = [call[0].rsplit("/", 1)[-1] for call in self.system.calls[calls:]]
        self.assertEqual(set(tools), {"getent"})  # an update only reads; it creates and changes nothing
        self.assertNotIn("useradd", tools)

    def test_update_refuses_an_application_that_was_never_provisioned(self):
        with self.assertRaisesRegex(ProvisionError, "not provisioned"):
            self.provision(update=True, api_domain="new.example.com")
        self.assertEqual(self.system.users, {})
        self.assertEqual(list(self.layout.app_state.iterdir()), [])
        self.assertFalse((self.layout.registrations / "orders.json").exists())

    def test_update_refuses_while_a_transaction_is_unfinished(self):
        self.provision()
        state_fd = os.open(self.layout.app_state / "orders", os.O_RDONLY | os.O_DIRECTORY)
        try:
            store = ReleaseState("orders", state_fd, self.lock)
            with self.lock.acquire():
                store.begin("request-1", release())
        finally:
            os.close(state_fd)
        before = self.snapshot()
        with self.assertRaisesRegex(ProvisionError, "unfinished transaction"):
            self.provision(update=True, api_domain="new.example.com")
        self.assertEqual(self.snapshot(), before)

    def test_the_route_is_only_moved_for_a_domain_change_of_a_deployed_application(self):
        self.provision()
        applied = []
        result = self.provision(update=True, max_memory_mb=8192, apply_route=applied.append)
        self.assertEqual(applied, [])
        self.assertFalse(result["route_changed"])
        self.deploy_one()
        result = self.provision(update=True, max_memory_mb=4096, apply_route=applied.append)
        self.assertEqual(applied, [])
        self.assertFalse(result["route_changed"])
        result = self.provision(update=True, api_domain="new.example.com", apply_route=applied.append)
        self.assertEqual(len(applied), 1)
        self.assertTrue(result["route_changed"])

    def test_a_domain_change_for_a_deployed_application_requires_the_route_manager(self):
        self.provision()
        self.deploy_one()
        before = self.snapshot()
        with self.assertRaisesRegex(ProvisionError, "public route"):
            self.provision(update=True, api_domain="new.example.com")
        self.assertEqual(self.snapshot(), before)

    def test_a_failed_route_change_leaves_the_registration_and_state_unchanged(self):
        self.provision()
        self.deploy_one()
        before = self.snapshot()

        def failing(registration):
            raise ProvisionError("could not change the public route: caddy")

        with self.assertRaisesRegex(ProvisionError, "public route"):
            self.provision(update=True, api_domain="new.example.com", apply_route=failing)
        self.assertEqual(self.snapshot(), before)


class NativeProvisionTests(ProvisionTestCase):
    def provision_native(self, app="orders", **changes):
        return self.provision(app, runtime="native", image_repository=None, **changes)

    def test_native_provisioning_adds_an_unprivileged_runtime_account_and_private_data(self):
        result = self.provision_native()
        self.assertTrue(result["created"]["runtime_account"] and result["created"]["data_directory"])
        runtime = self.system.users["app-orders"]
        self.assertEqual((runtime["comment"], runtime["home"], runtime["shell"], runtime["password"]),
                         ("shiplord-runtime-orders", "/nonexistent", "/usr/sbin/nologin", "*"))
        self.assertNotEqual(runtime["uid"], self.system.users["ship-orders"]["uid"])  # separate from the deploy login
        self.assertEqual(stat.S_IMODE((self.layout.data / "orders").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.layout.releases / "orders").stat().st_mode), 0o755)
        self.assertEqual(json.loads((self.layout.registrations / "orders.json").read_text())["runtime"], "native")

    def test_docker_provisioning_creates_no_runtime_account(self):
        self.provision()
        self.assertEqual(set(self.system.users), {"ship-orders"})
        self.assertFalse((self.layout.data / "orders").exists())

    def test_repeating_native_provisioning_changes_nothing(self):
        self.provision_native()
        again = self.provision_native()
        self.assertFalse(any(again["created"].values()), again["created"])

    def test_a_foreign_runtime_account_is_never_adopted(self):
        self.system.users["app-orders"] = {"uid": 800, "comment": "other", "home": "/home/x", "shell": "/bin/bash"}
        before = self.host_state()
        with self.assertRaisesRegex(ProvisionError, "not a Shiplord"):
            self.provision_native()
        self.assertFalse((self.layout.registrations / "orders.json").exists())
        self.assertEqual(self.host_state(), before)  # no deployment account, key, or sudoers rule was created
        self.assertNotIn("ship-orders", self.system.users)

    def test_deprovision_removes_binaries_and_the_unit_but_retains_data_and_says_so(self):
        self.provision_native()
        (self.layout.releases / "orders" / "abc").mkdir()
        (self.layout.data / "orders" / "precious.db").write_text("data")
        unit = self.layout.systemd_units / "shiplord-orders.service"
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text("[Service]\n")
        with self.lock.acquire():
            result = deprovision(self.layout, self.system, self.lock, "orders")
        self.assertTrue(result["removed"]["release_binaries"] and result["removed"]["service_unit"])
        self.assertFalse(unit.exists())
        self.assertEqual((self.layout.data / "orders" / "precious.db").read_text(), "data")
        self.assertEqual(len(result["retained"]), 1)
        self.assertIn("app-orders", self.system.users)
        self.assertTrue(any(c[1:3] == ["disable", "--now"] for c in self.system.calls if c[0].endswith("systemctl")))


class AccountRemovalTests(ProvisionTestCase):
    def test_a_lingering_session_is_ended_and_removal_retried(self):
        self.provision()
        self.system.busy_userdel = 2
        slept = []
        with self.lock.acquire():
            result = deprovision(self.layout, self.system, self.lock, "orders", sleep=slept.append)
        self.assertTrue(result["removed"]["account"])
        tools = [c[0].rsplit("/", 1)[-1] for c in self.system.calls]
        self.assertEqual(tools.count("loginctl"), 1)
        self.assertLess(tools.index("loginctl"), len(tools) - 1 - tools[::-1].index("userdel"))
        self.assertIn(["/usr/bin/loginctl", "terminate-user", "ship-orders"], self.system.calls)
        self.assertEqual(len(slept), 2)

    def test_a_session_that_never_ends_fails_clearly_after_bounded_retries(self):
        self.provision()
        self.system.busy_userdel = 1000
        slept = []
        with self.lock.acquire(), self.assertRaisesRegex(ProvisionError, "end its sessions"):
            deprovision(self.layout, self.system, self.lock, "orders", sleep=slept.append)
        self.assertEqual(len(slept), 10)


class KeyManagementTests(ProvisionTestCase):
    def tree(self):
        """Every path under the layout, so a refused call can be shown to have created nothing."""
        return sorted(str(path.relative_to(self.layout.prefix)) for path in self.layout.prefix.rglob("*"))

    def test_add_list_and_remove_keys(self):
        self.provision()
        self.assertEqual(manage_key(self.layout, "orders", "add", label="ci", public_key=ed25519(2)), {"changed": True})
        self.assertEqual(manage_key(self.layout, "orders", "add", label="ci", public_key=ed25519(2)), {"changed": False})
        listing = manage_key(self.layout, "orders", "list")["keys"]
        self.assertEqual([k["label"] for k in listing], ["laptop", "ci"])
        self.assertEqual(manage_key(self.layout, "orders", "remove", label="laptop"), {"changed": True})
        self.assertEqual(manage_key(self.layout, "orders", "remove", label="laptop"), {"changed": False})

    def test_the_last_key_cannot_be_removed(self):
        self.provision()
        with self.assertRaisesRegex(ProvisionError, "last key"):
            manage_key(self.layout, "orders", "remove", label="laptop")
        self.assertEqual(len(manage_key(self.layout, "orders", "list")["keys"]), 1)

    def test_invalid_operations_are_refused(self):
        self.provision()
        for operation, kwargs in (("rotate", {"label": "x"}), ("add", {"label": "x", "public_key": "junk"}),
                                  ("add", {"label": "Bad Label", "public_key": ed25519(3)})):
            with self.subTest(operation=operation), self.assertRaises(ProvisionError):
                manage_key(self.layout, "orders", operation, **kwargs)

    def test_key_operations_on_an_unprovisioned_application_are_refused(self):
        for operation, kwargs in (("add", {"label": "ci", "public_key": ed25519(2)}), ("list", {}),
                                  ("remove", {"label": "laptop"})):
            with self.subTest(operation=operation), self.assertRaises(ProvisionError) as caught:
                manage_key(self.layout, "orders", operation, **kwargs)
            self.assertEqual(str(caught.exception), "the application is not provisioned")
            self.assertNotIn(str(self.layout.authorized_keys), str(caught.exception))
            self.assertNotIn(str(self.layout.prefix), str(caught.exception))
            self.assertNotIn(ed25519(2).split()[1], str(caught.exception))

    def test_a_refused_key_operation_creates_no_file_and_no_directory(self):
        before = self.tree()
        for operation, kwargs in (("add", {"label": "ci", "public_key": ed25519(2)}), ("list", {}),
                                  ("remove", {"label": "laptop"})):
            with self.subTest(operation=operation), self.assertRaises(ProvisionError):
                manage_key(self.layout, "orders", operation, **kwargs)
        self.assertEqual(self.tree(), before)
        self.assertEqual(list(self.layout.authorized_keys.iterdir()), [])
        self.assertFalse((self.layout.environments / "orders").exists())

    def test_a_stray_key_file_does_not_make_an_application_provisioned(self):
        stray = self.layout.authorized_keys / "ship-orders"
        stray.write_text("")
        before = self.tree()
        with self.assertRaisesRegex(ProvisionError, "not provisioned"):
            manage_key(self.layout, "orders", "add", label="ci", public_key=ed25519(2))
        self.assertEqual(stray.read_text(), "")
        self.assertEqual(self.tree(), before)


class EnvironmentTests(ProvisionTestCase):
    SECRET = "postgres://user:s3cr3t-value@db/app"

    def path(self):
        return self.layout.environments / "orders" / "app.env"

    def make_unreadable(self, kind: str):
        """Write the secret to app.env in a way load_environment_file refuses; return a symlink target."""
        line = f"DATABASE_URL={self.SECRET}\n"
        self.path().unlink(missing_ok=True)
        if kind == "mode":
            self.path().write_text(line)
            self.path().chmod(0o644)
        elif kind == "encoding":
            self.path().write_bytes(line.encode() + b"\xff\n")
            self.path().chmod(0o600)
        elif kind == "symlink":
            target = self.path().parent / "elsewhere.env"
            target.write_text(line)
            target.chmod(0o600)
            os.symlink(target, self.path())
            return target
        else:
            raise AssertionError(f"unknown kind {kind}")
        return None

    def test_set_writes_a_private_sorted_file_and_returns_only_key_names(self):
        self.provision()
        result = manage_environment(self.layout, "orders", "set", text=f"# note\nZ_KEY=1\nDATABASE_URL={self.SECRET}\n")
        self.assertEqual(result, {"keys": ["DATABASE_URL", "Z_KEY"], "changed": True})
        self.assertNotIn("s3cr3t", str(result))
        self.assertEqual(self.path().read_text(), f"DATABASE_URL={self.SECRET}\nZ_KEY=1\n")
        self.assertEqual(stat.S_IMODE(self.path().stat().st_mode), 0o600)
        self.assertEqual(manage_environment(self.layout, "orders", "keys"), {"keys": ["DATABASE_URL", "Z_KEY"]})

    def test_setting_the_same_values_again_changes_nothing(self):
        self.provision()
        manage_environment(self.layout, "orders", "set", text="A=1\n")
        before = self.path().stat().st_ino
        self.assertFalse(manage_environment(self.layout, "orders", "set", text="A=1\n")["changed"])
        self.assertEqual(self.path().stat().st_ino, before)

    def test_clear_removes_the_file_and_is_idempotent(self):
        self.provision()
        manage_environment(self.layout, "orders", "set", text="A=1\n")
        self.assertTrue(manage_environment(self.layout, "orders", "clear")["changed"])
        self.assertFalse(self.path().exists())
        self.assertFalse(manage_environment(self.layout, "orders", "clear")["changed"])
        self.assertEqual(manage_environment(self.layout, "orders", "keys"), {"keys": []})

    def test_invalid_input_never_echoes_values_and_leaves_the_file_alone(self):
        self.provision()
        manage_environment(self.layout, "orders", "set", text="KEEP=1\n")
        for text in (f"PORT={self.SECRET}\n", f"BAD LINE {self.SECRET}\n", f"A={self.SECRET}\nA=2\n", None):
            with self.subTest(text=str(text)[:20]), self.assertRaises(ProvisionError) as caught:
                manage_environment(self.layout, "orders", "set", text=text)
            self.assertNotIn("s3cr3t", str(caught.exception))
        with self.assertRaises(ProvisionError):
            manage_environment(self.layout, "orders", "merge", text="A=1\n")
        self.assertEqual(self.path().read_text(), "KEEP=1\n")
        self.assertEqual([p.name for p in self.path().parent.iterdir()], ["app.env"])

    def test_an_unprovisioned_application_is_refused(self):
        with self.assertRaisesRegex(ProvisionError, "not provisioned"):
            manage_environment(self.layout, "orders", "keys")

    def test_clear_removes_an_unreadable_file_and_reports_it(self):
        self.provision()
        for kind in ("mode", "encoding", "symlink"):
            with self.subTest(kind=kind):
                self.make_unreadable(kind)
                result = manage_environment(self.layout, "orders", "clear")
                self.assertEqual((result["keys"], result["changed"]), ([], True))
                self.assertIn("unreadable", result["warnings"][0])
                self.assertNotIn("s3cr3t", str(result))
                self.assertFalse(self.path().exists() or self.path().is_symlink())
                self.assertFalse(manage_environment(self.layout, "orders", "clear")["changed"])

    def test_set_replaces_an_unreadable_file_and_warns_that_the_old_contents_were_discarded(self):
        self.provision()
        for kind in ("mode", "encoding", "symlink"):
            with self.subTest(kind=kind):
                self.make_unreadable(kind)
                result = manage_environment(self.layout, "orders", "set", text="A=1\n")
                self.assertEqual((result["keys"], result["changed"]), (["A"], True))
                self.assertIn("discarded", result["warnings"][0])
                self.assertNotIn("s3cr3t", str(result))
                self.assertFalse(self.path().is_symlink())
                self.assertEqual(self.path().read_text(), "A=1\n")
                self.assertEqual(stat.S_IMODE(self.path().stat().st_mode), 0o600)
                self.assertEqual(manage_environment(self.layout, "orders", "keys"), {"keys": ["A"]})
                manage_environment(self.layout, "orders", "clear")

    def test_a_repair_never_writes_through_a_symlinked_environment_file(self):
        self.provision()
        target = self.make_unreadable("symlink")
        manage_environment(self.layout, "orders", "set", text="A=1\n")
        self.assertFalse(self.path().is_symlink())
        self.assertEqual(self.path().read_text(), "A=1\n")
        self.assertEqual(target.read_text(), f"DATABASE_URL={self.SECRET}\n")

    def test_keys_on_an_unreadable_file_is_a_clear_error_that_names_the_recovery(self):
        self.provision()
        for kind in ("mode", "encoding", "symlink"):
            with self.subTest(kind=kind):
                self.make_unreadable(kind)
                with self.assertRaises(ProvisionError) as caught:
                    manage_environment(self.layout, "orders", "keys")
                message = str(caught.exception)
                self.assertIn("environment file", message)
                self.assertIn("shiplord env clear", message)
                self.assertNotIn("s3cr3t", message)
                self.assertNotIn(str(self.layout.environments), message)
                self.assertTrue(self.path().exists() or self.path().is_symlink())

    def test_a_directory_where_the_environment_file_belongs_is_a_clear_error(self):
        self.provision()
        self.path().mkdir()
        with self.assertRaisesRegex(ProvisionError, "could not remove"):
            manage_environment(self.layout, "orders", "clear")

    def test_through_the_admin_entry_point_an_unreadable_file_is_an_error_not_a_traceback(self):
        self.provision()
        self.make_unreadable("mode")
        response, code = run(encode(envelope("environment", arguments={"operation": "keys"})), self.layout,
                             self.system, {})
        self.assertEqual((code, response["status"]), (1, "error"))
        self.assertIn("shiplord env clear", response["message"])
        self.assertNotIn("s3cr3t", str(response))

    def test_through_the_admin_entry_point_a_repair_reports_what_it_discarded(self):
        self.provision()
        self.make_unreadable("mode")
        response, code = run(encode(envelope("environment", arguments={"operation": "set", "text": "A=1\n"})),
                             self.layout, self.system, {})
        self.assertEqual((code, response["result"]["keys"]), (0, ["A"]))
        self.assertIn("discarded", response["result"]["warnings"][0])
        self.assertNotIn("s3cr3t", str(response))
        self.make_unreadable("mode")
        response, code = run(encode(envelope("environment", arguments={"operation": "clear"})), self.layout,
                             self.system, {})
        self.assertEqual((code, response["result"]["changed"]), (0, True))
        self.assertIn("unreadable", response["result"]["warnings"][0])
        self.assertNotIn("s3cr3t", str(response))

    def test_through_the_admin_entry_point_the_secret_travels_only_in_the_frame(self):
        self.provision()
        request = envelope("environment", arguments={"operation": "set", "text": f"DATABASE_URL={self.SECRET}\n"})
        response, code = run(encode(request), self.layout, self.system, {})
        self.assertEqual((code, response["result"]["keys"]), (0, ["DATABASE_URL"]))
        self.assertNotIn("s3cr3t", str(response))
        bad, code = run(encode(envelope("environment", arguments={"operation": "set", "text": "PORT=1\n", "x": 1})),
                        self.layout, self.system, {})
        self.assertEqual(code, 2)

    def test_set_key_changes_one_line_and_leaves_every_other_byte_identical(self):
        self.provision()
        original = ("# kept comment\r\n"
                    "\r\n"
                    "DATABASE_URL=postgres://old/db\r\n"
                    "FLAG=\"quoted value\"\r\n"
                    "OTHER=keep\r\n")
        self.path().write_bytes(original.encode())
        self.path().chmod(0o600)
        result = manage_environment(self.layout, "orders", "set-key", key="DATABASE_URL", value=self.SECRET)
        self.assertEqual(result, {"keys": ["DATABASE_URL", "FLAG", "OTHER"], "changed": True})
        self.assertNotIn("s3cr3t", str(result))
        self.assertEqual(self.path().read_bytes(), original.replace("postgres://old/db", self.SECRET).encode())
        self.assertEqual(stat.S_IMODE(self.path().stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.path().parent.iterdir()], ["app.env"])

    def test_set_key_appends_a_new_key_and_changes_nothing_when_the_value_matches(self):
        self.provision()
        self.assertTrue(manage_environment(self.layout, "orders", "set-key", key="A", value="1")["changed"])
        self.assertEqual(self.path().read_text(), "A=1\n")
        before = self.path().stat().st_ino
        self.assertFalse(manage_environment(self.layout, "orders", "set-key", key="A", value="1")["changed"])
        self.assertEqual(self.path().stat().st_ino, before)
        self.assertTrue(manage_environment(self.layout, "orders", "set-key", key="B", value="")["changed"])
        self.assertEqual(self.path().read_text(), "A=1\nB=\n")

    def test_unset_removes_one_key_and_is_idempotent(self):
        self.provision()
        self.path().write_text("# keep\nA=1\nB=2\nC=3\n")
        self.path().chmod(0o600)
        self.assertEqual(manage_environment(self.layout, "orders", "unset", key="B"), {"keys": ["A", "C"], "changed": True})
        self.assertEqual(self.path().read_text(), "# keep\nA=1\nC=3\n")
        self.assertFalse(manage_environment(self.layout, "orders", "unset", key="B")["changed"])
        self.assertFalse(manage_environment(self.layout, "orders", "unset", key="MISSING")["changed"])
        self.assertEqual(self.path().read_text(), "# keep\nA=1\nC=3\n")

    def test_unset_on_a_missing_file_is_a_no_op(self):
        self.provision()
        self.assertEqual(manage_environment(self.layout, "orders", "unset", key="A"), {"keys": [], "changed": False})
        self.assertFalse(self.path().exists())

    def test_invalid_one_key_edits_are_refused_and_never_echo_values(self):
        self.provision()
        self.path().write_text("KEEP=1\n")
        self.path().chmod(0o600)
        cases = (("set-key", {"key": "PORT", "value": self.SECRET}),
                 ("set-key", {"key": "A-B", "value": self.SECRET}),
                 ("set-key", {"key": "A", "value": self.SECRET + "\nB=2"}),
                 ("set-key", {"key": "A", "value": self.SECRET + "\rB=2"}),
                 ("set-key", {"key": "A", "value": "x" * (MAX_VALUE_BYTES + 1)}),
                 ("set-key", {"key": "A", "value": None}),
                 ("unset", {"key": "PORT"}),
                 ("unset", {"key": "A B"}),
                 ("unset", {"key": None}))
        for operation, arguments in cases:
            with self.subTest(operation=operation, arguments=str(arguments)[:30]), \
                    self.assertRaises(ProvisionError) as caught:
                manage_environment(self.layout, "orders", operation, **arguments)
            self.assertNotIn("s3cr3t", str(caught.exception))
        self.assertEqual(self.path().read_text(), "KEEP=1\n")
        self.assertEqual([p.name for p in self.path().parent.iterdir()], ["app.env"])

    def test_one_key_edits_validate_before_the_file_is_read(self):
        self.provision()
        self.path().write_text("A=1\n")
        self.path().chmod(0o644)  # load_environment_text would refuse this file
        with self.assertRaisesRegex(ProvisionError, "variable name"):
            manage_environment(self.layout, "orders", "set-key", key="A B", value="x")
        with self.assertRaisesRegex(ProvisionError, "managed by Shiplord"):
            manage_environment(self.layout, "orders", "unset", key="PORT")

    def test_one_key_edits_refuse_an_unreadable_file_instead_of_discarding_it(self):
        self.provision()
        for kind in ("mode", "encoding", "symlink"):
            with self.subTest(kind=kind):
                self.make_unreadable(kind)
                for operation, arguments in (("set-key", {"key": "A", "value": "1"}),
                                             ("unset", {"key": "DATABASE_URL"})):
                    with self.assertRaises(ProvisionError) as caught:
                        manage_environment(self.layout, "orders", operation, **arguments)
                    message = str(caught.exception)
                    self.assertIn("shiplord env clear", message)
                    self.assertNotIn("s3cr3t", message)
                    self.assertNotIn(str(self.layout.environments), message)
                self.assertTrue(self.path().exists() or self.path().is_symlink())

    def test_through_the_admin_entry_point_one_key_edits_never_return_values(self):
        self.provision()
        set_key = envelope("environment", arguments={"operation": "set-key", "key": "DATABASE_URL",
                                                     "value": self.SECRET})
        response, code = run(encode(set_key), self.layout, self.system, {})
        self.assertEqual((code, response["result"]), (0, {"keys": ["DATABASE_URL"], "changed": True}))
        self.assertNotIn("s3cr3t", str(response))
        unset = envelope("environment", arguments={"operation": "unset", "key": "DATABASE_URL"})
        response, code = run(encode(unset), self.layout, self.system, {})
        self.assertEqual((code, response["result"]), (0, {"keys": [], "changed": True}))
        self.assertEqual(manage_environment(self.layout, "orders", "keys"), {"keys": []})
        response, code = run(encode(unset), self.layout, self.system, {})
        self.assertEqual((code, response["result"]), (0, {"keys": [], "changed": False}))
        bad, code = run(encode(envelope("environment", arguments={"operation": "set-key", "key": "PORT",
                                                                  "value": self.SECRET})), self.layout, self.system, {})
        self.assertEqual((code, bad["status"]), (1, "error"))
        self.assertNotIn("s3cr3t", str(bad))
        bad, code = run(encode(envelope("environment", arguments={"operation": "set-key", "key": "A", "value": "1",
                                                                  "extra": 1})), self.layout, self.system, {})
        self.assertEqual(code, 2)


class RegistryLoginTests(ProvisionTestCase):
    TOKEN = "ghp_exampleTOKEN1234567890"

    def login(self, app="orders", **changes):
        arguments = {"registry": "ghcr.io", "username": "deploy-bot", "token": self.TOKEN}
        arguments.update(changes)
        return manage_registry(self.layout, app, "login", **arguments)

    def config(self, app="orders"):
        return self.layout.registry_logins / app / "config.json"

    def test_login_writes_a_root_only_docker_config_for_that_application_and_returns_no_token(self):
        self.provision()
        result = self.login()
        self.assertEqual(result, {"registries": [{"registry": "ghcr.io", "username": "deploy-bot"}]})
        self.assertNotIn(self.TOKEN, str(result))
        document = json.loads(self.config().read_text())
        auth = base64.b64decode(document["auths"]["ghcr.io"]["auth"]).decode()
        self.assertEqual(auth, f"deploy-bot:{self.TOKEN}")
        self.assertEqual((stat.S_IMODE(self.config().stat().st_mode), stat.S_IMODE(self.config().parent.stat().st_mode)),
                         (0o600, 0o700))
        self.assertEqual(manage_registry(self.layout, "orders", "list"), result)

    def test_logins_are_per_application_and_logout_removes_the_file(self):
        self.provision("orders")
        self.provision("billing", public_key=ed25519(2))
        self.login("orders")
        self.assertFalse(self.config("billing").exists())
        self.assertEqual(manage_registry(self.layout, "billing", "list"), {"registries": []})
        manage_registry(self.layout, "orders", "logout", registry="ghcr.io")
        self.assertFalse(self.config().exists())
        manage_registry(self.layout, "orders", "logout", registry="ghcr.io")  # idempotent

    def test_a_docker_hub_login_uses_the_key_docker_looks_up_and_lists_the_user_facing_host(self):
        self.provision()
        result = self.login(registry="docker.io")
        self.assertEqual(result, {"registries": [{"registry": "docker.io", "username": "deploy-bot"}]})
        document = json.loads(self.config().read_text())
        self.assertEqual(list(document["auths"]), ["https://index.docker.io/v1/"])
        auth = base64.b64decode(document["auths"]["https://index.docker.io/v1/"]["auth"]).decode()
        self.assertEqual(auth, f"deploy-bot:{self.TOKEN}")
        self.assertNotIn(self.TOKEN, str(result))
        self.assertEqual(manage_registry(self.layout, "orders", "list"), result)
        self.login()  # a second registry is kept beside it
        self.assertEqual({entry["registry"] for entry in manage_registry(self.layout, "orders", "list")["registries"]},
                         {"ghcr.io", "docker.io"})
        manage_registry(self.layout, "orders", "logout", registry="docker.io")
        self.assertEqual(manage_registry(self.layout, "orders", "list"),
                         {"registries": [{"registry": "ghcr.io", "username": "deploy-bot"}]})

    def test_a_bare_docker_hub_key_written_by_hand_is_replaced_by_the_canonical_one(self):
        self.provision()
        self.config().parent.mkdir(mode=0o700)
        legacy = base64.b64encode(b"someone:other-token").decode()
        self.config().write_text(json.dumps({"auths": {"docker.io": {"auth": legacy}}}))
        self.login(registry="docker.io")
        document = json.loads(self.config().read_text())
        self.assertEqual(list(document["auths"]), ["https://index.docker.io/v1/"])

    def test_invalid_input_is_rejected_without_echoing_the_token(self):
        self.provision()
        bad = [{"registry": "quay.io"}, {"registry": "docker.io/evil"}, {"registry": "ghcr.io/evil"},
               {"registry": "index.docker.io"}, {"username": "a b"}, {"username": ""},
               {"token": "has space"}, {"token": "x" * 513}, {"token": "tok\nen"}, {"token": None}]
        for change in bad:
            with self.subTest(change=str(change)[:30]), self.assertRaises(ProvisionError) as caught:
                self.login(**change)
            self.assertNotIn("TOKEN", str(caught.exception))
        with self.assertRaises(ProvisionError):
            manage_registry(self.layout, "orders", "merge", registry="ghcr.io")
        self.assertFalse(self.config().exists())

    def test_an_unprovisioned_application_is_refused(self):
        with self.assertRaisesRegex(ProvisionError, "not provisioned"):
            self.login("orders")

    def test_a_corrupt_login_file_is_reported_not_overwritten_silently(self):
        self.provision()
        self.login()
        self.config().write_text("{not json")
        with self.assertRaisesRegex(ProvisionError, "unreadable"):
            self.login()

    def test_a_hand_edited_login_file_is_reported_clearly_without_a_traceback(self):
        self.provision()
        self.login()
        cases = {
            "top level is not an object": "[]",
            "auths is not an object": '{"auths": []}',
            "entry is not an object": '{"auths": {"ghcr.io": "text"}}',
            "auth is missing": '{"auths": {"ghcr.io": {}}}',
            "auth is not text": '{"auths": {"ghcr.io": {"auth": 5}}}',
            "auth is not base64": '{"auths": {"ghcr.io": {"auth": "!!!"}}}',
            "auth is not username and token": '{"auths": {"ghcr.io": {"auth": "'
                                              + base64.b64encode(b"nocolon").decode() + '"}}}',
            "auth is not UTF-8": '{"auths": {"ghcr.io": {"auth": "'
                                 + base64.b64encode(b"\xff").decode() + '"}}}',
            "auth has an invalid username": '{"auths": {"ghcr.io": {"auth": "'
                                            + base64.b64encode(b"a b:secret").decode() + '"}}}',
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.config().write_text(text)
                for operation in ("list", "login"):
                    with self.assertRaisesRegex(ProvisionError, "config.json") as caught:
                        if operation == "list":
                            manage_registry(self.layout, "orders", "list")
                        else:
                            self.login()
                    self.assertNotIn(self.TOKEN, str(caught.exception))
                self.assertEqual(self.config().read_text(), text)

    def test_a_failed_write_leaves_no_temporary_file_holding_the_token(self):
        self.provision()
        for target in ("os.replace", "json.dump"):
            with self.subTest(target), patch(f"shiplord.provision.{target}", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(ProvisionError, "could not write the registry login") as caught:
                    self.login()
                self.assertNotIn(self.TOKEN, str(caught.exception))
            self.assertEqual(list(self.config().parent.iterdir()), [])

    def test_a_login_file_that_is_not_utf8_or_too_deep_is_reported(self):
        self.provision()
        self.config().parent.mkdir(mode=0o700)
        cases = {"not UTF-8": b'{"auths": {}}\xff', "too deeply nested": ("[" * 100000 + "]" * 100000).encode()}
        for label, data in cases.items():
            with self.subTest(label):
                self.config().write_bytes(data)
                with self.assertRaisesRegex(ProvisionError, "config.json"):
                    manage_registry(self.layout, "orders", "list")

    def test_a_login_and_logout_sync_the_login_directory(self):
        self.provision()
        modes = []
        real_fsync = os.fsync

        def record(descriptor):
            modes.append(os.fstat(descriptor).st_mode)
            real_fsync(descriptor)

        with patch("shiplord.provision.os.fsync", record):
            self.login()
        self.assertTrue(any(stat.S_ISDIR(mode) for mode in modes), "login must sync the directory")
        modes.clear()
        with patch("shiplord.provision.os.fsync", record):
            manage_registry(self.layout, "orders", "logout", registry="ghcr.io")
        self.assertTrue(any(stat.S_ISDIR(mode) for mode in modes), "logout must sync the directory")

    def test_a_login_preserves_entries_for_other_registries(self):
        self.provision()
        other = base64.b64encode(b"someone:other-token").decode()
        self.config().parent.mkdir(mode=0o700)
        self.config().write_text(json.dumps({"auths": {"docker.io": {"auth": other}}}))
        self.login()
        document = json.loads(self.config().read_text())
        self.assertEqual(document["auths"]["docker.io"], {"auth": other})
        self.assertEqual(base64.b64decode(document["auths"]["ghcr.io"]["auth"]).decode(), f"deploy-bot:{self.TOKEN}")

    def test_through_the_admin_entry_point_and_removed_with_the_application(self):
        self.provision()
        request = envelope("registry", arguments={"operation": "login", "registry": "ghcr.io", "username": "u", "token": self.TOKEN})
        response, code = run(encode(request), self.layout, self.system, {})
        self.assertEqual((code, response["result"]), (0, {"registries": [{"registry": "ghcr.io", "username": "u"}]}))
        self.assertNotIn(self.TOKEN, str(response))
        with self.lock.acquire():
            removed = deprovision(self.layout, self.system, self.lock, "orders")["removed"]
        self.assertTrue(removed["registry_login"])
        self.assertFalse(self.config().parent.exists())


class DeprovisionTests(ProvisionTestCase):
    def test_removes_everything_it_created_and_is_repeatable(self):
        self.provision()
        with self.lock.acquire():
            result = deprovision(self.layout, self.system, self.lock, "orders")
        self.assertTrue(all(result["removed"].values()), result)
        self.assertEqual(self.system.users, {})
        for path in (self.layout.registrations / "orders.json", self.layout.sudoers_dir / "shiplord-orders",
                     self.layout.authorized_keys / "ship-orders", self.layout.app_state / "orders",
                     self.layout.environments / "orders"):
            self.assertFalse(path.exists(), path)
        with self.lock.acquire():
            again = deprovision(self.layout, self.system, self.lock, "orders")
        self.assertFalse(any(again["removed"].values()), again)

    def make_route(self, application_id="orders"):
        ship = self.layout.caddy_root / "ship"
        ship.mkdir(parents=True, exist_ok=True)
        for directory in (self.layout.caddy_root, ship):
            directory.chmod(0o755)
        route = ship / f"{application_id}.caddy"
        route.write_text(f"{application_id}.example.com {{\n\trespond 200\n}}\n")
        route.chmod(0o644)
        return route

    def test_removes_the_job_directory_and_a_stale_route_file(self):
        self.provision()
        jobs = self.layout.jobs / "orders"
        jobs.mkdir(mode=0o700, parents=True)
        jobs.chmod(0o700)
        (jobs / "req-1.json").write_text("{}\n")
        route = self.make_route()
        (route.parent / ".prior-orders").write_text(route.read_text())
        with self.lock.acquire():
            result = deprovision(self.layout, self.system, self.lock, "orders")
        self.assertTrue(result["removed"]["jobs_directory"])
        self.assertTrue(result["removed"]["route"])
        self.assertFalse(jobs.exists())
        self.assertFalse(route.exists())
        self.assertFalse((route.parent / ".prior-orders").exists())

    def test_an_application_with_no_jobs_or_route_reports_no_removal_for_them(self):
        self.provision()
        with self.lock.acquire():
            result = deprovision(self.layout, self.system, self.lock, "orders")
        self.assertNotIn("jobs_directory", result["removed"])
        self.assertNotIn("route", result["removed"])

    def test_other_applications_are_untouched(self):
        self.provision("orders")
        self.provision("billing", public_key=ed25519(2))
        keep = {k: v for k, v in self.snapshot().items() if "billing" in k}
        with self.lock.acquire():
            deprovision(self.layout, self.system, self.lock, "orders")
        self.assertEqual({k: v for k, v in self.snapshot().items() if "billing" in k}, keep)
        self.assertIn("ship-billing", self.system.users)

    def open_store(self):
        state_fd = os.open(self.layout.app_state / "orders", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, state_fd)
        return ReleaseState("orders", state_fd, self.lock)

    def test_refuses_while_a_release_is_deployed(self):
        self.provision()
        store = self.open_store()
        with self.lock.acquire():
            store.begin("request-1", release())
            for phase in ("runtime-changing", "runtime-ready", "routing-changing", "routing-ready"):
                store.advance(phase)
            store.record_commit()
            store.clear_after_reconciliation()
            before = self.snapshot()
            with self.assertRaisesRegex(ProvisionError, "release is deployed"):
                deprovision(self.layout, self.system, self.lock, "orders")
        self.assertEqual(self.snapshot(), before)
        self.assertIn("ship-orders", self.system.users)

    def deploy_one(self, store):
        store.begin("request-1", release())
        for phase in ("runtime-changing", "runtime-ready", "routing-changing", "routing-ready"):
            store.advance(phase)
        store.record_commit()
        store.clear_after_reconciliation()

    def test_retiring_stops_the_runtime_before_removal_and_discards_the_releases(self):
        self.provision()
        store = self.open_store()
        events = []
        with self.lock.acquire():
            self.deploy_one(store)
            result = deprovision(self.layout, self.system, self.lock, "orders",
                                 retire=lambda registration, state: events.append(
                                     (registration["application_id"], state["current"]["commit"])))
        self.assertEqual(events, [("orders", "a" * 40)])
        self.assertTrue(result["removed"]["account"])
        self.assertFalse((self.layout.registrations / "orders.json").exists())

    def test_the_retirement_report_reaches_the_result_the_caller_sees(self):
        self.provision()
        store = self.open_store()
        report = {"removed": ["public route", "running release"],
                  "retained": ["application data (the data directory and its volume)"]}
        with self.lock.acquire():
            self.deploy_one(store)
            result = deprovision(self.layout, self.system, self.lock, "orders",
                                 retire=lambda registration, state: report)
        self.assertEqual(result["retired"], report)
        self.assertIn("application data (the data directory and its volume)", result["retained"])
        self.assertTrue(result["removed"]["registration"])

    def test_a_retirement_callback_that_reports_nothing_adds_nothing(self):
        self.provision()
        store = self.open_store()
        with self.lock.acquire():
            self.deploy_one(store)
            result = deprovision(self.layout, self.system, self.lock, "orders",
                                 retire=lambda registration, state: None)
        self.assertNotIn("retired", result)
        self.assertEqual(result["retained"], [])

    def test_a_failed_retirement_leaves_the_application_registered_and_reachable(self):
        self.provision()
        store = self.open_store()

        def failing(registration, state):
            raise ProvisionError("could not retire the application: route")
        with self.lock.acquire():
            self.deploy_one(store)
            before = self.snapshot()
            with self.assertRaisesRegex(ProvisionError, "could not retire"):
                deprovision(self.layout, self.system, self.lock, "orders", retire=failing)
        self.assertEqual(self.snapshot(), before)
        self.assertIn("ship-orders", self.system.users)

    def test_refuses_with_an_unfinished_transaction(self):
        self.provision()
        store = self.open_store()
        with self.lock.acquire():
            store.begin("request-1", release())
            with self.assertRaisesRegex(ProvisionError, "unfinished transaction"):
                deprovision(self.layout, self.system, self.lock, "orders")
        self.assertTrue((self.layout.registrations / "orders.json").exists())

    def test_never_removes_an_account_it_did_not_create(self):
        self.provision()
        self.system.users["ship-orders"]["comment"] = "taken over"
        with self.lock.acquire(), self.assertRaisesRegex(ProvisionError, "not a Shiplord"):
            deprovision(self.layout, self.system, self.lock, "orders")
        self.assertIn("ship-orders", self.system.users)

    def test_userdel_failure_is_surfaced(self):
        self.provision()
        self.system.fail = {"userdel"}
        with self.lock.acquire(), self.assertRaisesRegex(ProvisionError, "could not remove the deployment account"):
            deprovision(self.layout, self.system, self.lock, "orders")

    def test_requires_the_host_lock(self):
        with self.assertRaisesRegex(ProvisionError, "lock"):
            deprovision(self.layout, self.system, self.lock, "orders")


def envelope(action="provision", **changes):
    value = {"version": 1, "request_id": "req-1", "action": action, "application_id": "orders", "commit": None,
             "arguments": {"runtime": "docker", "api_domain": "orders.example.com",
                           "image_repository": "ghcr.io/example/orders", "public_key": ed25519(1),
                           "key_label": "laptop"}}
    value.update(changes)
    return value


def encode(value):
    """Requests are plain dicts now; they travel as one frame on stdin."""
    return value


class AdminTests(ProvisionTestCase):
    def test_parse_accepts_a_valid_envelope_and_rejects_everything_else(self):
        self.assertEqual(parse_request(envelope())["action"], "provision")
        cases = {
            "not an object": [],
            "helper action": envelope("deploy"),
            "unknown action": envelope("shell"),
            "commit set": envelope(commit="a" * 40),
            "no application": envelope(application_id=None),
            "extra field": dict(envelope(), extra=1),
            "missing field": {k: v for k, v in envelope().items() if k != "arguments"},
            "bad request id": envelope(request_id="a b"),
        }
        for label, message in cases.items():
            with self.subTest(label), self.assertRaises(ProtocolError):
                parse_request(message)

    def test_serve_reads_one_frame_and_writes_one_frame_with_a_matching_request_id(self):
        def exchange(message, trailing=b""):
            source, output = io.BytesIO(), io.BytesIO()
            write_frame(source, message)
            code = serve(io.BytesIO(source.getvalue() + trailing), output, self.layout, self.system, {})
            return code, read_frame(io.BytesIO(output.getvalue()))
        code, response = exchange(envelope())
        self.assertEqual((code, response["status"], response["request_id"]), (0, "ok", "req-1"))
        self.assertEqual(exchange(envelope(), trailing=b"x")[0], 2)  # trailing input is refused
        garbage = io.BytesIO()
        self.assertEqual(serve(io.BytesIO(b"junk"), garbage, self.layout, self.system, {}), 2)
        self.assertEqual(read_frame(io.BytesIO(garbage.getvalue()))["error"], "invalid_request")

    def test_secrets_never_travel_in_argv_because_the_entry_point_takes_no_arguments(self):
        import subprocess, sys
        result = subprocess.run([sys.executable, "-m", "shiplord.admin", "payload"], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 2)

    def test_server_registry_owner_logins_via_admin_and_direct_management(self):
        from shiplord.provision import manage_owner_registry

        # Empty list initially.
        resp, code = run(envelope("server_registry", application_id=None, arguments={"operation": "list"}),
                         self.layout, self.system, {})
        self.assertEqual((code, resp["result"]), (0, {"registries": []}))

        # Reject unknown args.
        resp_bad, code_bad = run(envelope("server_registry", application_id=None,
                                          arguments={"operation": "list", "extra": 1}),
                                 self.layout, self.system, {})
        self.assertEqual((code_bad, resp_bad["error"]), (2, "invalid_request"))

        # Login normalizes owner case, stores 0600 config.json under _owners/<host>/<owner>, never returns token.
        secret = "ghp_owner_pull_secret_42"
        resp_in, code_in = run(envelope("server_registry", application_id=None,
                                        arguments={"operation": "login", "registry": "ghcr.io",
                                                   "owner": "QueryPlanner", "username": "pullbot", "token": secret}),
                               self.layout, self.system, {})
        self.assertEqual((code_in, resp_in["status"]), (0, "ok"))
        self.assertNotIn(secret, json.dumps(resp_in))
        self.assertEqual(resp_in["result"]["registries"],
                         [{"registry": "ghcr.io", "owner": "queryplanner", "username": "pullbot"}])
        cfg = self.layout.owner_registry_logins / "ghcr.io" / "queryplanner" / "config.json"
        self.assertTrue(cfg.is_file())
        self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)

        # Validation failures.
        for kwargs in (
            dict(operation="login", registry="quay.io", owner="queryplanner", username="bot", token="tok"),
            dict(operation="login", registry="ghcr.io", owner="../bad", username="bot", token="tok"),
            dict(operation="login", registry="ghcr.io", owner="queryplanner", username="bot", token=""),
            dict(operation="bogus", registry="ghcr.io", owner="queryplanner"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ProvisionError):
                manage_owner_registry(self.layout, **kwargs)

        # Non-owner stray entries in host dir are skipped; symlinked owner root or host dir is refused.
        (self.layout.owner_registry_logins / "ghcr.io" / "BAD_UPPER").mkdir()
        (self.layout.owner_registry_logins / "ghcr.io" / "stray-file").write_text("x")
        (self.layout.owner_registry_logins / "ghcr.io" / "bad..name").mkdir()
        self.assertEqual(manage_owner_registry(self.layout, "list")["registries"],
                         [{"registry": "ghcr.io", "owner": "queryplanner", "username": "pullbot"}])
        for stray in ("BAD_UPPER", "stray-file", "bad..name"):
            p = self.layout.owner_registry_logins / "ghcr.io" / stray
            if p.is_dir():
                p.rmdir()
            else:
                p.unlink()

        # Login a second owner under the same host, then logout one so parent dir pruning hits non-empty OSError.
        with patch("shiplord.provision.os.geteuid", return_value=0), \
             patch("shiplord.provision.os.chown"), patch("shiplord.provision.os.fchown"):
            manage_owner_registry(self.layout, "login", registry="ghcr.io", owner="second",
                                  username="bot2", token="ghp_second")
        manage_owner_registry(self.layout, "logout", registry="ghcr.io", owner="second")

        # Logout removes config and prunes empty parent directories.
        resp_out, code_out = run(envelope("server_registry", application_id=None,
                                          arguments={"operation": "logout", "registry": "ghcr.io",
                                                     "owner": "queryplanner"}),
                                 self.layout, self.system, {})
        self.assertEqual((code_out, resp_out["result"]), (0, {"registries": []}))
        self.assertFalse(self.layout.owner_registry_logins.exists())

        # Symlinked _owners or host dir refused.
        self.layout.registry_logins.mkdir(parents=True, exist_ok=True)
        self.layout.owner_registry_logins.symlink_to(self.layout.var)
        with self.assertRaisesRegex(ProvisionError, "symbolic link"):
            manage_owner_registry(self.layout, "list")
        with self.assertRaisesRegex(ProvisionError, "symbolic link"):
            manage_owner_registry(self.layout, "login", registry="ghcr.io", owner="org", username="bot", token="tok")
        self.layout.owner_registry_logins.unlink()

        self.layout.owner_registry_logins.mkdir(parents=True)
        (self.layout.owner_registry_logins / "ghcr.io").symlink_to(self.layout.var)
        with self.assertRaisesRegex(ProvisionError, "symbolic link"):
            manage_owner_registry(self.layout, "list")
        (self.layout.owner_registry_logins / "ghcr.io").unlink()

        with patch("shiplord.provision.os.listdir", side_effect=OSError("io")):
            (self.layout.owner_registry_logins / "ghcr.io").mkdir()
            with self.assertRaisesRegex(ProvisionError, "could not read"):
                manage_owner_registry(self.layout, "list")
        with patch.object(Path, "mkdir", side_effect=OSError("perm")):
            with self.assertRaisesRegex(ProvisionError, "could not prepare"):
                manage_owner_registry(self.layout, "login", registry="ghcr.io", owner="org", username="bot", token="tok")

    def test_environment_generate_creates_secret_server_side_and_supports_if_missing(self):
        from shiplord.environment import load_environment_file

        self.provision()
        env_path = self.layout.environments / "orders" / "app.env"
        # Seed with a comment and another variable to prove byte-identical preservation.
        env_path.write_text("# keep comment\nOTHER=existing-val\n")
        env_path.chmod(0o600)

        resp, code = run(envelope("environment", arguments={"operation": "generate", "key": "SESSION_SECRET",
                                                            "bytes": 32, "encoding": "hex", "if_missing": False}),
                         self.layout, self.system, {})
        self.assertEqual((code, resp["status"]), (0, "ok"), resp)
        self.assertEqual(resp["result"], {"key": "SESSION_SECRET", "changed": True,
                                          "keys": ["OTHER", "SESSION_SECRET"]})
        values = load_environment_file(env_path)
        secret_hex = values["SESSION_SECRET"]
        self.assertRegex(secret_hex, r"^[0-9a-f]{64}$")
        self.assertNotIn(secret_hex, json.dumps(resp))
        self.assertIn("# keep comment\nOTHER=existing-val\n", env_path.read_text())

        # --if-missing leaves existing value untouched.
        resp_keep, code_keep = run(envelope("environment", arguments={"operation": "generate", "key": "SESSION_SECRET",
                                                                      "bytes": 32, "encoding": "hex", "if_missing": True}),
                                   self.layout, self.system, {})
        self.assertEqual((code_keep, resp_keep["result"]),
                         (0, {"key": "SESSION_SECRET", "changed": False, "keys": ["OTHER", "SESSION_SECRET"]}))
        self.assertEqual(load_environment_file(env_path)["SESSION_SECRET"], secret_hex)

        # urlsafe encoding works and updates/creates cleanly.
        resp_url, code_url = run(envelope("environment", arguments={"operation": "generate", "key": "CSRF_SECRET",
                                                                    "bytes": 24, "encoding": "urlsafe"}),
                                 self.layout, self.system, {})
        self.assertEqual((code_url, resp_url["result"]["changed"]), (0, True))
        urlsafe_val = load_environment_file(env_path)["CSRF_SECRET"]
        self.assertRegex(urlsafe_val, r"^[A-Za-z0-9_-]{32}$")
        self.assertNotIn(urlsafe_val, json.dumps(resp_url))

        # Validation errors (reserved key, out-of-range bytes, bool bytes, bad encoding, non-bool if_missing).
        for bad_args in (
            {"operation": "generate", "key": "PORT"},
            {"operation": "generate", "key": "MY_SECRET", "bytes": 8},
            {"operation": "generate", "key": "MY_SECRET", "bytes": True},
            {"operation": "generate", "key": "MY_SECRET", "encoding": "base64"},
            {"operation": "generate", "key": "MY_SECRET", "if_missing": "yes"},
        ):
            with self.subTest(bad_args=bad_args):
                bad_resp, bad_code = run(envelope("environment", arguments=bad_args), self.layout, self.system, {})
                self.assertEqual(bad_code, 1)
                self.assertEqual(bad_resp["error"], "failed")

        # Corrupt app.env is refused with clear guidance.
        env_path.write_text("NOT A VALID LINE\n")
        env_path.chmod(0o600)
        corrupt_resp, corrupt_code = run(envelope("environment", arguments={"operation": "generate", "key": "NEW_KEY"}),
                                         self.layout, self.system, {})
        self.assertEqual(corrupt_code, 1)
        self.assertIn("env clear", corrupt_resp["message"])

    def test_provision_and_deprovision_through_the_admin_entry_point(self):
        response, code = run(encode(envelope()), self.layout, self.system, {})
        self.assertEqual((code, response["status"], response["request_id"]), (0, "ok", "req-1"))
        self.assertEqual(response["result"]["host_port"], 20000)
        response, code = run(encode(envelope("deprovision", arguments={})), self.layout, self.system, {})
        self.assertEqual((code, response["result"]["removed"]["registration"]), (0, True))

    def test_provision_update_through_the_admin_entry_point_keeps_the_account_and_port(self):
        run(encode(envelope()), self.layout, self.system, {})
        account = self.system.users["ship-orders"]
        arguments = dict(envelope()["arguments"], update=True, api_domain="new.example.com", max_memory_mb=8192)
        response, code = run(encode(envelope("provision", arguments=arguments)), self.layout, self.system, {})
        self.assertEqual(code, 0, response)
        self.assertEqual((response["result"]["api_domain"], response["result"]["max_memory_mb"]),
                         ("new.example.com", 8192))
        self.assertTrue(response["result"]["updated"])
        self.assertFalse(any(response["result"]["created"].values()))
        self.assertEqual(self.system.users["ship-orders"], account)
        self.assertEqual(json.loads((self.layout.registrations / "orders.json").read_text())["host_port"], 20000)

    def test_provision_update_refuses_a_changed_runtime_through_the_admin_entry_point(self):
        run(encode(envelope()), self.layout, self.system, {})
        before = self.snapshot()
        arguments = dict(envelope()["arguments"], update=True, runtime="native", image_repository=None)
        response, code = run(encode(envelope("provision", arguments=arguments)), self.layout, self.system, {})
        self.assertEqual((code, response["error"]), (1, "failed"))
        self.assertIn("cannot change it", response["message"])
        self.assertEqual(self.snapshot(), before)

    def test_update_must_be_the_boolean_true(self):
        run(encode(envelope()), self.layout, self.system, {})
        before = self.snapshot()
        for value in ("yes", 1, False):
            with self.subTest(value=value):
                arguments = dict(envelope()["arguments"], update=value)
                response, code = run(encode(envelope("provision", arguments=arguments)), self.layout, self.system, {})
                self.assertEqual((code, response["error"]), (2, "invalid_request"))
        self.assertEqual(self.snapshot(), before)

    def test_retire_must_be_the_boolean_true(self):
        run(encode(envelope()), self.layout, self.system, {})
        for value in ("yes", 1, False):
            with self.subTest(value=value):
                response, code = run(encode(envelope("deprovision", arguments={"retire": value})), self.layout, self.system, {})
                self.assertNotEqual(code, 0)
        self.assertTrue((self.layout.registrations / "orders.json").exists())

    def test_key_operations_through_the_admin_entry_point(self):
        run(encode(envelope()), self.layout, self.system, {})
        request = envelope("keys", arguments={"operation": "add", "label": "ci", "public_key": ed25519(2)})
        self.assertEqual(run(encode(request), self.layout, self.system, {})[0]["result"], {"changed": True})
        listing = run(encode(envelope("keys", arguments={"operation": "list"})), self.layout, self.system, {})[0]
        self.assertEqual([k["label"] for k in listing["result"]["keys"]], ["laptop", "ci"])

    def test_registered_deployment_accounts_are_denied(self):
        run(encode(envelope()), self.layout, self.system, {})
        uid = self.system.users["ship-orders"]["uid"]
        before = self.snapshot()
        response, code = run(encode(envelope("deprovision", arguments={})), self.layout, self.system,
                             {"SUDO_UID": str(uid)})
        self.assertEqual((code, response["error"]), (3, "denied"))
        self.assertEqual(self.snapshot(), before)
        response, code = run(encode(envelope("deprovision", arguments={})), self.layout, self.system,
                             {"SUDO_UID": "501"})
        self.assertEqual(code, 0)

    def test_errors_are_classified_by_exit_code(self):
        response, code = run(encode(envelope(version=2)), self.layout, self.system, {})
        self.assertEqual((code, response["status"], response["supported_versions"]), (4, "incompatible", [1]))
        for bad in ("garbage", encode(envelope(arguments={"runtime": "docker"})),
                    encode(envelope(arguments=dict(envelope()["arguments"], extra=1))),
                    encode(envelope(application_id="../x"))):
            with self.subTest(bad=str(bad)[:20]):
                self.assertEqual(run(bad, self.layout, self.system, {})[1], 2)
        failing = envelope()
        failing["arguments"]["public_key"] = "junk"
        response, code = run(encode(failing), self.layout, self.system, {})
        self.assertEqual((code, response["error"]), (1, "failed"))
        self.assertNotIn("junk", json.dumps(response))

    def test_matching_owner_registry_checks_only_matching_host_and_owner(self):
        import base64
        from shiplord.provision import matching_owner_registry

        self.assertIsNone(matching_owner_registry(self.layout, None))
        self.assertIsNone(matching_owner_registry(self.layout, "bad:repo"))
        self.assertIsNone(matching_owner_registry(self.layout, "ghcr.io/example/orders"))
        owner_dir = self.layout.owner_registry_logins / "ghcr.io" / "example"
        owner_dir.mkdir(parents=True, exist_ok=True)
        auth = base64.b64encode(b"pullbot:secret").decode()
        (owner_dir / "config.json").write_text(json.dumps({"auths": {"docker.io": {"auth": auth}}}))
        self.assertIsNone(matching_owner_registry(self.layout, "ghcr.io/example/orders"))
        (owner_dir / "config.json").write_text(json.dumps({"auths": {"ghcr.io": {"auth": auth}}}))
        self.assertEqual(matching_owner_registry(self.layout, "ghcr.io/example/orders"),
                         {"registry": "ghcr.io", "owner": "example", "username": "pullbot"})


if __name__ == "__main__":
    unittest.main()
