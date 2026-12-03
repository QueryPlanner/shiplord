from __future__ import annotations

import io
import os
import sys
import tarfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

import shiplord  # noqa: E402
from fakes import request  # noqa: E402
from shiplord.client import (AdminClient, ClientError, HelperClient, bootstrap_server, package_helper,  # noqa: E402
                             submit_and_wait, wait_for_job)
from shiplord.framing import read_frame, write_frame  # noqa: E402
from shiplord.installer import CLIENT_MODULES, helper_modules  # noqa: E402
from shiplord.privileged_host import serve  # noqa: E402
from shiplord.runtime import RuntimeFailure, release_id  # noqa: E402
from shiplord.worker import run_job  # noqa: E402
from test_helper_actions import HelperTestCase  # noqa: E402


def frame(message) -> bytes:
    buffer = io.BytesIO()
    write_frame(buffer, message)
    return buffer.getvalue()


class FakeProcess:
    """A process whose stdout already holds the frames a server would stream."""

    def __init__(self, data=b"", *, returncode=None):
        self.stdout, self.stdin, self.stderr = io.BytesIO(data), io.BytesIO(), io.BytesIO()
        self.returncode, self.killed, self.waits = returncode, False, 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waits += 1
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def kill(self):
        self.killed, self.returncode = True, -9


class ClientTestCase(HelperTestCase):
    """The client's runner is wired straight into the real privileged helper."""

    def setUp(self):
        super().setUp()
        self.commands: list[list[str]] = []
        patcher = patch("shiplord.privileged_host.authorize_application", lambda application_id: self.registration)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = HelperClient("orders", "admin@server.example.com", runner=self.runner,
                                   payload_runner=self.payload_runner, stream_runner=self.stream_runner)

    def payload_runner(self, command, header, path, timeout):
        self.commands.append(command)
        return self.runner(command, header + path.read_bytes(), timeout)

    def stream_runner(self, command, payload, timeout):
        self.commands.append(command)
        output = io.BytesIO()
        code = serve(io.BytesIO(payload), output, self.factory)
        return FakeProcess(output.getvalue(), returncode=code)

    def runner(self, command, payload, timeout):
        self.commands.append(command)
        output = io.BytesIO()
        code = serve(io.BytesIO(payload), output, self.factory)
        return output.getvalue(), b"", code

    def deploy_arguments_and_commit(self, **overrides):
        commit, arguments = self.deploy_arguments(**overrides)
        return commit, arguments


class HelperClientTests(ClientTestCase):
    def test_calls_go_to_the_application_login_through_the_dispatcher_with_host_key_checking(self):
        self.client.call("status")
        command = self.commands[0]
        self.assertEqual(command[-2:], ["ship-orders@server.example.com", "/usr/local/libexec/shiplord-dispatch"])
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertIn("BatchMode=yes", command)

    def test_errors_map_to_exit_codes(self):
        self.runner_response = None

        def respond(message):
            return lambda command, payload, timeout: (frame(message), b"", 1)
        cases = [({"status": "error", "error": "access_denied"}, 3), ({"status": "incompatible", "request_id": "r1",
                                                                       "supported_versions": [2]}, 4),
                 ({"status": "error", "request_id": "r1", "error": "invalid_request"}, 2),
                 ({"status": "error", "request_id": "r1", "error": "failed", "message": "disk full"}, 1)]
        for message, code in cases:
            with self.subTest(message=message):
                client = HelperClient("orders", "a@h", runner=respond(message))
                with self.assertRaises(ClientError) as caught:
                    client.call("status", request_id="r1")
                self.assertEqual(caught.exception.code, code)
        mismatched = HelperClient("orders", "a@h", runner=respond({"status": "ok", "request_id": "other", "result": {}}))
        with self.assertRaises(ClientError):
            mismatched.call("status", request_id="r1")
        garbage = HelperClient("orders", "a@h", runner=lambda c, p, t: (b"not a frame", b"", 0))
        with self.assertRaises(ClientError) as caught:
            garbage.call("status")
        self.assertEqual(caught.exception.code, 3)

    def follow(self, data, *, on_chunk=lambda chunk: None, request_id="r1"):
        self.process = FakeProcess(data)
        client = HelperClient("orders", "a@h", stream_runner=lambda command, payload, timeout: self.process)
        return client.follow("logs", arguments={"tail": 5, "follow": True}, timeout=10, on_chunk=on_chunk,
                             request_id=request_id)

    def test_follow_reads_streamed_frames_until_the_final_result(self):
        chunks = []
        data = (frame({"status": "stream", "request_id": "r1", "chunk": "one\n"})
                + frame({"status": "stream", "request_id": "r1", "chunk": "two\n"})
                + frame({"status": "ok", "request_id": "r1", "result": {"stopped": "timeout", "release": "a" * 12}}))
        self.assertEqual(self.follow(data, on_chunk=chunks.append),
                         {"stopped": "timeout", "release": "a" * 12})
        self.assertEqual(chunks, ["one\n", "two\n"])
        self.assertTrue(self.process.stdout.closed)

    def test_follow_reports_a_stream_cut_short(self):
        with self.assertRaises(ClientError) as caught:
            self.follow(frame({"status": "stream", "request_id": "r1", "chunk": "one\n"}))
        self.assertEqual(caught.exception.code, 3)

    def test_follow_surfaces_a_server_error_frame_and_closes_the_process(self):
        with self.assertRaises(ClientError) as caught:
            self.follow(frame({"status": "error", "request_id": "r1", "error": "failed", "message": "disk is full"}))
        self.assertEqual(str(caught.exception), "disk is full")
        self.assertTrue(self.process.killed)  # the process was still running, so it is stopped

    def test_follow_reports_a_rejected_request_as_invalid_rather_than_a_failure(self):
        # An older helper rejects the follow arguments as unknown, which is exit code 2, not a failure.
        with self.assertRaises(ClientError) as caught:
            self.follow(frame({"status": "error", "request_id": "r1", "error": "invalid_request"}))
        self.assertEqual((caught.exception.code, str(caught.exception)),
                         (2, "the server stopped the log stream (invalid_request)"))

    def test_follow_rejects_an_uncorrelated_frame(self):
        with self.assertRaises(ClientError) as caught:
            self.follow(frame({"status": "ok", "request_id": "other", "result": {}}))
        self.assertEqual(caught.exception.code, 1)

    def test_follow_closes_the_process_when_the_caller_interrupts(self):
        def interrupt(_chunk):
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.follow(frame({"status": "stream", "request_id": "r1", "chunk": "one\n"}), on_chunk=interrupt)
        self.assertTrue(self.process.killed)


class DeployFlowTests(ClientTestCase):
    def deploy(self, request_id="req-1", progress=None, **overrides):
        commit, arguments = self.deploy_arguments(**overrides)
        return submit_and_wait(self.client, "deploy", request_id=request_id, commit=commit, arguments=arguments,
                               timeout=60, on_progress=(progress or (lambda phase: None)), interval=0,
                               sleep=lambda seconds: self.work(request_id))

    def work(self, request_id):
        record = self.services_job(request_id)
        if record and record["state"] == "queued":
            run_job(self.services, "orders", request_id)

    def services_job(self, request_id):
        return self.call("status", job_id=request_id)[0]["result"]["job"]

    def test_deploy_submits_polls_and_returns_the_recorded_outcome_with_progress(self):
        phases = []
        outcome = self.deploy(progress=phases.append)
        self.assertEqual((outcome["status"], outcome["exit_code"]), ("succeeded", 0))
        self.assertEqual(phases[0], "queued")
        self.assertEqual(phases[-1], "finished")
        self.assertEqual(self.launcher.launched, [("orders", "req-1")])

    def test_failure_outcomes_keep_their_exit_codes(self):
        self.deploy()
        bad = {"commit": "c" * 40, "sequence": 1001, "artifact": request(image="d")["artifact"],
               "configuration": request()["configuration"]}
        self.runtime.start_errors[release_id(bad)] = RuntimeFailure("boom", "start")
        outcome = self.deploy("req-2", commit="c", image="d", sequence=1001)
        self.assertEqual((outcome["status"], outcome["exit_code"]), ("rolled_back", 5))

    def test_a_resent_request_after_success_is_answered_from_the_record(self):
        self.deploy()
        launched = len(self.launcher.launched)
        again = self.deploy()
        self.assertEqual(again["status"], "succeeded")
        self.assertEqual(len(self.launcher.launched), launched)

    def test_rejections_are_returned_immediately_without_polling(self):
        outcome = self.deploy(artifact={"kind": "docker", "image": "ghcr.io/example/other@sha256:" + "b" * 64})
        self.assertEqual((outcome["status"], outcome["exit_code"]), ("rejected", 2))

    def test_a_vanished_worker_is_reported_as_interrupted_with_the_recovery_hint(self):
        commit, arguments = self.deploy_arguments()
        self.launcher.active = False
        outcome = submit_and_wait(self.client, "deploy", request_id="req-1", commit=commit, arguments=arguments,
                                  timeout=60, interval=0, sleep=lambda s: None)
        self.assertEqual((outcome["status"], outcome["exit_code"]), ("interrupted", 6))
        self.assertIn("recover", outcome["detail"]["message"])

    def test_waiting_gives_up_at_the_deadline_and_says_the_job_may_still_run(self):
        commit, arguments = self.deploy_arguments()
        ticks = iter(range(0, 1000, 10))
        with self.assertRaisesRegex(ClientError, "may still be running"):
            submit_and_wait(self.client, "deploy", request_id="req-1", commit=commit, arguments=arguments, timeout=25,
                            interval=0, sleep=lambda s: None, clock=lambda: next(ticks))

    def test_brief_ssh_failures_while_polling_are_tolerated_but_persistent_ones_are_not(self):
        commit, arguments = self.deploy_arguments()
        self.client.call("deploy", request_id="req-1", commit=commit, arguments=arguments)
        run_job(self.services, "orders", "req-1")
        real, state = self.client.runner, {"failures": 0}

        def flaky(command, payload, timeout):
            if state["failures"] < state["limit"]:
                state["failures"] += 1
                raise ClientError("the SSH exchange timed out", 3)
            return real(command, payload, timeout)
        self.client.runner = flaky
        state["limit"] = 2
        self.assertEqual(wait_for_job(self.client, "req-1", timeout=60, interval=0, sleep=lambda s: None)["status"],
                         "succeeded")
        state.update(failures=0, limit=99)
        with self.assertRaises(ClientError):
            wait_for_job(self.client, "req-1", timeout=60, interval=0, sleep=lambda s: None)
        self.assertEqual(state["failures"], 5)


class FakeSsh:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, command, payload, timeout):
        self.calls.append((command, payload))
        return self.responses.pop(0)


def server_ssh(*responses, python=b"3 12\n"):
    """A server that answers the interpreter probe first, then ``responses`` in order."""
    return FakeSsh((python, b"", 0), *responses)


def ok(result=None):
    return frame({"status": "ok", "request_id": "x", "result": result or {}})


class AdminClientTests(unittest.TestCase):
    def test_passwordless_sudo_never_prompts_and_sends_one_frame(self):
        ssh = FakeSsh((ok({"host_port": 20000}), b"", 0))
        prompts = []
        client = AdminClient("appuser@server", prompt=prompts.append, runner=ssh)
        self.assertEqual(client.call("provision", "orders", {"a": 1}), {"host_port": 20000})
        command, payload = ssh.calls[0]
        self.assertEqual(command[-1], "sudo -n /usr/local/sbin/shiplord-admin")
        self.assertEqual(prompts, [])
        message = read_frame(io.BytesIO(payload))
        self.assertEqual((message["action"], message["application_id"], message["arguments"]), ("provision", "orders", {"a": 1}))

    def test_a_password_is_asked_only_after_sudo_says_it_is_required_and_goes_in_stdin_not_argv(self):
        ssh = FakeSsh((b"", b"sudo: a password is required\n", 1), (ok(), b"", 0))
        prompts = []
        AdminClient("appuser@server", prompt=lambda text: prompts.append(text) or "hunter2", runner=ssh).call(
            "keys", "orders", {"operation": "list"})
        self.assertEqual(len(prompts), 1)
        first_command, first_payload = ssh.calls[0]
        second_command, second_payload = ssh.calls[1]
        self.assertIn("sudo -S -p ''", second_command[-1])
        self.assertTrue(second_payload.startswith(b"hunter2\n"))
        self.assertNotIn(b"hunter2", first_payload)
        for command in (first_command, second_command):
            self.assertNotIn("hunter2", " ".join(command))
        self.assertEqual(read_frame(io.BytesIO(second_payload[len(b"hunter2\n"):]))["action"], "keys")

    def test_noninteractive_sudo_failure_returns_authorization_code_without_prompting(self):
        ssh = FakeSsh((b"", b"sudo: a password is required\n", 1))
        client = AdminClient("appuser@server", runner=ssh)
        with self.assertRaises(ClientError) as caught:
            client.call("keys", "orders", {})
        self.assertEqual((caught.exception.code, caught.exception.error_code), (3, "authorization_required"))
        self.assertEqual(len(ssh.calls), 1)
        self.assertIn("authorization", str(caught.exception))

    def test_a_rejected_password_or_sudo_failure_is_reported_without_echoing_the_password(self):
        ssh = FakeSsh((b"", b"sudo: a password is required\n", 1), (b"", b"Sorry, try again.\n", 1))
        with self.assertRaises(ClientError) as caught:
            AdminClient("appuser@server", prompt=lambda text: "hunter2", runner=ssh).call("keys", "orders", {})
        self.assertEqual(caught.exception.code, 3)
        self.assertNotIn("hunter2", str(caught.exception))
        denied = FakeSsh((b"", b"appuser is not in the sudoers file.\n", 1))
        with self.assertRaisesRegex(ClientError, "not in the sudoers"):
            AdminClient("appuser@server", runner=denied).call("keys", "orders", {})

    def test_server_errors_map_to_exit_codes(self):
        for message, code in (({"status": "error", "request_id": "x", "error": "denied"}, 3),
                              ({"status": "error", "request_id": "x", "error": "invalid_request"}, 2),
                              ({"status": "error", "request_id": "x", "error": "failed", "message": "port exhausted"}, 1),
                              ({"status": "incompatible", "request_id": "x", "supported_versions": [9]}, 4)):
            with self.subTest(message=message), self.assertRaises(ClientError) as caught:
                AdminClient("a@h", runner=FakeSsh((frame(message), b"", 1))).call("provision", "orders", {})
            self.assertEqual(caught.exception.code, code)

    def test_cached_sudo_password_reused_across_calls_and_zeroed_on_exit(self):
        ssh = FakeSsh(
            (b"", b"sudo: a password is required\n", 1),
            (ok({"applications": []}), b"", 0),
            (b"", b"sudo: a password is required\n", 1),
            (ok({"keys": ["A"]}), b"", 0),
        )
        prompts = []
        with AdminClient("appuser@server", prompt=lambda text: prompts.append(text) or "hunter2", runner=ssh) as client:
            self.assertEqual(client.call("apps", None, {}), {"applications": []})
            cached_ref = client._cached_password
            self.assertIsNotNone(cached_ref)
            self.assertEqual(client.call("environment", "orders", {"operation": "keys"}), {"keys": ["A"]})
        self.assertEqual(len(prompts), 1)
        self.assertIsNone(client._cached_password)
        self.assertEqual(bytes(cached_ref), b"")
        for command, _payload in ssh.calls:
            self.assertNotIn("hunter2", " ".join(command))

    def test_rejected_password_is_not_cached_and_stale_cached_password_is_cleared(self):
        rejected_fresh = FakeSsh((b"", b"sudo: a password is required\n", 1), (b"", b"Sorry, try again.\n", 1))
        client = AdminClient("appuser@server", prompt=lambda _text: "wrong-pass", runner=rejected_fresh)
        with self.assertRaises(ClientError) as caught:
            client.call("apps", None, {})
        self.assertEqual(caught.exception.code, 3)
        self.assertIsNone(client._cached_password)
        self.assertNotIn("wrong-pass", str(caught.exception))

        rejected_cached = FakeSsh(
            (b"", b"sudo: a password is required\n", 1),
            (ok({"applications": []}), b"", 0),
            (b"", b"sudo: a password is required\n", 1),
            (b"", b"Sorry, try again.\n", 1),
        )
        prompts = []
        client2 = AdminClient("appuser@server", prompt=lambda text: prompts.append(text) or "hunter2",
                              runner=rejected_cached)
        client2.call("apps", None, {})
        cached_ref = client2._cached_password
        with self.assertRaises(ClientError) as caught2:
            client2.call("environment", "orders", {"operation": "keys"})
        self.assertEqual(caught2.exception.code, 3)
        self.assertEqual(len(prompts), 1)
        self.assertIsNone(client2._cached_password)
        self.assertEqual(bytes(cached_ref), b"")


class BootstrapTests(unittest.TestCase):
    SOURCE = Path(shiplord.__file__).parent

    def test_the_upload_contains_exactly_the_server_modules_with_fixed_metadata_and_is_reproducible(self):
        data = package_helper(self.SOURCE)
        self.assertEqual(data, package_helper(self.SOURCE))
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            names = [member.name for member in archive.getmembers()]
            self.assertEqual(names, [f"shiplord/{name}" for name in helper_modules(self.SOURCE)])
            for member in archive.getmembers():
                self.assertEqual((member.uid, member.gid, member.mode, member.mtime), (0, 0, 0o644, 0))
        for client_only in CLIENT_MODULES:
            self.assertNotIn(f"shiplord/{client_only}", names)

    def test_bootstrap_uploads_runs_the_installer_under_sudo_and_always_cleans_up(self):
        result = {"version": "0.1.0-abc", "changed": {"code": True}}
        ssh = server_ssh((b"/tmp/shiplord-install.Ab12Cd34\n", b"", 0),
                         (frame({"status": "ok", "result": result}), b"", 0), (b"", b"", 0))
        self.assertEqual(bootstrap_server("appuser@server", self.SOURCE, runner=ssh), result)
        probe, upload, install, cleanup = ssh.calls
        self.assertIn("/usr/bin/python3", probe[0][-1])
        self.assertIn("sys.version_info", probe[0][-1])
        self.assertEqual(probe[1], b"")  # the probe sends nothing but the command
        self.assertIn("mktemp -d /tmp/shiplord-install.XXXXXXXX", upload[0][-1])
        self.assertTrue(tarfile.is_tarfile(io.BytesIO(upload[1])))
        self.assertTrue(install[0][-1].startswith("sudo -n /usr/bin/python3 -I -S -B -c "))
        self.assertTrue(install[0][-1].endswith("/tmp/shiplord-install.Ab12Cd34"))
        self.assertEqual(cleanup[0][-1], "rm -rf -- /tmp/shiplord-install.Ab12Cd34")

    def test_bootstrap_sends_allow_agent_admin_frame_only_when_opted_in(self):
        result = {"version": "0.3.0-abc", "changed": {"code": True, "admin_sudoers": True}}
        ssh = server_ssh((b"/tmp/shiplord-install.Ab12Cd34\n", b"", 0),
                         (frame({"status": "ok", "result": result}), b"", 0), (b"", b"", 0))
        self.assertEqual(bootstrap_server("appuser@server", self.SOURCE, runner=ssh, allow_agent_admin=True), result)
        install_payload = ssh.calls[2][1]
        self.assertEqual(read_frame(io.BytesIO(install_payload)), {"allow_agent_admin": True})

    def test_a_failed_install_still_removes_the_upload_and_reports_the_step(self):
        ssh = server_ssh((b"/tmp/shiplord-install.Ab12Cd34\n", b"", 0),
                         (frame({"status": "error", "message": "Caddy is not installed"}), b"", 1), (b"", b"", 0))
        with self.assertRaisesRegex(ClientError, "Caddy is not installed"):
            bootstrap_server("appuser@server", self.SOURCE, runner=ssh)
        self.assertTrue(ssh.calls[-1][0][-1].startswith("rm -rf -- "))

    def test_an_unexpected_upload_directory_is_never_used(self):
        for output in (b"/etc\n", b"/tmp/shiplord-install.$(id)\n", b"", b"/tmp/shiplord-install.Ab12Cd34/../x\n"):
            with self.subTest(output=output), self.assertRaises(ClientError):
                bootstrap_server("appuser@server", self.SOURCE, runner=server_ssh((output, b"", 0)))

    def test_a_server_with_an_old_interpreter_is_refused_before_the_helper_is_uploaded(self):
        ssh = FakeSsh((b"3 10\n", b"", 0))
        with self.assertRaises(ClientError) as caught:
            bootstrap_server("appuser@server", self.SOURCE, runner=ssh)
        message = str(caught.exception)
        self.assertEqual(caught.exception.code, 3)
        self.assertIn("/usr/bin/python3", message)
        self.assertIn("Python 3.11 or later", message)
        self.assertIn("3.10", message)
        self.assertEqual(len(ssh.calls), 1)  # nothing was uploaded or installed
        self.assertEqual(ssh.calls[0][1], b"")
        self.assertNotIn("shiplord-install", message)
        self.assertNotIn("\n", message)

    def test_a_server_without_a_usable_interpreter_is_refused(self):
        for answer, status in ((b"", 127), (b"", 0), (b"3\n", 0), (b"Traceback (most recent call last):\n", 0)):
            with self.subTest(answer=answer, status=status):
                ssh = FakeSsh((answer, b"", status))
                with self.assertRaises(ClientError) as caught:
                    bootstrap_server("appuser@server", self.SOURCE, runner=ssh)
                self.assertEqual(caught.exception.code, 3)
                self.assertIn("/usr/bin/python3", str(caught.exception))
                self.assertIn("Python 3.11 or later", str(caught.exception))
                self.assertEqual(len(ssh.calls), 1)

    def test_python_311_is_the_oldest_interpreter_accepted(self):
        result = {"version": "0.1.0-abc", "changed": {}}
        ssh = server_ssh((b"/tmp/shiplord-install.Ab12Cd34\n", b"", 0),
                         (frame({"status": "ok", "result": result}), b"", 0), (b"", b"", 0), python=b"3 11\n")
        self.assertEqual(bootstrap_server("appuser@server", self.SOURCE, runner=ssh), result)
        self.assertEqual(len(ssh.calls), 4)


if __name__ == "__main__":
    unittest.main()
