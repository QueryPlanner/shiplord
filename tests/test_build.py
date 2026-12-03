from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from shiplord import build, cli

COMMIT = "a" * 40
DIGEST = "sha256:" + "c" * 64
REPOSITORY = "ghcr.io/queryplanner/orders"


class Completed:
    def __init__(self, returncode: int = 0, stdout: str = ""):
        self.returncode, self.stdout = returncode, stdout


class FakeDocker:
    """A fake docker process that writes the metadata file buildx would write."""

    def __init__(self, digest: str | None = DIGEST, returncode: int = 0, metadata: str | None = None):
        self.digest, self.returncode, self.metadata = digest, returncode, metadata
        self.calls: list[list[str]] = []

    def __call__(self, argv, *, timeout=None, stdout=None):
        self.calls.append(list(argv))
        if self.metadata is not None:
            Path(argv[argv.index("--metadata-file") + 1]).write_text(self.metadata)
        elif self.returncode == 0 and self.digest is not None:
            Path(argv[argv.index("--metadata-file") + 1]).write_text(
                json.dumps({"containerimage.digest": self.digest}))
        return Completed(self.returncode)


class FakeGit:
    def __init__(self, returncode: int = 0, stdout: str = ""):
        self.returncode, self.stdout = returncode, stdout
        self.calls: list[tuple[list[str], Path]] = []

    def __call__(self, argv, directory):
        self.calls.append((list(argv), directory))
        return Completed(self.returncode, self.stdout)


class BuilderTests(unittest.TestCase):
    def builder(self, docker=None, git=None, directory=None):
        return build.Builder(runner=docker or FakeDocker(), git_runner=git or FakeGit(),
                             directory=directory or Path(tempfile.gettempdir()))

    def test_a_dirty_tree_is_refused_before_docker_runs(self):
        docker, git = FakeDocker(), FakeGit(stdout=" M ship.toml\n?? scratch\n")
        builder = self.builder(docker, git)
        with self.assertRaises(build.BuildError) as caught:
            builder.require_clean_tree()
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("uncommitted changes", str(caught.exception))
        self.assertIn("ship.toml", str(caught.exception))
        self.assertEqual(caught.exception.details, {"dirty_paths": ["scratch", "ship.toml"], "dirty_count": 2})
        self.assertEqual(docker.calls, [])
        self.assertEqual(git.calls[0][0], ["git", "status", "--porcelain", "--untracked-files=normal"])

    def test_a_clean_tree_passes(self):
        git = FakeGit(stdout="")
        self.builder(git=git).require_clean_tree()
        self.assertEqual(len(git.calls), 1)

    def test_git_failures_are_prerequisite_errors(self):
        with self.assertRaises(build.BuildError) as caught:
            self.builder(git=FakeGit(returncode=128)).require_clean_tree()
        self.assertEqual(caught.exception.code, 3)

        def missing(argv, directory):
            raise OSError("not found")

        with self.assertRaises(build.BuildError) as caught:
            self.builder(git=missing).require_clean_tree()
        self.assertEqual(caught.exception.code, 3)

        def timed_out(argv, directory):
            raise subprocess.TimeoutExpired(argv, 30)

        with self.assertRaises(build.BuildError) as caught:
            self.builder(git=timed_out).require_clean_tree()
        self.assertEqual(caught.exception.code, 3)

    def test_the_build_pushes_one_platform_with_the_revision_label(self):
        docker = FakeDocker()
        with tempfile.TemporaryDirectory() as directory:
            builder = self.builder(docker, directory=Path(directory))
            prepared = builder.plan(repository=REPOSITORY, tag="v1", platform="linux/arm64", commit=COMMIT)
            artifact = builder.build_and_push(prepared)
        self.assertEqual(artifact, {"repository": REPOSITORY, "tag": "v1", "platform": "linux/arm64",
                                    "revision": COMMIT, "digest": DIGEST, "image": f"{REPOSITORY}@{DIGEST}"})
        argv = docker.calls[0]
        self.assertEqual(argv[:3], ["docker", "buildx", "build"])
        self.assertIn("--push", argv)
        self.assertEqual(argv[argv.index("--platform") + 1], "linux/arm64")
        self.assertEqual(argv[argv.index("--tag") + 1], REPOSITORY + ":v1")
        self.assertEqual(argv[argv.index("--label") + 1], "org.opencontainers.image.revision=" + COMMIT)
        metadata = Path(argv[argv.index("--metadata-file") + 1])
        self.assertFalse(metadata.exists())  # the metadata directory is cleaned up after the digest is read
        self.assertEqual(argv[-1], directory)

    def test_the_default_platform_is_the_common_server_platform(self):
        self.assertEqual(build.DEFAULT_PLATFORM, "linux/amd64")
        prepared = self.builder().plan(repository=REPOSITORY, tag=COMMIT, platform=build.DEFAULT_PLATFORM,
                                       commit=COMMIT)
        self.assertEqual(prepared["platform"], "linux/amd64")

    def test_invalid_tags_and_platforms_are_rejected_before_docker_runs(self):
        docker = FakeDocker()
        cases = ({"tag": "bad tag"}, {"tag": "x" * 129}, {"platform": "linux/386"},
                 {"platform": "windows/amd64"})
        for kwargs in cases:
            options = {"repository": REPOSITORY, "tag": COMMIT, "platform": build.DEFAULT_PLATFORM, "commit": COMMIT}
            options.update(kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(build.BuildError) as caught:
                self.builder(docker).plan(**options)
            self.assertEqual(caught.exception.code, 2)
        self.assertEqual(docker.calls, [])

    def test_a_failed_build_reports_the_exit_code_and_no_image(self):
        docker = FakeDocker(returncode=7)
        prepared = self.builder(docker).plan(repository=REPOSITORY, tag="v1", platform="linux/amd64", commit=COMMIT)
        with self.assertRaises(build.BuildError) as caught:
            self.builder(docker).build_and_push(prepared)
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("exit 7", str(caught.exception))

    def test_missing_or_malformed_metadata_is_refused(self):
        for metadata, expected in (("{}", "did not report"), ("not json", "not valid JSON"),
                                   ('{"containerimage.digest": "sha256:abc"}', "did not report")):
            with self.subTest(metadata=metadata):
                docker = FakeDocker(metadata=metadata)
                prepared = self.builder(docker).plan(repository=REPOSITORY, tag="v1", platform="linux/amd64",
                                                     commit=COMMIT)
                with self.assertRaises(build.BuildError) as caught:
                    self.builder(docker).build_and_push(prepared)
                self.assertEqual(caught.exception.code, 1)
                self.assertIn(expected, str(caught.exception))

    def test_a_missing_docker_binary_is_a_prerequisite_error(self):
        def missing(argv, *, timeout=None, stdout=None):
            raise OSError("not found")
        prepared = self.builder().plan(repository=REPOSITORY, tag="v1", platform="linux/amd64", commit=COMMIT)
        with self.assertRaises(build.BuildError) as caught:
            self.builder(missing).build_and_push(prepared)
        self.assertEqual(caught.exception.code, 3)

    def test_a_timed_out_build_is_a_failure(self):
        def timed_out(argv, *, timeout=None, stdout=None):
            raise subprocess.TimeoutExpired(argv, timeout)
        prepared = self.builder().plan(repository=REPOSITORY, tag="v1", platform="linux/amd64", commit=COMMIT)
        with self.assertRaises(build.BuildError) as caught:
            self.builder(timed_out).build_and_push(prepared)
        self.assertEqual(caught.exception.code, 1)


class ReleaseCliTests(unittest.TestCase):
    def manifest(self, **changes):
        value = {"name": "orders", "server": "production", "runtime": "docker",
                 "github": {"repository": "QueryPlanner/orders"}}
        value.update(changes)
        return value

    def invoke(self, arguments, *, docker=None, git=None, deploy_result=None, manifest=None):
        docker = docker or FakeDocker()
        git = git or FakeGit()
        with tempfile.TemporaryDirectory() as directory:
            builder = build.Builder(runner=docker, git_runner=git, directory=Path(directory))
            deploy_result = deploy_result or {"ok": True, "status": "succeeded", "commit": COMMIT,
                                              "artifact": f"{REPOSITORY}@{DIGEST}"}
            with patch("shiplord.cli._manifest", return_value=manifest or self.manifest()), \
                    patch("shiplord.cli._helper"), \
                    patch("shiplord.cli._head_commit", return_value=COMMIT), \
                    patch("shiplord.cli.commands.commit_sequence", return_value=1001), \
                    patch("shiplord.commands.build.Builder", return_value=builder), \
                    patch("shiplord.cli.commands.deploy_application", return_value=(0, deploy_result)) as deploy:
                result = CliRunner().invoke(cli.app, arguments)
        return result, docker, git, deploy

    def test_a_real_dirty_checkout_is_refused_without_building(self):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=repository, check=True)
            (repository / "ship.toml").write_text("schema_version = 1\n")
            subprocess.run(["git", "add", "."], cwd=repository, check=True)
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "initial"],
                           cwd=repository, check=True)
            (repository / "app.py").write_text("changed\n")
            docker = FakeDocker()
            builder = build.Builder(runner=docker, directory=repository)  # the real git runner
            with patch("shiplord.cli._manifest", return_value=self.manifest()), \
                    patch("shiplord.cli._helper"), \
                    patch("shiplord.cli._head_commit", return_value=COMMIT), \
                    patch("shiplord.cli.commands.commit_sequence", return_value=1001), \
                    patch("shiplord.commands.build.Builder", return_value=builder), \
                    patch("shiplord.cli.commands.deploy_application") as deploy:
                result = CliRunner().invoke(cli.app, ["release", "--json"])
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(docker.calls, [])
        deploy.assert_not_called()
        self.assertIn("uncommitted changes", json.loads(result.stdout)["error"])

    def test_release_builds_pushes_and_deploys_the_pushed_digest(self):
        result, docker, git, deploy = self.invoke(["release", "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(git.calls), 1)  # the clean-tree check ran first
        self.assertEqual(len(docker.calls), 1)
        argv = docker.calls[0]
        self.assertIn("--push", argv)
        self.assertEqual(argv[argv.index("--platform") + 1], "linux/amd64")
        self.assertEqual(argv[argv.index("--tag") + 1], f"{REPOSITORY}:{COMMIT}")
        self.assertEqual(argv[argv.index("--label") + 1], "org.opencontainers.image.revision=" + COMMIT)
        deploy.assert_called_once()
        options = deploy.call_args.kwargs
        self.assertEqual(options["image"], f"{REPOSITORY}@{DIGEST}")
        self.assertEqual(options["commit"], COMMIT)
        self.assertEqual(options["sequence"], 1001)
        output = json.loads(result.stdout)
        self.assertEqual(output["build"]["digest"], DIGEST)
        self.assertEqual(output["build"]["image"], f"{REPOSITORY}@{DIGEST}")
        self.assertEqual(output["build"]["platform"], "linux/amd64")

    def test_a_dirty_tree_stops_the_release_before_the_build_and_the_deploy(self):
        result, docker, git, deploy = self.invoke(["release", "--json"], git=FakeGit(stdout=" M app.py\n"))
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(len(git.calls), 1)
        self.assertEqual(docker.calls, [])
        deploy.assert_not_called()
        self.assertIn("uncommitted changes", json.loads(result.stdout)["error"])

    def test_a_failed_build_is_not_deployed(self):
        result, docker, _git, deploy = self.invoke(["release", "--json"], docker=FakeDocker(returncode=1))
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(len(docker.calls), 1)
        deploy.assert_not_called()
        self.assertIn("build failed", json.loads(result.stdout)["error"])

    def test_a_repository_deploy_would_refuse_is_rejected_before_the_build(self):
        result, docker, _git, deploy = self.invoke(
            ["release", "--image-repository", "ghcr.io/Example/Orders", "--json"])
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(docker.calls, [])
        deploy.assert_not_called()
        # The registry policy refuses the uppercase repository before Docker runs or the server is contacted.
        self.assertIn("image repository", json.loads(result.stdout)["error"])

    def test_release_reports_the_build_and_deployment_in_readable_output(self):
        result, _docker, _git, deploy = self.invoke(["release"])
        self.assertEqual(result.exit_code, 0, result.output)
        deploy.assert_called_once()
        self.assertIn(f"Image: {REPOSITORY}@{DIGEST}", result.output)
        self.assertIn("Platform: linux/amd64", result.output)
        self.assertIn("Outcome: succeeded", result.output)

    def test_a_native_application_is_refused_before_any_build(self):
        result, docker, _git, deploy = self.invoke(["release", "--json"], manifest=self.manifest(runtime="native"))
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(docker.calls, [])
        deploy.assert_not_called()
        self.assertIn("deploy --binary", json.loads(result.stdout)["error"])

    def test_release_uses_an_explicit_repository_and_tag(self):
        result, docker, _git, _deploy = self.invoke(
            ["release", "--image-repository", "ghcr.io/example/other", "--tag", "v2", "--platform", "linux/arm64",
             "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        argv = docker.calls[0]
        self.assertEqual(argv[argv.index("--tag") + 1], "ghcr.io/example/other:v2")
        self.assertEqual(argv[argv.index("--platform") + 1], "linux/arm64")
        output = json.loads(result.stdout)
        self.assertEqual(output["build"]["repository"], "ghcr.io/example/other")
        self.assertEqual(output["build"]["tag"], "v2")
        self.assertEqual(output["build"]["platform"], "linux/arm64")

    def test_dirty_tree_reports_bounded_sorted_dirty_paths_and_count(self):
        # Mix leading-space unstaged edit on line 1, rename, and >20 untracked files.
        lines = [" M app.py", "R  old.py -> renamed.py", ""] + [f"?? .cache/f{i:02d}.tmp" for i in range(25)]
        status_out = "\n".join(lines) + "\n"
        result, docker, _git, deploy = self.invoke(["release", "--json"], git=FakeGit(stdout=status_out))
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(docker.calls, [])
        deploy.assert_not_called()
        payload = json.loads(result.stdout)
        self.assertEqual(payload["dirty_count"], 27)
        self.assertEqual(len(payload["dirty_paths"]), 20)
        self.assertEqual(payload["dirty_paths"], sorted(payload["dirty_paths"]))
        self.assertIn(".cache/f00.tmp", payload["error"])
        self.assertIn("+22 more", payload["error"])

        # Human output also surfaces sample paths.
        human, _, _, _ = self.invoke(["release"], git=FakeGit(stdout=" M app.py\n?? .cloudflare/cache\n"))
        self.assertEqual(human.exit_code, 2)
        self.assertIn("app.py", human.output)
        self.assertIn(".cloudflare/cache", human.output)

    def test_allow_untracked_permits_untracked_only_and_still_refuses_tracked_changes(self):
        ok_res, docker, _git, deploy = self.invoke(
            ["release", "--allow-untracked", "--json"], git=FakeGit(stdout="?? .cloudflare/cache/\n"))
        self.assertEqual(ok_res.exit_code, 0, ok_res.output)
        self.assertEqual(len(docker.calls), 1)
        deploy.assert_called_once()
        self.assertTrue(json.loads(ok_res.stdout)["build"]["allow_untracked"])

        # Modified/staged tracked files are ALWAYS refused even with --allow-untracked.
        bad_res, docker2, _git2, deploy2 = self.invoke(
            ["release", "--allow-untracked", "--json"], git=FakeGit(stdout=" M app.py\n?? .cloudflare/cache/\n"))
        self.assertEqual(bad_res.exit_code, 2, bad_res.output)
        self.assertEqual(docker2.calls, [])
        deploy2.assert_not_called()
        payload = json.loads(bad_res.stdout)
        self.assertEqual(payload["dirty_paths"], ["app.py"])
        self.assertEqual(payload["dirty_count"], 1)

    def test_release_preflight_stops_before_docker_build_on_unprovisioned_or_incompatible_helper(self):
        from unittest.mock import Mock
        from shiplord.client import ClientError

        for code, err in ((3, ClientError("access denied", 3)),
                          (4, ClientError("the server helper speaks a different protocol version", 4))):
            with self.subTest(code=code):
                docker = FakeDocker()
                git = FakeGit()
                helper = Mock()
                helper.call.side_effect = err
                with tempfile.TemporaryDirectory() as directory:
                    builder = build.Builder(runner=docker, git_runner=git, directory=Path(directory))
                    with patch("shiplord.cli._manifest", return_value=self.manifest()), \
                         patch("shiplord.cli._helper", return_value=helper), \
                         patch("shiplord.cli._head_commit", return_value=COMMIT), \
                         patch("shiplord.cli.commands.commit_sequence", return_value=1001), \
                         patch("shiplord.commands.build.Builder", return_value=builder), \
                         patch("shiplord.cli.commands.deploy_application") as deploy:
                        res = CliRunner().invoke(cli.app, ["release", "--json"])
                self.assertEqual(res.exit_code, code, res.output)
                self.assertEqual(docker.calls, [])
                deploy.assert_not_called()
                helper.call.assert_called_once_with("capabilities")

    def test_release_direct_builds_archive_checks_feature_and_deploys_without_registry(self):
        from unittest.mock import Mock
        from shiplord.privileged_host import DIRECT_IMAGE_FEATURE
        from tests.test_payload import make_docker_archive

        # Older helper lacking docker_direct_v1 fails fast with exit 4 BEFORE invoking docker buildx.
        old_helper = Mock()
        old_helper.call.return_value = {"actions": ["capabilities", "deploy"]}
        docker = FakeDocker()
        with tempfile.TemporaryDirectory() as directory:
            builder = build.Builder(runner=docker, git_runner=FakeGit(), directory=Path(directory))
            manifest_no_repo = {"name": "orders", "server": "production", "runtime": "docker"}
            with patch("shiplord.cli._manifest", return_value=manifest_no_repo), \
                 patch("shiplord.cli._helper", return_value=old_helper), \
                 patch("shiplord.cli._head_commit", return_value=COMMIT), \
                 patch("shiplord.cli.commands.commit_sequence", return_value=1001), \
                 patch("shiplord.commands.build.Builder", return_value=builder), \
                 patch("shiplord.cli.commands.deploy_application") as deploy:
                old_res = CliRunner().invoke(cli.app, ["release", "--direct", "--json"])
        self.assertEqual(old_res.exit_code, 4, old_res.output)
        self.assertEqual(docker.calls, [])
        deploy.assert_not_called()

        # Newer helper with docker_direct_v1 builds tar, gzips it, and passes --image-archive to deploy_application.
        new_helper = Mock()
        new_helper.call.return_value = {"actions": ["capabilities", "deploy", DIRECT_IMAGE_FEATURE]}
        expected_id = {"value": ""}

        def fake_direct_docker(argv, *, timeout, stdout=None):
            out_opt = argv[argv.index("--output") + 1]
            dest = Path(out_opt.split("dest=", 1)[1])
            _data, img_id = make_docker_archive(dest, compress=False)
            expected_id["value"] = img_id
            return subprocess.CompletedProcess(argv, 0)

        with tempfile.TemporaryDirectory() as directory:
            builder = build.Builder(runner=fake_direct_docker, git_runner=FakeGit(stdout="?? tmp.cache\n"),
                                    directory=Path(directory))
            manifest_no_repo = {"name": "orders", "server": "production", "runtime": "docker"}
            deploy_out = {"ok": True, "status": "succeeded", "commit": COMMIT}
            with patch("shiplord.cli._manifest", return_value=manifest_no_repo), \
                 patch("shiplord.cli._helper", return_value=new_helper), \
                 patch("shiplord.cli._head_commit", return_value=COMMIT), \
                 patch("shiplord.cli.commands.commit_sequence", return_value=1001), \
                 patch("shiplord.commands.build.Builder", return_value=builder), \
                 patch("shiplord.cli.commands.deploy_application", return_value=(0, deploy_out)) as deploy:
                ok_res = CliRunner().invoke(cli.app, ["release", "--direct", "--allow-untracked", "--json"])
        self.assertEqual(ok_res.exit_code, 0, ok_res.output)
        payload = json.loads(ok_res.stdout)
        self.assertTrue(payload["build"]["direct"])
        self.assertTrue(payload["build"]["allow_untracked"])
        self.assertEqual(payload["build"]["image"], expected_id["value"])
        self.assertIsNotNone(deploy.call_args.kwargs["image_archive"])

    def test_build_archive_error_paths_and_deploy_image_archive_cli(self):
        from unittest.mock import Mock
        from shiplord import commands
        from shiplord.privileged_host import DIRECT_IMAGE_FEATURE
        from tests.test_payload import make_docker_archive

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepared = build.Builder().plan(repository="direct", tag=COMMIT, platform="linux/amd64", commit=COMMIT)
            dest = root / "out.tar.gz"
            for runner, code, pattern in (
                (Mock(side_effect=subprocess.TimeoutExpired(["docker"], 1)), 1, "timed out"),
                (Mock(side_effect=OSError("no docker")), 3, "could not run docker"),
                (Mock(return_value=subprocess.CompletedProcess([], 1)), 1, "build failed"),
                (Mock(return_value=subprocess.CompletedProcess([], 0)), 1, "wrote no image archive"),
            ):
                with self.subTest(pattern=pattern), self.assertRaises(build.BuildError) as caught:
                    build.Builder(runner=runner).build_archive(prepared, dest)
                self.assertEqual(caught.exception.code, code)
                self.assertIn(pattern, str(caught.exception))

            # Corrupt archive written by docker fails inspection.
            def write_garbage(argv, *, timeout, stdout=None):
                Path(argv[argv.index("--output") + 1].split("dest=", 1)[1]).write_bytes(b"not tar")
                return subprocess.CompletedProcess(argv, 0)

            with self.assertRaisesRegex(build.BuildError, "unusable"):
                build.Builder(runner=write_garbage).build_archive(prepared, dest)

            # Unwritable archive destination raises BuildError without deploying.
            def write_valid_tar(argv, *, timeout, stdout=None):
                make_docker_archive(Path(argv[argv.index("--output") + 1].split("dest=", 1)[1]), compress=False)
                return subprocess.CompletedProcess(argv, 0)

            with self.assertRaisesRegex(build.BuildError, "could not package"):
                build.Builder(runner=write_valid_tar).build_archive(prepared, root / "missing-dir" / "out.tar.gz")

            # docker_archive_artifact & deploy_application edge-case validations.
            with self.assertRaisesRegex(commands.CommandError, "could not read"):
                commands.docker_archive_artifact(root / "does-not-exist.tar.gz")
            empty_file = root / "empty.tar.gz"
            empty_file.write_bytes(b"")
            with self.assertRaisesRegex(commands.CommandError, "between 1 byte"):
                commands.docker_archive_artifact(empty_file)
            bad_file = root / "bad.tar.gz"
            bad_file.write_bytes(b"not a tar")
            with self.assertRaises(commands.CommandError) as bad_err:
                commands.docker_archive_artifact(bad_file)
            self.assertEqual(bad_err.exception.code, 2)

            # Deploy --image-archive CLI paths.
            archive = root / "app.tar.gz"
            _data, img_id = make_docker_archive(archive, compress=True)
            native_manifest = self.manifest(runtime="native")
            docker_manifest = self.manifest(runtime="docker")

            with self.assertRaisesRegex(commands.CommandError, "native binary"):
                commands._deploy_arguments(native_manifest, {"kind": "docker", "source": "archive", "image": img_id},
                                           1, False)
            with self.assertRaisesRegex(commands.CommandError, "specify exactly one"):
                commands.deploy_application(docker_manifest, Mock(), commit=COMMIT, sequence=1)

            # release_application(direct=True) error paths.
            with self.assertRaisesRegex(commands.CommandError, "40-character"):
                commands.release_application(docker_manifest, Mock(), commit="bad", direct=True)
            dirty_builder = build.Builder(git_runner=FakeGit(stdout=" M src/app.py\n"))
            with self.assertRaises(commands.CommandError) as dirty_err:
                commands.release_application(docker_manifest, Mock(), commit=COMMIT, direct=True,
                                             builder=dirty_builder)
            self.assertEqual(dirty_err.exception.details["dirty_paths"], ["src/app.py"])
            failing_builder = build.Builder(runner=Mock(return_value=subprocess.CompletedProcess([], 1)),
                                            git_runner=FakeGit())
            ok_helper = Mock()
            ok_helper.call.return_value = {"actions": ["capabilities", "deploy", DIRECT_IMAGE_FEATURE]}
            with self.assertRaisesRegex(commands.CommandError, "build failed"):
                commands.release_application(docker_manifest, ok_helper, commit=COMMIT, direct=True,
                                             builder=failing_builder)

            # Conflicting artifact flags -> exit 2.
            self.assertEqual(CliRunner().invoke(
                cli.app, ["deploy", "--image-archive", str(archive), "--image", f"{REPOSITORY}@{DIGEST}", "--json"]
            ).exit_code, 2)

            # Native manifest rejects --image-archive before SSH.
            with patch("shiplord.cli._manifest", return_value=native_manifest):
                res_nat = CliRunner().invoke(cli.app, ["deploy", "--image-archive", str(archive),
                                                       "--commit", COMMIT, "--json"])
            self.assertEqual(res_nat.exit_code, 2, res_nat.output)

            # Valid archive deploys through submit_and_wait with payload=archive.
            helper = Mock()
            helper.call.return_value = {"actions": ["capabilities", "deploy", DIRECT_IMAGE_FEATURE]}
            outcome = {"status": "succeeded", "exit_code": 0, "detail": {"release": {"commit": COMMIT, "artifact": img_id}}}
            full_manifest = {
                "schema_version": 1, "name": "orders", "server": "production", "template": "generic",
                "runtime": "docker", "http": {"api_domain": "orders.example.com", "frontend_origins": [],
                                              "container_port": 8080, "readiness_path": "/ready"},
                "resources": {"memory_mb": 512},
                "deploy": {"readiness_timeout_seconds": 90, "retain_successful_releases": 2},
            }
            helper.call.return_value = {"actions": ["capabilities", "deploy", "docker_generic_v1", DIRECT_IMAGE_FEATURE]}
            with patch("shiplord.cli._manifest", return_value=full_manifest), \
                 patch("shiplord.cli._helper", return_value=helper), \
                 patch("shiplord.commands.commit_sequence", return_value=1001), \
                 patch("shiplord.commands.submit_and_wait", return_value=outcome) as submit:
                res_ok = CliRunner().invoke(
                    cli.app, ["deploy", "--image-archive", str(archive), "--commit", COMMIT,
                              "--no-verify-public", "--json"])
            self.assertEqual(res_ok.exit_code, 0, res_ok.output)
            self.assertEqual(submit.call_args.kwargs["payload"], archive)
            self.assertEqual(submit.call_args.kwargs["arguments"]["artifact"]["image"], img_id)

            # Standard registry image path still passes payload=None.
            with patch("shiplord.commands.submit_and_wait", return_value=outcome) as submit_reg:
                code_reg, _res_reg = commands.deploy_application(
                    full_manifest, helper, image=f"{REPOSITORY}@{DIGEST}", commit=COMMIT,
                    sequence=1002, verify_public=False)
            self.assertEqual(code_reg, 0)
            self.assertIsNone(submit_reg.call_args.kwargs["payload"])


if __name__ == "__main__":
    unittest.main()
