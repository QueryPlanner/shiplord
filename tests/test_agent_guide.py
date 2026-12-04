from __future__ import annotations

import json
import unittest
from unittest.mock import patch

import typer
from typer.testing import CliRunner

from shiplord import __version__, agent_guide, cli
from shiplord.protocol import PROTOCOL_VERSION


class AgentGuideTests(unittest.TestCase):
    def test_agent_guide_json_runs_offline_and_matches_all_registered_commands(self):
        with patch("subprocess.Popen", side_effect=AssertionError("must stay offline")), \
             patch("subprocess.run", side_effect=AssertionError("must stay offline")):
            result = CliRunner().invoke(cli.app, ["agent-guide", "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        data = json.loads(result.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["protocol_version"], PROTOCOL_VERSION)
        self.assertEqual(set(data["exit_codes"]), {"0", "1", "2", "3", "4", "5", "6"})
        self.assertEqual(set(data["auth_scopes"]), agent_guide.VALID_AUTH_SCOPES)
        names = [item["name"] for item in data["commands"]]
        self.assertEqual(names, sorted(names))
        self.assertIn("agent-guide", names)
        self.assertIn("server registry login", names)
        self.assertIn("env generate", names)
        for item in data["commands"]:
            self.assertIn(item["auth_scope"], agent_guide.VALID_AUTH_SCOPES, item)
            self.assertIsInstance(item["options"], list)
            self.assertIsInstance(item["arguments"], list)
            self.assertTrue(item["summary"], f"command {item['name']!r} is missing help summary")

    def test_agent_guide_human_output_renders_summary(self):
        result = CliRunner().invoke(cli.app, ["agent-guide"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn(f"shiplord {__version__}", result.stdout)
        self.assertIn("Exit codes:", result.stdout)
        self.assertIn("Auth scopes:", result.stdout)
        self.assertIn("shiplord deploy (app)", result.stdout)
        self.assertIn("shiplord provision (admin)", result.stdout)
        self.assertIn("shiplord agent-guide (local)", result.stdout)

    def test_build_guide_fails_loudly_on_command_drift(self):
        drift_app = typer.Typer()

        @drift_app.command("unmapped-command")
        def unmapped() -> None:
            """Unmapped test command."""

        with self.assertRaisesRegex(RuntimeError, "drift"):
            agent_guide.build_guide(drift_app)


if __name__ == "__main__":
    unittest.main()
