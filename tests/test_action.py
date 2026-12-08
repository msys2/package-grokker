from __future__ import annotations

import re
import unittest
from pathlib import Path

ACTION = Path(__file__).resolve().parent.parent / "grok-artifacts" / "action.yml"

# The command the action has always run; AGENTS.md names it as a compatibility contract.
CONTRACT = 'python -u -P -m grokker "${args[@]}" -v -e "${repo,,}" artifact_dir "${packagepath}"'


class ActionContractTests(unittest.TestCase):
    """action.yml is composite YAML run by GitHub, so these check its text rather than executing it."""

    def setUp(self) -> None:
        self.text = ACTION.read_text(encoding="utf-8")

    def test_grok_command_line_is_unchanged(self) -> None:
        self.assertEqual(self.text.count(CONTRACT), 1)

    def test_json_report_is_only_passed_when_report_artifact_is_set(self) -> None:
        self.assertEqual(self.text.count("--json-report"), 1)
        self.assertRegex(
            self.text, r'if \[ -n "\$\{report_artifact\}" \]; then\s+args\+=\(--json-report "\$\{report_path\}"\)'
        )

    def test_report_artifact_defaults_to_disabled(self) -> None:
        self.assertRegex(self.text, r"report-artifact:\n(?:    .*\n)*?    default: ''")

    def test_upload_step_runs_after_failures_but_only_when_enabled(self) -> None:
        self.assertIn("if: ${{ !cancelled() && inputs.report-artifact != '' }}", self.text)

    def test_report_path_matches_between_scan_and_upload(self) -> None:
        paths = re.findall(r"\$\{\{ runner\.temp \}\}/grokker-report\.json", self.text)
        self.assertEqual(len(paths), 2)

    def test_upload_action_is_pinned_to_a_commit(self) -> None:
        self.assertRegex(self.text, r"actions/upload-artifact@[0-9a-f]{40} # v\d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
