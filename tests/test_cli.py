"""End-to-end tests for the LogSentinel CLI."""

import io
import json
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from logsentinel.cli import (
    EXIT_DISCREPANCY,
    EXIT_ERROR,
    EXIT_OK,
    EXIT_TAMPERED,
    main,
)


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = main(args)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.logs = self.tmp_dir / "logs"
        self.logs.mkdir()
        self.state = self.tmp_dir / "state"
        (self.logs / "system.log").write_text("ok\n", encoding="utf-8")
        (self.logs / "auth.log").write_text("auth\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_args(self) -> list[str]:
        return ["--state-dir", str(self.state)]

    def test_full_cli_lifecycle(self) -> None:
        code, out, _ = _run_cli(self._base_args() + ["init", str(self.logs)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("2 file(s)", out)

        code, out, _ = _run_cli(self._base_args() + ["check", str(self.logs)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("VERIFIED", out)

        (self.logs / "auth.log").write_text("tampered\n", encoding="utf-8")
        code, out, _ = _run_cli(self._base_args() + ["check", str(self.logs), "--json"])
        self.assertEqual(code, EXIT_DISCREPANCY)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "DISCREPANCIES FOUND")
        self.assertEqual(payload["summary"]["modified"], 1)

        code, _, _ = _run_cli(
            self._base_args() + ["update", str(self.logs / "auth.log"), "--yes"]
        )
        self.assertEqual(code, EXIT_OK)

        code, out, _ = _run_cli(self._base_args() + ["status", "--json"])
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(json.loads(out)["hmac_valid"])

        code, out, _ = _run_cli(self._base_args() + ["watch", str(self.logs), "--interval", "0.01", "--iterations", "1"])
        self.assertEqual(code, EXIT_OK)

        code, out, _ = _run_cli(self._base_args() + ["audit", "--json"])
        self.assertEqual(code, EXIT_OK)
        events = [r["event"] for r in json.loads(out)]
        self.assertIn("init", events)
        self.assertIn("update", events)
        self.assertIn("check", events)

    def test_tampered_manifest_exits_2(self) -> None:
        _run_cli(self._base_args() + ["init", str(self.logs)])
        manifest_path = self.state / "manifest.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        data["root"] = "/evil"
        manifest_path.write_text(json.dumps(data), encoding="utf-8")

        code, _, err = _run_cli(self._base_args() + ["check", str(self.logs)])
        self.assertEqual(code, EXIT_TAMPERED)
        self.assertIn("SECURITY ALERT", err)

    def test_update_requires_confirmation_in_noninteractive_mode(self) -> None:
        _run_cli(self._base_args() + ["init", str(self.logs)])
        with mock.patch("sys.stdin", io.StringIO()):
            code, _, err = _run_cli(self._base_args() + ["update", str(self.logs / "auth.log")])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("--yes", err)


if __name__ == "__main__":
    unittest.main()
