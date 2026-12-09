#!/usr/bin/env python3
"""
Regression test suite for AREA (Anti-Reverse Engineering Anything) v1.0.1.
Zero external dependencies (Python 3.9+ stdlib unittest).
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "skills" / "area" / "scripts" / "area_audit.py"
sys.path.insert(0, str(SCRIPT.parent))

import area_audit  # noqa: E402


def make_exec_script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class TestAreaAuditHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_zero_filled_non_executable_file_grades_f_never_a(self) -> None:
        zeros = self.dir / "zeros.bin"
        zeros.write_bytes(b"\x00" * 4096)
        out = self.dir / "zeros_report.json"

        proc = self.run_cli("full", str(zeros), "--max-insns", "1000", "--output", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(out.read_text(encoding="utf-8"))

        self.assertEqual(report["perimeter_grade"], "F")
        self.assertGreaterEqual(report["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(report["disasm"]["status"], "FAIL")
        self.assertFalse(report["stealth"]["binary_format"]["is_native_binary"])
        self.assertEqual(report["stealth"]["binary_format"]["format"], "zero_filled")

    def test_empty_and_plaintext_files_grade_f(self) -> None:
        for name, content in [("empty.bin", b""), ("readme.txt", b"hello world plaintext\n")]:
            target = self.dir / name
            target.write_bytes(content)
            out = self.dir / f"{name}.json"
            proc = self.run_cli("full", str(target), "--max-insns", "500", "--output", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["perimeter_grade"], "F", f"{name} must grade F")
            self.assertEqual(report["disasm"]["status"], "FAIL")

    def test_incomplete_pillar_never_grades_a(self) -> None:
        grade, counts = area_audit.compute_grade(
            [{"severity": "MEDIUM", "category": "disasm.tool_unavailable", "message": "missing"}],
            incomplete_pillars=["disasm"],
        )
        self.assertEqual(grade, "INCOMPLETE")
        self.assertEqual(counts["MEDIUM"], 1)

        # Critical failures still override INCOMPLETE to F
        grade_f, _ = area_audit.compute_grade(
            [{"severity": "CRITICAL", "category": "stealth.invalid_binary_format", "message": "bad"}],
            incomplete_pillars=["disasm"],
        )
        self.assertEqual(grade_f, "F")

    def test_diff_strict_stdout_whitespace_difference_fails(self) -> None:
        a = make_exec_script(self.dir / "a.sh", "printf '83300\\n'\n")
        b = make_exec_script(self.dir / "b.sh", "printf '83300 \\n'\n")
        cases = self.dir / "cases.json"
        cases.write_text(json.dumps([{"name": "ws", "args": []}]), encoding="utf-8")
        out = self.dir / "diff_ws.json"

        proc = self.run_cli(
            "diff",
            "--unprotected", str(a),
            "--protected", str(b),
            "--cases", str(cases),
            "--iters", "1",
            "--output", str(out),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["perimeter_grade"], "F")
        self.assertFalse(report["diff"]["all_matched"])
        self.assertFalse(report["diff"]["cases_results"][0]["stdout_match"])
        self.assertTrue(report["diff"]["cases_results"][0]["stderr_match"])

        # Explicit opt-in --strip-whitespace passes
        out_lenient = self.dir / "diff_ws_lenient.json"
        proc2 = self.run_cli(
            "diff",
            "--unprotected", str(a),
            "--protected", str(b),
            "--cases", str(cases),
            "--iters", "1",
            "--strip-whitespace",
            "--output", str(out_lenient),
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        report2 = json.loads(out_lenient.read_text(encoding="utf-8"))
        self.assertTrue(report2["diff"]["all_matched"])
        self.assertEqual(report2["perimeter_grade"], "A")

    def test_diff_strict_stderr_difference_fails(self) -> None:
        a = make_exec_script(self.dir / "a_err.sh", "printf 'ok\\n'\n")
        b = make_exec_script(self.dir / "b_err.sh", "printf 'ok\\n'\nprintf 'warn\\n' >&2\n")
        cases = self.dir / "cases_err.json"
        cases.write_text(json.dumps([{"name": "stderr_check", "args": []}]), encoding="utf-8")
        out = self.dir / "diff_err.json"

        proc = self.run_cli(
            "diff",
            "--unprotected", str(a),
            "--protected", str(b),
            "--cases", str(cases),
            "--iters", "1",
            "--output", str(out),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["perimeter_grade"], "F")
        self.assertFalse(report["diff"]["all_matched"])
        self.assertTrue(report["diff"]["cases_results"][0]["stdout_match"])
        self.assertFalse(report["diff"]["cases_results"][0]["stderr_match"])

        # Explicit opt-in --ignore-stderr passes
        out_ign = self.dir / "diff_err_ign.json"
        proc2 = self.run_cli(
            "diff",
            "--unprotected", str(a),
            "--protected", str(b),
            "--cases", str(cases),
            "--iters", "1",
            "--ignore-stderr",
            "--output", str(out_ign),
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        report2 = json.loads(out_ign.read_text(encoding="utf-8"))
        self.assertTrue(report2["diff"]["all_matched"])
        self.assertEqual(report2["perimeter_grade"], "A")

    def test_diff_exact_match_passes(self) -> None:
        a = make_exec_script(self.dir / "same_a.sh", "printf 'val=%s\\n' \"$1\"\nprintf 'diag\\n' >&2\n")
        b = make_exec_script(self.dir / "same_b.sh", "printf 'val=%s\\n' \"$1\"\nprintf 'diag\\n' >&2\n")
        cases = self.dir / "cases_same.json"
        cases.write_text(json.dumps([{"name": "exact", "args": ["42"]}]), encoding="utf-8")
        out = self.dir / "diff_same.json"

        proc = self.run_cli(
            "diff",
            "--unprotected", str(a),
            "--protected", str(b),
            "--cases", str(cases),
            "--iters", "2",
            "--output", str(out),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["perimeter_grade"], "A")
        self.assertTrue(report["diff"]["all_matched"])
        self.assertTrue(report["diff"]["cases_results"][0]["rc_match"])
        self.assertTrue(report["diff"]["cases_results"][0]["stdout_match"])
        self.assertTrue(report["diff"]["cases_results"][0]["stderr_match"])


if __name__ == "__main__":
    unittest.main()
