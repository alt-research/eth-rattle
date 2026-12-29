"""Offline regression tests for tools/test_eips.sh."""

import subprocess
import tempfile
import unittest
from pathlib import Path


class EipReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "test fixtures"
        self.state = self.root / "state_tests" / "eip1"
        self.chain = self.root / "blockchain_tests" / "eip2"
        self.binary = Path(tmp.name) / "conformance"
        self.binary.write_text("""#!/bin/sh
set -eu
if [ "$2" = --hegota-devnet-0 ]; then echo "$2" > "$3/option"; shift; fi
cat "$2/output"
exit "$(cat "$2/status")"
""")
        self.binary.chmod(0o700)
        self.fixture(self.state)
        self.fixture(self.chain)

    def fixture(self, folder, output="1 passed, 0 failed", status=0):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "output").write_text(output + "\n")
        (folder / "status").write_text(str(status))

    def report(self, *options):
        return subprocess.run(
            [Path(__file__).with_name("test_eips.sh"), self.binary, self.root, *options],
            capture_output=True, text=True,
        )

    def test_failure_keeps_later_results(self):
        self.fixture(self.state, "FAIL example\n1 passed, 1 failed", 1)
        result = self.report()
        self.assertEqual(result.stdout.splitlines(), [
            "state eip1: 1 passed, 1 failed",
            "blockchain eip2: 1 passed, 0 failed",
        ])
        self.assertNotEqual(result.returncode, 0)

    def test_failure_keeps_sorted_results_in_the_same_tree(self):
        self.fixture(self.state.parent / "eip3")
        self.fixture(self.state.parent / "eip2", "0 passed, 1 failed", 1)
        result = self.report()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), [
            "state eip1: 1 passed, 0 failed",
            "state eip2: 0 passed, 1 failed",
            "state eip3: 1 passed, 0 failed",
            "blockchain eip2: 1 passed, 0 failed",
        ])

    def test_older_forks_are_allowed(self):
        self.fixture(self.state, "skipped 4: fork Berlin\n0 passed, 0 failed", 1)
        self.assertEqual(self.report("--hegota-devnet-0").returncode, 0)
        self.assertEqual((self.state / "option").read_text().strip(), "--hegota-devnet-0")
        self.fixture(self.chain, "skipped 1: network Berlin\n0 passed, 0 failed", 1)
        self.assertEqual(self.report().returncode, 0)

    def test_non_tests_are_not_fork_skips(self):
        self.fixture(
            self.state, "skipped 1: fork Berlin\nskipped 1: not a state test\n0 passed, 0 failed", 1
        )
        self.assertNotEqual(self.report().returncode, 0)

    def test_empty_folder_is_not_an_older_fork(self):
        self.fixture(self.chain, "0 passed, 0 failed", 1)
        self.assertNotEqual(self.report().returncode, 0)

    def test_inconsistent_success_status(self):
        for text in ("", "0 passed, 0 failed", "1 passed, 1 failed", "interrupted"):
            with self.subTest(text=text):
                self.fixture(self.chain, text)
                self.assertNotEqual(self.report().returncode, 0)

    def test_runner_error(self):
        self.fixture(self.chain, "interrupted", 2)
        self.assertNotEqual(self.report().returncode, 0)

    def test_error_even_with_passing_summary(self):
        self.fixture(self.state, "1 passed, 0 failed", 2)
        self.assertNotEqual(self.report().returncode, 0)

    def test_missing_fixture_tree(self):
        self.state.parent.rename(self.root / "missing")
        result = self.report()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("blockchain eip2", result.stdout)

    def test_no_eip_folders(self):
        self.chain.rename(self.chain.parent / "other")
        self.assertNotEqual(self.report().returncode, 0)


if __name__ == "__main__":
    unittest.main()
