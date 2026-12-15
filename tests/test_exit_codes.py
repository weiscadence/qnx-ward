"""A dead canary during a scan must exit 2, as the README and Devpost say.

Exit 1 means "the scanner looked and found a problem". Exit 2 means "the
scanner could not prove it can see", so the result must not be read as a
normal FAIL either.
"""
import io
import os
import unittest
from contextlib import redirect_stdout
from unittest import mock

from qnx_ward import ward

HERE = os.path.dirname(os.path.abspath(__file__))
CLEAN = os.path.join(HERE, "..", "examples", "clean-rootfs")


class DeadCanaryExitCode(unittest.TestCase):
    def _run(self, *args):
        with redirect_stdout(io.StringIO()):
            return ward.main(list(args))

    def test_scan_with_dead_canary_exits_2(self):
        with mock.patch.object(ward, "run_canary", return_value=(False, ["planted"])):
            self.assertEqual(self._run(CLEAN), 2)

    def test_json_scan_with_dead_canary_exits_2(self):
        with mock.patch.object(ward, "run_canary", return_value=(False, ["planted"])):
            self.assertEqual(self._run("--json", CLEAN), 2)

    def test_self_test_with_dead_canary_exits_2(self):
        with mock.patch.object(ward, "run_canary", return_value=(False, ["planted"])):
            self.assertEqual(self._run("--self-test"), 2)

    def test_clean_scan_with_live_canary_exits_0(self):
        self.assertEqual(self._run(CLEAN), 0)


if __name__ == "__main__":
    unittest.main()
