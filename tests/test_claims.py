"""One test per claim on the Devpost page / README. If a claim has no test here, it isn't proven."""
import os, subprocess, sys, unittest
from unittest import mock
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from qnx_ward import ward
from qnx_ward.ward import Report, audit_buildfile, audit_elf

ELF = os.path.join(ROOT, "examples", "demo-rootfs", "bin", "true-elf")

def rules(rep): return {f.rule for f in rep.findings}

class StartupScriptClaims(unittest.TestCase):
    def test_telnetd_in_startup(self):
        rep = Report("t"); audit_buildfile("x.build", "[+script] .script = {\n telnetd &\n}\n", rep)
        self.assertIn("startup-telnetd", rules(rep))

    def test_chmod_777_in_startup(self):
        rep = Report("t"); audit_buildfile("x.build", "[+script] .script = {\n chmod 777 /tmp\n}\n", rep)
        self.assertIn("startup-chmod-777", rules(rep))

class ElfHardeningClaims(unittest.TestCase):
    def setUp(self):
        self.data = bytearray(open(ELF, "rb").read())

    def test_hardened_binary_has_no_findings(self):
        rep = Report("t"); audit_elf("true-elf", bytes(self.data), rep)
        self.assertEqual(rules(rep) - {"elf-qnx-target"}, set())

    def test_non_pie_flagged(self):
        self.data[16:18] = (2).to_bytes(2, "little" if self.data[5] == 1 else "big")  # e_type = ET_EXEC
        rep = Report("t"); audit_elf("x", bytes(self.data), rep)
        self.assertTrue(any("pie" in r for r in rules(rep)), rules(rep))

    def test_missing_canary_flagged(self):
        d = bytes(self.data).replace(b"__stack_chk_fail", b"__stack_chk_xxxx")
        rep = Report("t"); audit_elf("x", d, rep)
        self.assertIn("elf-no-canary", rules(rep))

class VerdictClaims(unittest.TestCase):
    def test_untrusted_when_canary_survives(self):
        with mock.patch.object(ward, "run_canary", return_value=(False, ["planted"])):
            rep = ward.scan(os.path.join(ROOT, "examples", "clean-rootfs"))
        self.assertTrue(rep.verdict.startswith("UNTRUSTED"), rep.verdict)

    def _run(self, *args):
        return subprocess.run([sys.executable, "-m", "qnx_ward.ward", *args], cwd=ROOT,
                              capture_output=True).returncode

    def test_exit_0_on_clean(self):
        self.assertEqual(self._run("examples/clean-rootfs"), 0)

    def test_exit_1_on_fail(self):
        self.assertEqual(self._run("examples/demo-rootfs"), 1)

    def test_self_test_exit_0(self):
        self.assertEqual(self._run("--self-test"), 0)

if __name__ == "__main__":
    unittest.main()
