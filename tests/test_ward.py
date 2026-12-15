import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from qnx_ward.ward import Report, audit_buildfile, audit_rootfs, run_canary, scan

class CanaryTest(unittest.TestCase):
    def test_canary_passes(self):
        passed, missed = run_canary()
        self.assertTrue(passed, f"canary missed {missed}")

class BuildfileTest(unittest.TestCase):
    def test_qconn_in_startup_is_critical(self):
        rep = Report("t")
        audit_buildfile("x.build", "[+script] .script = {\n qconn &\n}\n", rep)
        self.assertIn("startup-qconn", {f.rule for f in rep.findings})

    def test_clean_buildfile(self):
        rep = Report("t")
        audit_buildfile("x.build",
                        "[perms=0755 uid=0 gid=0] bin/sh=sh\n"
                        "[perms=0644 uid=0 gid=0] etc/passwd=passwd\n", rep)
        self.assertEqual(rep.findings, [])

    def test_setuid_and_world_writable(self):
        rep = Report("t")
        audit_buildfile("x.build", "[perms=4755] bin/a=a\n[perms=0666] etc/hosts=h\n", rep)
        rules = {f.rule for f in rep.findings}
        self.assertIn("buildfile-setuid", rules)
        self.assertIn("buildfile-world-writable", rules)

class RootfsTest(unittest.TestCase):
    def test_world_writable_passwd(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "etc"))
            p = os.path.join(td, "etc", "passwd")
            open(p, "w").write("root::0:0::/:/bin/sh\n")
            os.chmod(p, 0o666)
            rep = Report(td); audit_rootfs(td, rep)
            self.assertIn("rootfs-world-writable", {f.rule for f in rep.findings})

    def test_scan_clean_dir_passes_with_canary(self):
        with tempfile.TemporaryDirectory() as td:
            open(os.path.join(td, "readme.txt"), "w").write("hi")
            rep = scan(td)
            self.assertEqual(rep.canary, "pass")
            self.assertEqual(rep.verdict, "PASS")

if __name__ == "__main__":
    unittest.main()
