"""Atlas perms lane: guards against FALSE POSITIVES for the H1/H5/H6 fixes, plus the unparsed-perms rule."""
import os, sys, tempfile, unittest
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from qnx_ward.ward import Report, audit_buildfile, scan, _perms_value

def rules(text):
    rep = Report("t"); audit_buildfile("x.build", text, rep); return {f.rule for f in rep.findings}

class PermsParsing(unittest.TestCase):
    def test_forms(self):
        for raw, want in (("4755", 0o4755), ("0644", 0o644), ("rwsr-xr-x", 0o4755), ("rwxr-sr-x", 0o2755),
                          ("-rw-rw-rw-", 0o666), ("u+s", 0o4000), ("a+rwx", 0o777), ("rw-r--r--", 0o644)):
            with self.subTest(raw=raw):
                self.assertEqual(_perms_value(raw), want)

    def test_unparsed_perms_is_reported_not_clean(self):
        self.assertIn("buildfile-perms-unparsed", rules("[perms=weird] bin/x=x\n"))

    def test_plain_octal_is_quiet(self):
        self.assertEqual(rules("[perms=0755 uid=0 gid=0] bin/x=x\n"), set())

class ChmodNoFalsePositive(unittest.TestCase):
    def test_safe_chmods_not_flagged(self):
        for cmd in ("chmod 1777 /tmp", "chmod -R 755 /opt", "chmod +x /bin/x", "chmod u+w /etc/x", "chmod go-w /etc/x"):
            with self.subTest(cmd=cmd):
                self.assertNotIn("startup-chmod-777", rules("[+script] .script = {\n %s\n}\n" % cmd))

class WorldWritableSeverity(unittest.TestCase):
    def test_world_writable_data_file_stays_medium(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "var")); p = os.path.join(td, "var", "log.txt")
            with open(p, "w") as fh: fh.write("x")
            os.chmod(p, 0o666)
            sev = {f.severity for f in scan(td).findings if f.rule == "rootfs-world-writable"}
            self.assertEqual(sev, {"medium"})

if __name__ == "__main__":
    unittest.main()
