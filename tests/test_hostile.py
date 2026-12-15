"""Hostile pass (Atlas). Each test is a FALSE PASS, hang, or evasion found on HEAD 0da07e6 + PR #1.
These tests FAIL until ward.py is fixed. A fix lands with its test turning green; no test is weakened."""
import os, stat, sys, tempfile, threading, unittest
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from qnx_ward.ward import Report, audit_buildfile, scan

def bf(text):
    rep = Report("t"); audit_buildfile("x.build", text, rep); return rep

class BuildfileEvasion(unittest.TestCase):
    def test_h2_service_after_script_block(self):
        # '}' never closes the script block, so later file lines are read as script,
        # and 'bin/telnetd=telnetd' matches neither the script regex nor the image rule.
        rep = bf("[+script] .script = {\n devc-ser8250 &\n}\nbin/telnetd=telnetd\n")
        self.assertNotEqual(rep.verdict, "PASS")

    def test_h3_qconn_with_redirect(self):
        # service regex requires whitespace/&/;/EOL after the name; '>' slips through.
        rep = bf("[+script] .script = {\n qconn>/dev/null &\n}\n")
        self.assertNotEqual(rep.verdict, "PASS")

    def test_h4_script_attr_not_first(self):
        # only a line starting exactly '[+script]' opens the script; '[uid=0 +script]' is valid mkifs.
        rep = bf("[uid=0 +script] .script = {\n qconn &\n}\n")
        self.assertNotEqual(rep.verdict, "PASS")

    def test_h12_inline_script(self):
        rep = bf("[+script] .script = { qconn & }\n")
        self.assertNotEqual(rep.verdict, "PASS")

    def test_h5_symbolic_setuid_perms(self):
        # _perms_value treats 's' like 'x'; the setuid bit is never set for symbolic modes.
        rep = bf("[perms=rwsr-xr-x] bin/helper=helper\n")
        self.assertNotEqual(rep.verdict, "PASS")

    def test_h6_chmod_world_writable_variants(self):
        for cmd in ("chmod a+rwx /etc", "chmod o+w /etc/passwd", "chmod -f 777 /tmp/x"):
            with self.subTest(cmd=cmd):
                rep = bf("[+script] .script = {\n %s\n}\n" % cmd)
                self.assertNotEqual(rep.verdict, "PASS")

class RootfsFalsePass(unittest.TestCase):
    def test_h1_world_writable_executable(self):
        # o+w on a binary is a persistence hole, but only startup/config names get 'high'.
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "bin")); p = os.path.join(td, "bin", "sh")
            with open(p, "w") as fh: fh.write("x")
            os.chmod(p, 0o777)
            self.assertNotEqual(scan(td).verdict, "PASS")

    @unittest.skipIf(os.geteuid() == 0, "root reads everything; run as a normal user")
    def test_h10_unreadable_dir_is_not_clean(self):
        # os.walk drops unreadable dirs silently, so files: 0 still reads PASS.
        with tempfile.TemporaryDirectory() as td:
            d = os.path.join(td, "sec"); os.makedirs(d)
            with open(os.path.join(d, "su"), "w") as fh: fh.write("x")
            os.chmod(d, 0)
            try:
                self.assertNotEqual(scan(td).verdict, "PASS")
            finally:
                os.chmod(d, 0o700)

    def test_h9_fifo_does_not_hang(self):
        # open(p, 'rb') on a FIFO blocks forever: one mkfifo in a staged rootfs stalls CI.
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "bin")); os.mkfifo(os.path.join(td, "bin", "pipe"))
            t = threading.Thread(target=scan, args=(td,), daemon=True); t.start(); t.join(5)
            self.assertFalse(t.is_alive(), "scan hung on a FIFO")

class UnknownInput(unittest.TestCase):
    def test_h8_unparsed_file_is_not_pass(self):
        # a real .ifs boot image (or any non-ELF, non-.build file) gets zero checks and verdict PASS.
        with tempfile.NamedTemporaryFile(suffix=".ifs", delete=False) as f:
            f.write(os.urandom(4096))
        try:
            self.assertNotEqual(scan(f.name).verdict, "PASS")
        finally:
            os.unlink(f.name)

if __name__ == "__main__":
    unittest.main()
