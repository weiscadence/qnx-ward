"""Cadence's known gaps (wire 08294fcd): setgid, gdb/pdebug, RELRO, RPATH, ResourceWarnings.

Tests that pass prove the claim holds. Tests marked FAILS-ON-PR1 document behaviour
that does not hold today; they are findings, not fixes. ward.py is unchanged.
The two ResourceWarning tests FAIL on PR #1 by design, like Atlas's hostile tests.
"""
import os, struct, subprocess, sys, tempfile, unittest, warnings
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from qnx_ward import ward
from qnx_ward.ward import Report, audit_buildfile, audit_elf, audit_rootfs

ELF = os.path.join(ROOT, "examples", "demo-rootfs", "bin", "true-elf")

def rules(rep):
    return {f.rule for f in rep.findings}

def bf(text):
    rep = Report("t"); audit_buildfile("x.build", text, rep); return rep

def phdrs(d):
    ephoff, = struct.unpack_from("<Q", d, 32)
    entsize, phnum = struct.unpack_from("<HH", d, 54)
    return [(ephoff + i * entsize, struct.unpack_from("<I", d, ephoff + i * entsize)[0])
            for i in range(phnum)]


class SetgidGap(unittest.TestCase):
    def test_buildfile_setgid_flagged(self):
        rep = bf("[perms=2755 uid=0 gid=0] bin/g=g\n")
        self.assertIn("buildfile-setgid", rules(rep))

    def test_rootfs_setgid_flagged(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "g")
            with open(p, "w") as fh:
                fh.write("x")
            os.chmod(p, 0o2755)
            rep = Report("t"); audit_rootfs(td, rep)
            self.assertIn("rootfs-setgid", rules(rep))

    def test_setgid_only_image_verdict_is_pass(self):
        # Observation, not a failure: setgid is severity medium, and only
        # critical/high findings make the verdict FAIL (exit 1).
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "g")
            with open(p, "w") as fh:
                fh.write("x")
            os.chmod(p, 0o2755)
            r = subprocess.run([sys.executable, "-m", "qnx_ward.ward", td], cwd=ROOT,
                               capture_output=True, text=True)
            self.assertIn("rootfs-setgid", r.stdout)
            self.assertIn("verdict: PASS", r.stdout)
            self.assertEqual(r.returncode, 0)


class DebugServerGap(unittest.TestCase):
    def test_gdb_in_image_flagged(self):
        self.assertIn("image-gdb", rules(bf("/usr/bin/gdb=gdb\n")))

    def test_pdebug_in_image_flagged(self):
        self.assertIn("image-pdebug", rules(bf("/usr/bin/pdebug=pdebug\n")))

    def test_pdebug_in_startup_flagged(self):
        self.assertIn("startup-pdebug", rules(bf("[+script] s = {\n    pdebug 8000 &\n}\n")))

    def test_gdb_in_startup_flagged(self):
        self.assertIn("startup-gdb", rules(bf("[+script] s = {\n    gdb -x /tmp/cmds &\n}\n")))

    def test_pdebug_in_rootfs_flagged(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "usr", "bin"))
            with open(os.path.join(td, "usr", "bin", "pdebug"), "w") as fh:
                fh.write("x")
            rep = Report("t"); audit_rootfs(td, rep)
            self.assertIn("image-pdebug", rules(rep))


class RelroGap(unittest.TestCase):
    def setUp(self):
        with open(ELF, "rb") as fh:
            self.data = fh.read()

    def test_fixture_has_relro_and_is_not_flagged(self):
        self.assertIn(0x6474E552, [t for _, t in phdrs(self.data)])
        rep = Report("t"); audit_elf("true-elf", self.data, rep)
        self.assertNotIn("elf-no-relro", rules(rep))

    def test_missing_relro_flagged(self):
        d = bytearray(self.data)
        hit = [o for o, t in phdrs(d) if t == 0x6474E552]
        self.assertEqual(len(hit), 1)
        struct.pack_into("<I", d, hit[0], 0)  # PT_GNU_RELRO -> PT_NULL
        rep = Report("t"); audit_elf("x", bytes(d), rep)
        self.assertIn("elf-no-relro", rules(rep))


class RpathGap(unittest.TestCase):
    def setUp(self):
        with open(ELF, "rb") as fh:
            self.data = fh.read()

    def _with_runpath(self, path=b"/opt/evil/lib"):
        d = bytearray(self.data)
        dyn = [o for o, t in phdrs(d) if t == 2][0]
        poff, = struct.unpack_from("<Q", d, dyn + 8)
        psz, = struct.unpack_from("<Q", d, dyn + 32)
        j = poff
        while struct.unpack_from("<q", d, j)[0] != 0:
            j += 16
        self.assertGreaterEqual(poff + psz - (j + 16), 16 + len(path) + 1)
        struct.pack_into("<qQ", d, j, 29, 0)        # DT_RUNPATH
        struct.pack_into("<qQ", d, j + 16, 0, 0)    # DT_NULL
        d[j + 32:j + 33 + len(path)] = path + b"\x00"
        return bytes(d)

    def test_fixture_has_no_rpath(self):
        rep = Report("t"); audit_elf("true-elf", self.data, rep)
        self.assertNotIn("elf-rpath", rules(rep))

    def test_runpath_flagged(self):
        rep = Report("t"); audit_elf("x", self._with_runpath(), rep)
        self.assertIn("elf-rpath", rules(rep))

    def test_runpath_detail_names_the_path(self):
        rep = Report("t"); audit_elf("x", self._with_runpath(), rep)
        detail = [f.detail for f in rep.findings if f.rule == "elf-rpath"][0]
        self.assertIn("/opt/evil/lib", detail)


class ResourceWarningGap(unittest.TestCase):
    def _warnings(self, fn):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always", ResourceWarning)
            fn()
        return [x for x in w if issubclass(x.category, ResourceWarning)]

    def test_canary_leaks_no_files__FAILS_ON_PR1(self):
        leaks = self._warnings(ward.run_canary)
        self.assertEqual(len(leaks), 0, [str(x.message) for x in leaks])

    def test_scan_buildfile_leaks_no_files__FAILS_ON_PR1(self):
        target = os.path.join(ROOT, "examples", "demo.build")
        leaks = self._warnings(lambda: ward.scan(target))
        self.assertEqual(len(leaks), 0, [str(x.message) for x in leaks])


if __name__ == "__main__":
    unittest.main()
