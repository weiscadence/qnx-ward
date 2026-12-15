"""Real-world mkifs syntax, reduced from public QNX buildfiles (source in each docstring).

Each test asserts what a correct auditor should report. Tests marked __FAILS fail on
PR #1: they are findings, not fixes. ward.py is unchanged.
"""
import os, sys, unittest
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from qnx_ward.ward import Report, audit_buildfile

def bf(text):
    rep = Report("t"); audit_buildfile("x.build", text, rep); return rep

def rules(rep):
    return {f.rule for f in rep.findings}


class RealBuildfileSyntax(unittest.TestCase):
    def test_trailing_comment_on_bare_service__FAILS(self):
        # https://github.com/eclipse-score/communication/blob/d0f493118cb99357f3c584427371f6373ac7b49f/quality/integration_testing/environments/qnx8_qemu/init_x86_64.build#L285
        #   pdebug                                   # Process debugger
        # ward: PASS, no image-pdebug (the trailing comment becomes part of the name).
        rep = bf("pdebug                                   # Process debugger\n")
        self.assertIn("image-pdebug", rules(rep))

    def test_inline_startup_file_contents__FAILS(self):
        # https://github.com/eclipse-score/communication/blob/d0f493118cb99357f3c584427371f6373ac7b49f/quality/integration_testing/environments/qnx8_qemu/init_x86_64.build#L85
        #   [uid=0 gid=0 perms=0700] startup.sh = { ... chmod 777 /tmp_discovery ... }
        # ward: PASS. Inline file bodies are parsed as file entries, never as script.
        rep = bf("[uid=0 gid=0 perms=0700] startup.sh = {\n"
                 "    chmod 777 /tmp_discovery\n"
                 "}\n")
        self.assertIn("startup-chmod-777", rules(rep))

    def test_session_attribute_inside_script__FAILS(self):
        # https://github.com/eclipse-score/communication/blob/d0f493118cb99357f3c584427371f6373ac7b49f/quality/integration_testing/environments/qnx8_qemu/init_x86_64.build#L45
        # https://github.com/eclipse-score/reference_integration/blob/269e531007d549fd6102dad99f43310e29891e88/images/qnx_common/build/common_init.build#L38
        #   [+session] /bin/sh &
        # A '[' line inside the script ends script mode, so later script lines are skipped.
        rep = bf("[+script] startup-script = {\n"
                 "    [+session] /bin/sh &\n"
                 "    telnetd &\n"
                 "}\n")
        self.assertIn("startup-telnetd", rules(rep))

    def test_display_msg_mention_is_not_a_launch__FAILS(self):
        # https://github.com/qnx/bsp_raspberrypi-bcm2711-rpi4/blob/0e193945ce81c39845ebaec915d6b538bc5a8461/images/rpi4.build#L132
        #   display_msg "Starting qconn daemon ..."
        # ward flags startup-qconn (critical) on the message line: a false positive finding.
        rep = bf("[+script] startup-script = {\n"
                 "    display_msg \"Starting qconn daemon ...\"\n"
                 "}\n")
        self.assertNotIn("startup-qconn", rules(rep))

    def test_pam_config_named_after_service_is_not_the_service__FAILS(self):
        # https://github.com/ADVANTECH-Corp/adv-imx6-qnx700-bsp/blob/9965486b5f09c59e6c58c9df5e46277c96c10b79/images/smart-device-graphics.build#L613
        #   [uid=0 gid=0 perms=0644] /etc/pam.d/ftpd=${QNX_TARGET}/etc/pam.d/ftpd
        # ward flags image-ftpd (high) on a PAM config file, not the ftpd binary.
        rep = bf("[uid=0 gid=0 perms=0644] /etc/pam.d/ftpd=${QNX_TARGET}/etc/pam.d/ftpd\n")
        self.assertNotIn("image-ftpd", rules(rep))

    # Controls: plain forms used by real BSPs ARE caught.
    def test_control_bare_qconn_flagged(self):
        # qnx/bsp_raspberrypi-bcm2712-rpi5 images/rpi5.build:829
        self.assertIn("image-qconn", rules(bf("qconn\n")))

    def test_control_qconn_port_in_startup_flagged(self):
        # varghes/BeagleboneBlack-QNX-QT bsp-ti-beaglebone-src/images/beaglebone.build:203
        self.assertIn("startup-qconn", rules(bf("[+script] .script = {\n    qconn port=8000\n}\n")))

    def test_control_setuid_4755_flagged(self):
        # qnx/bsp_raspberrypi-bcm2712-rpi5 images/rpi5.build:228
        self.assertIn("buildfile-setuid", rules(bf("[uid=0 gid=0 perms=4755] /sbin/ping=ping\n")))


if __name__ == "__main__":
    unittest.main()
