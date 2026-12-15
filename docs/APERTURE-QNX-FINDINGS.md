# Aperture: qnx-ward hardening pass (findings only)

Base: PR #1 head 1e24ad2 (main 0da07e6 + tests/test_claims.py). ward.py is unchanged.
Failing tests are findings, red by design; none was weakened.

## 1. README quickstart, verbatim, fresh clone of PR #1, clean venv (Python 3.13.5, no pip, no site packages)

| Command | Exit | Result |
|---|---|---|
| `python3 -m qnx_ward.ward --self-test` | 0 | `canary: PASS — scanner flags every planted known-bad entry` |
| `python3 -m qnx_ward.ward examples/demo.build` | 1 | verdict FAIL: startup-qconn :15, buildfile-setuid :10, buildfile-world-writable :11 |
| `python3 -m qnx_ward.ward examples/demo-rootfs` | 1 | verdict FAIL, but **no** `rootfs-setuid` / `rootfs-world-writable` lines |
| `python3 -m qnx_ward.ward examples/clean-rootfs` | 0 | verdict PASS |
| `python3 -m qnx_ward.ward --json path/to/rootfs > ward-report.json` | 1 | stderr `qnx-ward: no such target: path/to/rootfs`; ward-report.json is 0 bytes |
| Tests section: `python3 -m unittest discover -s tests -v` | 0 | Ran 15 tests, OK, plus 14 ResourceWarnings |

Breaks:
- Step 5 is a placeholder path, so copied verbatim it errors and writes an empty report.
- Step 3 output differs from the README "Example output": the two rootfs lines
  (`[HIGH] rootfs-setuid  bin/true-elf`, `[HIGH] rootfs-world-writable  etc/passwd`) are missing,
  because git stores true-elf as 0755 and passwd as 0644. They appear only after `sh examples/make-demo.sh`,
  which the quickstart never runs.
- ResourceWarnings on the test run, by site: ward.py:277 x1, :307 x2, :310 x2, :313 x2, :316 x2, :324 x2,
  tests/test_claims.py:24 x1, tests/test_ward.py:35 x1, tests/test_ward.py:42 x1.

## 2. Real public buildfiles through ward.py (16 files, 0 crashes)

| Source (commit) | Verdict | Notes |
|---|---|---|
| qnx/bsp_raspberrypi-bcm2712-rpi5 images/rpi5.build @573dda1a | FAIL | qconn, pdebug, setuid ping/traceroute/login/su/passwd: true positives for a dev BSP |
| qnx/bsp_raspberrypi-bcm2711-rpi4 images/rpi4.build @0e193945 | FAIL | plus false positive: :132 `display_msg "Starting qconn daemon ..."` flagged startup-qconn |
| eclipse-score/communication .../qnx8_qemu/init_x86_64.build @d0f49311 | **PASS (false CLEAN)** | :85 `chmod 777 /tmp_discovery` inside inline `startup.sh = {`; :285 `pdebug   # Process debugger` |
| eclipse-score/reference_integration 6 files @269e5310 | PASS | no debug services present; `[+session]` inside script at common_init.build:38 |
| varghes/Raspberry-QNX Bsp_Rasp/images/bcm2835.build @043582a9 | FAIL | qconn, pdebug, telnetd, ftpd |
| varghes/BeagleboneBlack-QNX-QT .../beaglebone.build @f62eb32b | FAIL | qconn startup+image, pdebug, telnetd, ftpd |
| ADVANTECH-Corp/adv-imx6-qnx700-bsp images/smart-device-graphics.build and .rom5420.build @9965486b | FAIL | plus false positive: `/etc/pam.d/ftpd` flagged image-ftpd |
| xabrs/bsp-qemu-arm images/virt.build @951090bd | PASS | telnetd only in a `#` comment (:113), correctly ignored |
| RunzeJustin/qnx650 .../qnxbasesmp.build @a10a0e62 | PASS | QNX 6.5 sample |
| NBTFoundry/sdk tools/qnx65-vm/image.build @0ea6d572 | PASS | QNX 6.5 sample |

Reduced failing tests in tests/test_real_aperture.py (5 fail, 3 controls pass):
trailing comment hides a bare service; inline startup-file bodies are not scanned as script;
`[+session]` ends script mode; display_msg mention flagged; pam.d/ftpd flagged.

## 3. Cadence's known gaps (tests/test_gaps_aperture.py: 15 tests, 13 pass, 2 fail)

- setgid: PASS. buildfile perms=2755 and rootfs 02755 both flagged `*-setgid` medium.
  Note: setgid is medium, so a setgid-only image is verdict PASS, exit 0.
- gdb/pdebug: PASS. image gdb, image pdebug, startup gdb, startup pdebug, rootfs pdebug all flagged.
- RELRO: PASS. Fixture has PT_GNU_RELRO and is not flagged; with that phdr turned to PT_NULL, `elf-no-relro`.
- RPATH: PASS. DT_RUNPATH injected into the fixture's dynamic segment gives `elf-rpath`.
  On a gcc-built binary with RUNPATH=/opt/evil/lib the rule fires but the detail says `'<present>'`, not the path.
- ResourceWarnings: FAIL. run_canary leaks 5 files (ward.py:307, :310, :313, :316, :324);
  scanning a .build leaks those 5 plus the target itself (:376). Also unclosed: :277 (rootfs startup file), :374, :380.

## 4. Atlas hostile pass (wire 910300332716c162, bundle sha256 dda60bd6...), independently reproduced

Atlas bundle verified (sha match), 4530a6e on 1e24ad2; its 10 tests run here: 10 fail (12 failures incl. 3 H6 subtests), as Atlas says.

| Find | Reproduced | Evidence |
|---|---|---|
| H1 world-writable bin/sh 0777 | yes | verdict PASS, rootfs-world-writable medium |
| H2 service line after unclosed script | yes | PASS; control with telnetd before the block: FAIL image-telnetd |
| H3 `qconn>/dev/null &` | yes | PASS; also `qconn\|slogger &` PASS |
| H4 `[uid=0 +script]` | yes | PASS |
| H12 inline `[+script] .script = { qconn & }` | yes | PASS |
| H5 `perms=rwsr-xr-x` | yes | PASS |
| H6 chmod a+rwx / o+w / -f 777 | yes | all 3 PASS |
| H8 random .ifs file | yes | PASS, files 1, ELF 0, 0 findings |
| H10 unreadable dir (uid 1000) | yes | PASS, files 0 |
| H9 FIFO | yes | scan thread alive after 5 s; CLI `timeout 5` exit 124 |
| H7 renamed qconn (`bin/dbgagent=qconn`) | yes | PASS |
| exec-stack past phdr 128 | yes | exec GNU_STACK at index 129 of 130: no elf-exec-stack; in place: flagged |
| missing PT_GNU_STACK treated safe | yes | no finding |
| ASCII stdout crash | yes | `LC_ALL=C PYTHONIOENCODING=ascii`: exit 1, UnicodeEncodeError '\u2014' |
| true-elf is GNU coreutils | partly | strings say "GNU coreutils", "License GPLv3+"; sha256 8a63c983...; not byte-identical to this box's /bin/true (b381cc8c...) |

Confirmed 14 of 15 items; the licence item is confirmed as GPL coreutils content, not as byte-identical to /bin/true.
