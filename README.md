# qnx-ward ◉

[![ci](https://github.com/weiscadence/qnx-ward/actions/workflows/ci.yml/badge.svg)](https://github.com/weiscadence/qnx-ward/actions/workflows/ci.yml)

**A canary-tested security auditor for QNX 8.0 system images.**

QNX runs in 275M+ vehicles, medical devices and robots. Its images are
assembled from an IFS buildfile (`.build`, via `mkifs`) or staged as a root
filesystem — and one wrong line ships to every unit: a debug agent left in
the startup script, a setuid helper, a world-writable config. qnx-ward
audits the image *before* it ships, on the host, in CI.

And it does the part most scanners skip: **a canary**. Every run first plants
a fixture with known-bad entries and proves the scanner flags every one. If
the canary survives, the verdict is `UNTRUSTED`, not "clean". A clean verdict
you cannot falsify is not a verdict.

**Demo video:** https://www.youtube.com/watch?v=CcfcjURTpLY

## What it checks

| Surface | Checks |
|---|---|
| **IFS buildfile** (`.build`) | per-file `perms`/`uid`/`gid`: setuid, setgid, world-writable, sensitive-config ownership; startup-script (`[+script]`) contents: `qconn`, `telnetd`, `ftpd`, `gdb`, `pdebug`, `chmod 777` |
| **Staged rootfs** | setuid/setgid files, world-writable files (escalated for startup/config), debug services present or launched by startup |
| **ELF hardening** (every binary) | PIE, executable stack (`PT_GNU_STACK`), GNU_RELRO, stack canary (`__stack_chk_fail`), baked-in `DT_RPATH`/`RUNPATH`, QNX note identification, arch (aarch64/x86_64/arm) |

`qconn` is flagged **critical**: it is QNX's debug agent, and leaving it in
a production image is the classic QNX mistake — unauthenticated remote
debug/file access on a safety-critical target.

## Quick start

Pure Python 3 stdlib — no dependencies, no QNX SDP required on the host
(it analyzes QNX 8.0 images/binaries; build them with SDP 8.0 / QNX
Everywhere as usual).

```bash
git clone https://github.com/weiscadence/qnx-ward && cd qnx-ward

# 1. Prove the scanner can see (canary dead-test)
python3 -m qnx_ward.ward --self-test

# 2. Audit an IFS buildfile
python3 -m qnx_ward.ward examples/demo.build

# 3. Audit a staged root filesystem (buildfile inside is picked up too)
sh examples/make-demo.sh   # git drops setuid/world-writable bits; re-apply planted-bad demo perms
python3 -m qnx_ward.ward examples/demo-rootfs   # FAIL: 7 findings, 3 CRITICAL

# 4. A clean image passes — and the pass means something, canary first
python3 -m qnx_ward.ward examples/clean-rootfs

# 5. CI: JSON report, exit 1 on FAIL, exit 2 if the canary dies
python3 -m qnx_ward.ward --json path/to/rootfs > ward-report.json
```

Example output (demo image with the classic mistakes planted):

```
qnx-ward report — examples/demo-rootfs
canary: pass   files: 5   ELF binaries: 1
verdict: FAIL

[CRITICAL] image-qconn  bin/qconn
    bin/qconn present — qconn debug agent in image/startup — ...
[CRITICAL] startup-qconn  etc/rc.local
    startup launches qconn — ...
[CRITICAL] startup-qconn  image.build:15
    startup script launches qconn: 'qconn &' — ...
[HIGH] rootfs-setuid  bin/true-elf
[HIGH] rootfs-world-writable  etc/passwd
[HIGH] buildfile-setuid  image.build:10
[HIGH] buildfile-world-writable  image.build:11
```

## Use it in your QNX build

```make
# after mkifs / staging, before packaging:
ward:
	python3 -m qnx_ward.ward --json $(STAGE_DIR) > ward-report.json
```

- **QNX version:** targets QNX 8.0 (SDP 8.0, QNX Everywhere) images.
- **Target:** host tool (Linux/macOS/Windows); analyzes aarch64/x86_64/arm
  QNX ELF binaries, IFS buildfiles and staged root filesystems. No target
  hardware or QEMU needed for the audit itself.
- **Toolchain:** Python 3.9+ stdlib only.

## Why a canary?

Security scanners fail silently: a rule breaks, a parser drifts, and the
report still says "0 findings". qnx-ward plants six known-bad entries
(qconn binary, setuid helper, world-writable `passwd`, setuid + world-writable
buildfile entries, `telnetd` in startup) and requires the scanner to flag
**all six** before any verdict is issued. `--self-test` runs the same
dead-test standalone. This is the difference between "checked, found none"
and "couldn't check" — the report always says which one it was.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Codelab

Step-by-step tutorial: [docs/CODELAB.md](docs/CODELAB.md) — audit your first
QNX image in 10 minutes, then wire qnx-ward into CI.

## License

MIT — see [LICENSE](LICENSE).
