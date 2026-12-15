# Codelab: Audit your first QNX 8.0 image with qnx-ward

**Time:** ~10 minutes · **You need:** Python 3.9+, a QNX 8.0 IFS buildfile
or staged rootfs (examples included — no SDP or hardware required)

QNX images ship to cars, medical devices and robots. The most common
production-image security mistakes are boring and fatal: the `qconn` debug
agent left in the startup script, a setuid helper, a world-writable config.
In this codelab you will catch all three before they ship — and prove your
scanner can actually see them.

## Step 1 — Get qnx-ward and run the canary

```bash
git clone https://github.com/weiscadence/qnx-ward && cd qnx-ward
python3 -m qnx_ward.ward --self-test
```

```
canary: PASS — scanner flags every planted known-bad entry
```

That line matters. qnx-ward plants six known-bad entries (a `qconn` binary,
a setuid helper, a world-writable `passwd`, setuid + world-writable buildfile
entries, `telnetd` in a startup script) and refuses to issue a verdict
unless it flags **all six**. Most scanners can't tell you whether "0
findings" means *clean* or *blind*. This one can.

## Step 2 — Audit an IFS buildfile

QNX boot images are assembled by `mkifs` from a `.build` file. Audit one:

```bash
python3 -m qnx_ward.ward examples/demo.build
```

You'll see three findings, each with the line number and a fix:

- **CRITICAL `startup-qconn`** — the `[+script]` startup section launches
  `qconn &`. On a production target that's unauthenticated remote debug
  access. This is *the* classic QNX image mistake.
- **HIGH `buildfile-setuid`** — `bin/legacy-helper` is installed
  `perms=4755`. On QNX, prefer abilities / a privileged resource manager
  over setuid.
- **HIGH `buildfile-world-writable`** — `etc/hosts` at `perms=0666` is a
  persistence hole in every shipped unit.

Open `examples/demo.build`, fix the three lines (remove `qconn &`, change
`4755`→`0755`, `0666`→`0644`), and re-run: verdict flips to `PASS`.

## Step 3 — Audit a staged root filesystem

If you stage a rootfs before imaging, point qnx-ward at the directory. It
walks every file, checks permissions, reads startup scripts, audits every
ELF binary's hardening (PIE, NX stack, RELRO, stack canary, RPATH), and
picks up any `.build` file inside:

```bash
sh examples/make-demo.sh   # git drops setuid/world-writable bits; re-apply planted-bad demo perms
python3 -m qnx_ward.ward examples/demo-rootfs    # FAIL: 7 findings, 3 CRITICAL
python3 -m qnx_ward.ward examples/clean-rootfs   # PASS, canary-proven
```

Notice the clean run's wording: *"Canary passed, so 'clean' means the
scanner proved it can see known-bad entries first."* That's the whole idea.

## Step 4 — Audit a single QNX binary

```bash
python3 -m qnx_ward.ward /path/to/your/qnx/binary
```

You get arch identification plus hardening findings — e.g. a missing stack
canary usually means `-fstack-protector-strong` fell out of your buildfile
CFLAGS, and a baked-in `DT_RPATH` is a library-hijack surface.

## Step 5 — Wire it into CI

```bash
python3 -m qnx_ward.ward --json "$STAGE_DIR" > ward-report.json
echo "exit code: $?"   # 0 = PASS, 1 = FAIL, 2 = canary died (scanner blind)
```

Gate your packaging step on exit 0. If a future edit breaks a rule, the
canary dies with exit 2 instead of your pipeline quietly shipping `qconn`
to a fleet.

## What to try next

- Run it against your real `.build` file and staged rootfs.
- Add a debug/production build variant split so `qconn` can never reach
  the production image.
- Extend `DEBUG_SERVICES` in `qnx_ward/ward.py` with your project's
  forbidden daemons — and add a canary entry for each new rule, so the
  rule is proven, not just written.
