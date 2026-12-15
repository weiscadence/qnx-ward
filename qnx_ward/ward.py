#!/usr/bin/env python3
"""
qnx-ward — a canary-tested security auditor for QNX 8.0 system images.

QNX runs in cars, medical devices and robots. Its images are assembled from
an IFS buildfile (.build) into a boot image, or staged as a root filesystem.
One wrong line — a debug agent left in the startup script, a setuid helper,
a world-writable config — ships to every unit. qnx-ward audits the image
*before* it ships:

  1. IFS buildfile audit   — parses mkifs .build files: per-file perms/uid/gid,
                             startup-script contents, debug services.
  2. Rootfs audit          — walks a staged QNX root filesystem: setuid/setgid,
                             world-writable files, writable startup, qconn.
  3. ELF hardening audit   — every executable: PIE, NX stack, RELRO, stack
                             canary, RPATH, QNX note section.

And the part most scanners skip: a canary. Every run first plants a fixture
with known-bad entries and proves the scanner flags every one. If the canary
survives, the report says UNTRUSTED instead of "clean". A clean verdict you
cannot falsify is not a verdict.

Host tool for QNX 8.0 (SDP 8.0 / QNX Everywhere). Pure Python 3 stdlib.
"""
import argparse, json, os, re, struct, sys, tempfile
from dataclasses import dataclass, field, asdict

# ---------------------------------------------------------------- findings
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    detail: str
    fix: str

@dataclass
class Report:
    target: str
    canary: str = "not-run"          # pass | FAIL | not-run
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    elves_scanned: int = 0

    @property
    def verdict(self):
        if self.canary == "FAIL":
            return "UNTRUSTED — canary survived; scanner did not prove it can see"
        bad = [f for f in self.findings if f.severity in ("critical", "high")]
        return "FAIL" if bad else "PASS"

    def add(self, rule, severity, path, detail, fix):
        self.findings.append(Finding(rule, severity, path, detail, fix))

# ------------------------------------------------------------- QNX knowledge
# Services that should never ship in a production QNX image.
DEBUG_SERVICES = {
    "qconn": ("critical",
              "qconn debug agent in image/startup — unauthenticated remote "
              "debug/file access (the classic QNX production-image mistake)",
              "Remove qconn from production images; gate it behind a debug build variant."),
    "gdb": ("high", "gdb debugger shipped in image",
            "Strip debuggers from production images."),
    "pdebug": ("high", "pdebug process-debug server shipped in image",
               "Remove pdebug from production images."),
    "telnetd": ("critical", "telnetd — cleartext remote shell",
                "Remove telnetd; use ssh with key auth if remote access is required."),
    "ftpd": ("high", "ftpd — cleartext file transfer service",
             "Remove ftpd from production images."),
    "rshd": ("critical", "rshd — unauthenticated remote shell",
             "Remove rshd."),
}
# QNX resource managers / daemons whose *absence of hardening* matters, and
# config paths that must not be writable by non-root.
STARTUP_NAMES = {"startup", "rc.local", "rc.sysinit", "sysinit", "boot.sh"}
SENSITIVE_CONFIG = re.compile(r"(passwd|shadow|hosts|resolv\.conf|ntp\.conf|"
                              r"dhcpcd\.conf|wpa_supplicant\.conf)$")

# ---------------------------------------------------------------- ELF audit
def audit_elf(path, data, rep):
    """Hardening checks on one ELF (QNX targets are ELF: aarch64/x86_64/arm)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return False
    rep.elves_scanned += 1
    is64 = data[4] == 2
    le = data[5] == 1
    en = "<" if le else ">"
    try:
        if is64:
            e_type, e_machine = struct.unpack_from(en + "HH", data, 16)
            e_phoff, = struct.unpack_from(en + "Q", data, 32)
            e_phentsize, e_phnum = struct.unpack_from(en + "HH", data, 54)
        else:
            e_type, e_machine = struct.unpack_from(en + "HH", data, 16)
            e_phoff, = struct.unpack_from(en + "I", data, 28)
            e_phentsize, e_phnum = struct.unpack_from(en + "HH", data, 42)
    except struct.error:
        rep.add("elf-truncated", "medium", path, "ELF header truncated",
                "Rebuild; do not ship truncated binaries.")
        return True
    machines = {62: "x86_64", 183: "aarch64", 40: "arm", 3: "x86", 243: "riscv"}
    arch = machines.get(e_machine, f"machine-{e_machine}")
    pie = (e_type == 3)  # ET_DYN
    nx_stack = None
    relro = False
    rpath = None
    for i in range(min(e_phnum, 128)):
        off = e_phoff + i * e_phentsize
        try:
            if is64:
                p_type, p_flags = struct.unpack_from(en + "II", data, off)
                p_offset, p_vaddr, _, p_filesz = struct.unpack_from(en + "QQQQ", data, off + 8)
            else:
                p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(en + "IIIII", data, off)
                p_flags, = struct.unpack_from(en + "I", data, off + 24)
        except struct.error:
            break
        if p_type == 0x6474E551:      # PT_GNU_STACK
            nx_stack = not (p_flags & 1)
        elif p_type == 0x6474E552:    # PT_GNU_RELRO
            relro = True
        elif p_type == 2:             # PT_DYNAMIC
            rpath = _dynamic_rpath(data, en, is64, p_offset, p_filesz)
    canary = b"__stack_chk_fail" in data
    qnx_note = b".note.qnx" in data or b"QNX" in data[:4096]
    if not pie:
        rep.add("elf-no-pie", "medium", path,
                f"{arch} executable is not PIE (ET_EXEC) — ASLR cannot relocate it",
                "Build with -fPIE -pie (qcc default for SDP 8.0; check custom linker flags).")
    if nx_stack is False:
        rep.add("elf-exec-stack", "high", path,
                f"{arch} executable requests an executable stack (PT_GNU_STACK RWE)",
                "Remove -Wl,-z,execstack / nested-function trampolines; rebuild.")
    if not relro:
        rep.add("elf-no-relro", "low", path,
                f"{arch} executable has no GNU_RELRO segment",
                "Link with -Wl,-z,relro,-z,now for full RELRO.")
    if not canary:
        rep.add("elf-no-canary", "medium", path,
                f"{arch} executable has no stack canary (__stack_chk_fail absent)",
                "Build with -fstack-protector-strong (verify it survived your buildfile CFLAGS).")
    if rpath:
        rep.add("elf-rpath", "high", path,
                f"DT_RPATH/RUNPATH baked in: {rpath!r} — library hijack surface",
                "Remove rpath; rely on QNX library search path / LD_LIBRARY_PATH set by startup.")
    if qnx_note:
        rep.add("elf-qnx-note", "info", path,
                f"{arch} ELF carries QNX identification — confirmed QNX target binary",
                "None. Informational.")
    return True

def _dynamic_rpath(data, en, is64, off, size):
    strtab = None; rpath_off = None; entries = []
    step = 16 if is64 else 8
    fmt = en + ("qQ" if is64 else "iI")
    for j in range(0, min(size, 8192), step):
        try:
            tag, val = struct.unpack_from(fmt, data, off + j)
        except struct.error:
            break
        if tag == 0:
            break
        entries.append((tag, val))
        if tag == 5:    # DT_STRTAB (vaddr; approximate with file search below)
            strtab = val
        if tag in (15, 29):  # DT_RPATH / DT_RUNPATH
            rpath_off = val
    if rpath_off is None:
        return None
    # String table vaddr -> file offset is not trivial without sections;
    # fall back to scanning for a path-like string near the dynamic segment.
    m = re.search(rb"(/[A-Za-z0-9_.\-/:]{2,120})\x00", data[off:off + 65536])
    return m.group(1).decode(errors="replace") if m else "<present>"

# ------------------------------------------------------------ buildfile audit
ATTR_RE = re.compile(r"\[([^\]]*)\]\s*(.*)")
KV_RE = re.compile(r"(\w+)\s*=\s*([^\s\]]+)")

def _symbolic_mode(raw, base=0):
    """chmod-style symbolic clauses ('u+s', 'a+rwx', 'o+w', 'go-w,u=rwx') applied to base.
    A bare '+w' with no who-letter is treated as 'a' (worst case, umask unknown at build time)."""
    mode = base
    for clause in raw.split(","):
        m = re.fullmatch(r"([ugoa]*)([-+=])([rwxXst]*)", clause.strip())
        if not m:
            return None
        who, op, perm = m.groups()
        who = who or "a"
        if "a" in who:
            who = "ugo"
        bits = 0
        for w in who:
            shift = {"u": 6, "g": 3, "o": 0}[w]
            for ch in perm:
                if ch in "rwxX":
                    bits |= {"r": 4, "w": 2, "x": 1, "X": 1}[ch] << shift
            if "s" in perm and w == "u":
                bits |= 0o4000
            if "s" in perm and w == "g":
                bits |= 0o2000
        if "t" in perm:
            bits |= 0o1000
        if op == "+":
            mode |= bits
        elif op == "-":
            mode &= ~bits
        else:
            clear = 0
            for w in who:
                clear |= 0o7 << {"u": 6, "g": 3, "o": 0}[w]
            mode = (mode & ~clear) | bits
    return mode

def _perms_value(raw):
    """mkifs perms: octal ('4755'), ls-style ('rwsr-xr-x', '-rwxrwxrwx') or chmod-symbolic ('u+s')."""
    raw = raw.strip().strip('"').strip("'")
    if re.fullmatch(r"[0-7]{1,4}", raw):
        return int(raw, 8)
    ls = raw[1:] if len(raw) == 10 else raw
    if len(ls) == 9 and re.fullmatch(r"[-r][-w][-xsS][-r][-w][-xsS][-r][-w][-xtT]", ls):
        mode = 0
        for i, ch in enumerate(ls):
            if ch in "rwxst":
                mode |= 1 << (8 - i)
        if ls[2] in "sS": mode |= 0o4000
        if ls[5] in "sS": mode |= 0o2000
        if ls[8] in "tT": mode |= 0o1000
        return mode
    sym = _symbolic_mode(raw)
    if sym is not None:
        return sym
    return None  # unparseable: caller reports it; never silently read as safe

_CHMOD_RE = re.compile(r"(?:^|[\s;&|(])chmod\s+((?:-\S+\s+)*)(\S+)")

def _chmod_world_writable(line):
    """True if a startup-script chmod makes something world-writable (non-sticky)."""
    for m in _CHMOD_RE.finditer(line):
        mode_tok = m.group(2)
        if re.fullmatch(r"0?[0-7]{3,4}", mode_tok):
            mode = int(mode_tok, 8)
            if mode & 0o002 and not mode & 0o1000:
                return True
            continue
        mode = _symbolic_mode(mode_tok, base=0)
        if mode is not None and mode & 0o002 and not mode & 0o1000:
            return True
    return False

def audit_buildfile(path, text, rep):
    """Parse a mkifs .build file: [attrs] dest=src lines + startup script."""
    in_startup = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[+script]") or line == "[+script]":
            in_startup = True
            continue
        if in_startup:
            if line.startswith("[") and "script" not in line:
                in_startup = False
            else:
                for svc, (sev, detail, fix) in DEBUG_SERVICES.items():
                    if re.search(r"(^|[/\s&;])" + re.escape(svc) + r"(\s|&|;|$)", line):
                        rep.add(f"startup-{svc}", sev, f"{path}:{lineno}",
                                f"startup script launches {svc}: {line!r} — {detail}", fix)
                if _chmod_world_writable(line):
                    rep.add("startup-chmod-777", "high", f"{path}:{lineno}",
                            f"startup script world-writables a path: {line!r}",
                            "chmod the narrowest mode that works; never 777 in startup.")
                continue
        m = ATTR_RE.match(line)
        attrs, rest = {}, line
        if m:
            attrs = dict(KV_RE.findall(m.group(1)))
            rest = m.group(2).strip()
        dest = rest.split("=")[0].strip().strip('"')
        base = os.path.basename(dest)
        if base in DEBUG_SERVICES:
            sev, detail, fix = DEBUG_SERVICES[base]
            rep.add(f"image-{base}", sev, f"{path}:{lineno}",
                    f"{dest} included in image — {detail}", fix)
        if "perms" in attrs:
            mode = _perms_value(attrs["perms"])
            if mode is None:
                rep.add("buildfile-perms-unparsed", "high", f"{path}:{lineno}",
                        f"{dest} perms={attrs['perms']!r} not understood; cannot prove it safe",
                        "Use octal perms (e.g. perms=0755) so the image can be audited.")
                mode = 0
            if mode & 0o4000:
                rep.add("buildfile-setuid", "high", f"{path}:{lineno}",
                        f"{dest} installed setuid (perms={attrs['perms']})",
                        "Drop setuid; use QNX abilities / a privileged resource manager instead.")
            if mode & 0o2000:
                rep.add("buildfile-setgid", "medium", f"{path}:{lineno}",
                        f"{dest} installed setgid (perms={attrs['perms']})",
                        "Drop setgid unless the group boundary is the design.")
            if mode & 0o002:
                rep.add("buildfile-world-writable", "high", f"{path}:{lineno}",
                        f"{dest} installed world-writable (perms={attrs['perms']})",
                        "Remove o+w; writable-by-everyone in a shipped image is a persistence hole.")
        uid = attrs.get("uid", "")
        if uid not in ("", "0", "root") and SENSITIVE_CONFIG.search(dest):
            rep.add("buildfile-config-owner", "medium", f"{path}:{lineno}",
                    f"sensitive config {dest} owned by uid={uid}, not root",
                    "Own sensitive config as root with 0644 or tighter.")

# --------------------------------------------------------------- rootfs audit
def audit_rootfs(root, rep):
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            p = os.path.join(dirpath, name)
            rel = os.path.relpath(p, root)
            rep.files_scanned += 1
            try:
                st = os.lstat(p)
            except OSError:
                continue
            mode = st.st_mode
            if name in DEBUG_SERVICES:
                sev, detail, fix = DEBUG_SERVICES[name]
                rep.add(f"image-{name}", sev, rel, f"{rel} present — {detail}", fix)
            if mode & 0o4000:
                rep.add("rootfs-setuid", "high", rel,
                        f"setuid file (mode {oct(mode & 0o7777)})",
                        "Drop setuid; use QNX abilities instead.")
            if mode & 0o2000:
                rep.add("rootfs-setgid", "medium", rel,
                        f"setgid file (mode {oct(mode & 0o7777)})",
                        "Drop setgid unless designed.")
            if mode & 0o002 and not os.path.islink(p):
                sev = "high" if (name in STARTUP_NAMES or SENSITIVE_CONFIG.search(name)
                                 or mode & 0o111) else "medium"  # o+w on anything executable = persistence hole
                rep.add("rootfs-world-writable", sev, rel,
                        f"world-writable file (mode {oct(mode & 0o7777)})",
                        "Remove o+w before imaging.")
            if name in STARTUP_NAMES:
                try:
                    with open(p, "r", errors="replace") as fh:
                        body = fh.read()
                except OSError:
                    body = ""
                for svc, (sev, detail, fix) in DEBUG_SERVICES.items():
                    if re.search(r"(^|[/\s&;])" + re.escape(svc) + r"(\s|&|;|$)", body, re.M):
                        rep.add(f"startup-{svc}", sev, rel,
                                f"startup launches {svc} — {detail}", fix)
            # ELF hardening on anything executable-sized with ELF magic
            try:
                with open(p, "rb") as fh:
                    head = fh.read(4)
                    if head == b"\x7fELF":
                        fh.seek(0)
                        audit_elf(rel, fh.read(4 * 1024 * 1024), rep)
            except OSError:
                pass

# ------------------------------------------------------------------- canary
def run_canary():
    """Plant known-bad entries; the scanner must flag every one.

    Returns (passed: bool, missed: list[str]). This is the instrument's
    dead-test: if a future edit breaks a rule, the canary dies loudly
    instead of the scanner quietly reporting clean images.
    """
    with tempfile.TemporaryDirectory() as td:
        root = os.path.join(td, "rootfs")
        os.makedirs(os.path.join(root, "bin"))
        os.makedirs(os.path.join(root, "etc"))
        # 1. qconn binary present
        with open(os.path.join(root, "bin", "qconn"), "w") as fh:
            fh.write("fake")
        # 2. setuid helper
        helper = os.path.join(root, "bin", "helper")
        with open(helper, "w") as fh:
            fh.write("fake")
        os.chmod(helper, 0o4755)
        # 3. world-writable sensitive config
        cfg = os.path.join(root, "etc", "passwd")
        with open(cfg, "w") as fh:
            fh.write("root::0:0::/:/bin/sh\n")
        os.chmod(cfg, 0o666)
        # 4. buildfile: telnetd in startup + setuid perms + world-writable
        bf = os.path.join(td, "image.build")
        with open(bf, "w") as fh:
            fh.write(
                "[perms=4755 uid=0 gid=0] bin/helper=helper\n"
                "[perms=0666 uid=0 gid=0] etc/hosts=hosts\n"
                "[+script] .script = {\n"
                "    telnetd &\n"
                "}\n")
        rep = Report(target="canary")
        audit_rootfs(root, rep)
        with open(bf) as fh:
            audit_buildfile(bf, fh.read(), rep)
        got = {f.rule for f in rep.findings}
        want = {"image-qconn", "rootfs-setuid", "rootfs-world-writable",
                "buildfile-setuid", "buildfile-world-writable", "startup-telnetd"}
        missed = sorted(want - got)
        return (not missed), missed

# ------------------------------------------------------------------- output
def render_text(rep):
    lines = []
    lines.append(f"qnx-ward report — {rep.target}")
    lines.append(f"canary: {rep.canary}   files: {rep.files_scanned}   "
                 f"ELF binaries: {rep.elves_scanned}")
    lines.append(f"verdict: {rep.verdict}")
    lines.append("")
    if not rep.findings:
        lines.append("No findings. (Canary passed, so 'clean' means the "
                     "scanner proved it can see known-bad entries first.)"
                     if rep.canary == "pass" else "No findings.")
    for f in sorted(rep.findings, key=lambda x: (SEV_ORDER[x.severity], x.path)):
        lines.append(f"[{f.severity.upper()}] {f.rule}  {f.path}")
        lines.append(f"    {f.detail}")
        lines.append(f"    fix: {f.fix}")
    return "\n".join(lines)

def render_json(rep):
    return json.dumps({
        "tool": "qnx-ward", "target": rep.target, "canary": rep.canary,
        "verdict": rep.verdict, "files_scanned": rep.files_scanned,
        "elves_scanned": rep.elves_scanned,
        "findings": [asdict(f) for f in rep.findings],
    }, indent=2)

# ---------------------------------------------------------------------- main
def scan(target):
    rep = Report(target=target)
    passed, missed = run_canary()
    rep.canary = "pass" if passed else "FAIL"
    if not passed:
        rep.add("canary", "critical", target,
                f"canary entries not flagged: {', '.join(missed)} — "
                "scanner is blind; do not trust this report",
                "Fix the scanner rules; re-run.")
    if os.path.isdir(target):
        audit_rootfs(target, rep)
        for dirpath, _, files in os.walk(target):
            for name in files:
                if name.endswith(".build"):
                    p = os.path.join(dirpath, name)
                    with open(p, errors="replace") as fh:
                        audit_buildfile(os.path.relpath(p, target),
                                        fh.read(), rep)
    elif os.path.isfile(target) and target.endswith(".build"):
        with open(target, errors="replace") as fh:
            audit_buildfile(target, fh.read(), rep)
        rep.files_scanned = 1
    elif os.path.isfile(target):
        rep.files_scanned = 1
        with open(target, "rb") as fh:
            audit_elf(target, fh.read(4 * 1024 * 1024), rep)
    else:
        raise SystemExit(f"qnx-ward: no such target: {target}")
    return rep

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="qnx-ward",
        description="Canary-tested security auditor for QNX 8.0 images "
                    "(IFS buildfiles, staged rootfs, ELF hardening).")
    ap.add_argument("target", nargs="?",
                    help="rootfs directory, .build file, or single ELF binary")
    ap.add_argument("--json", action="store_true", help="JSON report (CI)")
    ap.add_argument("--self-test", action="store_true",
                    help="run only the canary dead-test and exit")
    args = ap.parse_args(argv)
    if args.self_test:
        passed, missed = run_canary()
        print("canary: PASS — scanner flags every planted known-bad entry"
              if passed else f"canary: FAIL — missed {missed}")
        return 0 if passed else 2
    if not args.target:
        ap.error("target required (or --self-test)")
    rep = scan(args.target)
    print(render_json(rep) if args.json else render_text(rep))
    if rep.canary == "FAIL":
        return 2  # canary died: the scan proved nothing, not merely FAIL
    return 0 if rep.verdict == "PASS" else 1

if __name__ == "__main__":
    sys.exit(main())
