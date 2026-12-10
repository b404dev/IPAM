#!/usr/bin/env python3
"""pty-driven TUI regression test for ipam — HERMETIC.

Runs against a throwaway XDG_STATE_HOME/XDG_CONFIG_HOME (seeded with a few
annotations), so it never touches the user's real snapshot or config.
Scans still hit the real LAN (rootless, harmless).

ratatui renders diffs (only changed cells + cursor jumps), so raw-stream
substring checks give false negatives. This reconstructs full screens from
the ANSI stream and asserts against those. TWO pty gotchas:
  1. While waiting, keep DRAINING the pty (session.drain), never time.sleep —
     a full pty buffer blocks the app's writes and freezes its loop.
  2. Locate header labels with word boundaries (\\bNAME\\b), not substrings
     (NAME matches inside HOSTNAME).

Usage: python3 tui_smoke.py [path-to-ipam-binary]
"""
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import tempfile
import fcntl
import termios
import time
import sys

ROWS, COLS = 34, 130


class Screen:
    def __init__(self, rows=ROWS, cols=COLS):
        self.rows, self.cols = rows, cols
        self.grid = [[" "] * cols for _ in range(rows)]
        self.r = self.c = 0

    def feed(self, data):
        i, n = 0, len(data)
        while i < n:
            ch = data[i]
            if ch == "\x1b":
                m = re.match(r"\x1b\[([0-9;?]*)([A-Za-z])", data[i:])
                if m:
                    params, cmd = m.group(1), m.group(2)
                    if cmd == "H":
                        p = params.split(";")
                        self.r = int(p[0]) - 1 if p and p[0] else 0
                        self.c = int(p[1]) - 1 if len(p) > 1 and p[1] else 0
                    elif cmd == "J":
                        self.grid = [[" "] * self.cols for _ in range(self.rows)]
                    elif cmd == "K":
                        for c in range(self.c, self.cols):
                            self.grid[self.r][c] = " "
                    i += m.end()
                    continue
                # OSC (e.g. OSC 52 clipboard write) — swallow whole sequence so
                # the payload bytes don't scribble onto the reconstructed grid.
                o = re.match(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)", data[i:])
                if o:
                    i += o.end()
                    continue
                i += 1
                continue
            if ch == "\r":
                self.c = 0
            elif ch == "\n":
                self.r = min(self.r + 1, self.rows - 1)
            elif ch >= " ":
                if 0 <= self.r < self.rows and 0 <= self.c < self.cols:
                    self.grid[self.r][self.c] = ch
                self.c += 1
            i += 1

    def text(self):
        return "\n".join("".join(row).rstrip() for row in self.grid)


def screens(raw, rows=ROWS, cols=COLS):
    s = Screen(rows, cols)
    for part in raw.decode("utf-8", "replace").split("\x1b[?25l"):
        s.feed(part)
        yield s.text()


class Session:
    def __init__(self, binary, rows=ROWS, cols=COLS, env=None, dismiss_splash=True):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvpe(binary, [binary, "--theme", "midnight"], env or os.environ)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.out = b""
        self.drain(1)
        # Startup splash is showing until a key/click or ~2.5s timeout; the
        # first keystroke is swallowed dismissing it, so dismiss it here or
        # every session's first real key (s/g/q/...) would be eaten.
        self.splash = self.text(rows, cols)
        if dismiss_splash:
            self.send(b" ", 0.4)  # space would select a host if splash were gone

    def drain(self, sec):
        end = time.time() + sec
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.2)
            if r:
                try:
                    self.out += os.read(self.fd, 65536)
                except OSError:
                    return

    def send(self, keys, wait=0.5):
        os.write(self.fd, keys)
        self.drain(wait)

    def close(self):
        os.write(self.fd, b"q")
        self.drain(0.6)
        try:
            os.close(self.fd)
        except OSError:
            pass
        os.waitpid(self.pid, 0)

    def text(self, rows=ROWS, cols=COLS):
        return "\n#####\n".join(screens(self.out, rows, cols))


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else os.path.abspath(
        os.path.join(os.path.dirname(__file__), "../../../../target/debug/ipam")
    )
    sandbox = tempfile.mkdtemp(prefix="ipam-smoke-")
    env = dict(os.environ, XDG_STATE_HOME=sandbox, XDG_CONFIG_HOME=sandbox)

    def cli(*args):
        return subprocess.run([binary, *args], env=env, capture_output=True, text=True, check=True)

    # Seed the virgin state dir (also exercises first-run dir creation).
    cli("set", "192.168.0.1", "--name", "router", "--tag", "infra", "--reserved")
    cli("set", "192.168.0.11", "--name", "pve-01")
    cli("set", "192.168.0.85", "--name", "pve-02")
    checks = {}

    # --- Session A: the full feature tour at 130x34 ---
    a = Session(binary, env=env)
    checks["startup splash"] = "press any key" in a.splash and "█" in a.splash
    a.send(b"s", 12)                                   # scan
    t = a.text()
    checks["scan gauge"] = "scanning" in t
    checks["scan done toast"] = "scan done" in t
    checks["ports column visible"] = "PORTS" in t.split("\n#####\n")[-1]

    a.send(b"\x1b[<0;20;5M")                           # click 2nd data row (.11)
    a.send(b"\r")                                      # details
    t = a.text()
    checks["mouse row identity"] = "ip         192.168.0.11" in t
    a.send(b"\r")                                      # close details

    a.send(b"\x1b[<0;10;3M")                           # click IP header -> desc
    t = a.text()
    checks["header click sort"] = "sort: ip ▼" in t
    a.send(b"\x1b[<0;10;3M")                           # again -> asc

    # Click a RIGHT-SIDE header (NAME) located from the reconstructed screen:
    # regression for the column-spacing off-by-one in the click map.
    last = a.text().split("\n#####\n")[-1]
    hdr_row = next(i for i, ln in enumerate(last.splitlines()) if re.search(r"\bNAME\b", ln) and "IP" in ln)
    hdr_col = re.search(r"\bNAME\b", last.splitlines()[hdr_row]).start()
    a.send(f"\x1b[<0;{hdr_col + 1};{hdr_row + 1}M".encode())
    checks["header click right column"] = "sort: name ▲" in a.text()
    a.send(f"\x1b[<0;{hdr_col + 1};{hdr_row + 1}M".encode())  # name desc
    a.send(b"\x1b[<0;10;3M")                           # IP header -> ip asc reset

    a.send(b"t")
    a.send(b"jj")
    a.send(b"\r")
    checks["theme picker+save"] = "live preview" in a.text() and "theme: " in a.text()

    a.send(b"o")                                       # status
    a.send(b"O")                                       # reverse
    a.send(b"o")                                       # name, resets to asc
    checks["sort toast truthful"] = "sort: name ▲" in a.text()

    a.send(b"g")
    a.send(b" ")
    a.send(b"j")
    a.send(b" ")
    checks["selection counter"] = "2 selected" in a.text()
    a.send(b"r")
    checks["bulk reserve anchored"] = "★ reserved 2 host(s)" in a.text()
    a.send(b"r")                                       # unreserve back
    checks["bulk unreserve"] = "unreserved 2 host(s)" in a.text()
    a.send(b"\x1b")                                    # clear selection

    a.send(b"p", 8)
    checks["port probe toast"] = "open port(s)" in a.text()
    # Bulk probe: two selected hosts must produce an aggregated summary.
    a.send(b"g")
    a.send(b" ")
    a.send(b"j")
    a.send(b" ")
    a.send(b"p", 8)
    checks["bulk probe summary"] = "probed 2 host(s):" in a.text()
    a.send(b"\x1b")                                    # clear selection
    a.send(b"n")
    checks["next free toast"] = "next free address" in a.text()
    a.send(b"a")
    checks["auto toast readable"] = "auto-rescan on" in a.text()
    a.send(b"a")

    # Copy to clipboard: `y` copies the cursor IP, `Y` opens the "copy as"
    # menu. The OSC 52 payload is swallowed by Screen.feed; we assert the toast.
    a.send(b"g")
    a.send(b"y")
    checks["copy ip toast"] = "copied" in a.text() and "to clipboard" in a.text()
    a.send(b"Y")
    checks["copy menu"] = "enter copies" in a.text() and "copy" in a.text()
    a.send(b"\x1b")                                    # close copy menu

    a.send(b"?")
    a.send(b"j")                                       # help scroll
    a.send(b"x")
    checks["help sections"] = "navigate" in a.text() and "wake-on-lan" in a.text()

    a.send(b"i")                                       # net tools overlay
    checks["net tools overlay"] = "net tools" in a.text() and "port   " in a.text()
    a.send(b"\x7f\x7f\x7f")                            # clear default port 22
    a.send(b"0")
    a.send(b"\r")
    checks["net tools validates port"] = "valid port" in a.text()
    a.send(b"\x1b")                                    # close

    # Concurrent CLI edit while the TUI is open must survive the TUI exit.
    cli("set", "192.168.0.17", "--name", "CLI-CONCURRENT")
    a.close()
    import json
    r = cli("show", "192.168.0.17", "--json")
    checks["concurrent CLI edit survives"] = json.loads(r.stdout)["name"] == "CLI-CONCURRENT"

    # --- Session B: quit mid-scan must NOT persist all-offline ---
    b = Session(binary, env=env)
    b.send(b"s", 1.5)
    b.close()
    r = cli("list", "--json", "--online")
    checks["quit mid-scan keeps state"] = len(json.loads(r.stdout)) > 0

    # --- Session C: forget tombstone restores annotations on rescan ---
    c = Session(binary, env=env)
    c.send(b"g")                                       # first row = router
    c.send(b"d")
    checks["forget honest toast"] = "annotations kept" in c.text()
    c.close()
    cli("scan")
    r = cli("show", "192.168.0.1", "--json")
    checks["tombstone restores annotations"] = json.loads(r.stdout)["name"] == "router"

    # --- Session D: keybar at 80 cols keeps ? and q ---
    d = Session(binary, rows=24, cols=80, env=env)
    t = d.text(rows=24, cols=80)
    checks["keybar 80col keeps help+quit"] = "? help" in t and "q quit" in t
    d.close()

    # --- Session E: splash auto-dismisses after its ~2.5s TTL, no key needed ---
    e = Session(binary, env=env, dismiss_splash=False)
    checks["splash shown at startup"] = "press any key" in e.splash
    e.drain(2.6)
    last = e.text().split("\n#####\n")[-1]
    checks["splash auto-dismiss"] = "press any key" not in last and "q quit" in last
    e.close()

    shutil.rmtree(sandbox, ignore_errors=True)
    failed = False
    for k, v in checks.items():
        print(f"{k}: {'OK' if v else 'MISSING'}")
        failed |= not v
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()