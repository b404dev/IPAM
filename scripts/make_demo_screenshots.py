#!/usr/bin/env python3
"""Generate ipam demo screenshots from a synthetic network — HERMETIC.

ipam renders its JSON cache (a scan is optional), so we never touch the real
LAN. We seed a throwaway XDG_STATE_HOME with a curated fake network, run the
real TUI in a pty at a fixed size, reconstruct the screen (with colors) from
the ANSI stream, and emit SVG.

This is the *only* sanctioned way to make ipam screenshots: the demo dataset is
100% synthetic (192.0.2.0/24 TEST-NET IPs + synthetic MAC suffixes), so a
screenshot can never leak a real device.

Usage:
    python3 scripts/make_demo_screenshots.py          # regenerate both SVGs
    python3 scripts/make_demo_screenshots.py --dump-demo   # write demo/hosts.json
"""
import argparse
import fcntl
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BINARY = os.path.join(ROOT, "target", "debug", "ipam")

# ---- theme palette (bg, fg) from src/theme.rs -------------------------------
THEMES = {
    "midnight": ((0x0B, 0x0E, 0x14), (0xC8, 0xD3, 0xF5)),
    "dracula": ((0x28, 0x2A, 0x36), (0xF8, 0xF8, 0xF2)),
    "nord": ((0x2E, 0x34, 0x40), (0xD8, 0xDE, 0xE9)),
    "gruvbox": ((0x28, 0x28, 0x28), (0xEB, 0xDB, 0xB2)),
    "catppuccin": ((0x1E, 0x1E, 0x2E), (0xCD, 0xD6, 0xF4)),
    "solarized": ((0x00, 0x2B, 0x36), (0x93, 0xA1, 0xA1)),
    "synthwave": ((0x26, 0x23, 0x35), (0xE0, 0xD6, 0xFF)),
    "matrix": ((0x00, 0x00, 0x00), (0x00, 0xFF, 0x41)),
    "paper": ((0xFA, 0xF4, 0xED), (0x57, 0x52, 0x79)),
    "rose-pine": ((0x23, 0x21, 0x36), (0xE0, 0xDE, 0xF4)),
    "kanagawa": ((0x1F, 0x1F, 0x28), (0xDC, 0xD7, 0xBA)),
    "everforest": ((0x23, 0x2A, 0x2E), (0xD3, 0xC6, 0xAA)),
}

# ---- cell metrics -----------------------------------------------------------
FONT_SIZE = 13
CELL_W = 7.8
CELL_H = 17
BASELINE = 12.5


# ---- synthetic demo network -------------------------------------------------
# Each entry: ip, mac, vendor, name, hostname, tags, reserved, online,
# age_secs (how long ago it was last seen), rtt_ms, ports, seen_count, note.
# MACs use a REAL (public) OUI prefix + a synthetic suffix, so the vendor
# column renders truthfully without identifying any real hardware.
def demo_hosts():
    now = int(time.time())
    h = []
    def add(ip, mac, vendor, name, hostname, tags, reserved, online, age,
            rtt, ports, seen, note=None):
        rec = {
            "ip": ip, "mac": mac, "vendor": vendor, "name": name,
            "hostname": hostname, "tags": tags, "reserved": reserved,
            "online": online,
            "last_seen": now - age,
            "first_seen": now - age - 21 * 86400,
            "seen_count": seen,
            "rtt_ms": rtt,
            "ports": ports,
            "ports_at": (now - age) if ports else None,
        }
        if note:
            rec["note"] = note
        h.append(rec)

    add("192.0.2.1",  "64:d1:54:00:00:01", "MikroTik",    "router",          "gateway",          ["infra"],             True,  True,  45,     1.1,  [53, 80, 443],      42)
    add("192.0.2.10", "bc:24:11:00:00:01", "Proxmox",     "pve-01",          "pve-01.local",     ["infra", "proxmox"],  True,  True,  45,     0.3,  [22, 8006],          40)
    add("192.0.2.11", "bc:24:11:00:00:02", "Proxmox",     "pve-02",          "pve-02.local",     ["infra", "proxmox"],  True,  True,  45,     0.4,  [22, 8006],          38)
    add("192.0.2.12", "bc:24:11:00:00:03", "Proxmox",     "pve-03",          "pve-03.local",     ["compute"],           False, True,  45,     0.2,  [22, 8006],          21)
    add("192.0.2.20", "00:11:32:00:00:01", "Synology",    "nas-01",          "nas-01.local",     ["storage"],           True,  True,  45,     0.5,  [22, 445, 5000, 32400], 44, "media + backups")
    add("192.0.2.21", "b8:27:eb:00:00:01", "Raspberry Pi", "pi-hole",        "pi-hole.local",    ["dns"],               True,  True,  45,     0.6,  [53, 80],            39)
    add("192.0.2.30", "00:15:6d:00:00:01", "Ubiquiti",    "unifi-ap",        "unifi-ap.local",   ["network"],           False, True,  45,     0.7,  [22, 443, 8443],     33)
    add("192.0.2.40", "5c:aa:fd:00:00:01", "Sonos",       "living-room-sonos","living-room.local",["media"],             False, True,  45,     3.5,  [],                  28)
    add("192.0.2.41", "24:0a:c4:00:00:01", "Espressif",   "kitchen-esp",     None,               ["iot"],               False, True,  45,     7.2,  [],                  25)
    add("192.0.2.42", "18:68:cb:00:00:01", "Hikvision",   "garage-cam",      None,               ["iot", "security"],   False, True,  45,     12.8, [80, 554],           31)
    add("192.0.2.50", "c8:48:05:00:00:01", "Nintendo",    "nintendo-switch", None,               ["gaming"],            False, True,  45,     45.3, [],                  12)
    add("192.0.2.60", "f4:5c:89:00:00:01", "Apple",       "work-iphone",     None,               ["personal"],          False, True,  45,     80.7, [],                  18)
    add("192.0.2.61", "68:13:f3:00:00:01", "Amazon",      "echo-dot",        None,               ["iot"],               False, True,  45,     22.1, [],                  15)
    add("192.0.2.80", "00:17:88:00:00:01", "Philips Hue", "hue-bridge",      None,               ["iot"],               False, True,  45,     1.9,  [80, 443],           27)
    add("192.0.2.70", "3c:4a:92:00:00:01", "HP",          "office-printer",  None,               ["office"],            False, False, 3600,   None, [],                  20)
    add("192.0.2.71", "18:03:73:00:00:01", "Dell",        "old-laptop",      None,               [],                   False, False, 172800, None, [],                  8)
    return h


# ---- color-aware ANSI screen reconstructor ----------------------------------
class Cell:
    __slots__ = ("ch", "fg", "bg", "bold")

    def __init__(self):
        self.ch = " "
        self.fg = None
        self.bg = None
        self.bold = False


class Screen:
    def __init__(self, rows, cols):
        self.rows, self.cols = rows, cols
        self.grid = [[Cell() for _ in range(cols)] for _ in range(rows)]
        self.r = self.c = 0
        self.fg = None
        self.bg = None
        self.bold = False

    def _sgr(self, params):
        if not params:
            params = [0]
        i = 0
        n = len(params)
        while i < n:
            p = params[i]
            if p == 0:
                self.fg = self.bg = None
                self.bold = False
            elif p == 1:
                self.bold = True
            elif p == 22:
                self.bold = False
            elif p == 38 and i + 4 < n and params[i + 1] == 2:
                self.fg = (params[i + 2], params[i + 3], params[i + 4])
                i += 4
            elif p == 48 and i + 4 < n and params[i + 1] == 2:
                self.bg = (params[i + 2], params[i + 3], params[i + 4])
                i += 4
            elif p == 39:
                self.fg = None
            elif p == 49:
                self.bg = None
            i += 1

    def feed(self, data):
        i, n = 0, len(data)
        while i < n:
            ch = data[i]
            if ch == "\x1b":
                m = re.match(r"\x1b\[([0-9;?]*)([A-Za-z])", data[i:])
                if m:
                    raw, cmd = m.group(1), m.group(2)
                    try:
                        params = [int(x) for x in raw.split(";") if x != ""]
                    except ValueError:
                        params = []
                    if cmd == "H":
                        self.r = (params[0] - 1) if params else 0
                        self.c = (params[1] - 1) if len(params) > 1 else 0
                    elif cmd == "J":
                        mode = params[0] if params else 0
                        if mode == 2:
                            self.grid = [[Cell() for _ in range(self.cols)] for _ in range(self.rows)]
                        elif mode == 0:
                            for c in range(self.c, self.cols):
                                self.grid[self.r][c] = Cell()
                            for r in range(self.r + 1, self.rows):
                                self.grid[r] = [Cell() for _ in range(self.cols)]
                        elif mode == 1:
                            for c in range(0, self.c + 1):
                                self.grid[self.r][c] = Cell()
                            for r in range(0, self.r):
                                self.grid[r] = [Cell() for _ in range(self.cols)]
                    elif cmd == "K":
                        mode = params[0] if params else 0
                        if mode == 2:
                            self.grid[self.r] = [Cell() for _ in range(self.cols)]
                        elif mode == 1:
                            for c in range(0, self.c + 1):
                                self.grid[self.r][c] = Cell()
                        else:
                            for c in range(self.c, self.cols):
                                self.grid[self.r][c] = Cell()
                    elif cmd == "m":
                        self._sgr(params)
                    elif cmd == "G":
                        self.c = (params[0] - 1) if params else 0
                    elif cmd == "d":
                        self.r = (params[0] - 1) if params else 0
                    elif cmd == "A":
                        self.r = max(0, self.r - (params[0] if params else 1))
                    elif cmd == "B":
                        self.r = min(self.rows - 1, self.r + (params[0] if params else 1))
                    elif cmd == "C":
                        self.c = min(self.cols - 1, self.c + (params[0] if params else 1))
                    elif cmd == "D":
                        self.c = max(0, self.c - (params[0] if params else 1))
                    i += m.end()
                    continue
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
            elif ch == "\b":
                self.c = max(0, self.c - 1)
            elif ch >= " ":
                if 0 <= self.r < self.rows and 0 <= self.c < self.cols:
                    cell = self.grid[self.r][self.c]
                    cell.ch = ch
                    cell.fg = self.fg
                    cell.bg = self.bg
                    cell.bold = self.bold
                self.c += 1
            i += 1


def capture(binary, theme, rows, cols, keys=b"", env=None):
    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe(binary, [binary, "--theme", theme], env or os.environ)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    out = b""
    def drain(sec):
        nonlocal out
        end = time.time() + sec
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    out += os.read(fd, 65536)
                except OSError:
                    return
    drain(1.0)
    if keys:
        os.write(fd, keys)
        drain(0.6)
    os.write(fd, b"q")
    drain(0.5)
    try:
        os.close(fd)
    except OSError:
        pass
    os.waitpid(pid, 0)
    s = Screen(rows, cols)
    s.feed(out.decode("utf-8", "replace"))
    return s


# ---- SVG rendering ----------------------------------------------------------
def rgb(t):
    return "#%02x%02x%02x" % t


def esc(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_terminal(screen, theme_bg, theme_fg):
    """Return (width, height, svg_body) for the terminal content at (0,0)."""
    rows, cols = screen.rows, screen.cols
    elems = [f'<rect width="{cols * CELL_W}" height="{rows * CELL_H}" fill="{rgb(theme_bg)}"/>']
    for r in range(rows):
        y = r * CELL_H
        row = screen.grid[r]
        c = 0
        while c < cols:
            bg = row[c].bg or theme_bg
            start = c
            while c < cols and (row[c].bg or theme_bg) == bg:
                c += 1
            if bg != theme_bg:
                elems.append(
                    f'<rect x="{start * CELL_W}" y="{y}" width="{(c - start) * CELL_W}" '
                    f'height="{CELL_H}" fill="{rgb(bg)}"/>'
                )
        c = 0
        while c < cols:
            cell = row[c]
            fg = cell.fg or theme_fg
            bold = cell.bold
            start = c
            buf = []
            while c < cols:
                cc = row[c]
                if (cc.fg or theme_fg) != fg or cc.bold != bold:
                    break
                buf.append(cc.ch)
                c += 1
            text = "".join(buf)
            if text.strip():
                attrs = f'fill="{rgb(fg)}"'
                if bold:
                    attrs += ' font-weight="bold"'
                elems.append(
                    f'<text x="{start * CELL_W}" y="{y + BASELINE}" {attrs} '
                    f'xml:space="preserve">{esc(text)}</text>'
                )
    return cols * CELL_W, rows * CELL_H, "\n".join(elems)


def window_svg(theme_name, screen, theme_bg, theme_fg, title):
    w, h, body = render_terminal(screen, theme_bg, theme_fg)
    pad, title_bar = 16, 32
    tw = w + 2 * 10
    th = h + 2 * 10
    total_w = tw + 2 * pad
    total_h = title_bar + th + 2 * pad
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w:.0f}" height="{total_h:.0f}" '
        f'viewBox="0 0 {total_w:.0f} {total_h:.0f}" '
        f'font-family="ui-monospace,Menlo,Consolas,monospace" font-size="{FONT_SIZE}">',
        f'<rect width="{total_w:.0f}" height="{total_h:.0f}" rx="12" fill="#10131c"/>',
    ]
    for i, col in enumerate(["#ff5f57", "#febc2e", "#28c840"]):
        out.append(f'<circle cx="{pad + 12 + i * 20}" cy="{title_bar / 2}" r="6" fill="{col}"/>')
    out.append(
        f'<text x="{total_w / 2}" y="{title_bar / 2 + 4}" fill="#8a93b3" '
        f'text-anchor="middle" font-size="12">{esc(title)}</text>'
    )
    out.append(f'<g transform="translate({pad},{title_bar + 10})">{body}</g>')
    out.append("</svg>")
    return "\n".join(out)


def gallery_svg(tiles):
    """tiles: list of (theme_name, screen, bg, fg)."""
    label_h = 24
    gap = 22
    margin = 22
    cols = 3
    n = len(tiles)
    rows = (n + cols - 1) // cols
    tile_w = max(t[1].cols * CELL_W for t in tiles)
    tile_h = max(t[1].rows * CELL_H for t in tiles)
    total_w = margin * 2 + cols * tile_w + (cols - 1) * gap
    total_h = margin * 2 + rows * (label_h + tile_h) + (rows - 1) * gap
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w:.0f}" height="{total_h:.0f}" '
        f'viewBox="0 0 {total_w:.0f} {total_h:.0f}" '
        f'font-family="ui-monospace,Menlo,Consolas,monospace" font-size="{FONT_SIZE}">',
        f'<rect width="{total_w:.0f}" height="{total_h:.0f}" fill="#0d0f16"/>',
    ]
    for idx, (name, screen, bg, fg) in enumerate(tiles):
        row, col = divmod(idx, cols)
        x = margin + col * (tile_w + gap)
        y = margin + row * (label_h + tile_h + gap)
        _, _, body = render_terminal(screen, bg, fg)
        out.append(f'<g transform="translate({x},{y + label_h})">{body}</g>')
        out.append(
            f'<rect x="{x}" y="{y}" width="{tile_w}" height="{label_h}" rx="5" fill="{rgb(bg)}"/>'
        )
        out.append(
            f'<text x="{x + 10}" y="{y + label_h / 2 + 4}" fill="{rgb(fg)}" '
            f'font-weight="bold" font-size="12">{esc(name)}</text>'
        )
    out.append("</svg>")
    return "\n".join(out)


# ---- seeding -----------------------------------------------------------------
def seed(env):
    # Write the store directly (object keyed by IP) so every field — including
    # rtt_ms, which `ipam import` does not carry — survives into the TUI.
    hosts = demo_hosts()
    store = {h["ip"]: h for h in hosts}
    state_dir = os.path.join(env["XDG_STATE_HOME"], "ipam")
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, "hosts.json"), "w") as f:
        json.dump(store, f, indent=2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=BINARY)
    ap.add_argument("--dump-demo", action="store_true",
                    help="write demo/hosts.json (a snapshot of the demo network) and exit")
    args = ap.parse_args()

    if args.dump_demo:
        out = os.path.join(ROOT, "demo", "hosts.json")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w") as f:
            json.dump(demo_hosts(), f, indent=2)
        print(f"wrote {out}")
        return

    sandbox = tempfile.mkdtemp(prefix="ipam-demo-")
    env = dict(os.environ, XDG_STATE_HOME=sandbox, XDG_CONFIG_HOME=sandbox)
    seed(env)

    # 1) hero screenshot: synthwave, hosts table + details pane
    screen = capture(args.binary, "synthwave", 34, 120, keys=b"\r", env=env)
    bg, fg = THEMES["synthwave"]
    svg = window_svg("synthwave", screen, bg, fg, "ipam — synthwave")
    with open(os.path.join(ROOT, "docs", "tui.svg"), "w") as f:
        f.write(svg)

    # 2) theme gallery: every theme, compact hosts table
    tiles = []
    for name in THEMES:
        s = capture(args.binary, name, 13, 56, env=env)
        tiles.append((name, s, THEMES[name][0], THEMES[name][1]))
    with open(os.path.join(ROOT, "docs", "themes.svg"), "w") as f:
        f.write(gallery_svg(tiles))

    shutil.rmtree(sandbox, ignore_errors=True)
    print("wrote docs/tui.svg and docs/themes.svg")


if __name__ == "__main__":
    main()
