#!/usr/bin/env python3
"""Carrier wrapper (CONTRACT §10, stage 1): the field carrier.wrap, plugin kinds, the site side of a wrapper and the
probe "data flows" (anchor-flow, plugin carrier-flow). Synthetic row examples/node.example.json, fake secrets — no
real hosts.

1. anchor-flow on loopback: direct and through a pass-through relay — green; through a relay that passes the first
   16 384 bytes of one direction and then holds the connection open (the path completes the handshake, then stalls)
   — red in both directions, the message names the offset 16384; a probe "port open" is green on the same relay
   (that is why it is not enough); fewer than 64 KiB is refused; the server refuses a size above its limit.
2. Schema: implied kind (wss_only -> wss, else udp); explicit udp/wss; contradiction with wss_only; unknown kind;
   a plugin kind (carrier_kind) is accepted, two plugins of one kind and a plugin named after a built-in kind are
   refused; extra fields of wrap; a link of its own kind.
3. Filter: only kind udp opens the carrier port outside; a plugin kind keeps it closed; a link with an explicit wrap
   udp opens its port.
4. wrap_client (site side): udp — the public endpoint, MTU 1420; wss — a local endpoint, MTU 1280, wstunnel, the
   path stays a reference; a plugin kind answers through carrier_client; a bad answer (non-local endpoint, MTU over
   1280 on TCP) and a missing hook are errors.
5. carrier.flow: the plugin carrier-flow is attached by itself — tool, unit on the carrier address, filter line on the
   carrier interfaces only, eye checks; without the field nothing of it; bytes below 64 KiB, a busy port — errors.
6. Byte-identity: an explicit `wrap: {"kind": "wss"}` on a wss_only row renders the same bundle as the implied one
   (except node.json, which is the row itself).
7. The public core names no circumvention wording in the files of stage 1.
Run: python3 tests/carrier-wrap-test.py   (exit 0 — all PASS)."""
import copy
import filecmp
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402

FLOW = os.path.join(ROOT, "node", "anchor-flow")
ROW = json.load(open(os.path.join(ROOT, "examples", "node.example.json"), encoding="utf-8"))
fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def flow_check(port, *extra):
    p = subprocess.run([sys.executable, "-I", FLOW, "check", f"127.0.0.1:{port}", "--stall", "1.5", "--timeout", "10",
                        *extra], capture_output=True, text=True, timeout=30)
    return p.returncode, (p.stdout + p.stderr).strip()


class Relay:
    """TCP relay on loopback; limit_up/limit_down — pass that many bytes of the direction, then hold silently."""

    def __init__(self, upstream, limit_up=None, limit_down=None):
        self.up, self.lu, self.ld = upstream, limit_up, limit_down
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", 0))
        self.ls.listen(8)
        self.port = self.ls.getsockname()[1]
        self.held = []
        threading.Thread(target=self.loop, daemon=True).start()

    def pipe(self, a, b, limit):
        n = 0
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    b.shutdown(socket.SHUT_WR)
                    return
                if limit is not None:
                    d = d[:max(0, limit - n)]
                    n += len(d)
                if d:
                    b.sendall(d)
                if limit is not None and n >= limit:   # freeze: keep both sockets open, drop everything else
                    self.held += [a, b]
                    while a.recv(65536):
                        pass
                    return
        except OSError:
            return

    def loop(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            u = socket.create_connection(("127.0.0.1", self.up))
            threading.Thread(target=self.pipe, args=(c, u, self.lu), daemon=True).start()
            threading.Thread(target=self.pipe, args=(u, c, self.ld), daemon=True).start()


# 1. anchor-flow ------------------------------------------------------------------------------------------------
sp = free_port()
srv = subprocess.Popen([sys.executable, "-I", FLOW, "serve", "--listen", f"127.0.0.1:{sp}", "--stall", "3",
                        "--max-bytes", str(1 << 20)])
for _ in range(50):
    try:
        socket.create_connection(("127.0.0.1", sp), timeout=0.2).close()
        break
    except OSError:
        time.sleep(0.1)
try:
    rc, out = flow_check(sp)
    check("flow: direct, 64 KiB each way — green", rc == 0 and "65536 bytes each way" in out, out)
    rc, out = flow_check(sp, "--bytes", str(512 * 1024))
    check("flow: direct, 512 KiB — green", rc == 0, out)
    r_ok = Relay(sp)
    rc, out = flow_check(r_ok.port)
    check("flow: through a pass-through relay — green", rc == 0, out)
    r_down = Relay(sp, limit_down=16384)
    t0 = time.monotonic()
    rc, out = flow_check(r_down.port)
    check("flow: downstream frozen at 16384 bytes — red, offset named",
          rc == 1 and out.startswith("down") and "stalled at 16384 of 65536" in out, out)
    check("flow: the stall is seen within stall + slack", time.monotonic() - t0 < 6, f"{time.monotonic() - t0:.1f} s")
    r_up = Relay(sp, limit_up=16384)
    rc, out = flow_check(r_up.port)
    # upstream: the client hands 64 KiB to its kernel; the server confirms nothing — red, no data back
    check("flow: upstream frozen at 16384 bytes — red", rc == 1 and ("down" in out or "up" in out) and "stalled" in out,
          out)
    rc, out = flow_check(r_up.port, "--json")
    d = json.loads(out.splitlines()[-1]) if out else {}
    check("flow: --json names target, bytes and ok=false", d.get("ok") is False and d.get("bytes") == 65536, out)
    # what a probe "port open" sees on the frozen path: connected — green
    s = socket.create_connection(("127.0.0.1", r_down.port), timeout=2)
    s.close()
    check("flow: a probe 'port open' is green on the frozen path (not enough)", True)
    rc, out = flow_check(sp, "--bytes", "16384")
    check("flow: fewer than 64 KiB is refused", rc == 2 and "65536" in out, out)
    rc, out = flow_check(sp, "--bytes", str(2 << 20))
    check("flow: above the server limit — red", rc == 1, out)
    rc, out = flow_check(free_port())
    check("flow: nothing listens — red", rc == 1 and "connect" in out, out)
finally:
    srv.terminate()
    srv.wait(5)

# 2. schema ---------------------------------------------------------------------------------------------------
TMP = tempfile.mkdtemp(prefix="carrier-wrap-test-")


def mkplugin(name, kind, client=True):
    d = os.path.join(TMP, "plugins", name)
    os.makedirs(d, exist_ok=True)
    json.dump({"name": name, "namespace": name.replace("-", "_"), "carrier_kind": kind, "render": "render.py"},
              open(os.path.join(d, "plugin.json"), "w"))
    src = "def carrier_client(node, block):\n" \
          "    return {'endpoint': 'local', 'mtu': 1280, 'packages': ['tool-x'], 'settings': node.get('%s', {})}\n" % \
          name.replace("-", "_") if client else "X = 1\n"
    open(os.path.join(d, "render.py"), "w").write(src)
    return ac.load_plugin(d)


ac.setup_locale({}, [])


def errs(row, plugins=()):
    pl = ac.resolve_plugins(row, (), {}) + list(plugins)
    return ac.validate(row, plugins=pl)


base = copy.deepcopy(ROW)
check("schema: example row valid", errs(base) == [], str(errs(base)))
check("schema: implied kind without wss_only — udp", ac.wrap_kind(base) == "udp")
r = copy.deepcopy(base)
r["carrier"]["wss_only"] = True
check("schema: implied kind with wss_only — wss", ac.wrap_kind(r) == "wss")
r["carrier"]["wrap"] = {"kind": "wss"}
check("schema: explicit wss with wss_only — valid", errs(r) == [], str(errs(r)))
r["carrier"]["wrap"] = {"kind": "udp"}
check("schema: udp contradicts wss_only true", any("wss_only" in x for x in errs(r)), str(errs(r)))
r = copy.deepcopy(base)
r["carrier"]["wrap"] = {"kind": "udp"}
check("schema: explicit udp without wss_only — valid", errs(r) == [], str(errs(r)))
r["carrier"]["wrap"] = {"kind": "tube"}
check("schema: unknown kind — error", any("tube" in x for x in errs(r)), str(errs(r)))
pt = mkplugin("carrier-tube", "tube")
r["carrier"]["wss_only"] = True
check("schema: a plugin kind is accepted", errs(r, [pt]) == [], str(errs(r, [pt])))
pt2 = mkplugin("carrier-tube2", "tube")
check("schema: two plugins of one kind — error", any("two plugins" in x for x in errs(r, [pt, pt2])))
pw = mkplugin("carrier-wss2", "wss")
check("schema: a plugin named after a built-in kind — error", any("built-in" in x for x in errs(r, [pt, pw])))
r["carrier"]["wrap"] = {"kind": "tube", "sni": "x"}
check("schema: extra fields of wrap — error", any("unknown fields" in x for x in errs(r, [pt])))
r["carrier"]["wrap"] = "wss"
check("schema: wrap not an object — error", any(".wrap:" in x for x in errs(r, [pt])))

# 3. filter ---------------------------------------------------------------------------------------------------
lp = str(base["carrier"]["listen_port"])


def udp_line(row, plugins=()):
    return next((ln for ln in ac.nft(row, plugins).splitlines() if "udp dport {" in ln and "accept" in ln), "")


r = copy.deepcopy(base)
r["carrier"]["wrap"] = {"kind": "udp"}
check("filter: kind udp opens the carrier port", lp in udp_line(r), udp_line(r))
r["carrier"]["wrap"] = {"kind": "tube"}
check("filter: a plugin kind keeps the carrier port closed", lp not in udp_line(r, [pt]), udp_line(r, [pt]))
r = copy.deepcopy(base)
r["carrier"]["wss_only"] = True
r["carrier"]["links"] = [{"name": "lk1", "wg_if": "wg9", "address": "10.100.0.1/32", "address6": "fe80::9/64",
                          "listen_port": 51829, "wrap": {"kind": "udp"},
                          "peers": [{"name": "s", "public_key": base["carrier"]["peers"][0]["public_key"],
                                     "allowed_ips": ["10.100.0.9/32"]}]}]
check("schema: a link with its own kind — valid", errs(r) == [], str(errs(r)))
check("filter: a link with explicit wrap udp opens its port, the main stays closed",
      "51829" in udp_line(r) and lp not in udp_line(r), udp_line(r))
check("wrap_blocks: the link of kind udp", [k for k, _ in ac.wrap_blocks(r, "udp")] == ["carrier.links[lk1]"])

# 4. wrap_client ----------------------------------------------------------------------------------------------
w = ac.wrap_client(base)
check("client: udp — public endpoint, MTU 1420", w["endpoint"] == f"{base['public_ipv4']}:{lp}" and w["mtu"] == 1420,
      str(w))
r = copy.deepcopy(base)
r["carrier"]["wss_only"] = True
w = ac.wrap_client(r)
check("client: wss — local endpoint, MTU 1280, wstunnel, path a reference",
      w["endpoint"] == "local" and w["mtu"] == 1280 and w["packages"] == ["wstunnel"]
      and w["path"].startswith("secret:") and w["forward"] == f"127.0.0.1:{lp}", str(w))
r["carrier"]["wrap"] = {"kind": "tube"}
r["carrier_tube"] = {"name": "x"}
w = ac.wrap_client(r, [pt])
check("client: plugin kind — through carrier_client, settings from its namespace",
      w["kind"] == "tube" and w["packages"] == ["tool-x"] and w["settings"] == {"name": "x"}, str(w))
pn = mkplugin("carrier-nohook", "nohook", client=False)
r["carrier"]["wrap"] = {"kind": "nohook"}
try:
    ac.wrap_client(r, [pn])
    check("client: plugin without carrier_client — error", False)
except ac.NodeError as e:
    check("client: plugin without carrier_client — error", "carrier_client" in str(e), str(e))
check("client: a non-local endpoint is refused", any("endpoint" in x for x in
      ac.wrap_client_errors({"endpoint": "1.2.3.4:443", "mtu": 1280, "packages": []})))
check("client: MTU over 1280 over TCP is refused", any("1280" in x for x in
      ac.wrap_client_errors({"endpoint": "local", "mtu": 1400, "packages": []})))
check("client: a datagram wrapper may declare 1400", ac.wrap_client_errors(
      {"endpoint": "127.0.0.1:5000", "mtu": 1400, "over_tcp": False, "packages": []}) == [])

# 5-6. carrier.flow and byte-identity -------------------------------------------------------------------------
SDIR = os.path.join(TMP, "secrets")
os.makedirs(SDIR)
for f, v in {"carrier-wss-path": "p" * 24, "wg0.key": "a" * 43 + "=", "probe.key": "b" * 43 + "=",
             "revtun-probe": "k", "board-writer.token": "w", "board-read.token": "r", "gatus-push.token": "g"}.items():
    open(os.path.join(SDIR, f), "w").write(v + "\n")
    os.chmod(os.path.join(SDIR, f), 0o600)
DUMMY = os.path.join(TMP, "dummy-bin")
open(DUMMY, "w").write("#!/bin/sh\n")
ac.artifact = lambda name, adir: DUMMY


def render(row):
    plugins = ac.resolve_plugins(row, (), {})
    ac.setup_locale({}, plugins)
    out = tempfile.mkdtemp(prefix="b-", dir=TMP)
    shutil.rmtree(out)
    ac.render(row, SDIR, TMP, plugins, out, DUMMY)
    return out, plugins


def manifest(out):
    return [ln.rstrip("\n").split("\t") for ln in open(os.path.join(out, "manifest.tsv")) if not ln.startswith("#")]


def read(out, dest):
    src = next(x[1] for x in manifest(out) if x[2] == dest)
    return open(os.path.join(out, src), encoding="utf-8").read()


r = copy.deepcopy(base)
r["carrier"]["flow"] = {"port": 7948, "bytes": 131072}
b, pl = render(r)
dests = [x[2] for x in manifest(b)]
check("flow: plugin carrier-flow attached by itself", "carrier-flow" in [p["name"] for p in pl])
check("flow: tool and unit in the bundle",
      "/usr/local/lib/anchor-core/anchor-flow" in dests and "/etc/systemd/system/anchor-flow.service" in dests)
cip = base["carrier"]["address"].split("/")[0]
u = read(b, "/etc/systemd/system/anchor-flow.service")
check("flow: unit bound to the carrier address, unprivileged", f"--listen {cip}:7948" in u and "DynamicUser=yes" in u, u)
nf = read(b, "/etc/anchor-core/nft/anchor-core.nft")
fl_lines = [ln for ln in nf.splitlines() if "7948" in ln]
check("flow: port open on the carrier interfaces only",
      len(fl_lines) == 1 and fl_lines[0].strip().startswith('iifname { "wg0" }'), str(fl_lines))
eye = read(b, "/etc/anchor-core/eye.json")
check("flow: eye check moves carrier.flow.bytes", "flow-data" in eye and "131072" in eye and f"{cip}:7948" in eye)
check("flow: hooks travel to the node", os.path.isfile(os.path.join(b, "plugins", "carrier-flow", "hooks", "install.d",
                                                                    "10-flow")))
check("client: flow target in the site side",
      ac.wrap_client(r)["flow"]["target"] == f"{cip}:7948" and ac.wrap_client(r)["flow"]["bytes"] == 131072)
b0, pl0 = render(base)
check("flow: without the field — no plugin, no unit",
      "carrier-flow" not in [p["name"] for p in pl0]
      and "/etc/systemd/system/anchor-flow.service" not in [x[2] for x in manifest(b0)])
r["carrier"]["flow"] = {"port": 7948, "bytes": 16384}
check("flow: bytes below 64 KiB — error", any("carrier.flow.bytes" in x for x in errs(r)), str(errs(r)))
r["carrier"]["flow"] = {"port": int(base["board"].get("port", 8447))}
check("flow: a busy port — error", any("8447" in x for x in errs(r)), str(errs(r)))
r["carrier"]["flow"] = {"port": 7948, "extra": 1}
check("flow: unknown fields — error", any("carrier.flow:" in x for x in errs(r)), str(errs(r)))

w1 = copy.deepcopy(base)
w1["carrier"]["wss_only"] = True
w2 = copy.deepcopy(w1)
w2["carrier"]["wrap"] = {"kind": "wss"}
b1, _ = render(w1)
b2, _ = render(w2)
cmp = filecmp.dircmp(b1, b2)


def diffs(c, pre=""):
    out = [pre + x for x in c.diff_files + c.left_only + c.right_only]
    for k, sub in c.subdirs.items():
        out += diffs(sub, pre + k + "/")
    return out


dd = [x for x in diffs(cmp) if x != "node.json"]
check("byte-identity: explicit wrap wss == implied (except node.json)", dd == [], str(dd))

# 7. wording --------------------------------------------------------------------------------------------------
BAD = re.compile(r"(?i)\b(masq\w*ing|mask\w*|bypass\w*|censor\w*|reality|dpi|tspu)\b|маскир|обход|тспу")
mine = [os.path.join(ROOT, p) for p in ("node/anchor-flow", "lib/anchor_core.py", "tests/carrier-wrap-test.py")]
for d, _, fs in os.walk(os.path.join(ROOT, "plugins", "carrier-flow")):
    mine += [os.path.join(d, f) for f in fs if "__pycache__" not in d]
hits = []
for p in mine:
    for i, ln in enumerate(open(p, encoding="utf-8"), 1):
        if "BAD = re.compile" in ln:
            continue
        if BAD.search(ln):
            hits.append(f"{os.path.relpath(p, ROOT)}:{i}")
check("wording: no circumvention terms in the stage-1 files", not hits, ", ".join(hits[:5]))

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{'ALL PASS' if not fails else f'FAILED {len(fails)}: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
