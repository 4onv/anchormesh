#!/usr/bin/env python3
"""Optional pulse board of the anchor (board absent/null in the node row, `up --no-board`,
`provision-anchor --no-board`): an anchor renders, applies and verifies without the witness-board code.

Synthetic rows from examples/node.example.json, fake secrets/artifacts, a stub `witness-board units` tool —
no real hosts, nothing outside the temp dir is touched.

1. Local board (no managed_by): the board plane is complete — witness-board.socket/.service from the tool,
   tokens.json, anchor-monitor.slice in the board plane, artifacts/witness-board; the eye check group board,
   the board key of eye.json, the Gatus board endpoint and WB_READ_TOKEN, After=witness-board.socket of the
   eye and Gatus units, the board port of the filter (set board_rate4 and two rules).
2. board.managed_by (the example row as shipped): no units/tokens/artifact of the board in the bundle, but the
   eye check, the eye.json key, the Gatus endpoint, After= and the filter port are there.
3. "board": null — the render passes with a MISSING board tool: no board plane (the slice moves to the eye
   plane), no artifact, no eye check/key/endpoint/token, no After=witness-board.socket, the filter keeps the
   board port closed; Gatus has an active loopback health check and still accepts external results.
4. No board key at all: the same invariants as 3; the renders of 3 and 4 are identical.
5. validate: with a board its port is taken (a relay on 8447 — an error); without a board the port is free.
6. anchor-preflight of the no-board bundle on an empty stand root: exit 0, the root untouched.
7. The board section of apply.sh (word for word): no artifact — board_none and no systemctl of the board;
   BOARD_OWNER — board_owned; the artifact there — the install path (enable/restart witness-board.socket).
8. The WB selection of remove.sh: BOARD_OWNER or a manifest without witness-board — the board units stay;
   a manifest with the board — the units are disabled.
Run: python3 tests/board-optional-test.py   (exit 0 — all PASS)."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402

ROW = json.load(open(os.path.join(ROOT, "examples", "node.example.json"), encoding="utf-8"))
fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)


TMP = tempfile.mkdtemp(prefix="board-optional-test-")
SDIR = os.path.join(TMP, "secrets")
os.makedirs(SDIR)
for f, v in {"carrier-wss-path": "p" * 24, "wg0.key": "a" * 43 + "=", "probe.key": "b" * 43 + "=",
             "revtun-probe": "k", "board-writer.token": "w", "board-read.token": "r", "gatus-push.token": "g",
             "board/tokens.json": '{"tokens": []}'}.items():
    p = os.path.join(SDIR, f)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(v + "\n")
    os.chmod(p, 0o600)
DUMMY = os.path.join(TMP, "dummy-bin")
open(DUMMY, "w").write("#!/bin/sh\n")
ac.artifact = lambda name, adir: DUMMY

# a stub `witness-board units` tool: writes the two units, the arguments inside
WB = os.path.join(TMP, "witness-board")
open(WB, "w").write("""import sys
a = sys.argv
out = a[a.index("--out") + 1]
import os
os.makedirs(out, exist_ok=True)
for u in ("witness-board.socket", "witness-board.service"):
    open(os.path.join(out, u), "w").write("# stub unit " + u + "\\n# args: " + " ".join(a[1:]) + "\\n")
""")

ac.setup_locale({})


def render(row, wb=DUMMY):
    plugins = ac.resolve_plugins(row, (), {})
    ac.setup_locale({}, plugins)
    out = tempfile.mkdtemp(prefix="b-", dir=TMP)
    shutil.rmtree(out)
    ac.render(row, SDIR, TMP, plugins, out, wb)
    return out


def bfile(b, ref):
    """ref = "<plane>/<dest path>": the file of the bundle (dest is stored with __ for /)."""
    plane, dest = ref.split("/", 1)
    p = os.path.join(b, "files", plane, dest.lstrip("/").replace("/", "__"))
    return open(p, encoding="utf-8").read() if os.path.isfile(p) else None


def tree(d):
    return sorted(os.path.relpath(os.path.join(a, f), d) for a, _, fs in os.walk(d) for f in fs)


def manifest(b):
    return open(os.path.join(b, "manifest.tsv"), encoding="utf-8").read()


# ----------------------------------------------------------------------------- 1. local board: the plane complete
row1 = copy.deepcopy(ROW)
del row1["board"]["managed_by"]
row1["board"]["tokens"] = "secret:board/tokens.json"
b1 = render(row1, WB)
m1 = manifest(b1)
units = {u: bfile(b1, f"board/etc/systemd/system/{u}") for u in ("witness-board.socket", "witness-board.service")}
check("1 local board: units from the wb tool, tokens.json, the slice in the board plane, the artifact",
      all(units.values()) and "--listen 0.0.0.0:8447" in units["witness-board.socket"]
      and bfile(b1, "board/etc/witness-board/tokens.json") is not None
      and bfile(b1, "board/etc/systemd/system/anchor-monitor.slice") is not None
      and os.path.isfile(os.path.join(b1, "artifacts", "witness-board"))
      and "board\t" in m1, m1)
eye1 = json.loads(bfile(b1, "eye/etc/anchor-core/eye.json"))
gatus1 = bfile(b1, "gatus/etc/anchor-core/gatus/gatus.yaml")
nft1 = bfile(b1, "firewall/etc/anchor-core/nft/anchor-core.nft")
check("1 local board: eye check, eye.json board key, Gatus endpoint + WB_READ_TOKEN, After=, filter port",
      any(c["group"] == "board" for c in eye1["checks"]) and "board" in eye1
      and "  - name: board" in gatus1 and "WB_READ_TOKEN" in bfile(b1, "gatus/etc/anchor-core/gatus/gatus.env")
      and "After=network-online.target gatus.service witness-board.socket"
      in bfile(b1, "eye/etc/systemd/system/anchor-eye.service")
      and "After=network-online.target witness-board.socket" in bfile(b1, "gatus/etc/systemd/system/gatus.service")
      and "set board_rate4" in nft1 and "tcp dport 8447 accept" in nft1)

# ----------------------------------------------------------------------------- 2. managed_by: no units, checks stay
b2 = render(ROW, DUMMY)   # the wb tool is not even invoked
check("2 managed_by: no units/tokens/artifact, the slice in the board plane",
      bfile(b2, "board/etc/systemd/system/witness-board.socket") is None
      and bfile(b2, "board/etc/witness-board/tokens.json") is None
      and not os.path.isfile(os.path.join(b2, "artifacts", "witness-board"))
      and bfile(b2, "board/etc/systemd/system/anchor-monitor.slice") is not None)
eye2 = json.loads(bfile(b2, "eye/etc/anchor-core/eye.json"))
check("2 managed_by: eye check, eye.json key, Gatus endpoint, After=, filter port stay",
      any(c["group"] == "board" for c in eye2["checks"]) and "board" in eye2
      and "  - name: board" in bfile(b2, "gatus/etc/anchor-core/gatus/gatus.yaml")
      and "witness-board.socket" in bfile(b2, "eye/etc/systemd/system/anchor-eye.service")
      and "tcp dport 8447 accept" in bfile(b2, "firewall/etc/anchor-core/nft/anchor-core.nft"))

# ----------------------------------------------------------------------------- 3/4. no board: null and absent
MISSING_WB = os.path.join(TMP, "no-such-tool")   # the render must not need the board code at all
row3 = copy.deepcopy(ROW)
row3["board"] = None
b3 = render(row3, MISSING_WB)
row4 = copy.deepcopy(ROW)
del row4["board"]
b4 = render(row4, MISSING_WB)
m3 = manifest(b3)
eye3 = json.loads(bfile(b3, "eye/etc/anchor-core/eye.json"))
genv3 = bfile(b3, "gatus/etc/anchor-core/gatus/gatus.env")
gatus3 = bfile(b3, "gatus/etc/anchor-core/gatus/gatus.yaml")
nft3 = bfile(b3, "firewall/etc/anchor-core/nft/anchor-core.nft")
check("3 board null: no board plane, the slice in the eye plane, no artifact",
      "board\t" not in m3 and "witness-board" not in m3
      and bfile(b3, "eye/etc/systemd/system/anchor-monitor.slice") is not None
      and not os.path.isfile(os.path.join(b3, "artifacts", "witness-board")), m3)
check("3 board null: no eye check/key/endpoint/token, no After= of the board, the filter port closed",
      not any(c["group"] == "board" for c in eye3["checks"]) and "board" not in eye3
      and "  - name: board" not in gatus3
      and "WB_READ_TOKEN" not in genv3 and "GATUS_PUSH_TOKEN" in genv3
      and "witness-board" not in bfile(b3, "eye/etc/systemd/system/anchor-eye.service")
      and "witness-board" not in bfile(b3, "gatus/etc/systemd/system/gatus.service")
      and "board_rate4" not in nft3 and "8447" not in nft3)
check("3 board null: Gatus has a loopback health endpoint and keeps external checks",
      "\nendpoints:\n  - name: gatus-health\n" in gatus3
      and f"    url: http://{row3['gatus']['listen']}/health\n" in gatus3
      and '\nexternal-endpoints:\n' in gatus3 and '    token: "${GATUS_PUSH_TOKEN}"' in gatus3
      and "  - name: gatus-health" not in gatus1)
check("3 board null: the other planes render (carrier, door, revtun, Gatus, isolation)",
      all(bfile(b3, d) is not None for d in ("wg-wg0/etc/wireguard/wg0.conf",
                                             "door/etc/nginx/sites-available/anchor-core.conf",
                                             "revtun/etc/ssh/sshd_config.d/99-anchor-revtun.conf",
                                             "gatus/etc/anchor-core/gatus/gatus.yaml",
                                             "isolation/etc/systemd/system/anchor-netns@.service")),
      m3)
same34 = sorted((r.split("\t")[1], r.split("\t")[2]) for r in m3.splitlines() if r and not r.startswith("#")) == \
    sorted((r.split("\t")[1], r.split("\t")[2]) for r in manifest(b4).splitlines() if r and not r.startswith("#"))
check("4 no board key: the same bundle as board null", same34
      and bfile(b4, "firewall/etc/anchor-core/nft/anchor-core.nft") == nft3
      and bfile(b4, "gatus/etc/anchor-core/gatus/gatus.yaml") == gatus3
      and json.loads(bfile(b4, "eye/etc/anchor-core/eye.json")) == eye3)

# ----------------------------------------------------------------------------- 5. validate: the board port taken/free
row5 = copy.deepcopy(ROW)
row5["relays"] = [{"name": "r8447", "role": "revtun-relay", "port": 8447, "upstream": "relay.example.org:22"}]
e5 = ac.validate(row5, plugins=ac.resolve_plugins(row5, (), {}))
row5b = copy.deepcopy(row5)
row5b["board"] = None
e5b = ac.validate(row5b, plugins=ac.resolve_plugins(row5b, (), {}))
check("5 validate: the board port conflicts with a relay only when the board is there",
      any("8447" in e for e in e5) and not e5b, (e5, e5b))

# ----------------------------------------------------------------------------- 6. preflight of the no-board bundle
stand = os.path.join(TMP, "root")
os.makedirs(stand)
r = subprocess.run(["bash", os.path.join(b3, "anchor-preflight"), b3],
                   capture_output=True, text=True, env=dict(os.environ, ANCHOR_ROOT=stand), timeout=60)
check("6 preflight of the no-board bundle on an empty stand root: exit 0, the root untouched",
      r.returncode == 0 and tree(stand) == [], (r.returncode, r.stdout, r.stderr))

# ----------------------------------------------------------------------------- 7. the board section of apply.sh
apply = open(os.path.join(ROOT, "node", "apply.sh"), encoding="utf-8").read()
sec = apply[apply.index("# --- pulse board"):apply.index("# --- isolated plugin namespace")]
tail = ('set -uo pipefail\nB="$1"; NODE=n1\nM() { echo "$*"; }\nlog() { echo "[apply] $*"; }\n'
        'installD() { echo "installD $*"; }\ninstall() { echo "install $*"; }\n'
        'systemctl() { echo "systemctl $*" >> "$LOG"; }\nopenssl() { :; }\nchmod() { :; }\nch() { return 0; }\n' + sec)


def apply_case(name, owner=None, artifact=False):
    bd = os.path.join(TMP, "case-" + name)
    if artifact:
        os.makedirs(os.path.join(bd, "artifacts"))
        open(os.path.join(bd, "artifacts", "witness-board"), "w").write("x\n")
    f = os.path.join(TMP, "case-" + name + ".sh")
    open(f, "w").write(tail)
    env = dict(os.environ, LOG=os.path.join(TMP, "case-" + name + ".log"))
    if owner:
        env["BOARD_OWNER"] = owner
    r = subprocess.run(["bash", f, bd], capture_output=True, text=True, env=env, timeout=30)
    log = open(env["LOG"]).read() if os.path.isfile(env["LOG"]) else ""
    return r, log


r, log7 = apply_case("none")
check("7 apply: no artifact — board_none, no systemctl of the board",
      r.returncode == 0 and "node.apply.board_none" in r.stdout and "systemctl" not in log7,
      (r.returncode, r.stdout, r.stderr))
r, log7 = apply_case("owned", owner="board installer", artifact=True)
check("7 apply: BOARD_OWNER — board_owned, the board not touched",
      r.returncode == 0 and "node.apply.board_owned owner board installer" in r.stdout
      and "systemctl" not in log7 and "installD" not in r.stdout, (r.returncode, r.stdout, r.stderr))
r, log7 = apply_case("local", artifact=True)
check("7 apply: the artifact there — the install path (installD, enable/restart/try-restart of the board)",
      r.returncode == 0 and "installD -m 0755" in r.stdout and "systemctl enable witness-board.socket" in log7
      and "systemctl restart witness-board.socket" in log7
      and "systemctl try-restart witness-board.service" in log7, (r.returncode, r.stdout, log7, r.stderr))

# ----------------------------------------------------------------------------- 8. the WB selection of remove.sh
remove = open(os.path.join(ROOT, "node", "remove.sh"), encoding="utf-8").read()
sec = remove[remove.index("WB_UNITS="):remove.index("systemctl disable --now anchor-eye.timer")]
etc = os.path.join(TMP, "rmroot", "etc", "anchor-core")
os.makedirs(etc)
sec = sec.replace("/etc/anchor-core", etc)


def remove_case(name, owner=None, with_board=True):
    man = os.path.join(etc, "manifest.tsv")
    open(man, "w").write("board\tfiles/x\t/etc/systemd/system/witness-board.socket\t0644\n" if with_board else "")
    env = dict(os.environ)
    if owner:
        env["BOARD_OWNER"] = owner
    r = subprocess.run(["bash", "-c", sec + 'echo "units=[$WB_UNITS] lib=[$WB_LIB]"'],
                       capture_output=True, text=True, env=env, timeout=30)
    return r


r = remove_case("owner", owner="board installer")
check("8 remove: BOARD_OWNER — the board units stay", "units=[] lib=[]" in r.stdout, (r.stdout, r.stderr))
r = remove_case("noboard", with_board=False)
check("8 remove: a manifest without the board — the board units stay", "units=[] lib=[]" in r.stdout,
      (r.stdout, r.stderr))
r = remove_case("board")
check("8 remove: a manifest with the board — the units are disabled",
      "units=[witness-board.socket witness-board.service] lib=[/usr/local/lib/witness-board]" in r.stdout,
      (r.stdout, r.stderr))

shutil.rmtree(TMP, ignore_errors=True)
print("FAIL:", ", ".join(fails) if fails else "none")
sys.exit(1 if fails else 0)
