#!/usr/bin/env python3
"""Versions and upgrade (CONTRACT §7.7 "Versions and upgrade"): the product version, the protocol window, the state
format; an anchor upgraded without the network going down.

    python3 tests/upgrade-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/upgrade-test.py   # offline part only

Offline (real state directories, WireGuard stubbed, a real `serve` listener on loopback):
  0 headers: no header - protocol 1, malformed - 0; the state: a newer format is refused (state_newer names the
    directory, the writer and this build), an older one is migrated on load in memory and written by the services at
    their start (a read-only command leaves the file), every save stamps the product version; with a window raised (PROTO_MIN 2): an anchor answers a request without the header
    (a build before versions) and with protocol 1 `426 proto_old` naming both versions, before anything else (a join
    of such a node spends no token, admits nobody); a node reading an answer of protocol 1 drops it (ProtoError
    peer_old, an OSError: callers skip that anchor), a 426 answer is said as proto_refused; a token of a protocol-1
    anchor is refused by the joining node before it sends anything (token_proto_old); a health report carries the
    version (an old report - protocol 1, ''); versions of the anchors are remembered from their answers, a change
    logged; `version --check` lists the members out of the window (exit 1), exit 0 when all are in.
Containers: the build before versions ("old", `git archive` of the parent of the commit that added
lib/anchor_version.py, HEAD while it is not committed) and this tree ("new") mounted side by side, /opt/anchormesh a
symlink to the one a node runs; a "future" build = this tree with PROTO and PROTO_MIN past this build's PROTO, STATE 2 (a migration 1 -> 2).
Anchors a, b, c (debian:trixie, babeld, `serve`), site-l (Debian, nft), site-w (OpenWrt 25.12, fw4), a clean node g;
policy `* -> *`; a ping LAN l -> LAN w every 0.1 s during every upgrade step: the longest gap must stay <= 1 s.
  1 the cluster on the old build: three anchors, two sites, LAN <-> LAN both ways
  2 the anchors upgraded one at a time by the documented order (`version --check` of the new build first): anchor-a
    with a drain and a restart of its whole data plane (babeld killed, `serve` brings it back), anchor-b with a drain
    and a restart of `serve`, anchor-c without a drain (a control-plane-only upgrade: `serve` restarted, WireGuard and
    babeld untouched); a reference: babeld of an anchor restarted without a drain (the gap printed); each: connectivity kept, the upgraded anchor syncs with the old ones, the drain lifted; a mixed
    cluster is shown as such (status, version)
  3 the sites upgraded (install.sh of the new build, the agent restarted): connectivity kept; the anchors learn the
    sites' new version from their reports
  4 a build out of the window: `version --check` of the future build on anchor-c says which members it cannot talk to
    (exit 1); a future node g joining by a token of anchor-a stops before sending (token_proto_old); installed on
    anchor-c anyway (state backed up first): the other anchors and the sites get `426 proto_old` with the reason, c
    drops their answers (peer_old) - both sides log it; LAN <-> LAN keeps working (the data plane does not depend on
    the control plane); an old-build node and a new-build node joining at c get a clear refusal naming the versions;
    c rolled back: the new build refuses the state the future build wrote (state_newer), the backup restored - c
    syncs again, LAN <-> LAN both ways
Optional inputs of a rehearsal between two real builds (none is set by default; the modes above behave as before):
  AM_OLD_DIR=DIR         the old build as a directory (a tree with a private overlay) instead of `git archive` of
                         AM_OLD_REF or of the build before versions
  AM_SITE_DIR=DIR        the sites' own build (a directory): installed on the sites at step 1 and kept to step 3;
                         LAN w -> LAN l is measured besides LAN l -> LAN w
  AM_NEW_SITE_DIR=DIR    the new build of the sites (a directory) when it differs from this tree: step 3 and the site
                         joining without a pin at the end; default: this tree
  AM_SITE_PIN=CMD        a pinned site build: CMD runs on the host with the first anchor's cluster.json on stdin and
  AM_SITE_PIN_PATH=PATH  prints the pin file; it is written to PATH of every site before the site joins
  AM_ENDPOINT=FMT        the endpoint an anchor publishes ("{name}" = its member name; the names are resolved to the
  AM_PORT=N              containers by /etc/hosts); N: the anchors' WireGuard listen port
  AM_COSTS=a=0,b=64      the Babel cost of the anchors
  AM_ORDER=cba           the order the anchors are upgraded in (default abc)
  AM_KINDS=live          every anchor: a state snapshot, a drain, `serve` restarted (the documented order of a window)
  AM_ROLLBACK=1          the first anchor of the order, once upgraded: the previous build over its state snapshot,
                         verified, then upgraded again
  AM_SITE_ROLLBACK=1     the first site, once upgraded: back to the build of AM_SITE_DIR, verified, then upgraded again
  AM_ANCHOR_SET=1        the trusted anchor set once every anchor carries the new build (CONTRACT §7.7): the document
                         is approved for each anchor and reaches the others by sync, the sites of the new build follow
                         it, a site of the new build without a pin joins under it
Exit 0 - all PASS.
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402
import anchor_join as aj  # noqa: E402
import anchor_version as av  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


ac.setup_locale({})
TMP = tempfile.mkdtemp(prefix="am-upg-")
real_apply = aj.apply_wg
aj.apply_wg = lambda st, via=None: []
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]

# ---------------------------------------------------------------------------------------------- offline
check("0 headers: none - protocol 1 (a build before versions), malformed - 0, a version is data only",
      av.peer({}) == (1, "") and av.peer({"Anchormesh-Proto": "x"})[0] == 0 and av.peer(None) == (1, "")
      and av.peer({"Anchormesh-Proto": "2", "Anchormesh-Version": "0.9.0"}) == (2, "0.9.0")
      and av.clean_version("1.0; rm -rf /") == "")

st = aj.State(os.path.join(TMP, "a"))
aj.init(st, "anchor-a", "192.0.2.1:51820", "192.0.2.1:7946", "10.99.0.0/24", "am0", 51820)
st.load()
c = st.read_json("cluster.json")
check("0 init writes state format and the product version", c["v"] == av.STATE and c["product"] == av.VERSION, str(c)[:200])
c["v"] = av.STATE + 1
c["product"] = "9.9.9"
st.write_json("cluster.json", c)
try:
    aj.State(st.dir).load()
    check("0 a newer state format is refused", False)
except aj.JoinError as e:
    check("0 a newer state format is refused (state_newer names the directory, the writer and this build)",
          e.code == "state_newer" and st.dir in str(e) and "9.9.9" in str(e) and av.VERSION in str(e), str(e))
c["v"], c["product"] = av.STATE, av.VERSION
st.write_json("cluster.json", c)

# an older format migrated on load (a pretend release with format 2)
o_state, o_mig = av.STATE, dict(av.MIGRATIONS)
av.STATE = o_state + 1
av.MIGRATIONS[o_state] = lambda cl: dict(cl, migrated=True)
s2 = aj.State(st.dir).load()
check("0 an older format is migrated on load (in memory: a read-only command leaves the file as it is)",
      s2.cluster["v"] == av.STATE and s2.cluster.get("migrated") is True and s2.migrated
      and aj.State(st.dir).read_json("cluster.json")["v"] == o_state)
said = []
aj.persist_migration(aj.State(st.dir), said.append)
check("0 ... the services write it at start (persist_migration), said in the log",
      aj.State(st.dir).read_json("cluster.json")["v"] == av.STATE and len(said) == 1 and "migrated" in said[0], str(said))
c = aj.State(st.dir).read_json("cluster.json")
c.pop("migrated")
c["v"] = o_state
av.STATE, av.MIGRATIONS = o_state, o_mig
st.write_json("cluster.json", c)
st.load()
st.members.append({"name": "site-x", "role": "site", "public_key": K[3], "address": "10.99.0.9/32",
                   "prefixes": ["192.168.77.0/24"], "added": 1, "via": "anchor-a"})
st.save()

# a real listener: the window raised to 2, requests of protocol 1 / without the header
logs = []
srv = aj._Server(("127.0.0.1", 0), "both", aj.State(st.dir).load(), logs.append, {"_seen": {}})
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
o_min = av.PROTO_MIN
av.PROTO_MIN = 2


def raw(path, data=None, hdrs=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs or {})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status, json.loads(r.read() or b"{}"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), e.headers


tok, _ = aj.issue_token(aj.State(st.dir).load(), "site", 600, name="site-y")
pl, pb, sec = aj.decode_token(tok)
check("0 a token carries the protocol of its anchor (pv)", pl.get("pv") == av.PROTO, str(pl))
body = json.dumps({"token": pb, "name": "site-y", "public_key": K[5], "ts": int(time.time()), "prefixes": []})
req = json.dumps({"body": body, "mac": aj.mac(sec, "req", body.encode())}).encode()
code, ans, h = raw("/v1/join", req, {"Content-Type": "application/json"})
check("0 window 2: a join without the header (a build before versions) - 426 proto_old naming both versions",
      code == 426 and ans.get("error") == "proto_old" and "protocol 1" in ans.get("message", "")
      and av.VERSION in ans.get("message", "") and h.get("Anchormesh-Proto") == str(av.PROTO), f"{code} {ans}")
s3 = aj.State(st.dir).load()
check("0 ... no admission, no token spent", "site-y" not in [m["name"] for m in s3.members]
      and not (s3.read_json("redeemed.json", {}) or {}))
code, ans, _ = raw("/v1/members", None, {"Anchormesh-Proto": "1", "Anchormesh-Version": "0.8.0"})
check("0 window 2: a member request of protocol 1 - 426 before the member check", code == 426
      and "0.8.0" in ans.get("message", ""), f"{code} {ans}")
check("0 the refusal is logged once per node and protocol", sum("426 proto_old" in x or "older than 2" in x
                                                                for x in logs) == 1, str(logs))
av.PROTO_MIN = o_min
code, ans, _ = raw("/v1/join", req, {"Content-Type": "application/json", "Anchormesh-Proto": "2"})
check("0 window back to 1: the same join is admitted", code == 200, f"{code} {ans}")
srv.shutdown()

# Only the version-inventory checks need a second anchor. A fictitious peer
# cannot acknowledge an address reservation on the real admission listener.
st.load()
st.members.append({"name": "anchor-b", "role": "anchor", "public_key": K[4], "address": aj.allocate(st, set()),
                   "endpoint": "192.0.2.2:51820", "join": "192.0.2.2:7946", "added": 1, "via": "anchor-a"})
st.save()

# the asking side
av.PROTO_MIN = 2
try:
    aj.peer_check("http://10.99.0.2:7946/v1/members", 200, {}, {"Anchormesh-Proto": "1"})
    check("0 an answer of protocol 1 is dropped", False)
except OSError as e:
    check("0 an answer of protocol 1 is dropped: ProtoError peer_old, an OSError (callers skip that anchor)",
          isinstance(e, aj.ProtoError) and e.code == "peer_old" and "10.99.0.2:7946" in str(e), str(e))
try:
    aj.peer_check("http://10.99.0.2:7946/v1/members", 426, {"error": "proto_old", "message": "upgrade the node"},
                  {"Anchormesh-Proto": "3"})
    check("0 a 426 answer is said", False)
except aj.ProtoError as e:
    check("0 a 426 answer is said as proto_refused with the peer's reason", e.code == "proto_refused"
          and "upgrade the node" in str(e), str(e))
old_tok = "amj1." + aj.b64e(aj.canon({k: v for k, v in pl.items() if k != "pv"})) + "." + aj.b64e(b"\0" * 32)
try:
    aj.join(aj.State(os.path.join(TMP, "g")), old_tok, "site-g", tries=1, retry_s=0)
    check("0 a token of a protocol-1 anchor is refused by the joining node", False)
except aj.JoinError as e:
    check("0 a token of a protocol-1 anchor is refused by the joining node before it sends anything (token_proto_old)",
          e.code == "token_proto_old" and "anchor-a" in str(e) and "nothing was sent" in str(e), str(e))

# reports and versions
s4 = aj.State(st.dir).load()
rec = aj.accept_report(s4, "10.99.0.9", json.dumps({"state": "ok", "anchors": {}, "ts": int(time.time())}))[1]
check("0 a report of an old build: protocol 1, no version", rec["proto"] == 1 and rec["version"] == "", str(rec))
seen = []
aj.note_versions(s4, {"anchor-b": {"version": "0.9.0", "proto": 2}}, seen.append)
aj.note_versions(s4, {"anchor-b": {"version": "0.9.1", "proto": 2}}, seen.append)
check("0 versions of the anchors remembered, a change logged", len(seen) == 1 and "0.9.1" in seen[0]
      and s4.read_json("versions.json")["anchor-b"]["version"] == "0.9.1", str(seen))
ok, old, unk, above = aj.upgrade_check(aj.State(st.dir).load())
check("0 upgrade check with window 2: site-x (protocol 1 by its report) is out", not ok and old == ["site-x"], str(old))
s5 = aj.State(st.dir).load()
s5.write_json("reports.json", {})
ok, old, unk, above = aj.upgrade_check(s5)
check("0 ... members of unknown version block a window above 1 (anchor-b is known)", not ok and unk == ["site-x", "site-y"],
      f"{ok} {unk}")
av.PROTO_MIN = o_min
check("0 ... and not a window of 1 (every build speaks protocol 1 or newer)", aj.upgrade_check(s5)[0])
aj.note_versions(s5, {"anchor-b": {"version": "9.0.0", "proto": 9, "proto_min": 5}}, seen.append)
check("0 a member whose window no longer takes this build blocks the check (above)",
      aj.upgrade_check(s5)[3] == ["anchor-b"] and not aj.upgrade_check(s5)[0], str(aj.upgrade_check(s5)))
aj.note_versions(s5, {"anchor-b": {"version": "0.9.1", "proto": 2, "proto_min": 1}}, seen.append)
rep_ = json.dumps({"state": "ok", "anchors": {}, "ts": int(time.time()), "version": "0.9.0", "proto": 2})
aj.accept_report(s5, "10.99.0.9", rep_)
av.PROTO_MIN = 2
check("0 control characters of a peer's refusal are not passed to the log or terminal",
      "\x1b" not in av.text("a\x1b[31mb\nc") and av.text("a\x1b[31mb") == "a[31mb")
check("0 protocol parsing is strict ('+2', ' 2', '2_0', non-ASCII digits - malformed)",
      [av.parse_proto(x) for x in ("+2", " 2", "2_0", "\u0662", "2", 3)] == [0, 0, 0, 0, 2, 3])
try:
    aj.peer_check("http://10.99.0.2:7946/v1/members", 502, {}, {})
    check("0 an answer without the header that is not anchormesh's (a proxy) is left to the caller", True)
except aj.ProtoError as e:
    check("0 an answer without the header that is not anchormesh's (a proxy) is left to the caller", False, str(e))
c6 = s5.read_json("cluster.json")
s5.write_json("cluster.json", dict(c6, v=av.STATE + 1, product="9.9.9"))
try:
    s5.save()
    check("0 a save over a state a newer build wrote meanwhile is refused", False)
except aj.JoinError as e:
    check("0 a save over a state a newer build wrote meanwhile is refused (state_newer)", e.code == "state_newer", str(e))
s5.write_json("cluster.json", c6)
AM = [sys.executable, os.path.join(ROOT, "bin", "anchormesh"), "--state", st.dir]
r = subprocess.run(AM + ["version", "--check", "--json"], capture_output=True, text=True)
av.PROTO_MIN = o_min
v = json.loads(r.stdout or "{}")
check("0 `version --check` of this build (window 1): exit 0, every member listed",
      r.returncode == 0 and v.get("check", {}).get("ok") and set(v.get("members", {})) >= {"anchor-a", "anchor-b",
                                                                                           "site-x"}, r.stdout + r.stderr)
r = subprocess.run(AM + ["version"], capture_output=True, text=True)
check("0 `version` text names the build, the protocol window and the members",
      r.returncode == 0 and f"anchormesh {av.VERSION}" in r.stdout and "site-x" in r.stdout, r.stdout + r.stderr)
aj.apply_wg = real_apply

# ---------------------------------------------------------------------------------------------- containers


def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


D = docker_cmd()
IMG_L = "anchormesh-babel:trixie"   # the same images as the demo and the other stands
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld "
        "&& rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-babel:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full babeld\n")
TAG = f"amup{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NEWB = "python3 /opt/am-new/bin/anchormesh"
FUTB = "python3 /opt/am-future/bin/anchormesh"
NODES = {"a": IMG_L, "b": IMG_L, "c": IMG_L, "l": IMG_L, "w": IMG_W, "g": IMG_L}
LAN = {"l": "192.168.81.1", "w": "192.168.82.1"}
SERVE = f"{AMRO} serve --sync-s 3 >>/var/log/anchormesh.log 2>&1"
AGENT = f"{AM} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1"
# AM_SITES_NEW=1: the sites join on the NEW build while the anchors stay on the old
# one - the live 0.13.0-window combination, where the sites were upgraded first
# and the anchors' drain (run by the installed old build) works against new sites.
SITES_NEW = bool(os.environ.get("AM_SITES_NEW"))
OLD_DIR = os.environ.get("AM_OLD_DIR")               # the old build as a directory (a tree with a private overlay)
SITE_DIR = os.environ.get("AM_SITE_DIR")             # the sites' own build (a directory), AM_SITE_DIR
NEW_SITE_DIR = os.environ.get("AM_NEW_SITE_DIR")     # the new build of the sites (default: this tree)
SITE_PIN = os.environ.get("AM_SITE_PIN")             # a host command: the pin file of a pinned site build (stdout)
SITE_PIN_PATH = os.environ.get("AM_SITE_PIN_PATH")   # where the sites read it
ENDPOINT = os.environ.get("AM_ENDPOINT")             # the endpoint an anchor publishes ("{name}" = its member name)
PORT = os.environ.get("AM_PORT")                     # the anchors' WireGuard listen port
COSTS = dict(x.split("=") for x in os.environ.get("AM_COSTS", "").split(",") if x)   # the Babel cost of the anchors
ORDER = list(os.environ.get("AM_ORDER", "abc"))      # the order the anchors are upgraded in
LIVE_KINDS = os.environ.get("AM_KINDS") == "live"    # every anchor: a snapshot, a drain, `serve` restarted
ROLLBACK = bool(os.environ.get("AM_ROLLBACK"))       # the first anchor: back from the new build with its snapshot
SITE_ROLLBACK = bool(os.environ.get("AM_SITE_ROLLBACK"))   # the first site: back to the build of AM_SITE_DIR
ANCHOR_SET = bool(os.environ.get("AM_ANCHOR_SET"))         # the trusted anchor set once every anchor is on the new build
if SITE_PIN and not (SITE_DIR and SITE_PIN_PATH):
    sys.exit("AM_SITE_PIN needs AM_SITE_DIR and AM_SITE_PIN_PATH")
if SITE_ROLLBACK and not SITE_DIR:
    sys.exit("AM_SITE_ROLLBACK needs AM_SITE_DIR")
if NEW_SITE_DIR and (os.path.abspath(NEW_SITE_DIR) == os.path.abspath(ROOT)):
    NEW_SITE_DIR = None   # the sites' new build is this tree
NSITE = "python3 /opt/am-nsite/bin/anchormesh"   # the new build of the sites (AM_NEW_SITE_DIR; this tree without it)
NEW_SITE = NEW_SITE_DIR or ROOT                  # where step 3 installs the sites from and what they run then
NEW_SITE_INSTALL = "sh /opt/am-nsite/agent/install.sh" if NEW_SITE_DIR else "sh /opt/am-new/agent/install.sh"
if sorted(ORDER) != list("abc"):
    sys.exit("AM_ORDER is an order of a, b and c")


def builds():
    """old: AM_OLD_DIR (a directory), else `git archive` of AM_OLD_REF or of the build before versions;
    future: this tree with the window moved past it."""
    old, fut = os.path.join(TMP, "old"), os.path.join(TMP, "future")
    added = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%H", "--diff-filter=A", "--",
                            "lib/anchor_version.py"], capture_output=True, text=True).stdout.strip()
    ref = os.environ.get("AM_OLD_REF") or (added + "^" if added else "HEAD")
    if OLD_DIR:
        ref = f"{OLD_DIR} (AM_OLD_DIR)"
        shutil.copytree(OLD_DIR, old, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
    else:
        tar = subprocess.run(["git", "-C", ROOT, "archive", ref], capture_output=True)
        os.makedirs(old)
        tarfile.open(fileobj=io.BytesIO(tar.stdout)).extractall(old)
    shutil.copytree(ROOT, fut, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    p = os.path.join(fut, "lib", "anchor_version.py")
    s = open(p).read()
    s = re.sub(r'(?m)^VERSION = .*$', 'VERSION = "0.99.0-test"', s)
    s = re.sub(r'(?m)^PROTO = .*$', f"PROTO = {av.PROTO + 2}", s)
    s = re.sub(r'(?m)^PROTO_MIN = .*$', f"PROTO_MIN = {av.PROTO + 1}", s)
    s = re.sub(r'(?m)^STATE = .*$', "STATE = 2", s)
    s = re.sub(r'(?m)^MIGRATIONS = .*$', 'MIGRATIONS = {1: lambda c: dict(c, future_field=True)}', s)
    open(p, "w").write(s)
    for d in (old, fut):
        os.chmod(d, 0o755)
    return ref, old, fut


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=60):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


def pkill(c, pat):
    """Stop the processes of a container whose command line holds pat (the Debian images carry no procps/pkill)."""
    code = ("import os, signal\nfor d in os.listdir('/proc'):\n    if not d.isdigit() or int(d) == os.getpid():\n"
            "        continue\n    try:\n        cl = open('/proc/' + d + '/cmdline', 'rb').read().replace(b'\\0', b' ')\n"
            "    except OSError:\n        continue\n    if %r in cl:\n        os.kill(int(d), signal.SIGTERM)\n"
            % pat.encode())
    dk("exec", "-i", f"{TAG}-{c}", "python3", "-", inp=code)


def ip_of(c):
    return dk("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{TAG}-{c}").stdout.strip()


def until(fn, s=40):
    end = time.time() + s
    while time.time() < end:
        if fn():
            return True
        time.sleep(1)
    return False


def ping(c, dst, src=None, w=2):
    return ex(c, f"ping -c 1 -W {w} {'-I ' + src if src else ''} {dst} >/dev/null 2>&1").returncode == 0


def counted(out):
    """(sent, lost, longest gap s) of a finished ping's output; the lost packets are said at +s of the action."""
    m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    seqs = sorted({int(x.split("icmp_seq=")[1].split()[0]) for x in out.splitlines() if "icmp_seq=" in x and "time=" in x})
    gaps = [b - a - 1 for a, b in zip(seqs, seqs[1:])] + [0]
    sent, got = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    lost_at = [round((q - 1) * 0.1 - 2, 1) for q in range(1, sent + 1) if seqs and q not in seqs]
    if lost_at:
        print(f"     lost at +{lost_at} s of the action", flush=True)
    return sent, sent - got, round(max(gaps) * 0.1, 1)


REV = {}   # the reverse measurement of the last lossy() (LAN w -> LAN l): sent, lost, gap
PROBE = r'''
# ICMP echo probe without `ping` (busybox ping of OpenWrt takes no fractional interval): one request every 0.1 s
# from SRC to DST, the replies collected; prints the two forms `ping` prints, so the test parses both alike.
import os, socket, struct, sys, time

dst, src, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
s.bind((src, 0))
ident = os.getpid() & 0xffff


def request(seq):
    b = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + b"anchormesh-probe"
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xffff) + (t >> 16)
    return b[:2] + struct.pack("!H", ~t & 0xffff) + b[4:]


t0 = time.time()
got = []
for i in range(n):
    s.sendto(request(i), (dst, 0))
    while True:
        left = t0 + (i + 1) * 0.1 - time.time()
        if left <= 0:
            break
        s.settimeout(left)
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        if len(d) >= 28 and d[20] == 0 and d[21] == 0:
            _, _, _, rid, seq = struct.unpack("!BBHHH", d[20:28])
            if rid == ident:
                got.append((seq, (time.time() - t0) * 1000))
print(f"{n} packets transmitted, {len(got)} received")
for seq, t in got:
    print(f"64 bytes from {dst}: icmp_seq={seq} ttl=64 time={t:.1f} ms")
'''   # written to the OpenWrt site at the start: its busybox ping takes no fractional interval


def lossy(action, total):
    """Ping LAN l -> LAN w every 0.1 s while action() runs (synchronously); (sent, lost, longest gap s, action, took).
    With AM_SITE_DIR LAN w -> LAN l is measured as well (REV)."""
    n = int(total / 0.1)
    ex("l", "rm -f /tmp/up.out")
    dk("exec", "-d", f"{TAG}-l", "sh", "-c", f"ping -D -i 0.1 -W 1 -c {n} -I {LAN['l']} {LAN['w']} > /tmp/up.out 2>&1")
    if SITE_DIR:   # LAN w -> LAN l: the raw ICMP probe of the OpenWrt site (busybox ping: no fractional interval)
        ex("w", "rm -f /tmp/up_r.out")
        dk("exec", "-d", f"{TAG}-w", "sh", "-c",
           f"python3 -I /tmp/rp.py {LAN['l']} {LAN['w']} {n} > /tmp/up_r.out 2>&1")
    time.sleep(2)
    t0 = time.time()
    res = action()
    took = time.time() - t0
    until(lambda: "packets transmitted" in ex("l", "cat /tmp/up.out").stdout, total + 30)
    sent, lost, gap = counted(ex("l", "cat /tmp/up.out").stdout)
    if SITE_DIR:
        until(lambda: "packets transmitted" in ex("w", "cat /tmp/up_r.out").stdout, 30)
        REV.update(zip(("sent", "lost", "gap"), counted(ex("w", "cat /tmp/up_r.out").stdout)))
        print(f"     reverse: LAN w -> LAN l ping {REV['sent']} sent / {REV['lost']} lost, longest gap {REV['gap']} s",
              flush=True)
    return sent, lost, gap, res, round(took, 1)


def kept(name):
    """With AM_SITE_DIR: the reverse measurement of the last lossy() - the exchange kept LAN w -> LAN l too."""
    if SITE_DIR:
        check(name, REV.get("sent", 0) > 100 and REV.get("gap", 9) <= 1.0,
              f"sent {REV.get('sent')}, lost {REV.get('lost')}, gap {REV.get('gap')} s")


def tree_lib(tree):
    """sha256 of lib/*.py of a tree on the host."""
    return {f"lib/{f}": hashlib.sha256(open(os.path.join(tree, "lib", f), "rb").read()).hexdigest()
            for f in os.listdir(os.path.join(tree, "lib")) if f.endswith(".py")}


def runs_lib(c, tree, product="/opt/anchormesh"):
    """The product directory of container c holds exactly lib/*.py of the tree (by sha256) - two builds of one version
    are told apart by their files, not by `version`."""
    out = ex(c, f"cd {product} && sha256sum lib/*.py").stdout
    got = {m.group(2): m.group(1) for m in re.finditer(r"(?m)^([0-9a-f]{64})\s+(lib/\S+)$", out)}
    return got == tree_lib(tree), {k: (got.get(k, "absent")[:12], v[:12]) for k, v in tree_lib(tree).items()
                                   if got.get(k) != v}


def endpoint_of(c, ip):
    """The endpoint an anchor publishes: AM_ENDPOINT ("{name}" = its member name), else its address and port."""
    return ENDPOINT.format(name=f"anchor-{c}") if ENDPOINT else f"{ip}:{PORT or 51820}"


def anchor_args(c):
    """`--listen-port` and `--cost` of an anchor when the rehearsal names them (nothing by default)."""
    a = []
    if PORT:
        a += ["--listen-port", PORT]
    if COSTS.get(c, "0") != "0":
        a += ["--cost", COSTS[c]]
    return a


def vers(c, build=AMRO):
    r = ex(c, f"{build} version --json")
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"_err": r.stdout + r.stderr}


def babel_via(c, ifc_prefix="am0l"):
    """Kernel routes Babel installed on node c through its site links."""
    return [x for x in ex(c, "ip -4 route show proto babel").stdout.splitlines() if f"dev {ifc_prefix}" in x]


def switch(c, to):
    ex(c, f"ln -sfn /opt/am-{to} /opt/anchormesh")


def restart_serve(c):
    pkill(c, "anchormesh serve")
    time.sleep(1)
    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", SERVE)


def upgrade_anchor(c, drain=True, kill_babeld=False, res=None):
    """The documented order for one anchor: check (new build), drain, stop, install, start, wait for the sync, undrain."""
    res = res if res is not None else {}
    r = ex(c, f"{NEWB} version --check")
    res["check"] = r.returncode == 0
    if drain:
        # CONTRACT §7.7: drain with the installed build when it has one (the live
        # 0.12.0 -> 0.13.0 order); the new build only when the installed one has
        # none. The new build's drain asks peers for /v1/drain-witness, which
        # builds before 8a9d04b do not serve - against those it refuses by design.
        drain_bin = AMRO if ex(c, f"{AMRO} drain --help >/dev/null 2>&1", timeout=30).returncode == 0 else NEWB
        r = ex(c, f"{drain_bin} drain --json", timeout=300)
        res["drain"] = json.loads(r.stdout[r.stdout.index("{"):]) if "{" in r.stdout else {"_err": r.stderr}
        if isinstance(res["drain"], dict) and "_err" in res["drain"]:
            for p in (x for x in ("a", "b", "c") if x != c):
                w = ex(p, "cat /etc/anchormesh/reports.json 2>/dev/null", timeout=15)
                print(f"     diag reports.json on anchor-{p}: {w.stdout[:1600]}", flush=True)
            for s in ("l", "w"):
                print(f"     diag site-{s} routes: " + ex(s, "ip route show", timeout=15).stdout, flush=True)
                print(f"     diag site-{s} agent log tail: "
                      + ex(s, "tail -25 /var/log/anchormesh-agent.log 2>/dev/null", timeout=15).stdout, flush=True)
    pkill(c, "anchormesh serve")
    switch(c, "new")
    if kill_babeld:
        pkill(c, "babeld")
    time.sleep(1)
    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", SERVE)
    others = [x for x in ("a", "b", "c") if x != c]
    res["synced"] = until(lambda: all(n in vers(c).get("members", {}) and vers(c)["members"][n].get("proto")
                                      for n in (f"anchor-{o}" for o in others)), 40)
    if drain:
        r = ex(c, f"{AMRO} drain off")
        res["undrain"] = r.returncode == 0
    res["babel_back"] = until(lambda: len(babel_via(c)) >= 2, 40)
    time.sleep(5)   # Babel settles before the next step
    return res


if D is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
else:
    try:
        ref, OLD, FUT = builds()
        print(f"     old build: {ref}", flush=True)
        try:
            ov = re.search(r'^VERSION = "([^"]+)"', open(os.path.join(OLD, "lib", "anchor_version.py")).read(), re.M)
            same_build = ov is not None and ov.group(1) == av.VERSION
        except OSError:
            same_build = False
        if same_build:
            print(f"     note: the old build is {av.VERSION} as well - `version` and `status` do not tell the two "
                  "builds apart, a node's build is told by its files", flush=True)
        extra = ["-v", f"{SITE_DIR}:/opt/am-site:ro"] if SITE_DIR else []
        extra += ["-v", f"{NEW_SITE_DIR}:/opt/am-nsite:ro"] if NEW_SITE_DIR else []
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True, timeout=900)
            check(f"1 image {img}", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", "--internal", NET)
        for c, img in NODES.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.ip_forward=1",
                   "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{OLD}:/opt/am-old:ro", "-v", f"{ROOT}:/opt/am-new:ro", "-v", f"{FUT}:/opt/am-future:ro",
                   *extra, img, "sleep", "1000000")
            check(f"1 container {c} started", r.returncode == 0, r.stderr)
            switch(c, "old")
        if SITE_DIR:
            dk("exec", "-i", f"{TAG}-w", "sh", "-c", "cat > /tmp/rp.py", inp=PROBE)
        r = ex("a", f"{AMRO} version --json")
        old_proto = json.loads(r.stdout).get("proto", 0) if r.returncode == 0 else 1
        check("1 the old build's version support matches the baseline",
              (r.returncode == 0) == bool(os.environ.get("AM_OLD_REF") or OLD_DIR), r.stdout)
        ipa = ip_of("a")
        if ENDPOINT:   # the names of the published endpoints resolve to the anchor containers everywhere
            ips = {c: ip_of(c) for c in "abc"}
            lines = "".join(f"{ips[c]} {endpoint_of(c, ips[c]).rsplit(':', 1)[0]}\n" for c in "abc")
            for c in NODES:
                dk("exec", "-i", f"{TAG}-{c}", "sh", "-c", "cat >> /etc/hosts", inp=lines)
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {endpoint_of('a', ipa)} --cidr 10.99.0.0/24"
              + (" " + " ".join(anchor_args("a")) if anchor_args("a") else ""))
        check("1 init anchor-a (old build)", r.returncode == 0, r.stdout + r.stderr)
        ex("a", f"{AMRO} policy allow '*' '*'")
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", SERVE)
        time.sleep(1)
        for an in ("b", "c"):
            t = ex("a", f"{AMRO} token anchor --name anchor-{an} --ttl 10m").stdout.strip()
            r = ex(an, f"{AMRO} join '{t}' --name anchor-{an} --endpoint {endpoint_of(an, ip_of(an))}"
                  + (" " + " ".join(anchor_args(an)) if anchor_args(an) else ""), timeout=90)
            check(f"1 anchor-{an} joins (old build)", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{an}", "sh", "-c", SERVE)
        for c in ("l", "w"):
            if SITES_NEW:
                switch(c, "new")
            r = ex(c, "sh /opt/am-site/agent/install.sh" if SITE_DIR else "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh of the {'new (AM_SITES_NEW)' if SITES_NEW else 'site (AM_SITE_DIR)' if SITE_DIR else 'old'}"
                  f" build on site-{c}", r.returncode == 0, r.stdout + r.stderr)
            if SITE_PIN:
                # a pinned site build reads its pin before the join; the host command makes it from the anchors'
                # records. The product sits in /usr/lib/anchormesh, /opt/anchormesh is the pin's own directory here.
                cl = ex("a", "cat /etc/anchormesh/cluster.json").stdout
                pins = subprocess.run(SITE_PIN, shell=True, input=cl, capture_output=True, text=True)
                w = dk("exec", "-i", f"{TAG}-{c}", "sh", "-c",
                       f"rm -f /opt/anchormesh && mkdir -p {os.path.dirname(SITE_PIN_PATH)}"
                       f" && cat > {SITE_PIN_PATH} && chmod 644 {SITE_PIN_PATH}", inp=pins.stdout)
                check(f"1 the pin file of site-{c} written to {SITE_PIN_PATH} by AM_SITE_PIN", pins.returncode == 0
                      and w.returncode == 0 and pins.stdout.strip().startswith("{"), pins.stderr + w.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
            pre = f"{LAN[c].rsplit('.', 1)[0]}.0/24"
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl 10m --prefix {pre}").stdout.strip()
            r = ex(c, f"{AM} join '{tok}' --name site-{c}", timeout=60)
            check(f"1 site-{c} joins ({'site build' if SITE_DIR and not SITES_NEW else 'old'} build)",
                  r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", AGENT)
        for c, o in (("l", "w"), ("w", "l")):
            check(f"1 LAN {c} -> LAN {o}", until(lambda: ping(c, LAN[o], LAN[c]), 60))
        check("1 site-l: links to all three anchors handshake",
              until(lambda: len([x for x in ex("l", "wg show all latest-handshakes").stdout.splitlines()
                                 if x.split("\t")[-1].strip() not in ("", "0")]) == 3, 60))
        time.sleep(8)   # Babel settles over all three anchors

        # --- 2: the anchors one at a time
        KINDS = ({"a": {"drain": True, "kill_babeld": True}, "b": {"drain": True}, "c": {"drain": False}}
                 if not LIVE_KINDS else {x: {"drain": True} for x in "abc"})
        WHAT = {("drain", "kill_babeld"): "drain + data plane restarted (babeld killed)", ("drain",): "drain + serve restarted",
                (): "no drain, serve restarted only"}

        def what_of(kw):
            return WHAT[tuple(k for k in ("drain", "kill_babeld") if kw.get(k))]

        def upgraded(c, kw, again=""):
            """One anchor by the documented order and its checks (`again` marks the pass after a rollback)."""
            res = {}
            sent, lost, gap, _, took = lossy(lambda: upgrade_anchor(c, res=res, **kw), 120)
            print(f"     anchor-{c} upgrade{again} ({what_of(kw)}): {took} s, ping {sent} sent / {lost} lost, "
                  f"longest gap {gap} s; {res}", flush=True)
            check(f"2 anchor-{c}{again}: `version --check` of the new build before the install - exit 0", res.get("check"))
            if kw["drain"]:
                d = res.get("drain", {})
                check(f"2 anchor-{c}{again}: drain moved every site route off it (2 links, 0 routes left)",
                      d.get("drained") and len(d.get("ifcs", [])) == 2 and d.get("left") == 0, str(d))
                check(f"2 anchor-{c}{again}: drain lifted, no drained link left", res.get("undrain") and
                      "elements" not in ex(c, "nft list set inet anchormesh_drain drained").stdout)
            check(f"2 anchor-{c}{again}: the new build syncs with the others (their versions known)", res.get("synced"),
                  str(vers(c))[:600])
            check(f"2 anchor-{c}{again}: Babel routes of both sites back through it", res.get("babel_back"), str(babel_via(c)))
            check(f"2 anchor-{c} upgrade{again}: connectivity kept LAN l -> LAN w (ping every 0.1 s, longest gap <= 1 s)",
                  sent > 100 and gap <= 1.0, f"sent {sent}, lost {lost}, gap {gap} s")
            kept(f"2 anchor-{c} upgrade{again}: connectivity kept LAN w -> LAN l as well (longest gap <= 1 s)")
            if OLD_DIR:
                ok, diff = runs_lib(c, ROOT)
                check(f"2 anchor-{c}{again}: its product directory holds the new tree (sha256 of lib/*.py)", ok, str(diff))

        def rolled_back(c):
            """The documented rollback: the previous build over the state snapshot of the node, `serve` started
            again. Returns True once the old build syncs with the others."""
            pkill(c, "anchormesh serve")
            switch(c, "old")
            ex(c, "rm -rf /etc/anchormesh && cp -a /root/anchormesh.pre /etc/anchormesh")
            time.sleep(1)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", SERVE)
            others = [x for x in "abc" if x != c]
            return until(lambda: all(n in vers(c).get("members", {}) and vers(c)["members"][n].get("proto")
                                     for n in (f"anchor-{o}" for o in others)), 40)

        for i, c in enumerate(ORDER):
            kw = KINDS[c]
            if LIVE_KINDS:   # step 2 of the documented order before every anchor: the state as it is (a plain copy;
                ex(c, "rm -rf /root/anchormesh.pre && cp -a /etc/anchormesh /root/anchormesh.pre")   # the old tree stays /opt/am-old)
            upgraded(c, kw)
            if i == 0:
                if same_build:
                    print("     note: a mixed cluster is not shown by `status` - the builds differ by their files only", flush=True)
                else:
                    r = ex(c, f"{AMRO} status")
                    check("2 a mixed cluster is shown as such in status", "an upgrade in progress" in r.stdout, r.stdout)
                if ROLLBACK:
                    # the first anchor of the order: back from the new build with its snapshot, verified, then up again
                    sent, lost, gap, back, took = lossy(lambda: rolled_back(c), 120)
                    print(f"     anchor-{c} rollback (the old build over its state snapshot, serve restarted): {took} s, "
                          f"ping {sent} sent / {lost} lost, longest gap {gap} s", flush=True)
                    check(f"R anchor-{c} rolled back: the old build over the state snapshot syncs with the others again", back,
                          str(vers(c))[:600])
                    ok, diff = runs_lib(c, OLD)
                    check("R ... its product directory holds the old tree again (sha256 of lib/*.py)", ok, str(diff))
                    ex(c, f"{AMRO} drain off")
                    check(f"R anchor-{c} rolled back: Babel routes of both sites back through it",
                          until(lambda: len(babel_via(c)) >= 2, 40), str(babel_via(c)))
                    check(f"R rollback of anchor-{c}: connectivity kept LAN l -> LAN w (longest gap <= 1 s)",
                          sent > 100 and gap <= 1.0, f"sent {sent}, lost {lost}, gap {gap} s")
                    kept(f"R rollback of anchor-{c}: connectivity kept LAN w -> LAN l as well (longest gap <= 1 s)")
                    time.sleep(5)
                    upgraded(c, kw, " (again)")
        # the reference for step (3) of the order: the data plane of an anchor restarted WITHOUT a drain (measured, the
        # gap is printed; the check is only that the network comes back by itself)
        def bare_restart():
            pkill("b", "babeld")
            return until(lambda: len(babel_via("b")) >= 2, 40)
        sent, lost, gap, back, took = lossy(bare_restart, 50)
        print(f"     reference: anchor-b babeld restarted without a drain: ping {sent} sent / {lost} lost, "
              f"longest gap {gap} s", flush=True)
        check("2 reference (no drain, babeld restarted on anchor-b): the network comes back by itself",
              back and ping("l", LAN["w"], LAN["l"]), f"lost {lost}, gap {gap}")
        time.sleep(5)
        v = vers("a")
        if SITES_NEW:
            check("2 anchor-a sees all three anchors and both sites on the new build",
                  all(v["members"][f"anchor-{x}"].get("version") == av.VERSION for x in "abc")
                  and until(lambda: all(vers("a")["members"].get(f"site-{x}", {}).get("version") == av.VERSION
                                        for x in "lw"), 20), json.dumps(v.get("members"))[:600])
        else:
            check("2 anchor-a sees all three anchors on the new build, the sites on the baseline protocol",
                  all(v["members"][f"anchor-{x}"].get("version") == av.VERSION for x in "abc")
                  and until(lambda: all(vers("a")["members"].get(f"site-{x}", {}).get("proto") == old_proto
                                        for x in "lw"), 20), json.dumps(v.get("members"))[:600])

        def ashow(c, build):
            """`anchor-set show --json` of a node, or the error text of the command."""
            r = ex(c, f"{build} anchor-set show --json")
            try:
                return json.loads(r.stdout)
            except ValueError:
                return {"_err": r.stdout + r.stderr, "_rc": r.returncode}

        def health_ok(c):
            try:
                return json.loads(ex(c, "cat /etc/anchormesh/health.json").stdout or "null").get("state") == "ok"
            except (ValueError, AttributeError):
                return False

        def working_set(c, build):
            """(the effective anchors, legacy trust, the document's revision) of a site."""
            d = ashow(c, build)
            return sorted(d.get("effective") or []), d.get("legacy"), (d.get("document") or {}).get("rev")

        doc_names = [f"anchor-{x}" for x in "abc"]

        def doc_ok(c):
            d = ashow(c, AMRO).get("document") or {}
            return (d.get("rev") == 3 and d.get("signature") == "ok" and [e.get("name") for e in d.get("anchors", [])] == doc_names
                    and all(e.get("status") == "live" for e in d.get("anchors", [])))

        if ANCHOR_SET:
            # --- 5: the trusted anchor set, once every anchor carries the new build (CONTRACT §7.7 "Trusted anchor
            # set"): the first document is approved for each anchor on one of them and reaches the others by sync
            for x in "abc":
                d = ashow(x, AMRO)
                check(f"5 before the document: anchor-{x} trusts the member list (legacy) and carries none",
                      d.get("legacy") is True and d.get("document") is None, str(d)[:600])
            for x in "abc":
                r = ex("a", f"{AMRO} anchor-set approve anchor-{x}")
                check(f"5 `anchor-set approve anchor-{x}` on anchor-a - exit 0", r.returncode == 0, r.stdout + r.stderr)
            check("5 the document (rev 3, three live entries, the signature verified) reached every anchor by sync",
                  until(lambda: all(doc_ok(x) for x in "abc"), 90), json.dumps(ashow("b", AMRO))[:800])
            cl_b = json.loads(ex("b", "cat /etc/anchormesh/cluster.json").stdout)   # the carrier address of anchor-a
            a_ip = next(m["address"].split("/")[0] for m in cl_b["members"] if m["name"] == "anchor-a")
            ask = ("import json, urllib.request\n"
                   f"r = urllib.request.Request('http://{a_ip}:7946/v1/members', headers={{'Anchormesh-Proto': '{av.PROTO}'}})\n"
                   "d = json.load(urllib.request.urlopen(r, timeout=5)).get('anchorset') or {}\n"
                   "print(d.get('rev'), [e['name'] for e in d.get('anchors', [])])\n")
            r = dk("exec", "-i", f"{TAG}-b", "python3", "-", inp=ask)
            check("5 ... and travels with the member list: /v1/members of anchor-a answers the document to anchor-b",
                  r.returncode == 0 and r.stdout.strip() == f"3 {doc_names}", r.stdout + r.stderr)
            if SITE_DIR and not SITES_NEW:
                check("5 the sites of the old build go on with their own pin: no document in their state, the exchange both ways",
                      all("anchorset" not in ex(s, "cat /etc/anchormesh/cluster.json").stdout for s in "lw")
                      and ping("l", LAN["w"], LAN["l"]) and ping("w", LAN["l"], LAN["w"]),
                      ex("l", "cat /etc/anchormesh/cluster.json").stdout[:300] + ex("l", "tail -5 /var/log/anchormesh-agent.log").stdout)

        # --- 3: the sites
        for i, c in enumerate(("l", "w")):
            def up_site(c=c):
                r = ex(c, NEW_SITE_INSTALL)
                pkill(c, "anchormesh agent")
                time.sleep(1)
                dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", AGENT)
                time.sleep(12)
                return r
            sent, lost, gap, r, took = lossy(up_site, 40)
            print(f"     site-{c} upgrade: {took} s, ping {sent} sent / {lost} lost, longest gap {gap} s", flush=True)
            check(f"2 site-{c}: install.sh of the new build", r.returncode == 0, r.stdout + r.stderr)
            check(f"3 site-{c} upgrade: connectivity kept (longest gap <= 1 s)", sent > 100 and gap <= 1.0,
                  f"sent {sent}, lost {lost}, gap {gap} s")
            check(f"3 site-{c} runs the new build", ex(c, f"{AM} version").stdout.startswith(f"anchormesh {av.VERSION}"))
            if SITE_DIR:
                kept(f"3 site-{c} upgrade: connectivity kept LAN w -> LAN l as well (longest gap <= 1 s)")
                ok, diff = runs_lib(c, NEW_SITE, "/usr/lib/anchormesh")
                check(f"3 site-{c}: the installed product holds the new tree (sha256 of lib/*.py)", ok, str(diff))
            if ANCHOR_SET:
                # a site of the new build takes the document in a sync round - without a restart of its agent
                check(f"5 site-{c} of the new build follows the document: its working set is the three anchors",
                      until(lambda: working_set(c, AM) == (doc_names, False, 3), 60), json.dumps(ashow(c, AM))[:800])
            if SITE_ROLLBACK and i == 0:
                # the first site: back to its own build (the previous package over the same state), verified, then up again
                def back_site(c=c):
                    r = ex(c, "sh /opt/am-site/agent/install.sh")
                    pkill(c, "anchormesh agent")
                    time.sleep(1)
                    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", AGENT)
                    time.sleep(12)
                    return r
                sent, lost, gap, r, took = lossy(back_site, 40)
                print(f"     site-{c} rollback (the build of AM_SITE_DIR over the same state, the agent restarted): {took} s, "
                      f"ping {sent} sent / {lost} lost, longest gap {gap} s", flush=True)
                check(f"R site-{c} rolled back: install.sh of the build of AM_SITE_DIR", r.returncode == 0, r.stdout + r.stderr)
                check(f"R rollback of site-{c}: connectivity kept (longest gap <= 1 s)", sent > 100 and gap <= 1.0,
                      f"sent {sent}, lost {lost}, gap {gap} s")
                kept(f"R rollback of site-{c}: connectivity kept LAN w -> LAN l as well (longest gap <= 1 s)")
                ok, diff = runs_lib(c, SITE_DIR, "/usr/lib/anchormesh")
                check(f"R site-{c} runs the build of AM_SITE_DIR again (sha256 of lib/*.py)", ok, str(diff))
                check(f"R site-{c} rolled back: its agent is in the cluster again (health ok)",
                      until(lambda: health_ok(c), 30),
                      ex(c, "cat /etc/anchormesh/health.json; tail -8 /var/log/anchormesh-agent.log").stdout[-1500:])
                sent, lost, gap, r, took = lossy(up_site, 40)
                check(f"R site-{c} upgraded again: install.sh of the new build, connectivity kept (longest gap <= 1 s)",
                      r.returncode == 0 and sent > 100 and gap <= 1.0, f"sent {sent}, lost {lost}, gap {gap} s; "
                      f"{r.stdout + r.stderr}")
                kept(f"R site-{c} upgraded again: connectivity kept LAN w -> LAN l as well (longest gap <= 1 s)")
                if SITE_DIR:
                    ok, diff = runs_lib(c, NEW_SITE, "/usr/lib/anchormesh")
                    check(f"R site-{c} runs the new tree again (sha256 of lib/*.py)", ok, str(diff))
                if ANCHOR_SET:
                    check(f"R site-{c} upgraded again: back in the document's working set",
                          until(lambda: working_set(c, AM) == (doc_names, False, 3), 60), json.dumps(ashow(c, AM))[:800])
        check("3 the anchors learn the sites' new version from their reports",
              until(lambda: all(vers(an)["members"].get(f"site-{x}", {}).get("version") == av.VERSION
                                for an in "abc" for x in "lw"), 30), json.dumps(vers("a").get("members"))[:600])
        r = ex("a", f"{AMRO} status")
        check("3 one version in the cluster: status no longer says an upgrade is in progress",
              "an upgrade in progress" not in r.stdout and av.VERSION in r.stdout, r.stdout)

        # --- 4: a build out of the window
        r = ex("c", f"{FUTB} version --check")
        check("4 `version --check` of the future build on anchor-c: exit 1, names the members it cannot talk to",
              r.returncode == 1 and "no longer talks" in r.stdout and "anchor-a" in r.stdout and "site-w" in r.stdout,
              r.stdout + r.stderr)
        t = ex("a", f"{AMRO} token site --name node-g --ttl 10m").stdout.strip()
        r = ex("g", f"{FUTB} join '{t}' --name node-g", timeout=60)
        check("4 a future node joining by a token of anchor-a stops before sending (token_proto_old)",
              r.returncode != 0 and "token_proto_old" in r.stderr and "nothing was sent" in r.stderr,
              r.stdout + r.stderr)
        check("4 ... anchor-a admitted nobody", "node-g" not in json.dumps(vers("a").get("members", {})))
        ex("c", "cp -a /etc/anchormesh /root/anchormesh.bak")   # the documented backup before an install
        pkill("c", "anchormesh serve")
        switch("c", "future")
        ex("c", ": >/var/log/anchormesh.log")
        dk("exec", "-d", f"{TAG}-c", "sh", "-c", SERVE)
        lg = lambda c_: ex(c_, "cat /var/log/anchormesh.log /var/log/anchormesh-agent.log 2>/dev/null").stdout
        check("4 future anchor-c drops the answers of the others: peer_old in its log, naming the version",
              until(lambda: f"speaks anchormesh protocol {av.PROTO}" in lg("c") and f"version {av.VERSION}" in lg("c"), 30),
              lg("c")[-1500:])
        check("4 future anchor-c refuses the requests of the others with 426: logged on c",
              until(lambda: f"older than {av.PROTO + 1}" in lg("c"), 30), lg("c")[-1500:])
        check("4 anchor-a is told why: the reason of c in its log (proto_refused)",
              until(lambda: "refused this build" in lg("a") and "upgrade the node to anchormesh 0.99.0-test" in lg("a"), 30),
              lg("a")[-1500:])
        check("4 the sites' agents are told why as well",
              until(lambda: "refused this build" in lg("l"), 30), lg("l")[-1500:])
        check("4 the data plane does not depend on the control plane: LAN l <-> LAN w with an incompatible anchor",
              ping("l", LAN["w"], LAN["l"]) and ping("w", LAN["l"], LAN["w"]))
        tc = ex("c", f"{AMRO} token site --name node-g --ttl 10m").stdout.strip()
        switch("g", "old")
        r = ex("g", f"{AMRO} join '{tc}' --name node-g", timeout=60)
        check("4 an old-build node joining at the future anchor-c: a clear refusal (426, the versions, upgrade)",
              r.returncode != 0 and f"protocol {old_proto}" in r.stderr and "upgrade the node to anchormesh 0.99.0-test" in r.stderr,
              r.stdout + r.stderr)
        r = ex("g", f"{NEWB} join '{tc}' --name node-g", timeout=60)
        check("4 a new-build node joining at the future anchor-c: proto_refused naming both versions",
              r.returncode != 0 and "proto_refused" in r.stderr and f"protocol {av.PROTO}" in r.stderr
              and av.VERSION in r.stderr, r.stdout + r.stderr)
        check("4 ... the future anchor-c admitted nobody", "node-g" not in ex("c", "cat /etc/anchormesh/cluster.json").stdout)
        check("4 the future build wrote the state in its format 2 at the start of serve (said in its log)",
              json.loads(ex("c", "cat /etc/anchormesh/cluster.json").stdout or "{}").get("v") == 2
              and "migrated from format 1 to 2" in lg("c"), lg("c")[:800])
        # roll back
        pkill("c", "anchormesh serve")
        switch("c", "new")
        r = ex("c", f"{AMRO} status")
        check("4 rollback: the new build refuses the state the future build wrote (state_newer, names both)",
              r.returncode != 0 and "state_newer" in r.stderr and "0.99.0-test" in r.stderr and av.VERSION in r.stderr,
              r.stdout + r.stderr)
        ex("c", "rm -rf /etc/anchormesh && cp -a /root/anchormesh.bak /etc/anchormesh")
        dk("exec", "-d", f"{TAG}-c", "sh", "-c", SERVE)
        check("4 the backup restored: anchor-c on the new build syncs again (versions of a and b known)",
              until(lambda: vers("c").get("members", {}).get("anchor-a", {}).get("version") == av.VERSION
                    and vers("a").get("members", {}).get("anchor-c", {}).get("version") == av.VERSION, 40),
              str(vers("c"))[:500])
        for x, o in (("l", "w"), ("w", "l")):
            check(f"4 LAN {x} -> LAN {o} at the end", until(lambda: ping(x, LAN[o], LAN[x]), 30))
        r = ex("g", f"{NEWB} join '{t}' --name node-g", timeout=60)
        check("4 a new-build node joins by the token of anchor-a (the window holds both ways)", r.returncode == 0,
              r.stdout[-600:] + r.stderr[-600:])
        if ANCHOR_SET:
            # the node that has just joined is a site of the new build without a pin: under the document it uses
            # exactly the anchors the document pins
            dk("exec", "-d", f"{TAG}-g", "sh", "-c", f"{NSITE} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")
            hs = lambda: [x for x in ex("g", "wg show all latest-handshakes").stdout.splitlines()
                          if x.split("\t")[-1].strip() not in ("", "0")]
            check("5 a site of the new build without a pin joins under the document: links to all three anchors handshake",
                  until(lambda: len(hs()) == 3, 60), ex("g", "wg show all latest-handshakes; tail -12 /var/log/anchormesh-agent.log").stdout[-1500:])
            check("5 ... its working set is the document (the three anchors, rev 3), said by `anchor-set show`",
                  until(lambda: working_set("g", NSITE) == (doc_names, False, 3), 20), json.dumps(ashow("g", NSITE))[:800])
            check("5 ... the anchors learn its version from its reports",
                  until(lambda: all(vers(x)["members"].get("node-g", {}).get("version") == av.VERSION for x in "abc"), 30),
                  json.dumps(vers("a").get("members"))[:600])
        logs = "".join(lg(x) for x in NODES)
        i = logs.find("Traceback")
        check("4 the services kept running (no traceback)", i < 0, logs[max(0, i - 300):i + 1500])
    finally:
        if os.environ.get("KEEP") != "1":
            for c in NODES:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
sys.exit(1 if fails else 0)
