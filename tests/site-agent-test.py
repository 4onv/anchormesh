#!/usr/bin/env python3
"""Site agent (CONTRACT §7.7, `anchormesh agent`): Linux and OpenWrt.

    python3 tests/site-agent-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/site-agent-test.py   # offline part only

Offline (no root; WireGuard calls are stubbed):
  1. health: every anchor reached - ok, some - degraded, none - down; a stale handshake is not "reached"
  2. reports on the anchor: the sender is the member owning the carrier source address, never the name in the body;
     a non-member is refused; malformed reports are refused and store nothing; reports of non-members are dropped
  3. platform: OpenWrt (openwrt_release) and Linux (os-release) are told apart
  4. install.sh into a test root: OpenWrt -> procd init script, Linux -> systemd unit; product files only
Containers (anchors: debian:trixie; sites: debian:trixie and openwrt/rootfs 25.12 with python3, wireguard-tools,
ip-full from apk; the product mounted read-only and installed by agent/install.sh):
  5. anchor-a init + serve; site-l (Linux) and site-w (OpenWrt) install the agent and join by site tokens with a LAN
     prefix; the agent runs; both reach anchor-a over the carrier; anchor-a reaches both site LANs by the prefix route
  6. anchor-b joins later: the agents learn it by sync, both sites reach anchor-b and anchor-b their LANs
  7. health: every anchor holds a fresh report of both sites (state ok, platform openwrt/linux); the site status shows
     health ok reported to both anchors; `agent --once` exits 0
  8. self-repair: a removed peer (OpenWrt) and a deleted carrier interface (Linux) come back by the agent
  9. refusals: a report under another site's name is stored under the real sender; reports are not served on the
     public address; OpenWrt init script enabled (rc.d link); the repository working tree is unchanged
Exit 0 - all PASS.
"""
import base64
import json
import os
import secrets as rnd
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402
import anchor_join as aj  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


def git_state():
    return subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=all"],
                          capture_output=True, text=True).stdout


GIT_BEFORE = git_state()
ac.setup_locale({})

# ------------------------------------------------------------------------------------------------ offline
TMP = tempfile.mkdtemp(prefix="am-agent-")
real_apply = aj.apply_wg
aj.apply_wg = lambda st: []


def fake_key():
    return base64.b64encode(rnd.token_bytes(32)).decode()


real_genkey = aj.wg_genkey
aj.wg_genkey = lambda: (fake_key(), fake_key())
A = aj.State(os.path.join(TMP, "a"))
aj.init(A, "anchor-a", "203.0.113.10:51820", "203.0.113.10:7946", "10.99.0.0/24", "am0", 51820, routing="static")
A.members.append({"name": "anchor-b", "role": "anchor", "public_key": fake_key(), "address": "10.99.0.2/32",
                  "endpoint": "203.0.113.11:51820", "join": "203.0.113.11:7946", "added": 1, "via": "anchor-a"})
A.members.append({"name": "site-1", "role": "site", "public_key": fake_key(), "address": "10.99.0.3/32",
                  "prefixes": ["192.168.81.0/24"], "added": 1, "via": "anchor-a"})
A.members.append({"name": "site-2", "role": "site", "public_key": fake_key(), "address": "10.99.0.4/32",
                  "prefixes": ["192.168.82.0/24"], "added": 1, "via": "anchor-a"})
A.save()
S = aj.State(os.path.join(TMP, "s"))
S.cluster = dict(A.cluster, self="site-1")
S.cluster["members"] = [m for m in A.members if m["role"] == "anchor" or m["name"] == "site-1"]
with open("/proc/sys/kernel/random/boot_id") as f:
    window = dict(boot=f.read().strip(), site=S.name, cluster=S.cluster["id"], start=100, until=250)
with patch.object(aj.time, "monotonic", return_value=100) as clock:
    S.write_json("sync-window.json", window)
    check("bounded sync never slows a faster service", [aj.agent_delay(S, i) for i in (1, 10, 30)] == [1, 2, 2])
    clock.return_value = 250
    check("sync expiry restores the configured interval", aj.agent_delay(S, 30) == 30)
    clock.return_value = 100
    for field, value in (("boot", "old"), ("site", "other"), ("cluster", "other"), ("start", 101),
                         ("until", 251), ("start", True), ("until", "150")):
        S.write_json("sync-window.json", dict(window, **{field: value}))
        check("ignore invalid sync window " + field, aj.agent_delay(S, 30) == 30)
    S.write("sync-window.json", "{")
    check("truncated request cannot stop the agent", aj.agent_delay(S, 30) == 30)
    os.unlink(S.p("sync-window.json"))
now = 1_800_000_000
ka, kb = A.members[0]["public_key"], A.members[1]["public_key"]
h = aj.health(S, now, {ka: now - 10, kb: now - 20})
check("1 both anchors fresh - ok", h["state"] == "ok" and all(a["ok"] for a in h["anchors"].values()), str(h))
h = aj.health(S, now, {ka: now - 10, kb: now - 600})
check("1 one anchor stale - degraded", h["state"] == "degraded" and not h["anchors"]["anchor-b"]["ok"], str(h))
h = aj.health(S, now, {})
check("1 no handshake - down", h["state"] == "down" and h["anchors"]["anchor-a"]["handshake_s"] is None, str(h))
check("1 the health names the site, its address and prefixes",
      h["name"] == "site-1" and h["address"] == "10.99.0.3/32" and h["prefixes"] == ["192.168.81.0/24"])

good = json.dumps(aj.health(S, now, {ka: now - 5, kb: now - 5}))
name, rec = aj.accept_report(A, "10.99.0.3", good, now)
check("2 report from site-1's carrier address stored under site-1", name == "site-1" and rec["state"] == "ok"
      and A.read_json("reports.json")["site-1"]["received"] == now)
spoof = json.dumps(dict(json.loads(good), name="site-2", state="down"))
name, _ = aj.accept_report(A, "10.99.0.3", spoof, now)
check("2 a report naming site-2 from site-1's address is stored under site-1 (sender = source address)",
      name == "site-1" and "site-2" not in A.read_json("reports.json"))
for src, code in (("10.99.0.200", "not_member"), ("203.0.113.66", "not_member"), ("10.99.0.1", "not_member")):
    try:
        aj.accept_report(A, src, good, now)
        got = "accepted"
    except aj.JoinError as e:
        got = e.code
    check(f"2 report from {src} (not another member) - {code}", got == code, got)
bad_reports = ["junk", "[]", json.dumps({"state": "fine", "anchors": {}}),
               json.dumps({"state": "ok", "anchors": {"Bad Name": {}}}),
               json.dumps({"state": "ok", "anchors": {"anchor-a": {"handshake_s": True}}}),
               json.dumps({"state": "ok", "anchors": {"anchor-a": {"handshake_s": "5"}}}),
               json.dumps({"state": "ok", "anchors": {}, "platform": "x$(reboot)"}),
               json.dumps({"state": "ok", "anchors": {f"a{i:03d}": {} for i in range(300)}})]
before = A.read_json("reports.json")
for raw in bad_reports:
    try:
        aj.accept_report(A, "10.99.0.4", raw, now)
        got = "accepted"
    except aj.JoinError as e:
        got = e.code
    check(f"2 malformed report {raw[:36]!r} - report_bad", got == "report_bad", got)
check("2 malformed reports store nothing", A.read_json("reports.json") == before)
A.members[:] = [m for m in A.members if m["name"] != "site-1"]
A.members.append({"name": "site-3", "role": "site", "public_key": fake_key(), "address": "10.99.0.3/32",
                  "prefixes": [], "added": 1, "via": "anchor-a"})
aj.accept_report(A, "10.99.0.3", good, now)
check("2 reports of members that left are dropped", set(A.read_json("reports.json")) == {"site-3"},
      str(A.read_json("reports.json")))

# site to site: routes from the anchors, the via anchor carries them (and the carrier range), the rest only /32
local_nets_real = aj.local_nets
aj.local_nets = lambda st: [aj.ipaddress.IPv4Network("192.168.81.0/24")]
S.cluster["routes"] = ["192.168.82.0/24", "192.168.81.0/24", "10.99.0.0/25", "8.8.8.0/24", "192.168.81.128/25", "junk"]
check("2b site routes: other sites only (no own LAN, no carrier range, no public, no garbage)",
      aj.site_routes(S) == ["192.168.82.0/24"], str(aj.site_routes(S)))
pv = {p["name"]: p["allowed_ips"] for p in aj.peer_view(S, "anchor-b")}
check("2b the via anchor carries the carrier range and other sites, the other anchor only its /32",
      pv == {"anchor-a": ["10.99.0.1/32"], "anchor-b": ["10.99.0.2/32", "10.99.0.0/24", "192.168.82.0/24"]}, str(pv))
check("2b no via.json - no transit routes", all(len(v) == 1 for v in
                                               (p["allowed_ips"] for p in aj.peer_view(S))))
S.write_json("via.json", {"via": "anchor-a"})
check("2b via.json names the via anchor", aj.via_anchor(S) == "anchor-a"
      and len([p for p in aj.peer_view(S) if len(p["allowed_ips"]) > 1]) == 1)
S.write_json("via.json", {"via": "ghost"})
check("2b via.json naming a non-anchor is ignored", aj.via_anchor(S) is None)
real_probe = aj.probe
aj.probe = lambda ip: ip == "10.99.0.2"
check("2b pick_via: the first anchor that answers (anchor-a down - anchor-b)",
      aj.pick_via(S, {}, now) == ("anchor-b", {"anchor-a": False, "anchor-b": True}))
aj.probe = lambda ip: True
check("2b pick_via: both answer - the first in member order", aj.pick_via(S, {}, now)[0] == "anchor-a")
S.write_json("via.json", {"via": "anchor-b"})
aj.probe = lambda ip: False
check("2b pick_via: none answers - keep the current", aj.pick_via(S, {}, now)[0] == "anchor-b")
h = aj.health(S, now, {ka: now - 5, kb: now - 5}, reach={"anchor-a": False, "anchor-b": True})
check("2b health: an anchor not answering the probe is not reached despite a fresh handshake",
      h["state"] == "degraded" and not h["anchors"]["anchor-a"]["ok"], str(h))
EN = json.load(open(os.path.join(ROOT, "locale", "en", "join.json"), encoding="utf-8"))
real_T = aj.T
aj.T = lambda key, /, **kw: EN[key].format(**kw) if kw else EN[key]   # the texts of the catalog, whatever the test's locale
try:
    why = (aj.not_reached(h["anchors"]["anchor-a"]),
           aj.not_reached(aj.health(S, now, {ka: now - 600, kb: now - 5})["anchors"]["anchor-a"]),
           aj.not_reached({"handshake_s": None}))
    line = aj.T("join.agent.health", state=h["state"], ok=1, anchors=2,
                lost=aj.T("join.agent.lost", names="anchor-a - " + why[0]), reported="anchor-b")
finally:
    aj.T = real_T
check("2b the agent log names the anchor that is not reached and why (a lost probe, an old handshake, none)",
      why == ("no answer to the ping", "last handshake 600 s ago", "no handshake")
      and line == "agent: degraded - anchors reached 1/2 (not reached: anchor-a - no answer to the ping), reported to anchor-b",
      str((why, line)))
aj.probe, aj.local_nets = real_probe, local_nets_real
rv = json.loads(good)
rv["via"] = "anchor-b"
check("2b report keeps via", aj.accept_report(A, "10.99.0.4", json.dumps(rv), now)[1].get("via") == "anchor-b")
for badvia in ("Bad Name", 5):
    try:
        aj.accept_report(A, "10.99.0.4", json.dumps(dict(rv, via=badvia)), now)
        got = "accepted"
    except aj.JoinError as e:
        got = e.code
    check(f"2b report with via {badvia!r} - report_bad", got == "report_bad", got)

for rel, text, want in (("etc/openwrt_release", "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.5'\n", "openwrt 25.12.5"),
                        ("etc/os-release", 'PRETTY_NAME="Debian"\nID=debian\n', "linux debian")):
    r = os.path.join(TMP, "root-" + want.split()[0])
    os.makedirs(os.path.join(r, "etc"))
    open(os.path.join(r, rel), "w").write(text)
    check(f"3 platform {want}", aj.platform_id(r) == want, aj.platform_id(r))
check("3 platform of an empty root - linux", aj.platform_id(os.path.join(TMP, "none")) == "linux")

for kind in ("openwrt", "linux"):
    r = os.path.join(TMP, "inst-" + kind)
    os.makedirs(os.path.join(r, "etc", "init.d" if kind == "openwrt" else "systemd/system"))
    if kind == "openwrt":
        open(os.path.join(r, "etc", "openwrt_release"), "w").write("DISTRIB_RELEASE='25.12.5'\n")
    p = subprocess.run(["sh", os.path.join(ROOT, "agent", "install.sh"), "--root", r], capture_output=True, text=True)
    svc = "etc/init.d/anchormesh-agent" if kind == "openwrt" else "etc/systemd/system/anchormesh-agent.service"
    files = sorted(os.listdir(os.path.join(r, "usr/lib/anchormesh")))
    check(f"4 install.sh {kind}: service file, product (bin lib locale), link /usr/bin/anchormesh",
          p.returncode == 0 and os.path.isfile(os.path.join(r, svc)) and files == ["CONTRACT.md", "agent", "bin", "lib", "locale", "node"]
          and sorted(os.listdir(os.path.join(r, "usr/lib/anchormesh/node"))) == ["anchor-flow"]
          and sorted(os.listdir(os.path.join(r, "usr/lib/anchormesh/agent"))) == ["anchormesh-agent-run", "openwrt-deps"]
          and os.readlink(os.path.join(r, "usr/bin/anchormesh")) == "/usr/lib/anchormesh/bin/anchormesh"
          and not os.path.exists(os.path.join(r, "usr/lib/anchormesh/tests")), p.stdout + p.stderr + str(files))
    if kind == "openwrt":
        check("4 OpenWrt init script is executable procd", os.access(os.path.join(r, svc), os.X_OK)
              and "USE_PROCD=1" in open(os.path.join(r, svc)).read())
aj.apply_wg, aj.wg_genkey = real_apply, real_genkey
shutil.rmtree(TMP)


# ------------------------------------------------------------------------------------------------ containers
def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


D = docker_cmd()
IMG_L = "anchormesh-site-test:trixie"   # with nftables: the site filter of agent v2
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables && rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-agent-test:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full\n")
TAG = f"amat{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NODES = {"a": IMG_L, "b": IMG_L, "l": IMG_L, "w": IMG_W}


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=60):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


def ip_of(c):
    return dk("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{TAG}-{c}").stdout.strip()


def ping(c, addr, tries=15):
    for _ in range(tries):
        if ex(c, f"ping -c 1 -W 2 {addr} >/dev/null 2>&1").returncode == 0:
            return True
        time.sleep(1)
    return False


def until(fn, s=40):
    end = time.time() + s
    while time.time() < end:
        if fn():
            return True
        time.sleep(1)
    return False


def status(c, am=AM):
    p = ex(c, f"{am} status --json")
    try:
        return json.loads(p.stdout) if p.returncode == 0 else {}
    except ValueError:
        return {}


def members(c, am=AM):
    return {m["name"]: m for m in status(c, am).get("members", [])}


def addr(c, name, am=AM):
    return members(c, am).get(name, {}).get("address", "").split("/")[0]


if D is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
else:
    try:
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True,
                               timeout=900)
            check(f"5 image {img}", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", NET)
        for c, img in NODES.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{ROOT}:/opt/anchormesh:ro", img, "sleep", "1000000")
            check(f"5 container {c} ({img}) started", r.returncode == 0, r.stderr)
        ipa, ipb = ip_of("a"), ip_of("b")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24 --routing static")
        check("5 init on anchor-a", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", f"{AMRO} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        r = ex("w", "cat /etc/openwrt_release | grep RELEASE; python3 -V; ip -V")
        check("5 site-w is OpenWrt with python3 and ip-full", "DISTRIB_RELEASE" in r.stdout and "iproute2" in r.stdout,
              r.stdout + r.stderr)
        for c in ("l", "w"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"5 install.sh on site-{c}", r.returncode == 0 and "anchormesh installed" in r.stdout, r.stdout + r.stderr)
            r = ex(c, "test ! -e /etc/anchormesh && ! ip link show am0 >/dev/null 2>&1 && echo CLEAN")
            check(f"5 site-{c} is clean before join", "CLEAN" in r.stdout)
        time.sleep(1)
        lan = {"l": "192.168.81.1", "w": "192.168.82.1"}
        for c in ("l", "w"):
            ex(c, f"ip address add {lan[c]}/32 dev lo")   # the site LAN (a router address inside the prefix)
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl 10m --prefix {lan[c].rsplit('.', 1)[0]}.0/24").stdout.strip()
            r = ex(c, f"{AM} join '{tok}' --name site-{c} --prefix {lan[c].rsplit('.', 1)[0]}.0/24", timeout=60)
            check(f"5 site-{c} joins by a site token", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", f"{AM} agent --interval 3 >/var/log/anchormesh-agent.log 2>&1")
        for c in ("l", "w"):
            check(f"5 site-{c} -> anchor-a over the carrier", ping(c, "10.99.0.1"))
            check(f"5 anchor-a -> LAN of site-{c} ({lan[c]}) by the prefix route", ping("a", lan[c]))

        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 10m").stdout.strip()
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {ipb}:51820", timeout=90)
        check("6 anchor-b joins after the sites", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", f"{AMRO} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        ab = addr("b", "anchor-b", AMRO)
        for c in ("l", "w"):
            check(f"6 the agent of site-{c} learns anchor-b by sync", until(lambda: "anchor-b" in members(c)),
                  str(members(c)))
            check(f"6 site-{c} -> anchor-b ({ab}) over the carrier", ping(c, ab))
            check(f"6 anchor-b -> LAN of site-{c}", ping("b", lan[c]))

        def fresh(anchor, site, plat):
            rep = members(anchor, AMRO).get(site, {}).get("report", {})
            return rep.get("state") == "ok" and rep.get("platform", "").startswith(plat) and rep.get("age_s", 99) < 15
        for an in ("a", "b"):
            for c, plat in (("l", "linux"), ("w", "openwrt")):
                check(f"7 anchor-{an} holds a fresh ok report of site-{c} ({plat})",
                      until(lambda: fresh(an, f"site-{c}", plat), 30), str(members(an, AMRO).get(f"site-{c}")))
        for c in ("l", "w"):
            hh = status(c).get("health", {})
            check(f"7 site-{c} status: health ok, reported to both anchors",
                  until(lambda: (status(c).get("health", {}).get("state") == "ok"
                                 and sorted(status(c)["health"].get("reported_to", [])) == ["anchor-a", "anchor-b"]), 20),
                  str(hh))
            r = ex(c, f"{AM} agent --once")
            check(f"7 site-{c}: agent --once exits 0", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} status")
        check("7 anchor-a text status shows site reports", "report: ok, openwrt" in r.stdout, r.stdout)

        ka = members("w").get("anchor-a", {}).get("public_key", "none")
        ex("w", f"wg set am0 peer {ka} remove")
        check("8 OpenWrt: a removed anchor peer comes back by the agent",
              until(lambda: ka in ex("w", "wg show am0 peers").stdout, 20) and ping("w", "10.99.0.1"))
        ex("l", "ip link del am0")
        check("8 Linux: a deleted carrier interface comes back by the agent",
              until(lambda: ex("l", "ip link show am0").returncode == 0, 20) and ping("l", "10.99.0.1")
              and ping("a", lan["l"]))

        post = ("python3 -c \"import urllib.request,sys,json\nreq=urllib.request.Request(sys.argv[1],data=sys.argv[2]"
                ".encode(),headers={'Content-Type':'application/json'})\ntry: print(urllib.request.urlopen(req,timeout=5)"
                ".status)\nexcept Exception as e: print(getattr(e,'code',e))\" ")
        body = json.dumps({"name": "site-w", "state": "down", "anchors": {}, "platform": "spoof"})
        r = ex("l", "kill $(pgrep -f 'anchormesh agent') 2>/dev/null; " + post + f"http://10.99.0.1:7946/v1/report '{body}'")
        rep = members("a", AMRO)
        check("9 a report naming site-w from site-l is stored under site-l",
              r.stdout.strip() == "200" and rep["site-l"]["report"]["platform"] == "spoof"
              and rep["site-w"]["report"]["platform"].startswith("openwrt"), r.stdout + str(rep.get("site-w")))
        r = ex("l", post + f"http://{ipa}:7946/v1/report '{body}'")
        check("9 reports are not accepted on the public address (404)", r.stdout.strip() == "404", r.stdout + r.stderr)
        r = ex("w", "ls /etc/rc.d/ | grep anchormesh-agent")
        check("9 OpenWrt: init script enabled (rc.d S95)", "S95anchormesh-agent" in r.stdout, r.stdout + r.stderr)
        r = ex("w", "sh -n /etc/init.d/anchormesh-agent && echo OK")
        check("9 OpenWrt: init script syntax", "OK" in r.stdout, r.stderr)
        r = ex("w", "python3 -c \"import os;[print(oct(os.stat(p).st_mode&0o777)[2:]) for p in "
                   "('/etc/anchormesh','/etc/anchormesh/wg.key')]\"; test ! -e /etc/anchormesh/cluster.key && echo NOKEY")
        check("9 OpenWrt site: state 700, wg.key 600, no cluster key", r.stdout.split() == ["700", "600", "NOKEY"],
              r.stdout)
    finally:
        for c in NODES:
            dk("rm", "-f", f"{TAG}-{c}")
        dk("network", "rm", NET)

check("9 repository working tree unchanged by the test", git_state() == GIT_BEFORE)
print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)
