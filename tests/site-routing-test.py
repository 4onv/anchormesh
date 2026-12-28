#!/usr/bin/env python3
"""Routing between sites by Babel (CONTRACT §7.7, "Routing"): equal anchors, a link per site <-> anchor pair, the
safeguard against a silent anchor.

    python3 tests/site-routing-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/site-routing-test.py   # offline part only

Offline: babeld.conf of a site (in/install only the other sites' carrier /32s and prefixes, out only its own, cost of
an anchor as a metric) and of an anchor (the core standby text: per link only that site's prefixes, no default), link
interfaces and ports on both sides, the WSS port of a link, the site filter (link wildcard, Babel port), the core row
of `up` with links validates and renders hello, without the field the core text is unchanged, the safeguard logic
(fence after 3 failures, never the last anchor, renewed while failing, lifted after 6 successes).
Containers: anchors a, b (debian:trixie, babeld, `serve`), site-l (Debian, nft) and site-w (OpenWrt 25.12, fw4), LAN
of each site on a dummy interface.
  1 links, not the thin path: a link interface per anchor on a site (no carrier interface, no static route to other
    sites), per site on an anchor; Babel neighbours; the other site's /32 and LAN through Babel; LAN <-> LAN both ways
  2 an anchor dies (its underlay down, a black hole): routes move to the other anchor by themselves, the loss window
    is measured (< 8 s); it comes back — the routes return
  3 a silent anchor (Babel alive, transit dropped): the safeguard fences it — at least one site's; once one site has
    fenced, the silent anchor loses that site's routes and Babel moves the other site too, so whether the second
    site also reaches fail_n failures is a race, not a requirement — both sites route through the other anchor,
    traffic goes both ways, no site fences the healthy anchor
  4 stale routes: a static route nobody wants on a link is removed by the next agent round
  5 a site does not take over other prefixes: a rogue babeld on site-l announcing site-w's LAN (and a longer /25 of
    it), the carrier range and a default — the anchors install none of them, site-w's routes are unchanged
Exit 0 - all PASS.
"""
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402
import anchor_join as aj  # noqa: E402
import anchor_routing as ar  # noqa: E402
import anchor_site as asite  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


ac.setup_locale({})
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQ"]


class FakeState:
    def __init__(self, me, members, routing="babel", routes=()):
        self.cluster = {"cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820, "self": me,
                        "members": members, "routing": routing, "routes": list(routes)}
        self.dir = "/nonexistent"

    name = property(lambda s: s.cluster["self"])
    members = property(lambda s: s.cluster["members"])
    role = property(lambda s: s.self_member()["role"])
    def self_member(self):
        return next(m for m in self.members if m["name"] == self.cluster["self"])

    def anchors(self):
        return [m for m in self.members if m["role"] == "anchor"]

    def carrier_ip(self, m=None):
        return (m or self.self_member())["address"].split("/")[0]

    def p(self, f):
        return os.path.join(self.dir, f)

    def read_json(self, f, d=None):
        return {"site.json": {"transport": "wss"}, "wss.json": {"anchor-b": 51831}}.get(f, d)


MEM = [{"name": "anchor-a", "role": "anchor", "public_key": K[0], "address": "10.99.0.1/32",
        "endpoint": "198.51.100.1:51820", "join": "198.51.100.1:7946"},
       {"name": "anchor-b", "role": "anchor", "public_key": K[1], "address": "10.99.0.2/32",
        "endpoint": "198.51.100.2:51900", "join": "198.51.100.2:7946", "cost": 64,
        "wss": "wss://b.example/abc"},
       {"name": "site-l", "role": "site", "public_key": K[2], "address": "10.99.0.3/32", "prefixes": ["192.168.81.0/24"]},
       {"name": "site-w", "role": "site", "public_key": K[3], "address": "10.99.0.4/32", "prefixes": ["192.168.82.0/24"]}]

# ---------------------------------------------------------------------------------------------- offline: site
sl = FakeState("site-l", copy.deepcopy(MEM))
equal = FakeState("site-l", copy.deepcopy(MEM))
equal.members[1].pop("cost")
def site_policy(st):
    return [line for line in ar.site_babeld_conf(st, ["192.168.82.0/24"]).splitlines()
            if not line.startswith("interface ")]

policy = site_policy(equal)
equal.members.pop(0)
check("0 equal-cost pool: removing bootstrap changes interfaces only, keeps prefix boundaries",
      policy == site_policy(equal) and "in ip 192.168.82.0/24 eq 24 allow" in policy
      and "in deny" in policy and "install deny" in policy)
conf = ar.site_babeld_conf(sl, ["192.168.82.0/24"])
lines = conf.splitlines()
check("0 site conf: hello 1 s, a tunnel interface per anchor",
      "default hello-interval 1" in lines and "interface am0l1 type tunnel" in lines
      and "interface am0l2 type tunnel" in lines, conf)
check("0 site conf: announces only its carrier /32 and its LAN",
      [x for x in lines if x.startswith("out ")] == ["out ip 10.99.0.3/32 eq 32 allow", "out ip 192.168.81.0/24 eq 24 allow",
                                                     "out deny"], conf)
check("0 site conf: in/install only other carrier /32s and handed-out prefixes, cost of anchor-b as metric",
      "in ip 10.99.0.0/24 ge 32 if am0l1 allow" in lines and "in ip 192.168.82.0/24 eq 24 if am0l2 metric 64" in lines
      and lines[-1] == "install deny" and "install ip 192.168.82.0/24 eq 24 allow pref-src 10.99.0.3" in lines
      and not any("0.0.0.0/0" in x or x.startswith("redistribute allow") for x in lines), conf)
lk = ar.links(sl, lambda a: aj.site_endpoint(sl, a), ["192.168.82.0/24"])
check("0 site links: one per anchor, peer AllowedIPs = anchor /32, range, routes, link-local, Babel group",
      [x["wg_if"] for x in lk] == ["am0l1", "am0l2"]
      and lk[0]["peers"][0]["allowed_ips"] == ["10.99.0.1/32", "10.99.0.0/24", "192.168.82.0/24", "fe80::/64",
                                               "ff02::1:6/128"] and lk[0]["address6"] == "fe80::3/64", str(lk))
sl.read_json = lambda f, d=None: d   # transport udp
check("0 site link endpoint (UDP): anchor port + n of the site",
      aj.site_endpoint(sl, MEM[0]) == "198.51.100.1:51823" and aj.site_endpoint(sl, MEM[1]) == "198.51.100.2:51903")
cfgw = asite.validate(sl, {"transport": "wss"})
argv = asite.wss_argv(sl, cfgw, MEM[1], 51831)
check("0 WSS client of a link targets the anchor's link port", "udp://127.0.0.1:51831:127.0.0.1:51903?timeout_sec=0" in argv,
      str(argv))
check("0 peer_view: a babel site has no peers on the carrier interface", aj.peer_view(sl) == [])
nt = asite.nft_text(sl, asite.validate(sl, {}))
check("0 Linux filter: anchor links by wildcard, Babel port open under closed",
      'iifname "am0l*" udp dport 6696 accept' in nt and 'oifname "am0l*" tcp flags syn' in nt
      and 'iifname "am0l*" counter drop' in nt, nt)
ub = asite.uci_batch(sl, asite.validate(sl, {}))
check("0 OpenWrt zone: device am0l+, Babel rule udp 6696 IPv6",
      "add_list firewall.anchormesh.device='am0l+'" in ub and "set firewall.anchormesh_babel.dest_port='6696'" in ub, str(ub))
st_static = FakeState("site-l", copy.deepcopy(MEM), routing="static")
check("0 static cluster: the filter keeps the carrier interface (unchanged)",
      'iifname "am0"' in asite.nft_text(st_static, asite.validate(st_static, {})))

# ---------------------------------------------------------------------------------------------- offline: anchor
sa = FakeState("anchor-a", copy.deepcopy(MEM))
la = ar.links(sa)
check("0 anchor links: one per site, port = own port + n of the site, peer = that site only",
      [(x["wg_if"], x["listen_port"]) for x in la] == [("am0l3", 51823), ("am0l4", 51824)]
      and la[0]["peers"][0]["allowed_ips"] == ["10.99.0.3/32", "fe80::/64", "ff02::1:6/128"], str(la))
check("0 peer_view: a babel anchor peers only anchors on the carrier", [p["name"] for p in aj.peer_view(sa)] == ["anchor-b"])
ac_ = ar.anchor_babeld_conf(sa)
al = ac_.splitlines()
check("0 anchor conf: core standby text — per link only that site's /32 and LAN, to a site only the other site's",
      "in if am0l3 ip 192.168.81.0/24 eq 24 allow" in al and "in if am0l4 ip 10.99.0.4/32 eq 32 allow" in al
      and "out if am0l3 ip 192.168.82.0/24 eq 24 allow" in al and "out if am0l3 ip 192.168.81.0/24 eq 24 allow" not in al
      and "in ip 0.0.0.0/0 eq 0 deny" in al and "default hello-interval 1" in al and al[-1] == "install deny", ac_)
check("0 anchor without sites: no Babel block", ar.anchor_babel(FakeState("anchor-a", copy.deepcopy(MEM[:2]))) is None)
with tempfile.TemporaryDirectory() as tmp:
    for original, render in ((sa, ar.anchor_babeld_conf),
                             (sl, lambda st: ar.site_babeld_conf(st, ["192.168.82.0/24"]))):
        node = copy.deepcopy(original)
        node.dir = tmp
        before = render(node)
        marker = node.p("hello-500ms")
        with open(marker, "x"):
            pass
        changed = render(node)
        os.unlink(marker)
        check(f"0 {node.role}: local half-second Hello preserves filters and rolls back",
              changed != before and changed == before.replace("default hello-interval 1\n",
                                                               "default hello-interval 0.5\n")
              and render(node) == render(original) == before and ar.HELLO_S == 1)
ex_ = json.load(open(os.path.join(ROOT, "examples", "node.example.json")))
base = ac.babeld_conf(dict(ex_, carrier=dict(ex_["carrier"], babel={"mode": "observe", "announce": ["10.100.0.1/32"]})))
check("0 core: without hello_s the babeld text has no hello line", "hello-interval" not in base)
row = copy.deepcopy(ex_)
row.pop("host_roles", None)   # plugins of the example are not the subject here
row["plugins"] = []
row["carrier"].update(address6="fe80::1/64", links=ar.links(sa), babel=ar.anchor_babel(sa))
errs = ac.validate(row)
check("0 core row of `up` with links and Babel standby validates", not errs, str(errs))
row["carrier"]["babel"]["hello_s"] = 0
check("0 core: hello_s 0 is refused", any("hello_s" in x for x in ac.validate(row)))

# ---------------------------------------------------------------------------------------------- offline: fence


class FakeFence(ar.Fence):
    def __init__(self, links, tg, results):
        super().__init__("10.99.0.3", "10.99.0.0/24", "am0l", log=lambda *a: None, probe=self._probe)
        self._links, self._tg, self.results, self.set, self.calls = links, tg, results, {}, []

    def _probe(self, dst, src, dev):
        self.calls.append(dev)
        return self.results(dst, dev)

    def setup(self):
        return True

    def links(self):
        return list(self._links)

    def fenced(self):
        return set(self.set)

    def targets(self):
        return dict(self._tg)

    def fence(self, ifc):
        self.set[ifc] = self.set.get(ifc, 0) + 1

    def unfence(self, ifc):
        self.set.pop(ifc, None)


ff = FakeFence(["am0l1", "am0l2"], {"10.99.0.4": "am0l1"}, lambda d, dev: dev == "am0l2")
for i in range(2):
    ff.step(now=100 + i)
check("0 fence: 2 failures through the active anchor — not yet", ff.set == {})
ff.step(now=103)
check("0 fence: the 3rd failure fences the active anchor link", list(ff.set) == ["am0l1"])
ff._tg = {"10.99.0.4": "am0l2"}
ff.step(now=104)
check("0 fence: renewed while the probe through it fails; grace — no probe on the new path",
      ff.set["am0l1"] == 2 and ff.calls[-1] == "am0l1")
ff.results = lambda d, dev: True
for i in range(6):
    ff.step(now=130 + i)
check("0 fence: lifted after 6 successful probes through it", ff.set == {})
f1 = FakeFence(["am0l1"], {"10.99.0.4": "am0l1"}, lambda d, dev: False)
for i in range(5):
    f1.step(now=100 + i)
check("0 fence: the last anchor is never fenced", f1.set == {})
f2 = FakeFence(["am0l1", "am0l2"], {}, lambda d, dev: False)
for i in range(5):
    f2.step(now=100 + i)
check("0 fence: nothing to probe (no other site) — no fence", f2.set == {} and f2.calls == [])
pair = {"10.99.0.4": "am0l1", "10.99.0.5": "am0l1"}
for label, result in [
        ("partial outage", lambda d, dev: d.endswith(".5") or dev == "am0l2"),
        ("unusable alternate", lambda d, dev: dev == "am0l2" and d.endswith(".4")),
        ("unknown alternate", lambda d, dev: None if dev == "am0l2" else False)]:
    guarded = FakeFence(["am0l1", "am0l2"], pair, result)
    guarded.path_probe = guarded._probe
    for i in range(3):
        guarded.step(now=100+i)
    check("0 fence: keep link on " + label, not guarded.set)
legacy = FakeFence(["am0l1", "am0l2"], pair, lambda d, dev: d.endswith(".5"))
for i in range(3):
    legacy.step(now=100+i)
check("0 fence: legacy link retained when one destination answers", not legacy.set)
guarded = FakeFence(["am0l1", "am0l2"], pair, lambda d, dev: dev == "am0l2")
guarded.path_probe = guarded._probe
for i in range(3):
    guarded.step(now=100+i)
check("0 fence: shared failure with verified alternate", set(guarded.set) == {"am0l1"})
guarded._tg = dict.fromkeys(pair, "am0l2")
guarded.results = lambda d, dev: dev != "am0l1" or d.endswith(".4")
for i in range(6):
    guarded.step(now=130+i)
check("0 fence: one reply cannot lift or indefinitely renew a group fence", guarded.set == {"am0l1": 1})

# ---------------------------------------------------------------------------------------------- containers


def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


D = docker_cmd()
IMG_L = "anchormesh-babel:trixie"   # the demo uses the same images
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld "
        "&& rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-babel:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full babeld\n")
TAG = f"amrt{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NODES = {"a": IMG_L, "b": IMG_L, "l": IMG_L, "w": IMG_W}
LAN = {"l": "192.168.81.1", "w": "192.168.82.1"}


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


def route_dev(c, dst):
    out = ex(c, f"ip -4 route get {dst}").stdout.split()
    return out[out.index("dev") + 1] if "dev" in out else None


def babel_routes(c):
    return ex(c, "ip -4 route show proto babel").stdout


def loss_seconds(seqs, n):
    # Include both edges: a stream that never comes back must not score
    # zero just because its last two replies were adjacent.
    points = [0, *sorted(set(seqs)), n + 1]
    return round(max(b - a - 1 for a, b in zip(points, points[1:])) * .2, 1)


check("0 count missing replies at the start and end of the probe stream",
      loss_seconds(range(1, 26), 150) == 25 and loss_seconds(range(41, 151), 150) == 8
      and loss_seconds([], 150) == 30)


def loss_window(c, dst, src, action, total=60):
    """Ping every 0.2 s for `total` s while action() runs; the longest run of lost answers, s."""
    n = int(total / 0.2)
    probe = dk("exec", "-d", f"{TAG}-{c}", "sh", "-c",
               f"ping -D -i 0.2 -W 1 -c {n} -I {src} {dst} > /tmp/lw.out 2>&1")
    if probe.returncode:
        raise RuntimeError(probe.stderr)
    time.sleep(5)
    if ex(c, "grep -q 'icmp_seq=.*time=' /tmp/lw.out").returncode:
        raise RuntimeError("no baseline reply before failure injection")
    action()
    time.sleep(total - 3)
    out = ex(c, "cat /tmp/lw.out").stdout
    seqs = sorted({int(x.split("icmp_seq=")[1].split()[0]) for x in out.splitlines() if "icmp_seq=" in x and "time=" in x})
    if f"{n} packets transmitted," not in out:
        raise RuntimeError("incomplete probe stream: " + out[-300:])
    return loss_seconds(seqs, n)


if D is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
else:
    try:
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True, timeout=900)
            check(f"1 image {img}", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", "--internal", NET)
        for c, img in NODES.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.ip_forward=1",
                   "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{ROOT}:/opt/anchormesh:ro", img, "sleep", "1000000")
            check(f"1 container {c} started", r.returncode == 0, r.stderr)
        ipa, ipb = ip_of("a"), ip_of("b")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24")
        check("1 init anchor-a (routing babel by default)", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} policy allow '*' '*'")   # policy between sites: closed by default, this test routes LAN <-> LAN
        check("1 policy between sites: every site to every site (anchor-a)", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", f"{AMRO} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        time.sleep(1)
        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 10m").stdout.strip()
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {ipb}:51820 --cost 64", timeout=90)
        check("1 anchor-b joins (cost 64)", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", f"{AMRO} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        for c in ("l", "w"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh on site-{c}", r.returncode == 0, r.stdout + r.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl 10m --prefix {LAN[c].rsplit('.', 1)[0]}.0/24").stdout.strip()
            r = ex(c, f"{AM} join '{tok}' --name site-{c} --prefix {LAN[c].rsplit('.', 1)[0]}.0/24", timeout=60)
            check(f"1 site-{c} joins", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", f"{AM} agent --interval 3 >/var/log/anchormesh-agent.log 2>&1")
        st_cluster = json.loads(ex("l", "cat /etc/anchormesh/cluster.json").stdout or "{}")
        check("1 the site learnt routing babel from the anchor", st_cluster.get("routing") == "babel", str(st_cluster)[:300])
        n = {"a": "1", "b": "2", "l": "3", "w": "4"}
        for c, o in (("l", "w"), ("w", "l")):
            check(f"1 site-{c}: new site uses nonzero one-second smoothing",
                  until(lambda: ex(c, "grep -qx 'smoothing-half-life 1' /etc/anchormesh/babeld.conf").returncode == 0, 15))
            check(f"1 site-{c}: links am0l1/am0l2 to both anchors, no carrier interface am0",
                  until(lambda: ex(c, "ip link show am0l1 && ip link show am0l2 && ! ip link show am0").returncode == 0, 30),
                  ex(c, "ip -o link").stdout)
            check(f"1 site-{c}: the other site's LAN and /32 via Babel",
                  until(lambda: f"{LAN[o].rsplit('.', 1)[0]}.0/24" in babel_routes(c)
                        and f"10.99.0.{n[o]} " in babel_routes(c), 60), babel_routes(c) + ex(c, "ip route").stdout)
            check(f"1 site-{c}: no static route to the other site's LAN (thin path gone)",
                  "proto babel" in ex(c, f"ip -4 route show {LAN[o].rsplit('.', 1)[0]}.0/24").stdout)
        for an in ("a", "b"):
            check(f"1 anchor-{an}: a link per site (am0l3, am0l4), site LANs via Babel",
                  until(lambda: "192.168.81.0/24" in babel_routes(an) and "192.168.82.0/24" in babel_routes(an), 40),
                  babel_routes(an) + ex(an, "ip -o link").stdout)
        for c, o in (("l", "w"), ("w", "l")):
            check(f"1 LAN {c} -> LAN {o}", until(lambda: ping(c, LAN[o], LAN[c]), 30))
            check(f"1 mesh {c} -> {o}", ping(c, f"10.99.0.{n[o]}"))
        preferred = until(lambda: route_dev("l", LAN["w"]) == "am0l1", 15)
        if not preferred:
            for c in ("l", "w"):
                print(c, ex(c, "ip route; nft list set inet anchormesh_fence fenced; "
                            "cat /etc/anchormesh/babeld.conf; tail -15 /var/log/anchormesh-agent.log").stdout)
            # Preserve the failure at 15 s. Observe convergence without
            # disconnecting the wrong anchor or extending the pass threshold.
            for delay in (0, 30):
                time.sleep(delay)
                for c in ("l", "w"):
                    result = ex(c, """python3 -IB - <<'PY'
import socket
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(2)
    s.connect("/etc/anchormesh/babeld.sock")
    stream = s.makefile("rb")
    for request in (b"", b"dump\\n"):
        s.sendall(request)
        for line in stream:
            if line.startswith((b"ok", b"bad", b"no")):
                break
            if line.startswith((b"add neighbour ", b"add route ")):
                print(line.decode().strip())
PY""")
                    print(c, "diagnostic +", delay, result.stdout, result.stderr, babel_routes(c))
        check("1 preference is data: anchor-a (cost 0) carries site-l -> site-w", preferred)

        # 2 an anchor dies (black hole: its underlay is down)
        def kill_a():
            ex("a", "ip link set eth0 down")
        if not preferred:
            raise RuntimeError("cannot measure failover without the expected initial path")
        lw = loss_window("l", LAN["w"], LAN["l"], kill_a, 30)
        check(f"2 anchor-a dead: LAN l -> LAN w moved to anchor-b, loss window {lw} s < 8 s", lw < 8, str(lw))
        check("2 the route goes through anchor-b now", route_dev("l", LAN["w"]) == "am0l2" and route_dev("w", LAN["l"]) == "am0l2",
              ex("l", "ip route").stdout)
        ex("a", f"ip link set eth0 up; ip route replace {ipa.rsplit('.', 1)[0]}.0/16 dev eth0 2>/dev/null; true")
        check("2 anchor-a back: routes return to it", until(lambda: route_dev("l", LAN["w"]) == "am0l1"
                                                            and route_dev("w", LAN["l"]) == "am0l1", 90),
              ex("l", "ip route").stdout)
        check("2 LAN l -> LAN w after the return", ping("l", LAN["w"], LAN["l"]))

        # 3 a silent anchor: Babel alive, transit dropped
        ex("a", "nft add table inet silent && nft add chain inet silent transit '{ type filter hook forward priority -50; policy drop; }'"); time.sleep(2)
        check("3 silent anchor-a: Babel still routes through it (Babel alone does not see it)",
              route_dev("l", LAN["w"]) == "am0l1" and not ping("l", LAN["w"], LAN["l"]))
        def fenced_on(c):
            return set(re.findall(r"am0l\d+", ex(c, "nft list set inet anchormesh_fence fenced 2>/dev/null").stdout))

        def fence_log(c):
            return ex(c, "grep -E 'safeguard|страховка' /var/log/anchormesh-agent.log | tail -5").stdout
        check("3 the safeguard fences the link to anchor-a (at least one site)",
              until(lambda: "am0l1" in fenced_on("l") | fenced_on("w"), 70),
              "site-l:\n" + fence_log("l") + "site-w:\n" + fence_log("w"))
        check("3 both sites route through anchor-b, traffic both ways",
              until(lambda: route_dev("l", LAN["w"]) == "am0l2" and route_dev("w", LAN["l"]) == "am0l2"
                    and ping("l", LAN["w"], LAN["l"]) and ping("w", LAN["l"], LAN["w"]), 40),
              ex("l", "ip route").stdout + ex("w", "ip route").stdout)
        check("3 the healthy anchor-b is not fenced anywhere",
              "am0l2" not in fenced_on("l") | fenced_on("w"), f"l={fenced_on('l')} w={fenced_on('w')}")
        print(f"  fenced: site-l={sorted(fenced_on('l'))} site-w={sorted(fenced_on('w'))}")
        ex("a", "nft delete table inet silent")

        # 4 stale routes
        ex("l", "ip route add 192.168.99.0/24 dev am0l2")
        check("4 a stale static route on a link is removed by the next agent round",
              until(lambda: "192.168.99.0" not in ex("l", "ip route").stdout, 15), ex("l", "ip route").stdout)

        # 5 hijack: a rogue babeld on site-l
        pkill("l", "anchormesh agent")
        ex("l", "kill $(cat /etc/anchormesh/babeld.pid); sleep 1;"
                "nft delete table inet anchormesh_fence;"   # the fences of step 3 (they would lift by their timeout)
                "ip route add 192.168.82.0/25 dev lan0; ip route add 10.99.0.0/24 dev lan0;"
                "ip route add default dev lan0 metric 50 2>/dev/null;"
                "printf 'skip-kernel-setup true\\ndefault hello-interval 1\\ninterface am0l1 type tunnel\\n"
                "interface am0l2 type tunnel\\nredistribute allow\\nredistribute local allow\\nout allow\\n"
                "in deny\\ninstall deny\\n' > /tmp/rogue.conf;"
                "babeld -D -I /tmp/rogue.pid -L /tmp/rogue.log -S /tmp/rogue.state -c /tmp/rogue.conf")
        ex("w", "nft delete table inet anchormesh_fence")
        time.sleep(12)
        for an in ("a", "b"):
            br = babel_routes(an)
            check(f"5 anchor-{an} installs nothing rogue (no /25 of site-w, no range, no default from site-l)",
                  "192.168.82.0/25" not in br and "10.99.0.0/24" not in br and "default" not in br
                  and "192.168.81.0/24" in br, br)
        bw = babel_routes("w")
        check("5 site-w: no rogue route, its own LAN not taken over",
              "192.168.82.0/25" not in bw and "default" not in bw and "10.99.0.0/24" not in bw
              and route_dev("w", "192.168.82.10") == "lan0", bw)
    finally:
        if os.environ.get("KEEP") != "1":
            for c in NODES:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
sys.exit(1 if fails else 0)
