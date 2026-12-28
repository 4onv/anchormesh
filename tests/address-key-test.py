#!/usr/bin/env python3
"""Prefixes, addresses and the cluster key (CONTRACT §7.7, "Prefixes and addresses", "The cluster key"): the limit and
the token binding of site prefixes, a site never overriding a route of its own, the carrier address agreed between
anchors, a missed cluster key fetched again without a hand, a clock difference said with its reason.

    python3 tests/address-key-test.py                 # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/address-key-test.py  # offline part only

Offline (real state directories, WireGuard stubbed, the carrier is a function call):
  two anchors admitting at once claim the same address — the claim round sends one of them to another address (and
  without the agreement the same race gives one address twice); partitioned anchors defer new addresses;
  a record over the prefix limit is refused at the sync; a site holds back another site's
  prefix overlapping a route of its own (logged once, cleared when it goes); the route table parser; the cluster key
  comes from another anchor when the admitting one is silent; a claim from a site is refused; a member's report with a
  wrong clock is marked.
Containers: anchors a, b (debian:trixie, babeld, `serve`), site-l (Debian), site-w (OpenWrt 25.12), node g (Debian).
  1 anchor-b joins while the carrier port of anchor-a is closed: the join succeeds with the key pending, `serve` of
    anchor-b fetches the key by itself once the port opens, then anchor-b issues a token that admits a node
  2 prefixes: a site token over the limit is refused; site-l takes the prefix of its token (no --prefix); a prefix not
    bound to the token is refused; site-w joins with its bound prefix; LAN <-> LAN through Babel
  3 a site route is never overridden: site-w has its own route covering g's LAN — g joins, site-l routes g's LAN through
    Babel, site-w keeps its own route and says the prefix is held back
  4 clock: a node 10 min ahead is refused with both times and the remedy, the same token admits with the right clock;
    a member reporting with a wrong clock is named in the anchor log
  5 the race: six nodes join at once, three through each anchor — six different addresses on both anchors, no clash
Exit 0 - all PASS.
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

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


ac.setup_locale({})
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]
TMP = tempfile.mkdtemp(prefix="am-addr-")
real = {k: getattr(aj, k) for k in ("apply_wg", "local_nets", "http_json", "run", "sync_once")}
aj.apply_wg = lambda st, via=None: []
aj.local_nets = lambda st: []
_seq = iter(range(1000))


def anc(n, i, key):
    return {"name": n, "role": "anchor", "public_key": key, "address": f"10.99.0.{i}/32",
            "endpoint": f"192.0.2.{i}:51820", "join": f"192.0.2.{i}:7946", "added": 1, "via": "anchor-a"}


def mk(me, members, role="anchor"):
    st = aj.State(os.path.join(TMP, f"{me}-{next(_seq)}"))
    st.cluster = {"v": 1, "id": "c0ffee", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820,
                  "join_port": 7946, "self": me, "routing": "babel", "members": json.loads(json.dumps(members))}
    st.save()
    st.write("cluster.key", aj.b64e(b"k" * 32) + "\n")
    return st


def request(st, name, key, pre=()):
    token, _ = aj.issue_token(st, "site", 600, name, prefixes=list(pre) or None)
    _, pb, secret = aj.decode_token(token)
    body = {"token": pb, "name": name, "public_key": key, "ts": int(time.time()), "nonce": name, "prefixes": list(pre)}
    bs = json.dumps(body, sort_keys=True)
    return {"body": bs, "mac": aj.mac(secret, "req", bs.encode())}


def carrier(states, down=()):
    """http_json between anchor states: /v1/claim -> accept_claim of the target, the source is the caller's carrier
    address; /v1/members -> nothing (no sync here); an anchor in `down` does not answer."""
    by_ip = {s.carrier_ip(): s for s in states}
    me = threading.local()

    def http_json(url, data=None, timeout=10):
        ip, path = re.match(r"http://([\d.]+):\d+(/\S+)", url).groups()
        dst = by_ip.get(ip)
        if dst is None or dst.name in down:
            raise OSError("unreachable")
        if path == "/v1/claim":
            try:
                ok = aj.accept_claim(dst, me.src, json.dumps(data))
            except aj.JoinError as e:
                return e.status, {"error": e.code}
            return (200, {"ok": True}) if ok else (409, {"error": "address_busy"})
        if path == "/v1/cluster-key":
            return 200, {"cluster": dst.cluster["id"], "key": aj.b64e(b"k" * 32)}
        return 404, {}
    return http_json, me


def admit_as(st, me, req, out, key, gate=None):
    me.src = st.carrier_ip()
    try:
        ans = aj.admit(st, req, sync=True)
        out[key] = json.loads(ans["body"])["you"]["address"]
    except aj.JoinError as e:
        out[key] = e.code


# ---------------------------------------------------------------------------------------------- offline
A = mk("anchor-a", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1])])
B = mk("anchor-b", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1])])
http, ME = carrier([A, B])
aj.http_json = http
real_round = aj.claim_round
gate = threading.Barrier(2, timeout=10)


def gated_round(st, n, key):   # both anchors have claimed locally before either asks the other: the worst interleave
    try:
        gate.wait()
    except threading.BrokenBarrierError:
        pass
    ME.src = st.carrier_ip()
    return real_round(st, n, key)


aj.claim_round = gated_round
out = {}
ts = [threading.Thread(target=admit_as, args=(A, ME, request(A, "site-x", K[2]), out, "x")),
      threading.Thread(target=admit_as, args=(B, ME, request(B, "site-y", K[3]), out, "y"))]
[t.start() for t in ts]
[t.join(30) for t in ts]
aj.claim_round = real_round
check("1 race: two anchors admit at once, both first pick 10.99.0.3 - the claim round gives two different addresses",
      out.get("x", "").endswith("/32") and out.get("y", "").endswith("/32") and out["x"] != out["y"], str(out))
check("1 race: each anchor drops its own claim after the admission and still holds the other's (until its record "
      "arrives by sync)", [c["by"] for c in aj.claims(A).values()] == ["anchor-b"]
      and [c["by"] for c in aj.claims(B).values()] == ["anchor-a"], f"{aj.claims(A)} {aj.claims(B)}")

A2 = mk("anchor-a", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1])])
B2 = mk("anchor-b", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1])])
saved = aj.agree_address
aj.agree_address = lambda *a, **k: None   # the code before the agreement: each anchor allocates alone
out2 = {}
for st, nm, key, k in ((A2, "site-x", K[2], "x"), (B2, "site-y", K[3], "y")):
    admit_as(st, ME, request(st, nm, key), out2, k)
aj.agree_address = saved
check("1 control: without the agreement the same race gives one address twice (the test sees the defect)",
      out2.get("x") == out2.get("y") == "10.99.0.3/32", str(out2))

A3 = mk("anchor-a", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1])])
B3 = mk("anchor-b", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1])])
out3 = {}
aj.http_json, ME3 = carrier([A3, B3], down=("anchor-a", "anchor-b"))
for i, (st, k) in enumerate(((A3, "x1"), (B3, "y1"), (A3, "x2"), (B3, "y2"))):
    admit_as(st, ME3, request(st, f"site-{k}", K[4 + i]), out3, k)
check("1 partition: no unilateral allocations or leaked local holds",
      len(out3) == 4 and set(out3.values()) == {"address_busy"} and not aj.claims(A3) and not aj.claims(B3), str(out3))
# During a 2 -> 3 transition, host 4 belongs to both a (4%2=0) and b (4%3=1).
C3 = mk("anchor-c", B3.members + [anc("anchor-c", 3, K[8])])
B3.cluster["members"] = C3.members
B3.save()
aj.http_json, ME3 = carrier([A3, B3, C3])
req = request(A3, "site-retry", K[4])
admit_as(A3, ME3, req, out3, "mismatch")
check("1 reachable peer with newer roster refuses the claim", out3["mismatch"] == "address_busy")
A3.cluster["members"] = list(reversed(C3.members))
A3.save()
admit_as(A3, ME3, req, out3, "retry")
check("1 same token works after roster convergence regardless of order", out3["retry"] == "10.99.0.4/32", str(out3))

aj.http_json, ME4 = carrier([A, B])
site_rec = {"name": "site-z", "role": "site", "public_key": K[9], "address": "10.99.0.40/32", "added": 1, "via": "anchor-b"}
logs = []
with A.locked():
    A.load()
    big = aj.merge(A, [dict(site_rec, prefixes=["192.168.0.0/16"])], "anchor-b", logs.append)
check("1 sync: a record with a prefix over the limit (/16 > /20) is refused", not big and logs, str(logs))
with A.locked():
    A.load()
    ok = aj.merge(A, [dict(site_rec, prefixes=["192.168.40.0/22"])], "anchor-b", logs.append)
    A.save()
check("1 sync: a record within the limit is taken", ok)
aj.set_limits(A, 24)
with A.locked():
    A.load()
    bad = aj.merge(A, [dict(site_rec, name="site-q", public_key=K[10], address="10.99.0.41/32",
                            prefixes=["192.168.48.0/22"])], "anchor-b", logs.append)
check("1 limits --prefix-len 24: a /22 is refused afterwards", not bad and A.load().cluster["prefix_len"] == 24)
try:
    aj.set_limits(A, 4)
    check("1 limits --prefix-len 4 refused", False)
except aj.JoinError as e:
    check("1 limits --prefix-len 4 refused", e.code == "prefix_len_bad")

me = {"name": "site-l", "role": "site", "public_key": K[11], "address": "10.99.0.3/32", "prefixes": ["192.168.81.0/24"]}
S = mk("site-l", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1]), me], role="site")
S.cluster["routes"] = ["192.168.82.0/24", "192.168.84.0/24"]
S.save()
aj.local_nets = lambda st: [ipaddress.IPv4Network("192.168.84.0/22")]
sl = []
r1 = aj.site_routes(S)
h1 = aj.held_routes(S, sl.append)
aj.site_routes(S)
aj.held_routes(S, sl.append)
check("1 site: another site's prefix overlapping a local route is held back, the rest routed",
      r1 == ["192.168.82.0/24"] and h1 == ["192.168.84.0/24 ~ 192.168.84.0/22"], f"{r1} {h1}")
check("1 site: the held route is logged once, not every round", len(sl) == 1 and "192.168.84.0/24" in sl[0], str(sl))
aj.local_nets = lambda st: []
aj.site_routes(S)
aj.held_routes(S, sl.append)
check("1 site: the local route gone - the prefix is routed, 'none any more' logged",
      aj.site_routes(S) == ["192.168.82.0/24", "192.168.84.0/24"] and len(sl) == 2, str(sl))

ROUTES = """default via 172.18.0.1 dev eth0
10.99.0.2 dev am0l2 proto static scope link
192.168.50.0/24 via 172.18.0.9 dev eth1 proto static
192.168.82.0/24 via 10.99.0.4 dev am0l1 proto babel onlink
192.168.83.0/24 via 10.99.0.5 dev eth9 proto 42 onlink
blackhole 10.0.0.0/8
unreachable 172.16.0.0/12
unicast 192.168.60.0/24 dev eth2 scope link
172.18.0.0/16 dev eth0 proto kernel scope link src 172.18.0.5
"""
ADDRS = "2: eth0    inet 172.18.0.5/16 brd 172.18.255.255 scope global eth0\n" \
        "3: am0    inet 10.99.0.3/24 scope global am0\n4: am0l1    inet 10.99.0.3/32 scope global am0l1\n"


def fake_run(*argv, inp=None, check=True):
    out = ROUTES if "route" in argv else ADDRS if "address" in argv else ""
    return subprocess.CompletedProcess(argv, 0, out, "")


aj.run = fake_run
nets = {str(n) for n in real["local_nets"](S)}
aj.run = real["run"]
check("1 route table parser: own and routed networks; not default, not ours, not Babel's, not blackhole/unreachable",
      {"172.18.0.0/16", "192.168.50.0/24", "192.168.60.0/24"} <= nets
      and not nets & {"0.0.0.0/0", "10.99.0.2/32", "192.168.82.0/24", "192.168.83.0/24", "10.0.0.0/8",
                      "172.16.0.0/12", "10.99.0.0/24", "10.99.0.3/32"}, str(sorted(nets)))

C = mk("anchor-c", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1]), anc("anchor-c", 5, K[12])])
os.remove(C.p("cluster.key"))
aj.http_json, MEc = carrier([A, B, C], down=("anchor-a",))
kl = []
got = aj.fetch_cluster_key(C, "anchor-a", 0, kl.append)
check("1 cluster key: the admitting anchor silent - another anchor gives it", got == "anchor-b" and aj.has_key(C), str(kl))
os.remove(C.p("cluster.key"))
aj.http_json, MEc = carrier([A, B, C], down=("anchor-a", "anchor-b"))
try:
    aj.fetch_cluster_key(C, "anchor-a", 0, kl.append)
    check("1 cluster key: no anchor answers - key_unreachable naming each", False)
except aj.JoinError as e:
    check("1 cluster key: no anchor answers - key_unreachable naming each",
          e.code == "key_unreachable" and "anchor-a" in str(e) and "anchor-b" in str(e), str(e))

aj.http_json = real["http_json"]
try:
    aj.accept_claim(A, "10.99.0.40", json.dumps({"n": 9, "key": K[5]}))
    check("1 a claim from a site's carrier address refused", False)
except aj.JoinError as e:
    check("1 a claim from a site's carrier address refused", e.code == "not_anchor", e.code)
check("1 a claim of a number a member holds - busy", aj.accept_claim(A, "10.99.0.2", json.dumps({"n": 40, "key": K[5]}))
      is False)
rep = json.dumps({"state": "ok", "anchors": {}, "platform": "x", "ts": int(time.time()) + 1000})
_, rec = aj.accept_report(A, "10.99.0.40", rep)
check("1 a report with the member's clock 1000 s ahead is marked skew_s", 990 <= rec.get("skew_s", 0) <= 1000, str(rec))
_, rec = aj.accept_report(A, "10.99.0.40", json.dumps({"state": "ok", "anchors": {}, "platform": "x",
                                                         "ts": int(time.time())}))
check("1 a report with the right clock - no mark", "skew_s" not in rec, str(rec))
for k, v in real.items():
    setattr(aj, k, v)

# ---------------------------------------------------------------------------------------------- containers


def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


D_ = docker_cmd()
IMG_L = "anchormesh-babel:trixie"   # the same images as the demo, site-routing-test and member-lifecycle-test
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld "
        "&& rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-babel:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full babeld\n")
TAG = f"amak{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NODES = {"a": IMG_L, "b": IMG_L, "l": IMG_L, "w": IMG_W, "g": IMG_L, **{f"r{i}": IMG_L for i in range(6)}}
LAN = {"l": "192.168.81.1", "w": "192.168.82.1", "g": "192.168.84.1"}
SERVE = f"{AMRO} serve --sync-s 3 >>/var/log/anchormesh.log 2>&1"
# the node's clock shifted by SHIFT seconds for one command (a container cannot set its own clock)
SKEWED = ("python3 -c \"import sys, time; t0, dt = time.time, int(sys.argv[1]); time.time = lambda: t0() + dt; "
          "sys.argv = ['anchormesh'] + sys.argv[2:]; sys.path.insert(0, '/opt/anchormesh/bin'); "
          "import runpy; runpy.run_path('/opt/anchormesh/bin/anchormesh', run_name='__main__')\"")


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D_ + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=60):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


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


def cl(c, d="/etc/anchormesh"):
    try:
        return json.loads(ex(c, f"cat {d}/cluster.json").stdout)
    except ValueError:
        return {}


def agent(c):
    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", f"{AM} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")


def token(an, name, pre=None, extra=""):
    return ex(an, f"{AMRO} token site --name {name} --ttl 10m {extra}" + (f" --prefix {pre}" if pre else ""))


if D_ is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
else:
    try:
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D_ + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True,
                               timeout=900)
            check(f"0 image {img}", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", "--internal", NET)
        for c, img in NODES.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.ip_forward=1", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{ROOT}:/opt/anchormesh:ro", img, "sleep", "1000000")
            check(f"0 container {c} started", r.returncode == 0, r.stderr)
        ipa, ipb = ip_of("a"), ip_of("b")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24")
        check("0 init anchor-a", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} policy allow '*' '*'")   # policy between sites: closed by default, this test routes LAN <-> LAN
        check("0 policy between sites: every site to every site (anchor-a)", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", SERVE)
        time.sleep(1)

        # 1 the cluster key missed at the join comes by itself
        ex("a", "nft add table inet amtest && nft add chain inet amtest in '{ type filter hook input priority -50; }' "
                "&& nft add rule inet amtest in iifname am0 tcp dport 7946 drop")
        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 10m").stdout.strip()
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {ipb}:51820", timeout=120)
        check("1 anchor-b joins while the carrier port of anchor-a is closed - joined, the key pending (said so)",
              r.returncode == 0 and "serve" in r.stdout + r.stderr
              and ex("b", "test -f /etc/anchormesh/cluster.key").returncode != 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", SERVE)
        time.sleep(2)
        st_b = ex("b", f"{AMRO} status")
        check("1 status of anchor-b says the key is missing and being asked for", "cluster key" in st_b.stdout + st_b.stderr,
              st_b.stdout + st_b.stderr)
        r = ex("b", f"{AMRO} token site --ttl 1m")
        check("1 anchor-b without the key issues no token", r.returncode != 0)
        ex("a", "nft delete table inet amtest")
        check("1 the port open again - serve of anchor-b fetches the key itself (no hand)",
              until(lambda: ex("b", "test -f /etc/anchormesh/cluster.key").returncode == 0, 40),
              ex("b", "tail -5 /var/log/anchormesh.log").stdout)
        check("1 the key of anchor-b is the cluster's key",
              ex("a", "cat /etc/anchormesh/cluster.key").stdout == ex("b", "cat /etc/anchormesh/cluster.key").stdout)

        # 2 prefixes
        for c in ("l", "w", "g"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"2 install.sh on {c}", r.returncode == 0, r.stdout + r.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
        r = token("a", "site-l", "192.168.0.0/16")
        check("2 a site token over the prefix limit (/16) - refused with the reason",
              r.returncode != 0 and "/20" in r.stdout + r.stderr, r.stdout + r.stderr)
        tl = token("a", "site-l", "192.168.81.0/24").stdout.strip()
        r = ex("l", f"{AM} join '{tl}' --name site-l", timeout=90)
        check("2 site-l joins without --prefix and takes the token's prefix",
              r.returncode == 0 and any(m["name"] == "site-l" and m.get("prefixes") == ["192.168.81.0/24"]
                                        for m in cl("a")["members"]), r.stdout + r.stderr)
        tw = token("b", "site-w").stdout.strip()   # issued by anchor-b (it has the key now), no prefix bound
        r = ex("w", f"{AM} join '{tw}' --name site-w --prefix 192.168.82.0/24", timeout=90)
        check("2 a prefix not bound to the token - refused, the node stays clean",
              r.returncode != 0 and "not bound" in r.stdout + r.stderr
              and ex("w", "test -f /etc/anchormesh/cluster.json").returncode != 0, r.stdout + r.stderr)
        tw = token("b", "site-w", "192.168.82.0/24").stdout.strip()
        r = ex("w", f"{AM} join '{tw}' --name site-w --prefix 192.168.82.0/24", timeout=90)
        check("2 site-w joins through anchor-b with its bound prefix", r.returncode == 0, r.stdout + r.stderr)
        # 3 (before g joins) site-w routes 192.168.84.0/22 itself
        ex("w", "ip route add 192.168.84.0/22 dev lan0")
        for c in ("l", "w"):
            agent(c)
        for c, o in (("l", "w"), ("w", "l")):
            check(f"2 LAN {c} -> LAN {o} through Babel", until(lambda: ping(c, LAN[o], LAN[c]), 60),
                  ex(c, "ip -4 route show proto babel").stdout)

        # 4 clock (g, before its real join)
        tg = ex("a", f"{AMRO} token site --name site-g --ttl 1h --prefix 192.168.84.0/24").stdout.strip()
        r = ex("g", f"{SKEWED} 600 join '{tg}' --name site-g", timeout=90)
        out = r.stdout + r.stderr
        check("4 a node 10 min ahead - refused with both times, the difference and the remedy (not a mute refusal)",
              r.returncode != 0 and re.search(r"\+(599|600|601) s", out) is not None
              and all(x in out for x in ("UTC", "NTP", "not spent")), out)
        r = ex("g", f"{AM} join '{tg}' --name site-g", timeout=90)
        check("4 the same token admits once the clock is right", r.returncode == 0, r.stdout + r.stderr)

        # 3 a site route is never overridden
        agent("g")
        check("3 site-l routes g's LAN through Babel", until(lambda: ping("l", LAN["g"], LAN["l"]), 60),
              ex("l", "ip -4 route show proto babel").stdout)
        time.sleep(8)
        rw = ex("w", "ip -4 route show").stdout
        check("3 site-w keeps its own route 192.168.84.0/22 and installs no Babel route for 192.168.84.0/24",
              "192.168.84.0/22 dev lan0" in rw and "192.168.84.0/24" not in rw, rw)
        check("3 site-w says the prefix is held back (log and health)",
              "192.168.84.0/24" in ex("w", "cat /var/log/anchormesh-agent.log").stdout
              and "192.168.84.0/24" in ex("w", "cat /etc/anchormesh/health.json").stdout,
              ex("w", "tail -5 /var/log/anchormesh-agent.log").stdout)
        r = ex("g", f"{SKEWED} 900 agent --once")
        check("4 a member reporting with its clock 15 min ahead is named in the anchor log",
              until(lambda: re.search(r"site-g.*\+(89\d|900) s", ex("a", "cat /var/log/anchormesh.log").stdout
                                      + ex("b", "cat /var/log/anchormesh.log").stdout) is not None, 15),
              ex("a", "tail -5 /var/log/anchormesh.log").stdout)

        # 5 the race
        toks = {f"r{i}": token("a" if i < 3 else "b", f"race-{i}").stdout.strip() for i in range(6)}
        procs = {k: subprocess.Popen(D_ + ["exec", f"{TAG}-{k}", "sh", "-c", f"{AMRO} join '{v}' --name race-{k[1]}"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                 for k, v in toks.items()}   # six clean nodes at once: three through each anchor
        outs = {k: p.communicate(timeout=180)[0] for k, p in procs.items()}
        addrs = {}
        for k in toks:
            me = next((m for m in cl(k).get("members", []) if m["name"] == f"race-{k[1]}"), None)
            addrs[k] = me["address"] if me else outs[k][-300:]
        check("5 race: six nodes join at once through both anchors - all admitted, six different addresses",
              all(v.endswith("/32") for v in addrs.values()) and len(set(addrs.values())) == 6, str(addrs))

        def agreed():
            ma = {m["name"]: m["address"] for m in cl("a")["members"] if m["name"].startswith("race-")}
            mb = {m["name"]: m["address"] for m in cl("b")["members"] if m["name"].startswith("race-")}
            return len(ma) == 6 and ma == mb and len(set(ma.values())) == 6
        check("5 race: both anchors hold the same six records after sync", until(agreed, 30))
        logs = ex("a", "cat /var/log/anchormesh.log").stdout + ex("b", "cat /var/log/anchormesh.log").stdout
        check("5 race: no address clash in the sync of either anchor", "clashes with" not in logs,
              "\n".join(x for x in logs.splitlines() if "clash" in x))
    finally:
        for c in NODES:
            dk("rm", "-f", f"{TAG}-{c}")
        dk("network", "rm", NET)

shutil.rmtree(TMP, ignore_errors=True)
print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)
