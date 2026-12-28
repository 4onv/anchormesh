#!/usr/bin/env python3
"""Policy between sites (CONTRACT §7.2, "Policy by tags"): closed by default, a rule by tags opens exactly the sites it
names.

    python3 tests/site-policy-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/site-policy-test.py   # offline part only

Offline (real state directories, WireGuard, `ip` and nft stubbed): selectors and tags, the pairs a rule opens (a
direction, not a site to itself, tags and names), what a site lets in, the anchor table (sites set, both directions
of a pair, the closing drop last), a newer policy version wins and an older or malformed one never does, the answer
to a site is checked, a site's own filter (nft and fw4) lets in its own `allow` and the policy's, tags travel in a
member record version (a site never keeps them), `anchormesh member --tag` and `policy allow|remove`.
Containers: anchors a, b (debian:trixie, babeld, `serve`), site-l and site-x (Debian, nft), site-w (OpenWrt 25.12,
fw4), LAN of each site on a dummy interface, cluster routing babel (default).
  1 setup: three sites, Babel routes of the other LANs everywhere
  2 no rule: no site reaches another (ping and TCP, every pair both ways), the anchors still reach every LAN, the
    policy table of both anchors drops (counter)
  3 tags on two anchors (site-l `office` on anchor-a, site-w `nas` on anchor-b), rule `tag:office -> tag:nas` on
    anchor-a: anchor-b takes it by sync; l -> w opens (TCP, ping), w -> l stays closed for new connections (site-l's
    filter: the rule has a direction), site-x stays closed both ways with both; site-w lets in exactly site-l
  4 anchor-a dies (underlay down): l -> w keeps working through anchor-b (its table carries the pair, the anchor
    filter is stateless); anchor-a back
  5 the rule removed on anchor-b, a rule by name `site-x -> site-w` added: l -> w closed again, x -> w open,
    w -> x closed; site-w lets in exactly site-x
Exit 0 - all PASS.
"""
import json
import os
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
import anchor_policy as ap  # noqa: E402
import anchor_site as asite  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


def refused(fn, code, *a, **kw):
    try:
        fn(*a, **kw)
    except aj.JoinError as e:
        return e.code == code
    return False


ac.setup_locale({})
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]
NOW = 1_800_000_000
TMP = tempfile.mkdtemp(prefix="am-policy-")
_real = {"apply_wg": aj.apply_wg, "apply_anchor": ap.apply_anchor}
aj.apply_wg = lambda st, via=None: []          # no WireGuard here: only the state is tested
ap.apply_anchor = lambda st, log=print, force=False: True
aj.local_nets = lambda st: []
quiet = lambda *a: None  # noqa: E731
_seq = iter(range(100))


def mk(me, members):
    st = aj.State(os.path.join(TMP, f"{me}-{next(_seq)}"))
    st.cluster = {"v": 1, "id": "c0ffee", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820,
                  "join_port": 7946, "self": me, "routing": "babel", "members": json.loads(json.dumps(members))}
    st.save()
    st.write("cluster.key", aj.b64e(b"k" * 32) + "\n")
    return st.load()


def anc(n, i, key):
    return {"name": n, "role": "anchor", "public_key": key, "address": f"10.99.0.{i}/32",
            "endpoint": f"192.0.2.{i}:51820", "join": f"192.0.2.{i}:7946", "added": NOW - 9000}


def site(n, i, key, pre, tags=None):
    m = {"name": n, "role": "site", "public_key": key, "address": f"10.99.0.{i}/32", "prefixes": pre,
         "added": NOW - 9000}
    if tags:
        m["tags"] = tags
    return m


BASE = [anc("a1", 1, K[0]), anc("a2", 2, K[1]), site("s1", 3, K[2], ["192.168.81.0/24"], ["office"]),
        site("s2", 4, K[3], ["192.168.82.0/24"], ["nas", "office"]), site("s3", 5, K[4], ["192.168.83.0/24"])]

# ---------------------------------------------------------------------------------------------- offline
check("0 selectors: '*', tag:, site:, a bare name is a site",
      [ap.check_selector(x) for x in ("*", "tag:nas", "site:s1", "s1")] == ["*", "tag:nas", "site:s1", "site:s1"])
check("0 selectors refused: empty, unknown kind, bad tag, bad name, not a string",
      all(refused(ap.check_selector, "policy_selector", x) for x in ("", "role:x", "tag:Bad", "tag:", "site:A", 5,
                                                                      "tag:x y", "site:-x")))
check("0 tags sorted and unique; bad and too many refused",
      ap.check_tags(["nas", "office", "nas"]) == ["nas", "office"] and refused(ap.check_tags, "tag_bad", ["Nas"])
      and refused(ap.check_tags, "tag_bad", "nas") and refused(ap.check_tags, "tag_many", [f"t{i}" for i in range(17)]))

NOTC = 'iifname != "am0" iifname != "am0l*" oifname != "am0" oifname != "am0l*" accept comment "anchormesh: not the cluster\'s traffic"'
A = mk("a1", BASE)
check("0 no policy: closed, no pairs, nobody let in", ap.pairs(A) == set() and ap.allow_in(A, "s2") == []
      and ap.show(A)["default"] == "closed")
t = ap.nft_text(A)
check("0 anchor table without rules: every site in the set, the closing drop, no accept",
      "elements = { 10.99.0.3/32, 10.99.0.4/32, 10.99.0.5/32, 192.168.81.0/24, 192.168.82.0/24, 192.168.83.0/24 }" in t
      and "ip saddr @sites ip daddr @sites counter drop" in t
      and [x.strip() for x in t.splitlines() if " accept comment" in x]
      == [NOTC, 'ip saddr @carriers ip daddr @carriers icmp type { echo-request, echo-reply } accept comment '
          '"anchormesh: carrier ping between sites (probe of the transit)"']
      and "elements = { 10.99.0.3/32, 10.99.0.4/32, 10.99.0.5/32 }" in t
      and "hook forward priority -9; policy accept;" in t, t)
check("0 endpoint guard runs before policy regardless of table creation order",
      "hook forward priority -10;" in aj.guard_text(A) and "hook forward priority -9;" in t)
lines = [x.strip() for x in t.splitlines()]
check("0 anchor table judges only the cluster's traffic: the first rule lets through what neither enters nor leaves"
      " the cluster interfaces (another layer of the host between the same sites)",
      lines.index(NOTC) == lines.index("type filter hook forward priority -9; policy accept;") + 1, t)

new = ap.change(A, "allow", "tag:office", "tag:nas", now=NOW, log=quiet)
A.load()
check("0 allow: version 1, by this anchor", new["rev"] == 1 and new["by"] == "a1"
      and ap.doc(A)["rules"] == [{"from": "tag:office", "to": "tag:nas"}])
check("0 the same rule again: nothing changed", ap.change(A, "allow", "tag:office", "tag:nas", log=quiet) is None)
check("0 tag:office -> tag:nas: s1 -> s2 only (s2 is office too, but not to itself; s3 has no tag)",
      ap.pairs(A) == {("s1", "s2")}, str(ap.pairs(A)))
check("0 s2 lets in s1 (carrier /32 and LAN), s1 and s3 nobody",
      ap.allow_in(A, "s2") == ["10.99.0.3/32", "192.168.81.0/24"] and ap.allow_in(A, "s1") == []
      and ap.allow_in(A, "s3") == [])
t = ap.nft_text(A)
lines = [x.strip() for x in t.splitlines()]
acc = [x for x in lines if x.endswith('"') and " accept " in x and "icmp" not in x and x != NOTC]
check("0 anchor table: the pair both ways (stateless), then the drop",
      acc == ['ip saddr { 10.99.0.3/32, 192.168.81.0/24 } ip daddr { 10.99.0.4/32, 192.168.82.0/24 } accept comment "s1 - s2"',
              'ip saddr { 10.99.0.4/32, 192.168.82.0/24 } ip daddr { 10.99.0.3/32, 192.168.81.0/24 } accept comment "s2 - s1"']
      and lines.index(acc[-1]) < next(i for i, x in enumerate(lines) if "counter drop" in x), t)
ap.change(A, "allow", "s2", "s1", now=NOW + 1, log=quiet)
A.load()
check("0 a second rule back the other way: one pair in the table (two lines), s1 lets in s2",
      len([x for x in ap.nft_text(A).splitlines() if " accept " in x and "icmp" not in x and "not the cluster" not in x]) == 2 and ap.allow_in(A, "s1")
      == ["10.99.0.4/32", "192.168.82.0/24"])
check("0 remove: version 3, the pair back to one direction",
      ap.change(A, "remove", "site:s2", "site:s1", now=NOW + 2, log=quiet)["rev"] == 3 and A.load()
      and ap.pairs(A) == {("s1", "s2")})
check("0 remove of a missing rule: nothing changed", ap.change(A, "remove", "*", "*", log=quiet) is None)
check("0 '*' -> '*' opens every pair", (lambda s: (s.cluster.__setitem__("policy", {"rules": [{"from": "*", "to": "*"}]}),
                                                   ap.pairs(s))[1])(mk("a1", BASE))
      == {(x, y) for x in ("s1", "s2", "s3") for y in ("s1", "s2", "s3") if x != y})
mv = mk("a1", BASE[:2] + [dict(BASE[2], prev={"address": "10.99.0.30/32", "until": int(time.time()) + 600})] + BASE[3:])
mv.cluster["policy"] = ap.doc(A)
check("0 a site moving its address: its former /32 stands for it too",
      ap.allow_in(mv, "s2") == ["10.99.0.3/32", "10.99.0.30/32", "192.168.81.0/24"], str(ap.allow_in(mv, "s2")))
check("0 a site cannot be an anchor rule target: an anchor never matches", not ap.matches("*", BASE[0]))

# sync between anchors
B = mk("a2", BASE)
with B.locked():
    B.load()
    ok = ap.merge(B, ap.doc(A), "a1", quiet)
    B.save()
B.load()
check("0 anchor-b takes the newer policy", ok and ap.doc(B)["rev"] == 3 and ap.pairs(B) == ap.pairs(A))
old = {"rules": [{"from": "*", "to": "*"}], "rev": 2, "changed": NOW + 9, "by": "a9"}
check("0 an older version never wins (rev 2 < 3, even if later in time)", not ap.merge(B, old, "a9", quiet)
      and ap.doc(B)["rev"] == 3)
check("0 the same rev: later change wins, then by name",
      ap.version({"rev": 3, "changed": NOW + 5, "by": "a0"}) > ap.version(ap.doc(B))
      and ap.version({"rev": 3, "changed": NOW + 2, "by": "a3"}) > ap.version(ap.doc(B)))
bad = [{"rules": "x"}, {"rules": [{"from": "*"}]}, {"rules": [{"from": "*", "to": "tag:X"}]},
       {"rules": [{"from": "s1", "to": "*"}]},   # not normalized
       {"rules": [{"from": "*", "to": "*"}, {"from": "*", "to": "*"}]}, {"rules": [], "rev": -1},
       {"rules": [], "rev": True}, {"rules": [], "by": "A B"}, {"rules": [{"from": "*", "to": "*", "x": 1}]},
       {"rules": [{"from": "*", "to": "*"}] * (ap.MAX_RULES + 1)}]
check("0 malformed policies refused", not any(ap.valid(d) for d in bad) and ap.merge(B, bad[1] | {"rev": 99}, "a9", quiet)
      is False and ap.doc(B)["rev"] == 3)
check("0 the answer to a site: version and prefixes only (no tags, rules, keys)",
      ap.site_answer(A, "s2") == {"rev": [3, NOW + 2, "a1"], "allow": ["10.99.0.3/32", "192.168.81.0/24"]})
check("0 the answer checked on the site: public prefix or bad version refused",
      ap.valid_answer({"rev": [1, 2, "a1"], "allow": ["8.8.8.0/24"]}, "10.99.0.0/24") is None
      and ap.valid_answer({"rev": [1, 2], "allow": []}, "10.99.0.0/24") is None
      and ap.valid_answer({"rev": [1, 2, "a1"], "allow": ["192.168.81.0/24", "10.99.0.3/32"]}, "10.99.0.0/24")
      == {"rev": [1, 2, "a1"], "allow": ["10.99.0.3/32", "192.168.81.0/24"]})

# tags in member records
check("0 a record with tags validates; tags on an anchor or unsorted refused",
      aj.valid_member(A, BASE[3]) and not aj.valid_member(A, dict(BASE[0], tags=["x"]))
      and not aj.valid_member(A, dict(BASE[3], tags=["office", "nas"])))
C = mk("a1", BASE)
m = aj.update_member(C, "s3", tags=["nas"], now=NOW, log=quiet)
check("0 member --tag: a new version with the tags", m["tags"] == ["nas"] and m["rev"] == 1)
check("0 member --tag on an anchor refused", refused(aj.update_member, "not_site", C, "a2", tags=["x"], log=quiet))
check("0 the same tags: nothing changed", aj.update_member(C, "s3", tags=["nas"], log=quiet) is None)
D2 = mk("a2", BASE)
with D2.locked():
    D2.load()
    aj.merge(D2, C.members, "a1", quiet)
    D2.save()
check("0 the other anchor takes the tags by sync", [x.get("tags") for x in D2.load().members if x["name"] == "s3"]
      == [["nas"]])
m = aj.update_member(C, "s3", tags=[], now=NOW + 1, log=quiet)
check("0 member --no-tags: the tags go", "tags" not in m and m["rev"] == 2)
S = mk("s1", [BASE[0], BASE[1], BASE[2]])
aj.merge_self(S, dict(BASE[2], tags=["office", "x"], rev=5), quiet)
check("0 a site never keeps tags from its own record", "tags" not in S.self_member() and S.self_member()["rev"] == 5)

# the site's own filter
S.cluster["policy_in"] = {"rev": [3, NOW, "a1"], "allow": ["10.99.0.4/32", "192.168.82.0/24"]}
cfg = asite.validate(S, {"allow": ["10.99.0.1/32"]})
check("0 site lets in its own allow and the policy's", asite.allow_eff(S, cfg)
      == ["10.99.0.1/32", "10.99.0.4/32", "192.168.82.0/24"])
nt = asite.nft_text(S, cfg)
check("0 site nft: both in the allow set", "elements = { 10.99.0.1/32, 10.99.0.4/32, 192.168.82.0/24 }" in nt, nt)
ub = asite.uci_batch(S, cfg)
check("0 site fw4: both as src_ip of the allow rules",
      sum(1 for x in ub if x.startswith("add_list firewall.anchormesh_allow_in.src_ip=")) == 3
      and "add_list firewall.anchormesh_allow_fwd.src_ip='192.168.82.0/24'" in ub, "\n".join(ub))
check("0 site policy open: no allow rules (everything in)",
      not any("allow_in" in x for x in asite.uci_batch(S, asite.validate(S, {"policy": "open"}))))
S2 = mk("s1", [BASE[0], BASE[1], BASE[2]])
S2.cluster["policy_in"] = {"rev": [3, NOW, "a2"], "allow": []}
S2.save()
for rev, allowed in [([2, NOW + 1, "a2"], False), ([3, NOW - 1, "a2"], False),
                     ([3, NOW, "a1"], False), ([3, NOW, "a2"], True), ([4, NOW, "a1"], True)]:
    reply = {"cluster": S2.cluster["id"], "policy": {"rev": rev, "allow": ["192.168.82.0/24"]}}
    cold = aj.State(S2.dir).load()
    with patch.object(aj, "http_json", side_effect=[(503, {}), (200, reply)]):
        count = aj.sync_once(cold, quiet)
    expected = reply["policy"] if allowed else {"rev": [3, NOW, "a2"], "allow": []}
    check(f"0 cold start, only reserve answers: policy revision {rev}",
          count == 1 and S2.load().cluster["policy_in"] == expected)
S2 = mk("s1", [BASE[0], BASE[1], BASE[2]])
check("0 site without a policy answer: only its own allow; fingerprint follows the policy",
      asite.allow_eff(S2, cfg) == ["10.99.0.1/32"] and ap.site_fp(S2) != ap.site_fp(S))
S2.save()
fp = asite.fingerprint(asite.load_cfg(S2))
S2.write_json(asite.APPLIED, asite.applied_rec(S2, fp))
S2.cluster["policy_in"] = {"rev": [5, NOW, "a2"], "allow": ["192.168.82.0/24"]}
S2.save()
with patch.object(asite, "apply_filter") as apply:
    with patch.object(asite, "armed", return_value={"id": "pending"}):
        asite.refresh_policy(S2, quiet)
    with patch.object(asite, "load_cfg", return_value=cfg):
        asite.refresh_policy(S2, quiet)
    check("0 pending or edited local configuration defers grants", not apply.called)
    asite.refresh_policy(S2, quiet)
    asite.refresh_policy(S2, quiet)
    check("0 synced grants committed once", apply.call_count == 1 and
          S2.read_json(asite.APPLIED)["pfp"] == ap.site_fp(S2))
    S2.cluster["policy_in"] = {"rev": [6, NOW, "a2"], "allow": []}
    S2.save()
    apply.side_effect = aj.JoinError("site_no_nft", 500)
    check("0 failed revocation is not marked applied", refused(asite.refresh_policy, "site_no_nft", S2, quiet)
          and S2.read_json(asite.APPLIED)["pfp"] != ap.site_fp(S2))
    apply.side_effect = None
    asite.refresh_policy(S2, quiet)
    check("0 retry commits the revocation", S2.read_json(asite.APPLIED)["pfp"] == ap.site_fp(S2))
aj.apply_wg, ap.apply_anchor = _real["apply_wg"], _real["apply_anchor"]
shutil.rmtree(TMP, ignore_errors=True)

# ---------------------------------------------------------------------------------------------- containers


def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


D_ = docker_cmd()
IMG_L = "anchormesh-babel:trixie"   # the same images as site-routing-test and the demo
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld "
        "&& rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-babel:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full babeld\n")
TAG = f"ampol{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NODES = {"a": IMG_L, "b": IMG_L, "l": IMG_L, "w": IMG_W, "x": IMG_L}
LAN = {"l": "192.168.81.1", "w": "192.168.82.1", "x": "192.168.83.1"}
SITES = ("l", "w", "x")
SERVE = f"{AMRO} serve --sync-s 3 >/var/log/anchormesh.log 2>&1"
# a TCP server on the LAN address of a site (answers "ok") and a client with the LAN address of another as source
SRV = ("import socket\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
       "s.bind(('{ip}', 8080)); s.listen(8)\nwhile True:\n c,_=s.accept(); c.sendall(b'ok'); c.close()\n")
CLI = ("import socket,sys\ntry:\n c=socket.create_connection(('{dst}', 8080), timeout=3, source_address=('{src}', 0))\n"
       " sys.exit(0 if c.recv(2)==b'ok' else 1)\nexcept OSError:\n sys.exit(1)\n")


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


def tcp(c, o):
    """A new TCP connection from the LAN of site c to the LAN of site o."""
    return dk("exec", "-i", f"{TAG}-{c}", "python3", "-", inp=CLI.format(dst=LAN[o], src=LAN[c]), timeout=30).returncode == 0


def babel_routes(c):
    return ex(c, "ip -4 route show proto babel").stdout


def pol(c):
    r = ex(c, f"{AMRO} policy --json")
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


def site_in(c):
    try:
        return (json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout).get("policy_in") or {}).get("allow", [])
    except ValueError:
        return None


def table(an):
    return ex(an, f"nft list table inet {ap.TABLE}").stdout


def reach_matrix():
    """{(c, o): (ping, tcp)} for every ordered pair of sites."""
    return {(c, o): (ping(c, LAN[o], LAN[c]), tcp(c, o)) for c in SITES for o in SITES if c != o}


if D_ is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
else:
    try:
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D_ + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True,
                               timeout=900)
            check(f"1 image {img}", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", "--internal", NET)
        for c, img in NODES.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.ip_forward=1", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{ROOT}:/opt/anchormesh:ro", img, "sleep", "1000000")
            check(f"1 container {c} started", r.returncode == 0, r.stderr)
        ipa, ipb = ip_of("a"), ip_of("b")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24")
        check("1 init anchor-a", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", SERVE)
        time.sleep(1)
        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 10m").stdout.strip()
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {ipb}:51820 --cost 64", timeout=90)
        check("1 anchor-b joins", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", SERVE)
        for c in SITES:
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh on site-{c}", r.returncode == 0, r.stdout + r.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
            pre = f"{LAN[c].rsplit('.', 1)[0]}.0/24"
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl 10m --prefix {pre}").stdout.strip()
            r = ex(c, f"{AM} join '{tok}' --name site-{c} --prefix {pre}", timeout=90)
            check(f"1 site-{c} joins", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", f"{AM} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")
            dk("exec", "-d", f"{TAG}-{c}", "python3", "-c", SRV.format(ip=LAN[c]))
        for c in SITES:
            others = [f"{LAN[o].rsplit('.', 1)[0]}.0/24" for o in SITES if o != c]
            check(f"1 site-{c}: the other LANs via Babel (routing is not the policy)",
                  until(lambda: all(p in babel_routes(c) for p in others), 60), babel_routes(c))

        # 2 no rule: closed
        N = {c: json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout)["members"] for c in ("a",)}
        N = {c: next(m["address"].split("/")[0].rsplit(".", 1)[1] for m in N["a"] if m["name"] == f"site-{c}")
             for c in SITES}
        time.sleep(40)   # the safeguard gets the time to (wrongly) fence: 3 failed probes, ticks of 10/3 s
        for an in ("a", "b"):
            check(f"2 anchor-{an}: policy table, default closed, no rules",
                  until(lambda: "counter" in table(an), 20) and pol(an).get("rules") == []
                  and pol(an).get("default") == "closed", table(an) + json.dumps(pol(an)))
        mx = reach_matrix()
        check("2 no site reaches another (ping and TCP, all 6 directions)", not any(any(v) for v in mx.values()),
              str({k: v for k, v in mx.items() if any(v)}))
        check("2 the carrier /32s of sites answer ping to each other (the safeguard's probe), their LANs do not",
              all(ping(c, f"10.99.0.{N[o]}") for c in SITES for o in SITES if c != o))
        check("2 no site fenced a healthy anchor (the probe passes the closed policy)",
              all("am0l" not in ex(c, "nft list set inet anchormesh_fence fenced 2>/dev/null | grep elements").stdout
                  for c in SITES), str({c: ex(c, "nft list set inet anchormesh_fence fenced").stdout for c in SITES}))
        check("2 the anchors still reach every LAN (the policy is site <-> site only)",
              all(ping(an, LAN[c]) for an in ("a", "b") for c in SITES))
        drops = [int(x.split("packets ")[1].split()[0]) for an in ("a", "b") for x in table(an).splitlines()
                 if "counter packets" in x]
        check("2 the anchors dropped the attempts (counter)", sum(drops) > 0, str(drops))
        check("2 no site lets anyone in by the policy", all(site_in(c) == [] for c in SITES),
              str({c: site_in(c) for c in SITES}))

        # 3 tags and a rule by tags
        r1 = ex("a", f"{AMRO} member site-l --tag office")
        r2 = ex("b", f"{AMRO} member site-w --tag nas")
        check("3 tags: site-l office (on anchor-a), site-w nas (on anchor-b)", r1.returncode == 0 and r2.returncode == 0,
              r1.stdout + r1.stderr + r2.stdout + r2.stderr)
        check("3 both anchors see both tags (sync)",
              until(lambda: all(pol(an).get("tags", {}).get("site-l") == ["office"]
                                and pol(an).get("tags", {}).get("site-w") == ["nas"] for an in ("a", "b")), 30),
              json.dumps(pol("a").get("tags")) + json.dumps(pol("b").get("tags")))
        r = ex("a", f"{AMRO} policy allow tag:office tag:nas")
        check("3 policy allow tag:office tag:nas on anchor-a", r.returncode == 0, r.stdout + r.stderr)
        check("3 anchor-b takes the rule by sync",
              until(lambda: pol("b").get("pairs") == ["site-l -> site-w"] and pol("b").get("rev") == 1, 30),
              json.dumps(pol("b")))
        check("3 both anchor tables carry the pair site-l - site-w", until(
            lambda: all('"site-l - site-w"' in table(an) and '"site-w - site-l"' in table(an) for an in ("a", "b")),
            20), table("b"))
        check("3 site-w lets in exactly site-l (its carrier /32 and LAN), the others nobody",
              until(lambda: len(site_in("w") or []) == 2 and "192.168.81.0/24" in site_in("w")
                    and site_in("l") == [] and site_in("x") == [], 30), str({c: site_in(c) for c in SITES}))
        check("3 l -> w opens (TCP)", until(lambda: tcp("l", "w"), 30), ex("w", "nft list ruleset | head -80").stdout)
        mx = reach_matrix()
        check("3 l -> w: ping and TCP", mx[("l", "w")] == (True, True), str(mx[("l", "w")]))
        check("3 w -> l: no new TCP connection (the rule has a direction; site-l's filter)", not mx[("w", "l")][1])
        check("3 site-x stays closed both ways with both (ping and TCP)",
              not any(any(mx[k]) for k in (("l", "x"), ("x", "l"), ("w", "x"), ("x", "w"))),
              str({k: mx[k] for k in (("l", "x"), ("x", "l"), ("w", "x"), ("x", "w"))}))

        # 4 the anchor carrying the flow dies: the other one carries it (stateless anchor filter)
        ex("a", "ip link set eth0 down")
        check("4 anchor-a down: l -> w still opens through anchor-b",
              until(lambda: tcp("l", "w") and "am0l1" not in ex("l", f"ip -4 route get {LAN['w']}").stdout, 60),
              ex("l", f"ip -4 route get {LAN['w']}").stdout)
        check("4 ... and x stays closed through anchor-b", not tcp("x", "w") and not tcp("l", "x"))
        ex("a", "ip link set eth0 up")
        check("4 anchor-a back: l -> w through it again",
              until(lambda: "am0l1" in ex("l", f"ip -4 route get {LAN['w']}").stdout and tcp("l", "w"), 60),
              ex("l", f"ip -4 route get {LAN['w']}").stdout)

        # 5 the rule removed (on the other anchor), a rule by name
        r = ex("b", f"{AMRO} policy remove tag:office tag:nas")
        r2 = ex("b", f"{AMRO} policy allow site-x site-w")
        check("5 on anchor-b: remove tag:office tag:nas, allow site-x site-w", r.returncode == 0 and r2.returncode == 0,
              r.stdout + r.stderr + r2.stdout + r2.stderr)
        check("5 anchor-a takes version 3", until(lambda: pol("a").get("rev") == 3
                                                  and pol("a").get("pairs") == ["site-x -> site-w"], 30),
              json.dumps(pol("a")))
        check("5 site-w lets in exactly site-x", until(lambda: len(site_in("w") or []) == 2
                                                       and "192.168.83.0/24" in site_in("w"), 30), str(site_in("w")))
        check("5 x -> w opens", until(lambda: tcp("x", "w"), 30))
        mx = reach_matrix()
        check("5 l -> w closed again (ping and TCP)", mx[("l", "w")] == (False, False), str(mx[("l", "w")]))
        check("5 w -> x: no new TCP connection", not mx[("w", "x")][1])
        check("5 l <-> x closed", not any(mx[("l", "x")]) and not any(mx[("x", "l")]))
        check("5 no anchor dropped a sync or applied a bad table", not any(
            "nft refused" in ex(an, "cat /var/log/anchormesh.log").stdout
            or "malformed policy" in ex(an, "cat /var/log/anchormesh.log").stdout for an in ("a", "b")))
    finally:
        if fails and os.environ.get("KEEP"):
            print(f"KEEP: containers {TAG}-*")
        else:
            for c in NODES:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

print(f"\n{'FAIL' if fails else 'PASS'}: {len(fails)} failed")
sys.exit(1 if fails else 0)
