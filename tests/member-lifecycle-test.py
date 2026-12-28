#!/usr/bin/env python3
"""Member lifecycle (CONTRACT §7.7, "Member lifecycle"): removal and leave, tombstones in the sync between anchors,
lifetime and ghosts, an address or prefix change, stale routes.

    python3 tests/member-lifecycle-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/member-lifecycle-test.py   # offline part only

Offline (real state directories, WireGuard and `ip` stubbed): a tombstone removes the member on the other anchor and
an anchor that missed the removal does not bring it back; the removed key is refused at admission, the name is free
again; a lost join answer is answered again for the same request (the token is not lost), another key with that
token is refused; a newer record version wins on both anchors, an older one never reverts it; an address move keeps
the old link and address mapping for the grace and drops them after; a site learns its own new record; an address
clash between anchors is resolved by moving one member; lifetime: a ghost (never seen) and an expired member (not
seen for ttl) go under a tombstone, nothing goes in a round that did not merge the other anchors' times or while the
anchor sees nobody alive; last-seen times merge as a maximum.
Containers: anchors a, b (debian:trixie, babeld, `serve`), site-l (Debian, nft), site-w (OpenWrt 25.12, fw4), node g
(Debian), LAN of each site on a dummy interface, cluster routing babel.
  1 setup: LAN <-> LAN through Babel
  2 prefix change of site-w on anchor-b: the new LAN routed everywhere, the old one gone everywhere, site-w learns it
  3 address move of site-l on anchor-a: site-l takes the new address (old one gone from its links), both anchors serve
    the new link, LAN <-> LAN works, the old link and the old /32 go after the grace
  4 a ghost: g joins, its WireGuard never comes up — both anchors remove it after ghost_s (links gone)
  5 the name is free again: g joins as the same name with a new key; then g goes silent — expired after ttl_s on both
    anchors, its LAN route gone on site-l
  6 removal with a tombstone: anchor-b's service stopped, site-w removed on anchor-a, anchor-b back — it drops site-w,
    neither anchor brings it back over many sync rounds, site-l loses site-w's LAN
  7 leave: site-l leaves (both anchors bury it as `left`, its links, babeld, filter table and fence gone, the state is
    kept aside without keys); the removed site-w tears itself down with --force (fw4 sections of the agent gone)
Exit 0 - all PASS.
"""
import json
import os
import re
import secrets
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

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


ac.setup_locale({})
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]
NOW = 1_800_000_000
TMP = tempfile.mkdtemp(prefix="am-life-")
aj.apply_wg = lambda st, via=None: []          # no WireGuard here: only the state is tested
aj.local_nets = lambda st: []
_seq = iter(range(100))


def mk(me, members, role="anchor"):
    st = aj.State(os.path.join(TMP, f"{me}-{next(_seq)}"))
    st.cluster = {"v": 1, "id": "c0ffee", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820,
                  "join_port": 7946, "self": me, "routing": "babel", "members": json.loads(json.dumps(members))}
    st.save()
    st.write("cluster.key", aj.b64e(b"k" * 32) + "\n")
    return st


def anc(n, i, key):
    return {"name": n, "role": "anchor", "public_key": key, "address": f"10.99.0.{i}/32",
            "endpoint": f"192.0.2.{i}:51820", "join": f"192.0.2.{i}:7946", "added": NOW - 9000, "via": "a1"}


def site(n, i, key, pre):
    return {"name": n, "role": "site", "public_key": key, "address": f"10.99.0.{i}/32", "prefixes": pre,
            "added": NOW - 9000, "via": "a1"}


BASE = [anc("a1", 1, K[0]), anc("a2", 2, K[1]), site("s1", 3, K[2], ["192.168.81.0/24"]),
        site("s2", 4, K[3], ["192.168.82.0/24"])]


def answer(st, role="anchor"):
    """What `GET /v1/members` of st gives an anchor (the member list, tombstones, last-seen)."""
    st.load()
    return {"members": aj.public_members(st, role), "tombstones": st.cluster.get("tombstones", []),
            "seen": st.read_json("seen.json", {}) or {}}


def sync(dst, src_st, src_name):
    a = answer(src_st)
    with dst.locked():
        dst.load()
        ch = aj.merge(dst, a["members"], src_name, lambda *x: None, a["tombstones"])
        aj.seen_update(dst, a["seen"], NOW)
        if ch:
            dst.save()
    dst.load()
    return ch


def names(st):
    st.load()
    return sorted(m["name"] for m in st.members)


def request(st, name, key, ttl=600, now=NOW, nonce=None):
    token, p = aj.issue_token(st, "site", ttl, name, now=now)
    payload, pb, secret = aj.decode_token(token)
    body = {"token": pb, "name": name, "public_key": key, "ts": now, "nonce": nonce or secrets.token_hex(6),
            "prefixes": []}
    bs = json.dumps(body, sort_keys=True)
    return {"body": bs, "mac": aj.mac(secret, "req", bs.encode())}, secret


def refused(fn, code):
    try:
        fn()
    except aj.JoinError as e:
        return e.code == code
    return False


# ---------------------------------------------------------------------------------------------- offline
A, B = mk("a1", BASE), mk("a2", BASE)
t = aj.remove_member(A, "s1", now=NOW, log=lambda *x: None)
check("0 remove: tombstone (reason removed, by a1), s1 gone on a1",
      t["reason"] == "removed" and t["by"] == "a1" and names(A) == ["a1", "a2", "s2"], str(names(A)))
stale = answer(B)   # a2 has not heard of the removal yet: its list still has s1
check("0 sync: a2 takes the tombstone and drops s1", sync(B, A, "a1") and names(B) == ["a1", "a2", "s2"], str(names(B)))
with A.locked():
    A.load()
    aj.merge(A, stale["members"], "a2", lambda *x: None, [])
    A.save()
check("0 an anchor that missed the removal does not bring s1 back", names(A) == ["a1", "a2", "s2"], str(names(A)))
check("0 the tombstone travels on: a2 holds it too", K[2] in B.revoked())
req, _ = request(A, "s1", K[2])
check("0 admission refuses the removed key (key_revoked)", refused(lambda: aj.admit(A, req, now=NOW), "key_revoked"))
req, sec = request(A, "s1", K[4])
ans = aj.admit(A, req, now=NOW)
you = json.loads(ans["body"])["you"]
check("0 the name of a removed member is free again (new key)", you["name"] == "s1" and you["public_key"] == K[4])
ans2 = aj.admit(A, req, now=NOW + 5)
check("0 a lost answer: the same request is answered again (same member, valid answer MAC)",
      json.loads(ans2["body"])["you"] == you and ans2["mac"] == aj.mac(sec, "resp", ans2["body"].encode())
      and names(A).count("s1") == 1)
body = json.loads(req["body"])
body["public_key"] = K[5]
bs = json.dumps(body, sort_keys=True)
check("0 the spent token with another key is refused (token_used)",
      refused(lambda: aj.admit(A, {"body": bs, "mac": aj.mac(sec, "req", bs.encode())}, now=NOW), "token_used"))
check("0 a2 takes the new s1 (new key) after the tombstone of the old one", sync(B, A, "a1") and "s1" in names(B)
      and next(m for m in B.members if m["name"] == "s1")["public_key"] == K[4])

# versions
m = aj.update_member(A, "s2", prefixes=["192.168.83.0/24"], now=NOW, log=lambda *x: None)
check("0 prefix change: version 1 on a1", m["rev"] == 1 and m["prefixes"] == ["192.168.83.0/24"] and m["by"] == "a1")
old_b = answer(B)
sync(B, A, "a1")
s2b = next(x for x in B.members if x["name"] == "s2")
check("0 a2 takes the newer version", s2b["prefixes"] == ["192.168.83.0/24"] and s2b["rev"] == 1)
with A.locked():
    A.load()
    aj.merge(A, old_b["members"], "a2", lambda *x: None, [])
    A.save()
check("0 an older version never reverts it", next(x for x in A.members if x["name"] == "s2")["prefixes"]
      == ["192.168.83.0/24"])
aj.update_member(A, "s1", prefixes=["192.168.81.0/24"], now=NOW, log=lambda *x: None)
check("0 overlapping prefix of another site refused (prefix_taken)",
      refused(lambda: aj.update_member(A, "s2", prefixes=["192.168.81.0/25"], now=NOW, log=lambda *x: None),
              "prefix_taken"))
check("0 an anchor's address does not move", refused(lambda: aj.update_member(A, "a2", address="auto", now=NOW),
                                                     "move_anchor"))
check("0 an address of another member is refused",
      refused(lambda: aj.update_member(A, "s2", address="10.99.0.2", now=NOW), "address_taken"))
check("0 nothing changed - None", aj.update_member(A, "s2", prefixes=["192.168.83.0/24"], now=NOW) is None)

# address move
aj.set_lifetime(A, move_s=100)
m = aj.update_member(A, "s2", address="10.99.0.20", now=int(time.time()), log=lambda *x: None)
A.load()
check("0 address move: new address, the former one kept for the grace",
      m["address"] == "10.99.0.20/32" and m["prev"]["address"] == "10.99.0.4/32")
check("0 the moved site still speaks from its former address (member endpoints accept it)",
      (A.member_by_ip("10.99.0.4") or {}).get("name") == "s2" and (A.member_by_ip("10.99.0.20") or {}).get("name") == "s2")
lk = [x for x in ar.links(A) if x["name"] == "s2"]
check("0 the same link (am0l4, same port) lets the new and the former /32 in",
      [x["wg_if"] for x in lk] == ["am0l4"] and lk[0]["listen_port"] == 51824
      and lk[0]["peers"][0]["allowed_ips"][:2] == ["10.99.0.20/32", "10.99.0.4/32"], str(lk))
acc = ar.anchor_accept(A)
check("0 Babel accepts the new /32 and the prefixes on that link", acc.get("am0l4") == ["10.99.0.20/32", "192.168.83.0/24"],
      str(acc))
check("0 the former address is not handed out again during the grace", aj.allocate(A) != "10.99.0.4/32")
sync(B, A, "a1")
check("0 a2 takes the move (new address, grace)", next(x for x in B.members if x["name"] == "s2")["address"]
      == "10.99.0.20/32" and B.member_by_ip("10.99.0.4") is not None)
S = mk("s2", [anc("a1", 1, K[0]), anc("a2", 2, K[1]), site("s2", 4, K[3], ["192.168.82.0/24"])], role="site")
A.load()
you = next(x for x in A.members if x["name"] == "s2")
check("0 the site learns its own new record (address, prefixes, link number)", aj.merge_self(S, you, lambda *x: None)
      and S.self_member()["address"] == "10.99.0.20/32" and S.self_member()["prefixes"] == ["192.168.83.0/24"]
      and ar.link_if(S, S.anchors()[0]) == "am0l1" and ar.ll(S) == "fe80::4/64"
      and ar.link_port(S, S.anchors()[0], S.self_member()) == 51824)
check("0 an older own record is not taken", not aj.merge_self(S, dict(you, rev=0, address="10.99.0.9/32"), lambda *x: None))
check("0 a foreign record (another key) is not taken",
      not aj.merge_self(S, dict(you, public_key=K[6], rev=9), lambda *x: None))
aj.expire(A, synced=1, now=int(time.time()) + 200, log=lambda *x: None)
A.load()
lk = [x for x in ar.links(A) if x["name"] == "s2"]
check("0 after the grace the former /32 and its mapping go; the link stays",
      A.member_by_ip("10.99.0.4", time.time() + 200) is None and [x["wg_if"] for x in lk] == ["am0l4"]
      and "10.99.0.4/32" not in lk[0]["peers"][0]["allowed_ips"]
      and "prev" not in next(x for x in A.members if x["name"] == "s2"))
check("0 the link number stays reserved: its address is not handed out", aj.allocate(A) != "10.99.0.4/32")
check("0 a move to the reserved number of another link is refused",
      refused(lambda: aj.update_member(A, "s1", address="10.99.0.4", now=NOW), "address_taken"))

# address clash between anchors (two admissions of one address) resolved by a move
C, D = mk("a1", BASE[:2] + [site("x1", 7, K[7], [])]), mk("a2", BASE[:2] + [site("x2", 7, K[8], [])])
sync(D, C, "a1")
check("0 clash: a2 refuses x1 (address of x2)", "x1" not in names(D))
aj.remove_member(C, "x1", now=NOW, log=lambda *x: None)
sync(D, C, "a1")
sync(C, D, "a2")
check("0 the clash is resolved by removing x1 on a1: both keep x2, x1 nowhere (it joins again)",
      names(C) == names(D) == ["a1", "a2", "x2"], f"{names(C)} {names(D)}")

# lifetime
E = mk("a1", BASE[:1] + [site("g1", 5, K[9], []), site("l1", 6, K[10], []), site("t1", 8, K[11], [])])
E.load()
for m in E.members:
    m["added"] = NOW - 30
E.save()
aj.set_lifetime(E, ttl_s=50, ghost_s=60)
with E.locked():
    E.load()
    aj.seen_update(E, {K[10]: NOW - 10, K[11]: NOW - 5}, NOW)
check("0 lifetime: nothing before ghost_s / ttl_s", aj.expire(E, now=NOW, log=lambda *x: None) == [])
check("0 last-seen merges as a maximum", aj.seen_update(E, {K[11]: NOW - 30}, NOW)[K[11]] == NOW - 5)
gone = aj.expire(E, now=NOW + 40, log=lambda *x: None)
E.load()
check("0 a ghost (never seen) goes after ghost_s, under a tombstone",
      gone == ["g1"] and any(t["reason"] == "ghost" and t["name"] == "g1" for t in E.cluster["tombstones"]), str(gone))
with E.locked():
    E.load()
    aj.seen_update(E, {K[11]: NOW + 100}, NOW + 100)
gone = aj.expire(E, now=NOW + 101, log=lambda *x: None)
check("0 not seen for ttl_s: expired (the other member alive)", gone == ["l1"], str(gone))
gone = aj.expire(E, now=NOW + 100 + aj.LIVE_S + 60, log=lambda *x: None)
check("0 nobody alive (the anchor is cut off): nobody expired", gone == [], str(gone))
F = mk("a1", BASE[:2] + [site("g2", 5, K[12], [])])
aj.set_lifetime(F, ghost_s=10)
with F.locked():
    F.load()
    aj.seen_update(F, {K[1]: NOW + 90}, NOW + 90)   # anchor a2 is seen, the site never
check("0 other anchors: no expiry in a round that merged nobody's times",
      aj.expire(F, synced=0, now=NOW + 100, log=lambda *x: None) == [])
check("0 ... and with a merged round the ghost goes", aj.expire(F, synced=1, now=NOW + 100, log=lambda *x: None) == ["g2"])
check("0 tombstones are pruned after TOMB_KEEP_S",
      aj.expire(F, synced=1, now=NOW + aj.TOMB_KEEP_S + 200, log=lambda *x: None) == []
      and not F.load().cluster.get("tombstones"))
G = mk("a2", BASE)
with G.locked():
    G.load()
    aj.merge(G, [], "a1", lambda *x: None, [{"name": "a2", "role": "anchor", "public_key": K[1],
                                              "address": "10.99.0.2/32", "removed": NOW, "by": "a1",
                                              "reason": "removed"}])
    G.save()
check("0 an anchor that learns its own tombstone stays in its list, marked removed, admits nobody",
      "a2" in names(G) and G.cluster.get("removed", {}).get("by") == "a1"
      and refused(lambda: aj.admit(G, request(G, "zz", K[5])[0], now=NOW), "self_removed"))
check("0 an invalid tombstone is skipped", not aj.merge_tombs(A, [{"name": "s2", "public_key": "x"}], "a2",
                                                              lambda *x: None))
Sx = mk("s9", BASE[:2] + [site("s9", 9, K[5], [])], role="site")
with Sx.locked():
    Sx.load()
    aj.merge(Sx, [], "a1", lambda *x: None, [dict(t, role="site", name="s1", public_key=K[2]),
                                              {"name": "a2", "role": "anchor", "public_key": K[1],
                                               "address": "10.99.0.2/32", "removed": NOW, "by": "a1",
                                               "reason": "removed"}])
    Sx.save()
check("0 a site drops a removed anchor, ignores other sites' tombstones",
      names(Sx) == ["a1", "s9"] and Sx.revoked() == {K[1]}, str(names(Sx)))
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
IMG_L = "anchormesh-babel:trixie"   # the same images as the demo and site-routing-test
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld "
        "&& rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-babel:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full babeld\n")
TAG = f"amlc{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NODES = {"a": IMG_L, "b": IMG_L, "l": IMG_L, "w": IMG_W, "g": IMG_L}
LAN = {"l": "192.168.81.1", "w": "192.168.82.1", "g": "192.168.84.1"}
SERVE = f"{AMRO} serve --sync-s 3 >>/var/log/anchormesh.log 2>&1"


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D_ + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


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


def babel_routes(c):
    return ex(c, "ip -4 route show proto babel").stdout


def cl(c):
    try:
        return json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout)
    except ValueError:
        return {}


def mnames(c):
    return sorted(m["name"] for m in cl(c).get("members", []))


def tomb(c, name):
    return [t["reason"] for t in cl(c).get("tombstones", []) if t["name"] == name]


def links(c):
    return set(re.findall(r"\b(am0l\d+)\b", ex(c, "ip -o link show type wireguard").stdout))


def addrs(c, ifc):
    return re.findall(r"inet (\S+)", ex(c, f"ip -4 -o address show dev {ifc}").stdout)


def agent(c):
    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", f"{AM} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")


def join_site(c, name, pre):
    tok = ex("a", f"{AMRO} token site --name {name} --ttl 10m" + (f" --prefix {pre}" if pre else "")).stdout.strip()
    return ex(c, f"{AM} join '{tok}' --name {name}" + (f" --prefix {pre}" if pre else ""), timeout=90)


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
        r = ex("a", f"{AMRO} policy allow '*' '*'")   # policy between sites: closed by default, this test routes LAN <-> LAN
        check("1 policy between sites: every site to every site (anchor-a)", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", SERVE)
        time.sleep(1)
        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 10m").stdout.strip()
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {ipb}:51820 --cost 64", timeout=90)
        check("1 anchor-b joins", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", SERVE)
        for c in ("l", "w", "g"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh on {c}", r.returncode == 0, r.stdout + r.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
        for c in ("l", "w"):
            r = join_site(c, f"site-{c}", f"{LAN[c].rsplit('.', 1)[0]}.0/24")
            check(f"1 site-{c} joins", r.returncode == 0, r.stdout + r.stderr)
            agent(c)
        for c, o in (("l", "w"), ("w", "l")):
            check(f"1 LAN {c} -> LAN {o} through Babel", until(lambda: ping(c, LAN[o], LAN[c]), 60),
                  babel_routes(c))
        for an in ("a", "b"):
            r = ex(an, f"{AMRO} lifetime --ttl 25s --ghost 20s --move 40s")
            check(f"1 lifetime on anchor-{an} (ttl 25 s, ghost 20 s, move 40 s)", r.returncode == 0, r.stdout + r.stderr)

        # 2 prefix change of site-w on anchor-b
        ex("w", "ip address add 192.168.83.1/24 dev lan0")
        r = ex("b", f"{AMRO} member site-w --prefix 192.168.83.0/24")
        check("2 member site-w --prefix on anchor-b", r.returncode == 0, r.stdout + r.stderr)
        check("2 site-w learns its new prefixes", until(lambda: [m.get("prefixes") for m in cl("w")["members"]
                                                                 if m["name"] == "site-w"] == [["192.168.83.0/24"]], 30),
              str(cl("w").get("members")))
        check("2 anchor-a takes the new version", until(lambda: [m.get("prefixes") for m in cl("a")["members"]
                                                                 if m["name"] == "site-w"] == [["192.168.83.0/24"]], 30))
        for c in ("a", "b", "l"):
            check(f"2 {c}: new LAN 192.168.83.0/24 via Babel, old 192.168.82.0/24 gone",
                  until(lambda: "192.168.83.0/24" in babel_routes(c) and "192.168.82.0/24" not in babel_routes(c), 40),
                  babel_routes(c))
        check("2 LAN l -> new LAN of w", until(lambda: ping("l", "192.168.83.1", LAN["l"]), 30))
        check("2 the old LAN of w is not routed from l any more", not ping("l", LAN["w"], LAN["l"]))

        if os.environ.get('STOP') == '3':
            raise SystemExit(0)
        # 3 address move of site-l on anchor-a
        old_l = [m["address"] for m in cl("a")["members"] if m["name"] == "site-l"][0]
        n_old = old_l.split(".")[-1].split("/")[0]
        r = ex("a", f"{AMRO} member site-l --address 10.99.0.20")
        check("3 member site-l --address 10.99.0.20 on anchor-a", r.returncode == 0, r.stdout + r.stderr)
        check("3 site-l takes the new address; the former one leaves its links",
              until(lambda: addrs("l", "am0l1") == ["10.99.0.20/32"] and addrs("l", "am0l2") == ["10.99.0.20/32"], 40),
              f"am0l1={addrs('l', 'am0l1')} am0l2={addrs('l', 'am0l2')}")
        def aips(c, ifc):
            return ex(c, f"wg show {ifc} allowed-ips").stdout
        for an in ("a", "b"):
            check(f"3 anchor-{an}: the same link am0l{n_old} lets the new /32 in (and the former one for the grace)",
                  until(lambda: "10.99.0.20/32" in aips(an, f"am0l{n_old}") and links(an) >= {f"am0l{n_old}"}
                        and "am0l20" not in links(an), 30), aips(an, f"am0l{n_old}") + str(links(an)))
        for c, o, dst in (("l", "w", "192.168.83.1"), ("w", "l", LAN["l"])):
            src = LAN[c] if c == "l" else "192.168.83.1"
            check(f"3 LAN {c} -> LAN {o} after the move", until(lambda: ping(c, dst, src), 40), babel_routes(c))
        check("3 site-w routes the new /32 of site-l", until(lambda: "10.99.0.20 " in babel_routes("w"), 30),
              babel_routes("w"))
        for an in ("a", "b"):
            check(f"3 anchor-{an}: after the grace the former /32 leaves the link, the link stays",
                  until(lambda: f"10.99.0.{n_old}/32" not in aips(an, f"am0l{n_old}")
                        and "10.99.0.20/32" in aips(an, f"am0l{n_old}"), 80), aips(an, f"am0l{n_old}"))
        check(f"3 site-w: the old /32 10.99.0.{n_old} no longer routed",
              until(lambda: f"10.99.0.{n_old} " not in babel_routes("w"), 30), babel_routes("w"))
        check("3 LAN w -> LAN l after the grace", ping("w", LAN["l"], "192.168.83.1"))

        if os.environ.get('STOP') == '4':
            raise SystemExit(0)
        # 4 a ghost: g joins, its WireGuard never comes up
        ex("g", "nft add table inet cut && nft add chain inet cut out '{ type filter hook output priority 0; policy accept; }'"
                " && nft add rule inet cut out udp dport != 53 drop")
        r = join_site("g", "site-g", "192.168.84.0/24")
        check("4 g joins as site-g (its carrier UDP is cut: never seen)", r.returncode == 0, r.stdout + r.stderr)
        n_g = [m["address"] for m in cl("g")["members"] if m["name"] == "site-g"][0].split(".")[-1].split("/")[0]
        for an in ("a", "b"):
            check(f"4 anchor-{an} has site-g", until(lambda: "site-g" in mnames(an), 20), str(mnames(an)))
        for an in ("a", "b"):
            check(f"4 anchor-{an}: the ghost goes after ghost_s (tombstone ghost), its link gone",
                  until(lambda: "site-g" not in mnames(an) and tomb(an, "site-g") == ["ghost"]
                        and f"am0l{n_g}" not in links(an), 60), f"{mnames(an)} {tomb(an, 'site-g')} {links(an)}")
        check("4 the live members stay", mnames("a") == ["anchor-a", "anchor-b", "site-l", "site-w"], str(mnames("a")))

        if os.environ.get('STOP') == '5':
            raise SystemExit(0)
        # 5 the name is free again; then silence -> expired
        ex("g", f"nft delete table inet cut; for i in $(ip -o link show type wireguard | cut -d: -f2); do ip link del $i; done;"
                "rm -rf /etc/anchormesh")
        r = join_site("g", "site-g", "192.168.84.0/24")
        check("5 site-g joins again under the same name with a new key", r.returncode == 0, r.stdout + r.stderr)
        agent("g")
        check("5 site-l routes site-g's LAN", until(lambda: "192.168.84.0/24" in babel_routes("l"), 40), babel_routes("l"))
        check("5 LAN l -> LAN g", until(lambda: ping("l", LAN["g"], LAN["l"]), 30))
        pkill("g", "anchormesh agent")
        ex("g", "kill $(cat /etc/anchormesh/babeld.pid) 2>/dev/null;"
                "nft add table inet cut && nft add chain inet cut out '{ type filter hook output priority 0; policy accept; }'"
                " && nft add rule inet cut out udp dport != 53 drop")
        for an in ("a", "b"):
            check(f"5 anchor-{an}: silent site-g expired after ttl_s (tombstone expired)",
                  until(lambda: "site-g" not in mnames(an) and "expired" in tomb(an, "site-g"), 70),
                  f"{mnames(an)} {tomb(an, 'site-g')}")
        check("5 site-l: site-g's LAN route gone", until(lambda: "192.168.84.0/24" not in babel_routes("l"), 30),
              babel_routes("l"))
        check("5 the live members stay", mnames("b") == ["anchor-a", "anchor-b", "site-l", "site-w"], str(mnames("b")))

        if os.environ.get('STOP') == '6':
            raise SystemExit(0)
        # 6 removal while anchor-b does not listen: the tombstone keeps it removed
        pkill("b", "anchormesh serve")
        time.sleep(2)
        r = ex("a", f"{AMRO} remove site-w")
        check("6 remove site-w on anchor-a (anchor-b's service down)", r.returncode == 0, r.stdout + r.stderr)
        check("6 anchor-b (not listening) still lists site-w", "site-w" in mnames("b"))
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", SERVE)
        check("6 anchor-b back: takes the tombstone, drops site-w",
              until(lambda: "site-w" not in mnames("b") and tomb("b", "site-w") == ["removed"], 30), str(mnames("b")))
        back = []
        for _ in range(8):   # many sync rounds of both anchors (3 s)
            time.sleep(2)
            back += [an for an in ("a", "b") if "site-w" in mnames(an)]
        check("6 site-w never comes back on either anchor over ~16 s of sync", not back, str(back))
        for an in ("a", "b"):
            check(f"6 anchor-{an}: site-w's link gone", until(lambda: "am0l4" not in links(an), 20), str(links(an)))
        check("6 site-l: site-w's LAN gone", until(lambda: "192.168.83.0/24" not in babel_routes("l"), 30),
              babel_routes("l"))

        if os.environ.get('STOP') == '7':
            raise SystemExit(0)
        # 7 leave
        pkill("l", "anchormesh agent")   # the agent service is stopped by leave itself (no service here)
        r = ex("l", f"{AM} leave", timeout=90)
        check("7 site-l leaves", r.returncode == 0, r.stdout + r.stderr)
        for an in ("a", "b"):
            check(f"7 anchor-{an}: site-l buried as left, its link am0l{n_old} gone",
                  until(lambda: "site-l" not in mnames(an) and tomb(an, "site-l") == ["left"]
                        and f"am0l{n_old}" not in links(an), 30), f"{mnames(an)} {tomb(an, 'site-l')} {links(an)}")
        check("7 site-l: no links, no babeld, no filter/fence tables",
              not links("l") and ex("l", "pgrep babeld").returncode != 0
              and ex("l", "nft list table inet anchormesh_site").returncode != 0
              and ex("l", "nft list table inet anchormesh_fence").returncode != 0, ex("l", "ip -o link; nft list tables").stdout)
        check("7 site-l: state kept aside without keys",
              ex("l", "ls -d /etc/anchormesh.left-* && ! test -e /etc/anchormesh && ! ls /etc/anchormesh.left-*/wg.key").returncode == 0)
        check("7 the anchors keep only each other", mnames("a") == ["anchor-a", "anchor-b"] == mnames("b"),
              f"{mnames('a')} {mnames('b')}")
        pkill("w", "anchormesh agent")
        check("7 removed site-w: leave without --force is refused (no anchor hears it)",
              ex("w", f"{AM} leave", timeout=90).returncode != 0)
        had = ex("w", "uci -q get firewall.anchormesh.name").returncode == 0
        r = ex("w", f"{AM} leave --force", timeout=90)
        check("7 site-w (OpenWrt): leave --force tears it down: links and fw4 sections of the agent gone",
              had and r.returncode == 0 and not links("w")
              and ex("w", "uci -q get firewall.anchormesh.name").returncode != 0
              and "anchormesh" not in ex("w", "uci show firewall | grep -o 'firewall\\.anchormesh[a-z_]*' ").stdout,
              r.stdout + r.stderr + ex("w", "uci show firewall | grep anchormesh").stdout)
    finally:
        if os.environ.get("KEEP") != "1":
            for c in NODES:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
sys.exit(1 if fails else 0)
