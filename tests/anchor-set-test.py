#!/usr/bin/env python3
"""Trusted anchor set (CONTRACT §7.7, "Trusted anchor set"): the signed versioned document pinning the anchors
the sites use.

    python3 tests/anchor-set-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/anchor-set-test.py   # offline part only

Offline (real state directories, WireGuard and `ip` stubbed):
  1 approve makes a signed document (rev 1, then rev 2); it merges to an anchor (signature verified with the
    cluster key) and to a site (no key: the anchor's answer is trusted, as the member list is); a site with no
    document trusts every anchor of the member list (legacy), a site with a document — only the pinned ones
    (links and, in a static cluster, peers)
  2 forgery: a changed document without a re-sign, a re-signed one under a wrong key, another cluster's id and
    another cluster key generation are all refused on an anchor; an older version is never taken
  3 approve of a third anchor adds it to the working set of a site; revoke takes the second out; the last entry
    is refused (trust_last); an anchor removed with a tombstone leaves the working set with its membership, no
    new document needed; drop returns the cluster to legacy trust
  4 the working set follows a key rotation (the pin is the key: a rotated anchor is stale until approved again)
Containers (debian:trixie, babeld, `serve`): anchors a, b, c, sites l, w with LANs, cluster routing babel:
  1 LAN <-> LAN through the anchors, no document (legacy trust)
  2 a document pins anchor-a and anchor-b: it reaches the sites by sync, the links stay as they were
  3 anchor-c joins the cluster (member of every list) but is not in the document: the sites build no link to it,
    do not sync with it and do not report to it; LAN <-> LAN keeps working
  4 approve anchor-c: the sites build its link in the next sync rounds, no agent restart; it answers probes
  5 revoke anchor-b, then `remove anchor-b` (tombstone): its links go everywhere, LAN <-> LAN keeps working
    through the remaining anchors
  6 revoke anchor-c: degradation to one anchor, LAN <-> LAN keeps working; `anchor-set drop --yes` returns the
    cluster to legacy trust (the document gone on the sites, the legacy warning in the agent log)
Exit 0 - all PASS.
"""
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
import anchor_trust as at  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


ac.setup_locale({})
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]
NOW = 1_800_000_000
TMP = tempfile.mkdtemp(prefix="am-trust-")
aj.apply_wg = lambda st, via=None: []          # no WireGuard here: only the state is tested
aj.local_nets = lambda st: []
_seq = iter(range(100))


def mk(me, members, role="anchor", key=True, routing="babel"):
    st = aj.State(os.path.join(TMP, f"{me}-{next(_seq)}"))
    st.cluster = {"v": 1, "id": "c0ffee", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820,
                  "join_port": 7946, "self": me, "routing": routing, "members": json.loads(json.dumps(members))}
    st.save()
    if key:
        st.write("cluster.key", aj.b64e(b"k" * 32) + "\n")
    return st


def anc(n, i, key):
    return {"name": n, "role": "anchor", "public_key": key, "address": f"10.99.0.{i}/32",
            "endpoint": f"192.0.2.{i}:51820", "join": f"192.0.2.{i}:7946", "added": NOW - 9000, "via": "a1"}


def site(n, i, key, pre):
    return {"name": n, "role": "site", "public_key": key, "address": f"10.99.0.{i}/32", "prefixes": pre,
            "added": NOW - 9000, "via": "a1"}


BASE = [anc("a1", 1, K[0]), anc("a2", 2, K[1]), anc("a3", 3, K[2]), site("s1", 4, K[3], ["192.168.81.0/24"])]
NOLOG = lambda *x: None  # noqa: E731


def sync_doc(dst, d, src="a1"):
    """The sync merge of a document (the caller saves, as sync_once does)."""
    with dst.locked():
        dst.load()
        ch = at.merge(dst, d, src, NOLOG)
        if ch:
            dst.save()
    dst.load()
    return ch


def sync_notice(dst, n, src="a1"):
    """The sync merge of a drop notice (the caller saves, as sync_once does)."""
    with dst.locked():
        dst.load()
        ch = at.merge_notice(dst, n, src, NOLOG)
        if ch:
            dst.save()
    dst.load()
    return ch


def eff(st):
    return [m["name"] for m in at.effective(st)]


def refused(fn, code):
    try:
        fn()
    except aj.JoinError as e:
        return e.code == code
    return False


# ---------------------------------------------------------------------------------------------- offline
# 1 the document, its merge, the working set
A = mk("a1", BASE)
logs = []
d1 = at.approve(A, "a1", now=NOW, log=logs.append)
check("1 approve: a signed document rev 1 (HMAC of the canonical body, cluster key generation 0)",
      d1["rev"] == 1 and d1["kg"] == 0 and d1["c"] == "c0ffee" and len(d1["anchors"]) == 1
      and at.valid(d1, A) and d1["sig"] == at.signature(A, d1))
d2 = at.approve(A, "a2", now=NOW + 1, log=logs.append)
check("1 approve of a second anchor: rev 2, both pinned, entries carry name/key/address/endpoint",
      d2["rev"] == 2 and [e["name"] for e in d2["anchors"]] == ["a1", "a2"]
      and d2["anchors"][0]["key"] == at.key_fp(K[0]) and d2["anchors"][0]["endpoint"] == "192.0.2.1:51820")
S = mk("s1", BASE, role="site", key=False)
check("1 no document: the site trusts every anchor of the member list (legacy)", eff(S) == ["a1", "a2", "a3"])
check("1 the document merges to a site (no cluster key: the anchor answer is trusted)", sync_doc(S, d2))
check("1 with a document the site uses only the pinned anchors (a3 ignored)", eff(S) == ["a1", "a2"])
check("1 babel: link interfaces only to the pinned anchors", [x["name"] for x in ar.links(S)] == ["a1", "a2"])
conf = ar.site_babeld_conf(S, [])
check("1 babeld of the site: interfaces only of the pinned anchors",
      "interface am0l1 " in conf and "interface am0l2 " in conf and "am0l3" not in conf, conf)
ST = mk("s1", BASE, role="site", key=False, routing="static")
check("1 static: without a document the site peers with every anchor",
      [p["name"] for p in aj.peer_view(ST)] == ["a1", "a2", "a3"])
sync_doc(ST, d2)
check("1 static: with a document the site peers only with the pinned anchors",
      [p["name"] for p in aj.peer_view(ST)] == ["a1", "a2"])
B = mk("a2", BASE)
check("1 the document merges to an anchor (its signature verifies with the cluster key)", sync_doc(B, d2))
check("1 an anchor is not limited by the document between anchors", eff(B) == ["a1", "a2", "a3"])

# 2 forgery and versioning
import copy  # noqa: E402
bad = copy.deepcopy(d2)
bad["rev"], bad["anchors"] = 3, [at.entry(BASE[2])]
check("2 forgery: a changed document without a re-sign is refused", not sync_doc(B, bad))
bad2 = copy.deepcopy(d2)
bad2["rev"] = 3
check("2 forgery: a version bump without a re-sign is refused", not sync_doc(B, bad2))
check("2 the held document is unchanged", at.doc(B)["rev"] == 2)
forged = copy.deepcopy(d2)
forged["rev"] = 9
forged["sig"] = "0" * 64
check("2 forgery: a made-up signature is refused", not sync_doc(B, forged))
other = mk("a9", BASE)   # another key holder: same scheme, another cluster key
other.write("cluster.key", aj.b64e(b"x" * 32) + "\n")
badk = copy.deepcopy(d2)
badk["rev"], badk["kg"] = 9, 0
badk["sig"] = at.signature(other, badk)
check("2 forgery: signed under a wrong cluster key is refused", not sync_doc(B, badk))
badc = copy.deepcopy(d2)
badc["rev"], badc["c"] = 9, "deadbeef"
badc["sig"] = at.signature(B, badc)
check("2 another cluster's document (even signed) is refused", not sync_doc(B, badc))
badg = copy.deepcopy(d2)
badg["rev"], badg["kg"] = 9, 7
badg["sig"] = at.signature(B, badg)
check("2 a document of another cluster key generation is refused", not sync_doc(B, badg))
check("2 an older version is never taken", not sync_doc(B, d1) and at.doc(B)["rev"] == 2)
mal = dict(d2, anchors=[])
check("2 an empty anchor set is not a document", not at.valid(mal, B) and not sync_doc(B, mal))
check("2 an anchor without the cluster key yet takes nothing",
      not sync_doc(mk("a2", BASE, key=False), d2))

# 3 changes and the tombstone
d3 = at.approve(A, "a3", now=NOW + 2, log=logs.append)
check("3 approve of the third anchor: rev 3", d3["rev"] == 3 and sync_doc(S, d3) and eff(S) == ["a1", "a2", "a3"])
d4 = at.revoke(A, "a2", now=NOW + 3, log=logs.append)
check("3 revoke: rev 4, the second anchor leaves the working set",
      d4["rev"] == 4 and sync_doc(S, d4) and eff(S) == ["a1", "a3"])
check("3 revoke of a name not in the document: nothing changed", at.revoke(A, "zz", now=NOW + 3, log=NOLOG) is None)
d5 = at.revoke(A, "a1", now=NOW + 4, log=logs.append)
check("3 revoking down to one entry works", d5["anchors"][0]["name"] == "a3")
check("3 revoking the last entry is refused (trust_last)", refused(lambda: at.revoke(A, "a3", now=NOW + 5, log=NOLOG),
                                                                   "trust_last"))
check("3 approve of a site is refused (trust_not_anchor)",
      refused(lambda: at.approve(A, "s1", now=NOW + 5, log=NOLOG), "trust_not_anchor"))
aj.remove_member(A, "a3", now=NOW + 6, log=NOLOG)
A.load()
with S.locked():   # the round of sync: the tombstone kills the membership, the document (rev 5) rides along
    S.load()
    ch = aj.merge(S, list(A.members), "a1", NOLOG, A.cluster.get("tombstones", []))
    ch = at.merge(S, at.answer(A), "a1", NOLOG) or ch
    if ch:
        S.save()
S.load()
check("3 an anchor removed with a tombstone leaves the working set with its membership (no new document needed)",
      eff(S) == [] and at.doc(S)["anchors"][0]["name"] == "a3", eff(S))
check("3 the entry stays in the document as inactive (absent)",
      at.entry_status(S, at.doc(S)["anchors"][0]) == "absent")
d6 = at.approve(A, "a1", now=NOW + 7, log=logs.append)
check("3 a re-approval after the removal: the site works with a1", sync_doc(S, d6) and eff(S) == ["a1"])
at.drop(A, log=logs.append)
check("3 drop: the document is gone on the anchor, a signed notice with the next version stays",
      at.doc(A) is None and at.notice(A) is not None and at.notice(A)["rev"] == 7
      and at.valid_notice(at.notice(A)) and at.notice(A)["sig"] == at.drop_signature(A, at.notice(A)))
check("3 the notice travels by sync: the document goes on the other anchor too",
      at.doc(B) is not None and sync_notice(B, at.answer_notice(A)) and at.doc(B.load()) is None
      and at.notice(B)["rev"] == 7)
check("3 no version the notice supersedes comes back", not sync_doc(B, d6) and at.doc(B) is None)
check("3 a forged notice is refused", not sync_notice(B, dict(at.answer_notice(A), rev=9)))
d7n = at.approve(A, "a1", now=NOW + 9, log=logs.append)
check("3 a document issued after the drop beats the notice (rev 8)",
      d7n["rev"] == 8 and sync_doc(B, d7n) and at.doc(B)["rev"] == 8)
at.drop(A, now=NOW + 10, log=logs.append)   # the cluster of the next checks: no document again
check("3 drop again: the document is gone on the anchor", at.doc(A) is None)
S2 = mk("s1", BASE, role="site", key=False)   # another state of the same site: no document learnt yet
check("3 without a document the trust is the member list again (legacy)", eff(S2) == ["a1", "a2", "a3"])
check("3 drop with no document is refused (trust_no_doc)", refused(lambda: at.drop(A, log=NOLOG), "trust_no_doc"))

# 4 the pin is the key
v = at.show(B)
check("4 show: signature ok, the pinned anchors live",
      v["document"]["signature"] == "ok" and all(e["status"] == "live" for e in v["document"]["anchors"]))
B.load()
next(x for x in B.members if x["name"] == "a1")["public_key"] = K[9]   # a rotation: same member, a new key
check("4 a rotated key makes the entry stale (it matches name and key)",
      at.entry_status(B, at.doc(B)["anchors"][0]) == "stale")

# log lines of a site
nlog = []
at.note(S2, nlog.append)
check("4 no document: the legacy warning is said (once an hour)", any("legacy" in s for s in nlog), nlog)
nlog = []
at.note(S2, nlog.append)
check("4 ... and not repeated at once", not nlog)
nlog = []
at.note(S, nlog.append)
check("4 anchors of the member list outside the document are named with the reason",
      any("a2" in s and "outside the document" in s for s in nlog), nlog)
check("4 ... said once per change", not (lambda x: (at.note(S, x.append), x)[1])([]))
nlog = []
at.note(A, nlog.append)
check("4 an anchor logs nothing about the trust of sites", not nlog)

# CLI on the state directories (ANCHOR_SITE= pins the English catalog, as the containers do)
import subprocess  # noqa: E402
env = dict(os.environ, ANCHORMESH_STATE=A.dir, ANCHOR_SITE="")
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "show"],
                   capture_output=True, text=True, env=env)
check("4 CLI show: no document (legacy)", r.returncode == 0 and "no document" in r.stdout, r.stdout + r.stderr)
d7 = at.approve(A, "a1", now=NOW + 8, log=logs.append)
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "show", "--json"],
                   capture_output=True, text=True, env=env)
j = json.loads(r.stdout) if r.returncode == 0 else {}
check("4 CLI show --json: the document, the signature verified",
      j.get("document", {}).get("rev") == d7["rev"] and j["document"]["signature"] == "ok", r.stdout + r.stderr)
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "approve", "a2"],
                   capture_output=True, text=True, env=env)
check("4 CLI approve", r.returncode == 0 and "a2" in r.stdout, r.stdout + r.stderr)
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "revoke"],
                   capture_output=True, text=True, env=env)
check("4 CLI revoke without a name: usage", r.returncode == 2, r.stdout + r.stderr)
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "drop"],
                   capture_output=True, text=True, env=env)
check("4 CLI drop without --yes: usage", r.returncode == 2, r.stdout + r.stderr)
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "drop", "--yes"],
                   capture_output=True, text=True, env=env)
check("4 CLI drop --yes", r.returncode == 0 and at.doc(A.load()) is None, r.stdout + r.stderr)
env2 = dict(os.environ, ANCHORMESH_STATE=S.dir, ANCHOR_SITE="")
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "approve", "a1"],
                   capture_output=True, text=True, env=env2)
check("4 CLI approve on a site is refused (not an anchor)", r.returncode == 1 and "not_anchor" in r.stderr,
      r.stdout + r.stderr)
r = subprocess.run(["python3", os.path.join(ROOT, "bin/anchormesh"), "anchor-set", "show"],
                   capture_output=True, text=True, env=env2)
check("4 CLI show on a site: the document, 'not verified here'",
      r.returncode == 0 and "a1" in r.stdout and "no cluster key" in r.stdout, r.stdout + r.stderr)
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
IMG = "anchormesh-babel:trixie"   # the same image as member-lifecycle-test
DF = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
      "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld "
      "&& rm -rf /var/lib/apt/lists/*\n")
TAG = f"amts{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NODES = {"a": IMG, "b": IMG, "c": IMG, "l": IMG, "w": IMG}
LAN = {"l": "192.168.81.1", "w": "192.168.82.1"}
SERVE = f"{AMRO} serve --sync-s 3 >>/var/log/anchormesh.log 2>&1"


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


def babel_routes(c):
    return ex(c, "ip -4 route show proto babel").stdout


def cl(c):
    try:
        return json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout)
    except ValueError:
        return {}


def links(c):
    return set(re.findall(r"\b(am0l\d+)\b", ex(c, "ip -o link show type wireguard").stdout))


def doc_of(c):
    return cl(c).get("anchorset")


def doc_rev(c):
    d = doc_of(c)
    return d and d.get("rev")


def join_anchor(c, name):
    t = ex("a", f"{AMRO} token anchor --name {name} --ttl 10m").stdout.strip()
    return ex(c, f"{AMRO} join '{t}' --name {name} --endpoint {ip_of(c)}:51820", timeout=90)


def join_site(c, name, pre):
    t = ex("a", f"{AMRO} token site --name {name} --ttl 10m --prefix {pre}").stdout.strip()
    return ex(c, f"{AM} join '{t}' --name {name} --prefix {pre}", timeout=90)


def agent(c):
    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", f"{AM} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")


if D_ is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
else:
    try:
        b = subprocess.run(D_ + ["build", "-q", "-t", IMG, "-"], input=DF, capture_output=True, text=True, timeout=900)
        check("1 image", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", "--internal", NET)
        for c, img in NODES.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.ip_forward=1", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{ROOT}:/opt/anchormesh:ro", img, "sleep", "1000000")
            check(f"1 container {c} started", r.returncode == 0, r.stderr)
        ipa = ip_of("a")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24")
        check("1 init anchor-a", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} policy allow '*' '*'")
        check("1 policy between sites: every site to every site", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", SERVE)
        time.sleep(1)
        r = join_anchor("b", "anchor-b")
        check("1 anchor-b joins", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", SERVE)
        for c in ("l", "w"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh on {c}", r.returncode == 0, r.stdout + r.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
            r = join_site(c, f"site-{c}", f"{LAN[c].rsplit('.', 1)[0]}.0/24")
            check(f"1 site-{c} joins", r.returncode == 0, r.stdout + r.stderr)
            agent(c)
        for c, o in (("l", "w"), ("w", "l")):
            check(f"1 LAN {c} -> LAN {o} through the anchors (legacy trust, no document)",
                  until(lambda: ping(c, LAN[o], LAN[c]), 60), babel_routes(c))
        check("1 no document anywhere (legacy)", all(doc_of(c) is None for c in ("a", "b", "l", "w")))
        la = ex("l", "grep -c 'legacy' /var/log/anchormesh-agent.log").stdout.strip()
        check("1 the agent of a site says the legacy warning", la.isdigit() and int(la) >= 1, la)

        # 2 a document pins anchor-a and anchor-b: nothing changes, the document reaches the sites
        r = ex("a", f"{AMRO} anchor-set approve anchor-a")
        check("2 approve anchor-a (document rev 1)", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} anchor-set approve anchor-b")
        check("2 approve anchor-b (document rev 2)", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} anchor-set show")
        check("2 show on anchor-a: version 2, both live, signature ok",
              r.returncode == 0 and "version 2" in r.stdout and r.stdout.count("live") == 2, r.stdout + r.stderr)
        for c in ("b", "l", "w"):
            check(f"2 {c}: the document arrives by sync (rev 2)", until(lambda: doc_rev(c) == 2, 30),
                  str(doc_of(c)))
        check("2 the sites keep both links (the pinned anchors are the same two)",
              until(lambda: links("l") == {"am0l1", "am0l2"}, 20), str(links("l")))
        for c, o in (("l", "w"), ("w", "l")):
            check(f"2 LAN {c} -> LAN {o} with the document", until(lambda: ping(c, LAN[o], LAN[c]), 30),
                  babel_routes(c))

        if os.environ.get("STOP") == "3":
            raise SystemExit(0)
        # 3 anchor-c joins: a member everywhere, but outside the document the sites ignore it
        r = join_anchor("c", "anchor-c")
        check("3 anchor-c joins the cluster", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-c", "sh", "-c", SERVE)
        for c in ("a", "b", "l", "w"):
            check(f"3 {c}: anchor-c is a member", until(lambda: "anchor-c" in
                  [m["name"] for m in cl(c).get("members", [])], 30))
        time.sleep(8)   # a few agent rounds: the links must NOT appear
        check("3 the sites build no link to anchor-c (not in the document)",
              links("l") == {"am0l1", "am0l2"} and links("w") == {"am0l1", "am0l2"},
              f"{links('l')} {links('w')}")
        check("3 a site does not sync with anchor-c (its log names it as outside the document)",
              until(lambda: "anchor-c" in ex("l", "grep 'outside the document' /var/log/anchormesh-agent.log"
                                             ).stdout, 30),
              ex("l", "tail -5 /var/log/anchormesh-agent.log").stdout)
        check("3 anchor-c keeps links to the sites itself (anchors are not limited between themselves)",
              until(lambda: links("c") >= {"am0l3", "am0l4"}, 30), str(links("c")))
        for c, o in (("l", "w"), ("w", "l")):
            check(f"3 LAN {c} -> LAN {o} still works", until(lambda: ping(c, LAN[o], LAN[c]), 30), babel_routes(c))

        if os.environ.get("STOP") == "4":
            raise SystemExit(0)
        # 4 approve anchor-c: the sites build the link in the next sync rounds, no agent restart
        r = ex("a", f"{AMRO} anchor-set approve anchor-c")
        check("4 approve anchor-c (rev 3)", r.returncode == 0, r.stdout + r.stderr)
        for c in ("l", "w"):   # anchor-c is 10.99.0.5 (the sites took .3/.4): its link on a site is am0l5
            check(f"4 {c}: the document rev 3 arrives and the link to anchor-c appears (no agent restart)",
                  until(lambda: doc_rev(c) == 3 and links(c) == {"am0l1", "am0l2", "am0l5"}, 45),
                  f"rev={doc_rev(c)} links={links(c)}")
            check(f"4 {c}: anchor-c answers over its own link",
                  until(lambda: ping(c, "10.99.0.5"), 30))
        for c, o in (("l", "w"), ("w", "l")):
            check(f"4 LAN {c} -> LAN {o} with three anchors", until(lambda: ping(c, LAN[o], LAN[c]), 30),
                  babel_routes(c))

        if os.environ.get("STOP") == "5":
            raise SystemExit(0)
        # 5 revoke anchor-b, then remove it with a tombstone: the exchange continues
        r = ex("a", f"{AMRO} anchor-set revoke anchor-b")
        check("5 revoke anchor-b (rev 4)", r.returncode == 0, r.stdout + r.stderr)
        for c in ("l", "w"):
            check(f"5 {c}: the link to anchor-b goes after the revoke",
                  until(lambda: doc_rev(c) == 4 and links(c) == {"am0l1", "am0l5"}, 45),
                  f"rev={doc_rev(c)} links={links(c)}")
        for c, o in (("l", "w"), ("w", "l")):
            check(f"5 LAN {c} -> LAN {o} after the revoke", until(lambda: ping(c, LAN[o], LAN[c]), 40),
                  babel_routes(c))
        r = ex("a", f"{AMRO} remove anchor-b")
        check("5 remove anchor-b (tombstone)", r.returncode == 0, r.stdout + r.stderr)
        for c in ("a", "c", "l", "w"):
            check(f"5 {c}: anchor-b out of the member list",
                  until(lambda: "anchor-b" not in [m["name"] for m in cl(c).get("members", [])], 40))
        for c, o in (("l", "w"), ("w", "l")):
            check(f"5 LAN {c} -> LAN {o} with anchor-b removed", until(lambda: ping(c, LAN[o], LAN[c]), 40),
                  babel_routes(c))
        r = ex("a", f"{AMRO} anchor-set show")
        check("5 show: no entry of anchor-b (revoked before the removal), the pinned ones live",
              r.returncode == 0 and "anchor-b" not in r.stdout and r.stdout.count("live") == 2,
              r.stdout + r.stderr)

        if os.environ.get("STOP") == "6":
            raise SystemExit(0)
        # 6 revoke anchor-c: one anchor left, the exchange continues; drop returns to legacy
        r = ex("a", f"{AMRO} anchor-set revoke anchor-c")
        check("6 revoke anchor-c (one anchor left in the document)", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} anchor-set revoke anchor-a")
        check("6 revoke of the last entry is refused", r.returncode == 1 and "last" in r.stderr,
              r.stdout + r.stderr)
        for c in ("l", "w"):
            check(f"6 {c}: only the link to anchor-a remains",
                  until(lambda: links(c) == {"am0l1"}, 45), str(links(c)))
        for c, o in (("l", "w"), ("w", "l")):
            check(f"6 LAN {c} -> LAN {o} through the one anchor left", until(lambda: ping(c, LAN[o], LAN[c]), 40),
                  babel_routes(c))
        r = ex("a", f"{AMRO} anchor-set drop --yes")
        check("6 drop --yes: the document is removed (a signed notice travels by sync)",
              r.returncode == 0, r.stdout + r.stderr)
        for c in ("l", "w", "c"):
            check(f"6 {c}: the document is gone by sync (legacy trust again)",
                  until(lambda: doc_of(c) is None and cl(c).get("anchorset_dropped"), 40),
                  f"doc={doc_of(c)} notice={cl(c).get('anchorset_dropped')}")
        r = ex("a", f"{AMRO} anchor-set show")
        check("6 show: no document, the drop notice is named",
              r.returncode == 0 and "no document" in r.stdout and "removed" in r.stdout, r.stdout + r.stderr)
        check("6 legacy trust back: the site links every anchor of the member list",
              until(lambda: links("l") == {"am0l1", "am0l5"}, 45), str(links("l")))
        for c, o in (("l", "w"), ("w", "l")):
            check(f"6 LAN {c} -> LAN {o} in legacy trust", until(lambda: ping(c, LAN[o], LAN[c]), 40),
                  babel_routes(c))
    finally:
        if os.environ.get("KEEP") != "1":
            for c in NODES:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
sys.exit(1 if fails else 0)
