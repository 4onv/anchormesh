#!/usr/bin/env python3
"""Key rotation (CONTRACT §7.6, §7.7 "Key rotation"): the WireGuard key of a site and of an anchor, the cluster key.

    python3 tests/key-rotation-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/key-rotation-test.py   # offline part only

Offline (real state directories, WireGuard and the carrier stubbed):
  0 an anchor takes a site's link switch (override: its link peers the new key, the record unchanged), then the commit
    (record rev+1 with the new key, the old key under a `rotated` tombstone, last-seen carried over, the override gone);
    a repeated commit is answered again; refused: a revoked key, another member's key, an anchor asking for a single
    link, a static cluster; sync: another anchor takes the new key only with the `rotated` tombstone of the old one
    (without it — a key conflict, kept), the old record never comes back; the site's link secret per switched link;
    the unit file of `up` gets the new private key; the cluster key: a rotation makes generation 1, a newer generation
    seen at another anchor makes this one stale (no token, no admission: key_stale), a token of the old key is refused
    (token_old_key), a token carries its generation.
Containers: anchors a, b, c (debian:trixie, babeld, `serve`), site-l (Debian, nft), site-w (OpenWrt 25.12, fw4), a
clean node g; LAN of each site on a dummy interface, policy `* -> *`; a ping LAN l -> LAN w every 0.1 s during every
rotation: the longest gap must stay <= 1 s (connectivity kept), lost packets are printed. Measured: 0-12 packets, gaps
0-0.8 s, all at the moment Babel moves the routes off a drained link (the retraction of a drained neighbour races the
far site; a soft drain - the link cost raised before the hellos are dropped - would make it 0):
  1 the cluster: three anchors, two sites, LAN <-> LAN both ways
  2 site-l rotates: every link drained and switched in turn — connectivity kept; every anchor has the new key on its link and in
    the record, the old one under a `rotated` tombstone; no drain left; the agent keeps the links on the new key
  3 site-w rotates while anchor-c is off the network: c is skipped, a and b take it — connectivity kept (the longest
    gap <= 0.5 s; with one other anchor Babel's retraction at a drained anchor races the far site: measured 3-4 packets,
    0.3 s); c back takes the new key by sync and its link to site-w answers
  4 anchor-a rotates: its site links drained, the other anchors and then the sites take its new key — connectivity kept; the
    anchors' carrier to a answers, every site link of a handshakes on the new key
  5 the cluster key with anchor-b off: rotated on a, c fetches it; a token c issued before is refused (token_old_key);
    b back fetches it; all three hold the same generation and fingerprint; a token of b admits g; a second rotation
    on c with a off — a back fetches it, generation 2 everywhere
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
import anchor_rekey as rk  # noqa: E402
import anchor_routing as ar  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


ac.setup_locale({})
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]
TMP = tempfile.mkdtemp(prefix="am-rekey-")
real_apply = aj.apply_wg
aj.apply_wg = lambda st, via=None: []
_seq = iter(range(1000))


def anc(n, i, key):
    return {"name": n, "role": "anchor", "public_key": key, "address": f"10.99.0.{i}/32",
            "endpoint": f"192.0.2.{i}:51820", "join": f"192.0.2.{i}:7946", "added": 1, "via": "anchor-a"}


def site(n, i, key, pre):
    return {"name": n, "role": "site", "public_key": key, "address": f"10.99.0.{i}/32", "prefixes": [pre],
            "added": 1, "via": "anchor-a"}


def mk(me, members, routing="babel"):
    st = aj.State(os.path.join(TMP, f"{me}-{next(_seq)}"))
    st.cluster = {"v": 1, "id": "c0ffee", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820,
                  "join_port": 7946, "self": me, "routing": routing, "members": json.loads(json.dumps(members))}
    st.save()
    if members[0]["role"] == "anchor" and me.startswith("anchor"):
        st.write("cluster.key", aj.b64e(b"k" * 32) + "\n")
    return st


MEM = [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1]), site("site-l", 3, K[2], "192.168.81.0/24"),
       site("site-w", 4, K[3], "192.168.82.0/24")]
A = mk("anchor-a", MEM)
A.write_json("seen.json", {K[2]: 1000})

# --- 0: the anchor endpoint
ans, d = rk.accept(A, "10.99.0.3", json.dumps({"key": K[5]}))
A.load()
lk = {x["name"]: x for x in ar.links(A)}
check("0 link switch: answered, applied after the answer", ans == {"ok": True} and d > 0, str(ans))
check("0 link switch: the anchor's link to site-l peers the new key, the record unchanged",
      lk["site-l"]["peers"][0]["public_key"] == K[5] and A.members[2]["public_key"] == K[2]
      and lk["site-w"]["peers"][0]["public_key"] == K[3], json.dumps(lk["site-l"]["peers"]))
ans, d = rk.accept(A, "10.99.0.3", json.dumps({"key": K[5], "commit": True}))
A.load()
m = A.members[2]
check("0 commit: the record carries the new key, rev+1, by this anchor",
      m["public_key"] == K[5] and m["rev"] == 1 and m["by"] == "anchor-a" and ans["you"]["public_key"] == K[5], str(m))
tb = [t for t in A.cluster["tombstones"] if t["public_key"] == K[2]]
check("0 commit: the old key under a `rotated` tombstone, the member stays",
      len(tb) == 1 and tb[0]["reason"] == "rotated" and tb[0]["name"] == "site-l" and len(A.members) == 4, str(tb))
check("0 commit: last-seen carried to the new key (a rotated member is no ghost), override gone",
      (A.read_json("seen.json") or {}).get(K[5]) == 1000 and K[2] not in (A.read_json("seen.json") or {})
      and "site-l" not in (A.read_json(rk.PEERS, {}) or {}), str(A.read_json("seen.json")))
ans, d = rk.accept(A, "10.99.0.3", json.dumps({"key": K[5], "commit": True}))
check("0 a repeated commit is answered again (lost answer)", ans.get("ok") and ans["you"]["public_key"] == K[5])


def refused(fn, code):
    try:
        fn()
    except aj.JoinError as e:
        return e.code == code or e.code
    return "accepted"


r = refused(lambda: rk.accept(A, "10.99.0.4", json.dumps({"key": K[2]})), "key_revoked")
check("0 refused: a retired (revoked) key", r is True, str(r))
r = refused(lambda: rk.accept(A, "10.99.0.4", json.dumps({"key": K[0]})), "key_taken")
check("0 refused: another member's key", r is True, str(r))
r = refused(lambda: rk.accept(A, "10.99.0.2", json.dumps({"key": K[6]})), "rekey_bad")
check("0 refused: an anchor switching a single link", r is True, str(r))
r = refused(lambda: rk.accept(A, "10.99.0.77", json.dumps({"key": K[6]})), "not_member")
check("0 refused: a source that is no member", r is True, str(r))
S = mk("anchor-a", MEM, routing="static")
r = refused(lambda: rk.accept(S, "10.99.0.3", json.dumps({"key": K[6]})), "rekey_static")
check("0 refused: a static cluster", r is True, str(r))

# --- 0: sync between anchors
B = mk("anchor-b", MEM)
B.write_json("seen.json", {K[2]: 900})
B.load()
aj.merge(B, A.members, "anchor-a", lambda *a: None, [])
check("0 sync without the `rotated` tombstone: a key conflict, the old key kept",
      B.members[2]["public_key"] == K[2])
logs = []
aj.merge(B, A.members, "anchor-a", logs.append, A.cluster["tombstones"])
check("0 sync with the tombstone: anchor-b takes the new key, the member stays, last-seen carried",
      B.members[2]["public_key"] == K[5] and len(B.members) == 4 and (B.read_json("seen.json") or {}).get(K[5]) == 900,
      str(B.members[2]) + str(logs))
old = dict(MEM[2])
aj.merge(B, [old], "anchor-x", lambda *a: None, [])
check("0 the old record from an anchor that missed it never comes back", B.members[2]["public_key"] == K[5])
SL = mk("site-l", [anc("anchor-a", 1, K[0]), anc("anchor-b", 2, K[1]), site("site-l", 3, K[2], "192.168.81.0/24")])
SL.write_json(rk.REKEY, {"key": K[5], "from": K[2], "started": 1, "done": ["anchor-a"]})
lk = {x["name"]: x for x in ar.links(SL)}
check("0 site: the switched link uses the new key (wg.key.next), the other the old one",
      lk["anchor-a"]["private_key"] == "secret:wg.key.next" and lk["anchor-b"]["private_key"] == "secret:wg.key")
# an anchor's rotation reaches a site: the rotated tombstone of the anchor and its new record
Bt = [{"name": "anchor-a", "role": "anchor", "public_key": K[0], "address": "10.99.0.1/32", "removed": 5,
       "by": "anchor-a", "reason": "rotated"}]
SL.load()
aj.merge(SL, [dict(anc("anchor-a", 1, K[7]), rev=1, changed=5, by="anchor-a")], "anchor-b", lambda *a: None, Bt)
check("0 site: an anchor's new key arrives with its `rotated` tombstone, the anchor stays",
      [x["public_key"] for x in SL.anchors()] == [K[7], K[1]] and not SL.cluster.get("removed"), str(SL.anchors()))

# --- 0: fixes of the independent review
B2 = mk("anchor-b", MEM)
ans, d = rk.accept(B2, "10.99.0.4", json.dumps({"key": K[9]}))
ans, d = rk.accept(B2, "10.99.0.4", json.dumps({"key": K[3]}))
check("0 a link request with the current key reverts the switch (an abandoned rotation)",
      "site-w" not in (B2.read_json(rk.PEERS, {}) or {}) and ar.peer_key(B2, B2.members[3]) == K[3])
B3 = mk("anchor-b", MEM)
B3.load()
B3.members[2].update(rev=1, changed=10**10, by="anchor-z")   # an admin edit elsewhere of the same version wins the tie
aj.merge(B3, A.members, "anchor-a", lambda *a: None, A.cluster["tombstones"])
check("0 a rotation is taken even when a concurrent edit holds the same version (rev bumped past both)",
      B3.members[2]["public_key"] == K[5] and B3.members[2]["rev"] == 2, str(B3.members[2]))
R = mk("anchor-b", MEM)   # the removal of site-l at another anchor (old key K2) reaches an anchor that took K2 -> K5
R.load()
aj.merge(R, A.members, "anchor-a", lambda *a: None, A.cluster["tombstones"])
aj.merge(R, [], "anchor-x", lambda *a: None, [{"name": "site-l", "role": "site", "public_key": K[2],
                                               "address": "10.99.0.3/32", "removed": 7, "by": "anchor-x",
                                               "reason": "removed"}])
check("0 a removal of the old key follows the rotation chain: the member does not stay under its new key",
      "site-l" not in [m["name"] for m in R.members] and any(t.get("to") == K[5] for t in R.cluster["tombstones"]),
      str([m["name"] for m in R.members]))

# --- 0: the unit file of `up`
uf = os.path.join(TMP, "am0.conf")
with open(uf, "w") as fh:
    fh.write("[Interface]\nAddress = 10.99.0.1/24\nPrivateKey = OLD\nListenPort = 51820\n\n[Peer]\nPublicKey = X\n")
A.write("wg.key", "NEWPRIV\n")
check("0 up: the unit file gets the new private key, nothing else changes",
      rk.refresh_unit_conf(A, uf) and open(uf).read().count("PrivateKey = NEWPRIV") == 1
      and "PublicKey = X" in open(uf).read() and "OLD" not in open(uf).read())

# --- 0: cluster key
retry = mk("anchor-a", MEM)
other = mk("anchor-b", MEM)
cli = [sys.executable, "-IB", os.path.join(ROOT, "bin", "anchormesh"), "--state", retry.dir, "cluster-key"]
ticket = subprocess.check_output(cli + ["prepare"], text=True).strip()
competing = rk.prepare_rotation(retry)
check("0 prepare leaves generation zero untouched", rk.show(retry)["gen"] == 0)
check("0 ticket cannot move to a different anchor with the same key",
      refused(lambda: rk.rotate_cluster_key(other, ticket=ticket), "rotation_conflict") is True)
command = cli + ["rotate", "--ticket", ticket, "--json"]
subprocess.run(command, stdout=subprocess.DEVNULL, check=True)  # lose the first reply
held = rk.read_key(retry)
receipt = json.loads(subprocess.check_output(command))
check("0 CLI restart after lost reply returns generation 1 without changing key",
      receipt == rk.show(retry) and receipt["gen"] == 1 and held == rk.read_key(retry))
check("0 another ticket prepared against the same generation cannot rotate twice",
      refused(lambda: rk.rotate_cluster_key(retry, ticket=competing), "rotation_conflict") is True)
retry.write("cluster.key", aj.b64e(b"x" * 32) + "\n")
check("0 a mismatching key file prevents receipt replay",
      refused(lambda: rk.rotate_cluster_key(retry, ticket=ticket), "rotation_conflict") is True
      and rk.read_key(retry) == aj.b64e(b"x" * 32))
retry.write("cluster.key", held + "\n")
rk.rotate_cluster_key(retry)
check("0 a superseded receipt cannot trigger a third rotation",
      refused(lambda: rk.rotate_cluster_key(retry, ticket=ticket), "rotation_conflict") is True
      and rk.show(retry)["gen"] == 2)
C1 = mk("anchor-a", MEM)
C2 = mk("anchor-b", MEM)
tok_old, p_old = aj.issue_token(C2, "site", 600, "site-z")
check("0 a token of generation 0 carries no generation field", "kg" not in p_old)
g = rk.rotate_cluster_key(C1, now=100)
C1.load()
check("0 rotate: generation 1, by this anchor, a new key with its fingerprint",
      g["gen"] == 1 and g["by"] == "anchor-a" and g["fp"] == rk.fp(rk.read_key(C1)) and rk.read_key(C1) != aj.b64e(b"k" * 32))
_, p_new = aj.issue_token(C1, "site", 600, "site-y")
check("0 a token of generation 1 carries kg 1", p_new.get("kg") == 1)
C2.load()
check("0 another anchor learns the newer generation from a member answer", rk.learn(C2, C1.cluster["key_gen"], "anchor-a"))
C2.save()
r = refused(lambda: aj.issue_token(C2, "site", 600, "site-x"), "key_stale")
check("0 stale anchor: no token until it holds the new key", r is True, str(r))


def req_of(token, name, key):
    _, pb, secret = aj.decode_token(token)
    body = {"token": pb, "name": name, "public_key": key, "ts": int(time.time()), "nonce": name, "prefixes": []}
    bs = json.dumps(body, sort_keys=True)
    return {"body": bs, "mac": aj.mac(secret, "req", bs.encode())}


r = refused(lambda: aj.admit(C2, req_of(tok_old, "site-z", K[8])), "key_stale")
check("0 stale anchor: no admission either", r is True, str(r))
C2.write("cluster.key", rk.read_key(C1) + "\n")
C2.cluster["key_gen"] = C1.cluster["key_gen"]
C2.cluster.pop("key_want")
C2.save()
r = refused(lambda: aj.admit(C2, req_of(tok_old, "site-z", K[8])), "token_old_key")
check("0 a token of the old key is refused as such (token_old_key)", r is True, str(r))
check("0 learn: an older or equal generation is ignored", not rk.learn(C2, {"gen": 0, "changed": 0, "by": "", "fp": "0" * 16}, "x")
      and not rk.learn(C2, C1.cluster["key_gen"], "x"))
Z = mk("anchor-a", MEM)
Z.load()
rk.learn(Z, {"gen": 5, "changed": 1, "by": "anchor-gone", "fp": "0" * 16}, "anchor-gone")
Z.save()
g = rk.rotate_cluster_key(Z)
Z.load()
check("0 a stale anchor may rotate: the wanted generation nobody can give is superseded (gen 6), not stale any more",
      g["gen"] == 6 and rk.stale(Z) is None, str(g))
check("0 learn: a malformed generation is ignored", not rk.learn(C2, {"gen": "9", "fp": "zz"}, "x"))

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
TAG = f"amkr{os.getpid()}"
NET = f"{TAG}-net"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NODES = {"a": IMG_L, "b": IMG_L, "c": IMG_L, "l": IMG_L, "w": IMG_W, "g": IMG_L}
LAN = {"l": "192.168.81.1", "w": "192.168.82.1"}
SERVE = f"{AMRO} serve --sync-s 3 >>/var/log/anchormesh.log 2>&1"


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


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


def cl(c):
    try:
        return json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout)
    except ValueError:
        return {}


def key_of(c, name):
    return next((m["public_key"] for m in cl(c).get("members", []) if m["name"] == name), None)


def pub(c):
    return ex(c, "wg pubkey < /etc/anchormesh/wg.key").stdout.strip()


def peers(c, ifc):
    return ex(c, f"wg show {ifc} peers").stdout.split()


def lossy(action, total):
    """Ping LAN l -> LAN w every 0.1 s while action() runs (synchronously); (sent, lost, longest gap s, action)."""
    n = int(total / 0.1)
    ex("l", "rm -f /tmp/kr.out")
    dk("exec", "-d", f"{TAG}-l", "sh", "-c", f"ping -D -i 0.1 -W 1 -c {n} -I {LAN['l']} {LAN['w']} > /tmp/kr.out 2>&1")
    time.sleep(2)
    t0 = time.time()
    res = action()
    took = time.time() - t0
    until(lambda: "packets transmitted" in ex("l", "cat /tmp/kr.out").stdout, total + 30)
    out = ex("l", "cat /tmp/kr.out").stdout
    m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    seqs = sorted({int(x.split("icmp_seq=")[1].split()[0]) for x in out.splitlines() if "icmp_seq=" in x and "time=" in x})
    gaps = [b - a - 1 for a, b in zip(seqs, seqs[1:])] + [0]
    sent, got = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    lost_at = [round((q - 1) * 0.1 - 2, 1) for q in range(1, sent + 1) if seqs and q not in seqs]
    if lost_at:   # seconds since the action started (diagnostics)
        print(f"     lost at +{lost_at} s of the action", flush=True)
    return sent, sent - got, round(max(gaps) * 0.1, 1), res, round(took, 1)


def off(c):
    ex(c, "ip link set eth0 down")


def on(c):
    ex(c, "ip link set eth0 up")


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
        ipa = ip_of("a")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24")
        check("1 init anchor-a", r.returncode == 0, r.stdout + r.stderr)
        ex("a", f"{AMRO} policy allow '*' '*'")
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", SERVE)
        time.sleep(1)
        for an in ("b", "c"):
            t = ex("a", f"{AMRO} token anchor --name anchor-{an} --ttl 10m").stdout.strip()
            r = ex(an, f"{AMRO} join '{t}' --name anchor-{an} --endpoint {ip_of(an)}:51820", timeout=90)
            check(f"1 anchor-{an} joins", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{an}", "sh", "-c", SERVE)
        for c in ("l", "w"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh on site-{c}", r.returncode == 0, r.stdout + r.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
            pre = f"{LAN[c].rsplit('.', 1)[0]}.0/24"
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl 10m --prefix {pre}").stdout.strip()
            r = ex(c, f"{AM} join '{tok}' --name site-{c}", timeout=60)
            check(f"1 site-{c} joins", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", f"{AM} agent --interval 3 >/var/log/anchormesh-agent.log 2>&1")
        for c, o in (("l", "w"), ("w", "l")):
            check(f"1 LAN {c} -> LAN {o}", until(lambda: ping(c, LAN[o], LAN[c]), 60))
        check("1 site-l: links to all three anchors handshake",
              until(lambda: len([x for x in ex("l", "wg show all latest-handshakes").stdout.splitlines()
                                 if x.split("\t")[-1].strip() not in ("", "0")]) == 3, 60),
              ex("l", "wg show all latest-handshakes").stdout)
        time.sleep(8)   # Babel settles over all three anchors

        # --- 2: site-l rotates
        old_l = pub("l")
        sent, lost, gap, r, took = lossy(lambda: ex("l", f"{AM} rekey --json", timeout=180), 90)
        print(f"     site-l rekey: {took} s, ping {sent} sent / {lost} lost, longest gap {gap} s", flush=True)
        check("2 site-l: rekey exits 0", r.returncode == 0, r.stdout[-1500:] + r.stderr[-1500:])
        out = json.loads(r.stdout[r.stdout.index("{"):] or "{}") if "{" in r.stdout else {}
        check("2 site-l: all three links switched and drained (no gap), committed at three anchors",
              sorted(out.get("switched", [])) == ["anchor-a", "anchor-b", "anchor-c"] and not out.get("gap")
              and len(out.get("committed", [])) == 3, str(out))
        check("2 site-l rotation: connectivity kept LAN l -> LAN w (ping every 0.1 s, longest gap <= 1 s)",
              sent > 100 and gap <= 1.0, f"sent {sent}, lost {lost}, gap {gap} s")
        new_l = pub("l")
        check("2 site-l: a new key, no rotation left in progress, wg.key.next gone",
              new_l != old_l and ex("l", "test ! -e /etc/anchormesh/rekey.json && test ! -e /etc/anchormesh/wg.key.next")
              .returncode == 0)
        for an in ("a", "b", "c"):
            c_ = cl(an)
            tb = [t for t in c_.get("tombstones", []) if t["public_key"] == old_l]
            check(f"2 anchor-{an}: record of site-l has the new key, the old one under a `rotated` tombstone",
                  until(lambda: key_of(an, "site-l") == new_l, 20) and len(tb) == 1 and tb[0]["reason"] == "rotated"
                  or key_of(an, "site-l") == new_l and any(t["public_key"] == old_l and t["reason"] == "rotated"
                                                          for t in cl(an).get("tombstones", [])),
                  str(c_.get("tombstones")))
            check(f"2 anchor-{an}: its link to site-l peers the new key only", peers(an, "am0l4") == [new_l],
                  str(peers(an, "am0l4")))
        check("2 no drain left on site-l", "elements" not in ex("l", "nft list set inet anchormesh_drain drained").stdout)
        time.sleep(7)   # two agent rounds: the agent keeps the new key on every link
        check("2 site-l: every link keeps the new key after agent rounds, all three handshake",
              all(ex("l", f"wg show am0l{n} private-key").stdout.strip() == ex("l", "cat /etc/anchormesh/wg.key").stdout.strip()
                  for n in (1, 2, 3)) and ping("l", "10.99.0.1") and ping("l", "10.99.0.2") and ping("l", "10.99.0.3"))
        check("2 LAN w -> LAN l after the rotation", ping("w", LAN["l"], LAN["w"]))

        # --- 3: site-w rotates while anchor-c is off
        off("c")
        time.sleep(6)   # Babel has moved off c
        old_w = pub("w")
        sent, lost, gap, r, took = lossy(lambda: ex("w", f"{AM} rekey --json", timeout=180), 80)
        print(f"     site-w rekey (anchor-c off): {took} s, ping {sent} sent / {lost} lost, longest gap {gap} s", flush=True)
        print("     " + "\n     ".join(x for x in r.stdout.splitlines() if x.startswith("key rotation")), flush=True)
        out = json.loads(r.stdout[r.stdout.index("{"):]) if "{" in r.stdout else {}
        check("3 site-w (OpenWrt): rekey exits 0, anchor-c skipped, a and b switched and committed",
              r.returncode == 0 and out.get("skipped") == ["anchor-c"]
              and sorted(out.get("committed", [])) == ["anchor-a", "anchor-b"], r.stdout[-1500:] + r.stderr[-800:])
        # with an anchor off only one other anchor carries the traffic: a drained anchor retracts the routes before
        # the far site has switched (Babel retraction race, measured 3-4 packets / 0.3 s) - connectivity holds
        print(f"     site-w rotation with anchor-c off: {lost} of {sent} lost, longest gap {gap} s", flush=True)
        check("3 site-w rotation with an anchor off: connectivity kept (longest gap <= 1 s)", sent > 100 and gap <= 1.0,
              f"sent {sent}, lost {lost}, gap {gap} s")
        new_w = pub("w")
        on("c")
        check("3 anchor-c back takes site-w's new key by sync",
              until(lambda: key_of("c", "site-w") == new_w and peers("c", "am0l5") == [new_w], 60),
              f"{key_of('c', 'site-w')} {peers('c', 'am0l5')}")
        check("3 site-w <-> anchor-c link answers on the new key", until(lambda: ping("w", "10.99.0.3"), 40))

        # --- 4: anchor-a rotates
        old_a = pub("a")
        sent, lost, gap, r, took = lossy(lambda: ex("a", f"{AMRO} rekey --json", timeout=240), 110)
        print(f"     anchor-a rekey: {took} s, ping {sent} sent / {lost} lost, longest gap {gap} s", flush=True)
        out = json.loads(r.stdout[r.stdout.index("{"):]) if "{" in r.stdout else {}
        check("4 anchor-a: rekey exits 0, drained, committed at b and c, every site took it (none late)",
              r.returncode == 0 and out.get("drained") and sorted(out.get("committed", [])) == ["anchor-b", "anchor-c"]
              and out.get("late") == [], r.stdout[-1500:] + r.stderr[-800:])
        check("4 anchor-a rotation: connectivity kept between the sites (longest gap <= 1 s)", sent > 100 and gap <= 1.0,
              f"sent {sent}, lost {lost}, gap {gap} s")
        new_a = pub("a")
        for c in ("b", "c", "l", "w"):
            check(f"4 {c}: anchor-a's new key in the record",
                  until(lambda: key_of(c, "anchor-a") == new_a, 20) and new_a != old_a, str(key_of(c, "anchor-a")))
        check("4 the anchors' carrier to anchor-a answers on the new key",
              until(lambda: ping("b", "10.99.0.1") and ping("c", "10.99.0.1"), 30))
        check("4 the sites' links to anchor-a answer on the new key",
              until(lambda: ping("l", "10.99.0.1") and ping("w", "10.99.0.1"), 30))
        check("4 LAN l <-> LAN w after the anchor rotation", ping("l", LAN["w"], LAN["l"]) and ping("w", LAN["l"], LAN["w"]))

        # --- 5: the cluster key with one anchor off
        fps = lambda: {an: json.loads(ex(an, f"{AMRO} cluster-key --json").stdout or "{}") for an in ("a", "b", "c")}
        t_old = ex("c", f"{AMRO} token site --name node-g --ttl 10m").stdout.strip()
        off("b")
        r = ex("a", f"{AMRO} cluster-key rotate --json")
        g1 = json.loads(r.stdout[r.stdout.index("{"):]) if "{" in r.stdout else {}
        check("5 rotate on anchor-a (anchor-b off): generation 1", r.returncode == 0 and g1.get("gen") == 1, r.stdout + r.stderr)
        check("5 anchor-c fetches generation 1 over the carrier",
              until(lambda: fps()["c"].get("gen") == 1 and fps()["c"].get("fp") == g1["fp"], 30), str(fps()))
        r = ex("g", f"{AMRO} join '{t_old}' --name node-g", timeout=90)
        check("5 a token anchor-c issued under the old key is refused (token_old_key)",
              r.returncode != 0 and "older cluster key" in r.stdout + r.stderr, r.stdout[-600:] + r.stderr[-600:])
        on("b")
        check("5 anchor-b back fetches generation 1: the same fingerprint on all three",
              until(lambda: len({(v.get("gen"), v.get("fp")) for v in fps().values()}) == 1, 40), str(fps()))
        t_new = ex("b", f"{AMRO} token site --name node-g --ttl 10m").stdout.strip()
        r = ex("g", f"{AMRO} join '{t_new}' --name node-g", timeout=90)
        check("5 a token of anchor-b under the new key admits node-g", r.returncode == 0, r.stdout[-600:] + r.stderr[-600:])
        off("a")
        r = ex("c", f"{AMRO} cluster-key rotate --json")
        check("5 a second rotation on anchor-c (anchor-a off): generation 2", r.returncode == 0 and '"gen": 2' in r.stdout,
              r.stdout + r.stderr)
        check("5 anchor-b fetches generation 2", until(lambda: fps()["b"].get("gen") == 2, 30), str(fps()))
        on("a")
        check("5 anchor-a back fetches generation 2: the same fingerprint on all three",
              until(lambda: len({(v.get("gen"), v.get("fp")) for v in fps().values()}) == 1
                    and fps()["a"].get("gen") == 2, 40), str(fps()))
        r = ex("a", f"{AMRO} token site --ttl 10m")
        check("5 anchor-a issues tokens again (not stale)", r.returncode == 0 and r.stdout.startswith("amj1."),
              r.stderr[-400:])
        logs = "".join(ex(an, "cat /var/log/anchormesh.log /var/log/anchormesh-agent.log 2>/dev/null").stdout
                       for an in NODES)
        keys = [ex(an, "cat /etc/anchormesh/cluster.key 2>/dev/null").stdout.strip() for an in ("a", "b", "c")]
        check("5 no cluster key and no private key in the logs",
              all(k and k not in logs for k in keys) and new_l and ex("l", "cat /etc/anchormesh/wg.key").stdout.strip() not in logs)
        i = logs.find("Traceback")
        check("5 the services kept running (no traceback)", i < 0, logs[max(0, i - 300):i + 1500])
    finally:
        if os.environ.get("KEEP") != "1":
            for c in NODES:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
sys.exit(1 if fails else 0)
