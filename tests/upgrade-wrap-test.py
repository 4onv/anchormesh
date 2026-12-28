#!/usr/bin/env python3
"""The carrier wrapper in versions and upgrade (CONTRACT §7.7 "Versions and upgrade", §10 "Carrier wrapper").

    python3 tests/upgrade-wrap-test.py                 # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/upgrade-wrap-test.py  # offline part only
    AGENT_WSTUNNEL=/path/to/wstunnel                   # static wstunnel of the host architecture (default: the stand
                                                       # artifacts in ~/.cache/anchor-core)

Offline (real state directories, WireGuard stubbed, a real `serve` listener on loopback):
  0 protocol 3 keeps the wrapper contract (WRAP_PROTO), `version` tells the kinds this build carries; kinds told by a
    peer below the contract are the implied ones (udp, wss), told ones are cleaned; an anchor that publishes the probe
    "data flows" answers a join of a node below the contract `426 wrap_old` before the token is read (names the anchor,
    the probe port and both versions; nobody admitted, no token spent, logged once); the same token of a node keeping
    the contract is admitted; without the probe the anchor admits a node below the contract (the window is the
    protocol's); the asking side says a 426 wrap_old as proto_refused with the reason; reports of the contract carry
    the kinds and the kind in use (`carrier`), older reports do not; `version --check` of a build that does not carry a
    kind in use (wss) fails naming member:kind (wrap_lost), members without the contract while an anchor publishes the
    probe are named (noprobe) without failing the check.
Containers: the build before the wrapper contract ("old": the newest commit with PROTO below WRAP_PROTO, or
AM_OLD_REF - protocol 2 with the door and the probe), this tree ("new") and a "no-wss" build (this tree without `wss` in
WRAP_KINDS) side by side, /opt/anchormesh a symlink. Anchors a, b (debian:trixie, babeld, `serve`, a wstunnel server
and anchor-flow serve each, both publish the door and the probe), sites l, m (Debian, nft) on transport wss; a ping
LAN l -> LAN m every 0.1 s during each anchor upgrade.
  1 the cluster on the old build: sites carried over WSS (endpoints on loopback), the probe moves 256 KiB each way
  2 `version --check` of the no-wss build on anchor-a: exit 1, names the members that use wss (the upgrade would cut
    the carrier); of the new build: exit 0
  3 each anchor upgraded by the documented order (check, drain, serve stopped, build switched, serve started, sync,
    drain off): connectivity kept; the anchor's record still has its door and its probe (seen by the other anchor and
    the sites), the sites' endpoints stay on loopback, the probe moves 256 KiB each way through the upgraded anchor
    (measured: bytes, seconds); the new anchor names the old-build sites "the probe does not run there"
  4 a node of the old build joining at the upgraded anchor-a (it publishes the probe): 426 wrap_old with the reason,
    nobody admitted; the same token with the new build - admitted
  5 the sites upgraded: the probe again 256 KiB each way, the anchors know the sites' carrier `wss`, `version --check`
    lists no member without the contract
Exit 0 - all PASS.
"""
import glob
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
TMP = tempfile.mkdtemp(prefix="am-upw-")
real_apply = aj.apply_wg
aj.apply_wg = lambda st, via=None: []
# anchor-b is a record here, not a running anchor: it acknowledges the address claim (the round itself is
# address-key-test; an anchor out of reach defers the admission since 14.12.2026)
real_round = aj.claim_round
aj.claim_round = lambda st, n, key: ([], [])
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]

# ---------------------------------------------------------------------------------------------- offline
check("0 protocol 3 keeps the carrier wrapper contract; `version` tells the kinds this build carries",
      av.PROTO >= av.WRAP_PROTO == 3 and av.info()["wrap"] == ["udp", "wss"] and av.keeps_wrap(3)
      and not av.keeps_wrap(2), str(av.info()))
check("0 kinds told by a peer below the contract are the implied ones; told ones are cleaned",
      av.wraps(2, ["demo"]) == ["udp", "wss"] and av.wraps(3, ["wss", "udp", "X;rm", 7, "demo"]) == ["demo", "udp", "wss"]
      and av.wraps(3, "udp") == ["udp", "wss"])

st = aj.State(os.path.join(TMP, "a"))
aj.init(st, "anchor-a", "192.0.2.1:51820", "192.0.2.1:7946", "10.99.0.0/24", "am0", 51820)
st.load()
st.members.append({"name": "site-x", "role": "site", "public_key": K[3], "address": "10.99.0.9/32",
                   "prefixes": ["192.168.77.0/24"], "added": 1, "via": "anchor-a"})
st.members.append({"name": "anchor-b", "role": "anchor", "public_key": K[4], "address": "10.99.0.2/32",
                   "endpoint": "192.0.2.2:51820", "join": "192.0.2.2:7946", "added": 1, "via": "anchor-a",
                   "wss": "wss://192.0.2.2:8443/door-b", "flow": 7948})
st.save()
aj.set_wss(st, "wss://192.0.2.1:8443/door-a")
check("0 set_flow publishes the probe port in the anchor's own record", aj.set_flow(st, 7948)
      and aj.State(st.dir).load().self_member().get("flow") == 7948)

logs = []
srv = aj._Server(("127.0.0.1", 0), "both", aj.State(st.dir).load(), logs.append, {"_seen": {}})
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]


def raw(path, data=None, hdrs=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs or {})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status, json.loads(r.read() or b"{}"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), e.headers


def join_req(name, key):
    tok, _ = aj.issue_token(aj.State(st.dir).load(), "site", 600, name=name)
    pl, pb, sec = aj.decode_token(tok)
    body = json.dumps({"token": pb, "name": name, "public_key": key, "ts": int(time.time()), "prefixes": []})
    return json.dumps({"body": body, "mac": aj.mac(sec, "req", body.encode())}).encode()


req = join_req("site-y", K[5])
old_h = {"Content-Type": "application/json", "Anchormesh-Proto": "2", "Anchormesh-Version": "0.9.0"}
code, ans, h = raw("/v1/join", req, old_h)
msg = ans.get("message", "")
check("0 an anchor with the probe: a join of protocol 2 (before the contract) - 426 wrap_old naming the anchor, the "
      "probe port and both versions", code == 426 and ans.get("error") == "wrap_old" and "anchor-a" in msg
      and "7948" in msg and "protocol 2" in msg and "0.9.0" in msg and f"anchormesh {av.VERSION}" in msg
      and ans.get("wrap") == ["udp", "wss"] and h.get("Anchormesh-Proto") == str(av.PROTO), f"{code} {ans}")
raw("/v1/join", req, old_h)
s3 = aj.State(st.dir).load()
check("0 ... nobody admitted, no token spent", "site-y" not in [m["name"] for m in s3.members]
      and not (s3.read_json("redeemed.json", {}) or {}))
check("0 ... logged once per node and protocol", sum("wrap_old" in x for x in logs) == 1, str(logs))
code, ans, _ = raw("/v1/join", req, {"Content-Type": "application/json", "Anchormesh-Proto": str(av.PROTO)})
check("0 the same token from a node keeping the contract is admitted", code == 200, f"{code} {ans}")
aj.set_flow(aj.State(st.dir), None)
srv.st = aj.State(st.dir).load()
code, ans, _ = raw("/v1/join", join_req("site-z", K[6]), old_h)
check("0 without the probe the anchor admits a node below the contract (the window is the protocol's)", code == 200,
      f"{code} {ans}")
aj.set_flow(aj.State(st.dir), 7948)
code, ans, _ = raw("/v1/members", None, old_h)
check("0 the contract gates joining only: a request of a member is not a join (no wrap_old)",
      ans.get("error") != "wrap_old", f"{code} {ans}")
srv.shutdown()
try:
    aj.peer_check("http://10.99.0.1:7946/v1/join", 426, {"error": "wrap_old", "message": "upgrade the node to x"},
                  {"Anchormesh-Proto": "4"})
    check("0 a 426 wrap_old is said", False)
except aj.ProtoError as e:
    check("0 the asking side says a 426 wrap_old as proto_refused with the reason", e.code == "proto_refused"
          and "upgrade the node to x" in str(e), str(e))

s4 = aj.State(st.dir).load()
now = int(time.time())
rec = aj.accept_report(s4, "10.99.0.9", json.dumps({"state": "ok", "anchors": {}, "ts": now, "version": av.VERSION,
                                                     "proto": av.PROTO, "wrap": ["udp", "wss"], "carrier": "wss"}))[1]
check("0 a report of the contract carries the kinds carried and the kind in use", rec.get("wrap") == ["udp", "wss"]
      and rec.get("carrier") == "wss", str(rec))
rec2 = aj.accept_report(s4, "10.99.0.9", json.dumps({"state": "ok", "anchors": {}, "ts": now, "version": "0.9.0",
                                                      "proto": 2, "carrier": "wss"}))[1]
check("0 a report below the contract keeps neither (the kinds are implied)", "carrier" not in rec2 and "wrap" not in rec2,
      str(rec2))
aj.accept_report(s4, "10.99.0.9", json.dumps({"state": "ok", "anchors": {}, "ts": now, "version": av.VERSION,
                                              "proto": av.PROTO, "wrap": ["udp", "wss"], "carrier": "wss"}))
aj.note_versions(s4, {"anchor-b": {"version": av.VERSION, "proto": av.PROTO, "proto_min": 1, "wrap": ["udp", "wss"]}})
vs = aj.cluster_versions(aj.State(st.dir).load())
s6 = aj.State(st.dir).load()
rp6 = s6.read_json("reports.json")
s6.write_json("reports.json", dict(rp6, **{"site-x": dict(rp6["site-x"], proto=2)}))
s6.write_json("reports.json", {k: ({kk: vv for kk, vv in v.items() if kk not in ("carrier", "wrap")} if k == "site-x" else v)
                               for k, v in s6.read_json("reports.json").items()})
v6 = aj.cluster_versions(aj.State(st.dir).load())["site-x"]
check("0 a site below the contract (kind not told): counted as any kind the anchors offer, marked unknown",
      v6["carrier"] == ["udp", "wss"] and v6.get("carrier_known") is False, str(v6))
s6.write_json("reports.json", rp6)
check("0 versions know the kind each member's carrier uses (anchor - its door, site - its report)",
      vs["anchor-b"]["carrier"] == ["udp", "wss"] and vs["site-x"]["carrier"] == ["wss"]
      and vs["anchor-a"]["carrier"] == ["udp", "wss"], json.dumps(vs))
ok, old, unk, above = aj.upgrade_check(aj.State(st.dir).load())
check("0 upgrade check of this build: ok, nothing lost", ok and aj.wrap_check(aj.State(st.dir).load(), vs)[0] == [],
      str((ok, old, unk, above)))
o_k = av.WRAP_KINDS
av.WRAP_KINDS = ("udp",)
ok = aj.upgrade_check(aj.State(st.dir).load())[0]
lost, noprobe = aj.wrap_check(aj.State(st.dir).load(), aj.cluster_versions(aj.State(st.dir).load()))
av.WRAP_KINDS = o_k
check("0 a build that does not carry wss: the upgrade check fails naming member:kind (wrap_lost)",
      not ok and lost == ["anchor-a:wss", "anchor-b:wss", "site-x:wss"], f"{ok} {lost}")
aj.note_versions(aj.State(st.dir).load(), {"anchor-b": {"version": "0.9.0", "proto": 2, "proto_min": 1}})
lost, noprobe = aj.wrap_check(aj.State(st.dir).load(), aj.cluster_versions(aj.State(st.dir).load()))
AM = [sys.executable, os.path.join(ROOT, "bin", "anchormesh"), "--state", st.dir]
ENV = dict(os.environ, ANCHOR_SITE="")   # the catalog of the product (English), not the one of this host
r = subprocess.run(AM + ["version", "--check", "--json"], capture_output=True, text=True, env=ENV)
v = json.loads(r.stdout or "{}")
check("0 a member below the contract while an anchor publishes the probe: named (noprobe), the check still passes",
      noprobe == ["anchor-b"] and r.returncode == 0 and v.get("check", {}).get("noprobe") == ["anchor-b"]
      and v.get("check", {}).get("wrap_lost") == [], r.stdout[-800:] + r.stderr)
r = subprocess.run(AM + ["version", "--check"], capture_output=True, text=True, env=ENV)
check("0 `version` text: the carrier of every member, the members without the probe",
      "carrier udp+wss" in r.stdout and "carrier wss" in r.stdout and "does not run on anchor-b" in r.stdout,
      r.stdout + r.stderr)
aj.apply_wg = real_apply
aj.claim_round = real_round

# ---------------------------------------------------------------------------------------------- containers


def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


def wstunnel_bin():
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, os.uname().machine)
    c = ([os.environ["AGENT_WSTUNNEL"]] if os.environ.get("AGENT_WSTUNNEL") else []) + sorted(
        glob.glob(os.path.expanduser(f"~/.cache/anchor-core/stand-artifacts-{arch}/wstunnel-*-{arch}"))
        + glob.glob(os.path.expanduser(f"~/.cache/anchor-core/artifacts/wstunnel-*-{arch}")))
    return next((x for x in c if os.path.isfile(x)), None)


D = docker_cmd()
WST = wstunnel_bin()
IMG = "anchormesh-babel:trixie"
DF = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
      "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld "
      "&& rm -rf /var/lib/apt/lists/*\n")
TAG = f"amupw{os.getpid()}"
NET = f"{TAG}-net"
AM_ = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NEWB = "python3 /opt/am-new/bin/anchormesh"
NOWSS = "python3 /opt/am-nowss/bin/anchormesh"
NODES = ("a", "b", "l", "m", "g")
LAN = {"l": "192.168.83.1", "m": "192.168.84.1"}
PATHS = {"a": "door-a", "b": "door-b"}
FLOW_PORT = 7948
NBYTES = 262144
SERVE = f"{AMRO} serve --sync-s 3 >>/var/log/anchormesh.log 2>&1"
AGENT = f"{AM_} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1"


def old_ref():
    """The newest commit whose build is below the wrapper contract (PROTO < WRAP_PROTO of this tree): "HEAD^" would
    stop meaning "before the contract" as soon as later commits land on top of it."""
    want = int(re.search(r'(?m)^WRAP_PROTO = (\d+)', open(os.path.join(ROOT, "lib", "anchor_version.py")).read()).group(1))
    revs = subprocess.run(["git", "-C", ROOT, "rev-list", "--first-parent", "--max-count=200", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.split()
    for rev in revs:
        src = subprocess.run(["git", "-C", ROOT, "show", f"{rev}:lib/anchor_version.py"],
                             capture_output=True, text=True).stdout
        m = re.search(r'(?m)^PROTO = (\d+)', src)
        if m and int(m.group(1)) < want:
            return rev[:12]
    sys.exit(f"no commit below protocol {want} in the last 200 - set AM_OLD_REF")


def builds():
    old, nowss = os.path.join(TMP, "old"), os.path.join(TMP, "nowss")
    ref = os.environ.get("AM_OLD_REF") or old_ref()
    tar = subprocess.run(["git", "-C", ROOT, "archive", ref], capture_output=True)
    os.makedirs(old)
    tarfile.open(fileobj=io.BytesIO(tar.stdout)).extractall(old)
    shutil.copytree(ROOT, nowss, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    p = os.path.join(nowss, "lib", "anchor_version.py")
    s = open(p).read()
    s = re.sub(r'(?m)^VERSION = .*$', 'VERSION = "0.99.0-nowss"', s)
    s = re.sub(r'(?m)^WRAP_KINDS = .*$', 'WRAP_KINDS = ("udp",)', s)
    open(p, "w").write(s)
    shutil.copy(WST, os.path.join(TMP, "wstunnel"))
    os.chmod(os.path.join(TMP, "wstunnel"), 0o755)
    for d in (old, nowss):
        os.chmod(d, 0o755)
    os.chmod(TMP, 0o755)
    return ref, old, nowss


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=60):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


def pkill(c, pat):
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


def lossy(action, total):
    n = int(total / 0.1)
    ex("l", "rm -f /tmp/up.out")
    dk("exec", "-d", f"{TAG}-l", "sh", "-c", f"ping -D -i 0.1 -W 1 -c {n} -I {LAN['l']} {LAN['m']} > /tmp/up.out 2>&1")
    time.sleep(2)
    t0 = time.time()
    res = action()
    took = time.time() - t0
    until(lambda: "packets transmitted" in ex("l", "cat /tmp/up.out").stdout, total + 30)
    out = ex("l", "cat /tmp/up.out").stdout
    m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    seqs = sorted({int(x.split("icmp_seq=")[1].split()[0]) for x in out.splitlines() if "icmp_seq=" in x and "time=" in x})
    gaps = [b - a - 1 for a, b in zip(seqs, seqs[1:])] + [0]
    sent, got = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    return sent, sent - got, round(max(gaps) * 0.1, 1), res, round(took, 1)


def vers(c, build=AMRO):
    r = ex(c, f"{build} version --json")
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"_err": r.stdout + r.stderr}


def switch(c, to):
    ex(c, f"ln -sfn /opt/am-{to} /opt/anchormesh")


def record(c, name):
    """The member record of `name` as node c holds it."""
    cl = json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout or "{}")
    return next((m for m in cl.get("members", []) if m["name"] == name), {})


def flow(c):
    """`anchormesh flow` on node c: (exit, {anchor: result}, seconds)."""
    t0 = time.time()
    r = ex(c, f"{AMRO} flow --bytes {NBYTES} --json", timeout=120)
    try:
        got = json.loads(r.stdout[r.stdout.index("{"):]) if "{" in r.stdout else {}
    except ValueError:
        got = {}
    return r.returncode, got, round(time.time() - t0, 1)


def endpoints(c):
    return sorted(x.split("\t")[-1] for x in ex(c, "wg show all endpoints").stdout.splitlines() if x.strip())


def wrapper_kept(an):
    """The upgraded anchor's door and probe as the other anchor and both sites hold them."""
    other = "b" if an == "a" else "a"
    want = (f"wss://{ip_of(an)}:8443/{PATHS[an]}", FLOW_PORT)
    return all((record(x, f"anchor-{an}").get("wss"), record(x, f"anchor-{an}").get("flow")) == want
               for x in (other, "l", "m"))


def upgrade_anchor(c, res):
    r = ex(c, f"{NEWB} version --check --json")
    res["check"] = r.returncode == 0
    r = ex(c, f"{NEWB} drain --json", timeout=60)
    res["drained"] = r.returncode == 0
    pkill(c, "anchormesh serve")
    switch(c, "new")
    time.sleep(1)
    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", SERVE)
    o = "b" if c == "a" else "a"
    res["synced"] = until(lambda: vers(c).get("members", {}).get(f"anchor-{o}", {}).get("proto"), 40)
    res["undrain"] = ex(c, f"{AMRO} drain off").returncode == 0
    res["babel_back"] = until(lambda: len([x for x in ex(c, "ip -4 route show proto babel").stdout.splitlines()
                                           if "dev am0l" in x]) >= 2, 40)
    time.sleep(5)
    return res


if D is None or WST is None:
    print(f"SKIP containers: {'no docker (or AGENT_DOCKER=0)' if D is None else 'no wstunnel binary (AGENT_WSTUNNEL)'}")
else:
    try:
        ref, OLD, NOW = builds()
        print(f"     old build: {ref}", flush=True)
        b = subprocess.run(D + ["build", "-q", "-t", IMG, "-"], input=DF, capture_output=True, text=True, timeout=900)
        check(f"1 image {IMG}", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", "--internal", NET)
        for c in NODES:
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.ip_forward=1", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{OLD}:/opt/am-old:ro", "-v", f"{ROOT}:/opt/am-new:ro", "-v", f"{NOW}:/opt/am-nowss:ro",
                   "-v", f"{TMP}/wstunnel:/usr/bin/wstunnel:ro", IMG, "sleep", "1000000")
            check(f"1 container {c} started", r.returncode == 0, r.stderr)
            switch(c, "old")
        r = ex("a", f"{AMRO} version")
        check("1 the old build speaks protocol 2 (before the wrapper contract)", "protocol 2" in r.stdout, r.stdout)
        ipa = ip_of("a")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24")
        check("1 init anchor-a (old build)", r.returncode == 0, r.stdout + r.stderr)
        ex("a", f"{AMRO} policy allow '*' '*'")
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", SERVE)
        time.sleep(1)
        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 10m").stdout.strip()
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {ip_of('b')}:51820", timeout=90)
        check("1 anchor-b joins (old build)", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", SERVE)
        for an in ("a", "b"):
            cip = record(an, f"anchor-{an}")["address"].split("/")[0]
            dk("exec", "-d", f"{TAG}-{an}", "sh", "-c",
               f"wstunnel server wss://0.0.0.0:8443 -r {PATHS[an]} >/var/log/wstunnel.log 2>&1")
            dk("exec", "-d", f"{TAG}-{an}", "sh", "-c",
               f"python3 /opt/am-old/node/anchor-flow serve --listen {cip}:{FLOW_PORT} --freebind "
               f">/var/log/anchor-flow.log 2>&1")
            r = ex(an, f"{AMRO} wss wss://{ip_of(an)}:8443/{PATHS[an]}")
            check(f"1 anchor-{an} publishes its WSS door", r.returncode == 0, r.stdout + r.stderr)
            r = ex(an, "python3 -c 'import sys; sys.path.insert(0, \"/opt/anchormesh/lib\"); import anchor_join as aj; "
                       f"aj.set_flow(aj.State(\"/etc/anchormesh\"), {FLOW_PORT})'")
            check(f"1 anchor-{an} publishes its probe \"data flows\" (port {FLOW_PORT})", r.returncode == 0, r.stderr)
        for c in ("l", "m"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh of the old build on site-{c}", r.returncode == 0, r.stdout + r.stderr)
            ex(c, f"ip link add lan0 type dummy && ip address add {LAN[c]}/24 dev lan0 && ip link set lan0 up")
            pre = f"{LAN[c].rsplit('.', 1)[0]}.0/24"
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl 10m --prefix {pre}").stdout.strip()
            r = ex(c, f"{AM_} join '{tok}' --name site-{c}", timeout=60)
            check(f"1 site-{c} joins (old build)", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", AGENT)
        for c in ("l", "m"):
            check(f"1 site-{c} knows both doors and probes",
                  until(lambda: all(record(c, f"anchor-{x}").get("wss") and record(c, f"anchor-{x}").get("flow")
                                    for x in "ab"), 40), str(record(c, "anchor-b")))
        for c, o in (("l", "m"), ("m", "l")):
            check(f"1 LAN {c} -> LAN {o} over UDP first", until(lambda: ping(c, LAN[o], LAN[c]), 60))
        for c in ("l", "m"):
            r = ex(c, f"{AM_} site --transport wss --auto-confirm", timeout=120)
            check(f"1 site-{c} switches to transport wss (auto-confirm)", r.returncode == 0, r.stdout + r.stderr)
        for c in ("l", "m"):
            check(f"1 site-{c}: both carriers over WSS (endpoints on loopback)",
                  until(lambda: (lambda e: len(e) == 2 and all(x.startswith("127.0.0.1:") for x in e))(endpoints(c)), 40),
                  str(endpoints(c)))
        for c, o in (("l", "m"), ("m", "l")):
            check(f"1 LAN {c} -> LAN {o}", until(lambda: ping(c, LAN[o], LAN[c]), 60))
        code, got, took = flow("l")
        print(f"     old build, site-l probe {NBYTES} B each way: {took} s, {got}", flush=True)
        check(f"1 the probe moves {NBYTES} B each way to both anchors (old build)", code == 0 and len(got) == 2
              and all(x["ok"] for x in got.values()), str(got))
        time.sleep(5)

        # --- 2: the check of a build that would cut the carrier
        r = ex("a", f"{NOWSS} version --check")
        check("2 `version --check` of a build without wss: exit 1, names the members on wss",
              r.returncode == 1 and "does not carry the carrier wrapper" in r.stdout and "site-l:wss" in r.stdout
              and "anchor-b:wss" in r.stdout, r.stdout + r.stderr)
        r = ex("a", f"{NEWB} version --check --json")
        v = json.loads(r.stdout or "{}")
        check("2 `version --check` of the new build: exit 0, nothing lost, the old-build members named without probe",
              r.returncode == 0 and v["check"]["wrap_lost"] == []
              and set(v["check"]["noprobe"]) == {"anchor-a", "anchor-b", "site-l", "site-m"} - {"anchor-a"},
              r.stdout[-800:] + r.stderr)

        # --- 3: the anchors one at a time
        for c in ("a", "b"):
            res = {}
            sent, lost, gap, _, took = lossy(lambda: upgrade_anchor(c, res), 90)
            print(f"     anchor-{c} upgrade: {took} s, ping {sent} sent / {lost} lost, longest gap {gap} s; {res}",
                  flush=True)
            check(f"3 anchor-{c}: check, drain, sync, drain off by the order", res.get("check") and res.get("drained")
                  and res.get("synced") and res.get("undrain") and res.get("babel_back"), str(res))
            check(f"3 anchor-{c} upgrade: connectivity kept LAN l -> LAN m (longest gap <= 1 s)",
                  sent > 100 and gap <= 1.0, f"sent {sent}, lost {lost}, gap {gap} s")
            check(f"3 anchor-{c}: its door and probe kept (the other anchor and both sites hold them)",
                  until(lambda: wrapper_kept(c), 30), str(record("l", f"anchor-{c}")))
            check(f"3 anchor-{c}: the sites' carriers still over WSS (loopback endpoints)",
                  all(len(endpoints(x)) == 2 and all(e.startswith("127.0.0.1:") for e in endpoints(x)) for x in "lm"))
            code, got, took = flow("l")
            print(f"     after anchor-{c} upgrade, site-l probe {NBYTES} B each way: {took} s, {got}", flush=True)
            check(f"3 anchor-{c}: the probe moves {NBYTES} B each way through the upgraded anchor (> 16 KiB)",
                  code == 0 and got.get(f"anchor-{c}", {}).get("ok") and all(x["ok"] for x in got.values()), str(got))
            lg = ex(c, "cat /var/log/anchormesh.log").stdout
            check(f"3 anchor-{c} (new) names the old-build sites: the probe does not run there",
                  until(lambda: all(f"site-{x} runs anchormesh" in ex(c, "cat /var/log/anchormesh.log").stdout
                                    for x in "lm"), 30), lg[-1200:])

        # --- 4: a node below the contract joining at an anchor that publishes the probe
        t = ex("a", f"{AMRO} token site --name node-g --ttl 10m").stdout.strip()
        r = ex("g", f"python3 /opt/am-old/bin/anchormesh join '{t}' --name node-g", timeout=60)
        check("4 an old-build node joining at anchor-a (probe published): refused, 426 wrap_old with the reason",
              r.returncode != 0 and "carrier wrapper contract" in r.stderr and "probe" in r.stderr
              and f"upgrade the node to anchormesh {av.VERSION}" in r.stderr, r.stdout + r.stderr)
        check("4 ... nobody admitted", "node-g" not in ex("a", "cat /etc/anchormesh/cluster.json").stdout)
        check("4 ... the refusal logged on anchor-a", "wrap_old" in ex("a", "cat /var/log/anchormesh.log").stdout)
        r = ex("g", f"{NEWB} join '{t}' --name node-g", timeout=60)
        check("4 the same token with the new build: admitted", r.returncode == 0, r.stdout[-600:] + r.stderr[-600:])

        # --- 5: the sites
        for c in ("l", "m"):
            r = ex(c, "sh /opt/am-new/agent/install.sh")
            check(f"5 install.sh of the new build on site-{c}", r.returncode == 0, r.stdout + r.stderr)
            pkill(c, "anchormesh agent")
            time.sleep(1)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", AGENT)
        for c in ("l", "m"):
            check(f"5 site-{c} on the new build: carriers still over WSS",
                  until(lambda: len(endpoints(c)) == 2 and all(e.startswith("127.0.0.1:") for e in endpoints(c)), 30)
                  and ex(c, f"{AM_} version").stdout.startswith(f"anchormesh {av.VERSION}"), str(endpoints(c)))
        code, got, took = flow("l")
        print(f"     new build everywhere, site-l probe {NBYTES} B each way: {took} s, {got}", flush=True)
        check(f"5 the probe moves {NBYTES} B each way to both anchors (new build everywhere)", code == 0
              and len(got) == 2 and all(x["ok"] for x in got.values()), str(got))
        check("5 the anchors know the sites' carrier wss from their reports",
              until(lambda: all(vers(x)["members"].get(f"site-{s}", {}).get("carrier") == ["wss"]
                                for x in "ab" for s in "lm"), 40), json.dumps(vers("a").get("members"))[:800])
        r = ex("a", f"{AMRO} version --check --json")
        v = json.loads(r.stdout or "{}")
        check("5 `version --check`: no member without the contract any more (node-g joined on the new build)",
              r.returncode == 0 and v.get("check", {}).get("noprobe") == [], r.stdout[-600:])
        for x, o in (("l", "m"), ("m", "l")):
            check(f"5 LAN {x} -> LAN {o} at the end", until(lambda: ping(x, LAN[o], LAN[x]), 30))
        logs = "".join(ex(x, "cat /var/log/anchormesh.log /var/log/anchormesh-agent.log 2>/dev/null").stdout
                       for x in NODES)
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
