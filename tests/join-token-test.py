#!/usr/bin/env python3
"""Joining by token (CONTRACT §7.7): init -> join -> site token.

    python3 tests/join-token-test.py            # offline part + containers (docker or sudo -n docker)
    JOIN_DOCKER=0 python3 tests/join-token-test.py   # offline part only

Offline (no root, no hosts; WireGuard calls are stubbed):
  1. token limits: lifetime 1 s .. 24 h, purpose anchor|site, bound name; the token is not stored (issued.json keeps
     the id, purpose and expiry only)
  2. admission: a valid site token admits, the same token again - used; expired, altered (purpose changed), other
     cluster, wrong bound name, bad key - refused; a forged answer is detected by the joining node
  3. the `carrier` block from `anchormesh row` passes the core row schema (provision-anchor check)
Containers (debian:trixie + python3, wireguard-tools, iproute2, ping; the product mounted read-only, nothing else):
  4. init on anchor-a, `serve`; join of anchor-b from a clean system by an anchor token; both see each other over the
     carrier (ping both ways, handshakes); anchor-b receives the cluster key over the carrier
  5. anchor-b (an equal anchor) issues a site token; site-1 joins with a LAN prefix; it reaches both anchors;
     anchor-a learns site-1 by sync from anchor-b and routes the site prefix to it
  6. refusals live: the used token, an expired token, an altered token, ttl over 24 h; a site does not get the cluster
     key; member endpoints are not served on the public address; the refused node stays clean; the guard of the member
     endpoints: another local user of an anchor does not get the cluster key of another anchor (root does)
  7. secrets: keys 0600 in a 0700 state directory; tokens appear nowhere in the state or in the repository; the
     repository working tree is unchanged by the test
Exit 0 - all PASS.
"""
import base64
import json
import re
import os
import secrets as rnd
import shutil
import subprocess
import sys
import tempfile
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


def refused(code, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except aj.JoinError as e:
        return e.code == code, f"{e.code}: {e}"
    return False, "admitted"


def git_state():
    return subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=all"],
                          capture_output=True, text=True).stdout


GIT_BEFORE = git_state()
ac.setup_locale({})

# ------------------------------------------------------------------------------------------------ offline
TMP = tempfile.mkdtemp(prefix="am-join-")
aj.apply_wg = lambda st: []   # no root: WireGuard is not touched (returns the peers it did not accept)


def fake_key():
    return base64.b64encode(rnd.token_bytes(32)).decode()


aj.wg_genkey = lambda: (fake_key(), fake_key())

A = aj.State(os.path.join(TMP, "a"))
aj.init(A, "anchor-a", "203.0.113.10:51820", "203.0.113.10:7946", "10.99.0.0/24", "am0", 51820, routing="static")
check("1 init: state 0700, wg.key/cluster.key 0600",
      oct(os.stat(A.dir).st_mode & 0o777) == "0o700"
      and all(oct(os.stat(A.p(f)).st_mode & 0o777) == "0o600" for f in ("wg.key", "cluster.key")))
check("1 init: the first anchor holds the first address", A.self_member()["address"] == "10.99.0.1/32")
check("1 ttl 1h accepted, 24h accepted", aj.parse_ttl("1h") == 3600 and aj.parse_ttl("24h") == 86400)
for bad in ("25h", "0", "2d", "-5", "abc"):
    ok, got = refused("ttl_limit" if bad in ("25h", "0", "2d") else "ttl_bad", aj.parse_ttl, bad)
    check(f"1 ttl {bad!r} refused", ok, got)
check("1 purpose other than anchor|site refused", refused("purpose_bad", aj.issue_token, A, "admin", 60)[0])
check("1 bound name of an existing member refused", refused("name_taken", aj.issue_token, A, "site", 60, "anchor-a")[0])
tok, pl = aj.issue_token(A, "site", 600, prefixes=["192.168.77.0/24"])
check("1 token: prefix, purpose, expiry, endpoint of the issuing anchor, bound prefixes, carrier range",
      tok.startswith("amj1.") and pl["p"] == "site" and pl["exp"] - pl["iat"] == 600 and pl["ep"] == ["203.0.113.10:7946"]
      and pl["pf"] == ["192.168.77.0/24"] and pl["cidr"] == "10.99.0.0/24")
t_pre, _ = aj.issue_token(A, "site", 600, prefixes=["192.168.77.128/25"])   # issued before site-1 takes the /24
check("1 prefixes on an anchor token - prefix_not_site",
      refused("prefix_not_site", aj.issue_token, A, "anchor", 60, prefixes=["192.168.5.0/24"])[0])
check("1 a token prefix over the cluster limit (/16 > /20) - prefix_size",
      refused("prefix_size", aj.issue_token, A, "site", 60, prefixes=["192.168.0.0/16"])[0])
issued = open(A.p("issued.json")).read()
check("1 token is not stored on the anchor (issued.json: id/purpose/expiry only)",
      tok.split(".")[2] not in issued and tok.split(".")[1] not in issued and pl["id"] in issued)


def wire(server):
    """http_json of the joining node -> admit() of `server` (the network is a function call)."""
    def http_json(url, data=None, timeout=10):
        try:
            return 200, aj.admit(server, data)
        except aj.JoinError as e:
            return e.status, {"error": e.code, "message": str(e)}
    aj.http_json = http_json


wire(A)
S = aj.State(os.path.join(TMP, "s"))
aj.join(S, tok, "site-1", prefixes=["192.168.77.0/24"], log=lambda m: None)
check("2 site token admits: site-1 gets an address, anchor-a has it with its prefix",
      S.self_member()["address"] == "10.99.0.2/32"
      and any(m["name"] == "site-1" and m["prefixes"] == ["192.168.77.0/24"] for m in A.load().members))
check("2 site sees anchors only, without the cluster key",
      {m["role"] for m in S.members if m["name"] != "site-1"} == {"anchor"} and not os.path.exists(S.p("cluster.key")))
ok, got = refused("refused", aj.join, aj.State(os.path.join(TMP, "s2")), tok, "site-2", log=lambda m: None)
check("2 the same token again - refused (used)", ok and "already been used" in got, got)
check("2 refused node stays clean (no state)", not os.path.exists(os.path.join(TMP, "s2", "cluster.json")))

now = int(time.time())
t_exp, _ = aj.issue_token(A, "site", 1, now=now - 10)
ok, got = refused("token_expired_node", aj.join, aj.State(os.path.join(TMP, "x1")), t_exp, "site-x", log=lambda m: None)
check("2 expired token - refused by the joining node, the message names both times and the clock",
      ok and "UTC" in got and "NTP" in got, got)
t_fut, _ = aj.issue_token(A, "site", 600, now=now + 3600)   # issued by a clock an hour ahead of this node
ok, got = refused("clock_behind", aj.join, aj.State(os.path.join(TMP, "x3")), t_fut, "site-x", log=lambda m: None)
check("2 token issued in the future (this clock behind) - clock_behind with the times, not 'expired'",
      ok and "3600 s" in got and "NTP" in got, got)


LAST = {}


def admit_err(token, name="site-y", key=None, prefixes=(), ts=None):
    pl, pb, sec = aj.decode_token(token)
    body = {"token": pb, "name": name, "public_key": key or fake_key(), "ts": int(ts or time.time()), "nonce": "n",
            "prefixes": list(prefixes)}
    bs = json.dumps(body, sort_keys=True)
    try:
        aj.admit(A, {"body": bs, "mac": aj.mac(sec, "req", bs.encode())})
        return "admitted"
    except aj.JoinError as e:
        LAST["msg"] = str(e)
        return e.code


check("2 expired token - refused by the anchor", admit_err(aj.issue_token(A, "site", 1, now=now - 10)[0]) == "token_expired")
t_site, _ = aj.issue_token(A, "site", 600)
pl2, pb2, sec2 = aj.decode_token(t_site)
pl2["p"] = "anchor"
altered = f"amj1.{aj.b64e(aj.canon(pl2))}.{aj.b64e(sec2)}"
check("2 altered token (site -> anchor) - token_bad", admit_err(altered) == "token_bad", admit_err(altered))
pl3 = dict(aj.decode_token(t_site)[0], c="0000000000000000")
check("2 token of another cluster - cluster_mismatch",
      admit_err(f"amj1.{aj.b64e(aj.canon(pl3))}.{aj.b64e(sec2)}") == "cluster_mismatch")
t_bound, _ = aj.issue_token(A, "anchor", 600, "anchor-b")
check("2 bound token with another name - name_mismatch", admit_err(t_bound, "anchor-z") == "name_mismatch")
check("2 malformed key - key_bad", admit_err(t_site, key="nope") == "key_bad")
check("2 prefix overlapping another site - prefix_taken",
      admit_err(t_pre, prefixes=["192.168.77.128/25"]) == "prefix_taken", admit_err(t_pre, prefixes=["192.168.77.128/25"]))
check("2 a prefix with a token that binds none - prefix_unbound",
      admit_err(t_site, prefixes=["192.168.90.0/24"]) == "prefix_unbound", admit_err(t_site, prefixes=["192.168.90.0/24"]))
t_b20, _ = aj.issue_token(A, "site", 600, prefixes=["192.168.96.0/20"])
check("2 a prefix outside the token's prefixes - prefix_unbound",
      admit_err(t_b20, prefixes=["192.168.120.0/24"]) == "prefix_unbound")
check("2 a prefix larger than the limit (inside nothing) - prefix_size first",
      admit_err(t_b20, prefixes=["192.168.0.0/16"]) == "prefix_size", admit_err(t_b20, prefixes=["192.168.0.0/16"]))
check(f"2 more than {aj.PREFIXES_MAX} prefixes - prefix_count",
      admit_err(t_b20, prefixes=[f"192.168.{96 + i // 4}.{(i % 4) * 64}/26" for i in range(17)]) == "prefix_count")
real_local = aj.local_nets
aj.local_nets = lambda st: [aj.ipaddress.IPv4Network("192.168.100.0/22")]   # the anchor already routes it
check("2 a prefix overlapping a route of the anchor - prefix_local (its route is not overridden)",
      admit_err(t_b20, prefixes=["192.168.101.0/24"]) == "prefix_local" and "192.168.100.0/22" in LAST["msg"],
      LAST.get("msg"))
aj.local_nets = real_local
check("2 a narrower prefix inside the token's /20 - admitted",
      admit_err(t_b20, name="site-n", prefixes=["192.168.97.0/24"]) == "admitted"
      and next(m for m in A.load().members if m["name"] == "site-n")["prefixes"] == ["192.168.97.0/24"])
t_ck, _ = aj.issue_token(A, "site", 600)
check("2 clock of the joining node 10 min ahead - clock_skew with both times, the difference and the remedy",
      admit_err(t_ck, ts=time.time() + 600) == "clock_skew"
      and re.search(r"\+(599|600|601) s", LAST["msg"]) is not None
      and all(x in LAST["msg"] for x in ("UTC", "±300", "NTP", "not spent")), LAST.get("msg"))
check("2 the token survives a clock refusal: the same token admits once the clock is right",
      admit_err(t_ck, name="site-ck") == "admitted")
check("2 public prefix - prefix_bad", admit_err(t_site, prefixes=["8.8.8.0/24"]) == "prefix_bad")
check("2 garbage token - token_malformed", refused("token_malformed", aj.decode_token, "amj1.xx")[0])
check("2 key with a trailing newline - key_bad (no poisoned state)", admit_err(t_site, key=fake_key() + "\n") == "key_bad")
for pre in ("169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "10.99.0.0/16", "203.0.113.0/24"):
    check(f"2 site prefix {pre} - prefix_bad (no route takeover)", admit_err(t_site, prefixes=[pre]) == "prefix_bad",
          admit_err(t_site, prefixes=[pre]))
for bad in ({"body": json.dumps({"token": aj.b64e(b"[1]")}), "mac": "x"}, {"body": "[]", "mac": "x"},
            {"body": json.dumps({"token": t_site.split(".")[1], "ts": "x"}), "mac": "x"}, {"mac": "x"}, "junk"):
    try:
        aj.admit(A, bad)
        got = "admitted"
    except aj.JoinError as e:
        got = e.code
    except Exception as e:   # noqa: BLE001
        got = repr(e)
    check(f"2 malformed request {str(bad)[:40]!r} - token_malformed", got == "token_malformed", got)
B = aj.State(os.path.join(TMP, "b"))
shutil.copytree(A.dir, B.dir)
B.load()
B.cluster["self"] = "anchor-a2"
B.members.append(dict(A.self_member(), name="anchor-a2", address="10.99.0.250/32", public_key=fake_key()))
B.save()
t_b, _ = aj.issue_token(B, "site", 600)
check("2 a token is redeemed only at its issuing anchor - wrong_anchor elsewhere", admit_err(t_b) == "wrong_anchor",
      admit_err(t_b))
logs = []
added = aj.merge(A, [{"name": "evil", "role": "site", "public_key": fake_key(), "address": "10.99.0.77/32",
                      "prefixes": ["169.254.0.0/16"]}, {"name": "x"}, "junk",
                     {"name": "far", "role": "site", "public_key": fake_key(), "address": "10.98.0.1/32"}], "anchor-z",
                 logs.append)
check("2 sync: invalid/hostile member records are skipped, nothing added, no crash",
      not added and "evil" not in {m["name"] for m in A.members} and len(logs) == 4, str(logs))

real = aj.http_json
t4, _ = aj.issue_token(A, "site", 600)


def forged(url, data=None, timeout=10):
    code, ans = real(url, data, timeout)
    b = json.loads(ans["body"])
    b["members"][0]["endpoint"] = "198.51.100.66:51820"   # a man in the middle redirects the carrier
    return code, {"body": json.dumps(b, sort_keys=True), "mac": ans["mac"]}


aj.http_json = forged
ok, got = refused("answer_forged", aj.join, aj.State(os.path.join(TMP, "x2")), t4, "site-3", log=lambda m: None)
check("2 altered answer of the anchor - answer_forged on the joining node", ok, got)
aj.http_json = real

row = json.load(open(os.path.join(ROOT, "examples", "node.example.json")))
row["carrier"].update(aj.carrier_row(A))
row["carrier"].pop("babel", None)
errs = [e for e in ac.validate(row, namespaces=["door", "host_roles"]) if "carrier" in e]
check("3 `anchormesh row` carrier block passes the core row schema", not errs, str(errs))

# 3b. member endpoints of a live `serve` listener (loopback stands in for the carrier: this anchor 127.0.0.1, anchor-k
# 127.0.0.2, site-k 127.0.0.3). The source names the member; the route back must go into the carrier (carrier_src_ok):
# a spoofed source whose answer would leave over the uplink gets nothing - the cluster key above all.
import http.client  # noqa: E402
import socket  # noqa: E402
import threading  # noqa: E402
C = aj.State(os.path.join(TMP, "c"))
shutil.copytree(A.dir, C.dir)
C.load()
C.self_member()["address"] = "127.0.0.1/32"
C.members.append({"name": "anchor-k", "role": "anchor", "public_key": fake_key(), "address": "127.0.0.2/32",
                  "endpoint": "203.0.113.20:51820", "join": "203.0.113.20:7946", "added": now, "via": "anchor-a"})
C.members.append({"name": "site-k", "role": "site", "public_key": fake_key(), "address": "127.0.0.3/32",
                  "prefixes": [], "added": now, "via": "anchor-a"})
C.save()
CKEY = open(C.p("cluster.key")).read().strip()
ROUTE = {}   # source -> the `ip route get` answer (the real `ip` for the rest: loopback is a local route)
real_run = aj.run


def fake_run(*argv, inp=None, check=True):
    if argv[:5] == ("ip", "-4", "-o", "route", "get") and argv[5] in ROUTE:
        return subprocess.CompletedProcess(argv, 0, ROUTE[argv[5]] + "\n", "")
    return real_run(*argv, inp=inp, check=check)


aj.run = fake_run
srv = aj._Server(("0.0.0.0", 0), "both", C, lambda m: None, {"_seen": {}})
srv.handle_error = lambda *a: None   # the slow connections below are closed under the server on purpose
PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()


def ask(src, path, method="GET", body=None, dst="127.0.0.1"):
    c = http.client.HTTPConnection(dst, PORT, timeout=5, source_address=(src, 0))
    try:
        c.request(method, path, body=body, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        raw = r.read().decode()
        return r.status, raw
    finally:
        c.close()


ROUTE["127.0.0.2"] = "127.0.0.2 dev am0 src 127.0.0.1 uid 0"
code, raw = ask("127.0.0.2", "/v1/cluster-key")
check("3b cluster-key: an anchor member over the carrier gets the key", code == 200 and CKEY in raw, f"{code} {raw[:80]}")
ROUTE["127.0.0.2"] = "127.0.0.2 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0"   # its peer is missing: uplink
code, raw = ask("127.0.0.2", "/v1/cluster-key")
check("3b cluster-key: an anchor source whose route back leaves over the uplink - not_carrier, no key",
      code == 403 and "not_carrier" in raw and CKEY not in raw, f"{code} {raw[:120]}")
code, raw = ask("127.0.0.2", "/v1/members")
check("3b members: the same source over the uplink - not_carrier", code == 403 and "not_carrier" in raw, raw[:120])
code, raw = ask("127.0.0.2", "/v1/leave", "POST", b"{}")
check("3b leave: a spoofed leave over the uplink - refused, the member stays",
      code == 403 and "not_carrier" in raw and any(m["name"] == "anchor-k" for m in C.load().members), raw[:120])
code, raw = ask("127.0.0.2", "/v1/rekey", "POST", json.dumps({"key": fake_key(), "commit": True}).encode())
check("3b rekey: a spoofed rekey over the uplink - refused, the key unchanged",
      code == 403 and "not_carrier" in raw, raw[:120])
ROUTE["127.0.0.3"] = "127.0.0.3 dev am0l3 src 127.0.0.1 uid 0"   # a site over its link
code, raw = ask("127.0.0.3", "/v1/cluster-key")
check("3b cluster-key: a site over its own link - not_anchor, no key", code == 403 and "not_anchor" in raw
      and CKEY not in raw, f"{code} {raw[:120]}")
code, raw = ask("127.0.0.3", "/v1/members")
check("3b members: a site over its link gets anchors only, no key", code == 200 and CKEY not in raw
      and {m["role"] for m in json.loads(raw)["members"]} == {"anchor"}, raw[:120])
ROUTE["127.0.0.9"] = "127.0.0.9 dev am0 src 127.0.0.1 uid 0"   # a LAN host or a stranger with a carrier route
code, raw = ask("127.0.0.9", "/v1/cluster-key")
check("3b cluster-key: a source that is no member - not_member", code == 403 and "not_member" in raw, raw[:120])
ROUTE.pop("127.0.0.2")   # the real `ip`: loopback is a local route - fails closed
code, raw = ask("127.0.0.2", "/v1/cluster-key")
check("3b cluster-key: a local route back (real ip) - not_carrier (fails closed)", code == 403 and "not_carrier" in raw,
      raw[:120])
code, raw = ask("127.0.0.2", "/v1/cluster-key", dst="127.0.0.5")
check("3b cluster-key on another local address of the listener - 404", code == 404 and CKEY not in raw, raw[:80])
check("3b carrier_src_ok: garbage source - False", not aj.carrier_src_ok(C, "x; reboot") and not aj.carrier_src_ok(C, ""))

# F2: a `both` listener (bare serve) - slow public connections do not take the member slots
ROUTE["127.0.0.2"] = "127.0.0.2 dev am0 src 127.0.0.1 uid 0"
slow = []
for _ in range(aj.MAX_CONN):
    s_ = socket.create_connection(("127.0.0.5", PORT), 5)
    s_.sendall(b"POST /v1/join HTTP/1.1\r\n")   # never finished: holds a public slot until the timeout
    slow.append(s_)
time.sleep(0.5)
try:
    code, raw = ask("127.0.0.2", "/v1/members")
except OSError as e:
    code, raw = 0, str(e)
check(f"3b both listener: {aj.MAX_CONN} slow public connections - a member still served over the carrier",
      code == 200, f"{code} {raw[:80]}")
try:
    code, raw = ask("127.0.0.3", "/v1/join", "POST", b"{}", dst="127.0.0.5")
except OSError as e:
    code, raw = 0, str(e)
check("3b both listener: the public slots are full - the next public connection is closed", code == 0, f"{code}")
for s_ in slow:
    s_.close()
srv.shutdown()
srv.server_close()
aj.run = real_run

# 3c. fixes of the review 2026-11-21 (THREAT-MODEL.md, review log)
import anchor_policy as apol  # noqa: E402
import anchor_up as aup  # noqa: E402
done = []
th = threading.Thread(target=lambda: [done.append(1) for _ in [0] if C.locked().__enter__() is None
                                      and C.locked().__enter__() is None])
th.daemon = True
th.start()
th.join(5)
check("3c state lock is re-entrant within a thread (no self-deadlock: up holding it while the cluster key arrives)",
      done == [1])
D_ = aj.State(os.path.join(TMP, "d"))
shutil.copytree(A.dir, D_.dir)
D_.load()
victim = os.path.join(TMP, "victim")
open(victim, "w").write("root's file\n")
os.symlink(victim, D_.p("cluster.json.tmp"))
D_.save()
check("3c write: a planted link at the temp file never redirects the write",
      open(victim).read() == "root's file\n" and not os.path.islink(D_.p("cluster.json"))
      and json.load(open(D_.p("cluster.json")))["self"] == "anchor-a")
os.unlink(D_.p("lock")) if os.path.exists(D_.p("lock")) else None
os.symlink(victim, D_.p("lock"))
try:
    with D_.locked():
        got = "locked through the link"
except OSError as e:
    got = f"refused: {e.strerror}"
check("3c lock: a planted link at the lock file is refused, its target untouched",
      got.startswith("refused") and open(victim).read() == "root's file\n", got)
os.makedirs(os.path.join(TMP, "elsewhere"))
os.symlink(os.path.join(TMP, "elsewhere"), D_.p("board"))
ok, got = refused("state_link", D_.write, "board/writer.token", "x\n")
check("3c write: a subdirectory linked out of the state directory - state_link, nothing written there",
      ok and not os.listdir(os.path.join(TMP, "elsewhere")), got)
g = aj.guard_text(C)
check("3c guard: member ports of the carrier range - only root and the service user (output), only from the carrier"
      " and link interfaces (forward)",
      f"ip daddr 10.99.0.0/24 tcp dport {{ 7946 }} meta skuid != {{ 0, {os.stat(C.dir).st_uid} }} reject" in g
      and 'iifname "am0" return' in g and 'iifname "am0l*" return' in g
      and g.count("ip daddr 10.99.0.0/24 tcp dport { 7946 }") == 2, g)
C.load()
C.members[-2]["join"] = "203.0.113.20:7950"   # anchor-k serves its member endpoints on another port
check("3c guard: the member ports of every anchor", "tcp dport { 7946, 7950 }" in aj.guard_text(C), aj.guard_text(C))

calls = []
real_sync, real_agree = aj.sync_once, aj.agree_address
aj.sync_once = lambda *a, **k: calls.append("sync")
aj.agree_address = lambda *a, **k: calls.append("claim") or "10.99.0.200/32"
t_sp, _ = aj.issue_token(A, "site", 600)
admit_err(t_sp, name="site-sp")
pl_, pb_, sec_ = aj.decode_token(t_sp)
calls.clear()
bs_ = json.dumps({"token": pb_, "name": "site-sp2", "public_key": fake_key(), "ts": int(time.time()), "nonce": "n",
                  "prefixes": []}, sort_keys=True)
try:
    aj.admit(A, {"body": bs_, "mac": aj.mac(sec_, "req", bs_.encode())}, sync=True)
    got = "admitted"
except aj.JoinError as e:
    got = e.code
check("3c a spent token with a new key - token_used before any sync or address claim (no address exhaustion)",
      got == "token_used" and calls == [], f"{got} {calls}")
calls.clear()
t_nk, _ = aj.issue_token(A, "site", 600)
pl_, pb_, sec_ = aj.decode_token(t_nk)
bs_ = json.dumps({"token": pb_, "name": "anchor-a", "public_key": fake_key(), "ts": int(time.time()), "nonce": "n",
                  "prefixes": []}, sort_keys=True)
try:
    aj.admit(A, {"body": bs_, "mac": aj.mac(sec_, "req", bs_.encode())}, sync=True)
    got = "admitted"
except aj.JoinError as e:
    got = e.code
check("3c a taken name - name_taken before any address claim", got == "name_taken" and calls == [], f"{got} {calls}")
aj.sync_once, aj.agree_address = real_sync, real_agree

apol.change(A, "allow", "tag:office", "site:nas", log=lambda m: None)
check("3c policy names site:nas - named_sites", "nas" in apol.named_sites(A.load()))
check("3c a site named by a rule with an unbound token - name_in_policy (no inherited access)",
      admit_err(aj.issue_token(A, "site", 600)[0], name="nas") == "name_in_policy", LAST.get("msg"))
check("3c the same name with a token bound to it - admitted",
      admit_err(aj.issue_token(A, "site", 600, "nas")[0], name="nas") == "admitted", LAST.get("msg"))

E_ = aj.State(os.path.join(TMP, "e"))
shutil.copytree(A.dir, E_.dir)
E_.load()
E_.self_member()["added"] = int(E_.self_member()["added"]) + 1000   # a later anchor of the same name
E_.save()
tA, plA = aj.issue_token(A, "site", 600)
pl_, pb_, sec_ = aj.decode_token(tA)
bs_ = json.dumps({"token": pb_, "name": "site-aa", "public_key": fake_key(), "ts": int(time.time()), "nonce": "n",
                  "prefixes": []}, sort_keys=True)
try:
    aj.admit(E_, {"body": bs_, "mac": aj.mac(sec_, "req", bs_.encode())})
    got = "admitted"
except aj.JoinError as e:
    got = e.code
check("3c a token of an anchor is refused by a later anchor of the same name - wrong_anchor",
      "aa" in plA and got == "wrong_anchor", got)

C.load()
C.members.append({"name": "site-mv", "role": "site", "public_key": fake_key(), "address": "127.0.0.20/32",
                  "prefixes": [], "added": now, "via": "anchor-a",
                  "prev": {"address": "127.0.0.21/32", "until": now + 3600}})
C.members.append({"name": "anchor-mv", "role": "anchor", "public_key": fake_key(), "address": "127.0.0.21/32",
                  "endpoint": "203.0.113.21:51820", "join": "203.0.113.21:7946", "added": now, "via": "anchor-a"})
check("3c member_by_ip: the current address wins over a former one in any order",
      C.member_by_ip("127.0.0.21")["name"] == "anchor-mv")
C.members[-1]["address"] = "127.0.0.22/32"
C.members[-1]["prev"] = {"address": "127.0.0.21/32", "until": now + 3600}
check("3c member_by_ip: one former address claimed by two members - nobody", C.member_by_ip("127.0.0.21") is None)

rc_ = os.path.join(TMP, "resolv.conf")
open(rc_, "w").write("nameserver 127.0.0.53\nnameserver 10.20.30.40\nnameserver fe80::1\nsearch x\n")
check("3c nameservers of the node count as reached networks (loopback stub skipped)",
      [str(x) for x in aj.nameservers((rc_,))] == ["10.20.30.40/32"])

up_dir = aj.State(os.path.join(TMP, "u"))
os.makedirs(up_dir.dir)
open(up_dir.p("up.json"), "w").write(json.dumps({"site": "/tmp/plugins-of-someone"}))
real_euid = aup.os.geteuid
aup.os.geteuid = lambda: 0
ok, got = refused("up_file_owner", aup.read_trusted, up_dir, "up.json", {})
aup.os.geteuid = real_euid
check("3c up.json not root's under root - up_file_owner (the service user never picks what root runs)",
      ok or os.geteuid() == 0, got)
shutil.rmtree(TMP)

# ------------------------------------------------------------------------------------------------ containers
def docker_cmd():
    if os.environ.get("JOIN_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


D = docker_cmd()
IMAGE = "anchormesh-join-test:trixie-nft"
DOCKERFILE = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
              "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables && rm -rf /var/lib/apt/lists/*\n")
TAG = f"amjt{os.getpid()}"
NET = f"{TAG}-net"
AM = "python3 /opt/anchormesh/bin/anchormesh"


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=60):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


def ip_of(c):
    return dk("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{TAG}-{c}").stdout.strip()


def ping(c, addr, tries=10):
    for _ in range(tries):
        if ex(c, f"ping -c 1 -W 2 {addr}").returncode == 0:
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


def members(c):
    p = ex(c, f"{AM} status --json")
    return {m["name"]: m for m in json.loads(p.stdout)["members"]} if p.returncode == 0 else {}


if D is None:
    print("SKIP containers: no docker (or JOIN_DOCKER=0)")
else:
    try:
        b = subprocess.run(D + ["build", "-q", "-t", IMAGE, "-"], input=DOCKERFILE, capture_output=True, text=True,
                           timeout=900)
        check("4 image debian:trixie + wireguard-tools", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", NET)
        for c in ("a", "b", "s", "c"):
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", NET,
                   "--cap-add", "NET_ADMIN", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   "-v", f"{ROOT}:/opt/anchormesh:ro", IMAGE, "sleep", "infinity")
            check(f"4 container {c} started", r.returncode == 0, r.stderr)
        ipa, ipb = ip_of("a"), ip_of("b")
        r = ex("a", f"{AM} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24 --routing static")
        check("4 init on anchor-a", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", f"{AM} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        r = ex("b", "test ! -e /etc/anchormesh && ! ip link show am0 >/dev/null 2>&1 && echo CLEAN")
        check("4 anchor-b is clean before join", "CLEAN" in r.stdout)
        time.sleep(1)
        t1 = ex("a", f"{AM} token anchor --name anchor-b --ttl 10m")
        T1 = t1.stdout.strip()
        check("4 anchor token issued on anchor-a", t1.returncode == 0 and T1.startswith("amj1."), t1.stderr)
        r = ex("b", f"{AM} join '{T1}' --name anchor-b --endpoint {ipb}:51820", timeout=90)
        check("4 join of anchor-b by the token (cluster key over the carrier)",
              r.returncode == 0 and "cluster key received" in r.stdout, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", f"{AM} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        check("4 anchor-a -> anchor-b over the carrier (10.99.0.2)", ping("a", "10.99.0.2"))
        check("4 anchor-b -> anchor-a over the carrier (10.99.0.1)", ping("b", "10.99.0.1"))
        ma, mb = members("a"), members("b")
        names_b = [m["name"] for m in json.loads(ex("b", f"{AM} status --json").stdout or "{}").get("members", [])]
        check("4 the joined anchor lists itself once", sorted(names_b) == ["anchor-a", "anchor-b"], str(names_b))
        check("4 both anchors list each other with a handshake",
              ma.get("anchor-b", {}).get("handshake_s") is not None and mb.get("anchor-a", {}).get("handshake_s") is not None,
              f"{ma} {mb}")

        t2 = ex("b", f"{AM} token site --ttl 10m --prefix 192.168.77.0/24")
        T2 = t2.stdout.strip()
        check("5 anchor-b (joined) issues a site token", t2.returncode == 0 and T2.startswith("amj1."), t2.stderr)
        r = ex("s", f"{AM} join '{T2}' --name site-1 --prefix 192.168.77.0/24", timeout=60)
        check("5 site-1 joins by the site token", r.returncode == 0, r.stdout + r.stderr)
        s_addr = members("s").get("site-1", {}).get("address", "").split("/")[0]
        check("5 site-1 -> anchor-b over the carrier", ping("s", "10.99.0.2"))
        check("5 anchor-a learns site-1 by sync from anchor-b", until(lambda: "site-1" in members("a")), str(members("a")))
        check("5 site-1 -> anchor-a over the carrier (site peers with every anchor)", ping("s", "10.99.0.1"))
        check("5 anchor-a -> site-1", ping("a", s_addr), s_addr)
        r = ex("a", "ip route show 192.168.77.0/24")
        check("5 anchor-a routes the site prefix into the carrier", "dev am0" in r.stdout, r.stdout)
        r = ex("s", "wg show am0 peers | wc -l")
        check("5 site-1 has exactly the two anchors as peers", r.stdout.strip() == "2", r.stdout)

        r = ex("c", f"{AM} join '{T1}' --name anchor-c --endpoint {ip_of('c')}:51820", timeout=60)
        check("6 the token bound to anchor-b, another name - refused", r.returncode == 1 and "bound to the name" in r.stderr,
              r.stderr)
        r = ex("c", f"{AM} join '{T1}' --name anchor-b --endpoint {ip_of('c')}:51820", timeout=60)
        check("6 the used anchor token - refused", r.returncode == 1 and "already been used" in r.stderr, r.stderr)
        te = ex("a", f"{AM} token site --ttl 2s").stdout.strip()
        time.sleep(3)
        r = ex("c", f"{AM} join '{te}' --name site-c", timeout=60)
        check("6 an expired token - refused", r.returncode == 1 and "expired" in r.stderr, r.stderr)
        t3 = ex("a", f"{AM} token site --ttl 10m").stdout.strip()
        pl, pb, sec = aj.decode_token(t3)
        pl["p"] = "anchor"
        t3x = f"amj1.{aj.b64e(aj.canon(pl))}.{aj.b64e(sec)}"
        r = ex("c", f"{AM} join '{t3x}' --name anchor-c --endpoint {ip_of('c')}:51820", timeout=60)
        check("6 an altered token (site -> anchor) - refused", r.returncode == 1 and "does not verify" in r.stderr, r.stderr)
        r = ex("c", "test ! -e /etc/anchormesh/cluster.json && ! ip link show am0 >/dev/null 2>&1 && echo CLEAN")
        check("6 the refused node stays clean", "CLEAN" in r.stdout, r.stdout)
        r = ex("a", f"{AM} token anchor --ttl 25h")
        check("6 ttl over 24 h - refused", r.returncode == 1 and "token lifetime" in r.stderr, r.stderr)
        get = "python3 -c \"import urllib.request,sys;\ntry: print(urllib.request.urlopen(sys.argv[1],timeout=5).status)\n" \
              "except Exception as e: print(getattr(e,'code',e))\" "
        r = ex("c", "python3 -c \"import socket;s=socket.create_connection(('%s',7946),5);"
                    "s.sendall(b'POST /v1/join HTTP/1.1\\r\\nContent-Length: zz\\r\\n\\r\\n');print(s.recv(64))\"" % ipa)
        check("6 garbage request to the join endpoint - 400", "400" in r.stdout, r.stdout + r.stderr)
        r = ex("c", get + f"http://{ipa}:7946/v1/members")
        check("6 the join endpoint still serves after garbage", r.stdout.strip() == "404", r.stdout + r.stderr)
        r = ex("s", get + "http://10.99.0.1:7946/v1/cluster-key")
        check("6 a site does not get the cluster key (403)", r.stdout.strip() == "403", r.stdout + r.stderr)
        r = ex("c", get + f"http://{ipa}:7946/v1/members")
        check("6 member list is not served on the public address (404)", r.stdout.strip() == "404", r.stdout + r.stderr)
        r = ex("b", "nft list table inet anchormesh_guard")
        check("6 guard of the member endpoints set by serve on anchor-b", r.returncode == 0 and "skuid" in r.stdout,
              r.stdout + r.stderr)
        r = ex("b", get + "http://10.99.0.1:7946/v1/cluster-key")
        check("6 anchor-b (root) fetches the cluster key from anchor-a", r.stdout.strip() == "200", r.stdout + r.stderr)
        r = ex("b", "setpriv --reuid=65534 --regid=65534 --clear-groups " + get + "http://10.99.0.1:7946/v1/cluster-key")
        check("6 another local user on anchor-b does not get the cluster key of anchor-a (guard: connection refused)",
              r.stdout.strip() not in ("200", "") and "403" not in r.stdout, r.stdout + r.stderr)

        r = ex("b", "stat -c '%a %n' /etc/anchormesh /etc/anchormesh/wg.key /etc/anchormesh/cluster.key")
        check("7 anchor-b: state 700, wg.key/cluster.key 600",
              r.stdout.split() == ["700", "/etc/anchormesh", "600", "/etc/anchormesh/wg.key", "600",
                                   "/etc/anchormesh/cluster.key"], r.stdout)
        leaks = []
        for c in ("a", "b", "s"):
            for t in (T1, T2, t3):
                if ex(c, f"grep -rqF '{t.split('.')[2]}' /etc/anchormesh /var/log/anchormesh.log 2>/dev/null").returncode == 0:
                    leaks.append(c)
        check("7 token secrets appear nowhere in the state or logs of the nodes", not leaks, str(leaks))
        g = subprocess.run(["grep", "-rlF", "--exclude-dir=.git", T1.split(".")[2], ROOT], capture_output=True, text=True)
        check("7 token secrets are not in the repository", g.stdout == "", g.stdout)
    finally:
        for c in ("a", "b", "s", "c"):
            dk("rm", "-f", f"{TAG}-{c}")
        dk("network", "rm", NET)

check("7 repository working tree unchanged by the test", git_state() == GIT_BEFORE)
print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)
