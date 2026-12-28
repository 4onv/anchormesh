"""Key rotation (CONTRACT §7.6 "Key rotation", §7.7 "Key rotation"): the WireGuard key of a site or an anchor and the
cluster key, without a loss of connectivity in a babel cluster.

A node key — `anchormesh rekey` on the node itself (only the holder of the old key asks: requests go over the carrier,
WireGuard authenticates the source address). Make-before-break by routing, not by a second peer (WireGuard forbids
two peers with the same AllowedIPs, and Babel needs one peer per link):

  drain   Babel (udp 6696) on a link is dropped both ways by an element of the nft set `anchormesh_drain` with a
          timeout (a dead rotation lifts it by itself); Babel moves the routes to the other anchors while the link
          still carries data, so nothing is lost on the way.
  switch  a site: link by link — the anchor of that link takes the new key for this site's link only (a local
          override `rekey-peers.json`, the member record is unchanged yet), the site puts the new key on that link
          (`wg.key.next`), the link answers, the drain is lifted, Babel settles, the next link. An anchor: all its
          site links at once (they are drained), the other anchors take the new record, the anchor switches itself;
          the sites learn its new key from the other anchors' member answers in their next round.
  commit  the new record (rev+1) goes to every anchor that answers, the old key gets a tombstone with reason
          `rotated` (it never comes back and never joins again; the member stays), `wg.key.next` becomes `wg.key`;
          anchors that missed it take the record by sync (a newer record may change the key only when the old key
          carries a `rotated` tombstone of the same name).

The last path cannot be drained (a site with one anchor, a link with no other live link): the switch then costs a
handshake (a few seconds), and the rotation says so. A rotation broken in the middle is resumed by running
`anchormesh rekey` again (rekey.json keeps the links done). Static clusters: not supported (one interface, one key).

The cluster key — `anchormesh cluster-key rotate` on any anchor: a new random key with a generation
`key_gen {gen, changed, by, fp}` (fp — sha256 of the key, 16 hex); anchors learn a newer generation from each other's
member answers and fetch the key over the carrier from the anchor that has it (checked against fp). An anchor that
knows a newer generation but does not hold the key issues no tokens and admits nobody (`key_stale`); a token made
under an older key is refused (`token_old_key`). The secret travels over the carrier only, as at the join.
"""
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import time

import anchor_join as aj
import anchor_routing as ar
import anchor_trust as at  # noqa: E402 - the trusted anchor set (imports anchor_join back, uses it at call time)
from anchor_i18n import T

REKEY = "rekey.json"            # a rotation in progress on this node: {key, from, started, done: [anchors]}
NEXT = "wg.key.next"            # the new private key while the rotation lasts
PEERS = "rekey-peers.json"      # an anchor: {site: {key, from, at}} - a site link already switched to its new key
DRAIN_TABLE = "anchormesh_drain"
DRAIN_TTL = 120                 # a drain left by a dead rotation lifts by itself
OPT = {"drain_s": 20, "settle_s": 8, "switch_s": 20, "wait_s": 120}


# ------------------------------------------------------------------------------------------------ data
def pending(st):
    rk = st.read_json(REKEY)
    return rk if isinstance(rk, dict) and isinstance(rk.get("key"), str) else None


def rotated(st, name, key):
    return any(t.get("reason") == "rotated" and t.get("name") == name and t.get("public_key") == key
               for t in st.cluster.get("tombstones", []))


def take_key(st, m, key, by, now=None, log=print):
    """Member m gets key (the caller holds the lock and saves): the old key under a `rotated` tombstone, last-seen
    carried over (a rotated member is not a ghost), an override for it dropped."""
    now = int(time.time() if now is None else now)
    old = m["public_key"]
    if old == key:
        return False
    if old not in st.revoked():
        st.tombstones().append({"name": m["name"], "role": m["role"], "public_key": old, "address": m["address"],
                                "removed": now, "by": by, "reason": "rotated", "to": key})
    m["public_key"] = key
    seen = st.read_json("seen.json", {}) or {}
    if old in seen:
        seen[key] = max(seen.pop(old), seen.get(key, 0))
        st.write_json("seen.json", seen)
    drop_override(st, m["name"])
    log(T("join.rekey.taken", name=m["name"], by=by))
    return True


def drop_override(st, name):
    o = st.read_json(PEERS, {}) or {}
    if name in o:
        o.pop(name)
        st.write_json(PEERS, o)


def check_new_key(st, m, key):
    if not isinstance(key, str) or not aj.WGKEY_RE.match(key):
        raise aj.JoinError("key_bad", 400)
    if key in st.revoked():
        raise aj.JoinError("key_revoked", 403)
    if any(x["public_key"] == key and x["name"] != m["name"] for x in st.members):
        raise aj.JoinError("key_taken", 409)


# ------------------------------------------------------------------------------------------------ anchor endpoint
def accept(st, src, raw, now=None, log=print):
    """POST /v1/rekey on an anchor (carrier address only; the source address names the member, WireGuard proved it).
    {"key": NEW} - a site switches its link to this anchor (override, the record unchanged);
    {"key": NEW, "commit": true} - the new record (rev+1), the old key under a `rotated` tombstone.
    Returns (answer, delay of the apply: the answer leaves over the old key first)."""
    now = int(time.time() if now is None else now)
    try:
        req = json.loads(raw)
        if not isinstance(req, dict):
            raise ValueError
    except (ValueError, UnicodeDecodeError):
        raise aj.JoinError("report_bad", 400)
    key, commit = req.get("key"), req.get("commit") is True
    with st.locked():
        st.load()
        if st.cluster.get("removed"):
            raise aj.JoinError("self_removed", 403, name=st.name)
        m = st.member_by_ip(src, now)
        if m is None:
            raise aj.JoinError("not_member", 403, ip=src)
        if ar.mode(st) != "babel":
            raise aj.JoinError("rekey_static", 400)
        if key == m["public_key"]:   # the commit repeated (a lost answer): answered again; a link request with the
            if not commit and (st.read_json(PEERS, {}) or {}).get(m["name"]):   # current key reverts the link switch
                drop_override(st, m["name"])
                return {"ok": True}, 0.5
            return {"ok": True, "you": m}, 0
        check_new_key(st, m, key)
        if not commit:
            if m["role"] != "site":
                raise aj.JoinError("rekey_bad", 400)
            o = st.read_json(PEERS, {}) or {}
            o[m["name"]] = {"key": key, "from": m["public_key"], "at": now}
            st.write_json(PEERS, o)
            log(T("join.rekey.link", name=m["name"]))
            return {"ok": True}, 0.5
        take_key(st, m, key, m["name"], now, log)
        m.update(rev=int(m.get("rev", 0) or 0) + 1, changed=now, by=st.name)
        st.save()
        return {"ok": True, "you": m}, (1.0 if m["role"] == "anchor" else 0.5)


# ------------------------------------------------------------------------------------------------ drain
def _drain_setup(port=None):
    port = port or ar.BABEL_PORT
    if ar.run("nft", "list", "table", "inet", DRAIN_TABLE).returncode == 0:
        return True
    return ar.nft(f"""table inet {DRAIN_TABLE} {{
\tset drained {{ type ifname; flags timeout; }}
\tchain input {{ type filter hook input priority -10; policy accept; iifname @drained udp dport {port} drop; }}
\tchain output {{ type filter hook output priority -10; policy accept; oifname @drained udp dport {port} drop; }}
}}
""").returncode == 0


def drain(ifcs, ttl=DRAIN_TTL, port=None):
    if not _drain_setup(port):
        return False
    for ifc in ifcs:
        ar.run("nft", "delete", "element", "inet", DRAIN_TABLE, "drained", f'{{ "{ifc}" }}')
        if ar.run("nft", "add", "element", "inet", DRAIN_TABLE, "drained",
                  f'{{ "{ifc}" timeout {ttl}s }}').returncode:
            return False
    return True


def undrain(ifcs=None):
    ar.run("nft", "delete", "table", "inet", DRAIN_TABLE+"_out")
    if ifcs is None:
        ar.run("nft", "delete", "table", "inet", DRAIN_TABLE)
        return
    for ifc in ifcs:
        ar.run("nft", "delete", "element", "inet", DRAIN_TABLE, "drained", f'{{ "{ifc}" }}')


def babel_on(ifcs):
    """Kernel routes Babel installed through any of these interfaces."""
    out = ar.run("ip", "-4", "route", "show", "table", "all", "proto", "babel", check=True).stdout.splitlines()
    return [ln for ln in out if any(f" dev {i} " in ln + " " for i in ifcs)]


def wait(fn, s, step=0.5):
    end = time.time() + s
    while time.time() < end:
        if fn():
            return True
        time.sleep(step)
    return fn()


def wait_drained(ifcs, s, log):
    """Until no Babel route goes through the drained links (Babel moved them), then a second for packets in flight."""
    ok = wait(lambda: not babel_on(ifcs), s)
    time.sleep(1)
    return ok


def live_links(st, but=()):
    """Link interfaces (other than `but`) with a recent handshake - another path Babel can take."""
    now = time.time()
    out = []
    for ln in ar.run("wg", "show", "all", "latest-handshakes").stdout.splitlines():
        f = ln.split("\t")
        if len(f) == 3 and f[0].startswith(ar.link_prefix(st)) and f[0] not in but \
                and f[2].isdigit() and now - int(f[2]) < aj.HEALTH_HS_MAX:
            out.append(f[0])
    return out


def link_handshake(ifc):
    f = ar.run("wg", "show", ifc, "latest-handshakes").stdout.split()
    return int(f[1]) if len(f) >= 2 and f[1].isdigit() else 0


# ------------------------------------------------------------------------------------------------ node rotation
def _start(st, log):
    """The rotation of this node: the one in progress, or a new key."""
    rk = pending(st)
    me = st.self_member()
    if rk and rk.get("from") == me["public_key"] and os.path.isfile(st.p(NEXT)):
        log(T("join.rekey.resume", done=", ".join(rk.get("done", [])) or "-"))
        return rk
    priv, pub = aj.wg_genkey()
    st.write(NEXT, priv + "\n")
    rk = {"key": pub, "from": me["public_key"], "started": int(time.time()), "done": []}
    st.write_json(REKEY, rk)
    return rk


def _post(st, a, body, timeout=5):
    try:
        code, ans = aj.http_json(aj.member_url(st, a, "/v1/rekey"), body, timeout=timeout)
    except (OSError, ValueError) as e:
        return None, str(e)
    if code == 200 and isinstance(ans, dict) and ans.get("ok"):
        return ans, None
    return None, (ans.get("message") if isinstance(ans, dict) else code)


def _finish(st, rk, you, log):
    """This node takes the new key for good: wg.key.next -> wg.key, its own record, everything re-applied."""
    with st.locked():
        st.load()
        me = st.self_member()
        os.replace(st.p(NEXT), st.p("wg.key"))
        if me["role"] == "anchor":
            take_key(st, me, rk["key"], st.name, log=log)
            me.update(rev=int(me.get("rev", 0) or 0) + 1, changed=int(time.time()), by=st.name)
        else:
            me["public_key"] = rk["key"]
        if isinstance(you, dict) and you.get("public_key") == rk["key"]:
            for k in ("rev", "changed", "by"):
                if you.get(k) is not None:
                    me[k] = you[k]
        try:
            os.unlink(st.p(REKEY))
        except OSError:
            pass
        st.save()
        bad = aj.apply_wg(st)
    if bad:
        log(T("join.sync.peer_failed", names=", ".join(bad)))


def refresh_unit_conf(st, path=None):
    """An anchor under `up`: wg-quick@<if> owns the carrier and its file carries the private key - the new one goes
    there too (a reboot must not bring the old key back; the next `up` renders it anyway)."""
    path = path or f"/etc/wireguard/{st.cluster['wg_if']}.conf"
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(st.p("wg.key"), encoding="utf-8") as fh:
            key = fh.read().strip()
    except OSError:
        return False
    new = re.sub(r"(?m)^PrivateKey\s*=.*$", lambda _: f"PrivateKey = {key}", text)
    if new == text:
        return False
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(new)
    os.replace(tmp, path)
    return True


def rekey(st, log=print, **opt):
    """`anchormesh rekey`: a new WireGuard key for this node. Returns a summary dict."""
    o = dict(OPT, **{k: v for k, v in opt.items() if v is not None})
    st.load()
    if st.cluster.get("removed"):
        raise aj.JoinError("self_removed", 403, name=st.name)
    if ar.mode(st) != "babel":
        raise aj.JoinError("rekey_static", 400)
    with st.locked():
        st.load()
        rk = _start(st, log)
    if st.role == "site":
        return _rekey_site(st, rk, o, log)
    return _rekey_anchor(st, rk, o, log)


def require_drain(st, ifcs, seconds, log):
    try:
        if not drain(ifcs, port=ar.babel_port(st)):
            raise aj.JoinError("internal", 500, err="nft")
        if not wait_drained(ifcs, seconds, log):
            raise aj.JoinError("drain_no_anchor", 409)
    except Exception:
        undrain(ifcs)
        raise


def _rekey_site(st, rk, o, log):
    out = {"role": "site", "switched": [], "skipped": [], "gap": []}
    for a in sorted(at.effective(st), key=lambda x: x["name"]):   # the links this site has (anchor-set document)
        if a["name"] in rk["done"]:
            if not aj.probe(st.carrier_ip(a), tries=2):   # resumed: the anchor may have lost the switch - ask again
                _post(st, a, {"key": rk["key"]})
            continue
        ifc = ar.link_if(st, a)
        drained = bool(live_links(st, but=(ifc,)))
        if drained:
            log(T("join.rekey.draining", ifc=ifc, name=a["name"]))
            require_drain(st, [ifc], o["drain_s"], log)
        else:
            out["gap"].append(a["name"])
            log(T("join.rekey.no_drain", ifc=ifc, name=a["name"]))
        ans, err = _post(st, a, {"key": rk["key"]})
        if ans is None:
            undrain([ifc])
            out["skipped"].append(a["name"])
            log(T("join.rekey.skipped", name=a["name"], err=err))
            continue
        time.sleep(0.7)   # the anchor peers the new key 0.5 s after its answer: our first handshake must find it
        with st.locked():
            st.load()
            rk["done"] = sorted(set(rk["done"]) | {a["name"]})
            st.write_json(REKEY, rk)
            aj.apply_wg(st)
        ok = wait(lambda: aj.probe(st.carrier_ip(a), tries=1), o["switch_s"], step=0.2)
        undrain([ifc])
        log(T("join.rekey.switched", ifc=ifc, name=a["name"], ok="ok" if ok else "-"))
        if not ok:   # never drain the next link while this one is dead: stop, `anchormesh rekey` again resumes
            raise aj.JoinError("rekey_link_dead", 502, ifc=ifc, name=a["name"])
        out["switched"].append(a["name"])
        if drained:
            time.sleep(o["settle_s"])   # Babel brings the routes back over this link before the next is drained
    you = None
    committed = []
    for a in sorted(at.effective(st), key=lambda x: (x["name"] not in rk["done"], x["name"])):
        if a["name"] not in rk["done"]:
            continue   # an anchor that did not switch the link takes the record by sync from the others
        ans, err = _post(st, a, {"key": rk["key"], "commit": True})
        if ans is not None:
            committed.append(a["name"])
            you = you or ans.get("you")
        else:
            log(T("join.rekey.commit_failed", name=a["name"], err=err))
    if not committed:
        raise aj.JoinError("rekey_no_anchor", 503)
    _finish(st, rk, you, log)
    out["committed"] = committed
    log(T("join.rekey.done", name=st.name, n=len(committed)))
    return out


def _rekey_anchor(st, rk, o, log):
    others = [a for a in st.anchors() if a["name"] != st.name]
    if not others:
        raise aj.JoinError("rekey_single_anchor", 400)
    sites = ar.site_views(st)
    ifcs = [ar.link_if(st, s) for s in sites]
    out = {"role": "anchor", "drained": bool(ifcs), "committed": [], "late": []}
    if ifcs:
        log(T("join.rekey.draining", ifc=", ".join(ifcs), name=st.name))
        require_drain(st, ifcs, o["drain_s"], log)
    t0 = int(time.time())
    if rk.get("committed"):   # resumed after a commit reached an anchor: it peers the new key - switch first, then
        _finish(st, rk, None, log)   # repeat the commits over the new key (a repeated commit is answered again)
    for a in sorted(others, key=lambda x: x["name"]):
        ans, err = _post(st, a, {"key": rk["key"], "commit": True})
        if ans is not None:
            out["committed"].append(a["name"])
            if not rk.get("committed") and os.path.isfile(st.p(REKEY)):
                with st.locked():
                    rk["committed"] = [a["name"]]
                    st.write_json(REKEY, rk)
        else:
            log(T("join.rekey.commit_failed", name=a["name"], err=err))
    if not out["committed"] and os.path.isfile(st.p(NEXT)):   # nobody learnt the new key: nothing changed for good
        undrain(ifcs)
        raise aj.JoinError("rekey_no_anchor", 503)
    if os.path.isfile(st.p(NEXT)):
        _finish(st, rk, None, log)
    if os.path.isfile(st.p("up.json")) and refresh_unit_conf(st):
        log(T("join.rekey.unit_conf", ifc=st.cluster["wg_if"]))
    # the sites learn the new key from the other anchors' member answers in their next round
    wait(lambda: all(link_handshake(i) >= t0 for i in ifcs), o["wait_s"], step=1)
    out["late"] = [i for i in ifcs if link_handshake(i) < t0]
    undrain(ifcs)
    if out["late"]:
        log(T("join.rekey.late", ifc=", ".join(out["late"])))
    log(T("join.rekey.done", name=st.name, n=len(out["committed"])))
    return out


# ------------------------------------------------------------------------------------------------ maintenance drain
MAINT_TTL = 600   # a drain of an upgrade (`anchormesh drain`) lifts by itself after this, should the upgrade die


def alternate_sites(st, candidates, since):
    """Require a common, recently reachable alternate, not merely anchor-to-anchor handshakes."""
    reports = st.read_json("reports.json", {}) or {}
    common = set(candidates)
    sites = ar.site_views(st)
    for site in sites:
        rec = reports.get(site["name"], {})
        if rec.get("received", 0) < since or rec.get("report_key") != site["public_key"]:
            return False
        up = {name for name, v in rec.get("anchors", {}).items() if v.get("ok") is True}
        common &= up
    return bool(common)


def switched_sites(sites, reports, candidates, elapsed):
    if set(reports) != {s["name"] for s in sites}:
        return False
    for site in sites:
        rec = reports[site["name"]]
        remote = {p for s in sites if s != site for p in s.get("prefixes", [])}
        if (rec["key"] != site["public_key"] or not 0 <= rec["age"] < elapsed-1
                or set(rec["paths"]) != remote or not set(rec["paths"].values()) <= candidates):
            return False
    return True


def witnessed_switch(st, candidates, started, budget, preflight=False):
    """A retiring anchor can lose its own report path. Consult a remaining peer over WireGuard."""
    sites = ar.site_views(st)
    peers = [a for a in st.anchors() if a["name"] in candidates]
    deadline = started + budget
    ready_since = {}
    while time.monotonic() < deadline:
        ready = set()
        confirmed = []
        for peer in peers:
            prior = ready_since.pop(peer["name"], None)
            elapsed = time.monotonic() - started
            if elapsed >= budget:
                return False
            try:
                code, data = aj.http_json(aj.member_url(st, peer, "/v1/drain-witness"),
                                          timeout=min(2, budget-elapsed))
                if (code != 200 or data["cluster"] != st.cluster["id"]
                        or data["roster"] != aj.claim_roster(st)
                        or data.get("ready") is not True or not isinstance(data["sites"], dict)):
                    continue
                if preflight:
                    if (alternate_sites(st, {peer["name"]}, int(time.time()-elapsed)+1)
                            and all(data["sites"][s["name"]]["key"] == s["public_key"]
                                    and 0 <= data["sites"][s["name"]]["age"] < elapsed-1 for s in sites)):
                        # A link that just came back can answer ICMP before
                        # the other sites have learnt its Babel advertisements.
                        # Require a second report after a settling interval.
                        if prior is not None and elapsed-prior >= 4*ar.HELLO_S and all(
                                data["sites"][s["name"]]["age"] < elapsed-prior-1 for s in sites):
                            return True
                        ready_since[peer["name"]] = elapsed if prior is None else prior
                    continue
                ready.add(peer["name"])
                if switched_sites(sites, data["sites"], candidates, elapsed):
                    confirmed.append({n for rec in data["sites"].values() for n in rec["paths"].values()})
                if any(used <= ready for used in confirmed):
                    return time.monotonic() < deadline
            except (OSError, ValueError, KeyError, TypeError, aj.JoinError):
                continue
        time.sleep(.5)
    return False


@contextlib.contextmanager
def return_paths(st, ttl):
    """Keep existing, validated direct site paths below Babel until the last site has moved.

    The child owns only routes it successfully added. EOF (including CLI death)
    or the monotonic deadline releases them. No replacement of existing routes.
    """
    wanted = {p: s for s in ar.site_views(st) for p in [s["address"], *s.get("prefixes", [])]}
    live = ar.active_paths(st, wanted)
    routes = [(*ar.table_args(st), p, "dev", ar.link_if(st, s), "src", st.carrier_ip(),
               "metric", str(ar.KERNEL_PRIORITY+1), "proto", "static")
              for p, s in wanted.items() if live[p] == s["name"]]
    if any(live[p] != s["name"] for p, s in wanted.items() if p != s["address"]):
        raise aj.JoinError("drain_no_anchor", 409)
    parent, child = socket.socketpair()
    pid = os.fork()
    if not pid:
        parent.close()
        installed = []
        status = 1
        try:
            os.setsid()
            for route in routes:
                if ar.run("ip", "-4", "route", "add", *route).returncode:
                    break
                installed.append(route)
            else:
                child.sendall(b"1")
                readable, _, _ = select.select([child], [], [], ttl)
                if readable and child.recv(1) == b"1":
                    status = 0
                else:
                    # The operator disappeared before committing the switch.
                    # Resume advertisements before releasing the safety routes.
                    undrain(list(ar.anchor_accept(st)))
                    lans = {p: s["name"] for p, s in wanted.items() if p != s["address"]}
                    wait(lambda: ar.active_paths(st, lans) == lans, 15)
                    status = 0
        finally:
            for route in installed:
                if ar.run("ip", "-4", "route", "del", *route).returncode:
                    status = 1
            os._exit(status)
    child.close()
    try:
        parent.settimeout(10)
        if parent.recv(1) != b"1":
            raise aj.JoinError("internal", 500, err="cannot retain return routes")
        yield
        try:
            parent.sendall(b"1")
        except BrokenPipeError:
            raise aj.JoinError("internal", 500, err="return route guard expired")
    finally:
        parent.close()
        if os.waitpid(pid, 0)[1]:
            raise aj.JoinError("internal", 500, err="return route guard failed")


def maintenance_drain(st, on=True, ttl=MAINT_TTL, wait_s=None, log=print):
    """`anchormesh drain` on an anchor (CONTRACT §7.7 "Versions and upgrade"): Babel dropped on all its site links with
    a timeout, the sites route through the other anchors - before a step that restarts the data plane of this anchor
    (babeld, WireGuard, the node); `drain off` lifts it. The same drain as a key rotation of an anchor."""
    st.load()
    if st.role != "anchor":
        raise aj.JoinError("not_anchor", 403, name=st.name)
    ifcs = [ar.link_if(st, s) for s in ar.site_views(st)] if ar.mode(st) == "babel" else []
    if not on:
        undrain(ifcs)
        log(T("join.drain.off"))
        return {"drained": False, "ifcs": ifcs}
    if not ifcs:
        log(T("join.drain.none"))
        return {"drained": False, "ifcs": []}
    if not [a for a in st.anchors() if a["name"] != st.name]:
        raise aj.JoinError("drain_single_anchor", 400)
    grace = 8 * ar.HELLO_S
    if not grace < int(ttl) <= 3600:
        raise aj.JoinError("drain_ttl", 400, v=ttl)
    hs = aj.handshakes(st)
    now = time.time()
    candidates = {a["name"] for a in st.anchors() if a["name"] != st.name
                  and now - hs.get(a["public_key"], 0) < aj.HEALTH_HS_MAX}
    budget = 90 if wait_s is None else wait_s  # two full reports from the default 30 s agent
    if not candidates or not witnessed_switch(st, candidates, time.monotonic(), budget, preflight=True):
        raise aj.JoinError("drain_no_anchor", 409)
    with return_paths(st, grace+budget+10):
        withdraw(st, candidates, ifcs, grace, budget, ttl)
    wait_drained(ifcs, budget, log)
    left = len(babel_on(ifcs))
    log(T("join.drain.on", n=len(ifcs), ifcs=", ".join(ifcs), ttl=ttl, left=left))
    return {"drained": True, "ifcs": ifcs, "ttl": ttl, "left": left}


def withdraw(st, candidates, ifcs, grace, budget, ttl):
    # Withdraw advertisements first. Keep learning the return paths while sites
    # choose another anchor; dropping both directions at once races the sites.
    names = ", ".join(f'"{i}" timeout {grace+int(budget)+3}s' for i in ifcs)
    if ar.nft(f"""table inet {DRAIN_TABLE}_out
delete table inet {DRAIN_TABLE}_out
table inet {DRAIN_TABLE}_out {{
 set retiring {{ type ifname; flags timeout; elements = {{ {names} }}; }}
 chain output {{ type filter hook output priority -10; policy accept;
   oifname @retiring udp dport {ar.babel_port(st)} drop
 }}
}}
""").returncode:
        raise aj.JoinError("internal", 500, err="nft")
    time.sleep(grace)
    try:
        if not witnessed_switch(st, candidates, time.monotonic(), budget):
            raise aj.JoinError("drain_no_anchor", 409)
        if not drain(ifcs, ttl, port=ar.babel_port(st)):
            undrain(ifcs)
            raise aj.JoinError("internal", 500, err="nft")
    finally:
        ar.run("nft", "delete", "table", "inet", DRAIN_TABLE+"_out")


# ------------------------------------------------------------------------------------------------ cluster key
def fp(key_b64):
    return hashlib.sha256(aj.b64d(key_b64.strip())).hexdigest()[:16]


def read_key(st):
    try:
        with open(st.p("cluster.key"), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def meta(st):
    """The generation of the cluster key this anchor holds: {gen, changed, by, fp} (gen 0 - the key of `init`)."""
    m = st.cluster.get("key_gen")
    if not valid_meta(m):
        k = read_key(st)
        m = {"gen": 0, "changed": 0, "by": "", "fp": fp(k) if k else ""}
    return m


def valid_meta(m):
    return (isinstance(m, dict) and isinstance(m.get("gen"), int) and not isinstance(m["gen"], bool) and m["gen"] >= 0
            and isinstance(m.get("changed"), int) and isinstance(m.get("by"), str)
            and isinstance(m.get("fp"), str) and re.fullmatch(r"[0-9a-f]{16}", m["fp"]) is not None)


def order(m):
    return (m["gen"], m["changed"], m["by"])


def stale(st):
    """A newer generation known here whose key this anchor does not hold yet."""
    w = st.cluster.get("key_want")
    return w if valid_meta(w) and order(w) > order(meta(st)) else None


def check_fresh(st):
    w = stale(st)
    if w:
        raise aj.JoinError("key_stale", 503, gen=w["gen"], by=w["by"])


def _rotation_base(st):
    if st.role != "anchor":
        raise aj.JoinError("not_anchor", 403, name=st.name)
    try:
        key = st.cluster_key()
    except ValueError:
        raise aj.JoinError("rotation_conflict", 409) from None
    if len(key) != 32 or aj.b64e(key) != read_key(st):
        raise aj.JoinError("rotation_conflict", 409)
    check_fresh(st)
    m = meta(st)
    if (("key_gen" in st.cluster and not valid_meta(st.cluster["key_gen"]))
            or m["fp"] != hashlib.sha256(key).hexdigest()[:16]):
        raise aj.JoinError("rotation_conflict", 409)
    return m


def _rotation_ticket(st, m, nonce):
    base = [st.cluster["id"], st.name, m["gen"], m["fp"], nonce]
    return nonce + "." + hashlib.sha256(json.dumps(base).encode()).hexdigest()


def prepare_rotation(st):
    """A non-secret compare-and-set ticket. Preparing never changes the key."""
    with st.locked():
        st.load()
        return _rotation_ticket(st, _rotation_base(st), secrets.token_hex(16))


def rotate_cluster_key(st, now=None, log=print, *, ticket=None):
    """`anchormesh cluster-key rotate` on any anchor: a new key of the next generation; the other anchors fetch it."""
    now = int(time.time() if now is None else now)
    with st.locked():
        st.load()
        if st.role != "anchor":
            raise aj.JoinError("not_anchor", 403, name=st.name)
        if ticket is not None:
            current = _rotation_base(st)
            if not isinstance(ticket, str) or not re.fullmatch(r"[0-9a-f]{32}\.[0-9a-f]{64}", ticket):
                raise aj.JoinError("rotation_conflict", 409)
            receipt = st.cluster.get("rotation_receipt")
            if isinstance(receipt, dict) and receipt.get("ticket") == ticket:
                if current["by"] != st.name or receipt.get("result") != current:
                    raise aj.JoinError("rotation_conflict", 409)
                return current
            if ticket != _rotation_ticket(st, current, ticket[:32]):
                raise aj.JoinError("rotation_conflict", 409)
        else:
            st.cluster_key()
        w = stale(st)   # a wanted generation nobody can give (its author died) is superseded, not waited for
        key = aj.b64e(secrets.token_bytes(32))
        m = {"gen": max(meta(st)["gen"], w["gen"] if w else 0) + 1, "changed": now, "by": st.name, "fp": fp(key)}
        st.write("cluster.key", key + "\n")
        st.cluster["key_gen"] = m
        if ticket is not None:
            st.cluster["rotation_receipt"] = {"ticket": ticket, "result": m}
        else:
            st.cluster.pop("rotation_receipt", None)
        st.cluster.pop("key_want", None)
        st.save()
    log(T("join.ckey.rotated", gen=m["gen"], fp=m["fp"]))
    return m


def learn(st, incoming, source, log=print):
    """An anchor saw the key generation of another anchor (its member answer). A newer one is fetched from it over the
    carrier at once; until it is here this anchor is stale (no tokens, no admissions). The caller holds the lock and
    saves when True is returned."""
    if not valid_meta(incoming) or order(incoming) <= order(meta(st)):
        return False
    w = st.cluster.get("key_want")
    if valid_meta(w) and order(w) >= order(incoming):
        return False
    st.cluster["key_want"] = incoming
    log(T("join.ckey.newer", gen=incoming["gen"], by=incoming["by"], source=source))
    return True


def fetch_newer(st, log=print):
    """Fetch the wanted generation from the anchors (its author first). True when it is held now."""
    w = stale(st)
    if not w:
        return False
    for a in sorted((x for x in st.anchors() if x["name"] != st.name), key=lambda x: x["name"] != w["by"]):
        try:
            code, ans = aj.http_json(aj.member_url(st, a, "/v1/cluster-key"), timeout=3)
        except (OSError, ValueError):
            continue
        if not (code == 200 and isinstance(ans, dict) and ans.get("cluster") == st.cluster["id"]):
            continue
        key, g = ans.get("key"), ans.get("gen")
        if isinstance(key, str) and valid_meta(g) and order(g) >= order(w) and fp(key) == g["fp"]:
            with st.locked():
                st.load()
                if order(g) <= order(meta(st)):
                    return True
                st.write("cluster.key", key + "\n")
                st.cluster["key_gen"] = g
                st.cluster.pop("key_want", None)
                st.save()
            log(T("join.ckey.fetched", gen=g["gen"], via=a["name"]))
            return True
    return False


def gen_ok(meta_in, key):
    """A key received at the join (or from a missed-key fetch) matches the generation it came with."""
    return valid_meta(meta_in) and fp(key) == meta_in["fp"]


def show(st):
    st.load()
    m = meta(st)
    w = stale(st)
    return {"gen": m["gen"], "fp": m["fp"], "by": m["by"], "changed": m["changed"], "held": aj.has_key(st),
            "stale": w}
