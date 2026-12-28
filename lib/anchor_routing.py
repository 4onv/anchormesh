"""Routing between sites by Babel (CONTRACT §7.7, "Routing"): equal anchors, no special one.

Babel needs one WireGuard peer per interface (its hellos are link-local multicast, which a multi-peer WireGuard
interface cannot deliver), so in a `babel` cluster every site <-> anchor pair gets its own link interface:

    site    one link per anchor   <wg_if[:9]>l<n of the anchor>   peer = that anchor; AllowedIPs = the carrier range,
            the other sites' prefixes, fe80::/64, ff02::1:6; static route — only the anchor's own carrier /32
    anchor  one link per site     <wg_if[:9]>l<n of the site>     peer = that site; listen port = own port + n of the
            site; AllowedIPs = the site's carrier /32 and prefixes, fe80::/64, ff02::1:6; static route — only the
            site's carrier /32. Anchors keep peering each other on the main carrier interface.

(n = host number of a member's carrier address inside the carrier range.) Every link has the carrier IPv4 address
of its node (/32) and the link-local fe80::<n>/64.

babeld on a site announces its carrier /32 and its LAN prefixes only; it accepts from the anchors only the other
sites' prefixes (the routes an anchor hands out) and carrier /32s, never a default, never its own networks; an
anchor's `cost` adds to the metric of routes through it (preference is data, not code). babeld on an anchor is the
core standby form (`anchor_core.babeld_conf`): from each link it accepts only that site's /32 and prefixes and passes
to a site only what the other sites announced — a site cannot take over another site's prefix, a default or the
carrier range. When an anchor dies (or its carrier, or the WSS/TCP under it stalls), its Babel neighbours time out
and the routes move to the next anchor within a few hello intervals; stale routes are withdrawn by Babel itself, and
static routes on the carrier interfaces that are no longer wanted are removed by every apply.

The safeguard (fence) closes the one case Babel cannot see — a "silent" anchor: babeld on it is alive, but transit
does not pass (filter, forwarding, conntrack). Only a common failure of all routed carrier targets for FAIL_N
rounds can fence that anchor. When symmetric path probes are supplied, one alternate must also pass for the
whole group. Babel (udp 6696) on the failed link is
dropped both ways, so Babel itself moves the routes (the agent touches no routes). A fence is an element of an nft set
with a timeout: if the agent dies the fence lifts by itself. While a probe pinned to the fenced link (SO_BINDTODEVICE,
the answer may come back over any link) keeps failing the fence is renewed; UP_N successes lift it. The last unfenced
anchor is never fenced. Timers as the anchors' scripted watchdog had (10/3/3/6 s): fast probes are not needed, Babel
covers the frequent failures.
"""
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import threading
import time

import anchor_trust as at  # noqa: E402 - the trusted anchor set (imports anchor_join back, uses it at call time)
from anchor_i18n import T

ROUTINGS = ("babel", "static")
HELLO_S = 1                 # equal anchors: anchor failure seen in ~3 s
KERNEL_PRIORITY = 512       # metric of routes Babel installs
COST_MAX = 1024             # anchor `cost`: added to the metric of routes through it
LL_NET, BABEL_MCAST = "fe80::/64", "ff02::1:6/128"
BABEL_PORT = 6696          # default; a cluster may carry its own `babel_port` (two babeld on one anchor host)
BABEL_LOCAL_PORT = 33123   # babeld local-port of the core; an anchor of a cluster on another port shifts it alike
FENCE = {"tick": 10, "fail_tick": 3, "fail_n": 3, "up_n": 6, "ttl": 120, "grace": 20}
FENCE_TABLE = "anchormesh_fence"
ROUTE_TABLE = 110          # own kernel table of a cluster beside another babeld (route_table below)
RULE_PREF = 32700          # its ip rule: after the host's own rules (pbr, marks), before main
UNREACH_METRIC = 4278198272   # the cluster range is unreachable unless a link or Babel route says otherwise
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


def run(*argv, inp=None, check=False):
    return subprocess.run(argv, input=inp, capture_output=True, text=True, check=check)


# ------------------------------------------------------------------------------------------------ data
def babel_port(st):
    """UDP port of Babel in this cluster: `babel_port` of the cluster (set at init), else 6696. Another port lets the
    cluster's babeld live on an anchor host next to another babeld on 6696 (anchor-core of the same host): with one
    port both bind it (SO_REUSEADDR) and unicast Babel packets reach only one of them."""
    return int(st.cluster.get("babel_port", BABEL_PORT))


def babel_local_port(st):
    """babeld local-port of an anchor of this cluster: 33123, shifted by as much as the protocol port (6697 -> 33124),
    so it does not meet the local-port of a babeld on 6696 of the same host."""
    return BABEL_LOCAL_PORT + babel_port(st) - BABEL_PORT


def route_table(st):
    """Kernel table the routes of this cluster live in: `route_table` of the cluster state (an int; 254 = main), else
    ROUTE_TABLE when the cluster runs its Babel on its own port (a second babeld on the host: anchor-core, a former
    mesh layer), else None — main, as before. Two babelds that install proto babel routes with the same metric into
    one table take each other's routes (the same prefix, the same key); in a table of its own the cluster's babeld
    touches nothing of the other, and the rule RULE_PREF makes the kernel look there first: a destination the
    cluster routes goes through the cluster, every other one falls through to main (the former layer, the default)."""
    if mode(st) != "babel":
        return None
    t = st.cluster.get("route_table")
    if isinstance(t, int) and not isinstance(t, bool):
        return None if t in (0, 254) else t
    return ROUTE_TABLE if babel_port(st) != BABEL_PORT else None


def table_args(st):
    t = route_table(st)
    return ["table", str(t)] if t else []


RULE_FORMS = ("selector", "all")
PREFIX_RULE_PREF = 28900   # site: `to <prefix> lookup <table>` before the host's own rules (pbr, suppress_prefixlength)


def rule_form(st):
    """How an anchor sends traffic into the cluster table (`anchor_rule` of the cluster): `selector` (default) — only
    what belongs to the cluster: to/from the cluster range and what came in on a cluster interface (am0, am0l*). The
    host's own traffic to the sites' prefixes (a vhost with proxy_bind, transit of another layer) keeps its former
    path in main; `all` — one rule without a selector (0.11.0): everything the cluster routes goes through it."""
    f = st.cluster.get("anchor_rule")
    return f if f in RULE_FORMS else "selector"


def prefix_rule_pref(st):
    """Priority of a site's rules `to <prefix> lookup <table>` (`prefix_rule_pref` of the cluster, 1..32765, else
    28900): before the host's own rules, so a rule like `lookup main suppress_prefixlength 1` of another policy does
    not take the other sites' prefixes (and the cluster range) to main first."""
    v = st.cluster.get("prefix_rule_pref")
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 < v < RULE_PREF else PREFIX_RULE_PREF


def table_rules(st, routes=()):
    """The ip rules of the cluster table (pref, from, to, iif), in the order they are added.
    site    pref 28900: `to <cidr>` and `to <each other site's prefix>` (routes — site_routes); pref 32700: everything
            (the form before, as a catch-all after the host's rules); an empty cluster table falls through to the next
            rule, so a prefix with no cluster route takes the former path.
    anchor  selector: pref 32700 `to <cidr>`, `from <cidr>`, `iif <the carrier interface>`, `iif <each site link>`;
            all: pref 32700 without a selector."""
    c = st.cluster
    if st.self_member()["role"] == "site":
        pp = prefix_rule_pref(st)
        return [(pp, "all", n, None) for n in [c["cidr"]] + list(routes)] + [(RULE_PREF, "all", "all", None)]
    if rule_form(st) == "all":
        return [(RULE_PREF, "all", "all", None)]
    return ([(RULE_PREF, "all", c["cidr"], None), (RULE_PREF, c["cidr"], "all", None), (RULE_PREF, "all", "all", c["wg_if"])]
            + [(RULE_PREF, "all", "all", lk["wg_if"]) for lk in links(st)])


def _rule_args(r):
    pref, frm, to, iif = r
    a = ["pref", str(pref)]
    if frm != "all":
        a += ["from", frm]
    if to != "all":
        a += ["to", to]
    if iif:
        a += ["iif", iif]
    return a


def current_rules(table):
    """The ip rules that look up `table` now: [(pref, from, to, iif)] (text of `ip -4 rule show`, also iproute2 of
    OpenWrt; `[detached]` of an iif that is down is ignored). Every rule of the cluster table is the cluster's."""
    out = []
    for ln in run("ip", "-4", "rule", "show").stdout.splitlines():
        w = ln.replace("[detached]", " ").split()
        if not w or not w[0].endswith(":") or "lookup" not in w or w[w.index("lookup") + 1] != str(table):
            continue
        try:
            pref = int(w[0][:-1])
        except ValueError:
            continue
        kv = {}
        for k in ("from", "to", "iif"):
            if k in w and w.index(k) + 1 < len(w):
                kv[k] = w[w.index(k) + 1]
        to = kv.get("to", "all")
        if "/" not in to and to != "all":
            to += "/32"
        frm = kv.get("from", "all")
        if "/" not in frm and frm != "all":
            frm += "/32"
        out.append((pref, frm, to, kv.get("iif")))
    return out


def _norm(r):
    pref, frm, to, iif = r
    f = lambda x: x if x == "all" else str(ipaddress.ip_network(x, strict=False))   # noqa: E731
    return pref, f(frm), f(to), iif


def apply_table(st, routes=(), log=print):
    """Keep the ip rules of the cluster table (table_rules: stale ones go, missing ones are added; idempotent) and the
    unreachable route of the cluster range. Without the latter a packet to a member whose link is down leaves by the
    default route (into the WAN)."""
    t = route_table(st)
    if t:
        want = [_norm(r) for r in table_rules(st, routes)]
        cur = current_rules(t)
        for r in cur:
            if _norm(r) not in want:
                run("ip", "-4", "rule", "del", *_rule_args(r), "lookup", str(t))
        have = {_norm(r) for r in cur}
        for r in want:
            if r not in have:
                if run("ip", "-4", "rule", "add", *_rule_args(r), "lookup", str(t)).returncode != 0:
                    log(T("join.route.rule_failed", pref=" ".join(_rule_args(r)[1:]), table=t))
                have.add(r)
    run("ip", "-4", "route", "replace", "unreachable", st.cluster["cidr"], "metric", str(UNREACH_METRIC),
        "proto", "static")


def remove_table(st):
    """leave: the rules, the routes of the cluster table and the unreachable route of the range go."""
    t = route_table(st)
    if t:
        for r in current_rules(t):
            run("ip", "-4", "rule", "del", *_rule_args(r), "lookup", str(t))
        run("ip", "-4", "route", "flush", "table", str(t), "proto", "babel")
    run("ip", "-4", "route", "del", "unreachable", st.cluster["cidr"], "metric", str(UNREACH_METRIC))


def mode(st):
    """Routing of the cluster: babel (default of new clusters) | static (clusters made before; the thin path)."""
    return st.cluster.get("routing", "static")


def host_n(st, m=None):
    net = ipaddress.IPv4Network(st.cluster["cidr"])
    return int(ipaddress.IPv4Interface((m or st.self_member())["address"]).ip) - int(net.network_address)


def link_n(st, m=None):
    """The link number of a member: its host number, kept when the member moves to another carrier address
    (`link_n` in its record) — its link interface, port and link-local address do not change with the address."""
    m = m or st.self_member()
    v = m.get("link_n")
    if isinstance(v, int) and not isinstance(v, bool) and 0 < v < ipaddress.IPv4Network(st.cluster["cidr"]).num_addresses - 1:
        return v
    return host_n(st, m)


def link_prefix(st):
    return st.cluster["wg_if"][:9] + "l"


def link_if(st, m):
    return f"{link_prefix(st)}{link_n(st, m)}"


def ll(st, m=None):
    return f"fe80::{link_n(st, m):x}/64"


def anchor_port(st, a):
    return int(st.cluster["listen_port"]) if a["name"] == st.name else int(a["endpoint"].rsplit(":", 1)[1])


def link_port(st, a, site):
    """The UDP port of anchor a for its link to `site` (its own port + n of the site)."""
    return anchor_port(st, a) + link_n(st, site)


def port_room(cidr, listen_port):
    """A babel anchor needs a port per possible site: listen_port + every host number of the range."""
    return listen_port + ipaddress.IPv4Network(cidr).num_addresses - 1 <= 65535


def link_ports(st):
    """The UDP port range of this anchor's site links (own port + every host number of the carrier range)."""
    p = int(st.cluster["listen_port"])
    return p + 1, p + ipaddress.IPv4Network(st.cluster["cidr"]).num_addresses - 1


def anchor_cost(m):
    c = m.get("cost", 0)
    return c if isinstance(c, int) and not isinstance(c, bool) and 0 <= c <= COST_MAX else 0


def links(st, endpoint=None, routes=()):
    """Link interfaces of this node (core `carrier.links` form, private key `secret:wg.key`).
    endpoint(anchor) -> the endpoint of an anchor for a site (UDP or the local WSS port); routes — site_routes."""
    me, c = st.self_member(), st.cluster
    mine = f"{st.carrier_ip()}/32"
    out = []
    if me["role"] == "site":
        for a in at.effective(st):   # only the anchors the anchor-set document pins (all of them without one)
            out.append({"name": a["name"], "wg_if": link_if(st, a), "address": mine, "address6": ll(st),
                        "private_key": link_secret(st, a),
                        "peers": [{"name": a["name"], "public_key": a["public_key"],
                                   "allowed_ips": [f"{st.carrier_ip(a)}/32", c["cidr"]] + list(routes)
                                   + [LL_NET, BABEL_MCAST],
                                   "endpoint": endpoint(a) if endpoint else None, "keepalive": 25}]})
    else:
        for s in site_views(st):
            # an address move: the same link (link_n) lets the former /32 in until the grace ends, so the site keeps
            # talking from it until it learns its new address (one link per pair - WireGuard roaming stays sane)
            pv = prev_address(s)
            out.append({"name": s["name"], "wg_if": link_if(st, s), "address": mine, "address6": ll(st),
                        "listen_port": link_port(st, me, s), "private_key": "secret:wg.key",
                        "peers": [{"name": s["name"], "public_key": peer_key(st, s),
                                   "allowed_ips": [f"{st.carrier_ip(s)}/32"] + ([pv] if pv and pv != s["address"]
                                                                                else []) + [LL_NET, BABEL_MCAST],
                                   "keepalive": 25}]})
    return out


def link_secret(st, a):
    """The private key of a site's link to anchor a: the new key (`wg.key.next`) once a key rotation has switched that
    link (anchor_rekey), else the node key."""
    rk = st.read_json("rekey.json")
    if isinstance(rk, dict) and a["name"] in (rk.get("done") or []):
        return "secret:wg.key.next"
    return "secret:wg.key"


def peer_key(st, m):
    """The key an anchor peers site m with on its link: the record key, or the new key the site has already switched
    this link to during its rotation (valid only while the record still holds the key it replaces)."""
    o = (st.read_json("rekey-peers.json", {}) or {}).get(m["name"])
    if isinstance(o, dict) and o.get("from") == m["public_key"] and isinstance(o.get("key"), str):
        return o["key"]
    return m["public_key"]


def prev_address(m, now=None):
    """The former carrier address of a member moved by `anchormesh member --address` while its grace lasts (anchors
    keep the old link until the site has learnt the new address), else None."""
    pv = m.get("prev")
    now = time.time() if now is None else now
    if isinstance(pv, dict) and isinstance(pv.get("address"), str) and isinstance(pv.get("until"), int) \
            and pv["until"] > now:
        return pv["address"]
    return None


def site_views(st, now=None):
    """The sites an anchor keeps a link to."""
    return [m for m in st.members if m["role"] == "site"]


def anchor_accept(st):
    """What an anchor accepts from each site link: the site's carrier /32 and its prefixes."""
    return {link_if(st, s): [f"{st.carrier_ip(s)}/32"] + list(s.get("prefixes", []))
            for s in site_views(st)}


def hello_interval(st):
    """Local daemon cadence only. Rekey and recovery keep their original grace periods."""
    return 0.5 if os.path.isfile(st.p("hello-500ms")) else HELLO_S


def anchor_babel(st):
    """The core `carrier.babel` block of an anchor in a babel cluster (None while it has no sites: no links)."""
    acc = anchor_accept(st)
    if not acc:
        return None
    bb = {"mode": "standby", "hello_s": hello_interval(st),
          "standby": {"kernel_priority": KERNEL_PRIORITY, "accept": acc, "deny": ["0.0.0.0/0"]}}
    if babel_port(st) != BABEL_PORT:
        bb.update(port=babel_port(st), local_port=babel_local_port(st))
    if route_table(st):
        bb["table"] = route_table(st)
    return bb


def eq(p):
    return f" eq {ipaddress.ip_network(p).prefixlen}"


MTU_PROBE = "default probe-mtu true"
SITE_SMOOTHING = "smoothing-half-life 1"


def cluster_babel_conf(st, text):
    """Opt in locally, for the cluster daemon only (including hot-added links)."""
    if os.path.isfile(st.p("probe-mtu")):
        return MTU_PROBE + "\n" + text
    return text


def site_babeld_conf(st, routes):
    """babeld.conf of a site: neighbours — every anchor link; out — only its own carrier /32 and LAN prefixes; in and
    install — only other sites' carrier /32s and the prefixes the anchors hand out (`cost` of an anchor adds)."""
    me = st.self_member()
    src = st.carrier_ip()
    own = list(me.get("prefixes", []))
    L = [f"# anchormesh site {me['name']}: Babel to every anchor (CONTRACT §7.7 Routing) - written by the agent",
         "skip-kernel-setup true", f"kernel-priority {KERNEL_PRIORITY}", f"default hello-interval {hello_interval(st)}"]
    if babel_port(st) != BABEL_PORT:
        L.append(f"protocol-port {babel_port(st)}")
    if route_table(st):
        L.append(f"export-table {route_table(st)}")
    # A new site should settle quickly when the lower-cost link appears
    # second. Do not restart an existing site's daemon merely on upgrade.
    if os.path.isfile(st.p("fast-convergence")):
        L.append(SITE_SMOOTHING)
    anchors = at.effective(st)   # the links of this round (the anchor-set document of a site)
    L += [f"interface {link_if(st, a)} type tunnel" for a in anchors]
    L.append(f"redistribute local ip {src}/32 allow")
    for p in own:   # connected (proto kernel) and static (proto boot) routes of the LAN
        L += [f"redistribute ip {p}{eq(p)} allow", f"redistribute ip {p}{eq(p)} proto 3 allow"]
    L += ["redistribute local deny", "redistribute deny"]
    want = [(st.cluster["cidr"], " ge 32")] + [(r, eq(r)) for r in routes]
    if anchors and not any(anchor_cost(a) for a in anchors):
        # Only the explicitly configured WireGuard links participate. Keep the
        # prefix policy stable when an equal-cost neighbour joins or leaves.
        L += [f"in ip {p}{q} allow" for p, q in want]
    else:
        for a in anchors:
            act = f"metric {anchor_cost(a)}" if anchor_cost(a) else "allow"
            L += [f"in ip {p}{q} if {link_if(st, a)} {act}" for p, q in want]
    L += ["in deny", f"out ip {src}/32 eq 32 allow"] + [f"out ip {p}{eq(p)} allow" for p in own] + ["out deny"]
    L += [f"install ip {p}{q} allow pref-src {src}" for p, q in want] + ["install deny"]
    return cluster_babel_conf(st, "\n".join(L) + "\n")


def anchor_babeld_conf(st):
    """babeld.conf of an anchor — the very text of the core bundle (anchor_core.babeld_conf of the same block)."""
    import anchor_core as ac
    bb = anchor_babel(st)
    if bb is None:
        return None
    net = ipaddress.IPv4Network(st.cluster["cidr"])
    row = {"name": st.name, "carrier": {"wg_if": st.cluster["wg_if"], "address": f"{st.carrier_ip()}/{net.prefixlen}",
                                        "address6": ll(st), "links": links(st), "babel": bb}}
    return cluster_babel_conf(st, ac.babeld_conf(row))


def active_paths(st, routes):
    """One kernel snapshot, including missing paths as None (also works with ip-tiny)."""
    neighbours = at.effective(st) if st.role == "site" else site_views(st)
    devices = {link_if(st, a): a["name"] for a in neighbours}
    paths = dict.fromkeys(routes)
    result = run("ip", "-4", "route", "show", *table_args(st), "proto", "babel")
    if result.returncode:
        return paths
    for line in result.stdout.splitlines():
        words = line.split()
        if "dev" not in words[:-1]:
            continue
        prefix = words[0] if "/" in words[0] else words[0]+"/32"
        if prefix in paths:
            paths[prefix] = devices.get(words[words.index("dev")+1])
    return paths


def active_anchor(st, routes):
    """The anchor Babel carries this site's traffic to the other sites through now (the link of the route to the
    first other site's prefix), or None."""
    if not routes:
        return None
    return active_paths(st, routes)[routes[0]]


# ------------------------------------------------------------------------------------------------ apply
def sysctl(path, value):
    try:
        with open(path, "w") as fh:
            fh.write(f"{value}\n")
        return True
    except OSError:
        return False


def existing_links(st):
    p = run("ip", "-o", "link", "show", "type", "wireguard")
    lp = link_prefix(st)
    out = []
    for ln in p.stdout.splitlines():
        f = ln.split(":")
        if len(f) > 1:
            n = f[1].strip().split("@")[0]
            if n.startswith(lp) and n[len(lp):].isdigit():
                out.append(n)
    return out


def prune_routes(ifc, want):
    """Remove IPv4 routes on our own carrier interface that are no longer wanted (static/boot ones; Babel's and the
    kernel's connected routes are left to their owners). Returns the removed prefixes."""
    keep = {str(ipaddress.ip_network(w, strict=False)) for w in want}
    gone = []
    for ln in run("ip", "-4", "route", "show", "dev", ifc).stdout.splitlines():
        f = ln.split()
        if not f or "proto babel" in ln or "proto kernel" in ln:
            continue
        pre = "0.0.0.0/0" if f[0] == "default" else f[0]
        try:
            pre = str(ipaddress.ip_network(pre if "/" in pre else pre + "/32", strict=False))
        except ValueError:
            continue
        if pre not in keep and run("ip", "-4", "route", "del", pre, "dev", ifc).returncode == 0:
            gone.append(pre)
    return gone


def prune_addrs(ifc, want):
    """Remove IPv4 addresses on our own carrier interface other than `want` (a member moved to a new carrier address:
    the old one goes without manual cleanup). Returns the removed addresses."""
    gone = []
    for ln in run("ip", "-4", "-o", "address", "show", "dev", ifc).stdout.splitlines():
        f = ln.split()
        if "inet" in f:
            a = f[f.index("inet") + 1]
            if a != want and run("ip", "-4", "address", "del", a, "dev", ifc).returncode == 0:
                gone.append(a)
    return gone


def prune_addrs6(ifc, want):
    """The link-local twin of prune_addrs: the fe80::<n> of a former carrier address goes too (Babel speaks from it)."""
    gone = []
    for ln in run("ip", "-6", "-o", "address", "show", "dev", ifc, "scope", "link").stdout.splitlines():
        f = ln.split()
        if "inet6" in f:
            a = f[f.index("inet6") + 1]
            if a.startswith("fe80::") and a != want and run("ip", "-6", "address", "del", a, "dev", ifc).returncode == 0:
                gone.append(a)
    return gone


def carrier_returns(st, wanted):
    """An infinite Babel metric must not shadow a direct peer's main-table /32.

    Only anchors with a dedicated table need this. Never cover a LAN, an
    indirectly reachable member or a former address during renumbering.
    """
    table = route_table(st)
    if not table or st.self_member()["role"] != "anchor":
        return
    args = ("table", str(table), "proto", "197")
    metric = str(KERNEL_PRIORITY + 2)  # below Babel and temporary drain routes
    current = set()
    result = run("ip", "-4", "route", "show", *args)
    if result.returncode and "FIB table does not exist" not in result.stderr:
        raise RuntimeError("cannot inspect carrier returns")
    for line in result.stdout.splitlines():
        fields = line.split()
        if not fields or not fields[0][0].isdigit() or "dev" not in fields or "metric" not in fields:
            continue
        dev = fields[fields.index("dev")+1]
        if fields[fields.index("metric")+1] != metric or not re.fullmatch(re.escape(link_prefix(st))+r"\d+", dev):
            continue
        net = ipaddress.ip_network(fields[0])
        if net.prefixlen == 32 and net.subnet_of(ipaddress.ip_network(st.cluster["cidr"])):
            current.add((str(net), dev))
    for action, items in (("del", current-wanted), ("add", wanted-current)):
        for prefix, dev in sorted(items):
            run("ip", "-4", "route", action, *args, prefix, "dev", dev, "metric", metric, check=True)


def apply_links(st, endpoint=None, routes=(), mtu=None, log=print, *, link_mtu=None):
    """Bring the link interfaces to the member list (idempotent): stale links removed, each link — key, port, one peer,
    addresses, MTU, the peer's carrier /32 route; unwanted static routes pruned. Returns names that failed."""
    want = links(st, endpoint, routes)
    acc = anchor_accept(st) if st.self_member()["role"] == "anchor" else {}
    names = {lk["wg_if"] for lk in want}
    for n in existing_links(st):
        if n not in names:
            run("ip", "link", "del", n)
            log(T("join.route.link_gone", ifc=n))
    bad = []
    for lk in want:
        ifc, p = lk["wg_if"], lk["peers"][0]
        if run("ip", "link", "show", ifc).returncode != 0:
            run("ip", "link", "add", ifc, "type", "wireguard")
        sysctl(f"/proc/sys/net/ipv6/conf/{ifc}/disable_ipv6", 0)
        sysctl(f"/proc/sys/net/ipv4/conf/{ifc}/rp_filter", 2)   # answers may come back over another anchor
        run("ip", "address", "replace", lk["address"], "dev", ifc)
        for g in prune_addrs(ifc, lk["address"]):
            log(T("join.route.addr_gone", addr=g, ifc=ifc))
        run("ip", "-6", "address", "replace", lk["address6"], "dev", ifc)
        for g in prune_addrs6(ifc, lk["address6"]):
            log(T("join.route.addr_gone", addr=g, ifc=ifc))
        args = ["wg", "set", ifc, "private-key", st.p(lk["private_key"].split(":", 1)[1])]
        if lk.get("listen_port"):
            args += ["listen-port", str(lk["listen_port"])]
        run(*args)
        for k in run("wg", "show", ifc, "peers").stdout.split():
            if k != p["public_key"]:
                run("wg", "set", ifc, "peer", k, "remove")
        # an anchor: the site's prefixes are let through by WireGuard, routed by Babel (as core wg_conf does)
        aips = p["allowed_ips"] + [x for x in acc.get(ifc, []) if x not in p["allowed_ips"]]
        a = ["wg", "set", ifc, "peer", p["public_key"], "allowed-ips", ",".join(aips),
             "persistent-keepalive", str(p["keepalive"])]
        if p.get("endpoint"):
            a += ["endpoint", p["endpoint"]]
        if run(*a).returncode != 0:
            bad.append(p["name"])
        size = (link_mtu or {}).get(p["name"], mtu)
        if size:
            run("ip", "link", "set", ifc, "mtu", str(size))
        run("ip", "link", "set", ifc, "up")
        net = ipaddress.IPv4Network(st.cluster["cidr"])
        hosts = [p["allowed_ips"][0]] + [x for x in p["allowed_ips"][1:] if acc and "/32" in x and ":" not in x
                                         and ipaddress.IPv4Network(x).subnet_of(net)]
        for h in hosts:
            if run("ip", "route", "replace", h, "dev", ifc).returncode != 0:
                bad.append(p["name"])
        for g in prune_routes(ifc, hosts):
            log(T("join.route.pruned", pre=g, ifc=ifc))
    carrier_returns(st, {(lk["peers"][0]["allowed_ips"][0], lk["wg_if"]) for lk in want
                         if lk["peers"][0]["name"] not in bad})
    return bad


# ------------------------------------------------------------------------------------------------ babeld
def _babeld_alive(pid, conf=None):
    """pid is a live (not zombie) babeld — with our config when conf is given."""
    try:
        with open(f"/proc/{pid}/comm") as fh:
            if fh.read().strip() != "babeld":
                return False
        with open(f"/proc/{pid}/stat") as fh:
            if fh.read().rsplit(")", 1)[1].split()[0] == "Z":
                return False
        if conf:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                return conf.encode() in fh.read().split(b"\0")
        return True
    except (OSError, IndexError):
        return False


def babeld_pid(st):
    """Our babeld: by its pid file, else by its config path on the command line (an exiting babeld removes the pid
    file on its way out - it may be the file of its successor). The pid of the file is ours only with our config on its
    command line: a stale file whose pid now belongs to another babeld of the host (anchor-core on 6696) must not be
    taken — and killed — as ours."""
    try:
        pid = int(open(st.p("babeld.pid")).read().strip())
        if _babeld_alive(pid, st.p("babeld.conf")):
            return pid
    except (OSError, ValueError):
        pass
    for d in os.listdir("/proc"):
        if d.isdigit() and _babeld_alive(int(d), st.p("babeld.conf")):
            return int(d)
    return None


def site_control(st):
    """Writable Babel control is local to a private root-owned site directory."""
    path = os.path.abspath(st.p("babeld.sock"))
    folder = os.path.dirname(path)
    info = os.stat(folder)
    if (st.role == "site" and os.geteuid() == info.st_uid == 0 and not info.st_mode & 0o077
            and os.path.realpath(folder) == folder and len(os.fsencode(path)) < 108):
        return path
    return None


PENDING_LINKS = "babeld.pending.json"


def hot_links(st, old, text, pid, control):
    """Change only the participating interfaces. Never edit filters on a live daemon."""
    def split(config):
        names, policy = set(), []
        for line in config.splitlines():
            m = re.fullmatch(r"interface ([a-zA-Z0-9_-]+) type tunnel", line)
            if m and m[1].startswith(link_prefix(st)) and m[1][len(link_prefix(st)):].isdigit():
                names.add(m[1])
            else:
                policy.append(line)
        return names, policy

    before, original = split(old)
    after, wanted = split(text)
    if original != wanted or not before or not after:
        return False
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(control)
        peer, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer != pid or uid != 0:
            raise RuntimeError("unexpected babeld control owner")
        with sock.makefile("rb") as stream:
            def reply():
                interfaces = set()
                for _ in range(65536):
                    line = stream.readline(4096)
                    if line == b"ok\n":
                        return interfaces
                    if not line or line.startswith((b"no", b"bad")):
                        break
                    if line.startswith(b"add interface "):
                        interfaces.add(line.split()[2].decode("ascii"))
                raise RuntimeError("babeld rejected interface update")
            reply()
            sock.sendall(b"dump\n")
            live = reply()
            # Config may lag the daemon by more than one membership change.
            # Keep the last observed + requested set before the first mutation,
            # so a crash cannot make our own interfaces look foreign.
            pending = st.read_json(PENDING_LINKS, {})
            previous = set(pending["links"]) if pending.get("pid") == pid else set()
            if any(not re.fullmatch(re.escape(link_prefix(st)) + r"[0-9]+", name) for name in previous):
                raise RuntimeError("unexpected pending babeld interfaces")
            if not live or not live <= before | after | previous:
                raise RuntimeError("unexpected babeld interfaces")
            if live != after:
                st.write_json(PENDING_LINKS, {"pid": pid, "links": sorted(live | after)}, own=False)
            for name in sorted(after - live):
                sock.sendall(f"interface {name} type tunnel\n".encode())
                reply()
            for name in sorted(live - after):
                sock.sendall(f"flush interface {name}\n".encode())
                reply()
            sock.sendall(b"dump\n")
            if reply() != after:
                raise RuntimeError("incomplete babeld interface update")
    st.write("babeld.conf", text)
    if pending or live != after:
        os.unlink(st.p(PENDING_LINKS))
    return True


def clear_dead_control(path):
    """Under the state lock, reclaim only a dead socket left by an abrupt exit."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1:
        raise RuntimeError("unexpected babeld control file")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        try:
            probe.connect(path)
        except ConnectionRefusedError:
            if not os.path.samestat(before, os.lstat(path)):
                raise RuntimeError("babeld control changed")
            os.unlink(path)
        else:
            raise RuntimeError("babeld control is still active")


BABELD_LOG_MAX = 8 << 20   # babeld.log of the state directory is rotated above this size
BABELD_LOG_KEEP = 4         # babeld.log.1 ... babeld.log.4; the oldest is dropped


def rotate_babeld_log(st, log=None):
    """babeld.log above BABELD_LOG_MAX: a copy becomes babeld.log.1 (the older ones shift, the oldest goes), the log
    is truncated. babeld goes on writing: its descriptor was opened for appending, so it writes at the new end - no
    signal is needed (SIGHUP ends babeld; the reopen by SIGUSR2 is not in every build). What babeld writes during
    the copy is lost: milliseconds of a debug log. Returns True when rotated."""
    path = st.p("babeld.log")
    try:
        if os.path.getsize(path) < BABELD_LOG_MAX:
            return False
        for i in range(BABELD_LOG_KEEP - 1, 0, -1):
            if os.path.exists(st.p(f"babeld.log.{i}")):
                os.replace(st.p(f"babeld.log.{i}"), st.p(f"babeld.log.{i + 1}"))
        shutil.copyfile(path, path + ".1")
        shutil.copymode(path, path + ".1")
        os.truncate(path, 0)
    except OSError:
        return False
    if log:
        log(T("join.route.babeld_log", keep=BABELD_LOG_KEEP))
    return True


def babeld_ensure(st, text, log=print):
    """Keep babeld running with this config (state directory: babeld.conf/.pid/.state/.log). A changed config restarts
    it (babeld has no reload); a dead babeld is started again. Returns True when it (re)started."""
    conf = st.p("babeld.conf")
    try:
        with open(conf, encoding="utf-8") as stream:
            old = stream.read()
    except OSError:
        old = None
    pid = babeld_pid(st)
    incomplete = os.path.exists(st.p(PENDING_LINKS))
    rotate_babeld_log(st, log)
    if pid and old == text and not incomplete:
        return False
    control = site_control(st)
    if pid and old and control and os.path.exists(control):
        if hot_links(st, old, text, pid, control):
            return False
    exe = shutil.which("babeld")
    if exe is None:
        raise RuntimeError(T("join.route.no_babeld"))
    for option in (MTU_PROBE, SITE_SMOOTHING, "default hello-interval 0.5"):
        if option not in text.splitlines():
            continue
        # babeld parses -C before -V exits. Check the actual build before
        # stopping the running daemon or replacing its configuration.
        probe = run(exe, "-C", option, "-V")
        if probe.returncode:
            raise RuntimeError(T("join.route.babeld_failed", err=option + ": " + probe.stderr.strip()[-300:]))
    if pid:
        _babeld_kill(pid)
    if control:
        clear_dead_control(control)
    st.write("babeld.conf", text)
    if incomplete:
        os.unlink(st.p(PENDING_LINKS))
    for f in ("babeld.pid",):
        try:
            os.unlink(st.p(f))
        except OSError:
            pass
    opts = ["-G", control] if control else []
    p = run(exe, "-D", "-I", st.p("babeld.pid"), "-S", st.p("babeld.state"), "-L", st.p("babeld.log"),
            *opts, "-c", conf)
    if p.returncode and control and not babeld_pid(st):
        log("babeld: local control unavailable, retrying without hot link updates")
        p = run(exe, "-D", "-I", st.p("babeld.pid"), "-S", st.p("babeld.state"), "-L", st.p("babeld.log"),
                "-c", conf)
    if p.returncode != 0:
        raise RuntimeError(T("join.route.babeld_failed", err=(p.stderr or p.stdout).strip()[-300:]))
    log(T("join.route.babeld", why="restart" if pid else "start"))
    return True


def _babeld_kill(pid):
    """SIGTERM and wait for the process itself to end (not for its pid file); SIGKILL after 5 s."""
    for sig, n in ((signal.SIGTERM, 50), (signal.SIGKILL, 20)):
        try:
            os.kill(pid, sig)
        except OSError:
            return
        for _ in range(n):
            if not _babeld_alive(pid):
                return
            time.sleep(0.1)


def babeld_stop(st):
    pid = babeld_pid(st)
    if pid:
        _babeld_kill(pid)


# ------------------------------------------------------------------------------------------------ probe
def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def path_echo(dst, src, dev, mark, table, ident, prefix, size=1200, timeout=1.0):
    """Linux path check for pre-provisioned probe routes, not a route installer.

    The caller owns the mark and a matching return policy on the peer.
    Only a fresh, intact echo arriving on dev counts. Missing local support
    or a mark that does not select the expected device is indeterminate.
    """
    if (not isinstance(prefix, bytes) or not len(prefix)+16 <= size <= 1472
            or not 0 < ident <= 65535 or not 0 < mark <= 0x7fffffff or not 0 < table <= 0xffffffff
            or not 0 < timeout <= 10):
        raise ValueError("invalid path echo parameters")
    pktinfo = getattr(socket, "IP_PKTINFO", 8)
    try:
        idx = socket.if_nametoindex(dev)
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
            if not hasattr(sock, "recvmsg") or not hasattr(socket, "SO_MARK"):
                return None
            sock.setsockopt(socket.IPPROTO_IP, pktinfo, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            if sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) != mark:
                return None
            sock.bind((src, 0))
            sock.connect((dst, 0))
            # Requiring the marked lookup separately prevents a device bind
            # from hiding a missing routing rule.
            lookup = subprocess.run(["ip", "-j", "-4", "route", "get", dst, "from", src, "mark", str(mark)],
                                    capture_output=True, timeout=3)
            if lookup.returncode:
                return None
            route, = json.loads(lookup.stdout)
            if (route.get("dev") != dev or str(route.get("table")) != str(table)
                    or socket.if_nametoindex(dev) != idx):
                return None
            body = prefix + os.urandom(size-len(prefix))
            packet = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + body
            end = time.monotonic() + timeout
            sock.send(packet[:2] + struct.pack("!H", _csum(packet)) + packet[4:])
            while (left := end - time.monotonic()) > 0:
                sock.settimeout(left)
                data, control, flags, addr = sock.recvmsg(2048, socket.CMSG_SPACE(12))
                if flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC) or len(data) < 28 or addr[0] != dst:
                    continue
                reply = data[4*(data[0] & 15):]
                if reply[:2] != b"\0\0" or reply[4:] != packet[4:]:
                    continue
                return time.monotonic() <= end and any(
                    level == socket.IPPROTO_IP and kind == pktinfo and len(value) >= 12
                    and struct.unpack_from("=I", value)[0] == idx and value[8:12] == socket.inet_aton(src)
                    for level, kind, value in control)
            return False
    except socket.timeout:
        return False
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def wait_link_ready(dst, src, dev, timeout=8.0):
    """Cold point-to-point link only. Return attempts after two echoes or None.

    No route changes. Call outside the state lock, before sending application data.
    Unlike a fence probe, both directions must use the same device.
    """
    if not dev or "\0" in dev or not 0 < timeout <= 8:
        raise ValueError("invalid cold link parameters")
    src, dst = str(ipaddress.IPv4Address(src)), str(ipaddress.IPv4Address(dst))
    if src == dst:
        raise ValueError("local cold link target")
    end = time.monotonic() + timeout
    hits = attempts = 0
    try:
        idx = socket.if_nametoindex(dev)
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
            sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, dev.encode() + b"\0")
            sock.bind((src, 0))
            while time.monotonic() < end:
                attempts += 1
                packet = b"\x08\0\0\0" + os.urandom(4 + 1200)
                until = min(end, time.monotonic() + .25)
                try:
                    sock.settimeout(.25)
                    sock.sendto(packet[:2] + struct.pack("!H", _csum(packet)) + packet[4:], (dst, 0))
                    while (left := until - time.monotonic()) > 0:
                        sock.settimeout(left)
                        data, addr = sock.recvfrom(2048)
                        if len(data) < 28 or addr[0] != dst:
                            continue
                        reply = data[4*(data[0] & 15):]
                        if reply[:2] == b"\0\0" and reply[4:] == packet[4:] and time.monotonic() < until:
                            hits += 1
                            if hits == 2:
                                return attempts if socket.if_nametoindex(dev) == idx and time.monotonic() < end else None
                            break
                    else:
                        hits = 0
                except OSError:
                    hits = 0
                time.sleep(max(0, min(.1, end - time.monotonic())))
    except OSError:
        return None
    return None


def handoff_site_link(dev, own, peer, src, dst, before, after, *, timeout=8.0):
    """Exclusive, externally protected single-peer site link; never a periodic reconcile.

    Return the new port, or None only after a verified rollback. The supervisor
    calling this function must outlive the wg process and keep transit protected.
    """
    def local(endpoint):
        host, _, port = endpoint.partition(":")
        addr = ipaddress.IPv4Address(host)
        if (addr.is_unspecified or addr.is_multicast or not re.fullmatch(r"[1-9][0-9]{0,4}", port)
                or int(port) > 65535 or (addr.is_loopback and host != "127.0.0.1")):
            raise ValueError("invalid site endpoint")
        return addr.is_loopback

    if local(before) == local(after) or not 0 < timeout <= 8 or not own or not peer or own == peer:
        raise ValueError("expected a direct/local site transition")
    idx = socket.if_nametoindex(dev)

    def wg(command, *args):
        return subprocess.check_output(["wg", command, dev, *args], text=True, timeout=2).strip()

    def identity():
        if (socket.if_nametoindex(dev) != idx or wg("show", "public-key") != own
                or wg("show", "peers") != peer):
            raise RuntimeError("site link identity changed")

    def port_at(endpoint):
        identity()
        port = int(wg("show", "listen-port"))
        if not 0 < port <= 65535 or wg("show", "endpoints").split() != [peer, endpoint]:
            raise RuntimeError("unexpected site link endpoint")
        return port

    def ready(endpoint, port, seconds):
        return wait_link_ready(dst, src, dev, seconds) and port_at(endpoint) == port

    old = port_at(before)
    if not ready(before, old, 8.0):
        raise RuntimeError("unverified starting link")
    committed = False
    try:
        wg("set", "listen-port", "0", "peer", peer, "endpoint", after)
        new = port_at(after)
        if new != old and ready(after, new, timeout):
            committed = True
            return new
    finally:
        if not committed:
            # Even a failed or killed wg may have changed the kernel already.
            identity()
            wg("set", "listen-port", str(old), "peer", peer, "endpoint", before)
            if not ready(before, old, 8.0):
                raise RuntimeError("site link rollback unverified")
    return None


def icmp_probe(dst, src, dev=None, timeout=2.0):
    """One ICMP echo from src to dst; dev pins the way out to one link (the answer is taken from any interface).
    True — answered, False — not, None — no raw sockets here."""
    try:
        tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError:
        return None
    try:
        if dev:
            tx.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, dev.encode() + b"\0")
        tx.bind((src, 0))
        ident, seq = random.randint(1, 0xFFFF), random.randint(1, 0xFFFF)
        body = b"anchormesh-fence"
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        pkt = struct.pack("!BBHHH", 8, 0, _csum(hdr + body), ident, seq) + body
        tx.sendto(pkt, (dst, 0))
        end = time.time() + timeout
        while True:
            left = end - time.time()
            if left <= 0:
                return False
            rx.settimeout(left)
            try:
                data, addr = rx.recvfrom(2048)
            except socket.timeout:
                return False
            ihl = (data[0] & 0x0F) * 4
            if addr[0] == dst and len(data) >= ihl + 8:
                t, _, _, i, s = struct.unpack("!BBHHH", data[ihl:ihl + 8])
                if t == 0 and i == ident and s == seq:
                    return True
    except OSError:
        return False
    finally:
        tx.close()
        rx.close()


# ------------------------------------------------------------------------------------------------ fence
def nft(text):
    return run("nft", "-f", "-", inp=text)


class Fence:
    """The safeguard against a silent anchor (see the module doc). One per site agent, its own thread."""

    def __init__(self, src, cidr, lp, log=print, cfg=None, probe=icmp_probe, port=BABEL_PORT, table=None,
                 path_probe=None):
        self._src, self.cidr, self.lp, self.log = src, ipaddress.IPv4Network(cidr), lp, log
        self.table = ["table", str(table)] if table else []
        self.cfg = dict(FENCE, **(cfg or {}))
        self.probe = probe
        # A normal echo pinned only on transmit can return over the broken
        # primary. Requiring it on standby would deadlock both legacy sites.
        self.path_probe = path_probe
        self.port = port
        self.fails, self.ups, self.grace_until = {}, {}, 0
        self.groups = {}
        self.stopped = threading.Event()

    @property
    def src(self):
        """The site's carrier address now (a callable follows an address move of the site)."""
        return self._src() if callable(self._src) else self._src

    def setup(self):
        if run("nft", "list", "table", "inet", FENCE_TABLE).returncode == 0:
            return True
        return nft(f"""table inet {FENCE_TABLE} {{
\tset fenced {{ type ifname; flags timeout; }}
\tchain input {{ type filter hook input priority -10; policy accept; iifname @fenced udp dport {self.port} drop; }}
\tchain output {{ type filter hook output priority -10; policy accept; oifname @fenced udp dport {self.port} drop; }}
}}
""").returncode == 0

    def clear(self):
        run("nft", "delete", "table", "inet", FENCE_TABLE)

    def fenced(self):
        out = run("nft", "list", "set", "inet", FENCE_TABLE, "fenced").stdout
        if "elements" not in out:
            return set()
        body = out.split("elements = {", 1)[1].split("}", 1)[0]
        return {x.strip().split()[0].strip('"') for x in body.split(",") if x.strip()}

    def fence(self, ifc):
        run("nft", "delete", "element", "inet", FENCE_TABLE, "fenced", f'{{ "{ifc}" }}')
        run("nft", "add", "element", "inet", FENCE_TABLE, "fenced", f'{{ "{ifc}" timeout {self.cfg["ttl"]}s }}')

    def unfence(self, ifc):
        run("nft", "delete", "element", "inet", FENCE_TABLE, "fenced", f'{{ "{ifc}" }}')

    def links(self):
        out = []
        for ln in run("ip", "-o", "link", "show", "type", "wireguard").stdout.splitlines():
            f = ln.split(":")
            n = f[1].strip().split("@")[0] if len(f) > 1 else ""
            if n.startswith(self.lp) and n[len(self.lp):].isdigit():
                out.append(n)
        return out

    def targets(self):
        """Other sites' carrier addresses Babel routes now: {address: link}."""
        out = {}
        for ln in run("ip", "-4", "route", "show", *self.table, "proto", "babel").stdout.splitlines():
            f = ln.split()
            try:
                a = ipaddress.IPv4Network(f[0] if "/" in f[0] else f[0] + "/32")
            except (ValueError, IndexError):
                continue
            if a.prefixlen == 32 and a.subnet_of(self.cidr) and "dev" in f and str(a.network_address) != self.src:
                out[str(a.network_address)] = f[f.index("dev") + 1]
        return out

    def step(self, now=None):
        """One tick. Returns True when a failure is being counted (the next tick comes sooner)."""
        now = time.time() if now is None else now
        c = self.cfg
        if not self.setup():
            return False
        links, fenced, tg = self.links(), self.fenced(), self.targets()
        src = self.src
        for ifc in set(self.groups) - (set(links) | fenced):
            self.groups.pop(ifc)
            self.fails.pop(ifc, None)
            self.ups.pop(ifc, None)
        for ifc in sorted(fenced):
            # Keep the original targets even after Babel moves them. After
            # an agent restart there is no history: rely on the nft timeout.
            group = self.groups.get(ifc)
            if not group or group[0] != src or not set(group[1]).issubset(tg):
                self.ups[ifc] = 0
                continue
            results = [(self.path_probe or self.probe)(t, src, ifc) for t in group[1]]
            if all(results):
                self.ups[ifc] = self.ups.get(ifc, 0) + 1
                if self.ups[ifc] >= c["up_n"]:
                    self.unfence(ifc)
                    self.ups[ifc] = 0
                    self.log(T("join.route.unfenced", ifc=ifc, n=c["up_n"]))
            else:
                self.ups[ifc] = 0
                if all(r is False for r in results):
                    self.fence(ifc)   # renew the timeout
        counting = False
        if now < self.grace_until:
            return False
        for ifc in [x for x in links if x not in fenced]:
            mine = tuple(sorted(a for a, d in tg.items() if d == ifc))
            if self.groups.get(ifc) != (src, mine):
                self.groups[ifc] = (src, mine)
                self.fails[ifc] = 0
            self.ups[ifc] = 0
            if not mine:
                self.fails[ifc] = 0
                continue
            # A single broken destination is not evidence against the link.
            failed = all((self.path_probe(t, src, ifc) if self.path_probe else self.probe(t, src, None))
                         is False for t in mine)
            self.fails[ifc] = self.fails.get(ifc, 0) + 1 if failed else 0
            if self.fails[ifc] >= c["fail_n"]:
                self.fails[ifc] = 0
                alternatives = set(links) - self.fenced() - {ifc}
                if not alternatives:
                    self.log(T("join.route.fence_last", ifc=ifc, n=c["fail_n"]))
                elif ((self.path_probe is None or any(
                        all(self.path_probe(t, src, alt) is True for t in mine) for alt in sorted(alternatives)))
                      and self.src == src and self.targets() == tg and self.fenced() == fenced
                      and set(self.links()) == set(links)):
                    self.fence(ifc)
                    self.grace_until = now + c["grace"]
                    self.log(T("join.route.fenced", ifc=ifc, n=c["fail_n"], ttl=c["ttl"]))
                    return False
            counting = counting or self.fails[ifc] > 0
        return counting

    def loop(self):
        while not self.stopped.is_set():
            try:
                busy = self.step()
            except Exception as e:   # noqa: BLE001 - the safeguard keeps running
                self.log(T("join.route.fence_error", err=e))
                busy = False
            self.stopped.wait(self.cfg["fail_tick"] if busy else self.cfg["tick"])

    def start(self):
        self.log(T("join.route.fence_start", ttl=self.cfg["ttl"], n=self.cfg["fail_n"]))
        th = threading.Thread(target=self.loop, daemon=True)
        th.start()
        return th
