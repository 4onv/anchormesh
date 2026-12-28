#!/usr/bin/env python3
"""Two babeld on one anchor host: the cluster's own Babel port (cluster field `babel_port`, `init --babel-port`).

An anchor host may already run a babeld on 6696 (the core bundle of another mesh, rendered by provision-anchor). A
cluster anchor on the same host runs its own babeld (`serve`). With the default ports the second babeld cannot start
(local-port 33123 taken) and, with only the local-port moved, both bind udp 6696 (SO_REUSEADDR): unicast Babel packets
reach one of them only and the other loses its neighbours and routes. A cluster created with `--babel-port P` runs
Babel on P everywhere (anchors, sites, filters, fence, drain) and anchors move their local-port by the same offset.

    python3 tests/two-babeld-test.py               # offline part + container (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/two-babeld-test.py   # offline part only

Offline: init with/without --babel-port (state field, default absent), bad values refused (babel_port_bad); the join
answer carries the port; site and anchor babeld.conf (protocol-port, local-port), site firewall (nft and uci), fence
and drain tables, join-service link rule, core row validation and filter; the default renders stay byte-identical.
Container (anchormesh-babel:trixie, network namespaces; configs rendered by the product): host A with a core babeld
(6696, local-port 33123, standby, a core site C behind wgc0) and the cluster anchor babeld (6697, local-port 33124,
links am0l2/am0l3 to sites S and T with the site babeld.conf of the product):
  before — core route C/24 on A and its neighbour; with the cluster — core route and neighbour unchanged, cluster
  routes on A, S and T, LAN S <-> LAN T through A; after the cluster babeld stops — core route still there;
  controls — the product default render (6696/33123) dies on local-port; 6696 with only local-port moved, both started
  together as after a reboot of the host: the core neighbour never becomes bidirectional and the core route is gone
  (unicast Babel goes to the other socket; started later, delivery depends on the kernel socket choice - not
  dependable either). The container is pinned to one CPU so the control is deterministic.
Exit 0 - all PASS.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, os.path.join(ROOT, "plugins", "join-service"))
import anchor_core as ac  # noqa: E402
import anchor_join as aj  # noqa: E402
import anchor_rekey as rk  # noqa: E402
import anchor_routing as ar  # noqa: E402
import anchor_site as asite  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


ac.setup_locale({})
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]
TMP = tempfile.mkdtemp(prefix="am-2babel-")
MEMBERS = [
    {"name": "anchor-a", "role": "anchor", "public_key": K[0], "address": "10.99.0.1/32",
     "endpoint": "192.0.2.1:51820", "join": "192.0.2.1:7946", "added": 1, "via": "anchor-a"},
    {"name": "site-s", "role": "site", "public_key": K[1], "address": "10.99.0.2/32",
     "prefixes": ["192.168.77.0/24"], "added": 1, "via": "anchor-a"},
    {"name": "site-t", "role": "site", "public_key": K[2], "address": "10.99.0.3/32",
     "prefixes": ["192.168.78.0/24"], "added": 1, "via": "anchor-a"}]


def mk(me, bp=None):
    st = aj.State(os.path.join(TMP, f"{me}-{bp}"))
    st.cluster = {"v": 1, "id": "c0ffee", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820,
                  "join_port": 7946, "self": me, "routing": "babel", "members": json.loads(json.dumps(MEMBERS))}
    if bp:
        st.cluster["babel_port"] = bp
    st.save()
    return st


def offline():
    real_apply = aj.apply_wg
    aj.apply_wg = lambda st, via=None: []
    try:
        st = aj.State(os.path.join(TMP, "init-p"))
        aj.init(st, "anchor-a", "192.0.2.1:51820", "192.0.2.1:7946", "10.99.0.0/24", "am0", 51820, babel_port=6697)
        check("init --babel-port 6697: cluster field babel_port", st.cluster.get("babel_port") == 6697)
        st = aj.State(os.path.join(TMP, "init-d"))
        aj.init(st, "anchor-a", "192.0.2.1:51820", "192.0.2.1:7946", "10.99.0.0/24", "am0", 51820)
        check("init without --babel-port: no field (state of earlier clusters unchanged)", "babel_port" not in st.cluster)
        for bad, kw in ((80, {}), (51830, {}), (6697, {"routing": "static"}), (True, {}), (40000, {})):
            st = aj.State(os.path.join(TMP, f"init-bad-{bad}-{len(kw)}"))
            try:
                aj.init(st, "anchor-a", "192.0.2.1:51820", "192.0.2.1:7946", "10.99.0.0/24", "am0", 51820,
                        babel_port=bad, **kw)
                code = None
            except aj.JoinError as e:
                code = e.code
            check(f"init --babel-port {bad!r} {kw or ''}: refused babel_port_bad", code == "babel_port_bad", code)
    finally:
        aj.apply_wg = real_apply

    a, s = mk("anchor-a", 6697), mk("site-s", 6697)
    ad, sd = mk("anchor-a"), mk("site-s")
    ans = json.loads(aj.admit_answer(a, a.cluster["members"][1], "site", {"nonce": "n"}, b"k" * 32)["body"])
    check("join answer carries babel_port", ans["cluster"].get("babel_port") == 6697)
    ans = json.loads(aj.admit_answer(ad, ad.cluster["members"][1], "site", {"nonce": "n"}, b"k" * 32)["body"])
    check("join answer of a default cluster: no babel_port", "babel_port" not in ans["cluster"])
    ca, cs = ar.anchor_babeld_conf(a), ar.site_babeld_conf(s, ["192.168.78.0/24"])
    check("anchor babeld.conf: protocol-port 6697, local-port 33124",
          "protocol-port 6697\n" in ca and "local-port 33124\n" in ca and "33123" not in ca)
    check("site babeld.conf: protocol-port 6697", "protocol-port 6697\n" in cs)
    # (b) a cluster beside another babeld: its routes in a table of its own, the rule before main
    check("babel_port 6697: route table 110 on anchor and site, export-table 110 in both babeld.conf",
          ar.route_table(a) == 110 == ar.route_table(s) and "export-table 110\n" in ca and "export-table 110\n" in cs,
          ca + cs)
    check("default cluster (6696): main table, no export-table (the render of earlier clusters unchanged)",
          ar.route_table(ad) is None and "export-table" not in ar.anchor_babeld_conf(ad) + ar.site_babeld_conf(sd, []))
    a.cluster["route_table"] = 254
    check("route_table 254 (main) by the state: no table of its own", ar.route_table(a) is None
          and "export-table" not in ar.anchor_babeld_conf(a))
    a.cluster["route_table"] = 1200
    check("route_table 1200 by the state", "export-table 1200\n" in ar.anchor_babeld_conf(a))
    del a.cluster["route_table"]
    calls2 = []
    real_run2 = ar.run
    ar.run = lambda *x, **k: calls2.append(" ".join(x)) or subprocess.CompletedProcess(x, 0, "", "")
    try:
        ar.apply_table(s)
        ar.remove_table(s)
        ar.apply_table(sd)
    finally:
        ar.run = real_run2
    check("apply_table: ip rule pref 32700 lookup 110, unreachable 10.99.0.0/24 metric 4278198272 (no WAN leak)",
          "ip -4 rule add pref 32700 lookup 110" in calls2
          and "ip -4 route replace unreachable 10.99.0.0/24 metric 4278198272 proto static" in calls2, calls2)
    check("remove_table (leave): the routes of table 110 flushed, the unreachable route removed",
          "ip -4 route flush table 110 proto babel" in calls2
          and "ip -4 route del unreachable 10.99.0.0/24 metric 4278198272" in calls2, calls2)
    check("default cluster: unreachable route all the same, no rule", calls2[-1].startswith("ip -4 route replace unreachable")
          and sum("rule add" in c for c in calls2) == 2, calls2)
    # (d) the rules of the cluster table by role (T-20261122-109): an anchor — only the cluster's own traffic, the host
    # keeps its former path to the sites' prefixes; a site — the other sites' prefixes before the host's rules
    def rules_of(st, routes=(), show=""):
        cl = []
        real = ar.run

        def fake(*x, **k):
            cl.append(" ".join(x))
            return subprocess.CompletedProcess(x, 0, show if x[:4] == ("ip", "-4", "rule", "show") else "", "")
        ar.run = fake
        try:
            ar.apply_table(st, routes)
        finally:
            ar.run = real
        return [c for c in cl if " rule add " in c or " rule del " in c]
    ra = rules_of(a)
    lk = [x["wg_if"] for x in ar.links(a)]
    check("anchor (selector, default): to/from the cluster range, iif the carrier and every site link; no rule "
          "without a selector", ra == ["ip -4 rule add pref 32700 to 10.99.0.0/24 lookup 110",
                                       "ip -4 rule add pref 32700 from 10.99.0.0/24 lookup 110",
                                       "ip -4 rule add pref 32700 iif am0 lookup 110"]
          + [f"ip -4 rule add pref 32700 iif {x} lookup 110" for x in lk] and lk, ra)
    a.cluster["anchor_rule"] = "all"
    check("anchor_rule all: the 0.11.0 form (one rule without a selector)",
          rules_of(a) == ["ip -4 rule add pref 32700 lookup 110"], rules_of(a))
    del a.cluster["anchor_rule"]
    rs = rules_of(s, ["192.168.78.0/24"])
    check("site: pref 28900 to the cluster range and to the other site's prefix, then pref 32700 catch-all",
          rs == ["ip -4 rule add pref 28900 to 10.99.0.0/24 lookup 110",
                 "ip -4 rule add pref 28900 to 192.168.78.0/24 lookup 110",
                 "ip -4 rule add pref 32700 lookup 110"], rs)
    s.cluster["prefix_rule_pref"] = 20000
    rs2 = rules_of(s, ["192.168.78.0/24"])
    check("prefix_rule_pref 20000 by the state", rs2[:2] == ["ip -4 rule add pref 20000 to 10.99.0.0/24 lookup 110",
                                                            "ip -4 rule add pref 20000 to 192.168.78.0/24 lookup 110"], rs2)
    s.cluster["prefix_rule_pref"] = 40000
    check("prefix_rule_pref out of 1..32699: the default 28900", rules_of(s)[0].startswith("ip -4 rule add pref 28900 "))
    del s.cluster["prefix_rule_pref"]
    show = ("0:\tfrom all lookup local\n28900:\tfrom all to 10.99.0.0/24 lookup 110\n"
            "28900:\tfrom all to 192.168.77.0/24 lookup 110\n29996:\tfrom all lookup main suppress_prefixlength 1\n"
            "32700:\tfrom all lookup 110\n32700:\tfrom all iif am0l9 [detached] lookup 110\n"
            "32766:\tfrom all lookup main\n")
    rs3 = rules_of(s, ["192.168.78.0/24"], show)
    check("site, idempotent: present rules kept (also a hand-made 28900 of the range), a stale prefix and a stale iif "
          "removed, only the missing one added; rules of other tables untouched",
          rs3 == ["ip -4 rule del pref 28900 to 192.168.77.0/24 lookup 110",
                  "ip -4 rule del pref 32700 iif am0l9 lookup 110",
                  "ip -4 rule add pref 28900 to 192.168.78.0/24 lookup 110"], rs3)
    show_a = "\n".join(f"32700:\tfrom all {x} lookup 110" for x in
                       ["to 10.99.0.0/24", "", "iif am0"] + [f"iif {x}" for x in lk]).replace("from all from", "from")
    rs4 = rules_of(a, (), show_a.replace("from all \n", "from all\n") + "\n32700:\tfrom 10.99.0.0/24 lookup 110\n")
    check("anchor upgraded from 0.11.0: the rule without a selector removed, the selector rules kept",
          rs4 == ["ip -4 rule del pref 32700 lookup 110"], rs4)
    cl = []
    real = ar.run
    ar.run = lambda *x, **k: cl.append(" ".join(x)) or subprocess.CompletedProcess(
        x, 0, show if x[:4] == ("ip", "-4", "rule", "show") else "", "")
    try:
        ar.remove_table(s)
    finally:
        ar.run = real
    check("remove_table: every rule of table 110 goes (also the hand-made 28900), main/suppress rules stay",
          [c for c in cl if " rule del " in c] == ["ip -4 rule del pref 28900 to 10.99.0.0/24 lookup 110",
                                                  "ip -4 rule del pref 28900 to 192.168.77.0/24 lookup 110",
                                                  "ip -4 rule del pref 32700 lookup 110",
                                                  "ip -4 rule del pref 32700 iif am0l9 lookup 110"], cl)
    cad, csd = ar.anchor_babeld_conf(ad), ar.site_babeld_conf(sd, ["192.168.78.0/24"])
    check("default cluster: babeld.conf without protocol-port, local-port 33123",
          "protocol-port" not in cad + csd and "local-port 33123\n" in cad)
    check("default render = the text before babel_port (only the added lines differ)",
          [x for x in ca.splitlines() if not x.startswith(("protocol-port", "export-table"))] ==
          [x.replace("33123", "33124") for x in cad.splitlines()])
    cfg = dict(asite.DEFAULTS) if hasattr(asite, "DEFAULTS") else None
    if cfg is not None:
        cfg.setdefault("policy", "closed")
        try:
            uci = "\n".join(asite.uci_batch(s, dict(cfg, policy="closed")))
            check("site uci: anchormesh_babel dest_port 6697", "anchormesh_babel.dest_port='6697'" in uci, uci[-300:])
        except Exception as e:   # noqa: BLE001
            check("site uci renders", False, repr(e))
    f = ar.Fence("10.99.0.2", "10.99.0.0/24", "am0l", port=ar.babel_port(s))
    calls = []
    real_nft, real_run = ar.nft, ar.run
    ar.run = lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "")
    ar.nft = lambda text: calls.append(text) or subprocess.CompletedProcess([], 0, "", "")
    try:
        f.setup()
        rk._drain_setup(ar.babel_port(s))
        rk._drain_setup()
    finally:
        ar.nft, ar.run = real_nft, real_run
    check("fence table drops Babel on 6697", len(calls) > 0 and "udp dport 6697 drop" in calls[0] and "6696" not in calls[0])
    check("drain table drops Babel on 6697 (cluster) / 6696 (default)",
          len(calls) == 3 and "udp dport 6697 drop" in calls[1] and "udp dport 6696 drop" in calls[2])
    import render as js   # join-service plugin
    node = {"name": "anchor-a", "carrier": {"wg_if": "am0", "address": "10.99.0.1/24"},
            "join": {"member_port": 7947, "site_links": {"prefix": "am0l", "ports": [51821, 52074], "babel_port": 6697}}}
    try:
        r = js.nft(node)
        txt = "\n".join(r.get("input", []))
        check("join-service: link rule opens Babel 6697", 'iifname "am0l*" udp dport 6697 accept' in txt, txt)
        sl = node["join"]["site_links"]
        check("join-service: row of `up` with site_links.babel_port passes the validator", js.site_links_errors(sl) == [],
              js.site_links_errors(sl))
        check("join-service: validator still rejects a foreign key / babel_port in the link ports / a bad port",
              js.site_links_errors(dict(sl, extra=1)) and js.site_links_errors(dict(sl, babel_port=52000))
              and js.site_links_errors(dict(sl, babel_port="6697")) and js.site_links_errors(dict(sl, babel_port=80)))
        check("join-service: default site_links (no babel_port) still valid",
              js.site_links_errors({"prefix": "am0l", "ports": [51821, 52074]}) == [])
    except Exception as e:   # noqa: BLE001
        check("join-service nft renders", False, repr(e))
    row = {"name": "core-a", "carrier": {"wg_if": "wgc0", "address": "10.100.0.13/32",
                                         "babel": {"mode": "standby", "port": 6697, "local_port": 33124,
                                                   "standby": {"kernel_priority": 512, "accept": {"wgc0": ["192.168.10.0/24"]},
                                                               "deny": []}}}}
    t = ac.babeld_conf(row)
    check("core babeld_conf: carrier.babel.port -> protocol-port", "protocol-port 6697\n" in t)
    del row["carrier"]["babel"]["port"]
    check("core babeld_conf: no port -> no protocol-port (live anchors byte-identical)", "protocol-port" not in ac.babeld_conf(row))
    # a stale pid file of the cluster whose pid now belongs to the core babeld: not ours, never killed
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "babeld")   # a shell named babeld: comm babeld, the config path on its command line
        shutil.copy("/bin/sh", exe)
        s2 = mk("anchor-a", 6697)
        os.makedirs(s2.dir, exist_ok=True)
        core = subprocess.Popen([exe, "-c", "sleep 30; :", "/etc/anchor-core/babeld.conf"])
        own = subprocess.Popen([exe, "-c", "sleep 30; :", s2.p("babeld.conf")])
        try:
            import time as _t
            _t.sleep(0.3)
            with open(s2.p("babeld.pid"), "w") as fh:
                fh.write(f"{core.pid}\n")
            got = ar.babeld_pid(s2)
            check("babeld_pid: a stale pid file pointing at another babeld (core) is not ours; ours found by config",
                  got == own.pid, f"got {got}, core {core.pid}, own {own.pid}")
        finally:
            for p_ in (core, own):
                p_.kill()
                p_.wait()


# ------------------------------------------------------------------------------------------------ container
IMAGE = "anchormesh-babel:trixie"


def docker():
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if shutil.which(d[0]) and subprocess.run(d + ["image", "inspect", IMAGE], capture_output=True).returncode == 0:
            return d
    return None


SCRIPT = r'''
set -u
cd /t
for n in A C S T; do ip netns add $n; ip -n $n link set lo up; done
ip netns exec A sysctl -qw net.ipv4.ip_forward=1
ip link add wgc0 netns A type veth peer name wgc0 netns C
ip link add am0l2 netns A type veth peer name am0l1 netns S
ip link add am0l3 netns A type veth peer name am0l1 netns T
ip -n A link add am0 type dummy
for p in "A wgc0" "A am0l2" "A am0l3" "A am0" "C wgc0" "S am0l1" "T am0l1"; do set -- $p; ip -n $1 link set $2 up; done
ip -n A addr add 10.100.0.13/32 dev wgc0; ip -n A addr add 10.99.0.1/32 dev am0
for i in am0l2 am0l3; do ip -n A addr add 10.99.0.1/32 dev $i; done
ip -n S addr add 10.99.0.2/32 dev am0l1; ip -n T addr add 10.99.0.3/32 dev am0l1
for p in "C 192.168.10.1/24" "S 192.168.77.1/24" "T 192.168.78.1/24"; do set -- $p
  ip -n $1 link add lan0 type dummy; ip -n $1 addr add $2 dev lan0; ip -n $1 link set lan0 up; done
ip -n S route add 10.99.0.1/32 dev am0l1; ip -n T route add 10.99.0.1/32 dev am0l1
ip -n A route add 10.99.0.2/32 dev am0l2; ip -n A route add 10.99.0.3/32 dev am0l3
for n in A S T; do ip -n $n rule add pref 32700 lookup 110; done   # what the product's apply_table keeps
start(){ ip netns exec $1 babeld -D -I /tmp/$2.pid -S /tmp/$2.state -L /tmp/$2.log -c /t/$2.conf; }
alive(){ p=$(cat /tmp/$1.pid 2>/dev/null) && kill -0 "$p" 2>/dev/null; }
stop(){ p=$(cat /tmp/$1.pid 2>/dev/null) && kill "$p"; for _ in 1 2 3 4 5 6 7 8 9 10; do alive $1 || return 0; sleep 0.5; done; }
nb(){ ip netns exec A python3 /t/nb.py 33123 wgc0; }
core_route(){ ip -n A -4 route show 192.168.10.0/24 proto babel; }
echo "STEP before"; start A core; start C c; sleep 8
echo "R_CORE=$(core_route | tr -d '\n')"; echo "NB_CORE=$(nb)"
echo "STEP control_default"   # product default render: same 6696 and local-port 33123
start A ctl1; sleep 3; alive ctl1 && echo "CTL1=alive" || echo "CTL1=dead $(grep -c 'Address already in use' /tmp/ctl1.log)"
stop ctl1
echo "STEP control_6696"      # 6696 with only local-port moved
stop core; stop c; sleep 1   # the order of a host where both start together (boot): core, its site, cluster
start A core; start C c; start A ctl2; start S ctl2s; sleep 6
v=""; for _ in 1 2 3 4 5 6; do v="$v $(nb)"; r="$(core_route | tr -d '\n')"; [ -z "$r" ] && v="$v noroute"; sleep 2; done
echo "NB_CORE_CTL2=$v"; echo "R_CORE_CTL2=$r"
stop ctl2; stop ctl2s; sleep 8; echo "NB_CORE_BACK=$(nb)"; echo "R_CORE_BACK=$(core_route | tr -d '\n')"
echo "STEP cluster"
start A prod; start S s; start T t; sleep 10
for f in core c prod s t; do alive $f && echo "ALIVE_$f=1" || { echo "ALIVE_$f=0"; tail -3 /tmp/$f.log; }; done
echo "R_CORE2=$(core_route | tr -d '\n')"; echo "NB_CORE2=$(nb)"; echo "NB_PROD=$(ip netns exec A python3 /t/nb.py 33124 am0l2)"
echo "R_A=$(ip -n A -4 route show table 110 proto babel | sort | tr '\n' ';')"
echo "R_S=$(ip -n S -4 route show table 110 proto babel | sort | tr '\n' ';')"
echo "R_T=$(ip -n T -4 route show table 110 proto babel | sort | tr '\n' ';')"
ip netns exec S ping -c 3 -W 1 -I 192.168.77.1 192.168.78.1 >/dev/null 2>&1 && echo "PING_ST=ok" || echo "PING_ST=fail"
echo "SOCK=$(ip netns exec A ss -lun | grep -oE ':669[67] ' | sort | tr -d ' \n')"
echo "STEP after"; stop prod; sleep 4
echo "R_CORE3=$(core_route | tr -d '\n')"; echo "NB_CORE3=$(nb)"
'''

NB = r'''
import socket, sys
port, ifc = int(sys.argv[1]), sys.argv[2]
try:
    s = socket.create_connection(("::1", port), timeout=3)
except OSError:
    print("noanswer"); sys.exit()
s.settimeout(2); s.sendall(b"dump\nquit\n"); b = b""
try:
    while True:
        d = s.recv(65536)
        if not d:
            break
        b += d
except OSError:
    pass
for ln in b.decode().splitlines():
    if ln.startswith("add neighbour") and f" if {ifc} " in ln:
        f = ln.split(); print(f"reach={f[f.index('reach') + 1]} txcost={f[f.index('txcost') + 1]}"); break
else:
    print("none")
'''


def site_conf_plain(port, ifc, prefix, lp=None):
    """A core-mesh site (as the routers of the live mesh): a plain babeld announcing its LAN on the core carrier."""
    L = ([f"local-port {lp}"] if lp else []) + ["skip-kernel-setup true", "default hello-interval 1",
                                                 f"interface {ifc} type tunnel unicast true",
                                                 f"redistribute ip {prefix} eq 24 allow", "redistribute local deny",
                                                 "redistribute deny"]
    if port != 6696:
        L.append(f"protocol-port {port}")
    return "\n".join(L) + "\n"


def stand(dk):
    d = tempfile.mkdtemp(prefix="am-2babel-c-")
    os.chmod(d, 0o755)
    core = {"name": "core-a", "carrier": {"wg_if": "wgc0", "address": "10.100.0.13/32",
                                          "babel": {"mode": "standby", "hello_s": 1,
                                                    "standby": {"kernel_priority": 512,
                                                                "accept": {"wgc0": ["192.168.10.0/24"]},
                                                                "deny": ["0.0.0.0/0"]}}}}
    a, s, t = mk("anchor-a", 6697), mk("site-s", 6697), mk("site-t", 6697)
    ad, sdf = mk("anchor-a"), mk("site-s")
    files = {"core.conf": ac.babeld_conf(core), "c.conf": site_conf_plain(6696, "wgc0", "192.168.10.0/24"),
             "prod.conf": ar.anchor_babeld_conf(a), "s.conf": ar.site_babeld_conf(s, ["192.168.78.0/24"]),
             "t.conf": ar.site_babeld_conf(t, ["192.168.77.0/24"]),
             "ctl1.conf": ar.anchor_babeld_conf(ad),
             "ctl2.conf": ar.anchor_babeld_conf(ad).replace("local-port 33123", "local-port 33124"),
             "ctl2s.conf": ar.site_babeld_conf(sdf, ["192.168.78.0/24"]),
             "run.sh": SCRIPT, "nb.py": NB}
    for k, v in files.items():
        with open(os.path.join(d, k), "w") as fh:
            fh.write(v)
        os.chmod(os.path.join(d, k), 0o644)
    p = subprocess.run(dk + ["run", "--rm", "--privileged", "--cpuset-cpus", "0", "-v", f"{d}:/t:ro", "--entrypoint", "sh", IMAGE, "/t/run.sh"],
                       capture_output=True, text=True, timeout=300)
    out = p.stdout + p.stderr
    kv = {}
    for ln in out.splitlines():
        if "=" in ln and ln.split("=", 1)[0].isupper() or ln.split("=", 1)[0][:5] in ("ALIVE", "NB_CO", "R_COR"):
            k, v = ln.split("=", 1)
            kv[k] = v
    print("--- stand output\n" + out + "--- end", flush=True)

    def ok_nb(x):
        return x.startswith("reach=") and "txcost=65535" not in x and "txcost=" in x

    core_r = kv.get("R_CORE", "")
    check("before: core route 192.168.10.0/24 via wgc0 metric 512 on A", "dev wgc0" in core_r and "metric 512" in core_r, core_r)
    check("before: core neighbour on wgc0 bidirectional", ok_nb(kv.get("NB_CORE", "")), kv.get("NB_CORE"))
    check("control: product default render (6696/33123) next to the core babeld dies on local-port",
          kv.get("CTL1", "").startswith("dead") and kv.get("CTL1", "").split()[-1] != "0", kv.get("CTL1"))
    check("control: one port 6696 for both — the core neighbour is lost (unicast to the other socket)",
          "noroute" in kv.get("NB_CORE_CTL2", "") or "txcost=65535" in kv.get("NB_CORE_CTL2", "")
          or "none" in kv.get("NB_CORE_CTL2", ""), kv.get("NB_CORE_CTL2"))
    check("control: the core recovers after the conflicting babeld stops",
          ok_nb(kv.get("NB_CORE_BACK", "")) and "dev wgc0" in kv.get("R_CORE_BACK", ""),
          f"{kv.get('NB_CORE_BACK')} {kv.get('R_CORE_BACK')}")
    for f in ("core", "c", "prod", "s", "t"):
        check(f"cluster on 6697: babeld {f} alive", kv.get(f"ALIVE_{f}") == "1")
    check("cluster: core route unchanged (before = with the cluster)", kv.get("R_CORE2") == core_r, kv.get("R_CORE2"))
    check("cluster: core neighbour on wgc0 still bidirectional", ok_nb(kv.get("NB_CORE2", "")), kv.get("NB_CORE2"))
    check("cluster: anchor neighbour on am0l2 (6697) bidirectional", ok_nb(kv.get("NB_PROD", "")), kv.get("NB_PROD"))
    ra = kv.get("R_A", "")
    check("cluster: A has site prefixes via am0l2/am0l3",
          "192.168.77.0/24" in ra and "dev am0l2" in ra and "192.168.78.0/24" in ra and "dev am0l3" in ra, ra)
    check("cluster: S has T's LAN and /32 via am0l1",
          "192.168.78.0/24" in kv.get("R_S", "") and "10.99.0.3" in kv.get("R_S", ""), kv.get("R_S"))
    check("cluster: T has S's LAN via am0l1", "192.168.77.0/24" in kv.get("R_T", ""), kv.get("R_T"))
    check("cluster: LAN S <-> LAN T through A", kv.get("PING_ST") == "ok")
    check("cluster: A listens udp 6696 and 6697", kv.get("SOCK") == ":6696:6697", kv.get("SOCK"))
    check("after: cluster babeld stopped — core route unchanged", kv.get("R_CORE3") == core_r, kv.get("R_CORE3"))
    check("after: core neighbour bidirectional", ok_nb(kv.get("NB_CORE3", "")), kv.get("NB_CORE3"))
    shutil.rmtree(d, ignore_errors=True)


def main():
    offline()
    if os.environ.get("AGENT_DOCKER", "1") != "0":
        dk = docker()
        if dk is None:
            check(f"container stand: image {IMAGE}", False, "no docker or image (AGENT_DOCKER=0 for offline only)")
        else:
            stand(dk)
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"OK: 0 failed" if not fails else f"FAILED: {len(fails)} failed", flush=True)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
