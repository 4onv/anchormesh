#!/usr/bin/env python3
"""Two sites with LAN prefixes in a cluster beside an old mesh layer on the same hosts (the move of a live mesh to
anchormesh): the cluster table, the policy of the cluster only, the unreachable cluster range, a direct site <-> site
tunnel of the old layer as a reserve.

    python3 tests/beside-old-layer-test.py               # offline part + container (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/beside-old-layer-test.py   # offline part only

Offline: the configs and the policy table the stand runs (rendered by the product).
Container (anchormesh-babel:trixie, network namespaces A, S, T; pinned to one CPU):
  old layer   babeld on 6696 everywhere: anchor A in the core standby form (kernel-priority 512, main table) over
              wgo_s/wgo_t, sites S and T announce their LANs over wgo and over a direct tunnel p2p (S <-> T)
  cluster     babeld on 6697 rendered by the product: anchor A (links am0l2/am0l3), sites S and T with their LANs as
              cluster prefixes, export-table 110, `ip rule pref 32700 lookup 110`, `unreachable` on the cluster range
  1 old only: LAN S <-> LAN T over p2p; with p2p down over A; the cluster policy table on A (no rule) — the form before
    this release drops that old transit through A, the form of this release lets it through
  2 cluster up, policy S <-> T: the old routes in main are byte for byte the same on A, S and T, the cluster routes
    are in table 110, LAN S -> LAN T goes through the cluster (route get, packet counter of A's link to T)
  3 cluster policy closed: LAN traffic through the cluster is dropped (policy of the cluster still works)
  4 failover numbers (ping every 0.1 s): the cluster link of S goes down — traffic falls through to the old layer
    (p2p), back when it comes up; the same without p2p (old path through A); the cluster and the old anchor both
    down — p2p alone carries the LANs; without p2p nothing does
  5 the unreachable route: an address of the cluster range nobody routes is refused locally (no default route leak)
Exit 0 - all PASS. The numbers are printed (NUM_*) for the report.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402
import anchor_i18n as i18n  # noqa: E402
import anchor_join as aj  # noqa: E402
import anchor_policy as ap  # noqa: E402
import anchor_routing as ar  # noqa: E402

IMAGE = "anchormesh-babel:trixie"
i18n.setup([ROOT], "en")
fails = []
K = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + c + "=" for c in "AEIMQUYcgkosw"]
TMP = tempfile.mkdtemp(prefix="am-oldlayer-")
MEMBERS = [
    {"name": "anchor-a", "role": "anchor", "public_key": K[0], "address": "10.99.0.1/32",
     "endpoint": "192.0.2.1:51820", "join": "192.0.2.1:7946", "added": 1, "via": "anchor-a"},
    {"name": "site-s", "role": "site", "public_key": K[1], "address": "10.99.0.2/32",
     "prefixes": ["192.168.77.0/24"], "added": 1, "via": "anchor-a"},
    {"name": "site-t", "role": "site", "public_key": K[2], "address": "10.99.0.3/32",
     "prefixes": ["192.168.78.0/24"], "added": 1, "via": "anchor-a"}]


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok or not msg else f"\n      {str(msg)[:1500]}"), flush=True)
    if not ok:
        fails.append(name)
    return ok


def mk(me, rules=()):
    st = aj.State(os.path.join(TMP, f"{me}-{len(rules)}"))
    st.cluster = {"v": 1, "id": "c0ffee", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820,
                  "join_port": 7946, "self": me, "routing": "babel", "babel_port": 6697,
                  "members": json.loads(json.dumps(MEMBERS))}
    if rules:
        st.cluster["policy"] = {"rules": [{"from": f, "to": t} for f, t in rules], "rev": 1}
    st.save()
    return st


OLD_ANCHOR = {"name": "old-a", "carrier": {"wg_if": "wgo_s", "address": "10.100.0.13/32",
                                           "links": [{"name": "t", "wg_if": "wgo_t"}],
                                           "babel": {"mode": "standby", "standby": {
                                               "kernel_priority": 512, "deny": ["0.0.0.0/0"],
                                               "accept": {"wgo_s": ["192.168.77.0/24"], "wgo_t": ["192.168.78.0/24"]}}}}}


def old_site(lan, other):
    """A router of the old mesh: a plain babeld (6696, main table) over wgo (to the old anchor) and p2p (direct)."""
    return "\n".join(["skip-kernel-setup true", "default hello-interval 1",
                      "interface wgo type tunnel", "interface p2p type tunnel",
                      f"redistribute ip {lan} eq 24 allow", "redistribute local deny", "redistribute deny",
                      f"in ip {other} eq 24 allow", "in deny", f"out ip {lan} eq 24 allow", "out deny"]) + "\n"


SCRIPT = r'''
set -u
cd /t
for n in A S T; do ip netns add $n; ip -n $n link set lo up; done
for n in A S T; do ip netns exec $n sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'; done
ip link add am0l2 netns A type veth peer name am0l1 netns S
ip link add am0l3 netns A type veth peer name am0l1 netns T
ip link add wgo_s netns A type veth peer name wgo netns S
ip link add wgo_t netns A type veth peer name wgo netns T
ip link add p2p netns S type veth peer name p2p netns T
ip -n A link add am0 type dummy
for p in "A am0l2" "A am0l3" "A wgo_s" "A wgo_t" "A am0" "S am0l1" "T am0l1" "S wgo" "T wgo" "S p2p" "T p2p"; do
  set -- $p; ip -n $1 link set $2 up; done
ip -n A addr add 10.99.0.1/32 dev am0; for i in am0l2 am0l3; do ip -n A addr add 10.99.0.1/32 dev $i; done
ip -n S addr add 10.99.0.2/32 dev am0l1; ip -n T addr add 10.99.0.3/32 dev am0l1
for i in wgo_s wgo_t; do ip -n A addr add 10.100.0.13/32 dev $i; done
for i in wgo p2p; do ip -n S addr add 10.100.0.4/32 dev $i; ip -n T addr add 10.100.0.5/32 dev $i; done
for p in "S 192.168.77.1/24" "T 192.168.78.1/24"; do set -- $p
  ip -n $1 link add lan0 type dummy; ip -n $1 addr add $2 dev lan0; ip -n $1 link set lan0 up; done
ip -n S route add 10.99.0.1/32 dev am0l1; ip -n T route add 10.99.0.1/32 dev am0l1
# A pre-existing host policy: main without the default route, before any later rule.
for n in S T; do ip -n $n rule add pref 29996 lookup main suppress_prefixlength 1; done
# T's zone of the cluster interfaces (as on a site gateway): what comes in on am0l1 from the old layer's addresses is rejected
ip netns exec T nft -f - <<'NFT'
table inet zonet {
  chain input { type filter hook input priority 0; policy accept; iifname "am0l1" ip saddr 10.100.0.0/24 counter drop; }
  chain forward { type filter hook forward priority 0; policy accept; iifname "am0l1" ip saddr 10.100.0.0/24 counter drop; }
}
NFT
ip -n A route add 10.99.0.2/32 dev am0l2; ip -n A route add 10.99.0.3/32 dev am0l3
# the old layer's host routes (as on the routers: the peer's mesh address on its tunnel; veth needs them for ARP)
ip -n A route add 10.100.0.4/32 dev wgo_s; ip -n A route add 10.100.0.5/32 dev wgo_t
ip -n S route add 10.100.0.13/32 dev wgo; ip -n S route add 10.100.0.5/32 dev p2p
ip -n T route add 10.100.0.13/32 dev wgo; ip -n T route add 10.100.0.4/32 dev p2p
start(){ ip netns exec $1 babeld -D -I /tmp/$2.pid -S /tmp/$2.state -L /tmp/$2.log -c /t/$2.conf; }
stop(){ p=$(cat /tmp/$1.pid 2>/dev/null) && kill "$p"; for _ in $(seq 1 20); do kill -0 "$p" 2>/dev/null || return 0; sleep 0.25; done; }
lanping(){ ip netns exec S ping -c ${1:-3} -i 0.2 -W 1 -I 192.168.77.1 192.168.78.1 >/dev/null 2>&1 && echo ok || echo fail; }
oldr(){ ip -n $1 -4 route show proto babel | sort | tr '\n' ';'; }
dev_s(){ ip -n S -4 route get 192.168.78.1 from 192.168.77.1 2>&1 | grep -oE 'dev [a-z0-9_]+' | head -1; }
dev_t(){ ip -n T -4 route get 192.168.77.1 from 192.168.78.1 2>&1 | grep -oE 'dev [a-z0-9_]+' | head -1; }
waitdev(){ for _ in $(seq 1 240); do [ "$(dev_s)" = "dev $1" ] && [ "$(dev_t)" = "dev ${2:-$1}" ] && return 0; sleep 0.25; done; return 1; }
# loss window: ping every 0.1 s for N s, the action after 3 s; lost x 0.1 s
lossrun(){ ip netns exec S ping -n -c $1 -i 0.1 -W 1 -I 192.168.77.1 192.168.78.1 > /tmp/ping.out 2>&1 &
  pp=$!; sleep 3; eval "$2"; wait $pp; tx=$(grep -oE '[0-9]+ packets transmitted' /tmp/ping.out | cut -d' ' -f1)
  rx=$(grep -oE '[0-9]+ received' /tmp/ping.out | cut -d' ' -f1); echo "$tx $rx"; }

echo "STEP old"
start A olda; start S olds; start T oldt; sleep 8
echo "DEV_OLD=$(dev_s)"; echo "PING_OLD=$(lanping)"
ip -n S link set p2p down; ip -n T link set p2p down; waitdev wgo; sleep 2
echo "DEV_OLD_VIA_A=$(dev_s) $(dev_t)"; echo "PING_OLD_VIA_A=$(lanping)"
ip netns exec A nft -f /t/pol-prefix.nft; echo "PING_OLD_POLICY_PREFIX=$(lanping)"
ip netns exec A nft -f /t/pol-closed.nft; echo "PING_OLD_POLICY_FIXED=$(lanping)"
ip -n S link set p2p up; ip -n T link set p2p up; waitdev p2p; sleep 2
echo "DEV_OLD_BACK=$(dev_s) $(dev_t)"
for n in A S T; do echo "OLD1_$n=$(oldr $n)"; done

echo "STEP cluster"
for n in A S T; do sh /t/rules-$n.sh; done   # what the product's apply_table does on each (rendered offline)
ip netns exec A nft -f /t/pol-allow.nft
start A cla; start S cls; start T clt; sleep 10
for f in olda olds oldt cla cls clt; do p=$(cat /tmp/$f.pid 2>/dev/null); kill -0 "$p" 2>/dev/null && echo "ALIVE_$f=1" || { echo "ALIVE_$f=0"; tail -3 /tmp/$f.log; }; done
for n in A S T; do echo "OLD2_$n=$(oldr $n)"; echo "CL_$n=$(ip -n $n -4 route show table 110 proto babel | sort | tr '\n' ';')"; done
echo "DEV_CL=$(dev_s)"
c0=$(ip -n A -s -j link show am0l3 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["tx"]["packets"])')
echo "PING_CL=$(lanping 20)"
c1=$(ip -n A -s -j link show am0l3 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["tx"]["packets"])')
echo "AM0L3_TX=$((c1 - c0))"
echo "RULES_S=$(ip -n S rule show | grep -E 'lookup (110|main suppress)' | tr '\t\n' ' ;')"
echo "RULES_A=$(ip -n A rule show | grep 'lookup 110' | tr '\t\n' ' ;')"
echo "DEV_S_RANGE=$(ip -n S -4 route get 10.99.0.3 2>&1 | grep -oE 'dev [a-z0-9_]+' | head -1)"
# the anchor host itself (a vhost with proxy_bind of the old layer's address) to the LAN of T: the former path
hostping(){ ip netns exec A ping -c 3 -i 0.2 -W 1 -I 10.100.0.13 192.168.78.1 >/dev/null 2>&1 && echo ok || echo fail; }
echo "DEV_A_HOST=$(ip -n A -4 route get 192.168.78.1 from 10.100.0.13 2>&1 | grep -oE 'dev [a-z0-9_]+' | head -1)"
echo "PING_A_HOST=$(hostping)"
echo "ZONE_T=$(ip netns exec T nft list table inet zonet >/dev/null 2>&1 && echo 1 || echo 0)"
echo "DEV_A_TRANSIT=$(ip -n A -4 route get 192.168.78.1 from 192.168.77.1 iif am0l2 2>&1 | grep -oE 'dev [a-z0-9_]+' | head -1)"
# control: the 0.11.0 form (one rule without a selector) on A takes the host's traffic into the cluster, T drops it
sed 's/ rule add / rule del /' /t/rules-A.sh | grep ' rule del ' | sh; sh /t/rules-A-all.sh
echo "DEV_A_HOST_ALL=$(ip -n A -4 route get 192.168.78.1 from 10.100.0.13 2>&1 | grep -oE 'dev [a-z0-9_]+' | head -1)"
echo "PING_A_HOST_ALL=$(hostping)"
sed 's/ rule add / rule del /' /t/rules-A-all.sh | grep ' rule del ' | sh; sh /t/rules-A.sh
echo "PING_A_HOST_BACK=$(hostping)"; echo "PING_CL_AFTER_CONTROL=$(lanping)"
echo "POL_COUNT_ALLOW=$(ip netns exec A nft list table inet anchormesh_policy | grep -c 'site-s - site-t')"

echo "STEP closed"
ip netns exec A nft -f /t/pol-closed.nft; echo "PING_CL_CLOSED=$(lanping)"
ip netns exec A nft -f /t/pol-allow.nft; echo "PING_CL_REOPEN=$(lanping)"

echo "STEP failover"
echo "LOSS_CL_TO_P2P=$(lossrun 120 'ip -n S link set am0l1 down')"; echo "DEV_AFTER_CL_DOWN=$(dev_s)"
echo "LOSS_P2P_TO_CL=$(lossrun 120 'ip -n S link set am0l1 up; ip -n S route replace 10.99.0.1/32 dev am0l1')"
waitdev am0l1; echo "DEV_BACK_CL=$(dev_s)"
ip -n S link set p2p down; ip -n T link set p2p down; sleep 6
echo "LOSS_CL_TO_OLDA=$(lossrun 120 'ip -n S link set am0l1 down')"; echo "DEV_AFTER_CL_DOWN_NOP2P=$(dev_s)"
ip -n S link set am0l1 up; ip -n S route replace 10.99.0.1/32 dev am0l1; waitdev am0l1
ip -n S link set p2p up; ip -n T link set p2p up; sleep 6
echo "STEP anchor_dead"
ip -n A link set am0l2 down; ip -n A link set am0l3 down; ip -n A link set wgo_s down; ip -n A link set wgo_t down
waitdev p2p; echo "DEV_ANCHOR_DEAD=$(dev_s)"; echo "PING_ANCHOR_DEAD_P2P=$(lanping)"
ip -n S link set p2p down; ip -n T link set p2p down; sleep 8; echo "PING_ANCHOR_DEAD_NOP2P=$(lanping)"
ip -n S link set p2p up; ip -n T link set p2p up; waitdev p2p; sleep 2

echo "STEP unreachable"
echo "GET_RANGE=$(ip -n S -4 route get 10.99.0.9 2>&1 | head -1)"
echo "STEP leave"
sed 's/ rule add / rule del /' /t/rules-S.sh | grep ' rule del ' | sh; ip -n S route flush table 110 proto babel
ip -n S route del unreachable 10.99.0.0/24 metric 4278198272; stop cls
echo "OLD3_S=$(oldr S)"; echo "RULE_S=$(ip -n S rule show | grep -c 'lookup 110')"
echo "RULE_S_HOST=$(ip -n S rule show pref 29996 | wc -l)"
'''


def rules_sh(st, ns, routes=()):
    """The commands apply_table of the product runs on node st (no rules yet), for namespace ns of the stand."""
    cl, real = [], ar.run
    ar.run = lambda *x, **k: cl.append(list(x)) or subprocess.CompletedProcess(x, 0, "", "")
    try:
        ar.apply_table(st, routes)
    finally:
        ar.run = real
    return "".join(" ".join(["ip", "-n", ns] + c[1:]) + "\n" for c in cl if c[:2] == ["ip", "-4"] and c[2:4] != ["rule", "show"])


def renders():
    a_allow, a_closed = mk("anchor-a", [("site:site-s", "site:site-t")]), mk("anchor-a")
    s, t = mk("site-s"), mk("site-t")
    a_all = mk("anchor-a", [("site:site-s", "site:site-t"), ("site:site-s", "site:site-s")])
    a_all.cluster["anchor_rule"] = "all"
    closed = ap.nft_text(a_closed)
    prefix = "\n".join(x for x in closed.splitlines() if "not the cluster" not in x) + "\n"
    return {"olda.conf": ac.babeld_conf(OLD_ANCHOR),
            "olds.conf": old_site("192.168.77.0/24", "192.168.78.0/24"),
            "oldt.conf": old_site("192.168.78.0/24", "192.168.77.0/24"),
            "cla.conf": ar.anchor_babeld_conf(a_allow),
            "cls.conf": ar.site_babeld_conf(s, ["192.168.78.0/24"]),
            "clt.conf": ar.site_babeld_conf(t, ["192.168.77.0/24"]),
            "pol-allow.nft": ap.nft_text(a_allow), "pol-closed.nft": closed, "pol-prefix.nft": prefix,
            "run.sh": SCRIPT, "rules-A.sh": rules_sh(a_allow, "A"), "rules-S.sh": rules_sh(s, "S", ["192.168.78.0/24"]),
            "rules-T.sh": rules_sh(t, "T", ["192.168.77.0/24"]), "rules-A-all.sh": rules_sh(a_all, "A")}


def offline(f):
    check("offline: old anchor babeld (core standby) in main, kernel-priority 512, no export-table",
          "kernel-priority 512" in f["olda.conf"] and "export-table" not in f["olda.conf"], f["olda.conf"])
    check("offline: cluster babeld (anchor, sites) on 6697 with export-table 110",
          all("protocol-port 6697" in f[k] and "export-table 110" in f[k] for k in ("cla.conf", "cls.conf", "clt.conf")))
    check("offline: policy with the rule S <-> T opens both directions",
          f["pol-allow.nft"].count("site-s - site-t") == 1 and f["pol-allow.nft"].count("site-t - site-s") == 1)
    check("offline: anchor rules with a selector (to/from the range, iif am0, am0l2, am0l3), no catch-all rule",
          f["rules-A.sh"].count(" rule add ") == 5 and "iif am0l3 lookup 110" in f["rules-A.sh"]
          and "rule add pref 32700 lookup 110" not in f["rules-A.sh"], f["rules-A.sh"])
    check("offline: site rules: pref 28900 to the range and to the other LAN, then pref 32700",
          "rule add pref 28900 to 192.168.78.0/24 lookup 110" in f["rules-S.sh"]
          and "rule add pref 28900 to 10.99.0.0/24 lookup 110" in f["rules-S.sh"]
          and "rule add pref 32700 lookup 110" in f["rules-S.sh"], f["rules-S.sh"])
    check("offline: the control (form before this release) has no 'not the cluster' rule",
          "not the cluster" not in f["pol-prefix.nft"] and "not the cluster" in f["pol-closed.nft"])


def docker():
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if shutil.which(d[0]) and subprocess.run(d + ["image", "inspect", IMAGE], capture_output=True).returncode == 0:
            return d
    return None


def loss(v):
    try:
        tx, rx = (int(x) for x in v.split())
        return tx, rx, round((tx - rx) * 0.1, 1)
    except ValueError:
        return None


def stand(dk, files):
    d = tempfile.mkdtemp(prefix="am-oldlayer-c-")
    os.chmod(d, 0o755)
    for k, v in files.items():
        with open(os.path.join(d, k), "w") as fh:
            fh.write(v)
        os.chmod(os.path.join(d, k), 0o644)
    p = subprocess.run(dk + ["run", "--rm", "--privileged", "--cpuset-cpus", "0", "-v", f"{d}:/t:ro",
                             "--entrypoint", "sh", IMAGE, "/t/run.sh"], capture_output=True, text=True, timeout=600)
    out = p.stdout + p.stderr
    kv = {}
    for ln in out.splitlines():
        k, _, v = ln.partition("=")
        if _ and k.replace("_", "").isalnum() and k.upper() == k.upper() and " " not in k:
            kv[k] = v
    print("--- stand output\n" + out + "--- end", flush=True)
    g = kv.get
    check("1 old layer: LAN S -> LAN T over the direct p2p", g("DEV_OLD") == "dev p2p" and g("PING_OLD") == "ok",
          f"{g('DEV_OLD')} {g('PING_OLD')}")
    check("1 old layer: p2p down -> over the old anchor A", g("DEV_OLD_VIA_A") == "dev wgo dev wgo" and g("PING_OLD_VIA_A") == "ok")
    check("1 (a) control: the policy table before this release drops the old transit through A",
          g("PING_OLD_POLICY_PREFIX") == "fail", g("PING_OLD_POLICY_PREFIX"))
    check("1 (a) the policy table of this release lets the old transit through A (only the cluster's traffic judged)",
          g("PING_OLD_POLICY_FIXED") == "ok", g("PING_OLD_POLICY_FIXED"))
    for f in ("olda", "olds", "oldt", "cla", "cls", "clt"):
        check(f"2 babeld {f} alive", g(f"ALIVE_{f}") == "1")
    for n in "AST":
        check(f"2 (b) old routes in main on {n} byte for byte the same with the cluster up",
              g(f"OLD1_{n}") and g(f"OLD1_{n}") == g(f"OLD2_{n}"), f"{g(f'OLD1_{n}')}\n      {g(f'OLD2_{n}')}")
    check("2 (b) cluster routes in table 110: A both LANs via am0l2/am0l3",
          "192.168.77.0/24" in g("CL_A", "") and "dev am0l2" in g("CL_A", "") and "dev am0l3" in g("CL_A", ""), g("CL_A"))
    check("2 (b) cluster routes in table 110 on S and T: the other LAN and /32 via am0l1",
          "192.168.78.0/24" in g("CL_S", "") and "10.99.0.3" in g("CL_S", "") and "192.168.77.0/24" in g("CL_T", ""))
    check("2 LAN S -> LAN T through the cluster (route get dev am0l1, A's link to T carried the pings)",
          g("DEV_CL") == "dev am0l1" and g("PING_CL") == "ok" and int(g("AM0L3_TX", "0") or 0) >= 20,
          f"{g('DEV_CL')} {g('PING_CL')} tx={g('AM0L3_TX')}")
    check("2 (d) site S with `29996 lookup main suppress_prefixlength 1`: the cluster rules stand before it",
          "28900: from all to 192.168.78.0/24 lookup 110" in g("RULES_S", "") and "29996:" in g("RULES_S", "")
          and g("RULES_S", "").index("28900:") < g("RULES_S", "").index("29996:"), g("RULES_S"))
    check("2 (d) on S the other LAN and the cluster range come from the cluster table despite suppress_prefixlength",
          g("DEV_CL") == "dev am0l1" and g("DEV_S_RANGE") == "dev am0l1", f"{g('DEV_CL')} {g('DEV_S_RANGE')}")
    check("2 (e) anchor A: rules only with a selector", "iif am0l2" in g("RULES_A", "") and
          "from all lookup 110" not in g("RULES_A", ""), g("RULES_A"))
    check("2 (e) the anchor host to LAN T from its old-layer address: the former path (wgo_t), T answers",
          g("ZONE_T") == "1" and g("DEV_A_HOST") == "dev wgo_t" and g("PING_A_HOST") == "ok", f"{g('DEV_A_HOST')} {g('PING_A_HOST')}")
    check("2 (e) transit LAN S -> LAN T coming in on A's cluster link: through the cluster (am0l3)",
          g("DEV_A_TRANSIT") == "dev am0l3", g("DEV_A_TRANSIT"))
    check("2 (e) control: the 0.11.0 form (no selector) takes the host's traffic into the cluster, T's zone drops it",
          g("DEV_A_HOST_ALL") == "dev am0l3" and g("PING_A_HOST_ALL") == "fail",
          f"{g('DEV_A_HOST_ALL')} {g('PING_A_HOST_ALL')}")
    check("2 (e) selector back: host path and LAN through the cluster work again",
          g("PING_A_HOST_BACK") == "ok" and g("PING_CL_AFTER_CONTROL") == "ok")
    check("3 cluster policy closed: LAN through the cluster dropped; reopened: passes",
          g("PING_CL_CLOSED") == "fail" and g("PING_CL_REOPEN") == "ok")
    l1, l2, l3 = loss(g("LOSS_CL_TO_P2P", "")), loss(g("LOSS_P2P_TO_CL", "")), loss(g("LOSS_CL_TO_OLDA", ""))
    print(f"NUM cluster link down -> p2p: {l1}; back to the cluster: {l2}; cluster down, no p2p -> old anchor: {l3}"
          " (tx, rx, loss window s)", flush=True)
    check("4 cluster link down -> falls through to the old layer (p2p) by itself",
          l1 is not None and l1[1] > 0 and g("DEV_AFTER_CL_DOWN") == "dev p2p" and l1[2] <= 12, l1)
    check("4 the cluster link comes back -> traffic back on the cluster",
          l2 is not None and g("DEV_BACK_CL") == "dev am0l1" and l2[2] <= 12, (l2, g("DEV_BACK_CL")))
    check("4 without p2p: cluster link down -> old path through A",
          l3 is not None and g("DEV_AFTER_CL_DOWN_NOP2P") == "dev wgo" and l3[2] <= 12, (l3, g("DEV_AFTER_CL_DOWN_NOP2P")))
    check("4 the anchor dead (cluster and old): p2p alone carries the LANs",
          g("DEV_ANCHOR_DEAD") == "dev p2p" and g("PING_ANCHOR_DEAD_P2P") == "ok")
    check("4 the anchor dead and no p2p: no path (control)", g("PING_ANCHOR_DEAD_NOP2P") == "fail")
    check("5 (c) an unrouted address of the cluster range is refused locally (unreachable, no default leak)",
          "unreachable" in g("GET_RANGE", "").lower() or "no route" in g("GET_RANGE", "").lower(), g("GET_RANGE"))
    check("leave: rules of table 110 gone, the host rule 29996 and old routes of S intact",
          g("RULE_S") == "0" and g("RULE_S_HOST") == "1" and g("OLD3_S") and
          "192.168.78.0/24 via 10.100.0.5 dev p2p" in g("OLD3_S", ""), f"{g('RULE_S')} {g('OLD3_S')}")
    shutil.rmtree(d, ignore_errors=True)


def main():
    files = renders()
    offline(files)
    if os.environ.get("AGENT_DOCKER", "1") != "0":
        dk = docker()
        if dk is None:
            check(f"container stand: image {IMAGE}", False, "no docker or image (AGENT_DOCKER=0 for offline only)")
        else:
            stand(dk, files)
    shutil.rmtree(TMP, ignore_errors=True)
    print("OK: 0 failed" if not fails else f"FAILED: {len(fails)} failed", flush=True)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
