#!/usr/bin/env python3
"""Stand matrix (plan stage 5.1): the networks a foreign site really sits in, each reproduced in containers and
measured. Routing babel (the default of new clusters), policy between sites opened for the test ('*' -> '*').

    python3 tests/stand-matrix-test.py               # containers (docker or sudo -n docker)
    MATRIX_OUT=/tmp/matrix.json python3 ...          # also write the measurements as JSON
    KEEP=1 ...                                       # keep the containers
    AGENT_WSTUNNEL=/path/to/wstunnel                 # static wstunnel of the host architecture (default: the stand
                                                     # artifacts ~/.cache/anchor-core/{stand-artifacts-<arch>,artifacts})

Topology (all docker networks internal, nothing reaches the internet):
  wan 198.18.0.0/24   anchors a (endpoint by NAME anchor-a.matrix, resolved through /etc/hosts — the stand's DNS) and
                      b (endpoint by IP), a CGNAT box n1, sites s4 and s5 with public addresses
  cg 100.64.0.0/24    the carrier-grade NAT segment behind n1 (SNAT to one public address, random ports 20000-29999,
                      inbound new connections dropped): site s1, site s3, the home router n2
  home 192.168.50/24  behind n2 (masquerade, random ports): site s2 — two NATs in a row
  sites: s1 Debian (CGNAT), s2 Debian (double NAT), s3 Debian (CGNAT with UDP closed: only TCP leaves), s4 Debian (its
         clock skewed by libfaketime), s5 OpenWrt 25.12 (weak router: 0.1 CPU, 64 MB, agent interval 30 s); each site
         has its LAN on a dummy interface. Every node runs its service as the container command (boot script): a
         `docker restart` is a reboot — a new network namespace (interfaces, routes, babeld, wstunnel all gone), the
         state on disk kept, the service started again by "init".
Scenarios (each one a numbered step; measurements printed as MEASURE lines):
  1 CGNAT: s1 joins and its carrier comes up with no inbound path; an anchor reaches s1 only back through the NAT
    mapping; a NAT remap (conntrack flushed on n1: new random ports) — the outage anchor -> s1 measured
  2 double NAT: s2 behind n2 behind n1 joins, carrier to both anchors, LAN s1 <-> LAN s2 (both NATed, through the
    anchors); both NATs flushed — outage measured
  3 closed UDP: s3 joins (TCP), the UDP carrier never comes up and the agent says down (no handshake) — the anchors
    see it as not reached; `site --transport wss` brings it up inside WSS through the same NAT, LAN s3 <-> LAN s1
  4 clock skew: a join with the clock 10 min ahead refused with clock_skew (the token not spent), 10 min behind —
    clock_behind; 2 min ahead joins (inside ±300 s); the agent running 10 min behind keeps the carrier and LAN, the
    anchor logs and shows the skew of s4 and logs it agreeing again once the clock is right
  5 reboot: anchor a rebooted — LAN s1 <-> s2 keeps working over b (gap measured), a comes back with the same key and
    address from its state, every site reaches it again (time measured); site s1 (behind CGNAT) rebooted — back with
    its links and LAN (time measured)
  6 anchor address change: (a) b moves to a new IP and announces it (`member anchor-b --endpoint`, the WSS door too) —
    every site, NATed ones included, learns it by sync through a and reaches b again (time); (b) a, known by name,
    moves while b is cut off — only the name changes (the stand's DNS), every site reaches a again within an agent
    round, no announcement; (c) b, known by IP, moves while a is cut off: the sites can not learn it and stay without
    b (the degradation of an IP endpoint, measured); a back — the sites learn b through a (time)
  7 weak router: s5 (0.1 CPU, 64 MB) — join time, time to the carrier with both anchors, the agent's peak memory, the
    CPU of the agent and babeld over a minute, LAN s5 <-> LAN s1
Exit 0 — all PASS.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
fails = []
MEASURE = {}


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}", flush=True)
    if not ok:
        fails.append(name)
        if detail:
            print("     " + str(detail)[-1500:].replace("\n", "\n     "), flush=True)
    return ok


def measure(key, value, what):
    MEASURE[key] = value
    print(f"MEASURE {key} = {value}  ({what})", flush=True)


def git_state():
    return subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=all"],
                          capture_output=True, text=True).stdout


GIT_BEFORE = git_state()


def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


def wstunnel_bin():
    arch = {"aarch64": "arm64", "x86_64": "amd64"}.get(os.uname().machine, os.uname().machine)
    cands = [os.environ.get("AGENT_WSTUNNEL", "")] + sorted(
        glob.glob(os.path.expanduser(f"~/.cache/anchor-core/stand-artifacts-{arch}/wstunnel-*-{arch}"))
        + glob.glob(os.path.expanduser(f"~/.cache/anchor-core/artifacts/wstunnel-*-{arch}")))
    return next((c for c in cands if c and os.path.isfile(c)), None)


D = docker_cmd()
WST = wstunnel_bin()
IMG_L = "anchormesh-matrix:trixie"
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld conntrack faketime "
        "&& rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-babel:openwrt-25.12"   # the same image as site-routing-test and the demo
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full babeld\n")
TAG = f"ammx{os.getpid()}"
AM = "anchormesh"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NAME_A = "anchor-a.matrix"
WAN = "198.18.0"
CG = "100.64.0"
HOME = "192.168.50"
IP = {"a": f"{WAN}.10", "b": f"{WAN}.11", "n1": f"{WAN}.200", "s4": f"{WAN}.40", "s5": f"{WAN}.50",
      "n1cg": f"{CG}.254", "n2cg": f"{CG}.253", "s1": f"{CG}.10", "s3": f"{CG}.30", "n2home": f"{HOME}.254",
      "s2": f"{HOME}.20"}
LAN = {"s1": "192.168.181.1", "s2": "192.168.182.1", "s3": "192.168.183.1", "s4": "192.168.184.1",
       "s5": "192.168.185.1"}
CARRIER = {"a": "10.99.0.1", "b": "10.99.0.2"}
A_IP = [IP["a"]]   # where the stand's DNS points anchor-a.matrix now
PATHS = {"a": "0a1b2c3d4e5f6071", "b": "8192a3b4c5d6e7f8"}
FAKE = "FAKETIME_DONT_FAKE_MONOTONIC=1 faketime -f"

# the boot script of every node: what the init system and the OS network config do at a boot, then the service
BOOT = r"""#!/bin/sh
# matrix stand boot (container command): OS network config, then the service of the node (anchor: serve [+ the WSS
# door's wstunnel server]; site: the agent once installed and joined). A docker restart runs it again: a reboot.
[ -n "$GW" ] && ip route replace default via "$GW"
if [ -n "$LANIP" ]; then ip link add lan0 type dummy 2>/dev/null; ip address replace "$LANIP/24" dev lan0; ip link set lan0 up; fi
if [ "$ROLE" = anchor ]; then
  while [ ! -s /etc/anchormesh/cluster.json ]; do sleep 1; done; sleep 3   # init/join finish writing the state
  [ -s /etc/matrix-wss ] && { wstunnel server wss://0.0.0.0:8443 -r "$(cat /etc/matrix-wss)" >>/var/log/wstunnel.log 2>&1 & }
  exec python3 /opt/anchormesh/bin/anchormesh serve --sync-s 3 >>/var/log/anchormesh.log 2>&1
fi
if [ "$ROLE" = site ]; then
  while [ ! -s /etc/anchormesh/cluster.json ] || [ ! -x /usr/bin/anchormesh ] || [ -e /etc/matrix-noagent ]; do sleep 1; done; sleep 2
  exec anchormesh agent --interval "${INTERVAL:-3}" >>/var/log/anchormesh-agent.log 2>&1
fi
exec sleep 1000000
"""

NAT_CG = f"""
table ip matrix_nat {{
  chain post {{ type nat hook postrouting priority 100; policy accept;
    ip saddr {CG}.0/24 ip daddr != {CG}.0/24 meta l4proto {{ tcp, udp }} snat to {IP['n1']}:20000-29999 random
    ip saddr {CG}.0/24 ip daddr != {CG}.0/24 snat to {IP['n1']}
  }}
}}
table inet matrix_fw {{
  set udp_closed {{ type ipv4_addr; }}
  chain forward_m {{ type filter hook forward priority 0; policy accept;
    ip saddr @udp_closed meta l4proto udp counter drop
    ct state established,related accept
    ip daddr {CG}.0/24 counter drop
  }}
}}
"""
NAT_HOME = f"""
table ip matrix_nat {{
  chain post {{ type nat hook postrouting priority 100; policy accept;
    ip saddr {HOME}.0/24 ip daddr != {HOME}.0/24 masquerade random
  }}
}}
table inet matrix_fw {{
  chain forward_m {{ type filter hook forward priority 0; policy accept;
    ct state established,related accept
    ip daddr {HOME}.0/24 counter drop
  }}
}}
"""


def dk(*a, inp=None, timeout=180):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=120):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


def until(fn, s=60, step=0.5):
    end = time.time() + s
    while time.time() < end:
        if fn():
            return True
        time.sleep(step)
    return False


def timed(fn, s=120, step=0.5):
    """Seconds until fn() holds (None: not within s)."""
    t0 = time.time()
    return round(time.time() - t0, 1) if until(fn, s, step) else None


def ping(c, dst, src=None, w=1):
    return ex(c, f"ping -c 1 -W {w} {'-I ' + src if src else ''} {dst} >/dev/null 2>&1").returncode == 0


def cl(c):
    try:
        return json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout)
    except ValueError:
        return {}


def health(c):
    try:
        return json.loads(ex(c, "cat /etc/anchormesh/health.json").stdout)
    except ValueError:
        return {}


def carrier_of(site):
    me = cl(site).get("self")
    return next((m["address"].split("/")[0] for m in cl(site).get("members", []) if m["name"] == me), None)


def member(c, name):
    return next((m for m in cl(c).get("members", []) if m["name"] == name), {})


def lossy_start(c, dst, src, total):
    """Ping dst from container c every 0.1 s for total s in the background (lossy_collect reads the result)."""
    ex(c, "rm -f /tmp/lossy.out")
    dk("exec", "-d", f"{TAG}-{c}", "sh", "-c",
       f"ping -D -i 0.1 -W 1 -c {int(total / 0.1)} {'-I ' + src if src else ''} {dst} > /tmp/lossy.out 2>&1")
    time.sleep(2)


def lossy(c, dst, src, action, total):
    """Ping dst from container c every 0.1 s while action() runs; (sent, lost, longest gap s, action result)."""
    lossy_start(c, dst, src, total)
    res = action()
    return lossy_collect(c, total) + (res,)


def lossy_collect(c, total):
    until(lambda: "packets transmitted" in ex(c, "cat /tmp/lossy.out").stdout, total + 30, 1)
    out = ex(c, "cat /tmp/lossy.out").stdout
    m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    seqs = sorted({int(x.split("icmp_seq=")[1].split()[0]) for x in out.splitlines()
                   if "icmp_seq=" in x and "time=" in x})
    gaps = [b - a - 1 for a, b in zip(seqs, seqs[1:])] + [0]
    sent, got = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    return sent, sent - got, round(max(gaps) * 0.1, 1)


def write_hosts(c, ip_a):
    """The stand's DNS: anchor-a.matrix in /etc/hosts (overwritten in place: docker bind-mounts the file)."""
    cur = [x for x in ex(c, "cat /etc/hosts").stdout.splitlines() if NAME_A not in x]
    dk("exec", "-i", f"{TAG}-{c}", "sh", "-c", "cat > /etc/hosts", inp="\n".join(cur + [f"{ip_a} {NAME_A}"]) + "\n")


def move(c, new_ip):
    """The public address of c changes (the provider moves it): off the wan network, back with a new address."""
    dk("network", "disconnect", "-f", f"{TAG}-wan", f"{TAG}-{c}")
    r = dk("network", "connect", "--ip", new_ip, f"{TAG}-wan", f"{TAG}-{c}")
    if c == "a":
        A_IP[0] = new_ip
    write_hosts(c, A_IP[0])   # docker rewrites /etc/hosts of a container it connects
    return r.returncode == 0


def cut(c, on=True, ip=None):
    """c unreachable (its wan link gone) / back with the address ip."""
    if on:
        return dk("network", "disconnect", "-f", f"{TAG}-wan", f"{TAG}-{c}").returncode == 0
    r = dk("network", "connect", "--ip", ip, f"{TAG}-wan", f"{TAG}-{c}")
    write_hosts(c, A_IP[0])
    return r.returncode == 0


def pids(c, pat):
    """Pids whose command line holds pat (no procps in the images)."""
    code = ("import os\nfor d in os.listdir('/proc'):\n    if d.isdigit() and int(d) != os.getpid():\n        try:\n"
            "            cl = open('/proc/' + d + '/cmdline', 'rb').read().replace(b'\\0', b' ')\n"
            "        except OSError:\n            continue\n"
            f"        if {pat.encode()!r} in cl and b'import os' not in cl:\n            print(d)\n")
    return [int(x) for x in dk("exec", "-i", f"{TAG}-{c}", "python3", "-", inp=code).stdout.split()]


def kill(c, pat):
    for p in pids(c, pat):
        ex(c, f"kill {p}")


def reach_all(sites, anchor, s=120):
    """{site: seconds until it pings the anchor's carrier address} for every site (None: never within s)."""
    t0, out = time.time(), {}
    while time.time() - t0 < s and len(out) < len(sites):
        for x in sites:
            if x not in out and ping(x, CARRIER[anchor]):
                out[x] = round(time.time() - t0, 1)
        time.sleep(0.5)
    return {x: out.get(x) for x in sites}


SITES = ["s1", "s2", "s3", "s4", "s5"]
if D is None or WST is None:
    print(f"SKIP containers: {'no docker (or AGENT_DOCKER=0)' if D is None else 'no wstunnel binary (AGENT_WSTUNNEL)'}")
else:
    WD = tempfile.mkdtemp(prefix="am-matrix-")
    shutil.copy(WST, os.path.join(WD, "wstunnel"))
    os.chmod(os.path.join(WD, "wstunnel"), 0o755)
    open(os.path.join(WD, "boot"), "w").write(BOOT)
    os.chmod(os.path.join(WD, "boot"), 0o755)
    nodes = ["a", "b", "n1", "n2"] + SITES
    try:
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True,
                               timeout=900)
            check(f"0 image {img}", b.returncode == 0, b.stderr[-400:])
        for n, sub in (("wan", WAN), ("cg", CG), ("home", HOME)):
            r = dk("network", "create", "--internal", "--subnet", f"{sub}.0/24", f"{TAG}-{n}")
            check(f"0 network {n} {sub}.0/24", r.returncode == 0, r.stderr)
        common = ["--init", "--cap-add", "NET_ADMIN", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                  "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "--add-host", f"{NAME_A}:{IP['a']}",
                  "-v", f"{ROOT}:/opt/anchormesh:ro", "-v", f"{WD}/wstunnel:/usr/bin/wstunnel:ro",
                  "-v", f"{WD}/boot:/matrix-boot:ro"]
        fwd = ["--sysctl", "net.ipv4.ip_forward=1"]
        spec = {"a": (IMG_L, "wan", IP["a"], fwd + ["-e", "ROLE=anchor"]),
                "b": (IMG_L, "wan", IP["b"], fwd + ["-e", "ROLE=anchor"]),
                "n1": (IMG_L, "wan", IP["n1"], fwd),
                "n2": (IMG_L, "cg", IP["n2cg"], fwd + ["-e", f"GW={IP['n1cg']}"]),
                "s1": (IMG_L, "cg", IP["s1"], fwd + ["-e", "ROLE=site", "-e", f"GW={IP['n1cg']}",
                                                     "-e", f"LANIP={LAN['s1']}"]),
                "s2": (IMG_L, "home", IP["s2"], fwd + ["-e", "ROLE=site", "-e", f"GW={IP['n2home']}",
                                                       "-e", f"LANIP={LAN['s2']}"]),
                "s3": (IMG_L, "cg", IP["s3"], fwd + ["-e", "ROLE=site", "-e", f"GW={IP['n1cg']}",
                                                     "-e", f"LANIP={LAN['s3']}"]),
                "s4": (IMG_L, "wan", IP["s4"], fwd + ["-e", "ROLE=site", "-e", f"LANIP={LAN['s4']}"]),
                "s5": (IMG_W, "wan", IP["s5"], fwd + ["-e", "ROLE=site", "-e", f"LANIP={LAN['s5']}",
                                                      "-e", "INTERVAL=30", "--cpus", "0.1", "--memory", "64m",
                                                      "--memory-swap", "64m"])}
        for c, (img, net, ip, extra) in spec.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", f"{TAG}-{net}",
                   "--ip", ip, *common, *extra, img, "/matrix-boot")
            check(f"0 container {c} ({net} {ip})", r.returncode == 0, r.stderr)
        for c, net, ip in (("n1", "cg", IP["n1cg"]), ("n2", "home", IP["n2home"])):
            r = dk("network", "connect", "--ip", ip, f"{TAG}-{net}", f"{TAG}-{c}")
            check(f"0 {c} second leg {net} {ip}", r.returncode == 0, r.stderr)
        for c, rules in (("n1", NAT_CG), ("n2", NAT_HOME)):
            r = dk("exec", "-i", f"{TAG}-{c}", "nft", "-f", "-", inp=rules)
            check(f"0 {c}: NAT and the inbound drop", r.returncode == 0, r.stderr)
        ex("n1", f"nft add element inet matrix_fw udp_closed {{ {IP['s3']} }}")
        check("0 s1 behind CGNAT reaches the anchors' wan (ICMP through n1)", until(lambda: ping("s1", IP["a"]), 20))
        check("0 s2 behind two NATs reaches the anchors' wan", until(lambda: ping("s2", IP["a"]), 20))
        check("0 no inbound path: an anchor can not reach s1 or s2 behind the NATs",
              not ping("a", IP["s1"]) and not ping("n1", IP["s2"]))
        if fails:
            raise SystemExit("the stand is not up: the scenarios are not run")

        # anchors
        for c in ("a", "b"):
            ex(c, f"echo {PATHS[c]} > /etc/matrix-wss")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {NAME_A}:51820 --cidr 10.99.0.0/24")
        check("0 init anchor-a (endpoint by name)", r.returncode == 0, r.stdout + r.stderr)
        r = ex("a", f"{AMRO} policy allow '*' '*'")
        check("0 policy between sites opened for the test", r.returncode == 0, r.stdout + r.stderr)
        check("0 serve of anchor-a up (boot script)", until(lambda: ex("a", "cat /var/log/anchormesh.log").stdout != "", 20))
        time.sleep(2)
        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 30m").stdout.strip()
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {IP['b']}:51820 --cost 64", timeout=90)
        check("0 anchor-b joins (endpoint by IP, cost 64)", r.returncode == 0, r.stdout + r.stderr)
        time.sleep(3)
        for c, url in (("a", f"wss://{NAME_A}:8443/{PATHS['a']}"), ("b", f"wss://{IP['b']}:8443/{PATHS['b']}")):
            r = ex(c, f"{AMRO} wss {url}")
            check(f"0 anchor-{c} publishes its WSS door", r.returncode == 0, r.stdout + r.stderr)

        def join_site(c, pre, fake=None, ttl="30m"):
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl {ttl} --prefix {pre}").stdout.strip()
            t0 = time.time()
            r = ex(c, f"{(FAKE + ' ' + repr(fake) + ' ') if fake else ''}{AM} join '{tok}' --name site-{c} "
                      f"--prefix {pre}", timeout=300)
            return r, round(time.time() - t0, 1), tok

        for c in SITES:
            if c == "s4":
                ex(c, "touch /etc/matrix-noagent")
            t0 = time.time()
            r = ex(c, "sh /opt/anchormesh/agent/install.sh", timeout=300)
            check(f"0 install.sh on {c}", r.returncode == 0, r.stdout[-500:] + r.stderr[-500:])
            if c == "s5":
                measure("weak_install_s", round(time.time() - t0, 1), "install.sh on the weak router")

        # 1 CGNAT
        r, took, _ = join_site("s1", f"{LAN['s1'].rsplit('.', 1)[0]}.0/24")
        check("1 s1 (CGNAT) joins", r.returncode == 0, r.stdout + r.stderr)
        measure("cgnat_join_s", took, "join of s1 behind CGNAT")
        tt = timed(lambda: ping("s1", CARRIER["a"]) and ping("s1", CARRIER["b"]), 90)
        check("1 s1: carrier to both anchors through the NAT", tt is not None, health("s1"))
        measure("cgnat_carrier_s", tt, "join done -> s1 pings both anchors' carrier addresses")
        ca1 = carrier_of("s1")
        check("1 anchor-a reaches s1 only back through the NAT mapping (carrier ping)", ping("a", ca1, w=2))
        r = ex("n1", f"conntrack -L -p udp 2>/dev/null | grep -c 'src={IP['s1']}'")
        check("1 n1 holds UDP mappings of s1's links", r.stdout.strip().isdigit() and int(r.stdout.strip()) >= 2, r.stdout)
        sent, lost, gap, _ = lossy("a", ca1, None, lambda: ex("n1", "conntrack -F >/dev/null 2>&1"), 30)
        check("1 NAT remap (conntrack flushed on n1): anchor-a reaches s1 again by itself", lost < sent and
              until(lambda: ping("a", ca1), 30), f"sent {sent} lost {lost}")
        measure("cgnat_remap_gap_s", gap, f"longest gap anchor-a -> s1 after a NAT remap ({sent} sent / {lost} lost)")

        # 2 double NAT
        r, took, _ = join_site("s2", f"{LAN['s2'].rsplit('.', 1)[0]}.0/24")
        check("2 s2 (double NAT) joins", r.returncode == 0, r.stdout + r.stderr)
        measure("dnat_join_s", took, "join of s2 behind two NATs")
        tt = timed(lambda: ping("s2", CARRIER["a"]) and ping("s2", CARRIER["b"]), 90)
        check("2 s2: carrier to both anchors through two NATs", tt is not None, health("s2"))
        measure("dnat_carrier_s", tt, "join done -> s2 pings both anchors")
        tt = timed(lambda: ping("s1", LAN["s2"], LAN["s1"]) and ping("s2", LAN["s1"], LAN["s2"]), 90)
        check("2 LAN s1 <-> LAN s2 (both NATed, through the anchors)", tt is not None,
              ex("s1", "ip -4 route show proto babel").stdout)
        measure("dnat_lan_s", tt, "until LAN s1 <-> LAN s2 both ways")
        sent, lost, gap, _ = lossy("s1", LAN["s2"], LAN["s1"],
                                   lambda: (ex("n2", "conntrack -F >/dev/null 2>&1"), ex("n1", "conntrack -F >/dev/null 2>&1")), 30)
        check("2 both NATs flushed: LAN s1 -> LAN s2 back by itself", until(lambda: ping("s1", LAN["s2"], LAN["s1"]), 30),
              f"sent {sent} lost {lost}")
        measure("dnat_remap_gap_s", gap, f"longest gap LAN s1 -> s2 after both NATs remap ({sent} sent / {lost} lost)")

        # 3 closed UDP
        r, took, _ = join_site("s3", f"{LAN['s3'].rsplit('.', 1)[0]}.0/24")
        check("3 s3 (UDP closed) joins over TCP", r.returncode == 0, r.stdout + r.stderr)
        check("3 s3 on UDP: no carrier, the agent says down (no handshake with any anchor)",
              until(lambda: health("s3").get("state") == "down", 60) and not ping("s3", CARRIER["a"]),
              json.dumps(health("s3")))
        tt = timed(lambda: "UDP may be closed" in ex("s3", "cat /var/log/anchormesh-agent.log").stdout, 90)
        check("3 s3: the agent names the way out (UDP may be closed, --transport wss) after a few silent rounds",
              tt is not None, ex("s3", "tail -5 /var/log/anchormesh-agent.log").stdout)
        measure("udpclosed_hint_s", tt, "agent up -> it says UDP may be closed (interval 3 s, after 5 rounds)")
        check("3 s3: the agent's own first apply still waits for an anchor (armed, auto)",
              '"auto": true' in ex("s3", f"{AM} site show").stdout, ex("s3", f"{AM} site show").stdout)
        try:
            rows = {r["name"]: r for r in json.loads(ex("a", f"{AMRO} status --json").stdout)["members"]}
        except (ValueError, KeyError):
            rows = {}
        check("3 anchor-a shows site-s3 with no handshake", "site-s3" in rows and rows["site-s3"]["handshake_s"] is None,
              str(rows.get("site-s3")))
        cnt = ex("n1", "nft list set inet matrix_fw udp_closed; nft list chain inet matrix_fw forward_m | grep 'udp counter'").stdout
        print("     n1: " + " ".join(cnt.split())[-160:], flush=True)
        t0 = time.time()
        r = ex("s3", f"{AM} site --transport wss --auto-confirm", timeout=180)
        check("3 s3: `site --transport wss` supersedes the agent's waiting apply and is confirmed inside WSS",
              r.returncode == 0 and "superseded" in r.stdout + r.stderr, r.stdout + r.stderr)
        tt = timed(lambda: ping("s3", CARRIER["a"]) and ping("s3", CARRIER["b"]), 90)
        check("3 s3: carrier to both anchors inside WSS, UDP still closed", tt is not None, json.dumps(health("s3")))
        measure("udpclosed_wss_s", round(time.time() - t0, 1), "`site --transport wss` -> carrier to both anchors")
        check("3 s3: endpoints on loopback (wstunnel clients)",
              ex("s3", "wg show all endpoints").stdout.count("127.0.0.1:") == 2, ex("s3", "wg show all endpoints").stdout)
        tt = timed(lambda: ping("s3", LAN["s1"], LAN["s3"]) and ping("s1", LAN["s3"], LAN["s1"]), 90)
        check("3 LAN s3 <-> LAN s1 (WSS site and UDP site)", tt is not None)
        measure("udpclosed_lan_s", tt, "until LAN s3 <-> LAN s1")

        # 4 clock skew
        pre4 = f"{LAN['s4'].rsplit('.', 1)[0]}.0/24"
        tok = ex("a", f"{AMRO} token site --name site-s4 --ttl 30m --prefix {pre4}").stdout.strip()
        r = ex("s4", f"{FAKE} +10m {AM} join '{tok}' --name site-s4 --prefix {pre4}", timeout=120)
        check("4 join 10 min ahead refused: clock_skew, says set the clock and the token is not spent",
              r.returncode == 1 and "clocks differ" in r.stderr and "not spent" in r.stderr, r.stdout + r.stderr)
        r = ex("s4", f"{FAKE} -10m {AM} join '{tok}' --name site-s4 --prefix {pre4}", timeout=120)
        check("4 join 10 min behind refused: clock_behind (the token 'issued in the future')",
              r.returncode == 1 and "is behind" in r.stderr, r.stdout + r.stderr)
        r = ex("s4", f"{FAKE} +2m {AM} join '{tok}' --name site-s4 --prefix {pre4}", timeout=120)
        check("4 join 2 min ahead (inside ±300 s) with the same token: admitted", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-s4", "sh", "-c",
           f"{FAKE} -10m {AM} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")
        tt = timed(lambda: ping("s4", LAN["s1"], LAN["s4"]) and ping("s1", LAN["s4"], LAN["s1"]), 90)
        check("4 agent 10 min behind: carrier and LAN s4 <-> s1 work (WireGuard and Babel do not use the wall clock)",
              tt is not None, ex("s4", "tail -5 /var/log/anchormesh-agent.log").stdout)
        tt = timed(lambda: "clock of site-s4 differs" in ex("a", "cat /var/log/anchormesh.log").stdout, 60)
        check("4 anchor-a logs the skew of site-s4 (from its report)", tt is not None,
              ex("a", "tail -5 /var/log/anchormesh.log").stdout)
        measure("clock_skew_seen_s", tt, "skewed agent started -> the anchor logs the skew")
        st_a = ex("a", f"{AMRO} status 2>&1").stdout
        check("4 `anchormesh status` on anchor-a names the skew of site-s4 (about -600 s)",
              re.search(r"clock of site-s4 differs from this anchor by -(59\d|60\d) s", st_a) is not None, st_a)
        kill("s4", "anchormesh agent")
        dk("exec", "-d", f"{TAG}-s4", "sh", "-c", f"{AM} agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")
        check("4 the clock right again: anchor-a logs it agreeing",
              until(lambda: "clock of site-s4 agrees" in ex("a", "cat /var/log/anchormesh.log").stdout, 60))

        # 7 weak router (joined before 5 and 6: they measure it too)
        r, took, _ = join_site("s5", f"{LAN['s5'].rsplit('.', 1)[0]}.0/24")
        check("7 s5 (weak router: 0.1 CPU, 64 MB) joins", r.returncode == 0, r.stdout + r.stderr)
        measure("weak_join_s", took, "join on the weak router")
        tt = timed(lambda: ping("s5", CARRIER["a"]) and ping("s5", CARRIER["b"]), 180, 1)
        check("7 s5: carrier to both anchors", tt is not None, ex("s5", "tail -5 /var/log/anchormesh-agent.log").stdout)
        measure("weak_carrier_s", tt, "join done -> s5 pings both anchors (agent interval 30 s)")
        tt = timed(lambda: ping("s5", LAN["s1"], LAN["s5"]) and ping("s1", LAN["s5"], LAN["s1"]), 120, 1)
        check("7 LAN s5 <-> LAN s1", tt is not None)
        ag = pids("s5", "anchormesh agent")
        bb = pids("s5", "babeld")

        def cpu(c, ps):
            tot = 0
            for p in ps:
                f = ex(c, f"cat /proc/{p}/stat").stdout.rsplit(")", 1)[-1].split()
                tot += int(f[11]) + int(f[12]) if len(f) > 12 else 0
            return tot
        c0, t0 = cpu("s5", ag + bb), time.time()
        time.sleep(60)
        c1, dt = cpu("s5", ag + bb), time.time() - t0
        hwm = ex("s5", f"grep VmHWM /proc/{ag[0]}/status" if ag else "true").stdout.split()
        rss_b = ex("s5", f"grep VmRSS /proc/{bb[0]}/status" if bb else "true").stdout.split()
        mem = ex("s5", "cat /sys/fs/cgroup/memory.peak 2>/dev/null || cat /sys/fs/cgroup/memory.max_usage_in_bytes").stdout.strip()
        check("7 s5: agent and babeld alive after a minute", bool(ag and bb) and pids("s5", "anchormesh agent") == ag)
        measure("weak_cpu_pct", round((c1 - c0) / 100 / dt * 100, 2), "agent + babeld CPU over 60 s, % of one core")
        measure("weak_agent_hwm_kb", int(hwm[1]) if len(hwm) > 1 else None, "agent peak RSS (VmHWM)")
        measure("weak_babeld_rss_kb", int(rss_b[1]) if len(rss_b) > 1 else None, "babeld RSS")
        measure("weak_cgroup_peak_mb", round(int(mem) / 2 ** 20, 1) if mem.isdigit() else None,
                "peak memory of the whole weak router (limit 64 MB)")
        t0 = time.time()
        r = ex("s5", f"{AM} agent --once", timeout=300)
        measure("weak_round_s", round(time.time() - t0, 1), f"one agent round on the weak router (exit {r.returncode})")
        check("7 s5: one round exits 0 (every anchor reached)", r.returncode == 0, r.stdout + r.stderr)

        # 5 reboot
        for c in SITES:
            check(f"5 before: {c} reaches both anchors", until(lambda: ping(c, CARRIER["a"]) and ping(c, CARRIER["b"]), 60))
        key_a = member("a", "anchor-a").get("public_key")

        lossy_start("s1", LAN["s2"], LAN["s1"], 60)
        t0 = time.time()
        dk("restart", "-t", "2", f"{TAG}-a")
        measure("reboot_anchor_restart_s", round(time.time() - t0, 1), "docker restart of anchor-a (stop + start)")
        back = reach_all(SITES, "a", 180)
        sent, lost, gap = lossy_collect("s1", 60)
        check("5 anchor-a rebooted: LAN s1 -> s2 keeps working over anchor-b (some loss, then back)",
              lost < sent and ping("s1", LAN["s2"], LAN["s1"]), f"sent {sent} lost {lost}")
        measure("reboot_anchor_lan_gap_s", gap, f"longest gap LAN s1 -> s2 while anchor-a reboots ({sent} sent / {lost} lost)")
        check("5 anchor-a back: the same key from its state, every site reaches it again",
              member("a", "anchor-a").get("public_key") == key_a and all(v is not None for v in back.values()), back)
        measure("reboot_anchor_back_s", back, "anchor-a started again -> each site pings its carrier address")
        t0 = time.time()
        dk("restart", "-t", "2", f"{TAG}-s1")
        tt = timed(lambda: ping("s1", LAN["s2"], LAN["s1"]) and ping("s2", LAN["s1"], LAN["s2"]), 120)
        check("5 site s1 (behind CGNAT) rebooted: links and LAN back by itself", tt is not None,
              ex("s1", "tail -5 /var/log/anchormesh-agent.log").stdout)
        measure("reboot_site_back_s", round(time.time() - t0, 1), "restart of s1 -> LAN s1 <-> s2 both ways")

        # 6 anchor address change
        # (a) b moves to a new IP and announces it
        nb = f"{WAN}.21"
        t0 = time.time()
        check("6a anchor-b moved to a new address", move("b", nb))
        r = ex("b", f"{AMRO} member anchor-b --endpoint {nb}:51820 && {AMRO} wss wss://{nb}:8443/{PATHS['b']}")
        check("6a anchor-b announces its new endpoint and WSS door", r.returncode == 0, r.stdout + r.stderr)
        back = reach_all(SITES, "b", 120)
        check("6a every site (NATed, WSS, weak) reaches anchor-b again (learned by sync through anchor-a)",
              all(v is not None for v in back.values()), back)
        measure("move_announced_s", back, "anchor-b moved and announced -> each site pings it")
        eps = {c: member(c, "anchor-b").get("endpoint") for c in SITES}
        check("6a the sites' records of anchor-b carry the new endpoint", set(eps.values()) == {f"{nb}:51820"}, eps)
        # (b) a, known by name, moves while b is cut off
        na = f"{WAN}.20"
        check("6b anchor-b cut off", cut("b"))
        time.sleep(3)
        A_IP[0] = na
        for c in nodes:
            write_hosts(c, na)
        t0 = time.time()
        check("6b anchor-a moved to a new address (only its name changed in the stand's DNS)", move("a", na))
        back = reach_all(SITES, "a", 120)
        check("6b every site reaches anchor-a again with no announcement (the name re-resolved each agent round)",
              all(v is not None for v in back.values()), back)
        measure("move_by_name_s", back, "anchor-a (name) moved, b cut off -> each site pings it")
        check("6b anchor-b back", cut("b", False, nb))
        back = reach_all(SITES, "b", 120)
        check("6b every site reaches anchor-b again", all(v is not None for v in back.values()), back)
        # (c) b, known by IP, moves while a is cut off
        nb2 = f"{WAN}.31"
        check("6c anchor-a cut off", cut("a"))
        time.sleep(3)
        check("6c anchor-b moved to a new address and announces it",
              move("b", nb2) and ex("b", f"{AMRO} member anchor-b --endpoint {nb2}:51820 && "
                                         f"{AMRO} wss wss://{nb2}:8443/{PATHS['b']}").returncode == 0)
        stuck = reach_all(SITES, "b", 45)
        natd = [x for x in ("s1", "s2", "s3") if stuck[x] is None]
        print(f"     with anchor-a off: {stuck}", flush=True)
        measure("move_by_ip_alone_s", stuck, "anchor-b (IP) moved while anchor-a off -> each site within 45 s "
                                             "(None: did not)")
        check("6c the NATed sites can not learn the new IP with the other anchor off (degradation of an IP endpoint)",
              natd == ["s1", "s2", "s3"], stuck)
        t0 = time.time()
        check("6c anchor-a back", cut("a", False, na))
        back = reach_all(SITES, "b", 120)
        check("6c anchor-a back: every site learns the new IP of anchor-b through it and reaches anchor-b",
              all(v is not None for v in back.values()), back)
        measure("move_by_ip_recovered_s", back, "anchor-a back -> each site pings anchor-b at its new IP")
        tt = timed(lambda: all(ping(x, LAN["s1"], LAN[x]) for x in ("s2", "s3", "s4", "s5")), 90)
        check("6 after all moves: LAN of every site -> LAN s1", tt is not None)
    finally:
        if os.environ.get("KEEP") != "1":
            for c in ["a", "b", "n1", "n2"] + SITES:
                dk("rm", "-f", f"{TAG}-{c}")
            for n in ("wan", "cg", "home"):
                dk("network", "rm", f"{TAG}-{n}")
            shutil.rmtree(WD, ignore_errors=True)
    if os.environ.get("MATRIX_OUT"):
        with open(os.environ["MATRIX_OUT"], "w") as fh:
            json.dump(MEASURE, fh, indent=1)

check("9 repository working tree unchanged by the test", git_state() in (GIT_BEFORE,))
print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)
