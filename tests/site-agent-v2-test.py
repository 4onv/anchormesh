#!/usr/bin/env python3
"""Site agent v2 (CONTRACT §7.7, "Site agent v2"): transport UDP or WSS, MTU/MSS, filter zone closed between sites by
default, forwarding, the rollback timer. Linux (nft) and OpenWrt 25.12 (fw4).

    python3 tests/site-agent-v2-test.py              # offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/site-agent-v2-test.py   # offline part only
    AGENT_WSTUNNEL=/path/to/wstunnel                  # static wstunnel of the host architecture (default: the stand
                                                      # artifacts ~/.cache/anchor-core/{stand-artifacts-<arch>,artifacts})

Offline: settings validation, nft table and fw4 zone of closed/open, fingerprint, WSS door check, the WSS endpoint of a
site, an anchor is the only source of its own door in sync, forwarding switch.
Containers: anchors a, b (debian:trixie, `serve`, a wstunnel server each, `anchormesh wss`); site-l (Debian, nft,
forwarding off at start), site-w (OpenWrt 25.12, fw4, the LAN device in zone lan); a PC in each site LAN.
  1 first agent round: filter applied under an auto-confirm rollback and confirmed (Linux: table, forwarding on;
    OpenWrt: zone anchormesh in fw4 with MSS clamp)
  2 policy closed by default: PC <-> PC refused both ways, an anchor does not reach a LAN host, ping of the site itself
    passes; a local allow alone does not open a path through the anchors; a cluster rule (anchormesh policy) opens
    exactly one direction, a second rule the other
  3 WSS: endpoints on loopback, MTU 1280 / set 1300, carrier and LAN<->LAN alive with UDP to the anchors dropped
  4 rollback: a change that loses the carrier (UDP blocked) rolls back by the timer to the previous state (same table,
    same settings, carrier back) and is not retried by the agent; an unconfirmed change rolls back (Linux table, OpenWrt
    /etc/config/firewall byte for byte); a confirmed one stays; a timer lost (reboot) is caught by the agent; a removed
    filter is repaired
Exit 0 - all PASS.
"""
import base64
import glob
import hashlib
import json
import os
import secrets as rnd
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402
import anchor_join as aj  # noqa: E402
import anchor_site as asite  # noqa: E402

fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)
    return ok


def git_state():
    return subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=all"],
                          capture_output=True, text=True).stdout


GIT_BEFORE = git_state()
ac.setup_locale({})


def fake_key():
    return base64.b64encode(rnd.token_bytes(32)).decode()


def refused(fn):
    try:
        fn()
        return None
    except aj.JoinError as e:
        return e.code


# ------------------------------------------------------------------------------------------------ offline
TMP = tempfile.mkdtemp(prefix="am-site2-")
S = aj.State(os.path.join(TMP, "s"))
S.cluster = {"v": 1, "id": "c1", "cidr": "10.99.0.0/24", "wg_if": "am0", "listen_port": 51820, "self": "site-1",
             "members": [{"name": "anchor-a", "role": "anchor", "public_key": fake_key(), "address": "10.99.0.1/32",
                          "endpoint": "203.0.113.10:51820", "join": "203.0.113.10:7946",
                          "wss": "wss://a.example.net/0123abcd"},
                         {"name": "anchor-b", "role": "anchor", "public_key": fake_key(), "address": "10.99.0.2/32",
                          "endpoint": "203.0.113.11:51820", "join": "203.0.113.11:7946"},
                         {"name": "site-1", "role": "site", "public_key": fake_key(), "address": "10.99.0.3/32",
                          "prefixes": ["192.168.81.0/24"]}]}
S.save()
pending = {"id": "old", "deadline": int(time.time()) + 120, "auto": True, "fp": "test"}
S.write_json(asite.APPLIED, {"fp": "test"})
S.write_json(asite.RB_FILE, pending)
asite.round_end(S, {"anchor-a": None, "anchor-b": False}, print, pending)
check("0 unknown probe does not disarm rollback", asite.armed(S) == pending)
manual = dict(pending, id="manual", auto=False)
S.write_json(asite.RB_FILE, manual)
asite.round_end(S, {"anchor-a": True}, print, pending)
check("0 stale agent and CLI probes cannot confirm another change",
      not asite.confirm(S, print, pending["id"], automatic=True)
      and not asite.confirm(S, print, manual["id"], automatic=True) and asite.armed(S) == manual)
check("0 operator confirmation is bound to the requested id",
      not asite.confirm(S, print, "old") and asite.confirm(S, print, "manual"))
S.write_json(asite.RB_FILE, dict(pending, deadline=int(time.time()) - 1))
check("0 expired confirmation leaves rollback armed", not asite.confirm(S, print) and bool(asite.armed(S)))
for reason, boot, delta in (("reboot", "previous-boot", 120), ("lost timer", asite._boot_id(), -1)):
    window = dict(pending, boot_id=boot, until_ns=time.monotonic_ns()+delta*10**9)
    S.write_json(asite.RB_FILE, window)
    with patch("time.time", return_value=1):
        check("0 no confirmation after " + reason, not asite.confirm(S, print, "old"))
        previous = {"mtu": 1360}
        prior_fp = asite.fingerprint(asite.validate(S, previous))
        S.write_json(os.path.join(asite.RB_DIR, "snapshot.json"),
                     {"site": previous, "applied": {"fp": prior_fp}, "openwrt": False})
        S.write_json(asite.SITE_FILE, {"mtu": 1280})
        with patch.object(shutil, "which", return_value=None), patch.object(asite.ad, "restore"), \
                patch.object(asite, "reconcile_wss"), patch.object(aj, "apply_wg"), \
                patch.object(asite, "filter_present", return_value=True), \
                patch.object(asite, "refresh_policy"), patch.object(asite, "apply_forward"):
            asite.round_begin(S, print)
            check("0 agent restores saved settings once after " + reason,
                  S.read_json(asite.SITE_FILE) == previous and not asite.armed(S)
                  and S.read_json(asite.ROLLED)["why"] == "late" and not asite.do_rollback(S, "old", print))
    os.remove(S.p(asite.SITE_FILE))
    os.remove(S.p(asite.ROLLED))
    S.write_json(asite.APPLIED, {"fp": "test"})
S.write_json(asite.RB_FILE, pending)
asite.round_end(S, {"anchor-a": True}, print, pending)
check("0 concurrent CLI recognizes only the agent's matching confirmation",
      not asite.armed(S) and asite.confirm(S, print, "old", automatic=True)
      and not asite.confirm(S, print, "other", automatic=True))
os.remove(S.p(asite.APPLIED))
for bad in ({"transport": "quic"}, {"mtu": 9000}, {"mtu": True}, {"policy": "half"}, {"allow": ["8.8.8.0/24"]},
            {"allow": "192.168.1.0/24"}, {"lan_zone": "lan; reboot"}, {"forward": "yes"}, {"rollback_s": 1},
            {"wstunnel": "x;rm"}, {"unknown": 1}):
    check(f"0 settings {bad} refused", refused(lambda: asite.validate(S, bad)) == "site_bad")
c = asite.validate(S, {})
check("0 defaults: udp, closed, forwarding on, MSS clamp, MTU 1420",
      (c["transport"], c["policy"], c["forward"], c["mss_clamp"], asite.mtu(c)) == ("udp", "closed", True, True, 1420))
check("0 MTU of wss by default 1280", asite.mtu(asite.validate(S, {"transport": "wss"})) == 1280)
check("0 fingerprint ignores the rollback timer, follows the policy",
      asite.fingerprint(c) == asite.fingerprint(asite.validate(S, {"rollback_s": 60}))
      and asite.fingerprint(c) != asite.fingerprint(asite.validate(S, {"policy": "open"})))
t = asite.nft_text(S, asite.validate(S, {"allow": ["192.168.82.0/24"]}))
check("0 nft closed: drop from the carrier after established/ping/allow, MSS clamp both ways",
      'iifname "am0" counter drop' in t and "elements = { 192.168.82.0/24 }" in t and "icmp type echo-request" in t
      and t.count("maxseg size set rt mtu") == 2 and t.index("ip saddr @allow accept") < t.index("counter drop"), t)
t = asite.nft_text(S, asite.validate(S, {"policy": "open", "mss_clamp": False}))
check("0 nft open: no drop, no clamp when off", "drop" not in t and "maxseg" not in t, t)
u = asite.uci_batch(S, asite.validate(S, {"allow": ["192.168.82.0/24"]}))
check("0 fw4 closed: zone REJECT with mtu_fix, lan -> anchormesh, allow rules to lan, no anchormesh -> lan",
      "set firewall.anchormesh.input='REJECT'" in u and "set firewall.anchormesh.mtu_fix='1'" in u
      and "set firewall.anchormesh_fwd.src='lan'" in u and "set firewall.anchormesh_allow_fwd.dest='lan'" in u
      and not any("anchormesh_open" in x for x in u) and u[-1] == "commit firewall", "\n".join(u))
u = asite.uci_batch(S, asite.validate(S, {"policy": "open"}))
check("0 fw4 open: anchormesh -> lan forwarding", "set firewall.anchormesh_open.dest='lan'" in u)
check("0 uci touches only anchormesh* sections",
      all(x.split()[1].split(".")[1].startswith("anchormesh") for x in u if x.startswith(("set", "add_list"))))
for url, ok in (("wss://a.example.net/0123abcd", True), ("wss://a.example.net:8443/p_1-x.y~", True),
                ("ws://10.0.0.1:80/p", True), ("https://a/p", False), ("wss://a/", False), ("wss://a/p q", False),
                ("wss://a:99999/p", False), ("wss://a/p/../x", False)):
    check(f"0 WSS door {url} {'accepted' if ok else 'refused'}", (refused(lambda: aj.check_wss(url)) is None) == ok)
check("0 udp transport: public endpoints",
      [p["endpoint"] for p in aj.peer_view(S)] == ["203.0.113.10:51820", "203.0.113.11:51820"])
S.write_json("site.json", {"transport": "wss"})
ports = asite.wss_ports(S, asite.load_cfg(S))
check("0 wss: a local port only for the anchor with a door", ports == {"anchor-a": 51830}, str(ports))
check("0 wss transport: the anchor with a door via 127.0.0.1, the other on UDP",
      [p["endpoint"] for p in aj.peer_view(S)] == ["127.0.0.1:51830", "203.0.113.11:51820"])
check("0 wss argv: -L to the anchor's carrier port, path prefix, base url",
      asite.wss_argv(S, asite.load_cfg(S), S.members[0], 51830)[3:6]
      == ["udp://127.0.0.1:51830:127.0.0.1:51820?timeout_sec=0", "--http-upgrade-path-prefix", "0123abcd"])
real_ln = aj.local_nets
aj.local_nets = lambda st: []
inc = [dict(S.members[1], wss="wss://b.example.net/ffff"), dict(S.members[0], wss="wss://evil.example/x")]
changed = aj.merge(S, inc, "anchor-b", log=lambda *a: None)
check("0 sync: an anchor's own door is learned only from that anchor",
      changed and S.members[1].get("wss") == "wss://b.example.net/ffff"
      and S.members[0]["wss"] == "wss://a.example.net/0123abcd", str(S.members[:2]))
check("0 sync: a bad door is refused as a member record",
      not aj.valid_member(S, dict(S.members[1], wss="https://x/y")))
rb_ = int(S.members[1].get("rev", 0) or 0)
inc = [dict(S.members[1], wss="wss://b2.example.net/ffff", endpoint="203.0.113.21:51820", rev=rb_ + 1,
            changed=int(time.time()), by="anchor-b")]
aj.merge(S, inc, "anchor-a", log=lambda *a: None)
check("0 sync: a version anchor-b made itself (it moved) carries its new door through anchor-a",
      (S.members[1].get("wss"), S.members[1]["endpoint"]) == ("wss://b2.example.net/ffff", "203.0.113.21:51820"),
      str(S.members[1]))
inc = [dict(S.members[1], wss="wss://evil.example/x", rev=rb_ + 2, changed=int(time.time()), by="anchor-a")]
aj.merge(S, inc, "anchor-a", log=lambda *a: None)
check("0 sync: a version another anchor made never carries a door (the record taken, the door kept)",
      S.members[1].get("wss") == "wss://b2.example.net/ffff" and S.members[1].get("rev") == rb_ + 2, str(S.members[1]))
aj.local_nets = real_ln
fwd = os.path.join(TMP, "ip_forward")
open(fwd, "w").write("0\n")
asite.PROC_FWD = fwd
asite.apply_forward(asite.validate(S, {}), print)
check("0 forwarding switched on", open(fwd).read().strip() == "1")
open(fwd, "w").write("0\n")
asite.apply_forward(asite.validate(S, {"forward": False}), print)
check("0 forward off: left as is (never switched off)", open(fwd).read().strip() == "0")
asite.PROC_FWD = "/proc/sys/net/ipv4/ip_forward"
shutil.rmtree(TMP)


# ------------------------------------------------------------------------------------------------ containers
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
IMG_L = "anchormesh-site-test:trixie"
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables && rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-agent-test:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full\n")
TAG = f"amst{os.getpid()}"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
AM = "anchormesh"
LAN = {"l": "192.168.181", "w": "192.168.182"}
PATHS = {"a": rnd.token_hex(8), "b": rnd.token_hex(8)}


def dk(*a, inp=None, timeout=120):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=90):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


def ip_of(c, net):
    return dk("inspect", "-f", "{{(index .NetworkSettings.Networks \"" + f"{TAG}-{net}" + "\").IPAddress}}",
              f"{TAG}-{c}").stdout.strip()


def ping(c, addr, tries=15):
    for _ in range(tries):
        if ex(c, f"ping -c 1 -W 2 {addr} >/dev/null 2>&1").returncode == 0:
            return True
        time.sleep(1)
    return False


def no_ping(c, addr):
    return ex(c, f"ping -c 3 -i 0.5 -W 1 {addr} >/dev/null 2>&1").returncode != 0


def until(fn, s=40):
    end = time.time() + s
    while time.time() < end:
        if fn():
            return True
        time.sleep(1)
    return False


def show(c):
    p = ex(c, f"{AM} site show")
    try:
        return json.loads(p.stdout)
    except ValueError:
        return {}


def table(c):
    return ex(c, "nft -s list table inet anchormesh_site 2>/dev/null").stdout


def endpoints(c):
    return sorted(x.split("\t")[1].rsplit(":", 1)[0] for x in ex(c, "wg show am0 endpoints").stdout.splitlines()
                  if "\t" in x)


def mtu_of(c):
    o = ex(c, "cat /sys/class/net/am0/mtu").stdout.strip()
    return int(o) if o.isdigit() else None


def block_udp(c, on=True):
    if on:
        return ex(c, "nft add table ip amtest && nft add chain ip amtest out '{ type filter hook output priority 0; }'"
                     " && nft add rule ip amtest out udp dport 51820 drop")
    return ex(c, "nft delete table ip amtest")


def fw4_rules(c):
    """Chains of the fw4 table with their rules; empty chains dropped (fw4 reload flushes the table but keeps the
    chains of a zone that no longer has rules - they are empty and unreferenced)."""
    out, cur = {}, None
    for ln in ex(c, "nft -s list table inet fw4").stdout.splitlines():
        t = ln.strip()
        if t.startswith("chain "):
            cur = t
            out[cur] = []
        elif t == "}":
            cur = None
        elif cur and t:
            out[cur].append(t)
    return {k: v for k, v in out.items() if [x for x in v if not x.startswith(("type ", "policy "))]}


def fw_sha(c):
    return ex(c, "sha256sum /etc/config/firewall").stdout.split()[:1]


if D is None or WST is None:
    print(f"SKIP containers: {'no docker (or AGENT_DOCKER=0)' if D is None else 'no wstunnel binary (AGENT_WSTUNNEL)'}")
else:
    WD = tempfile.mkdtemp(prefix="am-site2-wst-")
    shutil.copy(WST, os.path.join(WD, "wstunnel"))
    os.chmod(os.path.join(WD, "wstunnel"), 0o755)
    nodes = ["a", "b", "l", "w", "pl", "pw"]
    try:
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True, timeout=900)
            check(f"1 image {img}", b.returncode == 0, b.stderr[-400:])
        dk("network", "create", "--internal", f"{TAG}-wan")
        for s in ("l", "w"):
            dk("network", "create", "--internal", "--subnet", f"{LAN[s]}.0/24", f"{TAG}-lan{s}")
        common = ["--cap-add", "NET_ADMIN", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                  "-v", f"{ROOT}:/opt/anchormesh:ro", "-v", f"{WD}/wstunnel:/usr/bin/wstunnel:ro"]
        spec = {"a": (IMG_L, "wan", ["--sysctl", "net.ipv4.ip_forward=1"]),
                "b": (IMG_L, "wan", ["--sysctl", "net.ipv4.ip_forward=1"]),
                "l": (IMG_L, "wan", ["--privileged", "--sysctl", "net.ipv4.ip_forward=0"]),
                "w": (IMG_W, "wan", ["--sysctl", "net.ipv4.ip_forward=1"]),
                "pl": (IMG_L, "lanl", ["--ip", f"{LAN['l']}.10"]), "pw": (IMG_L, "lanw", ["--ip", f"{LAN['w']}.10"])}
        for c, (img, net, extra) in spec.items():
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", f"{TAG}-{net}",
                   *common, *extra, img, "sleep", "1000000")
            check(f"1 container {c} started", r.returncode == 0, r.stderr)
        for s in ("l", "w"):
            dk("network", "connect", "--ip", f"{LAN[s]}.254", f"{TAG}-lan{s}", f"{TAG}-{s}")
            ex(f"p{s}", f"ip route replace default via {LAN[s]}.254")
        ipa, ipb = ip_of("a", "wan"), ip_of("b", "wan")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {ipa}:51820 --cidr 10.99.0.0/24 --routing static")
        check("1 init anchor-a", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", f"{AMRO} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        t = ex("a", f"{AMRO} token anchor --name anchor-b --ttl 10m").stdout.strip()
        time.sleep(1)
        r = ex("b", f"{AMRO} join '{t}' --name anchor-b --endpoint {ipb}:51820")
        check("1 anchor-b joins", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-b", "sh", "-c", f"{AMRO} serve --sync-s 3 >/var/log/anchormesh.log 2>&1")
        for an, ip in (("a", ipa), ("b", ipb)):
            dk("exec", "-d", f"{TAG}-{an}", "sh", "-c",
               f"wstunnel server wss://0.0.0.0:8443 -r {PATHS[an]} --restrict-to 127.0.0.1:51820 "
               ">/var/log/wstunnel.log 2>&1")
            r = ex(an, f"{AMRO} wss wss://{ip}:8443/{PATHS[an]}")
            check(f"1 anchor-{an} publishes its WSS door", r.returncode == 0, r.stdout + r.stderr)
        check("1 anchor-a learns the door of anchor-b by sync",
              until(lambda: any(m.get("wss", "").endswith(PATHS["b"]) for m in json.loads(
                  ex("a", f"cat /etc/anchormesh/cluster.json").stdout or "{}").get("members", [])), 20))
        r = ex("w", "uci get firewall.@zone[0].name && uci add_list firewall.@zone[0].device=eth1 && uci commit firewall"
                    " && sha256sum /etc/config/firewall")
        check("1 site-w: the LAN device eth1 in zone lan (router setup)", r.stdout.startswith("lan"), r.stdout + r.stderr)
        for s in ("l", "w"):
            r = ex(s, "sh /opt/anchormesh/agent/install.sh")
            check(f"1 install.sh on site-{s}", r.returncode == 0, r.stdout + r.stderr)
            tok = ex("a", f"{AMRO} token site --name site-{s} --ttl 10m --prefix {LAN[s]}.0/24").stdout.strip()
            r = ex(s, f"{AM} join '{tok}' --name site-{s} --prefix {LAN[s]}.0/24")
            check(f"1 site-{s} joins", r.returncode == 0, r.stdout + r.stderr)
        check("1 site-l: no filter and forwarding off before the agent",
              table("l") == "" and ex("l", "cat /proc/sys/net/ipv4/ip_forward").stdout.strip() == "0")
        fw_before = fw_sha("w")
        check("1 site-w: no anchormesh zone before the agent", "anchormesh" not in ex("w", "cat /etc/config/firewall").stdout)
        for s in ("l", "w"):
            dk("exec", "-d", f"{TAG}-{s}", "sh", "-c", f"{AM} agent --interval 3 >/var/log/anchormesh-agent.log 2>&1")
        for s in ("l", "w"):
            check(f"1 site-{s}: first round applies the filter and confirms it by itself (an anchor answered)",
                  until(lambda: (show(s).get("applied") and show(s).get("filter") and show(s).get("armed") is None), 40),
                  json.dumps(show(s)) + ex(s, "cat /var/log/anchormesh-agent.log").stdout[-800:])
        check("1 site-l: nft table closed with MSS clamp, forwarding switched on",
              'drop comment "anchormesh' in table("l") and "maxseg size set rt mtu" in table("l")
              and ex("l", "cat /proc/sys/net/ipv4/ip_forward").stdout.strip() == "1", table("l"))
        r = ex("w", "nft list table inet fw4")
        check("1 site-w: fw4 has zone anchormesh on am0 (reject, MSS clamp), lan -> anchormesh",
              "input_anchormesh" in r.stdout and "mangle_forward" in r.stdout and 'oifname "am0"' in r.stdout
              and "maxseg" in r.stdout, r.stdout[-1500:] + r.stderr)
        for s in ("l", "w"):
            check(f"1 site-{s}: UDP carrier to anchor-a and anchor-b", ping(s, "10.99.0.1") and ping(s, "10.99.0.2"))
            check(f"1 site-{s}: UDP endpoints are the public ones", endpoints(s) == sorted([ipa, ipb]), str(endpoints(s)))

        # 2 policy
        check("2 closed: pc-l -> pc-w refused", no_ping("pl", f"{LAN['w']}.10"))
        check("2 closed: pc-w -> pc-l refused", no_ping("pw", f"{LAN['l']}.10"))
        check("2 closed: anchor-a -> a LAN host of site-l refused", no_ping("a", f"{LAN['l']}.10"))
        check("2 closed: anchor-a -> site-l itself (ping) passes", ping("a", f"{LAN['l']}.254"))
        check("2 closed: anchor-a -> site-w itself (ping) passes", ping("a", f"{LAN['w']}.254"))
        r = ex("w", f"{AM} site --allow {LAN['l']}.0/24 --auto-confirm")
        check("2 site-w allows the LAN of site-l locally (auto-confirm)",
              r.returncode == 0 and show("w").get("armed") is None, r.stdout + r.stderr)
        check("2 a local allow alone does not open a path through the anchors (policy between sites): pc-l -> pc-w "
              "refused", no_ping("pl", f"{LAN['w']}.10"))
        r = ex("w", f"{AM} site --disallow {LAN['l']}.0/24 --auto-confirm")
        check("2 site-w drops its local allow", r.returncode == 0 and show("w")["settings"]["allow"] == [],
              r.stdout + r.stderr)
        r = ex("a", f"{AMRO} policy allow site-l site-w")
        check("2 cluster rule site-l -> site-w on anchor-a (static cluster, anchors without `up`)",
              r.returncode == 0, r.stdout + r.stderr)
        check("2 site-w lets in site-l by the policy", until(
            lambda: f"{LAN['l']}.0/24" in show("w").get("allow_effective", []), 30), json.dumps(show("w")))
        check("2 allowed: pc-l -> pc-w passes", ping("pl", f"{LAN['w']}.10", 20))
        check("2 one direction only: pc-w -> pc-l still refused", no_ping("pw", f"{LAN['l']}.10"))
        check("2 the rule does not open anchors: anchor-a -> pc-w refused", no_ping("a", f"{LAN['w']}.10"))
        r = ex("b", f"{AMRO} policy allow site-w site-l")
        check("2 cluster rule site-w -> site-l on anchor-b", r.returncode == 0, r.stdout + r.stderr)
        check("2 allowed both ways: pc-w -> pc-l passes", ping("pw", f"{LAN['l']}.10", 30))

        # 3 WSS
        r = ex("w", f"{AM} site --transport wss --auto-confirm")
        check("3 site-w switches to WSS (auto-confirm)", r.returncode == 0, r.stdout + r.stderr)
        check("3 site-w: both endpoints on loopback (wstunnel clients), MTU 1280",
              endpoints("w") == ["127.0.0.1", "127.0.0.1"] and mtu_of("w") == 1280, f"{endpoints('w')} {mtu_of('w')}")
        r = ex("w", "pgrep -f '[w]stunnel client' | wc -l")
        check("3 site-w: two wstunnel clients", r.stdout.strip() == "2", r.stdout)
        block_udp("w")
        check("3 site-w: carrier to both anchors alive with UDP 51820 dropped (inside WSS)",
              ping("w", "10.99.0.1") and ping("w", "10.99.0.2"))
        check("3 LAN <-> LAN over WSS: pc-l -> pc-w", ping("pl", f"{LAN['w']}.10"))
        block_udp("w", False)
        r = ex("l", f"{AM} site --transport wss --mtu 1300 --auto-confirm")
        check("3 site-l: WSS with MTU 1300", r.returncode == 0 and mtu_of("l") == 1300
              and endpoints("l") == ["127.0.0.1", "127.0.0.1"], r.stdout + r.stderr + str(mtu_of("l")))
        check("3 site-l: carrier over WSS", ping("l", "10.99.0.1") and ping("l", "10.99.0.2"))

        # 4 rollback
        t_before, s_before = table("l"), ex("l", "cat /etc/anchormesh/site.json").stdout
        block_udp("l")
        r = ex("l", f"{AM} site --transport udp --auto-confirm --rollback-s 20", timeout=120)
        check("4 site-l: switch to UDP with UDP blocked - nobody answers, not confirmed (exit 1)",
              r.returncode == 1 and show("l").get("armed") is not None, r.stdout + r.stderr)
        check("4 site-l: the timer rolls it back (WSS again, carrier back)",
              until(lambda: show("l").get("armed") is None and endpoints("l") == ["127.0.0.1", "127.0.0.1"], 40)
              and ping("l", "10.99.0.1"), json.dumps(show("l")))
        check("4 site-l: settings and table as before the change",
              ex("l", "cat /etc/anchormesh/site.json").stdout == s_before and table("l") == t_before
              and mtu_of("l") == 1300)
        time.sleep(7)
        check("4 site-l: rolled back by the timer, the agent keeps the restored settings (no retry)",
              show("l").get("rolled_back", {}).get("why") == "timer" and endpoints("l") == ["127.0.0.1", "127.0.0.1"]
              and ex("l", "cat /etc/anchormesh/site.json").stdout == s_before, json.dumps(show("l")))
        block_udp("l", False)

        r = ex("l", f"{AM} site --policy open --rollback-s 15")
        check("4 site-l: policy open, not confirmed (manual)", r.returncode == 0 and "confirm" in r.stdout, r.stdout)
        check("4 open: anchor-a -> pc-l passes during the window", ping("a", f"{LAN['l']}.10", 10))
        check("4 unconfirmed: rolled back by the timer to the same table",
              until(lambda: show("l").get("armed") is None, 30) and table("l") == t_before)
        check("4 closed again: anchor-a -> pc-l refused", no_ping("a", f"{LAN['l']}.10"))

        r = ex("w", f"{AM} site --mtu 1360 --rollback-s 15")
        r2 = ex("w", f"{AM} site confirm")
        time.sleep(20)
        check("4 confirmed change stays after the timer (site-w MTU 1360)",
              r.returncode == 0 and r2.returncode == 0 and mtu_of("w") == 1360 and show("w").get("armed") is None,
              r.stdout + r2.stdout + str(mtu_of("w")))
        fw_mid, rs_mid = fw_sha("w"), fw4_rules("w")
        r = ex("w", f"{AM} site --policy open --rollback-s 15")
        check("4 site-w (OpenWrt): policy open in fw4", r.returncode == 0
              and "anchormesh_open" in ex("w", "cat /etc/config/firewall").stdout, r.stdout + r.stderr)
        check("4 OpenWrt: unconfirmed - /etc/config/firewall restored byte for byte, fw4 rules as before (empty chains of fw4 reload aside)",
              until(lambda: show("w").get("armed") is None, 30) and fw_sha("w") == fw_mid
              and fw4_rules("w") == rs_mid, json.dumps(fw4_rules("w"))[:600])
        check("4 OpenWrt: firewall differs from the pre-agent one only by the agent's sections",
              fw_before != fw_mid and "config zone 'anchormesh'" in ex("w", "cat /etc/config/firewall").stdout)

        r = ex("l", f"{AM} site --policy open --rollback-s 12")
        tp = json.loads(ex("l", "cat /etc/anchormesh/rollback/rollback.json").stdout or "{}").get("pid", 0)
        ex("l", f"kill -9 {tp}")
        check("4 timer lost (reboot): change armed, timer gone", r.returncode == 0 and tp and show("l").get("armed")
              and ex("l", f"! test -e /proc/{tp} || grep -q '^[0-9]* ([^)]*) Z' /proc/{tp}/stat").returncode == 0, r.stdout + r.stderr + str(tp))
        check("4 timer lost: the agent rolls back after the deadline",
              until(lambda: show("l").get("armed") is None, 60) and table("l") == t_before
              and show("l").get("rolled_back", {}).get("why") == "late", json.dumps(show("l")))

        ex("l", "nft delete table inet anchormesh_site")
        check("4 a removed filter is repaired by the agent", until(lambda: table("l") == t_before, 15))
        r = ex("a", f"{AMRO} site show")
        check("4 `site` on an anchor is refused", r.returncode == 1 and "not a site" in r.stderr, r.stderr)
    finally:
        for c in nodes:
            dk("rm", "-f", f"{TAG}-{c}")
        for n in ("wan", "lanl", "lanw"):
            dk("network", "rm", f"{TAG}-{n}")
        shutil.rmtree(WD, ignore_errors=True)

check("5 repository working tree unchanged by the test", git_state() == GIT_BEFORE)
print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)
