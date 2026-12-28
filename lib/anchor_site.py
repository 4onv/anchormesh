"""Site agent v2 (CONTRACT §7.7, "Site agent v2"): the site side of the carrier on Linux and OpenWrt.

site.json (state directory) — the site settings, changed by `anchormesh site`, applied by it and by every agent round:
  transport   udp (default) | wss — WireGuard of the carrier goes inside the WSS door of each anchor that publishes one
              (a local wstunnel client per anchor, the WireGuard endpoint becomes 127.0.0.1:<port>); an anchor without a
              door stays on UDP
  mtu         carrier MTU (default 1420 for udp, 1280 for wss); mss_clamp — TCP MSS clamped to the route MTU
  policy      closed (default) | open — new connections arriving over the carrier (from other sites and from anchors)
              into the site and its LAN: closed — refused except ping of the site itself and the `allow` prefixes;
              open — accepted. Outgoing connections and their answers always pass.
  allow       prefixes allowed in under `closed` (other sites' LANs, carrier addresses) — besides the sources the
              cluster policy between sites lets in (anchor_policy: `policy_in` of cluster.json, from the anchors;
              re-applied by the agent when it changes, without a rollback timer — it only changes who may come in
              over the carrier, never the site's own way to the anchors)
  forward     switch IPv4 forwarding on (never off)
  lan_zone    OpenWrt: the fw4 zone of the LAN (default lan)
Filter: Linux — own nft table `inet anchormesh_site` (the host filter is not touched); OpenWrt — fw4 zone `anchormesh`
(device = carrier interface, mtu_fix) with its forwarding and rules in /etc/config/firewall, `fw4 reload`.

"Do not lose management" is part of the product: every change of the filter/forwarding/transport is armed with a
rollback timer before it is made. The snapshot (previous site.json, nft table or /etc/config/firewall, ip_forward) is
restored after `rollback_s` unless confirmed: `anchormesh site confirm` (from a new session), or — auto-confirm (the
agent's own first apply, `--auto-confirm`) — when an anchor answers over the carrier. The timer is a transient systemd
timer or a detached process; a timer lost by a reboot is caught by the agent (rollback after the deadline). A
rolled-back setting is not re-applied by the agent until the operator sets it again. An operator's change supersedes
the agent's own apply still waiting for an anchor (rolled back first, `superseded`).
"""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time

import anchor_join as aj
import anchor_direct as ad
import anchor_policy as ap
import anchor_trust as at
from anchor_i18n import T

SITE_FILE = "site.json"
APPLIED = "site-applied.json"     # fingerprint of the settings whose filter is applied (and confirmed or armed)
ROLLED = "site-rolled-back.json"  # fingerprint of the settings the timer rolled back — the agent does not retry it
RB_DIR = "rollback"
RB_FILE = os.path.join(RB_DIR, "rollback.json")
WSS_PORTS = "wss.json"
WSS_DIR = "wss"
TABLE = "anchormesh_site"
ZONE = "anchormesh"
UCI_SECTIONS = ("anchormesh", "anchormesh_fwd", "anchormesh_ping", "anchormesh_allow_in", "anchormesh_allow_fwd",
                "anchormesh_open", "anchormesh_babel")
TRANSPORTS = ("udp", "wss")
POLICIES = ("closed", "open")
DEFAULTS = {"transport": "udp", "mtu": None, "mss_clamp": True, "policy": "closed", "allow": [], "forward": True,
            "lan_zone": "lan", "wss_port_base": 51830, "wstunnel": "wstunnel", "rollback_s": 300, "direct": None}
ROLLBACK_MIN, ROLLBACK_MAX = 10, 3600
LATE_S = 30                       # the timer missed its deadline by this much (a reboot) — the agent rolls back
ZONE_RE = re.compile(r"\A[A-Za-z0-9_]{1,11}\Z")
ROOT = "/"                        # tests: a tree with etc/openwrt_release and etc/config/firewall
PROC_FWD = "/proc/sys/net/ipv4/ip_forward"
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin", "anchormesh")


# ------------------------------------------------------------------------------------------------ settings
def is_openwrt():
    return os.path.isfile(os.path.join(ROOT, "etc/openwrt_release")) and shutil.which("uci") is not None


def validate(st, cfg):
    """Settings checked as a whole; returns the normalized dict (unknown keys refused)."""
    out = dict(DEFAULTS)
    for k, v in cfg.items():
        if k not in DEFAULTS:
            raise aj.JoinError("site_bad", 400, k=k, v=v)
        out[k] = v
    bad = lambda k: aj.JoinError("site_bad", 400, k=k, v=out[k])  # noqa: E731
    if out["transport"] not in TRANSPORTS:
        raise bad("transport")
    if out["mtu"] is not None and (not isinstance(out["mtu"], int) or isinstance(out["mtu"], bool)
                                   or not 1280 <= out["mtu"] <= 1500):
        raise bad("mtu")
    for k in ("mss_clamp", "forward"):
        if not isinstance(out[k], bool):
            raise bad(k)
    if out["policy"] not in POLICIES:
        raise bad("policy")
    if not isinstance(out["lan_zone"], str) or not ZONE_RE.match(out["lan_zone"]):
        raise bad("lan_zone")
    if not isinstance(out["wss_port_base"], int) or not 1024 <= out["wss_port_base"] <= 65000:
        raise bad("wss_port_base")
    if not isinstance(out["wstunnel"], str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,200}", out["wstunnel"]):
        raise bad("wstunnel")
    if not isinstance(out["rollback_s"], int) or not ROLLBACK_MIN <= out["rollback_s"] <= ROLLBACK_MAX:
        raise bad("rollback_s")
    if not isinstance(out["allow"], list):
        raise bad("allow")
    cidr = ipaddress.IPv4Network(st.cluster["cidr"])
    allow = []
    for s in out["allow"]:
        try:
            n = ipaddress.IPv4Network(s, strict=False)
        except (TypeError, ValueError):
            raise aj.JoinError("site_bad", 400, k="allow", v=s)
        if not (n.subnet_of(cidr) or any(n.subnet_of(r) for r in aj.RFC1918)):
            raise aj.JoinError("site_bad", 400, k="allow", v=s)
        if str(n) not in allow:
            allow.append(str(n))
    out["allow"] = sorted(allow, key=lambda x: ipaddress.IPv4Network(x))
    out["direct"] = ad.validate(st, out["direct"])
    return out


def carrier_match(st, wild="*"):
    """The carrier interfaces of the site in a filter: the carrier interface, or (babel) its anchor links by wildcard
    (nft `*`, fw4 `+`) — a new anchor's link is covered without changing the filter."""
    return aj.ar.link_prefix(st) + wild if aj.ar.mode(st) == "babel" else st.cluster["wg_if"]


def load_cfg(st):
    return validate(st, st.read_json(SITE_FILE, {}) or {})


def fingerprint(cfg):
    keep = {k: cfg[k] for k in ("transport", "mtu", "mss_clamp", "policy", "allow", "forward", "lan_zone")}
    if cfg.get("direct") is not None:
        keep["direct"] = cfg["direct"]
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()[:16]


def mtu(cfg):
    return cfg["mtu"] or aj.SITE_MTU[cfg["transport"]]


def allow_eff(st, cfg):
    """Sources let in under `closed`: the site's own `allow` and those of the cluster policy between sites."""
    return sorted(set(cfg["allow"]) | set(ap.site_allow(st)), key=lambda x: ipaddress.IPv4Network(x))


def applied_rec(st, fp):
    rec = {"fp": fp, "pfp": ap.site_fp(st), "ts": int(time.time())}
    if is_openwrt():
        rec["fw4_config"] = fw4_config()
    return rec


def fw4_config():
    """Never reload a changed firewall or activate pending operator edits."""
    pending = aj.run("uci", "changes", "firewall", check=False)
    if pending.returncode or pending.stdout.strip():
        return None
    try:
        with open("/etc/config/firewall", "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None


def fw4_allow_present(st, cfg):
    """Check the named forward grant in the kernel, not just the UCI zone."""
    if cfg["policy"] != "closed" or not allow_eff(st, cfg):
        return True
    result = aj.run("nft", "list", "chain", "inet", "fw4", "forward_"+ZONE, check=False)
    return result.returncode == 0 and any(
        'comment "!fw4: anchormesh-allow-fwd"' in line
        and "jump accept_to_"+cfg["lan_zone"]+" " in line
        for line in result.stdout.splitlines())


def reconcile_fw4(st, log):
    """Verify the active grant after sync. Reload only a previously confirmed configuration."""
    if st.role != "site" or not is_openwrt():
        return True
    with st.locked():
        st.load()
        cfg = load_cfg(st)
        rec = st.read_json(APPLIED, {}) or {}
        present = fw4_allow_present(st, cfg)
        if armed(st) or rec.get("fp") != fingerprint(cfg) or rec.get("pfp") != ap.site_fp(st):
            return present
        if present:
            # Older agents saved no firewall digest. Learn it only while the grant exists.
            if not rec.get("fw4_config") or rec.get("fw4_retry"):
                rec["fw4_config"] = rec.get("fw4_config") or fw4_config()
                rec.pop("fw4_retry", None)
                st.write_json(APPLIED, rec)
            return True
        if not rec.get("fw4_config") or rec.get("fw4_retry") or fw4_config() != rec["fw4_config"]:
            return False
        # Persist before reload: a failed repair must not loop even across agent restarts.
        st.write_json(APPLIED, dict(rec, fw4_retry=True))
        if aj.run("fw4", "-q", "reload", check=False).returncode or not fw4_allow_present(st, cfg):
            return False
        st.write_json(APPLIED, rec)
        log(T("site.filter_repaired"))
        return True


# ------------------------------------------------------------------------------------------------ filter
def nft_text(st, cfg):
    """The nft table of a Linux site (replaces itself atomically: `nft -f`)."""
    ifc = carrier_match(st)
    q = f'iifname "{ifc}"'
    babel = aj.ar.mode(st) == "babel"
    allow = allow_eff(st, cfg)
    lines = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{",
             "\tset allow {", "\t\ttype ipv4_addr", "\t\tflags interval"]
    if allow:
        lines.append("\t\telements = { " + ", ".join(allow) + " }")
    lines += ["\t}"]
    for chain in ("input", "forward"):
        lines += [f"\tchain {chain} {{", f"\t\ttype filter hook {chain} priority -5; policy accept;"]
        if chain == "forward" and cfg["mss_clamp"]:
            lines += [f'\t\toifname "{ifc}" tcp flags syn tcp option maxseg size set rt mtu',
                      f"\t\t{q} tcp flags syn tcp option maxseg size set rt mtu"]
        if cfg["policy"] == "closed":
            lines += [f"\t\t{q} ct state established,related accept", f"\t\t{q} ct state invalid drop"]
            if chain == "input":
                lines.append(f"\t\t{q} icmp type echo-request accept")
                if babel:
                    lines.append(f"\t\t{q} udp dport {aj.ar.babel_port(st)} accept")
            lines += [f"\t\t{q} ip saddr @allow accept",
                      f'\t\t{q} counter drop comment "anchormesh: closed between sites"']
        lines.append("\t}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def uci_batch(st, cfg):
    """uci commands of the fw4 zone of an OpenWrt site (sections named anchormesh*, nothing else is touched)."""
    ifc, z = carrier_match(st, "+"), ZONE
    closed = cfg["policy"] == "closed"
    allow = allow_eff(st, cfg)
    b = [f"set firewall.{z}=zone", f"set firewall.{z}.name='{z}'", f"add_list firewall.{z}.device='{ifc}'",
         f"set firewall.{z}.input='{'REJECT' if closed else 'ACCEPT'}'", f"set firewall.{z}.output='ACCEPT'",
         f"set firewall.{z}.forward='{'REJECT' if closed else 'ACCEPT'}'",
         f"set firewall.{z}.mtu_fix='{1 if cfg['mss_clamp'] else 0}'",
         "set firewall.anchormesh_fwd=forwarding", f"set firewall.anchormesh_fwd.src='{cfg['lan_zone']}'",
         f"set firewall.anchormesh_fwd.dest='{z}'",
         "set firewall.anchormesh_ping=rule", "set firewall.anchormesh_ping.name='anchormesh-ping'",
         f"set firewall.anchormesh_ping.src='{z}'", "set firewall.anchormesh_ping.proto='icmp'",
         "set firewall.anchormesh_ping.icmp_type='echo-request'", "set firewall.anchormesh_ping.family='ipv4'",
         "set firewall.anchormesh_ping.target='ACCEPT'"]
    if aj.ar.mode(st) == "babel":
        b += ["set firewall.anchormesh_babel=rule", "set firewall.anchormesh_babel.name='anchormesh-babel'",
              f"set firewall.anchormesh_babel.src='{z}'", "set firewall.anchormesh_babel.proto='udp'",
              f"set firewall.anchormesh_babel.dest_port='{aj.ar.babel_port(st)}'",
              "set firewall.anchormesh_babel.family='ipv6'", "set firewall.anchormesh_babel.target='ACCEPT'"]
    if closed and allow:
        for sec, dest in (("anchormesh_allow_in", None), ("anchormesh_allow_fwd", cfg["lan_zone"])):
            b += [f"set firewall.{sec}=rule", f"set firewall.{sec}.name='{sec.replace('_', '-')}'",
                  f"set firewall.{sec}.src='{z}'", f"set firewall.{sec}.family='ipv4'",
                  f"set firewall.{sec}.proto='all'",   # fw4 rules default to tcp+udp
                  f"set firewall.{sec}.target='ACCEPT'"]
            if dest:
                b.append(f"set firewall.{sec}.dest='{dest}'")
            b += [f"add_list firewall.{sec}.src_ip='{a}'" for a in allow]
    if not closed:
        b += ["set firewall.anchormesh_open=forwarding", f"set firewall.anchormesh_open.src='{z}'",
              f"set firewall.anchormesh_open.dest='{cfg['lan_zone']}'"]
    return b + ["commit firewall"]


def fw4_reload(check=True):
    """fw4 reload; a firewall that is not loaded (fw4 refuses to reload it) is started."""
    if aj.run("fw4", "-q", "reload", check=False).returncode != 0:
        aj.run("fw4", "-q", "start", check=check)


def apply_filter(st, cfg):
    if is_openwrt():
        for sec in UCI_SECTIONS:
            aj.run("uci", "-q", "delete", f"firewall.{sec}", check=False)
        aj.run("uci", "batch", inp="\n".join(uci_batch(st, cfg)) + "\n")
        fw4_reload()
    else:
        if shutil.which("nft") is None:
            raise aj.JoinError("site_no_nft", 500)
        aj.run("nft", "-f", "-", inp=nft_text(st, cfg))


def filter_present():
    if is_openwrt():
        return aj.run("uci", "-q", "get", f"firewall.{ZONE}.name", check=False).returncode == 0
    return aj.run("nft", "list", "table", "inet", TABLE, check=False).returncode == 0


def read_forward():
    try:
        with open(PROC_FWD) as fh:
            return fh.read().strip()
    except OSError:
        return None


def write_forward(v):
    try:
        with open(PROC_FWD, "w") as fh:
            fh.write(v + "\n")
        return True
    except OSError:
        return False


def apply_forward(cfg, log):
    if cfg["forward"] and read_forward() not in (None, "1") and not write_forward("1"):
        log(T("site.forward_failed"))


# ------------------------------------------------------------------------------------------------ WSS transport
def wss_ports(st, cfg):
    """A stable local UDP port per anchor carried over WSS (wss.json)."""
    have = st.read_json(WSS_PORTS, {}) or {}
    want = {m["name"] for m in at.effective(st) if m.get("wss")} if cfg["transport"] == "wss" else set()
    out = {k: v for k, v in have.items() if k in want and isinstance(v, int)}
    for name in sorted(want - set(out)):
        p = cfg["wss_port_base"]
        while p in out.values():
            p += 1
        out[name] = p
    if out != have:
        st.write_json(WSS_PORTS, out)
    return out


def wss_argv(st, cfg, m, port):
    base, path = aj.check_wss(m["wss"])
    rport = aj.ar.link_port(st, m, st.self_member()) if aj.ar.mode(st) == "babel" \
        else int(m["endpoint"].rsplit(":", 1)[1])
    return [cfg["wstunnel"], "client", "-L", f"udp://127.0.0.1:{port}:127.0.0.1:{rport}?timeout_sec=0",
            "--http-upgrade-path-prefix", path, "--websocket-ping-frequency", "25s", "--connection-min-idle", "1",
            "--log-lvl", "WARN", base]


def alive(pid, argv):
    try:
        if os.waitpid(pid, os.WNOHANG)[0] == pid:   # our own child that exited
            return False
    except ChildProcessError:
        pass
    try:
        with open(f"/proc/{pid}/stat") as fh:
            if fh.read().rsplit(")", 1)[1].split()[0] == "Z":
                return False
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            return fh.read().split(b"\0")[1:len(argv)] == [a.encode() for a in argv[1:]]
    except (OSError, IndexError):
        return False


def stop_pid(pid):
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(20):
            try:
                if os.waitpid(pid, os.WNOHANG)[0] == pid:
                    return
            except ChildProcessError:
                if not os.path.exists(f"/proc/{pid}"):
                    return
            time.sleep(0.05)
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def reconcile_wss(st, cfg, log):
    """One wstunnel client per anchor carried over WSS: started when missing or dead, stopped when not wanted."""
    ports = wss_ports(st, cfg)
    by = {m["name"]: m for m in at.effective(st)}
    want = {n: wss_argv(st, cfg, by[n], p) for n, p in ports.items()}
    d = st.p(WSS_DIR)
    os.makedirs(d, mode=0o700, exist_ok=True)
    for f in os.listdir(d):
        if not f.endswith(".json"):
            continue
        n = f[:-5]
        rec = st.read_json(os.path.join(WSS_DIR, f), {}) or {}
        if n in want and rec.get("argv") == want[n] and alive(rec.get("pid", 0), want[n]):
            continue
        if rec.get("pid") and alive(rec["pid"], rec.get("argv", [])):
            stop_pid(rec["pid"])
        os.remove(os.path.join(d, f))
    for n, argv in want.items():
        if os.path.isfile(os.path.join(d, n + ".json")):
            continue
        if shutil.which(argv[0]) is None and not os.access(argv[0], os.X_OK):
            log(T("site.wss_no_client", bin=argv[0]))
            return
        lf = os.open(os.path.join(d, n + ".log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=lf, stderr=lf, start_new_session=True)
        os.close(lf)
        st.write_json(os.path.join(WSS_DIR, n + ".json"), {"pid": p.pid, "argv": argv})
        log(T("site.wss_started", anchor=n, port=ports[n]))


def teardown(st, log):
    """`anchormesh leave` on a site: the agent service stopped and disabled, the armed rollback timer disarmed, the WSS
    clients stopped, the filter zone/table of the agent removed (forwarding stays as it is)."""
    if is_openwrt():
        if os.path.isfile("/etc/init.d/anchormesh-agent"):
            aj.run("/etc/init.d/anchormesh-agent", "stop", check=False)
            aj.run("/etc/init.d/anchormesh-agent", "disable", check=False)
    elif shutil.which("systemctl"):
        aj.run("systemctl", "disable", "--now", "anchormesh-agent.service", check=False)
    with st.locked():
        ad.release(st)
    rb = armed(st)
    if rb:
        disarm_timer(rb)
    d = st.p(WSS_DIR)
    for f in os.listdir(d) if os.path.isdir(d) else []:
        if f.endswith(".json"):
            rec = st.read_json(os.path.join(WSS_DIR, f), {}) or {}
            if rec.get("pid") and alive(rec["pid"], rec.get("argv", [])):
                stop_pid(rec["pid"])
    if is_openwrt():
        if filter_present():
            for sec in UCI_SECTIONS:
                aj.run("uci", "-q", "delete", f"firewall.{sec}", check=False)
            aj.run("uci", "commit", "firewall", check=False)
            fw4_reload(check=False)
    else:
        aj.run("nft", "delete", "table", "inet", TABLE, check=False)
    log(T("site.left"))


# ------------------------------------------------------------------------------------------------ rollback
def armed(st):
    rb = st.read_json(RB_FILE)
    return rb if isinstance(rb, dict) and rb.get("id") else None


def _boot_id():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
        return f.read().strip()


def _remaining(rb):
    """Old agents recorded only wall time. Never extend an armed change after a clock step."""
    wall = rb["deadline"] - time.time()
    if "boot_id" not in rb and "until_ns" not in rb:
        return wall
    if not rb.get("boot_id") or rb["boot_id"] != _boot_id() or type(rb.get("until_ns")) is not int:
        return 0
    return min(wall, (rb["until_ns"] - time.monotonic_ns()) / 1e9)


def snapshot(st):
    snap = {"site": st.read_json(SITE_FILE), "applied": st.read_json(APPLIED), "ip_forward": read_forward(),
            "openwrt": is_openwrt()}
    if snap["openwrt"]:
        fw = os.path.join(ROOT, "etc/config/firewall")
        snap["firewall"] = open(fw, encoding="utf-8").read() if os.path.isfile(fw) else None
    else:
        p = aj.run("nft", "list", "table", "inet", TABLE, check=False) if shutil.which("nft") else None
        snap["nft"] = p.stdout if p is not None and p.returncode == 0 else None
    return snap


def spawn_timer(st, rid, seconds):
    """The rollback timer outlives the command and the agent: a transient systemd timer, else a detached process."""
    argv = [sys.executable, BIN, "--state", st.dir, "site", "rollback", "--id", rid]
    if os.path.isdir("/run/systemd/system") and shutil.which("systemd-run"):
        unit = f"anchormesh-site-rollback-{rid[:12]}"
        p = aj.run("systemd-run", "--quiet", "--collect", f"--unit={unit}", f"--on-active={seconds}s",
                   "--timer-property=AccuracySec=1s", *argv, check=False)
        if p.returncode == 0:
            return {"unit": unit}
    p = subprocess.Popen(argv + ["--after", str(seconds)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    return {"pid": p.pid}


def disarm_timer(rb):
    if rb.get("unit"):
        aj.run("systemctl", "stop", f"{rb['unit']}.timer", check=False)
    elif (type(rb.get("pid")) is int and rb["pid"] > 1 and hasattr(os, "pidfd_open")
          and hasattr(signal, "pidfd_send_signal")):
        # A saved PID may have been reused after a crash or reboot. Without
        # a verified pidfd let the timer wake and reject its stale change ID.
        try:
            fd = os.pidfd_open(rb["pid"])
            try:
                with open(f'/proc/{rb["pid"]}/cmdline', "rb") as fh:
                    argv = fh.read().split(b"\0")
                if (len(argv) == 11 and argv[1:3] == [os.fsencode(BIN), b"--state"]
                        and argv[4:] == [b"site", b"rollback", b"--id", os.fsencode(rb["id"]),
                                         b"--after", str(rb["rollback_s"]).encode(), b""]):
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
            finally:
                os.close(fd)
        except (OSError, ValueError, KeyError, TypeError):
            pass


def change(st, cfg, rollback_s, auto, log, write_site=True):
    """Arm the rollback timer, then apply the settings (site.json, filter, forwarding; transport and MTU by the carrier
    apply). Returns the rollback record."""
    rb0 = armed(st)
    if rb0 and write_site and rb0.get("by") == "agent":
        # the agent's own apply still waits for an anchor (e.g. the first round where UDP is closed): an operator's
        # change supersedes it — rolled back first, so the new change is armed over the state before it
        do_rollback(st, rb0["id"], log, "superseded")
    if armed(st):
        raise aj.JoinError("site_armed", 409)
    rid = secrets.token_hex(8)
    with st.locked():
        if armed(st):  # another writer may have acquired the lock first
            raise aj.JoinError("site_armed", 409)
        st.load()
        snap = snapshot(st)
        if write_site and auto and (cfg.get("direct") or (snap.get("site") or {}).get("direct")):
            raise aj.JoinError("site_bad", 400, k="direct", v="manual confirmation is required")
        st.write_json(os.path.join(RB_DIR, "snapshot.json"), snap)
        rb = {"id": rid, "deadline": int(time.time()) + rollback_s, "auto": bool(auto), "fp": fingerprint(cfg),
              "boot_id": _boot_id(), "until_ns": time.monotonic_ns() + rollback_s * 1_000_000_000,
              "rollback_s": rollback_s, "by": "operator" if write_site else "agent"}
        st.write_json(RB_FILE, rb)                 # armed before anything changes
        rb.update(spawn_timer(st, rid, rollback_s))
        st.write_json(RB_FILE, rb)
        if write_site:
            st.write_json(SITE_FILE, {k: v for k, v in cfg.items() if v != DEFAULTS[k]})
        try:
            apply_filter(st, cfg)
            ad.claim(st, cfg.get("direct"))
        except aj.JoinError as e:
            log(T("site.apply_failed", err=e))
            do_rollback_locked(st, rid, log, "failed")
            raise
        apply_forward(cfg, log)
        st.write_json(APPLIED, applied_rec(st, rb["fp"]))
        reconcile_wss(st, cfg, log)                # local WSS ports first: the carrier endpoints point at them
        aj.apply_wg(st)
    log(T("site.armed", s=rollback_s, mode=T("site.auto") if auto else T("site.manual")))
    return rb


def confirm(st, log, rid=None, automatic=False):
    with st.locked():
        rb = armed(st)
        if not rb:
            # A concurrent agent may already have confirmed this CLI change.
            return bool(automatic and rid and (st.read_json(APPLIED, {}) or {}).get("confirmed") == rid)
        if (rid is not None and rb["id"] != rid) or _remaining(rb) <= 0:
            return False
        if automatic and (not rid or not rb.get("auto")):
            return False
        applied = st.read_json(APPLIED, {}) or {}
        if applied.get("fp") != rb["fp"]:
            return False
        st.write_json(APPLIED, dict(applied, confirmed=rb["id"]))
        shutil.rmtree(st.p(RB_DIR), ignore_errors=True)
        if os.path.isfile(st.p(ROLLED)):
            os.remove(st.p(ROLLED))
    disarm_timer(rb)
    log(T("site.confirmed"))
    return True


def do_rollback(st, rid, log, why="timer"):
    with st.locked():
        st.load()
        return do_rollback_locked(st, rid, log, why)


def do_rollback_locked(st, rid, log, why):
    rb = armed(st)
    if not rb or (rid and rb["id"] != rid):
        return False
    snap = st.read_json(os.path.join(RB_DIR, "snapshot.json"), {}) or {}
    for f in (SITE_FILE, APPLIED):
        prev = snap.get("site" if f == SITE_FILE else "applied")
        if prev is None:
            if os.path.isfile(st.p(f)):
                os.remove(st.p(f))
        else:
            st.write_json(f, prev)
    ad.restore(st, (snap.get("site") or {}).get("direct"))
    if snap.get("openwrt"):
        fw = os.path.join(ROOT, "etc/config/firewall")
        if snap.get("firewall") is not None:
            with open(fw + ".anchormesh-tmp", "w", encoding="utf-8") as fh:
                fh.write(snap["firewall"])
            os.replace(fw + ".anchormesh-tmp", fw)
            fw4_reload(check=False)
    elif shutil.which("nft"):
        aj.run("nft", "delete", "table", "inet", TABLE, check=False)
        if snap.get("nft"):
            aj.run("nft", "-f", "-", inp=snap["nft"], check=False)
    if snap.get("ip_forward") is not None and read_forward() != snap["ip_forward"]:
        write_forward(snap["ip_forward"])
    st.write_json(ROLLED, {"fp": rb["fp"], "ts": int(time.time()), "why": why})
    shutil.rmtree(st.p(RB_DIR), ignore_errors=True)
    if why in ("failed", "manual", "superseded"):   # the timer itself (or a lost one) needs no disarming
        disarm_timer(rb)
    reconcile_wss(st, load_cfg(st), log)          # transport and MTU of the restored site.json
    aj.apply_wg(st)
    log(T("site.rolled_back", why=why))
    return True


# ------------------------------------------------------------------------------------------------ agent rounds
def refresh_policy(st, log):
    """Apply synced grants only to an already committed local configuration."""
    if st.role != "site":
        return
    with st.locked():
        st.load()
        rec = st.read_json(APPLIED, {}) or {}
        if rec.get("pfp") == ap.site_fp(st) or armed(st):
            return
        cfg = load_cfg(st)
        fp = fingerprint(cfg)
        if rec.get("fp") != fp:
            return
        apply_filter(st, cfg)
        st.write_json(APPLIED, applied_rec(st, fp))
        log(T("site.policy_applied", allow=", ".join(ap.site_allow(st)) or "-"))


def round_begin(st, log):
    """Before the carrier apply: a timer lost by a reboot — roll back; new settings (or the first round) — apply under
    an auto-confirm rollback; applied ones — repaired when the filter is gone; WSS clients kept running."""
    if st.role != "site":
        return
    rb = armed(st)
    if rb and _remaining(rb) <= (0 if "boot_id" in rb or "until_ns" in rb else -LATE_S):
        do_rollback(st, rb["id"], log, "late")
    try:
        cfg = load_cfg(st)
    except aj.JoinError as e:
        log(str(e))
        return
    fp = fingerprint(cfg)
    arec = st.read_json(APPLIED, {}) or {}
    applied = arec.get("fp")
    rolled = st.read_json(ROLLED, {}) or {}
    try:
        if applied != fp and not armed(st):
            if rolled.get("fp") == fp:
                if not rolled.get("told"):
                    log(T("site.not_retried"))
                    st.write_json(ROLLED, dict(rolled, told=True))
            else:
                change(st, cfg, cfg["rollback_s"], True, log, write_site=False)
        elif applied == fp:
            if not filter_present():
                apply_filter(st, cfg)
                st.write_json(APPLIED, applied_rec(st, fp))
                log(T("site.filter_repaired"))
            elif arec.get("pfp") != ap.site_fp(st):
                refresh_policy(st, log)
            apply_forward(cfg, log)
    except aj.JoinError as e:
        log(T("site.apply_failed", err=e))
    reconcile_wss(st, cfg, log)


WSS_STALE_ROUNDS = 3  # rounds in a row an anchor carried over WSS does not answer before its client is started anew
_WSS_SILENT = {}


def restart_stale_wss(st, reach, log):
    """A wstunnel client keeps its tunnel to the address it resolved (UDP inside it never times out): an anchor that
    moved to a new address under the same name, or a TCP path that died silently, leaves the client alive and the
    carrier dead. An anchor carried over WSS that does not answer WSS_STALE_ROUNDS rounds in a row gets its client
    stopped; reconcile_wss of the next round starts it again (the name resolved again, a new connection)."""
    d = st.p(WSS_DIR)
    for name, ok in (reach or {}).items():
        key = (st.dir, name)
        f = os.path.join(d, name + ".json")
        if ok or not os.path.isfile(f):
            _WSS_SILENT.pop(key, None)
            continue
        n = _WSS_SILENT.get(key, 0) + 1
        _WSS_SILENT[key] = n
        if n < WSS_STALE_ROUNDS:
            continue
        rec = st.read_json(os.path.join(WSS_DIR, name + ".json"), {}) or {}
        if rec.get("pid") and alive(rec["pid"], rec.get("argv", [])):
            stop_pid(rec["pid"])
        os.remove(f)
        _WSS_SILENT.pop(key, None)
        log(T("site.wss_restarted", anchor=name, n=n))


UDP_HINT_ROUNDS = 5   # rounds in a row with no anchor answering over UDP before the agent names the WSS way out
_SILENT = {}


def round_end(st, reach, log, pending=None):
    """After the probe: an auto-confirm change is confirmed once an anchor answers over the carrier. On UDP with no
    anchor answering for UDP_HINT_ROUNDS rounds while some anchor has a WSS door — said once: UDP may be closed in
    this network, the carrier can go inside WSS (`anchormesh site --transport wss`)."""
    if st.role != "site":
        return
    if pending and pending.get("auto") and any(v is True for v in (reach or {}).values()):
        confirm(st, log, pending["id"], automatic=True)
    # A missing probe is neither a positive confirmation nor proof of a dead WSS client.
    restart_stale_wss(st, {k: v for k, v in (reach or {}).items() if v is not None}, log)
    if None in (reach or {}).values():
        return
    if any(v for v in (reach or {}).values()):
        _SILENT.pop(st.dir, None)
        return
    n = _SILENT.get(st.dir, 0) + 1
    _SILENT[st.dir] = n
    try:
        udp = load_cfg(st)["transport"] == "udp"
    except aj.JoinError:
        return
    doors = sorted(a["name"] for a in at.effective(st) if a.get("wss"))
    if n == UDP_HINT_ROUNDS and udp and doors:
        log(T("site.udp_hint", n=n, doors=", ".join(doors)))


def state(st):
    cfg = load_cfg(st)
    rb = armed(st)
    return {"settings": cfg, "mtu": mtu(cfg), "fp": fingerprint(cfg),
            "applied": (st.read_json(APPLIED, {}) or {}).get("fp") == fingerprint(cfg),
            "filter": filter_present(), "platform": "openwrt" if is_openwrt() else "linux",
            "armed": {"id": rb["id"], "deadline_s": int(_remaining(rb)), "auto": rb["auto"]} if rb else None,
            "rolled_back": st.read_json(ROLLED), "wss": st.read_json(WSS_PORTS, {}) or {},
            "direct": ad.status(st),
            "policy_in": st.cluster.get("policy_in") or {"rev": None, "allow": []}, "allow_effective": allow_eff(st, cfg)}
