"""Prefer a provisioned WireGuard link for one pair of advertised IPv4 LANs."""
import ipaddress
import json
import re
import subprocess
import threading
import time

import anchor_join as aj
import anchor_policy as ap
import anchor_routing as ar

TABLE = 111
NFT = "anchormesh_direct"
OWNED = "direct-owned.json"
MARK = 0x40000000
INTERVAL = 0.75
RECOVER_S = 8
LEASE_S = 4
KEYS = ("wg", "lan", "local", "remote", "probe")
IFACE = re.compile(r"[a-zA-Z0-9_.-]{1,15}")


def validate(st, value):
    if value is None:
        return None
    try:
        if not isinstance(value, dict) or set(value) != set(KEYS):
            raise ValueError()
        wg, lan = (value[k] for k in ("wg", "lan"))
        if (wg == lan or any(not isinstance(i, str) or not IFACE.fullmatch(i) for i in (wg, lan))
                or wg == st.cluster["wg_if"] or wg.startswith(ar.link_prefix(st))):
            raise ValueError()
        local, remote = (ipaddress.IPv4Network(value[k]) for k in ("local", "remote"))
        probe = ipaddress.IPv4Address(value["probe"])
        if (local.overlaps(remote) or probe in local or probe in remote
                or probe in ipaddress.IPv4Network(st.cluster["cidr"])
                or not all(any(n.subnet_of(r) for r in aj.RFC1918) for n in (local, remote))
                or ar.mode(st) != "babel" or ar.route_table(st) in (None, TABLE)
                or not 1 < ar.prefix_rule_pref(st) < ar.RULE_PREF - 1):
            raise ValueError()
    except (TypeError, ValueError):
        raise aj.JoinError("site_bad", 400, k="direct", v=value)
    return dict(wg=wg, lan=lan, local=str(local), remote=str(remote), probe=str(probe))


def routing(st, d):
    pp = ar.prefix_rule_pref(st)
    selector = ["from", d["local"], "to", d["remote"], "iif", d["lan"]]
    return [
        ["pref", str(pp + 1), *selector, "unreachable"],
        ["pref", str(pp - 1), *selector, "fwmark", f"{MARK:#x}/{MARK:#x}", "lookup", str(TABLE)],
    ]


def rules_at(pref):
    return json.loads(aj.run("ip", "-j", "-4", "rule", "show", "pref", pref).stdout)


def route_rows():
    p = aj.run("ip", "-j", "-4", "route", "show", "table", str(TABLE), check=False)
    if p.returncode and "FIB table does not exist" in p.stderr:
        return []
    if p.returncode != 0:
        raise aj.JoinError("cmd_failed", 500, cmd="ip route show", err=p.stderr)
    return json.loads(p.stdout)


def valid_peer(d):
    p = aj.run("wg", "show", d["wg"], "allowed-ips", check=False)
    if p.returncode != 0 or len(p.stdout.splitlines()) != 1:
        return False
    nets = [ipaddress.ip_network(s) for s in p.stdout.replace(",", " ").split()[1:] if s != "(none)"]
    return any(n.version == 4 and ipaddress.IPv4Network(d["remote"]).subnet_of(n) for n in nets) and any(
        n.version == 4 and ipaddress.IPv4Address(d["probe"]) in n for n in nets)


def known(st, d):
    return d["local"] in st.self_member().get("prefixes", []) and d["remote"] in aj.site_routes(st)


def permitted(st, d):
    # Site allow overrides are not cluster grants. A reverse grant gives the other site its own incoming approval.
    return known(st, d) and d["remote"] in ap.site_allow(st)


def nft_text(st, d, allowed):
    local, remote, wg, lan = (d[k] for k in ("local", "remote", "wg", "lan"))
    carrier = ar.link_prefix(st) + "*"
    outbound = f'iifname "{lan}" ip saddr {local} ip daddr {remote}'
    inbound = f'ip saddr {remote} ip daddr {local}'
    guards = []
    for dev, label in ((wg, "direct"), (carrier, "reserve")):
        gate = " ip daddr @live" if label == "direct" else ""
        guards.append(f'  {outbound} oifname "{dev}"{gate} counter accept comment "out-{label}"')
        intake = f'{inbound} iifname "{dev}" oifname "{lan}"'
        guards.append(f'  {intake} ct state invalid drop')
        # An incoming grant authorizes initiation. Replies to locally initiated flows
        # must pass on either carrier, but an old original-direction tuple needs a current grant.
        guards.append(f'  {intake} ct direction reply ct state established,related counter accept')
        if allowed:
            guards.append(f'  {intake} counter accept comment "in-{label}"')
    return "\n".join([
        f"table inet {NFT}", f"delete table inet {NFT}", f"table inet {NFT} {{",
        " set live { type ipv4_addr; flags interval,timeout; }",
        " chain route {",
        "  type filter hook prerouting priority -1; policy accept;",
        f"  {outbound} meta mark set meta mark and {0xffffffff ^ MARK:#x}",
        f"  {outbound} ip daddr @live meta mark set meta mark or {MARK:#x}",
        " }",
        " chain forward {",
        "  type filter hook forward priority -15; policy accept;",
        f"  {outbound} meta mark set meta mark and {0xffffffff ^ MARK:#x}",
        *guards,
        f'  {outbound} counter drop comment "out-deny"',
        f'  {inbound} counter drop comment "in-deny"',
        " }",
        "}",
    ]) + "\n"


def load_nft(text):
    aj.run("nft", "-f", "-", inp=text)


def present():
    return aj.run("nft", "list", "table", "inet", NFT, check=False).returncode == 0


def set_gate(d, active):
    item = d["remote"]
    script = f"flush set inet {NFT} live\n"
    if active:
        script += f"add element inet {NFT} live {{ {item} timeout {LEASE_S}s }}\n"
    load_nft(script)


def release(st):
    rec = st.read_json(OWNED)
    if not rec:
        return
    d = rec["settings"]
    # Turn off selection before removing its rules. Never delete by priority or flush a routing table.
    for rule in reversed(rec["rules"]):
        aj.run("ip", "-4", "rule", "del", *rule, check=False)
    aj.run("ip", "-4", "route", "del", d["remote"], "dev", d["wg"], "table", str(TABLE), check=False)
    if present():
        aj.run("nft", "delete", "table", "inet", NFT)
    st.write_json(OWNED, None)


def claim(st, d, restoring=False):
    """Called under the site lock, with the site's existing rollback timer already armed."""
    rec = st.read_json(OWNED)
    if d is None:
        release(st)
        return
    rules = routing(st, d)
    if rec:
        if rec["settings"] == d and rec["rules"] == rules:
            ensure(st, rec)
            return
        raise aj.JoinError("site_bad", 400, k="direct", v="disable the existing link before replacing it")
    if not restoring and (not valid_peer(d) or not known(st, d)):
        raise aj.JoinError("site_bad", 400, k="direct", v="the WireGuard peer and both advertised LANs are required")
    if present() or route_rows() or any(rules_at(r[1]) for r in rules):
        raise aj.JoinError("site_bad", 400, k="direct", v="reserved nft table, route table or priorities are in use")
    rec = {"settings": d, "rules": rules}
    st.write_json(OWNED, rec)
    ensure(st, rec)


def ensure(st, rec):
    """Repair missing direct state, including after a reboot or recreation of the external WG interface."""
    d = rec["settings"]
    allowed = permitted(st, d)
    if rec.get("allowed") != allowed or not present():
        load_nft(nft_text(st, d, allowed))
        # Ensure the installed nft version can update the expiring gate before the change is confirmed.
        set_gate(d, False)
        st.write_json(OWNED, dict(rec, allowed=allowed))
    for rule in rec["rules"]:
        if not rules_at(rule[1]):
            aj.run("ip", "-4", "rule", "add", *rule)
    if not valid_peer(d):
        return False
    if not any(r.get("dst") == d["remote"] and r.get("dev") == d["wg"] for r in route_rows()):
        aj.run("ip", "-4", "route", "add", d["remote"], "dev", d["wg"], "table", str(TABLE))
    return known(st, d)


def restore(st, previous):
    rec = st.read_json(OWNED)
    if rec and (rec["settings"] != previous or rec["rules"] != routing(st, previous)):
        release(st)
    if previous is not None:
        claim(st, previous, restoring=True)


def probe(d):
    # A round trip explicitly bound to WG observes an outage in either UDP direction.
    try:
        p = subprocess.run(["ping", "-4", "-q", "-c", "1", "-W", "1", "-I", d["wg"], d["probe"]],
                           capture_output=True, timeout=2)
        return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def watch(directory, log):
    # Separate state instance: no serialisation on the anchor HTTP or keepalive timeouts.
    st = aj.State(directory)
    since, previous, enabled, error = None, None, False, None
    while True:
        time.sleep(INTERVAL)
        try:
            if not st.read_json(OWNED):
                since, previous, enabled, error = None, None, False, None
                continue
            with st.locked():
                st.load()
                rec = st.read_json(OWNED)
                if not rec:
                    continue
                ready = ensure(st, rec)
            d = rec["settings"]
            if d != previous:
                since, enabled = None, False
                previous = d
            good = ready and probe(d)
            now = time.monotonic()
            since = (since if since is not None else now) if good else None
            active = since is not None and now - since >= RECOVER_S
            with st.locked():
                current = st.read_json(OWNED)
                # An enable, removal or rollback can occur during a probe.
                if not current or current["settings"] != d or current["rules"] != rec["rules"]:
                    since, enabled = None, False
                    continue
                if active or enabled:
                    set_gate(d, active)
            if active != enabled:
                log(f"anchormesh direct {d['wg']}: {'direct' if active else 'reserve'}")
            enabled, error = active, None
        except (aj.JoinError, OSError, ValueError) as exc:
            since, enabled = None, False
            if str(exc) != error:
                error = str(exc)
                log(error)


def start(st, log):
    threading.Thread(target=watch, args=(st.dir, log), daemon=True).start()


def status(st):
    rec = st.read_json(OWNED)
    if not rec:
        return None
    result = aj.run("nft", "-j", "list", "set", "inet", NFT, "live", check=False)
    entries = json.loads(result.stdout)["nftables"] if result.returncode == 0 else []
    active = any(item.get("set", {}).get("elem") for item in entries)
    return {"path": "direct" if active else "reserve",
            "incoming_allowed": rec.get("allowed", False), "table": TABLE}
