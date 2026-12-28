"""host-roles: services that live on the anchor host besides the core, passed by the core firewall explicitly.

The base chains of the core firewall have policy drop and cut a packet regardless of other tables, so a service that
was on the host before the core (a VPN endpoint, a tunnel, a monitoring agent...) is listed in the row:

    "host_roles": [{"name": "vpn", "about": "...",
                    "input": [{"proto": "udp", "port": 51820}, {"iif": "wg0"}, {"proto": "tcp", "port": "4000-4010",
                              "saddr": ["192.0.2.0/24"]}],
                    "forward": [{"iif": "wg0", "oif": "eth0"}, {"iif": "eth0", "oif": "wg0", "established": true}]}]

Rules go to the end of the core input/forward chains (after the isolation rules). The validator rejects core ports,
the isolation veth, carrier interfaces, the whole input of the uplink/lo and the service channel. Without the field
the firewall is unchanged.
"""
import ipaddress
import re

import anchor_core as ac
from anchor_i18n import T

KEYS = {"name", "about", "input", "forward"}
IN_KEYS = {"proto", "port", "saddr", "iif"}
FW_KEYS = {"iif", "oif", "established", "saddr", "daddr", "hairpin"}
HOST_IF_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,14}$")   # foreign host interfaces may contain "_"


def roles(node):
    return node.get("host_roles", [])


def port_range(p):
    """Role port: a number or "A-B". Returns (lo, hi) or None."""
    if isinstance(p, int) and not isinstance(p, bool):
        lo = hi = p
    elif isinstance(p, str) and re.match(r"^\d{1,5}-\d{1,5}$", p):
        lo, hi = map(int, p.split("-"))
        if lo >= hi:
            return None
    else:
        return None
    return (lo, hi) if 1 <= lo <= hi <= 65535 else None


def nets(v, v6=False):
    """IPv4 networks; with v6 — also one family of IPv6 networks (not mixed). None on error."""
    if not isinstance(v, list) or not v:
        return None
    try:
        r = [ipaddress.ip_network(a) if v6 else ipaddress.IPv4Network(a) for a in v]
    except (ValueError, TypeError):
        return None
    if len({x.version for x in r}) != 1:
        return None
    return [str(x) for x in r]


def family(addrs):
    return "ip6" if ":" in addrs[0] else "ip"


def validate(node, ctx):
    """Errors of host_roles; role ports are taken in the core port tables (a core port is an error)."""
    hr = node.get("host_roles")
    if hr is None:
        return []
    if not isinstance(hr, list):
        return [T("host_roles.err.list")]
    err = []
    e = err.append
    vh, vn = f"vh-{node['isolation'].get('netns', '')}", f"vn-{node['isolation'].get('netns', '')}"
    core_ifs = set(ac.carrier_ifs(node))
    svc_if = (node.get("service") or {}).get("wg_if")
    up = node["uplink"]
    names = set()

    def iface(who, i, inp=False):
        if not isinstance(i, str) or not HOST_IF_RE.match(i):
            e(T("host_roles.err.iface", who=who, iface=repr(i)))
        elif i in (vh, vn):
            e(T("host_roles.err.veth", who=who, iface=i))
        elif i in core_ifs:
            e(T("host_roles.err.carrier", who=who, iface=i))
        elif inp and i in (up, "lo"):
            e(T("host_roles.err.whole_input", who=who, iface=i))
        elif inp and i == svc_if:
            e(T("host_roles.err.service", who=who, iface=i))

    for k, r in enumerate(hr):
        if not isinstance(r, dict):
            e(T("host_roles.err.object", who=f"host_roles[{k}]"))
            continue
        who = f"host_roles[{r.get('name', k)}]"
        if not ac.NAME_RE.match(str(r.get("name", ""))):
            e(T("host_roles.err.name", who=who))
        elif r["name"] in names:
            e(T("host_roles.err.name_dup", who=who))
        names.add(r.get("name"))
        for x in sorted(set(r) - KEYS):
            if not x.startswith("_"):
                e(T("host_roles.err.field", who=who, field=repr(x), keys=", ".join(sorted(KEYS))))
        if not r.get("input") and not r.get("forward"):
            e(T("host_roles.err.empty", who=who))
        for j, it in enumerate(r.get("input", []) if isinstance(r.get("input", []), list) else [None]):
            w = f"{who}.input[{j}]"
            if not isinstance(it, dict):
                e(T("host_roles.err.object", who=w))
                continue
            for x in sorted(set(it) - IN_KEYS):
                if not x.startswith("_"):
                    e(T("host_roles.err.field_short", who=w, field=repr(x)))
            if "iif" in it:
                if set(it) & {"proto", "port", "saddr"}:
                    e(T("host_roles.err.iif_alone", who=w))
                iface(w, it["iif"], inp=True)
                continue
            if it.get("proto") not in ("tcp", "udp"):
                e(T("host_roles.err.proto", who=w, proto=repr(it.get("proto"))))
                continue
            pr = port_range(it.get("port"))
            if pr is None:
                e(T("host_roles.err.port", who=w, port=repr(it.get("port"))))
                continue
            if "saddr" in it and nets(it["saddr"], v6=True) is None:
                e(T("host_roles.err.saddr", who=w))
            tbl = ctx.ports[it["proto"]]
            for p in range(pr[0], pr[1] + 1):
                busy = tbl.get(p) or (ctx.ports["local"].get(p) if it["proto"] == "udp" else None)
                if busy:
                    e(T("host_roles.err.core_port", who=w, proto=it["proto"], port=p, busy=busy))
                    break
            for p in range(pr[0], pr[1] + 1):
                tbl.setdefault(p, who)
        for j, it in enumerate(r.get("forward", []) if isinstance(r.get("forward", []), list) else [None]):
            w = f"{who}.forward[{j}]"
            if not isinstance(it, dict):
                e(T("host_roles.err.object", who=w))
                continue
            for x in sorted(set(it) - FW_KEYS):
                if not x.startswith("_"):
                    e(T("host_roles.err.field_short", who=w, field=repr(x)))
            iface(w, it.get("iif"))
            iface(w, it.get("oif"))
            if "hairpin" in it and not isinstance(it["hairpin"], bool):
                e(T("host_roles.err.hairpin", who=w))
            # iif == oif is a typo, unless the role says so: a hub forwards between the peers of one WG interface
            if it.get("iif") == it.get("oif") and not it.get("hairpin"):
                e(T("host_roles.err.same_if", who=w))
            if it.get("hairpin") and it.get("iif") != it.get("oif"):
                e(T("host_roles.err.hairpin", who=w))
            if "established" in it and not isinstance(it["established"], bool):
                e(T("host_roles.err.established", who=w))
            for a in ("saddr", "daddr"):
                if a in it and nets(it[a]) is None:
                    e(T("host_roles.err.addrs", who=w, field=a))
    return err


def nft(node):
    """Input and forward rules of the core firewall (empty without the field)."""
    inp, fwd = [], []
    for r in roles(node):
        cm = 'comment "' + T("host_roles.nft.comment", name=r["name"]) + '"'
        for it in r.get("input", []):
            if "iif" in it:
                inp.append(f'\t\tiifname "{it["iif"]}" accept {cm}')
                continue
            lo, hi = port_range(it["port"])
            port = str(lo) if lo == hi else f"{lo}-{hi}"
            sn = nets(it["saddr"], v6=True) if it.get("saddr") else None
            sa = f' {family(sn)} saddr {{ {", ".join(sn)} }}' if sn else ""
            inp.append(f'\t\t{it["proto"]} dport {port}{sa} accept {cm}')
        for it in r.get("forward", []):
            m = f'iifname "{it["iif"]}" oifname "{it["oif"]}"'
            if it.get("saddr"):
                m += f' ip saddr {{ {", ".join(nets(it["saddr"]))} }}'
            if it.get("daddr"):
                m += f' ip daddr {{ {", ".join(nets(it["daddr"]))} }}'
            if it.get("established"):
                m += " ct state established,related"
            fwd.append(f"\t\t{m} accept {cm}")
    return {"input": inp, "forward": fwd}
