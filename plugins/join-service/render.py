"""join-service: the join endpoint of an anchor behind the door :443 and `anchormesh serve` as an unprivileged unit.

Row field (namespace `join`, written by `anchormesh up`):

    "join": {"user": "anchormesh", "state": "/etc/anchormesh", "exec": "/opt/anchormesh/bin/anchormesh",
             "public_listen": "127.0.0.1:7947", "member_port": 7946, "prefix": "/anchormesh",
             "rate_per_min": 6, "burst": 5, "conns": 4}

- door: `location = <prefix>/v1/join` in the door vhost — POST only, at most `rate_per_min` requests a minute per client
  address (`burst` above it), `conns` connections per address, body <= 16 KiB, proxied to `public_listen`
  (loopback). There is no other public way to the service: the core filter (policy drop) never opens `member_port` or
  the public listener outside.
- unit `anchormesh-serve.service`: user `user` (system user, no shell; created by the install hook, the state directory
  is handed to it), CAP_NET_ADMIN only (it keeps the carrier peers to the member list), read-only system, `state` the
  only writable path. Listeners: `public_listen` (join only) and <carrier address>:<member_port> (member endpoints only).
- filter: `iifname <carrier> ip daddr <carrier address> tcp dport <member_port> accept` — members reach the member
  endpoints over the carrier, nobody reaches them from the uplink.
- eye: the unit is active, the door answers the join path (an empty POST is refused by the service with 400), the
  member listener accepts TCP on the carrier address.
- `carrier` {wg_if, address, listen_port} (optional): a cluster next to a core that keeps its own carrier (a host whose
  row is not written by `up`): the rules above name this interface and address instead of the row carrier, and its
  WireGuard port is opened (anchor <-> anchor). `serve` keeps the interface itself (`init`/`join` made it). The state
  directory need not exist before the apply: the install hook makes it, and starts the service only when the product
  (`exec`) and the cluster state (`cluster.json`) are on the node (CONTRACT §7.7, "The join service in the bundle").
  Its own interface, a range outside the core carrier, a port other than the core carrier's; `site_links.prefix` of
  that interface.
Without the field the plugin renders nothing.
"""
import ipaddress
import json
import re

import anchor_core as ac
import anchor_version as av
from anchor_i18n import T

KEYS = {"user", "state", "exec", "public_listen", "member_port", "prefix", "rate_per_min", "burst", "conns",
        "site_links", "carrier"}
CARRIER_KEYS = {"wg_if", "address", "listen_port"}
IF_RE = re.compile(r"^[a-z][a-z0-9_-]{0,9}$")
DOOR_DEST = "/etc/nginx/sites-available/anchor-core.conf"
UNIT = "anchormesh-serve.service"
UNIT_DEST = f"/etc/systemd/system/{UNIT}"
BODY_MAX = "16k"
DEFAULTS = {"user": "anchormesh", "state": "/etc/anchormesh", "public_listen": "127.0.0.1:7947", "member_port": 7946,
            "prefix": "/anchormesh", "rate_per_min": 6, "burst": 5, "conns": 4}


def conf(node):
    j = node.get("join")
    if not isinstance(j, dict):
        return None
    return dict(DEFAULTS, **j)


BABEL_PORT = 6696
LINK_PREFIX_RE = re.compile(r"^[a-z][a-z0-9-]{0,9}l$")


def site_links_errors(sl):
    if sl is None:
        return []
    port = lambda x: isinstance(x, int) and not isinstance(x, bool) and 1024 <= x <= 65535
    ok = (isinstance(sl, dict) and {"prefix", "ports"} <= set(sl) <= {"prefix", "ports", "babel_port"}
          and isinstance(sl["prefix"], str)
          and LINK_PREFIX_RE.match(sl["prefix"]) and isinstance(sl["ports"], list) and len(sl["ports"]) == 2
          and all(port(x) for x in sl["ports"]) and sl["ports"][0] <= sl["ports"][1]
          # a cluster on its own Babel port (`init --babel-port`, written by `up`), outside the link ports
          and ("babel_port" not in sl or (port(sl["babel_port"])
                                          and not sl["ports"][0] <= sl["babel_port"] <= sl["ports"][1])))
    return [] if ok else [T("join_service.err.site_links")]


def carrier(node):
    """The carrier of the cluster on this host: `join.carrier` (a cluster next to a core that keeps its own carrier —
    interface, address and WireGuard port of the cluster, kept by `serve` itself) or else the carrier of the row (the
    row written by `anchormesh up`, where the core carrier is the cluster carrier)."""
    jc = (node.get("join") or {}).get("carrier")
    return jc if isinstance(jc, dict) else node["carrier"]


def carrier_ip(node):
    return str(ipaddress.IPv4Interface(carrier(node)["address"]).ip)


def carrier_errors(node, jc):
    """join.carrier: its own interface, address and port — not the core carrier's, not its links, not its port."""
    port = lambda x: isinstance(x, int) and not isinstance(x, bool) and 1024 <= x <= 65535
    c = node.get("carrier", {})
    try:
        own = ipaddress.IPv4Interface(str(jc.get("address"))) if isinstance(jc, dict) else None
        core = ipaddress.IPv4Interface(str(c.get("address")))
    except ValueError:
        own = core = None
    core_ifs = {c.get("wg_if")} | {lk.get("wg_if") for lk in c.get("links", []) if isinstance(lk, dict)}
    ok = (isinstance(jc, dict) and set(jc) == CARRIER_KEYS and isinstance(jc["wg_if"], str)
          and IF_RE.match(jc["wg_if"]) and jc["wg_if"] not in core_ifs and own is not None and core is not None
          and not own.network.overlaps(core.network) and port(jc["listen_port"])
          and jc["listen_port"] != c.get("listen_port"))
    if ok and isinstance((node.get("join") or {}).get("site_links"), dict):
        sl = node["join"]["site_links"]
        ok = (isinstance(sl.get("prefix"), str) and sl["prefix"].startswith(jc["wg_if"][:9])
              and not str(c.get("wg_if", "")).startswith(sl["prefix"]))
    return [] if ok else [T("join_service.err.carrier")]


def validate(node, ctx):
    if "join" not in node:
        return []
    j = node["join"]
    if not isinstance(j, dict):
        return [T("join_service.err.obj")]
    err = [T("join_service.err.field", field=repr(k), keys=", ".join(sorted(KEYS))) for k in sorted(set(j) - KEYS)]
    j = conf(node)
    err += site_links_errors(j.get("site_links"))
    if "carrier" in j:
        err += carrier_errors(node, j["carrier"])
    if not re.match(r"^[a-z_][a-z0-9_-]{1,30}$", str(j["user"])) or j["user"] == "root":
        err.append(T("join_service.err.user"))
    for k in ("state", "exec"):
        v = str(j.get(k, ""))
        if not v.startswith("/") or v.startswith(("/root/", "/home/")) or not re.match(r"^[A-Za-z0-9_./-]+$", v):
            err.append(T("join_service.err.path", key=k))
    try:
        h, p = ac.hostport(str(j["public_listen"]))
    except ValueError:
        h, p = "", 0
    if h != "127.0.0.1" or not 1024 <= p <= 65535:
        err.append(T("join_service.err.public_listen"))
    else:
        ctx.take("tcp", p, T("join_service.who.public"))
    mp = j["member_port"]
    if not isinstance(mp, int) or not 1024 <= mp <= 65535:
        err.append(T("join_service.err.member_port"))
    else:
        ctx.take("tcp", mp, T("join_service.who.member"))
    if not re.match(r"^/[a-z0-9-]{1,32}$", str(j["prefix"])):
        err.append(T("join_service.err.prefix"))
    for k in ("rate_per_min", "burst", "conns"):
        if not isinstance(j[k], int) or not 1 <= j[k] <= 600:
            err.append(T("join_service.err.limit", key=k))
    return err


def transform(dest, text, node):
    """The join location goes into the door vhost before its catch-all `location /` (404); the limit zones — at the top
    of the file (http context)."""
    j = conf(node)
    if dest != DOOR_DEST or not j:
        return text
    tail = "    location / {\n        return 404;\n    }\n"
    if tail not in text or "\nserver {\n" not in text:
        raise ac.NodeError(T("join_service.err.no_door"))
    zones = (f"{T('join_service.nginx.zones')}\n"
             f"limit_req_zone $binary_remote_addr zone=anchormesh_join:1m rate={j['rate_per_min']}r/m;\n"
             f"limit_conn_zone $binary_remote_addr zone=anchormesh_join_conn:1m;\n")
    loc = (f"    {T('join_service.nginx.location')}\n"
           f"    location = {j['prefix']}/v1/join {{\n"
           "        limit_except POST { deny all; }\n"
           f"        limit_req zone=anchormesh_join burst={j['burst']} nodelay;\n"
           "        limit_req_status 429;\n"
           f"        limit_conn anchormesh_join_conn {j['conns']};\n"
           "        limit_conn_status 429;\n"
           f"        client_max_body_size {BODY_MAX};\n"
           "        proxy_set_header X-Real-IP $remote_addr;\n"
           "        proxy_set_header Host $host;\n"
           "        proxy_connect_timeout 5s;\n"
           "        proxy_read_timeout 60s;\n"
           f"        proxy_pass http://{j['public_listen']}/v1/join;\n"
           "    }\n\n")
    text = text.replace("\nserver {\n", "\n" + zones + "server {\n", 1)
    return text.replace(tail, loc + tail, 1)


def unit(node):
    j = conf(node)
    wg = node["carrier"]["wg_if"]   # the core carrier unit: with join.carrier the cluster interface is serve's own
    return "\n".join([
        T("join_service.unit.head", node=node["name"]),
        "[Unit]",
        f"Description={T('join_service.unit.desc')}",
        f"After=network-online.target wg-quick@{wg}.service nginx.service",
        f"Wants=network-online.target wg-quick@{wg}.service",
        "",
        "[Service]",
        f"User={j['user']}",
        f"Group={j['user']}",
        f"ExecStart=/usr/bin/python3 -I {j['exec']} --state {j['state']} serve --public {j['public_listen']} "
        f"--member-port {j['member_port']}",
        "AmbientCapabilities=CAP_NET_ADMIN",
        "CapabilityBoundingSet=CAP_NET_ADMIN",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        f"ReadWritePaths={j['state']}",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX",
        "LockPersonality=yes",
        "UMask=0077",
        "Restart=always",
        "RestartSec=5",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
    ]) + "\n"


def files(node, ctx):
    if not conf(node):
        return []
    return [("join-service", UNIT_DEST, unit(node), "0644")]


def env(node):
    j = conf(node)
    if not j:
        return {}
    return {"JOIN_USER": j["user"], "JOIN_STATE": j["state"], "JOIN_PUBLIC": j["public_listen"],
            "JOIN_MEMBER": f"{carrier_ip(node)}:{j['member_port']}", "JOIN_PREFIX": j["prefix"]}


def nft(node):
    j = conf(node)
    if not j:
        return {}
    c = carrier(node)
    r = {"input": [f'\t\tiifname "{c["wg_if"]}" ip daddr {carrier_ip(node)} tcp dport {j["member_port"]} accept '
                   f'comment "{T("join_service.nft.member")}"']}
    if "carrier" in j:   # the cluster carrier next to the core: its WireGuard port (anchor <-> anchor) — the core
        # filter opens only the ports of its own carrier
        r["input"].append(f'\t\tudp dport {c["listen_port"]} accept comment "{T("join_service.nft.carrier_port")}"')
    sl = j.get("site_links")
    if sl:   # babel cluster: the links of sites (kept by `serve`, also of sites that join after `up`)
        w, (lo, hi) = f'"{sl["prefix"]}*"', sl["ports"]
        r["input"] += [f'\t\tudp dport {lo}-{hi} accept comment "{T("join_service.nft.link_ports")}"',
                       f'\t\tiifname {w} udp dport {sl.get("babel_port", BABEL_PORT)} accept comment "{T("join_service.nft.link_babel")}"',
                       f'\t\tiifname {w} ip daddr {carrier_ip(node)} tcp dport {j["member_port"]} accept '
                       f'comment "{T("join_service.nft.member")}"']
        fl = ac.flow(node)
        if fl:   # the probe "data flows" from the sites on their own links (carrier-flow opens the carrier interfaces)
            r["input"].append(f'\t\tiifname {w} ip daddr {carrier_ip(node)} tcp dport {fl["port"]} accept '
                              f'comment "{T("join_service.nft.link_flow")}"')
        # site <-> site through this anchor: WireGuard of each link lets in only that site's addresses and sends to
        # a link only what its peer owns, so the wildcard pair is not wider than the member list
        r["forward"] = [f'\t\tiifname {w} oifname {w} accept comment "{T("join_service.nft.link_transit")}"']
    else:    # static cluster: site <-> site through the via anchor on the one carrier interface
        r["forward"] = [f'\t\tiifname "{c["wg_if"]}" oifname "{c["wg_if"]}" accept '
                        f'comment "{T("join_service.nft.carrier_transit")}"']
    # what of this transit is open is the cluster policy between sites (table inet anchormesh_policy, kept by serve)
    return r


def eye_checks(node, checks):
    j = conf(node)
    if not j:
        return checks
    tls_name = node.get("tls", {}).get("name", node["host"])
    url = f"https://{tls_name}{j['prefix']}/v1/join"
    # the probe speaks the protocol of this build, as a joining node does: an anchor with the probe "data flows"
    # answers a request without the header (protocol 1) 426 wrap_old before the service reads it
    probe = ("c=$(curl -sk -m 10 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' "
             f"-H '{av.HDR_PROTO}: {av.PROTO}' "
             f"--data '{{}}' --resolve {tls_name}:443:127.0.0.1 {url}); [ \"$c\" = 400 ] || "
             "{ echo \"door join: HTTP $c (want 400 from the service)\"; exit 1; }")
    add = [{"group": "join", "name": "serve", "kind": "systemd", "unit": UNIT},
           {"group": "join", "name": "door-join", "kind": "cmd", "argv": ["bash", "-c", probe]},
           {"group": "join", "name": "member-listener", "kind": "cmd", "argv": [
               "bash", "-c", "exec 3<>/dev/tcp/%s/%d" % (carrier_ip(node), j["member_port"])]}]
    return checks + add
