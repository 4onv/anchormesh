"""anchor-core: node row -> install bundle of an anchor (render, schema check, plugins).

A node row is JSON from the operator's configuration repository. The core owns its fields (CORE_KEYS) and validates
only them; fields of a plugin live in its own namespace (`<plugin>.*`) and are skipped by the core. Secrets are
references `secret:<path>` relative to the node's secrets directory on the administrator's machine; they get into
the bundle only as 0600 files and never travel back from the node.
"""
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess

import anchor_i18n as i18n
from anchor_i18n import T

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
TPL = os.path.join(ROOT, "templates")
NODE_DIR = os.path.join(ROOT, "node")

CORE_KEYS = {"name", "host", "ssh", "public_ipv4", "uplink", "roles", "watchdog", "firewall", "tls", "carrier",
             "service", "revtun", "relays", "board", "gatus", "eye", "isolation", "plugins"}
CORE_RELAY_ROLES = {"revtun-relay"}
RELAY_MAXCONN = {"revtun-relay": 256}
HAPROXY = {"cto": "500ms", "retries": 6}
BABEL_PORT = 6696
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
IF_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
WGKEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")
# always cut off from the isolated namespace: private, special-purpose, CGNAT, link-local, multicast etc.
DENY4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
         "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
         "224.0.0.0/3"]


UNIT_RE = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
WSS_UNIT_DEFAULT, GATUS_UNIT_DEFAULT = "wstunnel-server", "gatus"


def wss_unit(node):
    """Unit of the carrier wstunnel (carrier.wss_unit): another name when the host already runs its own wstunnel-server."""
    return node["carrier"].get("wss_unit", WSS_UNIT_DEFAULT)


# ----------------------------------------------------------------------------------------- carrier wrapper (§10)
WRAP_CORE = ("udp", "wss")      # built-in kinds: bare WireGuard and the WSS door; any other kind comes from a plugin
WRAP_KIND_RE = re.compile(r"^[a-z][a-z0-9-]{1,20}$")
FLOW_MIN = 65536                # the probe "data flows" moves at least this much each way (a freeze after 16 KiB is seen)
FLOW_PLUGIN = "carrier-flow"   # shipped with the core; attached by itself when the row has carrier.flow
SITE_MTU_WRAP = {"udp": 1420, "wss": 1280}


def wrap_kind(node, block=None):
    """Wrapper kind of the main carrier (block None) or of a link: the explicit `wrap.kind`, else implied as before
    stage 1 — a link inherits the main carrier, the main carrier is `wss` with wss_only, otherwise `udp`."""
    c = node["carrier"]
    b = c if block is None else block
    w = b.get("wrap")
    if isinstance(w, dict) and w.get("kind"):
        return w["kind"]
    if block is not None and block is not c:
        return wrap_kind(node)
    return "wss" if c.get("wss_only") else "udp"


def wrap_explicit(block):
    w = block.get("wrap")
    return w.get("kind") if isinstance(w, dict) else None


def port_public(node, block=None):
    """Is the carrier WG port of the block open outside? Only for kind udp (§10 item 2). Without an explicit wrap the
    answer is the old one (wss_only), so an existing row renders the same."""
    c = node["carrier"]
    b = c if block is None else block
    if wrap_explicit(b) is None:
        return not c.get("wss_only")
    return wrap_explicit(b) == "udp"


def wrap_plugins(plugins):
    """{kind: plugin} of the loaded plugins that declare `carrier_kind` in plugin.json."""
    out = {}
    for p in plugins:
        k = p.get("carrier_kind")
        if k:
            out.setdefault(k, []).append(p)
    return out


def wrap_blocks(node, kind):
    """(key, block) of every carrier block (main, links) whose wrapper is `kind` — for a plugin of that kind."""
    c = node["carrier"]
    out = [("carrier", c)] if wrap_kind(node) == kind else []
    return out + [(f"carrier.links[{lk['name']}]", lk) for lk in c.get("links", []) if wrap_kind(node, lk) == kind]


def wrap_client(node, plugins=(), link=None):
    """Site side of the wrapper of an anchor block (§10 item 3): what a site needs to reach the carrier WG of the
    anchor. {"kind", "endpoint" (WG endpoint of the site: public for udp, else 127.0.0.1:<local> chosen by the site
    — "local"), "mtu", "packages", "anchor_port" (carrier WG port on the anchor), "flow" (probe target or None)} plus
    the kind's own fields. Secrets stay references. A plugin kind answers through its hook `carrier_client(node, block)`."""
    c = node["carrier"]
    b = c if link is None else next(lk for lk in c.get("links", []) if lk["name"] == link)
    k = wrap_kind(node, None if link is None else b)
    fl = flow_target(node)
    base = {"kind": k, "anchor_port": int(b["listen_port"]), "flow": fl}
    if k == "udp":
        return dict(base, endpoint=f"{node['public_ipv4']}:{b['listen_port']}", mtu=SITE_MTU_WRAP["udp"], packages=[])
    if k == "wss":
        tls = node.get("tls", {}).get("name", node["host"])
        return dict(base, endpoint="local", mtu=SITE_MTU_WRAP["wss"], packages=["wstunnel"],
                    url=f"wss://{tls}:443", path=c["path"], forward=f"127.0.0.1:{b['listen_port']}")
    ps = wrap_plugins(plugins).get(k)
    if not ps:
        raise NodeError(T("core.err.wrap_kind", k=k))
    f = getattr(ps[0].get("_mod"), "carrier_client", None)
    if f is None:
        raise NodeError(T("core.err.wrap_client", k=k, plugin=ps[0]["name"]))
    r = f(node, b)
    errs = wrap_client_errors(r)
    if errs:
        raise NodeError(f"{ps[0]['name']}.carrier_client: " + "; ".join(errs))
    return dict(base, **r, kind=k)


def wrap_client_errors(r):
    """The answer of a plugin `carrier_client` keeps the contract: local endpoint, inner MTU, packages."""
    e = []
    if not isinstance(r, dict):
        return ["not a dict"]
    if r.get("endpoint") not in ("local",) and not re.match(r"^127\.0\.0\.1:\d{1,5}$", str(r.get("endpoint"))):
        e.append("endpoint: 'local' or 127.0.0.1:<port> (datagrams go to a local endpoint of the site)")
    m = r.get("mtu")
    if isinstance(m, bool) or not isinstance(m, int) or not 1200 <= m <= 1420:
        e.append("mtu: inner MTU 1200..1420 (over TCP at most 1280)")
    elif r.get("over_tcp", True) and m > 1280:
        e.append("mtu: a wrapper over TCP — at most 1280")
    if not isinstance(r.get("packages", []), list):
        e.append("packages: list")
    return e


def flow(node):
    """carrier.flow — the probe "data flows" (§10 item 5): None or {"port", "bytes", "stall_s"}."""
    f = node["carrier"].get("flow")
    if not isinstance(f, dict):
        return None
    return {"port": int(f.get("port", 0)), "bytes": int(f.get("bytes", FLOW_MIN)), "stall_s": f.get("stall_s", 5)}


def flow_target(node):
    f = flow(node)
    if not f:
        return None
    return {"target": f"{ipaddress.IPv4Interface(node['carrier']['address']).ip}:{f['port']}",
            "bytes": f["bytes"], "stall_s": f["stall_s"],
            "argv": ["anchor-flow", "check", f"{ipaddress.IPv4Interface(node['carrier']['address']).ip}:{f['port']}",
                     "--bytes", str(f["bytes"]), "--stall", str(f["stall_s"])]}


def wrap_errors(node, plugins, take_tcp):
    """Schema of carrier.wrap / carrier.links[].wrap / carrier.flow and the plugin kinds (§10)."""
    e = []
    c = node["carrier"]
    kinds = wrap_plugins(plugins)
    for k, ps in kinds.items():
        if not WRAP_KIND_RE.match(k) or k in WRAP_CORE:
            e.append(T("core.err.wrap_plugin_kind", k=k, plugin=ps[0]["name"]))
        if len(ps) > 1:
            e.append(T("core.err.wrap_kind_twice", k=k, plugins=", ".join(p["name"] for p in ps)))
    blocks = [("carrier", c)] + [(f"carrier.links[{lk.get('name')}]", lk) for lk in c.get("links", [])]
    for key, b in blocks:
        if "wrap" not in b:
            continue
        w = b["wrap"]
        if not isinstance(w, dict) or not isinstance(w.get("kind"), str):
            e.append(T("core.err.wrap_shape", k=key))
            continue
        k = w["kind"]
        if k not in WRAP_CORE and k not in kinds:
            e.append(T("core.err.wrap_kind", k=f"{key}.wrap.kind {k!r}"))
        if set(w) - {"kind"}:
            e.append(T("core.err.wrap_fields", k=key, fields=", ".join(sorted(set(w) - {"kind"}))))
        if key == "carrier" and c.get("wss_only") is not None and c["wss_only"] != (k != "udp"):
            e.append(T("core.err.wrap_wss_only", k=k, v=c["wss_only"]))
    f = c.get("flow")
    if f is not None:
        if not isinstance(f, dict) or set(f) - {"port", "bytes", "stall_s"}:
            e.append(T("core.err.flow_shape"))
        else:
            p, n, st = f.get("port"), f.get("bytes", FLOW_MIN), f.get("stall_s", 5)
            if isinstance(p, bool) or not isinstance(p, int) or not 1024 <= p <= 65535:
                e.append(T("core.err.flow_port", v=p))
            else:
                take_tcp(p, T("core.who.flow"))
            if isinstance(n, bool) or not isinstance(n, int) or not FLOW_MIN <= n <= (4 << 20):
                e.append(T("core.err.flow_bytes", v=n, min=FLOW_MIN))
            if isinstance(st, bool) or not isinstance(st, (int, float)) or not 1 <= st <= 30:
                e.append(T("core.err.flow_stall", v=st))
    return e


def gatus_unit(node):
    """Unit (and state directory) of the anchor Gatus (gatus.unit): another name when the host already runs a Gatus."""
    return node["gatus"].get("unit", GATUS_UNIT_DEFAULT)


def has_board(node):
    """The pulse board is optional: `board` absent or null — the node runs without it (no board plane, no board
    checks of the eye, the board port stays closed); a present `board` renders byte for byte as before."""
    return bool(node.get("board"))


def board_url(node):
    """Base URL of the pulse board for the eye and Gatus (board.url): a host board may listen elsewhere than :port on 127.0.0.1."""
    return node["board"].get("url", f"https://127.0.0.1:{int(node['board'].get('port', 8447))}")


class NodeError(Exception):
    pass


# verify of an anchor: the node eye (all planes) and verify hooks of plugins. One text for both paths:
# `provision-anchor verify` runs it over ssh, `anchormesh verify` on the node itself.
VERIFY_SH = ("python3 -I /usr/local/lib/anchor-core/anchor-eye run; rc=$?; "
             "for h in /usr/local/lib/anchor-core/plugins/*/hooks/verify.d/*; do [ -x \"$h\" ] || continue; "
             "echo \"== verify $h\"; ANCHOR_NODE_JSON=/etc/anchor-core/node.json ANCHOR_NETNS=$(. /etc/anchor-core/env.sh; echo $NETNS) "
             "ANCHOR_EYE_D=/etc/anchor-core/eye.d ANCHOR_PLUGIN_DIR=${h%/hooks/verify.d/*} "
             "\"$h\" < /etc/anchor-core/node.json || rc=1; done; exit $rc")


def load_node(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ----------------------------------------------------------------------------------------- site settings and plugins
PLUGINS_DIR = os.path.join(ROOT, "plugins")
SITE_ENV = "ANCHOR_SITE"
SITE_DEFAULT = "~/.config/anchor-core/site"
PLUGIN_HOOKS = ("validate", "env", "packages", "transform", "files", "nft", "eye_checks")


def load_site(path=None):
    """Site settings directory (deployment-specific wording, plugins, defaults): --site, else $ANCHOR_SITE, else
    ~/.config/anchor-core/site if it exists. `ANCHOR_SITE=` (empty) — no site. Returns {} or site.json + _dir."""
    if path is None:
        path = os.environ.get(SITE_ENV)
        if path is None and os.path.isdir(os.path.expanduser(SITE_DEFAULT)):
            path = SITE_DEFAULT
    if not path:
        return {}
    d = os.path.realpath(os.path.expanduser(path))
    f = os.path.join(d, "site.json")
    if not os.path.isfile(f):
        raise NodeError(f"site settings: no {f}")
    with open(f, encoding="utf-8") as fh:
        site = json.load(fh)
    site["_dir"] = d
    return site


def plugin_dirs(site):
    """Where plugins are looked up by name: the site's plugins/ first, then the plugins shipped with the core."""
    return ([os.path.join(site["_dir"], "plugins")] if site.get("_dir") else []) + [PLUGINS_DIR]


def load_plugin(path):
    """plugin.json (+ its render module, if any) — CONTRACT §2, §8."""
    with open(os.path.join(path, "plugin.json"), encoding="utf-8") as f:
        m = json.load(f)
    m["_dir"] = os.path.realpath(path)
    if m.get("render"):
        spec = importlib.util.spec_from_file_location(f"anchor_plugin_{m['name'].replace('-', '_')}",
                                                      os.path.join(m["_dir"], m["render"]))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        m["_mod"] = mod
    return m


def find_plugin(name, site):
    for d in plugin_dirs(site):
        p = os.path.join(d, name)
        if os.path.isfile(os.path.join(p, "plugin.json")):
            return p
    return None


def resolve_plugins(node, explicit=(), site=None):
    """Plugins of a row: explicit directories (--plugin) plus the names listed in the row field `plugins`, looked up
    in the site's and the core's plugins/. A listed plugin that is not found is an error of check/render."""
    site = site or {}
    out = [load_plugin(d) for d in explicit]
    have = {p["name"] for p in out}
    names = list(node.get("plugins", [])) if isinstance(node.get("plugins"), list) else []
    if isinstance(node.get("carrier"), dict) and node["carrier"].get("flow") is not None and FLOW_PLUGIN not in names:
        names.append(FLOW_PLUGIN)   # the probe "data flows" (§10 item 5): its server, filter line, eye check, units
    for name in names:
        if name in have:
            continue
        d = find_plugin(name, site)
        if d:
            out.append(load_plugin(d))
            have.add(name)
    return out


def setup_locale(site=None, plugins=()):
    """Catalogs: core -> plugins -> site (the site overrides). Language — site.json `locale`, default en."""
    site = site or {}
    i18n.setup([ROOT] + [p["_dir"] for p in plugins] + ([site["_dir"]] if site.get("_dir") else []), site.get("locale"))


def hooks(plugins, name):
    """(plugin, function) for every plugin whose render module defines hook `name`."""
    for p in plugins:
        f = getattr(p.get("_mod"), name, None)
        if f:
            yield p, f


class Ctx:
    """What a plugin validator gets: the port tables of the core (tcp/udp — public, local — carrier behind wstunnel)
    and `take(proto, port, who)` (a taken port is an error)."""
    def __init__(self, ports, err):
        self.ports = ports
        self._err = err

    def take(self, proto, port, who):
        tbl = self.ports[proto]
        if port in tbl:
            self._err.append(T("core.err.port_busy", port=port, busy=tbl[port], who=who))
        tbl[port] = who


def hostport(s):
    host, _, port = s.rpartition(":")
    return host, int(port)


# ----------------------------------------------------------------------------------------- sshd: keepalive of the revtun receiver
SSHD_ALIVE_DEFAULT = "ClientAliveInterval 30\nClientAliveCountMax 4\n"


def sshd_client_alive_errors(ca):
    """revtun.client_alive: {interval: 5–300 s, count: 1–10}."""
    if not isinstance(ca, dict) or set(ca) - {"interval", "count"} or not all(
            isinstance(ca.get(k), int) and not isinstance(ca.get(k), bool) for k in ("interval", "count")) \
            or not 5 <= ca["interval"] <= 300 or not 1 <= ca["count"] <= 10:
        return T("core.err.client_alive", field="revtun.client_alive")
    return ""


def sshd_base(node):
    """10-anchor-core.conf. revtun.client_alive replaces the template's 30×4 keepalive: sshd takes the FIRST value,
    and 10-* is read before any later drop-in of the revtun receiver (which therefore cannot override it). Without
    the field the file is unchanged."""
    t = tpl("sshd-10-anchor-core.conf")
    ca = node["revtun"].get("client_alive")
    if not ca:
        return t
    if SSHD_ALIVE_DEFAULT not in t:
        raise NodeError(T("core.err.sshd_no_alive"))
    return t.replace(SSHD_ALIVE_DEFAULT, T("core.sshd.client_alive") + "\n"
                                         f"ClientAliveInterval {ca['interval']}\nClientAliveCountMax {ca['count']}\n", 1)


# ----------------------------------------------------------------------------------------- schema
def validate(node, namespaces=(), plugins=(), registry_fields=()):
    """Schema errors of the core (list of strings). Plugin fields (namespaces) and `_*` are not checked, registry
    fields of the site (site.json registry_fields — configuration marks the core does not need) are skipped. Plugin
    validators (plugins) check their own fields and take ports in the same tables."""
    err = []
    e = err.append
    namespaces = set(namespaces) | {p["namespace"] for p in plugins if p.get("namespace")}
    for k in node:
        if k.startswith("_") or k in CORE_KEYS or k in namespaces or k in registry_fields:
            continue
        # a foreign namespace (plugin not attached) is skipped; a scalar field outside the schema is a typo
        if not isinstance(node[k], dict):
            e(T("core.err.field_unknown", k=k))
    for k in ("name", "host", "ssh", "public_ipv4", "uplink", "carrier", "gatus", "eye", "isolation", "revtun"):
        if k not in node:
            e(T("core.err.field_missing", k=k))
    if err:
        return err
    if not NAME_RE.match(node["name"]):
        e(T("core.err.name", v=node["name"]))
    if not HOST_RE.match(node["host"]):
        e(T("core.err.host", v=node["host"]))
    if not re.match(r"^[a-z_][a-z0-9_-]*@" + re.escape(node["host"]) + "$", node["ssh"]):
        e(T("core.err.ssh", v=node["ssh"], host=node["host"]))
    try:
        ip = ipaddress.IPv4Address(node["public_ipv4"])
        if not ip.is_global:
            e(T("core.err.ipv4_not_public", ip=ip))
    except ValueError:
        e(T("core.err.ipv4_bad", v=node["public_ipv4"]))
    if not IF_RE.match(node["uplink"]):
        e(T("core.err.uplink", v=node["uplink"]))
    wd = node.get("watchdog", {}).get("device", "hw")
    if wd not in ("hw", "softdog"):
        e(f"watchdog.device {wd!r}: hw | softdog")
    tls = node.get("tls", {"mode": "self-signed", "name": node["host"]})
    if tls.get("mode") not in ("self-signed", "pushed"):
        e(f"tls.mode {tls.get('mode')!r}: self-signed | pushed")
    ports_tcp, ports_udp = {22: "ssh", 443: T("core.who.door")}, {}

    def take(tbl, port, who):
        if port in tbl:
            e(T("core.err.port_busy", port=port, busy=tbl[port], who=who))
        tbl[port] = who

    ports_local = {}   # carrier.wss_only: the carrier WG listens only behind wstunnel — the port is not public

    def wg_block(key, b, tbl=None):
        if not IF_RE.match(b.get("wg_if", "")):
            e(T("core.err.wg_if", block=key))
        try:
            ipaddress.IPv4Interface(b["address"])
        except (KeyError, ValueError):
            e(T("core.err.address", block=key))
        take(ports_udp if tbl is None else tbl, int(b.get("listen_port", 0)), f"{key} WG")
        if not str(b.get("private_key", "")).startswith("secret:"):
            e(T("core.err.private_key", block=key))
        for p in b.get("peers", []):
            if not WGKEY_RE.match(p.get("public_key", "")):
                e(T("core.err.peer_key", block=key, peer=p.get("name")))
            for a in p.get("allowed_ips", []):
                try:
                    ipaddress.ip_network(a)
                except ValueError:
                    e(f"{key}.peers[{p.get('name')}]: allowed_ips {a!r}")

    c = node["carrier"]
    if c.get("wss_only") not in (None, True, False):
        e(T("core.err.wss_only"))
    wg_block("carrier", c, None if port_public(node) else ports_local)
    if c.get("address6"):
        try:
            if not ipaddress.IPv6Interface(c["address6"]).ip.is_link_local:
                e(T("core.err.address6_ll"))
        except ValueError:
            e(T("core.err.address6_bad", v=c["address6"]))
    bb = c.get("babel")
    if bb is not None:
        if bb.get("mode") not in ("observe", "standby"):
            e(T("core.err.babel_mode", v=bb.get("mode")))
        if bb.get("mode") == "standby" or "standby" in bb:
            for x in babel_standby_errors(node):
                e(f"carrier.babel.standby: {x}")
        if not c.get("address6"):
            e(T("core.err.babel_need_ll"))
        for a in bb.get("announce", []):
            try:
                ipaddress.ip_network(a)
            except ValueError:
                e(T("core.err.babel_announce", v=a))
        for x in babel_host_ifs_errors(node):
            e(x)
        hs = bb.get("hello_s")
        if hs is not None and (isinstance(hs, bool) or not isinstance(hs, (int, float)) or not 0.1 <= hs <= 60):
            e(T("core.err.babel_hello", v=hs))
        bp = bb.get("port", BABEL_PORT)
        if isinstance(bp, bool) or not isinstance(bp, int) or not 1024 <= bp <= 65535:
            e(T("core.err.babel_port", v=bp))
            bp = BABEL_PORT
        take(ports_udp, bp, "Babel")
        lp = int(bb.get("local_port", 33123))
        take(ports_tcp, lp, T("core.who.babel_local"))
        tb = bb.get("table")
        if tb is not None and (isinstance(tb, bool) or not isinstance(tb, int) or not 1 <= tb <= 2**31 - 1
                               or tb in (253, 254, 255)):
            e(T("core.err.babel_table", v=tb))
    ifs = {c.get("wg_if")}
    for i, lk in enumerate(c.get("links", [])):
        k = f"carrier.links[{lk.get('name', i)}]"
        if not NAME_RE.match(lk.get("name", "")):
            e(T("core.err.link_name", k=k))
        if lk.get("wg_if") in ifs:
            e(T("core.err.link_if_busy", k=k, v=lk.get("wg_if")))
        ifs.add(lk.get("wg_if"))
        wg_block(k, dict(lk, private_key=lk.get("private_key", c.get("private_key"))),
                 (None if not c.get("wss_only") else ports_local) if wrap_explicit(lk) is None
                 else (None if port_public(node, lk) else ports_local))
        if len(lk.get("peers", [])) != 1:
            e(T("core.err.link_one_peer", k=k))
        try:
            if not ipaddress.IPv6Interface(lk.get("address6", "")).ip.is_link_local:
                e(T("core.err.link_ll", k=k))
        except ValueError:
            e(T("core.err.link_ll_bad", k=k))
    if not str(c.get("path", "")).startswith("secret:"):
        e(T("core.err.carrier_path"))
    wh, wp = hostport(c.get("wss_listen", "127.0.0.1:8443"))
    if wh != "127.0.0.1":
        e(T("core.err.wss_listen"))
    take(ports_tcp, wp, "wstunnel")
    err += wrap_errors(node, plugins, lambda p, who: take(ports_tcp, p, who))
    if "service" in node:
        wg_block("service", node["service"])
        if node["service"]["wg_if"] in ifs:
            e(T("core.err.service_if"))
        for x in service_transit_errors(node):
            e(x)
    rv = node["revtun"]
    if not NAME_RE.match(rv.get("user", "")):
        e(T("core.err.revtun_user"))
    for k in rv.get("keys", []):
        if not re.match(r"^ssh-(ed25519|rsa) [A-Za-z0-9+/=]+( .*)?$", k.get("public_key", "")):
            e(f"revtun.keys[{k.get('name')}]: public_key")
        for p in k.get("listen", []):
            if not 1024 <= int(p) <= 65535:
                e(T("core.err.revtun_port", block=k.get("name"), port=p))
    if "client_alive" in rv:
        e2 = sshd_client_alive_errors(rv["client_alive"])
        if e2:
            e(e2)
    for r in node.get("relays", []):
        who = f"relays[{r.get('name')}]"
        if r.get("role") not in CORE_RELAY_ROLES:
            e(T("core.err.relay_role", who=who, role=r.get("role"), roles=sorted(CORE_RELAY_ROLES)))
        if not NAME_RE.match(r.get("name", "")):
            e(f"{who}: name")
        if r.get("engine", "socket-proxyd") not in ("socket-proxyd", "haproxy"):
            e(f"{who}: engine")
        h, _ = hostport(r.get("upstream", ":0"))
        if not HOST_RE.match(h):
            e(T("core.err.relay_upstream", who=who))
        take(ports_tcp, int(r.get("port", 0)), who)
    bd = node.get("board") or {}
    if has_board(node):
        take(ports_tcp, int(bd.get("port", 8447)), T("core.who.board"))
    gh, gp = hostport(node["gatus"].get("listen", "127.0.0.1:8480"))
    if gh != "127.0.0.1":
        e(T("core.err.gatus_listen"))
    take(ports_tcp, gp, "Gatus")
    for k, v in (("carrier.wss_unit", c.get("wss_unit")), ("gatus.unit", node["gatus"].get("unit"))):
        if v is not None and (not isinstance(v, str) or not UNIT_RE.match(v)):
            e(T("core.err.unit_name", k=k, v=v))
    bu = bd.get("url")
    if bu is not None and (not isinstance(bu, str) or not re.match(r"^https?://[A-Za-z0-9.:\[\]-]+$", bu)):
        e(T("core.err.board_url", v=bu))
    iso = node["isolation"]
    if not IF_RE.match(iso.get("netns", "")) or len("vh-" + iso.get("netns", "")) > 15:
        e(T("core.err.netns"))
    try:
        net = ipaddress.IPv4Network(iso.get("veth_cidr", ""))
        if net.prefixlen != 30 or not net.is_private:
            e(T("core.err.veth_private"))
    except ValueError:
        e(T("core.err.veth_bad"))
    for p in iso.get("publish", []):
        if p.get("proto") not in ("tcp", "udp"):
            e(f"isolation.publish: proto {p.get('proto')!r}")
        take(ports_tcp if p.get("proto") == "tcp" else ports_udp, int(p.get("port", 0)), T("core.who.publish", ns=iso.get("netns")))
    bo = bd.get("managed_by")
    if bo is not None:
        if not isinstance(bo, str) or not re.match(r"^[\w ./:-]{2,80}$", bo):
            e(T("core.err.board_managed_by"))
        if "tokens" in bd:
            e(T("core.err.board_tokens"))
    for lr in iso.get("local_routes", []):   # connected subnet of a plugin interface inside the namespace
        try:
            ok_ = ipaddress.IPv4Network(lr.get("cidr", "")).is_private
        except ValueError:
            ok_ = False
        if not ok_ or not IF_RE.match(str(lr.get("dev", ""))) or lr.get("dev") == f"vn-{iso.get('netns')}":
            e(T("core.err.local_routes", v=lr))
    for d in iso.get("deny_extra", []):
        try:
            ipaddress.IPv4Network(d)
        except ValueError:
            e(f"isolation.deny_extra: {d!r}")
    for t in iso.get("test_targets", []):
        a = t.get("addr") if isinstance(t, dict) else t
        try:
            h = str(a).rsplit("/", 1)[0] if str(a).endswith(("/tcp", "/udp", "/icmp")) else str(a)
            ipaddress.IPv4Address(h.split(":")[0])
            if ":" in h:
                int(h.split(":")[1])
        except ValueError:
            e(T("core.err.test_targets", v=a))
    pl = node.get("plugins", [])
    if not isinstance(pl, list) or not all(isinstance(x, str) and NAME_RE.match(x) for x in pl):
        e(T("core.err.plugins_field"))
    else:
        have = {p["name"] for p in plugins}
        for x in pl:
            if x not in have:
                e(T("core.err.plugin_missing", name=x))
    ctx = Ctx({"tcp": ports_tcp, "udp": ports_udp, "local": ports_local}, err)
    for p, f in hooks(plugins, "validate"):
        err += f(node, ctx)
    return err


# ----------------------------------------------------------------------------------------- secrets
def secret(node, ref, sdir):
    if not isinstance(ref, str) or not ref.startswith("secret:"):
        raise NodeError(T("core.err.secret_ref", ref=ref))
    p = os.path.join(sdir, ref[len("secret:"):])
    if not os.path.isfile(p):
        raise NodeError(T("core.err.secret_missing", path=p))
    if os.stat(p).st_mode & 0o077:
        raise NodeError(T("core.err.secret_mode", path=p))
    with open(p, encoding="utf-8") as f:
        return f.read().strip()


def public(node):
    """The node row without secret references — goes to the node (/etc/anchor-core/node.json) and to plugins."""
    def strip(x):
        if isinstance(x, dict):
            return {k: strip(v) for k, v in x.items() if not (isinstance(v, str) and v.startswith("secret:"))}
        if isinstance(x, list):
            return [strip(v) for v in x]
        return x
    return strip(node)


# ----------------------------------------------------------------------------------------- artifacts
def artifacts_manifest():
    with open(os.path.join(ROOT, "artifacts.json"), encoding="utf-8") as f:
        return json.load(f)["artifacts"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def artifact(name, adir):
    m = artifacts_manifest()[name]
    p = os.path.expanduser(m["path"]) if m.get("path") else os.path.join(adir, f"{name}-{m['version']}-{m['arch']}")
    if not os.path.isfile(p):
        raise NodeError(T("core.err.artifact_missing", name=name, path=p, source=m["source"]))
    if m.get("sha256") and sha256(p) != m["sha256"]:
        raise NodeError(T("core.err.artifact_sha", name=name, got=sha256(p), want=m["sha256"]))
    return p


# ----------------------------------------------------------------------------------------- render
def tpl(name, **kv):
    with open(i18n.template_path(name, TPL), encoding="utf-8") as f:
        t = f.read()
    for k, v in kv.items():
        t = t.replace(f"@{k}@", str(v))
    left = re.findall(r"@[A-Z_]+@", t)
    if left:
        raise NodeError(T("core.err.tpl_left", name=name, left=sorted(set(left))))
    return t


class Bundle:
    def __init__(self, out):
        self.out = out
        self.rows = []
        self.transform = None
        os.makedirs(out, mode=0o700, exist_ok=True)

    def put(self, plane, dest, text, mode="0644", at=None):
        if self.transform and dest:
            text = self.transform(dest, text)
        src = os.path.join("files", plane, dest.lstrip("/").replace("/", "__"))
        p = os.path.join(self.out, src)
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text if text.endswith("\n") else text + "\n")
        if dest:
            self.rows.insert(len(self.rows) if at is None else at, (plane, src, dest, mode))
        return p

    def copy(self, plane, srcpath, dest, mode="0755"):
        with open(srcpath, encoding="utf-8") as f:
            return self.put(plane, dest, f.read(), mode)

    def raw(self, rel, srcpath, mode=0o600):
        p = os.path.join(self.out, rel)
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        shutil.copyfile(srcpath, p)
        os.chmod(p, mode)

    def finish(self):
        with open(os.path.join(self.out, "manifest.tsv"), "w", encoding="utf-8") as f:
            f.write(T("core.render.manifest_head") + "\n")
            for r in self.rows:
                f.write("\t".join(r) + "\n")


def carrier_ifs(node):
    """Carrier interfaces: the main carrier.wg_if and the links carrier.links (one site per link)."""
    c = node["carrier"]
    return [c["wg_if"]] + [lk["wg_if"] for lk in c.get("links", [])]


HOST_IF_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,14}$")   # foreign host interfaces may contain "_"


def babel_host_ifs(node):
    """carrier.babel.host_ifs — host interfaces (not created by the core: their WG, keys, addresses and routes
    belong to the host) on which Babel also speaks: one site per interface, link-local address and AllowedIPs
    fe80/ff02::1:6 are set up by the host's owner. In standby they may be named in standby.accept like links."""
    return list((node["carrier"].get("babel") or {}).get("host_ifs", []))


def babel_ifs(node):
    """Interfaces Babel speaks on: the carrier interfaces and carrier.babel.host_ifs."""
    return carrier_ifs(node) + babel_host_ifs(node)


def babel_host_ifs_errors(node):
    hi = (node["carrier"].get("babel") or {}).get("host_ifs")
    if hi is None:
        return []
    if not isinstance(hi, list) or not hi:
        return [T("core.err.host_ifs_list")]
    err = []
    own = set(carrier_ifs(node)) | {node.get("uplink"), "lo", (node.get("service") or {}).get("wg_if")}
    ns = node.get("isolation", {}).get("netns", "")
    own |= {f"vh-{ns}", f"vn-{ns}"}
    seen = set()
    for i in hi:
        if not isinstance(i, str) or not HOST_IF_RE.match(i):
            err.append(T("core.err.host_ifs_name", i=repr(i)))
        elif i in own:
            err.append(T("core.err.host_ifs_own", i=i))
        elif i in seen:
            err.append(T("core.err.host_ifs_dup", i=i))
        seen.add(i)
    return err


def carrier_if_allowed(node):
    """What WG lets through on each carrier interface: allowed_ips of its peers + prefixes of standby.accept."""
    c = node["carrier"]
    sb = babel_standby(node) or {}
    out = {}
    for b in [c] + list(c.get("links", [])):
        nets = [a for p in b.get("peers", []) for a in p.get("allowed_ips", [])]
        nets += list(sb.get("accept", {}).get(b["wg_if"], []))
        out[b["wg_if"]] = [ipaddress.ip_network(a, strict=False) for a in nets]
    return out


def service_transit(node):
    """service.transit — the service channel as a spare carrier of the administrator.

    Returns None or {"src": [channel peer addresses], "dest": {carrier interface: [prefixes]}, "snat": address}.
    The anchor forwards from service.wg_if only from the addresses of its peers and only to the listed site
    prefixes, replies — ct established; the source is replaced with the carrier address (carrier.address), to which
    the site already has a route, so the site needs no new routes or AllowedIPs. Without the field the filter is
    unchanged. inbound: true — the reverse path: a site reaches the channel peer addresses by itself (e.g. when its
    primary path is down) — forward from the link into the channel only from its prefixes (dest of the link) to the
    peer addresses, WITHOUT snat (the peer sees the real source and replies into the channel by connection mark);
    replies — by the rule channel -> site."""
    s = node.get("service") or {}
    tr = s.get("transit")
    if not tr:
        return None
    src = sorted({a for p in s.get("peers", []) for a in p.get("allowed_ips", [])
                  if ipaddress.ip_network(a, strict=False).version == 4})
    dest = {i: list(n) for i, n in tr.get("dest", {}).items()}
    return {"src": src, "dest": dest, "snat": str(ipaddress.IPv4Interface(node["carrier"]["address"]).ip),
            "inbound": tr.get("inbound") is True}


def service_transit_errors(node):
    s = node.get("service") or {}
    if "transit" not in s:
        return []
    err = []
    tr = s["transit"]
    if not isinstance(tr, dict) or not isinstance(tr.get("dest"), dict) or not tr["dest"]:
        return [T("core.err.transit_dest_obj", field="service.transit.dest")]
    allowed = carrier_if_allowed(node)
    for i, nets in tr["dest"].items():
        if i not in allowed:
            err.append(T("core.err.transit_not_if", i=i, ifs=", ".join(allowed)))
            continue
        if not isinstance(nets, list) or not nets:
            err.append(T("core.err.transit_empty", i=i))
            continue
        for a in nets:
            try:
                n = ipaddress.IPv4Network(a)
            except ValueError:
                err.append(T("core.err.transit_ipv4", i=i, a=a))
                continue
            if n.prefixlen == 0:
                err.append(T("core.err.transit_default", i=i))
            elif not any(n.version == m.version and n.subnet_of(m) for m in allowed[i]):
                err.append(T("core.err.transit_outside", i=i, a=a))
    if not any(ipaddress.ip_network(a, strict=False).version == 4
               for p in s.get("peers", []) for a in p.get("allowed_ips", [])):
        err.append(T("core.err.transit_no_ipv4"))
    if "inbound" in tr and not isinstance(tr["inbound"], bool):
        err.append(T("core.err.transit_inbound"))
    return err


def link_block(node, lk):
    """A carrier link as a WG block: its own key or the key of the main carrier."""
    return dict(lk, private_key=lk.get("private_key", node["carrier"]["private_key"]))


def nft(node, plugins=()):
    up = node["uplink"]
    iso = node["isolation"]
    ns = iso["netns"]
    vh = f"vh-{ns}"
    net = ipaddress.IPv4Network(iso["veth_cidr"])
    ns_addr = list(net.hosts())[1]
    board = int(node["board"].get("port", 8447)) if has_board(node) else None   # no board — the port stays closed
    relays = sorted(int(r["port"]) for r in node.get("relays", []))
    # carrier.wss_only: the carrier is reachable only behind wstunnel — its port is not open outside and may be
    # published into the plugin namespace (isolation.publish udp); without the field the render is unchanged
    # carrier.wrap (§10): only the kind udp opens the port; a link opens its port only with an explicit wrap udp
    udp = sorted(({int(node["carrier"]["listen_port"])} if port_public(node) else set())
                 | {int(lk["listen_port"]) for lk in node["carrier"].get("links", [])
                    if wrap_explicit(lk) is not None and port_public(node, lk)}
                 | ({int(node["service"]["listen_port"])} if "service" in node else set()))
    deny = DENY4 + [f"{node['public_ipv4']}/32"] + list(iso.get("deny_extra", []))
    pub_tcp = sorted(int(p["port"]) for p in iso.get("publish", []) if p["proto"] == "tcp")
    pub_udp = sorted(int(p["port"]) for p in iso.get("publish", []) if p["proto"] == "udp")
    svc_if = node["service"]["wg_if"] if "service" in node else None
    L = [
        "#!/usr/sbin/nft -f",
        T("core.nft.head1", name=node["name"]),
        T("core.nft.head2"),
        T("core.nft.head3", ns=ns, vh=vh, up=up),
        T("core.nft.head4"),
        "table inet anchor_core",
        "delete table inet anchor_core",
        "table inet anchor_core {",
        "\tset deny4 {",
        "\t\ttype ipv4_addr",
        "\t\tflags interval",
        "\t\tauto-merge",
        "\t\telements = { " + ", ".join(deny) + " }",
        "\t}",
    ]
    if board is not None:
        L += [
            "\tset board_rate4 {",
            "\t\ttype ipv4_addr",
            "\t\tsize 4096",
            "\t\tflags dynamic,timeout",
            "\t\ttimeout 1m",
            "\t}",
        ]
    L += [
        "\tchain input {",
        "\t\ttype filter hook input priority filter; policy drop;",
        '\t\tiifname "lo" accept',
        f'\t\tiifname "{vh}" counter drop comment "{T("core.nft.c.isolated")}"',
        "\t\tct state established,related accept",
        "\t\tct state invalid drop",
        "\t\tmeta l4proto { icmp, ipv6-icmp } accept",
        f'\t\tudp dport 68 accept comment "{T("core.nft.c.dhcp")}"',
        f"\t\ttcp dport {node.get('firewall', {}).get('ssh_port', 22)} accept",
        "\t\ttcp dport 443 accept",
    ]
    if board is not None:
        L += [
            f"\t\ttcp dport {board} ct state new update @board_rate4 {{ ip saddr limit rate over 10/second burst 20 packets }} counter drop",
            f"\t\ttcp dport {board} accept",
        ]
    if relays:
        L.append("\t\ttcp dport { " + ", ".join(map(str, relays)) + " } accept")
    if udp:   # empty only with wss_only and no service (channel managed elsewhere) — nft rejects an empty set
        L.append("\t\tudp dport { " + ", ".join(map(str, udp)) + " } accept")
    if svc_if:
        L.append(f'\t\tiifname "{svc_if}" accept comment "{T("core.nft.c.service_if")}"')
    cif = "{ " + ", ".join(f'"{i}"' for i in carrier_ifs(node)) + " }"
    if node["carrier"].get("babel"):
        bif = "{ " + ", ".join(f'"{i}"' for i in babel_ifs(node)) + " }"
        L.append(f'\t\tiifname {bif} udp dport {node["carrier"]["babel"].get("port", BABEL_PORT)} accept comment "{T("core.nft.c.babel")}"')
    hr_in, hr_fwd = [], []
    for p, f in hooks(plugins, "nft"):   # plugin rules go to the end of the input/forward chains
        r = f(node)
        hr_in += r.get("input", [])
        hr_fwd += r.get("forward", [])
    if board is not None:
        L.append(f'\t\tiifname {cif} tcp dport {board} accept comment "{T("core.nft.c.board_mesh")}"')
    L += [
        *hr_in,
        "\t}",
        "\tchain forward {",
        "\t\ttype filter hook forward priority filter; policy drop;",
        f'\t\toifname "{vh}" ct status dnat accept comment "{T("core.nft.c.published")}"',
        f'\t\toifname "{vh}" ct state established,related accept',
        f'\t\tiifname "{vh}" oifname "{up}" ct state established,related accept',
        f'\t\tiifname "{vh}" oifname "{up}" tcp dport 25 counter drop comment "{T("core.nft.c.smtp")}"',
        f'\t\tiifname "{vh}" oifname "{up}" ip daddr != @deny4 accept',
        f'\t\tiifname "{vh}" counter drop',
    ]
    sb = babel_standby(node)
    if sb:
        acc = sb["accept"]
        for i, src in acc.items():
            for j, dst in acc.items():
                s4 = [a for a in src if ipaddress.ip_network(a).version == 4]
                d4 = [a for a in dst if ipaddress.ip_network(a).version == 4]
                if i != j and s4 and d4:
                    L.append(f'\t\tiifname "{i}" oifname "{j}" ip saddr {{ {", ".join(s4)} }} '
                             f'ip daddr {{ {", ".join(d4)} }} accept comment "{T("core.nft.c.standby_transit")}"')
    tr = service_transit(node)
    if tr:
        src = ", ".join(tr["src"])
        for i, nets in tr["dest"].items():
            L.append(f'\t\tiifname "{svc_if}" oifname "{i}" ip saddr {{ {src} }} ip daddr {{ {", ".join(nets)} }} '
                     f'accept comment "{T("core.nft.c.transit_out")}"')
        if tr["inbound"]:
            for i, nets in tr["dest"].items():
                L.append(f'\t\tiifname "{i}" oifname "{svc_if}" ip saddr {{ {", ".join(nets)} }} ip daddr {{ {src} }} '
                         f'accept comment "{T("core.nft.c.transit_in")}"')
        tif = "{ " + ", ".join(f'"{i}"' for i in tr["dest"]) + " }"
        L.append(f'\t\tiifname {tif} oifname "{svc_if}" ct state established,related accept '
                 f'comment "{T("core.nft.c.transit_replies")}"')
    L += hr_fwd
    L += [
        "\t}",
        "}",
        "table ip anchor_core_nat",
        "delete table ip anchor_core_nat",
        "table ip anchor_core_nat {",
        "\tchain prerouting {",
        "\t\ttype nat hook prerouting priority dstnat; policy accept;",
    ]
    if pub_tcp:
        L.append(f'\t\tiifname "{up}" tcp dport {{ {", ".join(map(str, pub_tcp))} }} dnat to {ns_addr}')
    if pub_udp:
        L.append(f'\t\tiifname "{up}" udp dport {{ {", ".join(map(str, pub_udp))} }} dnat to {ns_addr}')
    L += [
        "\t}",
        "\tchain postrouting {",
        "\t\ttype nat hook postrouting priority srcnat; policy accept;",
        f'\t\toifname "{up}" ip saddr {net} masquerade',
    ]
    if tr:
        tif = "{ " + ", ".join(f'"{i}"' for i in tr["dest"]) + " }"
        L.append(f'\t\toifname {tif} ip saddr {{ {", ".join(tr["src"])} }} snat to {tr["snat"]} '
                 f'comment "{T("core.nft.c.snat")}"')
    L += [
        "\t}",
        "}",
    ]
    return "\n".join(L) + "\n"


def wg_conf(node, key, sdir, b=None):
    b = node[key] if b is None else b
    L = [T("core.wg.head", block=key, name=node["name"]),
         "[Interface]", f"Address = {', '.join([b['address']] + ([b['address6']] if b.get('address6') else []))}",
         f"ListenPort = {b['listen_port']}",
         f"PrivateKey = {secret(node, b['private_key'], sdir)}"]
    if b.get("mtu"):
        L.append(f"MTU = {b['mtu']}")
    # Babel multicast (ff02::1:6) in allowed_ips: wg-quick installs a route for it in main, and the second
    # carrier interface (a carrier.links link) fails on start with "File exists" — it would not come up after
    # a reboot of the anchor. That route is not needed (babeld sends multicast into the interface),
    # hence Table = off and routes of unicast allowed_ips via explicit PostUp.
    ips = [a for p in b.get("peers", []) for a in p["allowed_ips"]]
    if any(a.lower().startswith("ff") for a in ips):
        L.append("Table = off")
        L += [f"PostUp = ip route replace {a} dev %i" for a in ips if not a.lower().startswith("ff")]
    # standby: site prefixes from babel.standby.accept of this interface go to AllowedIPs of its peer (otherwise WG
    # drops the transit), but not to PostUp: routes to them are installed by Babel with kernel-priority (backup)
    sb = babel_standby(node) if key.startswith("carrier") else None
    extra = [a for a in (sb or {}).get("accept", {}).get(b.get("wg_if"), [])]
    for p in b.get("peers", []):
        aips = p["allowed_ips"] + [a for a in extra if a not in p["allowed_ips"]]
        L += ["", f"# {p.get('name', '')}", "[Peer]", f"PublicKey = {p['public_key']}",
              f"AllowedIPs = {', '.join(aips)}"]
        if p.get("endpoint"):
            L.append(f"Endpoint = {p['endpoint']}")
        if p.get("keepalive"):
            L.append(f"PersistentKeepalive = {p['keepalive']}")
    return "\n".join(L) + "\n"


def babel_standby(node):
    """The carrier.babel.standby block if the mode is standby, else None (in observe the block is inert)."""
    bb = node["carrier"].get("babel") or {}
    return bb.get("standby") if bb.get("mode") == "standby" else None


def babel_standby_errors(node):
    """standby: Babel installs into the kernel only site prefixes (accept per carrier interface) with a
    kernel-priority worse than the primary paths; what is forbidden (deny: anchors, other infrastructure nodes, WAN,
    service networks, default) — explicit lines before the allows. Allowed prefixes must not overlap the denies and
    must not be default."""
    c = node["carrier"]
    sb = (c.get("babel") or {}).get("standby")
    if not isinstance(sb, dict):
        return [T("core.err.standby_block")]
    err = []
    kp = sb.get("kernel_priority")
    if not isinstance(kp, int) or not 1 <= kp <= 65535:
        err.append(T("core.err.standby_prio"))
    acc = sb.get("accept", {})
    ifs = babel_ifs(node)
    if not acc or set(acc) - set(ifs):
        err.append(T("core.err.standby_accept_ifs", ifs=ifs))
    deny = []
    for d in sb.get("deny", []):
        try:
            deny.append(ipaddress.ip_network(d))
        except ValueError:
            err.append(T("core.err.standby_deny_net", d=d))
    if not any(n.prefixlen == 0 and n.version == 4 for n in deny):
        err.append(T("core.err.standby_deny_default"))
    seen = []
    for i, nets in acc.items():
        for a in nets:
            try:
                n = ipaddress.ip_network(a)
            except ValueError:
                err.append(T("core.err.standby_accept_net", i=i, a=a))
                continue
            if n.prefixlen == 0:
                err.append(T("core.err.standby_accept_default", i=i, a=a))
            for d in deny:
                if d.prefixlen and n.version == d.version and (n.subnet_of(d) or d.subnet_of(n)):
                    err.append(T("core.err.standby_overlap_deny", i=i, a=a, d=d))
            for j, m in seen:
                if j != i and n.version == m.version and (n.subnet_of(m) or m.subnet_of(n)):
                    err.append(T("core.err.standby_overlap_accept", i=i, a=a, j=j, m=m))
            seen.append((i, n))
    return err


def babel_filter_lines(sb, kind, extra=""):
    """Explicit standby denies for filter kind (in/out/install): default — only default itself (eq 0)."""
    L = []
    for d in sb.get("deny", []):
        n = ipaddress.ip_network(d)
        L.append(f"{kind} ip {d}{' eq 0' if n.prefixlen == 0 else ''}{extra} deny")
    return L


def babeld_conf(node):
    """babeld on the carrier. observe: neighbours and their routes are visible (local-port dump), nothing is
    installed into the kernel (install deny), system settings are untouched (skip-kernel-setup). Announces — only
    announce. standby: into the kernel — only site prefixes from standby.accept over their own carrier interface,
    with kernel-priority (worse than the primary paths), pref-src — the carrier address; to another site only what
    was accepted from sites is announced (transit strictly between them); standby.deny — explicit lines in
    in/out/install."""
    c = node["carrier"]
    bb = c["babel"]
    sb = babel_standby(node)
    L = [T("core.babel.head", name=node["name"])]
    if sb:
        L.append(T("core.babel.standby", prio=sb["kernel_priority"]))
    else:
        L.append(T("core.babel.observe", mode=bb["mode"]))
    L += [f"local-port {int(bb.get('local_port', 33123))}", "skip-kernel-setup true", "ipv6-subtrees true"]
    if bb.get("port", BABEL_PORT) != BABEL_PORT:   # a second babeld on the host (another cluster): its own port
        L.append(f"protocol-port {int(bb['port'])}")
    if sb:
        L.append(f"kernel-priority {int(sb['kernel_priority'])}")
    if sb and bb.get("table"):   # a table of its own: routes of another babeld of the host stay untouched
        L.append(f"export-table {int(bb['table'])}")
    if bb.get("hello_s") is not None:   # equal anchors: neighbours see a dead anchor within a few hellos
        L.append(f"default hello-interval {bb['hello_s']}")
    L.append(f"interface {c['wg_if']} type tunnel unicast true")
    L += [f"interface {lk['wg_if']} type tunnel unicast true" for lk in c.get("links", [])]
    L += [f"interface {i} type tunnel unicast true" for i in babel_host_ifs(node)]
    for a in bb.get("announce", []):
        L.append(f"redistribute local ip {a} allow")
        L.append(f"redistribute ip {a} allow")
    L += ["redistribute local deny", "redistribute deny"]
    if not sb:
        L.append("install deny")
        return "\n".join(L) + "\n"
    src = str(ipaddress.IPv4Interface(c["address"]).ip)
    acc = sb["accept"]
    L += [T("core.babel.in")] + babel_filter_lines(sb, "in")
    for i, nets in acc.items():
        L += [f"in if {i} ip {a}{_eq(a)} allow" for a in nets]
    L += ["in deny", T("core.babel.out")]
    L += [f"out ip {a} allow" for a in bb.get("announce", [])] + babel_filter_lines(sb, "out")
    for i in acc:
        L += [f"out if {i} ip {a}{_eq(a)} allow" for j, nets in acc.items() if j != i for a in nets]
    L += ["out deny", T("core.babel.install")]
    L += babel_filter_lines(sb, "install")
    L += [f"install ip {a}{_eq(a)} allow pref-src {src}" for nets in acc.values() for a in nets]
    L.append("install deny")
    return "\n".join(L) + "\n"


def _eq(a):
    """A network prefix of exactly this length (no narrower announces inside)."""
    return f" eq {ipaddress.ip_network(a).prefixlen}"


def eye_checks(node, wss_path, plugins=()):
    n = node["name"]
    c = node["carrier"]
    tls_name = node.get("tls", {}).get("name", node["host"])
    iso = node["isolation"]
    net = ipaddress.IPv4Network(iso["veth_cidr"])
    host_addr, ns_addr = list(net.hosts())
    ch = [
        {"group": "watchdog", "name": "watchdog", "kind": "watchdog"},
        {"group": "carrier", "name": c["wg_if"], "kind": "wg", "iface": c["wg_if"], "port": c["listen_port"]},
        *[{"group": "carrier", "name": lk["wg_if"], "kind": "wg", "iface": lk["wg_if"], "port": lk["listen_port"]}
          for lk in c.get("links", [])],
        {"group": "carrier", "name": "wstunnel", "kind": "systemd", "unit": f"{wss_unit(node)}.service"},
        # the door passes the carrier path to wstunnel: without Upgrade wstunnel answers 400, nginx without wstunnel — 502
        {"group": "carrier", "name": "wss-door", "kind": "http", "url": f"https://127.0.0.1/{wss_path}",
         "host": tls_name, "insecure": True, "expect": [400, 101, 426]},
        {"group": "carrier", "name": "door-404", "kind": "http", "url": "https://127.0.0.1/", "host": tls_name,
         "insecure": True, "expect": [404]},
        {"group": "revtun", "name": "sshd", "kind": "tcp_banner", "host": "127.0.0.1",
         "port": node.get("firewall", {}).get("ssh_port", 22), "prefix": "SSH-"},
        *([{"group": "board", "name": "board", "kind": "http", "url": f"{board_url(node)}/board",
            "insecure": True, "token_file": "/etc/anchor-core/eye/read.token", "expect": [200],
            "body_has": f'"board": "{n}"'}] if has_board(node) else []),
        {"group": "gatus", "name": "gatus", "kind": "http", "url": f"http://{node['gatus'].get('listen', '127.0.0.1:8480')}/health",
         "expect": [200]},
        {"group": "isolation", "name": "routes", "kind": "netns_routes", "ns": iso["netns"], "gw": str(host_addr),
         "cidr": str(net), **({"local": [{"cidr": lr["cidr"], "dev": lr["dev"]} for lr in iso["local_routes"]]}
                              if iso.get("local_routes") else {})},
        {"group": "isolation", "name": "deny", "kind": "netns_deny", "ns": iso["netns"],
         "targets": [f"{host_addr}:22", f"{node['public_ipv4']}:22",
                     f"{ipaddress.IPv4Interface(c['address']).ip}:22", "169.254.169.254:80"]
         + ([f"{ipaddress.IPv4Interface(node['service']['address']).ip}:22"] if "service" in node else [])
         + list(iso.get("deny_probe", []))},
    ]
    if c.get("babel"):
        nl = len(c.get("links", []))
        ch.insert(3 + nl, {"group": "carrier", "name": "babeld", "kind": "systemd", "unit": "anchor-babeld.service"})
        sb = babel_standby(node)
        if sb:
            allow = ",".join(a for nets in sb["accept"].values() for a in nets)
            ch.insert(4 + nl, {"group": "carrier", "name": "babel-standby", "kind": "cmd",
                               "argv": ["/usr/local/lib/anchor-core/anchor-babel", "check", "--standby",
                                        str(sb["kernel_priority"]), "--allow", allow]})
        else:
            ch.insert(4 + nl, {"group": "carrier", "name": "babel-observe", "kind": "cmd",
                               "argv": ["/usr/local/lib/anchor-core/anchor-babel", "check"]})
    if "service" in node:
        s = node["service"]
        ch.insert(2, {"group": "service", "name": s["wg_if"], "kind": "wg", "iface": s["wg_if"], "port": s["listen_port"]})
    for r in node.get("relays", []):
        ch.append({"group": "relays", "name": r["name"], "kind": "tcp_banner", "host": "127.0.0.1", "port": r["port"],
                   "prefix": "SSH-" if r["role"] == "revtun-relay" else ""})
    for a in node.get("eye", {}).get("anchors", []):
        if a.get("port") == 22:
            ch.append({"group": "anchors", "name": a["name"], "kind": "tcp_banner", "host": a["host"], "port": 22, "prefix": "SSH-"})
        else:
            ch.append({"group": "anchors", "name": a["name"], "kind": "tls", "host": a["host"], "port": a.get("port", 443), "sni": a["host"]})
    for p, f in hooks(plugins, "eye_checks"):   # a plugin inserts its checks wherever it needs
        ch = f(node, ch)
    return ch


def gatus_yaml(node, checks):
    n = node["name"]
    gh, gp = hostport(node["gatus"].get("listen", "127.0.0.1:8480"))

    def q(s):
        return json.dumps(s, ensure_ascii=False)
    L = [T("core.gatus.head", name=n),
         "storage:", "  type: sqlite", f"  path: /var/lib/{gatus_unit(node)}/data.db",
         "web:", f"  address: {gh}", f"  port: {gp}",
         "ui:", f"  title: {q(T('core.gatus.title', name=n))}", f"  header: {q(n)}", "endpoints:"]
    if has_board(node):
        L += ["  - name: board", f"    group: {n}", f"    url: {board_url(node)}/board", "    interval: 60s",
              "    client:", "      insecure: true", "      timeout: 10s",
              "    headers:", '      Authorization: "Bearer ${WB_READ_TOKEN}"',
              "    conditions:", '      - "[STATUS] == 200"', f'      - "[BODY].board == {n}"']
    else:
        # Gatus 5.37.0 requires an active endpoint even with external endpoints configured.
        L += ["  - name: gatus-health", f"    group: {n}", f"    url: http://{gh}:{gp}/health",
              "    interval: 60s", "    conditions:", '      - "[STATUS] == 200"']
    L += ["external-endpoints:"]
    for c in checks:
        L += [f"  - name: {q(c['name'])}", f"    group: {q(c['group'])}", '    token: "${GATUS_PUSH_TOKEN}"',
              "    heartbeat:", "      interval: 5m"]
    return "\n".join(L) + "\n"


def _transform(fs, dest, text, node):
    for f in fs:
        text = f(dest, text, node)
    return text


class PluginRenderCtx:
    """What the `files` hook of a plugin gets: secrets of the node (secret(ref)) and the plugin directory."""
    def __init__(self, sdir, plugin):
        self.sdir = sdir
        self.dir = plugin["_dir"]

    def secret(self, node, ref):
        return secret(node, ref, self.sdir)

    def read(self, rel):
        with open(os.path.join(self.dir, rel), encoding="utf-8") as f:
            return f.read()


def plugin_fragment(plugin, node_pub):
    gen = os.path.join(plugin["_dir"], plugin.get("eye_fragment", "bin/eye-fragment"))
    if not os.access(gen, os.X_OK):
        return {"checks": []}
    out = subprocess.run([gen], input=json.dumps(node_pub), capture_output=True, text=True, check=True).stdout
    frag = json.loads(out)
    for c in frag.get("checks", []):
        if not {"group", "name", "kind"} <= set(c):
            raise NodeError(T("core.err.plugin_check", name=plugin["name"], check=c))
    return frag


def render(node, sdir, adir, plugins, out, wb_tool, registry_fields=()):
    """Install bundle into directory out (0700). Returns a summary dict. Plugins (CONTRACT §8): validate, env,
    packages, transform (any core file before it is written), files (own files: at the start of their plane or as a
    new plane at the end of the manifest), nft (rules at the end of input/forward), eye_checks (own eye checks)."""
    errs = validate(node, plugins=plugins, registry_fields=registry_fields)
    if errs:
        raise NodeError(T("core.err.schema") + "\n  " + "\n  ".join(errs))
    b = Bundle(out)
    tfs = [f for _, f in hooks(plugins, "transform")]
    b.transform = lambda dest, text: _transform(tfs, dest, text, node)
    n = node["name"]
    iso = node["isolation"]
    net = ipaddress.IPv4Network(iso["veth_cidr"])
    host_addr, ns_addr = list(net.hosts())
    c = node["carrier"]
    wss_path = secret(node, c["path"], sdir)
    tls = node.get("tls", {"mode": "self-signed", "name": node["host"]})
    rv = node["revtun"]
    relays = node.get("relays", [])
    wg_ifs = carrier_ifs(node) + ([node["service"]["wg_if"]] if "service" in node else [])

    env = {"NODE": n, "NETNS": iso["netns"], "ROLLBACK_S": node.get("firewall", {}).get("rollback_s", 300),
           "REVTUN_USER": rv["user"], "TLS_NAME": tls["name"], "TLS_MODE": tls["mode"],
           "WG_IFS": " ".join(wg_ifs), "RELAYS": " ".join(r["name"] for r in relays),
           "BABEL": "yes" if c.get("babel") else ""}
    board_owner = (node.get("board") or {}).get("managed_by")
    if board_owner:   # the host board is maintained by its own installer; without the field env.sh is unchanged
        env["BOARD_OWNER"] = board_owner
    if wss_unit(node) != WSS_UNIT_DEFAULT:   # host already has its own unit of that name; default — env.sh unchanged
        env["WSS_UNIT"] = wss_unit(node)
    if gatus_unit(node) != GATUS_UNIT_DEFAULT:
        env["GATUS_UNIT"] = gatus_unit(node)
    for p, f in hooks(plugins, "env"):   # plugin variables come after the core variables
        env.update(f(node))
    env_sh = T("core.render.env_head") + "\n" + \
        "".join(f"{k}={json.dumps(str(v))}\n" for k, v in env.items())
    with open(os.path.join(out, "env.sh"), "w", encoding="utf-8") as f:
        f.write(env_sh)
    b.put("core", "/etc/anchor-core/env.sh", env_sh, "0644")
    for s in ("anchor-netns", "anchor-access-rollback", "anchor-eye", "anchor-isolation-test", "anchor-babel", "remove.sh"):
        b.copy("core", os.path.join(NODE_DIR, s), f"/usr/local/lib/anchor-core/{s}", "0755")
    # node message catalog (domain node of the core, plugins and site) in the active language: JSON for Python
    # scripts, messages.sh for bash scripts (function M); a copy of messages.sh in the bundle root for apply.sh and preflight
    node_msgs = i18n.domain("node")
    b.put("core", "/usr/local/lib/anchor-core/messages.json", json.dumps(node_msgs, ensure_ascii=False, indent=1))
    msh = i18n.shell_catalog(node_msgs)
    b.put("core", "/usr/local/lib/anchor-core/messages.sh", msh)
    with open(os.path.join(out, "messages.sh"), "w", encoding="utf-8") as f:
        f.write(msh)
    pk = sorted({x for _, f in hooks(plugins, "packages") for x in f(node)})
    with open(os.path.join(out, "packages.list"), "w", encoding="utf-8") as f:
        f.write("".join(x + "\n" for x in pk))
    shutil.copyfile(os.path.join(NODE_DIR, "apply.sh"), os.path.join(out, "apply.sh"))
    shutil.copyfile(os.path.join(NODE_DIR, "anchor-preflight"), os.path.join(out, "anchor-preflight"))
    with open(os.path.join(out, "node.json"), "w", encoding="utf-8") as f:
        json.dump(public(node), f, ensure_ascii=False, indent=1)

    # base: sysctl, sshd
    b.put("base", "/etc/sysctl.d/70-anchor-core.conf", tpl("sysctl-70-anchor-core.conf", NETNS=iso["netns"]))
    b.put("base", "/etc/ssh/sshd_config.d/10-anchor-core.conf", sshd_base(node))
    # watchdog
    if node.get("watchdog", {}).get("device") == "softdog":
        b.put("watchdog", "/etc/modules-load.d/softdog.conf", tpl("modules-load-softdog.conf"))
        # Ubuntu deny-lists watchdog drivers: modules-load.d alone gives no /dev/watchdog0 after a reboot
        b.put("watchdog", "/etc/systemd/system/anchor-softdog.service", tpl("anchor-softdog.service"))
    b.put("watchdog", "/etc/systemd/system.conf.d/10-hw-watchdog.conf", tpl("system-10-watchdog.conf"))
    b.put("watchdog", "/etc/sysctl.d/90-panic-reboot.conf", tpl("sysctl-90-panic-reboot.conf"))
    # firewall
    b.put("firewall", "/etc/anchor-core/nft/anchor-core.nft", nft(node, plugins), "0600")
    b.put("firewall", "/etc/systemd/system/anchor-core-firewall.service", tpl("anchor-core-firewall.service"))
    # carrier + service
    b.put(f"wg-{c['wg_if']}", f"/etc/wireguard/{c['wg_if']}.conf", wg_conf(node, "carrier", sdir), "0600")
    for lk in c.get("links", []):
        b.put(f"wg-{lk['wg_if']}", f"/etc/wireguard/{lk['wg_if']}.conf",
              wg_conf(node, f"carrier.links[{lk['name']}]", sdir, link_block(node, lk)), "0600")
    if "service" in node:
        s = node["service"]
        b.put(f"wg-{s['wg_if']}", f"/etc/wireguard/{s['wg_if']}.conf", wg_conf(node, "service", sdir), "0600")
    if c.get("babel"):
        b.put("babel", "/etc/anchor-core/babeld.conf", babeld_conf(node))
        # links — softly (Wants): babeld picks the interface up when it appears. Without links there are no lines:
        # an empty After= in systemd would reset the ordering after the main carrier
        links = " ".join(f"wg-quick@{lk['wg_if']}.service" for lk in c.get("links", []))
        deps = f"Wants={links}\nAfter={links}\n" if links else ""
        b.put("babel", "/etc/systemd/system/anchor-babeld.service",
              tpl("anchor-babeld.service", WG_IF=c["wg_if"], LINK_DEPS=deps))
    wl = c.get("wss_listen", "127.0.0.1:8443")
    b.put("carrier", "/etc/anchor-core/wstunnel.env", f"WSS_PATH={wss_path}\n", "0600")
    b.put("carrier", f"/etc/systemd/system/{wss_unit(node)}.service",
          tpl("wstunnel-server.service", WSS_LISTEN=wl, WSS_PORT=hostport(wl)[1],
              RESTRICT=" ".join(f"--restrict-to 127.0.0.1:{p}" for p in
                                [c["listen_port"]] + [lk["listen_port"] for lk in c.get("links", [])])))
    # the door is its own plane: a change of nginx/log rotation does not restart wstunnel (nginx is only reloaded)
    door_conf = tpl("nginx-anchor.conf", TLS_NAME=tls["name"], TLS_MODE=tls["mode"], WSS_PATH=wss_path, WSS_LISTEN=wl)
    b.put("door", "/etc/nginx/sites-available/anchor-core.conf", door_conf, "0600")
    b.put("door", "/etc/logrotate.d/anchor-core-door", tpl("logrotate-anchor-door"))
    # revtun
    ak = []
    for k in rv.get("keys", []):
        opts = ["restrict", "port-forwarding"] + [f'permitlisten="127.0.0.1:{p}"' for p in k.get("listen", [])] + \
            ['permitopen="127.0.0.1:9"', 'command="/bin/false"']
        ak.append(",".join(opts) + " " + " ".join(k["public_key"].split()[:2]) + f" {k['name']}")
    os.makedirs(os.path.join(out, "files", "revtun"), exist_ok=True)
    with open(os.path.join(out, "files", "revtun", "authorized_keys"), "w", encoding="utf-8") as f:
        f.write("\n".join(ak) + "\n")
    b.put("revtun", "/etc/ssh/sshd_config.d/99-anchor-revtun.conf", tpl("sshd-99-anchor-revtun.conf", USER=rv["user"]))
    # relays
    for r in relays:
        eng = r.get("engine", "socket-proxyd")
        kv = dict(HEADER=T("core.relay.header", name=n),
                  NAME=r["name"], ROLE=r["role"], ANCHOR=n, PORT=r["port"], UPSTREAM=r["upstream"], TO=r.get("to", r["upstream"]),
                  MAXCONN=RELAY_MAXCONN[r["role"]], AF="AF_INET AF_INET6 AF_UNIX" + (" AF_NETLINK" if r.get("netlink", True) else ""),
                  CTO=HAPROXY["cto"], RETRIES=HAPROXY["retries"])
        plane = f"relay-{r['name']}"
        b.put(plane, f"/etc/systemd/system/{r['name']}.socket", tpl("relay.socket", **kv))
        if eng == "haproxy":
            b.put(plane, f"/etc/systemd/system/{r['name']}.service", tpl("relay-haproxy.service", **kv))
            b.put(plane, f"/etc/haproxy/relays/{r['name']}.cfg", tpl("relay-haproxy.cfg", **kv))
        else:
            b.put(plane, f"/etc/systemd/system/{r['name']}.service", tpl("relay.service", **kv))
    # board: optional (board absent/null — no board plane at all). board.managed_by — the board is already installed
    # and maintained by its own installer: the core neither installs nor removes its units, tokens.json, TLS and code;
    # anchor-preflight checks the board knows the eye tokens
    if has_board(node):
        bp = int(node["board"].get("port", 8447))
        if not board_owner:
            tmp = os.path.join(out, "wb-units")
            subprocess.run(["python3", "-I", wb_tool, "units", "--name", n, "--listen", f"0.0.0.0:{bp}", "--tls",
                            "--exec", "/usr/local/lib/witness-board/witness-board", "--out", tmp,
                            "--slice", "anchor-monitor.slice"],
                           check=True, capture_output=True)
            for u in ("witness-board.socket", "witness-board.service"):
                b.copy("board", os.path.join(tmp, u), f"/etc/systemd/system/{u}", "0644")
            shutil.rmtree(tmp)
            b.put("board", "/etc/witness-board/tokens.json", secret(node, node["board"]["tokens"], sdir), "0600")
        b.put("board", "/etc/systemd/system/anchor-monitor.slice", tpl("anchor-monitor.slice"))
    else:   # the monitoring slice is needed by the eye and Gatus anyway — carry it in the eye plane
        b.put("eye", "/etc/systemd/system/anchor-monitor.slice", tpl("anchor-monitor.slice"))
    # isolation
    b.put("isolation", f"/etc/anchor-core/netns/{iso['netns']}.env",
          f"VETH_HOST=vh-{iso['netns']}\nVETH_NS=vn-{iso['netns']}\nHOST_ADDR={host_addr}\nNS_ADDR={ns_addr}\n"
          f"PREFIX={net.prefixlen}\nDNS=\"{' '.join(iso.get('dns', ['1.1.1.1', '8.8.8.8']))}\"\n")
    b.put("isolation", "/etc/systemd/system/anchor-netns@.service", tpl("anchor-netns@.service"))
    # eye + plugin fragments
    checks = eye_checks(node, wss_path, plugins)
    node_pub = public(node)
    all_checks = list(checks)
    for p in plugins:
        if not os.access(os.path.join(p["_dir"], p.get("eye_fragment", "bin/eye-fragment")), os.X_OK):
            continue   # no fragment generator — no eye.d/<plugin>.json
        frag = plugin_fragment(p, node_pub)
        b.put("eye", f"/etc/anchor-core/eye.d/{p['name']}.json", json.dumps(frag, ensure_ascii=False, indent=1))
        all_checks += frag.get("checks", [])
    gl = node["gatus"].get("listen", "127.0.0.1:8480")
    eye_conf = {"node": n, "checks": checks,
                "gatus": {"url": f"http://{gl}", "token_file": "/etc/anchor-core/gatus/push.token"}}
    if has_board(node):
        eye_conf["board"] = {"url": board_url(node), "token_file": "/etc/anchor-core/eye/writer.token"}
    b.put("eye", "/etc/anchor-core/eye.json", json.dumps(eye_conf, ensure_ascii=False, indent=1), "0644")
    if has_board(node):
        b.put("eye", "/etc/anchor-core/eye/writer.token", secret(node, node["board"]["writer_token"], sdir), "0600")
        b.put("eye", "/etc/anchor-core/eye/read.token", secret(node, node["board"]["read_token"], sdir), "0600")
    wb_after = " witness-board.socket" if has_board(node) else ""
    eye_s = int(node.get("eye", {}).get("interval_s", 60))
    b.put("eye", "/etc/systemd/system/anchor-eye.service",
          tpl("anchor-eye.service", NODE=n, GATUS_UNIT=gatus_unit(node), BOARD_AFTER=wb_after))
    b.put("eye", "/etc/systemd/system/anchor-eye.timer", tpl("anchor-eye.timer", EYE_S=eye_s))
    # gatus
    push = secret(node, node["gatus"]["push_token"], sdir)
    b.put("gatus", "/etc/anchor-core/gatus/gatus.yaml", gatus_yaml(node, all_checks), "0644")
    genv = f"GATUS_PUSH_TOKEN={push}\n"
    if has_board(node):
        genv += f"WB_READ_TOKEN={secret(node, node['board']['read_token'], sdir)}\n"
    b.put("gatus", "/etc/anchor-core/gatus/gatus.env", genv, "0600")
    b.put("gatus", "/etc/anchor-core/gatus/push.token", push, "0600")
    b.put("gatus", f"/etc/systemd/system/{gatus_unit(node)}.service",
          tpl("gatus.service", GATUS_LISTEN=gl, GATUS_UNIT=gatus_unit(node), BOARD_AFTER=wb_after))
    # plugin files: at the start of their plane (if it already exists) or as a new plane at the end of the manifest
    for p, f in hooks(plugins, "files"):
        at = {}
        for plane, dest, text, mode in f(node, PluginRenderCtx(sdir, p)):
            if plane not in at:
                at[plane] = next((k for k, r in enumerate(b.rows) if r[0] == plane), None)
            b.put(plane, dest, text, mode, at=at[plane])
            if at[plane] is not None:
                at[plane] += 1
    # artifacts + plugins
    for a in ("wstunnel", "gatus") + (("witness-board",) if has_board(node) and not board_owner else ()):
        src = wb_tool if a == "witness-board" else artifact(a, adir)
        b.raw(f"artifacts/{a}", src, 0o755)
    for p in plugins:
        if not p.get("phases"):   # a render-only plugin does not travel to the node
            continue
        dst = os.path.join(out, "plugins", p["name"])
        shutil.copytree(p["_dir"], dst, ignore=shutil.ignore_patterns(".git", "tests", "__pycache__", "*.md"))
    b.finish()
    return {"node": n, "files": len(b.rows), "checks": len(all_checks), "plugins": [p["name"] for p in plugins],
            "relays": [r["name"] for r in relays], "wg": wg_ifs}
