"""sni-split: public :443 shared by SNI between the anchor door and a backend (nginx stream + ssl_preread).

Row field (namespace `door`):

    "door": {"sni_split": {"door_listen": "127.0.0.1:P", "backend": "127.0.0.1:P2",
                           "names": ["extra.door.name", "*.zone"], "backend_proxy_protocol": false}}

Door names are tls.name, host and `names`; an empty SNI (access by address, the eye's https://127.0.0.1/ probes) goes
to the door as well. Everything else goes to the backend. `*.zone` is a one-label wildcard (a regular key of the
stream map; exact names win). Without the field the plugin renders nothing and the door is the plain nginx :443.
"""
import json

import anchor_core as ac
from anchor_i18n import T

KEYS = {"door_listen", "backend", "names", "backend_proxy_protocol"}
STREAM_DEST = "/etc/nginx/modules-enabled/99-anchor-core-stream.conf"
BACKEND_SOCK = "/run/anchor-core-sni-backend.sock"
DOOR_DEST = "/etc/nginx/sites-available/anchor-core.conf"


def split(node):
    """None (no field) or {"door", "backend", "names", "backend_pp"}."""
    sp = (node.get("door") or {}).get("sni_split")
    if not sp:
        return None
    tls = node.get("tls", {"name": node["host"]})
    names = sorted({tls.get("name", node["host"]), node["host"], *sp.get("names", [])})
    return {"door": sp["door_listen"], "backend": sp["backend"], "names": names,
            "backend_pp": sp.get("backend_proxy_protocol") is True}


def validate(node, ctx):
    if "door" not in node:
        return []
    d = node["door"]
    if not isinstance(d, dict) or set(d) - {"sni_split"}:
        return [T("sni_split.err.door_obj")]
    sp = d.get("sni_split")
    if not isinstance(sp, dict):
        return [T("sni_split.err.obj")]
    err = [T("sni_split.err.field", field=repr(k), keys=", ".join(sorted(KEYS))) for k in sorted(set(sp) - KEYS)]
    ports = {}
    for k, who in (("door_listen", T("sni_split.who.door")), ("backend", T("sni_split.who.backend"))):
        try:
            h, p = ac.hostport(str(sp.get(k, "")))
        except ValueError:
            h, p = "", 0
        if h != "127.0.0.1" or not 1024 <= p <= 65535:
            err.append(T("sni_split.err.local", key=k))
            continue
        ports[k] = p
        ctx.take("tcp", p, who)
    if len(ports) == 2 and ports["door_listen"] == ports["backend"]:
        err.append(T("sni_split.err.same_port"))
    names = sp.get("names", [])
    if not isinstance(names, list) or not all(isinstance(n, str) and ac.HOST_RE.match(n[2:] if n.startswith("*.") else n)
                                              for n in names):
        err.append(T("sni_split.err.names"))
    if "backend_proxy_protocol" in sp and not isinstance(sp["backend_proxy_protocol"], bool):
        err.append(T("sni_split.err.bpp"))
    return err


def split_key(name):
    """Stream map key: the name as is; `*.zone` -> regex "one label in the zone" without backslashes (dot as [.])."""
    if not name.startswith("*."):
        return name
    return "~*^[a-z0-9-]+[.]" + name[2:].replace(".", "[.]") + "$"


def stream_conf(node):
    """Main-context nginx file (stream) in modules-enabled: the stock Debian/Ubuntu nginx.conf includes it at the top
    level, after 50-mod-stream.conf (load_module)."""
    sp = split(node)
    be = sp["backend"] if sp["backend_pp"] else f"unix:{BACKEND_SOCK}"
    keys = [split_key(n) for n in sp["names"]]
    w = max(len(json.dumps(k)) for k in keys)
    rows = [f'        {json.dumps(k):<{w}} {sp["door"]};' for k in keys]
    out = [
        T("sni_split.stream.head", node=node["name"]),
        T("sni_split.stream.what"),
        T("sni_split.stream.needs"),
        "stream {",
        "    map $ssl_preread_server_name $anchor_sni_upstream {",
        *rows,
        f'        {json.dumps(""):<{w}} {sp["door"]};',
        f"        {'default':<{w}} {be};",
        "    }",
        "    server {",
        "        listen 443;",
        "        listen [::]:443;",
        "        ssl_preread on;",
        "        " + T("sni_split.stream.pp"),
        "        proxy_protocol on;",
        "        proxy_connect_timeout 5s;",
        "        proxy_timeout 86400s;",
        "        proxy_pass $anchor_sni_upstream;",
        "    }",
    ]
    if not sp["backend_pp"]:
        out += [
            "    " + T("sni_split.stream.backend_nopp"),
            "    server {",
            f"        listen unix:{BACKEND_SOCK} proxy_protocol;",
            "        proxy_connect_timeout 5s;",
            "        proxy_timeout 86400s;",
            f"        proxy_pass {sp['backend']};",
            "    }",
        ]
    return "\n".join(out + ["}"]) + "\n"


def transform(dest, text, node):
    """The door vhost behind the split listens on 127.0.0.1:<door_listen> with PROXY protocol (client address from the
    header: the door log and the self-probe map work as before). http2 is dropped: the carrier WSS is HTTP/1.1 Upgrade,
    and `http2 on` is unknown to nginx 1.24 (Ubuntu 24.04)."""
    sp = split(node)
    if dest != DOOR_DEST or not sp:
        return text
    old = "    listen 443 ssl default_server;\n    listen [::]:443 ssl default_server;\n"  # no `http2 on` in the door (nginx 1.24 does not know it)
    if old not in text:
        raise ac.NodeError(T("sni_split.err.no_listen"))
    new = (f"    {T('sni_split.http.listen')}\n"
           f"    listen {sp['door']} ssl default_server proxy_protocol;\n"
           f"    set_real_ip_from 127.0.0.1;\n"
           f"    real_ip_header proxy_protocol;\n")
    return text.replace(old, new, 1)


def files(node, ctx):
    if not split(node):
        return []
    return [("door", STREAM_DEST, stream_conf(node), "0644")]


def env(node):
    sp = split(node)
    return {"DOOR_SPLIT": sp["backend"]} if sp else {}


def packages(node):
    return ["libnginx-mod-stream"] if split(node) else []


def eye_checks(node, checks):
    """After the door checks: the split :443 answers TLS for the door name, the backend accepts TCP."""
    sp = split(node)
    if not sp:
        return checks
    tls_name = node.get("tls", {}).get("name", node["host"])
    add = [{"group": "door", "name": "sni-door", "kind": "tls", "host": "127.0.0.1", "port": 443, "sni": tls_name},
           {"group": "door", "name": "sni-backend", "kind": "cmd", "argv": [
               "bash", "-c", "exec 3<>/dev/tcp/%s/%d" % ac.hostport(sp["backend"])]}]
    i = next((k + 1 for k, c in enumerate(checks) if c["name"] == "door-404"), len(checks))
    return checks[:i] + add + checks[i:]
