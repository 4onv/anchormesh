"""door-vhost: the anchor door shares :443 with the vhosts a host nginx already serves.

Row field (namespace `door_vhost`, optional):

    "door_vhost": {"listen_params": "ssl http2"}

The door server block listens on 443 / [::]:443 like the host vhosts, without default_server (a host that has an
explicit default keeps it; nginx refuses two). `listen_params` must contain `ssl`; default `ssl`. The `http2 on`
directive is dropped (unknown to nginx < 1.25): HTTP/2 on the shared socket is decided by the listen parameters of the
host vhosts, the carrier WSS is HTTP/1.1 Upgrade either way. The eye probes https://127.0.0.1/ with the Host header of
the door name, so they reach the door without SNI. Not combinable with sni-split (both own the door listen).
"""
import re

import anchor_core as ac
from anchor_i18n import T

DOOR_DEST = "/etc/nginx/sites-available/anchor-core.conf"
PARAMS_RE = re.compile(r"^[a-z0-9_= ]{3,60}$")


def params(node):
    return ((node.get("door_vhost") or {}).get("listen_params") or "ssl").strip()


def validate(node, ctx):
    err = []
    dv = node.get("door_vhost")
    if dv is not None and (not isinstance(dv, dict) or set(k for k in dv if not k.startswith("_")) - {"listen_params"}):
        err.append(T("door_vhost.err.obj"))
        return err
    p = params(node)
    if not PARAMS_RE.match(p) or "ssl" not in p.split() or "default_server" in p.split():
        err.append(T("door_vhost.err.params", v=p))
    if "sni-split" in node.get("plugins", []):
        err.append(T("door_vhost.err.sni_split"))
    return err


def transform(dest, text, node):
    if dest != DOOR_DEST:
        return text
    old = "    listen 443 ssl default_server;\n    listen [::]:443 ssl default_server;\n"  # no `http2 on` in the door (nginx 1.24 does not know it)
    if old not in text:
        raise ac.NodeError(T("door_vhost.err.no_listen"))
    p = params(node)
    new = (f"    {T('door_vhost.http.listen')}\n"
           f"    listen 443 {p};\n"
           f"    listen [::]:443 {p};\n")
    return text.replace(old, new, 1)
