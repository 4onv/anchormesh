"""The core bundle on a node that joined by token (CONTRACT §7.7, "One data plane").

`anchormesh up` turns a joined (or `init`-ed) anchor into the same anchor the push rollout gives: it builds the
node's own core row from the join state and a few local facts, renders the bundle on the node with the very render of
`provision-anchor` (`anchor_core.render`) and runs the bundle's `apply.sh` locally. There is no admin machine and no
SSH: every secret (the carrier WireGuard key, the cluster key, the carrier WSS path, board and Gatus tokens) is born
in the state directory of the node and never leaves it; the rendered bundle lives in a temporary 0700 directory and is
deleted after the apply.

The row lists the core plugin `join-service`: the join endpoint moves behind the door :443 (nginx location with a rate
and connection limit), `serve` becomes a unit of an unprivileged user with separate listeners (public part on
loopback, member part on the carrier address), and the member port is opened in the core filter on the carrier
interface only. The same row rendered by `provision-anchor render --node <state>/row.json --secrets <state>` gives a
byte-identical bundle.

Access safeguard: as with `provision-anchor apply`, apply.sh arms the rollback of the filter and sshd
(firewall.rollback_s). Here nothing disarms it automatically: the operator confirms from a NEW ssh session with
`anchormesh confirm`; without it the node restores the previous access by itself.
"""
import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time

import anchor_core as ac
import anchor_join as aj

UP_FILE = "up.json"
ROW_FILE = "row.json"
PLUGIN = "join-service"
DOOR_PREFIX = "/anchormesh"
DEFAULTS = {"uplink": None, "watchdog": "hw", "ssh_port": 22, "rollback_s": 300, "tls_mode": "self-signed",
            "veth_cidr": "10.201.0.0/30", "netns": "plugin", "user": "anchormesh", "public_listen": "127.0.0.1:7947",
            "wss_listen": "127.0.0.1:8443", "board_port": 8447, "gatus_listen": "127.0.0.1:8480",
            "artifacts": "~/.cache/anchor-core/artifacts", "wb": "/usr/local/lib/witness-board/witness-board",
            "site": None, "exec": None, "flow_port": None, "board": True}
FLOW_STALL_S = 5


def default_uplink():
    p = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True)
    f = p.stdout.split()
    return f[f.index("dev") + 1] if "dev" in f else None


def read_trusted(st, f, default=None):
    """up.json / row.json: written by root and kept root's (the state directory belongs to the join service user).
    Under root a file of another owner, or a link, is refused: `site` names a directory of plugins root would run, so
    the service user must not be able to choose it."""
    path = st.p(f)
    try:
        s = os.lstat(path)
    except FileNotFoundError:
        return default
    if os.geteuid() == 0 and (not os.path.isfile(path) or os.path.islink(path) or s.st_uid != 0):
        raise aj.JoinError("up_file_owner", 409, path=path, uid=s.st_uid)
    return st.read_json(f, default)


def options(st, given):
    """up.json of the node (no secrets) updated with the options given now; host and public_ipv4 are required once."""
    up = dict(DEFAULTS, **(read_trusted(st, UP_FILE, {}) or {}))
    up.update({k: v for k, v in given.items() if v is not None})
    if not up.get("uplink"):
        up["uplink"] = default_uplink()
    if not up.get("exec"):
        up["exec"] = os.path.join(ac.ROOT, "bin", "anchormesh")
    for k in ("host", "public_ipv4", "uplink"):
        if not up.get(k):
            raise aj.JoinError("up_option", 400, k=k)
    if not os.path.isabs(up["exec"]) or up["exec"].startswith(("/root/", "/home/")):
        raise aj.JoinError("up_exec", 400, path=up["exec"])
    prod = os.path.dirname(os.path.dirname(os.path.realpath(up["exec"])))
    closed = [f for d in ("bin", "lib") for f in [os.path.join(prod, d, x) for x in os.listdir(os.path.join(prod, d))]
              if os.path.isfile(f) and not os.stat(f).st_mode & 0o004]
    if closed:   # the join service user must read the product
        raise aj.JoinError("up_exec_mode", 400, list=", ".join(sorted(closed)))
    return up


def ensure_secrets(st, name, board=True):
    """Secrets of the bundle born on the node (kept, never regenerated): carrier WSS path, probe key, Gatus push
    token, board tokens and the board token list (sha256 of the tokens). Without a board (up --no-board) the board
    tokens are not born."""
    made = []

    def put(f, text):
        if not os.path.isfile(st.p(f)):
            st.write(f, text + "\n")
            made.append(f)
    put("carrier-wss-path", secrets.token_hex(16))
    put("probe.key", aj.wg_genkey()[0])
    put("gatus-push.token", secrets.token_hex(16))
    if not board:
        return made
    put("board/writer.token", secrets.token_hex(24))
    put("board/read.token", secrets.token_hex(24))
    if not os.path.isfile(st.p("board/tokens.json")) or made:
        sha = {t: hashlib.sha256(open(st.p(f"board/{t}.token"), encoding="utf-8").read().strip().encode()).hexdigest()
               for t in ("writer", "read")}
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        st.write_json("board/tokens.json", {"tokens": [
            {"issued": now, "name": "writer", "role": "watch", "sha256": sha["writer"], "writes": [f"net:*@{name}"]},
            {"issued": now, "name": "read", "role": "read", "sha256": sha["read"]}]})
    return made


def local_row(st, up):
    """The core row of this anchor: carrier = the join carrier (interface, address, key, peers = members), the rest —
    core defaults and the local facts of up.json. Secrets are `secret:<file>` of the state directory."""
    c = st.cluster
    net = ipaddress.IPv4Network(c["cidr"])
    probe_pub = aj.run("wg", "pubkey", inp=open(st.p("probe.key"), encoding="utf-8").read()).stdout.strip()
    member_port = int(st.self_member()["join"].rsplit(":", 1)[1])
    row = {
        "_comment": "Rendered by `anchormesh up` from the join state of this node (CONTRACT §7.7). Secrets stay in the "
                    "state directory; the same row and directory give provision-anchor the same bundle.",
        "name": st.name, "host": up["host"], "ssh": f"root@{up['host']}", "public_ipv4": up["public_ipv4"],
        "uplink": up["uplink"], "roles": ["anchor"], "plugins": [PLUGIN],
        "watchdog": {"device": up["watchdog"]},
        "firewall": {"ssh_port": int(up["ssh_port"]), "rollback_s": int(up["rollback_s"])},
        "tls": {"mode": up["tls_mode"], "name": up["host"]},
        "carrier": {"wg_if": c["wg_if"], "address": f"{st.carrier_ip()}/{net.prefixlen}",
                    "listen_port": int(c["listen_port"]), "wss_listen": up["wss_listen"],
                    "wrap": {"kind": "udp"},   # members peer over UDP; sites may come inside the WSS door (§10)
                    "path": "secret:carrier-wss-path", "private_key": "secret:wg.key",
                    "peers": [{k: v for k, v in p.items() if v is not None} for p in aj.peer_view(st)],
                    "probe": {"public_key": probe_pub, "address": f"{list(net.hosts())[-1]}/32",
                              "private_key": "secret:probe.key"}},
        "revtun": {"user": "revtun", "keys": []},
        # the board is optional (up --no-board, CONTRACT §7.7): no board key in the row at all
        **({"board": {"port": int(up["board_port"]), "tokens": "secret:board/tokens.json",
                      "writer_token": "secret:board/writer.token", "read_token": "secret:board/read.token"}}
           if up.get("board", True) else {}),
        "gatus": {"listen": up["gatus_listen"], "push_token": "secret:gatus-push.token"},
        "eye": {"interval_s": 60, "anchors": []},
        "isolation": {"netns": up["netns"], "veth_cidr": up["veth_cidr"], "deny_extra": [c["cidr"]]},
        "join": {"user": up["user"], "state": st.dir, "exec": up["exec"], "public_listen": up["public_listen"],
                 "member_port": member_port, "prefix": DOOR_PREFIX},
    }
    if up.get("flow_port"):
        # the probe "data flows" of the carrier (CONTRACT §10 item 5): the core attaches the plugin carrier-flow; the
        # port goes into this anchor's member record, so sites check their own path with `anchormesh flow`
        row["carrier"]["flow"] = {"port": int(up["flow_port"]), "bytes": ac.FLOW_MIN, "stall_s": FLOW_STALL_S}
    if aj.ar.mode(st) == "babel":
        # babel cluster: the site links and babeld are kept by `serve` itself (a site joining later needs no new
        # `up`); the join-service plugin opens their ports and interfaces in the core filter by a wildcard
        lo, hi = aj.ar.link_ports(st)
        row["join"]["site_links"] = {"prefix": aj.ar.link_prefix(st), "ports": [lo, hi]}
        if aj.ar.babel_port(st) != aj.ar.BABEL_PORT:
            row["join"]["site_links"]["babel_port"] = aj.ar.babel_port(st)
    return row


def prepare(st, given, log=print):
    """Options, secrets, row.json and the door record of the cluster state. Returns (row, up)."""
    with st.locked():
        st.load()
        if st.role != "anchor":
            raise aj.JoinError("not_anchor", 403, name=st.name)
        if not aj.has_key(st):   # missed at the join: asked of the anchors now (serve keeps asking too)
            aj.fetch_cluster_key(st, wait_s=10, log=log)
        st.cluster_key()     # an anchor that missed the cluster key is not ready for the bundle
        up = options(st, given)
        made = ensure_secrets(st, st.name, board=bool(up.get("board", True)))
        if made:
            log(aj.T("join.up.secrets", list=", ".join(made)))
        row = local_row(st, up)
        st.write_json(UP_FILE, up, own=False)    # root's: the service user never chooses what root runs
        st.write_json(ROW_FILE, row, own=False)
        st.cluster["door"] = {"url": f"https://{up['host']}{DOOR_PREFIX}",
                              "cert": f"/etc/anchor-core/tls/{up['host']}/fullchain.pem",
                              "pin": up["tls_mode"] == "self-signed"}
        st.save()
    return row, up


def render(st, row, up, out):
    site = ac.load_site(up.get("site") or "")
    ac.setup_locale(site)
    plugins = ac.resolve_plugins(row, (), site)
    ac.setup_locale(site, plugins)
    return ac.render(row, st.dir, os.path.expanduser(up["artifacts"]), plugins, out, up["wb"],
                     site.get("registry_fields", []))


def apply(st, given, log=print):
    """Render the bundle of this node locally and run its apply.sh. Returns the exit code of apply.sh."""
    row, up = prepare(st, given, log)
    ifc = row["carrier"]["wg_if"]
    out = tempfile.mkdtemp(prefix="anchormesh-bundle-")
    try:
        os.chmod(out, 0o700)
        s = render(st, row, up, os.path.join(out, "b"))
        log("[render] " + json.dumps(s, ensure_ascii=False))
        # the join made the carrier with `ip link`; from now on wg-quick@<if> owns it (boot, apply.sh syncconf):
        # recreate it under the unit — the carrier of this node blinks once, management (uplink ssh) is not touched
        unit = f"wg-quick@{ifc}.service"
        active = subprocess.run(["systemctl", "is-active", "-q", unit]).returncode == 0
        if not active and subprocess.run(["ip", "link", "show", ifc], capture_output=True).returncode == 0:
            aj.run("ip", "link", "del", ifc)
            log(aj.T("join.up.carrier_to_unit", ifc=ifc))
        p = subprocess.run(["bash", os.path.join(out, "b", "apply.sh")])
        if p.returncode == 0:   # the door carries the WSS carrier: sites learn it from this anchor's member record
            with open(st.p("carrier-wss-path"), encoding="utf-8") as fh:
                aj.set_wss(st, f"wss://{up['host']}/{fh.read().strip()}")
            aj.set_flow(st, int(up["flow_port"]) if up.get("flow_port") else None)
        return p.returncode
    finally:
        shutil.rmtree(out, ignore_errors=True)


def render_only(st, out):
    """Render the bundle from the saved row.json into out (inspection; installs nothing)."""
    st.load()
    row = read_trusted(st, ROW_FILE)
    if row is None:
        raise aj.JoinError("no_row", 400, dir=st.dir)
    return render(st, row, read_trusted(st, UP_FILE, {}) or DEFAULTS, out)


def confirm():
    """Disarm the access safeguard armed by apply.sh (run it from a NEW ssh session: it proves the login works)."""
    p = subprocess.run(["systemctl", "stop", "anchor-access-rollback.timer"], capture_output=True, text=True)
    return p.returncode


def verify():
    """The same verify as `provision-anchor verify`: the node eye and verify hooks of plugins, run locally."""
    return subprocess.run(["bash", "-c", ac.VERIFY_SH]).returncode
