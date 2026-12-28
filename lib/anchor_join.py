"""Joining by token (CONTRACT §7.7): init -> join -> site token.

    init    the first anchor creates the cluster: cluster key, carrier address range, its own WireGuard key
    token   an anchor issues a join token: purpose `anchor` or `site`, a lifetime (at most MAX_TTL), optionally bound
            to one name; the token is printed once and is never stored
    join    a clean node redeems a token at an anchor: it generates its WireGuard key locally (the private key never
            leaves the node), the anchor admits it, both sides configure the carrier; a new anchor then receives the
            cluster key over the carrier and becomes an equal anchor (it can issue tokens and admit nodes itself)
    serve   the anchor service: the public join endpoint and the member endpoint on the carrier address (split
            listeners behind the door :443 when the anchor runs the core bundle — `anchormesh up`, anchor_up.py)
    sync    pull the member list from the anchors over the carrier and apply it (anchors do it inside `serve`)
    agent   the site agent (Linux, OpenWrt): keeps its side of the carrier up (interface, peers, routes), learns new
            anchors and the LAN prefixes of the other sites by sync, routes those prefixes (and the carrier range)
            through the first anchor it reaches in member order — the next one when it stops answering — and reports
            its health to every anchor over the carrier (`POST /v1/report`)

Token: ``amj1.<payload>.<secret>`` (base64url). The payload names the cluster, the purpose, the expiry, a random id,
an optional bound name, the issuing anchor and its join endpoint. The secret is HMAC(cluster key, payload): the
issuing anchor recomputes it, so tokens are not stored (only the ids of redeemed tokens, until expiry); only the
issuing anchor admits by it, so single use holds. The secret never travels: the join request and the answer carry
HMACs keyed with it (the answer verifies only from a holder of the cluster key or of this very token). Everything
exchanged in the clear is public (keys, addresses). The cluster key goes only over the carrier WireGuard, only to
anchors: an anchor token is as powerful as the cluster key and is handed over like one.

State directory (default /etc/anchormesh, 0700; `--state`, $ANCHORMESH_STATE): cluster.json (members), wg.key,
cluster.key (anchors), redeemed.json, issued.json (ids and purposes, no secrets), health.json (the last health of
this node, agent), via.json (the anchor the site routes through, agent), reports.json (health reports of members,
anchors), lock.

Site to site: an anchor peers with every member and routes each site prefix to its site. A site peers with anchors
only; it learns the other sites' prefixes as `routes` (sync answer of an anchor) and hands them, with the carrier
range, to one anchor — the `via` anchor. All sites pick the first anchor that answers a probe in the same member
order, so both directions of a flow go through the same anchor and the WireGuard source check holds.
"""
import base64
import fcntl
import http.client
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import anchor_policy as ap  # noqa: E402 - policy between sites (imports this module back, uses it at call time)
import anchor_routing as ar
import anchor_rekey as rk  # noqa: E402 - key rotation (imports this module back, uses it at call time)
import anchor_trust as at  # noqa: E402 - the trusted anchor set (imports this module back, uses it at call time)
import anchor_version as av
from anchor_i18n import T

TOKEN_PREFIX = "amj1"
PURPOSES = ("anchor", "site")
MAX_TTL = 24 * 3600
DEFAULT_TTL = 3600
CLOCK_SKEW = 300
JOIN_PORT = 7946
STATE_ENV = "ANCHORMESH_STATE"
STATE_DEFAULT = "/etc/anchormesh"
NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{1,30}\Z")
IF_RE = re.compile(r"\A[a-z][a-z0-9-]{0,14}\Z")
WGKEY_RE = re.compile(r"\A[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=\Z")
RFC1918 = [ipaddress.IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
KEEPALIVE = 25
PROBE_TRIES = 2          # pings per anchor when the site picks its via anchor (one lost packet is not a failure)
HEALTH_HS_MAX = 180      # a handshake older than this (s) means the anchor is not reached (WireGuard rekeys every 120 s)
REPORT_MAX = 8192        # bytes of a health report
MAX_CONN = 16            # requests served at a time per listener of `serve`
JOIN_TRIES = 3           # rounds over the token endpoints with the same request (a lost answer is answered again)
JOIN_RETRY_S = 3
# lifecycle (CONTRACT §7.7 "Member lifecycle"): a member no anchor has seen for ttl_s is expired, a member never seen
# by any anchor ghost_s after its admission (a lost answer, an abandoned join) is cleaned as a ghost; an address move
# keeps the old link for move_s; 0 switches a limit off. Tombstones are kept TOMB_KEEP_S.
LIFETIME = {"ttl_s": 30 * 86400, "ghost_s": 86400, "move_s": 86400}
TOMB_KEEP_S = 365 * 86400
LIVE_S = 600             # expiry runs only while some other member was seen this recently (the anchor is not cut off)
PREFIX_LEN = 20          # the largest site prefix by default: a /20 (cluster `prefix_len`, `anchormesh limits`)
PREFIX_LEN_MIN = 8       # the widest limit an anchor admin may set
PREFIXES_MAX = 16        # prefixes of one site
CLAIM_S = 120            # an address claimed for an admission is held by every anchor this long (> a few sync rounds)
CLAIM_TRIES = 8          # candidates tried before the admission is refused as busy (the joiner retries the request)
ROUTE_TYPES = ("unreachable", "blackhole", "prohibit", "throw", "local", "broadcast", "multicast", "anycast", "nat")
REASONS = ("removed", "left", "expired", "ghost", "rotated")   # rotated: the old key of a member that stays


_LOCKS = threading.local()   # state directories whose lock this thread holds (State.locked is re-entrant per thread)


class JoinError(Exception):
    """A refusal with a code (join.err.<code> in the catalog) and an HTTP status for the join endpoint."""

    def __init__(self, code, status=403, **kw):
        self.code, self.status, self.kw = code, status, kw
        super().__init__(T(f"join.err.{code}", **kw))


class ProtoError(JoinError, OSError):
    """A peer this build does not talk to (protocol out of the window, CONTRACT §7.7 "Versions and upgrade"). An
    OSError as well: every caller that skips an unreachable anchor skips it - with this reason in the message."""


# ------------------------------------------------------------------------------------------------ encoding
def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def utc(ts):
    """A time for a person reading a clock message: 2026-11-20 10:00:00 UTC."""
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(ts)))


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def mac(key, label, data):
    return hmac.new(key, label.encode() + b"|" + data, hashlib.sha256).hexdigest()


def token_secret(cluster_key, payload_b64):
    return hmac.new(cluster_key, b"anchormesh-token-v1|" + payload_b64.encode(), hashlib.sha256).digest()


def parse_ttl(s, limit=MAX_TTL):
    m = re.fullmatch(r"(\d+)([smhd]?)", str(s).strip())
    if not m:
        raise JoinError("ttl_bad", 400, v=s)
    ttl = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if limit is None:
        return ttl
    if ttl <= 0 or ttl > limit:
        raise JoinError("ttl_limit", 400, v=s, max=MAX_TTL)
    return ttl


def issue_token(st, purpose, ttl, name=None, now=None, prefixes=None):
    """(token, payload) — the token is returned once; only its id, purpose and expiry are remembered. A site token
    carries the prefixes the site may route (`pf`): the site takes them, or narrower ones, and nothing else."""
    if purpose not in PURPOSES:
        raise JoinError("purpose_bad", 400, v=purpose)
    if prefixes and purpose != "site":
        raise JoinError("prefix_not_site", 400)
    pf = check_prefixes(st, prefixes, name) if prefixes else []
    if name is not None and not NAME_RE.match(name):
        raise JoinError("name_bad", 400, v=name)
    if name is not None and name in {m["name"] for m in st.members}:
        raise JoinError("name_taken", 409, name=name)
    now = int(now if now is not None else time.time())
    # single use is kept by the issuing anchor (redeemed ids are local): the token names it and only it admits
    payload = {"v": 1, "c": st.cluster["id"], "a": st.name, "p": purpose, "id": secrets.token_hex(8), "iat": now,
               "exp": now + ttl, "n": name, "ep": [st.self_member()["join"]], "cidr": st.cluster["cidr"]}
    if st.self_member().get("added"):   # this very anchor, not a later one of the same name (its redeemed ids differ)
        payload["aa"] = int(st.self_member()["added"])
    if purpose == "site":
        payload["pf"] = pf
    door = st.cluster.get("door")
    if door:   # the anchor runs the core bundle: joins go only through its door :443 (join-service), never to the port
        payload["ep"] = [door["url"]]
        if door.get("pin"):   # self-signed door: the joining node pins the certificate from the token
            payload["fp"] = cert_fingerprint(door["cert"])
    rk.check_fresh(st)   # a newer cluster key is known and not here yet: no token under the old one
    if rk.meta(st)["gen"]:
        payload["kg"] = rk.meta(st)["gen"]   # the generation of the cluster key (a refusal names an older one)
    payload["pv"] = av.PROTO   # the protocol of the issuing anchor: a joining node out of its window stops before asking
    pb = b64e(canon(payload))
    token = f"{TOKEN_PREFIX}.{pb}.{b64e(token_secret(st.cluster_key(), pb))}"
    with st.locked():
        issued = st.read_json("issued.json", [])
        issued = [x for x in issued if x["exp"] > now] + [{k: payload[k] for k in ("id", "p", "n", "iat", "exp")}]
        st.write_json("issued.json", issued)
    return token, payload


def cert_fingerprint(path):
    """sha256 (hex) of the DER of the first certificate in a PEM file — the door pin carried by a token."""
    import ssl
    try:
        with open(path, encoding="ascii") as fh:
            pem = fh.read()
        first = pem[:pem.index("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")] + "\n"
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(first)).hexdigest()
    except (OSError, ValueError) as e:
        raise JoinError("door_cert", 500, path=path, err=e)


def decode_token(token):
    """(payload dict, payload_b64, secret bytes) of a token as presented by the joining node (no verification)."""
    try:
        pre, pb, sb = token.strip().split(".")
        if pre != TOKEN_PREFIX:
            raise ValueError
        payload = json.loads(b64d(pb))
        secret = b64d(sb)
        if not isinstance(payload, dict) or len(secret) != 32:
            raise ValueError
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        raise JoinError("token_malformed", 400)
    return payload, pb, secret


# ------------------------------------------------------------------------------------------------ state
class State:
    def __init__(self, path=None):
        self.dir = os.path.abspath(os.path.expanduser(path or os.environ.get(STATE_ENV) or STATE_DEFAULT))
        self.cluster = None
        self.migrated = False   # the last load migrated an older format in memory (written by the next save)

    def p(self, f):
        return os.path.join(self.dir, f)

    def exists(self):
        return os.path.isfile(self.p("cluster.json"))

    def load(self):
        if not self.exists():
            raise JoinError("no_state", 500, dir=self.dir)
        c = self.read_json("cluster.json")
        self.refuse_newer(c)   # written by a newer build: no downgrade over it
        try:
            self.cluster, self.migrated = av.migrate(c)
        except (ValueError, AttributeError):
            raise JoinError("state_bad", 409, dir=self.dir, v=c.get("v") if isinstance(c, dict) else "?")
        return self

    def refuse_newer(self, c):
        if av.newer(c) is not None:
            raise JoinError("state_newer", 409, dir=self.dir, v=av.newer(c), by=c.get("product") or "?",
                            state=av.STATE, version=av.VERSION)

    def save(self):
        self.refuse_newer(self.read_json("cluster.json"))   # a newer build wrote it meanwhile: never written back older
        self.cluster["v"] = av.STATE
        self.cluster["product"] = av.VERSION   # the build that wrote the state last (data only)
        self.write_json("cluster.json", self.cluster)

    def read_json(self, f, default=None):
        try:
            with open(self.p(f), encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return default

    def write_json(self, f, obj, own=True):
        self.write(f, json.dumps(obj, indent=1, sort_keys=True) + "\n", own=own)

    def write(self, f, text, own=True):
        """Atomic write. The state directory may belong to the unprivileged join service user, and root writes into it
        too: nothing here follows a symlink (a planted link never redirects a root write or chown), a subdirectory must
        stay inside the state directory. own=False: the file stays root's (files root trusts — `up`'s options)."""
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        tmp = self.p(f + ".tmp")
        os.makedirs(os.path.dirname(tmp), mode=0o700, exist_ok=True)
        if os.path.realpath(os.path.dirname(tmp)) != os.path.join(os.path.realpath(self.dir),
                                                                  os.path.dirname(f)).rstrip("/"):
            raise JoinError("state_link", 500, path=os.path.dirname(tmp))
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            if own:
                self.own(fh.fileno())
        os.replace(tmp, self.p(f))

    def own(self, fd):
        """root writing into a state directory owned by the join service user (`up`, join-service plugin): the file
        (an open descriptor — never a path a link could redirect) gets the owner of the directory, so the
        unprivileged `serve` keeps reading and writing it."""
        if os.geteuid() != 0:
            return
        st = os.stat(self.dir)
        if st.st_uid != 0:
            os.fchown(fd, st.st_uid, st.st_gid)

    def locked(self):
        """The state lock (flock on `lock`). Re-entrant within a thread: a second open + flock of the same file in one
        process waits for itself for ever (e.g. `up` holding it while the cluster key arrives); other threads and
        processes still exclude each other."""
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        st = self
        held = _LOCKS.__dict__.setdefault("dirs", {})

        class _L:
            def __enter__(self):
                if held.get(st.dir):
                    held[st.dir] += 1
                    self.fh = None
                    return
                self.fh = os.fdopen(os.open(st.p("lock"), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
                                            0o600), "a")
                st.own(self.fh.fileno())
                fcntl.flock(self.fh, fcntl.LOCK_EX)
                held[st.dir] = 1

            def __exit__(self, *a):
                held[st.dir] -= 1
                if self.fh is not None:
                    held.pop(st.dir, None)
                    fcntl.flock(self.fh, fcntl.LOCK_UN)
                    self.fh.close()
        return _L()

    @property
    def name(self):
        return self.cluster["self"]

    @property
    def role(self):
        return self.self_member()["role"]

    @property
    def members(self):
        return self.cluster["members"]

    def self_member(self):
        return next(m for m in self.members if m["name"] == self.cluster["self"])

    def anchors(self):
        return [m for m in self.members if m["role"] == "anchor"]

    def cluster_key(self):
        try:
            with open(self.p("cluster.key"), "rb") as fh:
                return b64d(fh.read().decode().strip())
        except FileNotFoundError:
            raise JoinError("no_cluster_key", 403)

    def carrier_ip(self, m=None):
        return str(ipaddress.IPv4Interface((m or self.self_member())["address"]).ip)

    def tombstones(self):
        return self.cluster.setdefault("tombstones", [])

    def revoked(self):
        """Public keys of removed members: never admitted or merged again."""
        return {t["public_key"] for t in self.cluster.get("tombstones", [])}

    def member_by_ip(self, ip, now=None):
        """The member owning a carrier source address — its address, or its former one while an address move lasts."""
        others = [m for m in self.members if m["name"] != self.name]
        m = next((m for m in others if self.carrier_ip(m) == ip), None)   # the current address first, always
        if m is not None:
            return m
        prev = [m for m in others if ar.prev_address(m, now) and str(ipaddress.IPv4Interface(ar.prev_address(m, now)).ip) == ip]
        return prev[0] if len(prev) == 1 else None   # two members claiming one former address: nobody


# ------------------------------------------------------------------------------------------------ WireGuard
def run(*argv, inp=None, check=True):
    p = subprocess.run(argv, input=inp, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise JoinError("cmd_failed", 500, cmd=" ".join(argv), err=(p.stderr or p.stdout).strip())
    return p


def wg_genkey():
    priv = run("wg", "genkey").stdout.strip()
    return priv, run("wg", "pubkey", inp=priv + "\n").stdout.strip()


def site_routes(st):
    """The other sites' prefixes this site may route over the carrier: private, outside the carrier range, not its own
    prefixes and not its own networks (a bad entry from an anchor never takes over a local network)."""
    if st.role != "site":
        return []
    cidr = ipaddress.IPv4Network(st.cluster["cidr"])
    own = [ipaddress.IPv4Network(x) for x in st.self_member().get("prefixes", [])]
    local = None
    out, held = [], []
    for s in st.cluster.get("routes", []):
        try:
            n = ipaddress.IPv4Network(s, strict=True)
        except (TypeError, ValueError):
            continue
        if local is None:
            local = local_nets(st)
        if not any(n.subnet_of(r) for r in RFC1918) or n.overlaps(cidr) or any(n.overlaps(x) for x in own):
            continue
        hit = next((x for x in local if n.overlaps(x)), None)
        if hit is not None:   # the site already routes it (or a part of it) itself: its route is never overridden
            held.append(f"{n} ~ {hit}")
            continue
        out.append(str(n))
    _HELD[st.dir] = held
    return out


_HELD = {}       # state dir -> the other sites' prefixes not routed here (they overlap a local route), "PREFIX ~ LOCAL"
_HELD_LOGGED = {}


def held_routes(st, log=print):
    """Prefixes of other sites this site does not route because it already has a route of its own there; logged when
    the list changes (an operator sees why a site is not reached), kept in the health report."""
    held = _HELD.get(st.dir, [])
    prev = _HELD_LOGGED.get(st.dir)
    if prev != held:
        _HELD_LOGGED[st.dir] = held
        if held:
            log(T("join.route.held", list="; ".join(held)))
        elif prev:
            log(T("join.route.held_none"))
    return held


def via_anchor(st):
    """The anchor this site routes the other sites through (via.json, kept by the agent); None for an anchor."""
    if st.role != "site":
        return None
    v = (st.read_json("via.json", {}) or {}).get("via")
    return v if v in {m["name"] for m in at.effective(st)} else None


def peer_view(st, via=None, adapters=None):
    """WireGuard peers of this node from the member list: an anchor peers with every member, a site — with anchors
    of its working set (anchor_trust.effective); the via anchor of a site also carries the carrier range and the
    other sites' prefixes."""
    me = st.self_member()
    if adapters is None:
        adapters = peer_links(st)
    babel = ar.mode(st) == "babel"
    via = None if babel else via if via is not None else via_anchor(st)
    extra = [st.cluster["cidr"]] + site_routes(st) if via else []
    trusted = {m["name"] for m in at.effective(st)} if me["role"] == "site" else None
    out = []
    for m in st.members:
        if m["name"] == me["name"] or (me["role"] == "site" and m["role"] != "anchor"):
            continue
        if trusted is not None and m["name"] not in trusted:
            continue   # an anchor outside the anchor-set document: no peer of this site (anchor_trust)
        if babel and (me["role"] == "site" or m["role"] == "site"):
            continue   # babel: every site <-> anchor pair is its own link interface (anchor_routing.links)
        pv = ar.prev_address(m)
        out.append({"name": m["name"], "public_key": m["public_key"],
                    "allowed_ips": [f"{st.carrier_ip(m)}/32"] + ([pv] if pv and pv != m["address"] else [])
                    + list(m.get("prefixes", []))
                    + (extra if m["name"] == via else []),
                    "endpoint": site_endpoint(st, m, adapters), "keepalive": KEEPALIVE})
    return out


WSS_RE = re.compile(r"\A(wss?)://([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?/([A-Za-z0-9._~-]{1,128})\Z")
SITE_MTU = {"udp": 1420, "wss": 1280}   # default carrier MTU of a site by transport (WSS: room for the TCP/TLS framing)


def check_wss(url):
    """`wss://HOST[:PORT]/PATH` (or ws:// behind other TLS) of an anchor's WSS carrier door. Returns (base, path)."""
    m = WSS_RE.match(url if isinstance(url, str) else "")
    if not m or (m.group(3) and not 0 < int(m.group(3)) < 65536):
        raise JoinError("wss_bad", 400, v=url)
    return f"{m.group(1)}://{m.group(2)}" + (f":{m.group(3)}" if m.group(3) else ""), m.group(4)


def peer_links(st):
    """Local transport adapters. Only a loopback port or passive anchor is allowed.
    This file never grants membership or supplies keys or routes."""
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError
        return obj

    try:
        fd = os.open(st.p("peer-links.json"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    except OSError:
        raise JoinError("peer_links", 500) from None
    try:
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError
            data = f.read(65537)
        if len(data) > 65536 or ar.mode(st) != "babel":
            raise ValueError
        entries = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        if not isinstance(entries, dict):
            raise ValueError
        for name, port in entries.items():
            if not NAME_RE.fullmatch(name):
                raise ValueError
            if port is None and st.role == "anchor":
                continue
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError
        if st.role == "site" and entries and site_cfg(st).get("transport", "udp") != "udp":
            raise ValueError
        return entries
    except (ValueError, OSError, RecursionError):
        raise JoinError("peer_links", 500) from None


def site_cfg(st):
    """site.json of a site (agent v2): transport, MTU, filter policy; {} when absent or not a site."""
    if st.role != "site":
        return {}
    c = st.read_json("site.json", {})
    return c if isinstance(c, dict) else {}


def site_endpoint(st, m, adapters=None):
    """A site carried over WSS reaches an anchor through its local wstunnel client (site.json transport wss, the
    local port in wss.json); otherwise — the anchor's public endpoint (plain UDP)."""
    if adapters is None:
        adapters = peer_links(st)
    if m.get("role") == "anchor" and m["name"] in adapters:
        port = adapters[m["name"]]
        return None if port is None else f"127.0.0.1:{port}"
    if m.get("wss") and site_cfg(st).get("transport") == "wss":
        port = (st.read_json("wss.json", {}) or {}).get(m["name"])
        if isinstance(port, int):
            return f"127.0.0.1:{port}"
    if st.role == "site" and ar.mode(st) == "babel" and m.get("endpoint"):
        return f"{m['endpoint'].rsplit(':', 1)[0]}:{ar.link_port(st, m, st.self_member())}"
    return m.get("endpoint")


def site_mtu(st):
    c = site_cfg(st)
    return c.get("mtu") or SITE_MTU.get(c.get("transport", "udp"), SITE_MTU["udp"])


def apply_wg(st, via=None):
    """Bring the carrier interface to the member list (idempotent): interface, address, key, port, peers, routes;
    static routes no longer wanted on it are removed. Babel clusters: anchors keep the main interface (anchor peers),
    every site <-> anchor pair gets its link interface (anchor_routing), an anchor outside the core bundle runs babeld."""
    c, me = st.cluster, st.self_member()
    ifc = c["wg_if"]
    if ar.mode(st) == "babel":
        if me["role"] == "site":
            rr = site_routes(st)
            adapters = peer_links(st)
            bad = ar.apply_links(st, lambda a: site_endpoint(st, a, adapters), rr, site_mtu(st),
                                 link_mtu={name: SITE_MTU["wss"] for name in adapters})
            ar.apply_table(st, rr)
            return bad
        bad = _apply_main(st, via)
        bad += ar.apply_links(st)
        ar.apply_table(st)
        anchor_babeld(st)
        ap.apply_anchor(st)
        return bad
    bad = _apply_main(st, via)
    ap.apply_anchor(st)   # policy between sites (an anchor; a site has its own filter)
    return bad


def anchor_babeld(st, log=print):
    """babeld of an anchor, kept by `serve` (with or without `up`: the row of `up` carries no Babel block in a babel
    cluster, so a site joining later is served without a new `up`)."""
    text = ar.anchor_babeld_conf(st)
    try:
        if text is None:
            ar.babeld_stop(st)
        else:
            ar.babeld_ensure(st, text, log)
    except (OSError, RuntimeError) as e:
        log(str(e))


def _apply_main(st, via=None):
    adapters = peer_links(st)
    c, me = st.cluster, st.self_member()
    ifc = c["wg_if"]
    if run("ip", "link", "show", ifc, check=False).returncode != 0:
        run("ip", "link", "add", ifc, "type", "wireguard")
    addr = f"{st.carrier_ip()}/{ipaddress.IPv4Network(c['cidr']).prefixlen}"
    run("ip", "address", "replace", addr, "dev", ifc)
    ar.prune_addrs(ifc, addr)   # an address move: the old carrier address goes
    args = ["wg", "set", ifc, "private-key", st.p("wg.key")]
    if me["role"] == "anchor":
        args += ["listen-port", str(c["listen_port"])]
    run(*args)
    want = {p["public_key"]: p for p in peer_view(st, via, adapters)}
    have = run("wg", "show", ifc, "peers").stdout.split()
    for k in have:
        if k not in want:
            run("wg", "set", ifc, "peer", k, "remove")
    bad = []
    for k, p in want.items():
        a = ["wg", "set", ifc, "peer", k, "allowed-ips", ",".join(p["allowed_ips"]),
             "persistent-keepalive", str(p["keepalive"])]
        if p.get("endpoint"):
            a += ["endpoint", p["endpoint"]]
        if run(*a, check=False).returncode != 0:
            bad.append(p["name"])   # one broken member must not keep the others (and later admits) down
    if me["role"] == "site":   # agent v2: the carrier MTU of the transport (site.json)
        run("ip", "link", "set", ifc, "mtu", str(site_mtu(st)), check=False)
    run("ip", "link", "set", ifc, "up")
    if ar.mode(st) == "babel":
        run("ip", "-6", "address", "replace", ar.ll(st), "dev", ifc, check=False)
        ar.prune_addrs6(ifc, ar.ll(st))
    keep = [f"{st.carrier_ip(m)}/32" for m in st.members if m["public_key"] in want]
    for p in want.values():
        for pre in p["allowed_ips"][1:]:
            if pre == c["cidr"]:   # the connected route of the carrier address already covers it
                continue
            keep.append(pre)
            if run("ip", "route", "replace", pre, "dev", ifc, check=False).returncode != 0:
                bad.append(p["name"])
    ar.prune_routes(ifc, keep)   # a via change, a removed member: stale static routes go
    return bad


def carrier_row(st):
    """The `carrier` block of a core node row (CONTRACT §1) for this anchor — the bridge to provision-anchor render."""
    c = st.cluster
    return {"wg_if": c["wg_if"], "address": f"{st.carrier_ip()}/{ipaddress.IPv4Network(c['cidr']).prefixlen}",
            "listen_port": c["listen_port"], "private_key": "secret:wg.key",
            "peers": [{k: v for k, v in p.items() if v is not None} for p in peer_view(st)]}


# ------------------------------------------------------------------------------------------------ checks
def check_endpoint(ep):
    m = re.fullmatch(r"([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):(\d{1,5})", ep if isinstance(ep, str) else "")
    if not m or not 0 < int(m.group(2)) < 65536:
        raise JoinError("endpoint_bad", 400, v=ep)
    return ep


def prefix_len(st):
    """The longest-allowed size of a site prefix as a prefix length (cluster `prefix_len`, default /20)."""
    v = st.cluster.get("prefix_len", PREFIX_LEN)
    return v if isinstance(v, int) and not isinstance(v, bool) and PREFIX_LEN_MIN <= v <= 32 else PREFIX_LEN


def check_prefixes(st, prefixes, name, bound=None):
    """Site prefixes: private IPv4 outside the carrier range, not larger than the cluster limit (prefix_len), at most
    PREFIXES_MAX, not overlapping another site, the networks or routes of this node; `bound` (the prefixes of the
    token) — each one inside a bound prefix."""
    cidr = ipaddress.IPv4Network(st.cluster["cidr"])
    if not isinstance(prefixes, (list, tuple)) or len(prefixes) > PREFIXES_MAX:
        raise JoinError("prefix_count", 400, max=PREFIXES_MAX)
    out = []
    local = None
    for s in prefixes:
        try:
            n = ipaddress.IPv4Network(s, strict=True)
        except (TypeError, ValueError):
            raise JoinError("prefix_bad", 400, v=s)
        if not any(n.subnet_of(r) for r in RFC1918) or n.overlaps(cidr):
            raise JoinError("prefix_bad", 400, v=s)
        if n.prefixlen < prefix_len(st):
            raise JoinError("prefix_size", 400, v=s, len=prefix_len(st))
        if bound is not None and not any(n.subnet_of(ipaddress.IPv4Network(b)) for b in bound):
            raise JoinError("prefix_unbound", 403, v=s, bound=" ".join(bound) or "-")
        if local is None:
            local = local_nets(st)
        hit = next((x for x in local if n.overlaps(x)), None)
        if hit is not None:
            raise JoinError("prefix_local", 400, v=s, local=hit)
        for m in st.members:
            if m["name"] != name and any(n.overlaps(ipaddress.IPv4Network(x)) for x in m.get("prefixes", [])):
                raise JoinError("prefix_taken", 409, v=s, name=m["name"])
        out.append(str(n))
    return out


def ours(st, dev):
    """A carrier or link interface of this cluster (its addresses and routes are anchormesh's own business)."""
    return dev == st.cluster["wg_if"] or (dev or "").startswith(ar.link_prefix(st))


def local_nets(st):
    """Networks this node already reaches without anchormesh — its own addresses and the routes of its main table
    (except the default route, the carrier and link interfaces, routes Babel installed and unreachable/blackhole
    entries): a site prefix never takes them over, neither at admission nor when the routes reach a site."""
    p = run("ip", "-4", "-o", "address", "show", check=False)
    out = []
    for ln in p.stdout.splitlines():
        f = ln.split()
        if len(f) > 3 and not ours(st, f[1].split("@")[0]):
            out.append(ipaddress.IPv4Interface(f[3]).network)
    for ln in run("ip", "-4", "route", "show", "table", "main", check=False).stdout.splitlines():
        f = ln.split()
        if f and f[0] == "unicast":
            f = f[1:]
        if not f or f[0] in ROUTE_TYPES or f[0] == "default":
            continue
        dev = f[f.index("dev") + 1] if "dev" in f[:-1] else None
        proto = f[f.index("proto") + 1] if "proto" in f[:-1] else ""
        if ours(st, dev) or proto in ("babel", "42"):
            continue
        try:
            out.append(ipaddress.IPv4Network(f[0] if "/" in f[0] else f[0] + "/32", strict=False))
        except ValueError:
            pass
    for m in st.anchors():
        try:
            out.append(ipaddress.IPv4Network(m["endpoint"].rsplit(":", 1)[0] + "/32"))
        except (KeyError, ValueError):
            pass
    out += nameservers()   # a resolver reached by the default route only: a site prefix never pulls it into a tunnel
    return out


def nameservers(files=("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/tmp/resolv.conf.d/resolv.conf.auto")):
    """IPv4 resolvers of this node (/32; loopback stubs skipped)."""
    out = []
    for f in files:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    w = ln.split()
                    if len(w) >= 2 and w[0] == "nameserver":
                        try:
                            a = ipaddress.IPv4Address(w[1])
                        except ValueError:
                            continue
                        if not a.is_loopback and ipaddress.IPv4Network(f"{a}/32") not in out:
                            out.append(ipaddress.IPv4Network(f"{a}/32"))
        except OSError:
            pass
    return out


GUARD_TABLE = "anchormesh_guard"
_GUARD = {}   # state dir -> the last guard text applied (re-applied when it changes or the table is gone)


def member_ports(st):
    """TCP ports of the member endpoints of every anchor (the port of its `join` endpoint) and of this cluster."""
    out = {int(st.cluster.get("join_port") or JOIN_PORT)}
    for a in st.anchors():
        try:
            out.add(int(str(a.get("join", "")).rsplit(":", 1)[1]))
        except (IndexError, ValueError):
            pass
    return sorted(out)


def guard_text(st):
    """The guard of the member endpoints on this node. A member endpoint names the caller by its carrier source
    address, so on the calling node that address must stand for the node itself, not for anyone who shares it:
    - output: to the member ports of the carrier range only processes of root and of the join service user (the
      owner of the state directory) — another local user, a service or a container in the host namespace can not
      speak as this node (fetch the cluster key from another anchor, leave, rekey);
    - forward: to the member ports of the carrier range only what comes in over the carrier and link interfaces —
      a LAN host or a container masqueraded behind this node can not either."""
    uids = ", ".join(str(u) for u in sorted({0, os.stat(st.dir).st_uid}))
    ports = ", ".join(str(p) for p in member_ports(st))
    cidr = st.cluster["cidr"]
    return "\n".join([
        f"table inet {GUARD_TABLE}", f"delete table inet {GUARD_TABLE}", f"table inet {GUARD_TABLE} {{",
        "\tchain output {", "\t\ttype filter hook output priority -10; policy accept;",
        f"\t\tip daddr {cidr} tcp dport {{ {ports} }} meta skuid != {{ {uids} }} reject with tcp reset",
        "\t}", "\tchain forward {", "\t\ttype filter hook forward priority -10; policy accept;",
        f'\t\tiifname "{st.cluster["wg_if"]}" return', f'\t\tiifname "{ar.link_prefix(st)}*" return',
        f"\t\tip daddr {cidr} tcp dport {{ {ports} }} reject with tcp reset", "\t}", "}", ""])


def apply_guard(st, log=print, force=False):
    """Keep the guard table (serve on an anchor, the agent on a site; idempotent). Without nft — said once."""
    if shutil.which("nft") is None:
        if not _GUARD.get(("told", st.dir)):
            log(T("join.guard.no_nft"))
            _GUARD[("told", st.dir)] = True
        return False
    text = guard_text(st)
    if not force and _GUARD.get(st.dir) == text \
            and run("nft", "list", "table", "inet", GUARD_TABLE, check=False).returncode == 0:
        return True
    p = run("nft", "-f", "-", inp=text, check=False)
    if p.returncode != 0:
        log(T("join.guard.apply_failed", err=(p.stderr or "").strip()[-300:]))
        return False
    _GUARD[st.dir] = text
    return True


def remove_guard():
    if shutil.which("nft"):
        run("nft", "delete", "table", "inet", GUARD_TABLE, check=False)


def carrier_src_ok(st, src):
    """The route back to a source goes out through a carrier or link interface of this cluster. A member is named by
    its carrier source address; that holds only while the answer goes back into WireGuard (a spoofed SYN from the
    uplink then never sees the SYN-ACK). Without the core filter (bare `serve`) a packet to the carrier address may
    also come in over the uplink: when the route to that member is missing (peer not installed, carrier down) the
    answer would leave over the uplink to whoever sent it. Fails closed (no `ip`, no route, a local address)."""
    try:
        ipaddress.IPv4Address(src)
        out = run("ip", "-4", "-o", "route", "get", src, check=False).stdout.split()
    except (ValueError, OSError):
        return False
    if not out or out[0] in ROUTE_TYPES or "dev" not in out[:-1]:
        return False
    return ours(st, out[out.index("dev") + 1])


def nums(st, m):
    """Host numbers a member holds: its address, its link number (kept by a move) and its former address while the
    move lasts."""
    out = {ar.host_n(st, m), ar.link_n(st, m)}
    pv = ar.prev_address(m)
    if pv:
        out.add(ar.host_n(st, {"address": pv}))
    return out


def allocate(st, exclude=(), pick=None):
    """The first free carrier address (members, their link numbers and former addresses, `exclude`);
    pick: a chooser over the free ones (a retry after a clash takes a random
    one, so two anchors do not meet on the next address again)."""
    net = ipaddress.IPv4Network(st.cluster["cidr"])
    used = {n for m in st.members for n in nums(st, m)} | set(exclude)
    free = [n for n in range(1, net.num_addresses - 1) if n not in used]
    if not free:
        raise JoinError("cidr_full", 409)
    return f"{net.network_address + (pick(free) if pick else free[0])}/32"


def claims(st, now=None):
    """Live address claims of admissions in progress (claims.json {n: {key, until, by}}); the caller holds the lock."""
    now = int(time.time() if now is None else now)
    return {int(k): v for k, v in (st.read_json("claims.json", {}) or {}).items()
            if isinstance(v, dict) and v.get("until", 0) > now and str(k).isdigit()}


def busy(st, key, now=None):
    """Host numbers not free for a node with WireGuard key `key`: held by other members, claimed for other keys."""
    out = {n for m in st.members if m["public_key"] != key for n in nums(st, m)}
    return out | {n for n, c in claims(st, now).items() if c.get("key") != key}


def hold_claim(st, n, key, by, now=None):
    """Claim host number n for key (the caller holds the lock). False — busy here."""
    now = int(time.time() if now is None else now)
    if n in busy(st, key, now):
        return False
    c = {k: v for k, v in claims(st, now).items() if v.get("key") != key}
    c[n] = {"key": key, "until": now + CLAIM_S, "by": by, "roster": claim_roster(st)}
    st.write_json("claims.json", {str(k): v for k, v in sorted(c.items())})
    return True


def release_claim(st, key):
    c = {k: v for k, v in claims(st).items() if v.get("key") != key}
    st.write_json("claims.json", {str(k): v for k, v in sorted(c.items())})


def claim_roster(st):
    """Order-independent membership fingerprint. Route costs are not identities."""
    rows = sorted((m["name"], m["public_key"], m["address"]) for m in st.anchors())
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def check_local_hold(st, address, key):
    """Under the commit lock: a roster edit, expiry or superseded claim requires a retry."""
    hold = claims(st).get(ar.host_n(st, {"address": address}), {})
    if hold.get("key") != key or hold.get("by") != st.name or hold.get("roster") != claim_roster(st):
        raise JoinError("address_busy", 503)


def accept_claim(st, src, raw, now=None):
    """POST /v1/claim from another anchor (over the carrier, the source names it): hold the address it is about to
    give, unless a member here holds it or another admission claimed it. True — held, False — busy."""
    member = st.member_by_ip(src, now)
    if member is None or member["role"] != "anchor":
        raise JoinError("not_anchor", 403, name=member["name"] if member else src)
    try:
        c = json.loads(raw)
        n, key = int(c["n"]), str(c["key"])
        if not WGKEY_RE.match(key) or not 0 < n < ipaddress.IPv4Network(st.cluster["cidr"]).num_addresses - 1:
            raise ValueError
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        raise JoinError("report_bad", 400)
    with st.locked():
        st.load()
        if st.cluster.get("removed") or ("roster" in c and c["roster"] != claim_roster(st)):
            raise JoinError("address_busy", 503)
        return hold_claim(st, n, key, member["name"], now)


def claim_round(st, n, key):
    """Ask every other anchor to hold host number n for key. Returns (busy at: names, unreachable: names)."""
    taken, gone = [], []
    roster = claim_roster(st)
    for a in [m for m in st.anchors() if m["name"] != st.name]:
        try:
            code, _ = http_json(member_url(st, a, "/v1/claim"), {"n": n, "key": key, "roster": roster}, timeout=3)
        except (OSError, ValueError):
            code = 0
        if code == 409:
            taken.append(a["name"])
        elif code != 200:
            gone.append(a["name"])
    return taken, gone


def agree_address(st, key, now=None, log=print, move=False):
    """Require a hold from each known anchor. Subdividing the pool by roster size is unsafe during churn.
    Not under the lock across the round: two anchors claiming at once must answer
    each other. None — the key is a member already (a repeated request)."""
    import random
    excl = set()
    for i in range(CLAIM_TRIES):
        with st.locked():
            st.load()
            if not move and any(m["public_key"] == key for m in st.members):
                return None
            b = busy(st, key, now)
            addr = allocate(st, excl | b, pick=random.choice if i else None)
            n = ar.host_n(st, {"address": addr})
            if not hold_claim(st, n, key, st.name, now):
                excl.add(n)
                continue
            roster = claim_roster(st)
            started = time.monotonic()
        taken, gone = claim_round(st, n, key)
        with st.locked():
            st.load()
            if gone or roster != claim_roster(st) or time.monotonic() - started >= CLAIM_S:
                release_claim(st, key)
                raise JoinError("address_busy", 503)
        if taken:
            log(T("join.addr.clash", address=addr, anchors=", ".join(taken)))
            excl.add(n)
            continue
        return addr
    raise JoinError("address_busy", 503)


# ------------------------------------------------------------------------------------------------ init
def init(st, name, endpoint, join, cidr, wg_if, listen_port, now=None, routing="babel", cost=None, plen=None,
         babel_port=None):
    if st.exists():
        raise JoinError("state_exists", 409, dir=st.dir)
    if not NAME_RE.match(name):
        raise JoinError("name_bad", 400, v=name)
    if not IF_RE.match(wg_if):
        raise JoinError("wg_if_bad", 400, v=wg_if)
    net = ipaddress.IPv4Network(cidr, strict=True)
    if not net.is_private or net.prefixlen > 29:
        raise JoinError("cidr_bad", 400, v=cidr)
    check_endpoint(endpoint)
    check_endpoint(join)
    if routing not in ar.ROUTINGS:
        raise JoinError("routing_bad", 400, v=routing)
    if routing == "babel" and not ar.port_room(str(net), listen_port):
        raise JoinError("routing_ports", 400, port=listen_port, cidr=net)
    check_cost(cost)
    check_plen(plen)
    if babel_port is not None and (routing != "babel" or isinstance(babel_port, bool) or not isinstance(babel_port, int)
                                   or not 1024 <= babel_port <= 65535 - (ar.BABEL_LOCAL_PORT - ar.BABEL_PORT)
                                   or listen_port <= babel_port < listen_port + net.num_addresses):
        raise JoinError("babel_port_bad", 400, v=babel_port, hi=65535 - (ar.BABEL_LOCAL_PORT - ar.BABEL_PORT))
    priv, pub = wg_genkey()
    st.write("wg.key", priv + "\n")
    st.write("cluster.key", b64e(secrets.token_bytes(32)) + "\n")
    me = {"name": name, "role": "anchor", "public_key": pub, "address": f"{next(net.hosts())}/32",
          "endpoint": endpoint, "join": join, "added": int(now or time.time()), "via": name}
    if cost:
        me["cost"] = cost
    st.cluster = {"v": av.STATE, "id": secrets.token_hex(8), "cidr": str(net), "wg_if": wg_if, "listen_port": listen_port,
                  "join_port": int(join.rsplit(":", 1)[1]), "self": name, "members": [me], "routing": routing}
    if plen is not None:
        st.cluster["prefix_len"] = plen
    if babel_port is not None and babel_port != ar.BABEL_PORT:
        st.cluster["babel_port"] = babel_port
    st.save()
    apply_wg(st)
    return st.cluster


def check_plen(v):
    if v is not None and (not isinstance(v, int) or isinstance(v, bool) or not PREFIX_LEN_MIN <= v <= 32):
        raise JoinError("prefix_len_bad", 400, v=v, min=PREFIX_LEN_MIN)
    return v


def set_limits(st, plen=None):
    """`anchormesh limits`: the largest site prefix this anchor admits or accepts from the others (a prefix length).
    Joining anchors inherit it; a change is made on every anchor (a record over the limit of an anchor is refused
    there at the sync)."""
    with st.locked():
        _anchor_locked(st)
        if plen is not None:
            st.cluster["prefix_len"] = check_plen(plen)
            st.save()
    return {"prefix_len": prefix_len(st), "prefixes_max": PREFIXES_MAX}


def check_cost(cost):
    """`cost` of an anchor: added by sites to the metric of routes through it (babel); 0..COST_MAX."""
    if cost is not None and (not isinstance(cost, int) or isinstance(cost, bool) or not 0 <= cost <= ar.COST_MAX):
        raise JoinError("cost_bad", 400, v=cost, max=ar.COST_MAX)
    return cost


# ------------------------------------------------------------------------------------------------ admit (anchor side)
def admit(st, req, now=None, sync=False):
    """Verify a join request (dict with `body` and `mac`), admit the node, return the answer (body, mac)."""
    now = int(now if now is not None else time.time())
    try:
        body = json.loads(req["body"])
        rmac = str(req["mac"])
        pb = body["token"]
        payload = json.loads(b64d(pb))
        if not isinstance(body, dict) or not isinstance(payload, dict) or not isinstance(payload.get("id"), str):
            raise ValueError
        int(body.get("ts", 0)), int(payload.get("exp", 0))
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        raise JoinError("token_malformed", 400)
    if payload.get("v") != 1 or payload.get("c") != st.cluster["id"]:
        raise JoinError("cluster_mismatch", 403)
    rk.check_fresh(st)
    secret = token_secret(st.cluster_key(), pb)
    if not hmac.compare_digest(mac(secret, "req", req["body"].encode()).encode(), rmac.encode()):
        if payload.get("kg", 0) != rk.meta(st)["gen"]:   # made under another generation of the cluster key
            raise JoinError("token_old_key", 403, gen=payload.get("kg", 0), now=rk.meta(st)["gen"])
        raise JoinError("token_bad", 403)
    if payload.get("a") != st.name or payload.get("aa", st.self_member().get("added")) != st.self_member().get("added"):
        raise JoinError("wrong_anchor", 403, anchor=payload.get("a"))
    if abs(int(body.get("ts", 0)) - now) > CLOCK_SKEW:   # before the expiry: a wrong clock is said as such
        raise JoinError("clock_skew", 403, skew=int(body.get("ts", 0)) - now, max=CLOCK_SKEW, now=utc(now),
                        node=utc(int(body.get("ts", 0))))
    if int(payload.get("exp", 0)) <= now:
        raise JoinError("token_expired", 403, exp=utc(int(payload.get("exp", 0))), now=utc(now))
    role, name = payload.get("p"), body.get("name", "")
    if role not in PURPOSES:
        raise JoinError("purpose_bad", 400, v=role)
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise JoinError("name_bad", 400, v=name)
    if payload.get("n") and payload["n"] != name:
        raise JoinError("name_mismatch", 403, name=name, bound=payload["n"])
    if not isinstance(body.get("public_key"), str) or not WGKEY_RE.match(body["public_key"]):
        raise JoinError("key_bad", 400)
    if not isinstance(body.get("prefixes", []), list):
        raise JoinError("token_malformed", 400)
    if role == "site":
        bound = payload.get("pf") if isinstance(payload.get("pf"), list) else []
        if payload["id"] not in (st.read_json("redeemed.json", {}) or {}):   # a used token is said as used
            check_prefixes(st, body.get("prefixes", []), name, bound)   # early: a refused prefix claims no address
    again = early_refusal(st, payload, body, name, now)
    if not again and role == "site" and payload.get("n") != name and name in ap.named_sites(st):
        # a rule names this site: only a token bound to the name takes it (a removed site's rules are not inherited)
        raise JoinError("name_in_policy", 409, name=name)
    addr = None
    if sync and not again:
        # anchors are equal and allocate independently: learn what the others admitted, then agree the address
        sync_once(st, lambda *a: None)
        addr = agree_address(st, body["public_key"], now)
    try:
        return _admit_locked(st, payload, body, role, name, bound if role == "site" else None, addr, secret, now)
    except JoinError:
        if addr is not None:
            with st.locked():
                release_claim(st, body["public_key"])   # a refused admission holds no address here
        raise


def early_refusal(st, payload, body, name, now):
    """The refusals of an admission that need no address, checked before the address round (sync, claims at every
    anchor): a spent token, a taken name or key, a revoked key never make anchors hold addresses. Raises the
    refusal; True — a repeated request of an admitted member (answered again, no address needed)."""
    st.load()
    if st.cluster.get("removed"):
        raise JoinError("self_removed", 403, name=st.name)
    if body["public_key"] in st.revoked():
        raise JoinError("key_revoked", 403)
    redeemed = {k: v for k, v in (st.read_json("redeemed.json", {}) or {}).items() if v > now}
    if payload["id"] in redeemed:
        a = (st.read_json("admitted.json", {}) or {}).get(payload["id"]) or {}
        if any(a.get("public_key") == body["public_key"] == x["public_key"] and a.get("name") == name == x["name"]
               for x in st.members):
            return True
        raise JoinError("token_used", 403)
    if name in {m["name"] for m in st.members}:
        raise JoinError("name_taken", 409, name=name)
    if body["public_key"] in {m["public_key"] for m in st.members}:
        raise JoinError("key_taken", 409)
    return False


def _admit_locked(st, payload, body, role, name, bound, addr, secret, now):
    with st.locked():
        st.load()
        if st.cluster.get("removed"):
            raise JoinError("self_removed", 403, name=st.name)
        redeemed = {k: v for k, v in (st.read_json("redeemed.json", {}) or {}).items() if v > now}
        admitted = {k: v for k, v in (st.read_json("admitted.json", {}) or {}).items()
                    if isinstance(v, dict) and v.get("exp", 0) > now}
        if body["public_key"] in st.revoked():
            raise JoinError("key_revoked", 403)
        if payload["id"] in redeemed:
            # the same request again (its answer was lost): the member it admitted gets the answer again
            a = admitted.get(payload["id"]) or {}
            m = next((x for x in st.members if a.get("public_key") == body["public_key"] == x["public_key"]
                      and a.get("name") == name == x["name"]), None)
            if m is None:
                raise JoinError("token_used", 403)
            return admit_answer(st, m, role, body, secret)
        if name in {m["name"] for m in st.members}:
            raise JoinError("name_taken", 409, name=name)
        if body["public_key"] in {m["public_key"] for m in st.members}:
            raise JoinError("key_taken", 409)
        if addr is not None:
            check_local_hold(st, addr, body["public_key"])
            if ar.host_n(st, {"address": addr}) in busy(st, body["public_key"], now):
                raise JoinError("address_busy", 503)
        m = {"name": name, "role": role, "public_key": body["public_key"], "address": addr or allocate(st),
             "added": now, "via": st.name}
        if role == "anchor":
            m["endpoint"] = check_endpoint(body.get("endpoint"))
            m["join"] = check_endpoint(body.get("join"))
            if check_cost(body.get("cost")):
                m["cost"] = body["cost"]
        else:
            m["prefixes"] = check_prefixes(st, body.get("prefixes", []), name, bound)
        redeemed[payload["id"]] = int(payload["exp"])
        st.write_json("redeemed.json", redeemed)   # the token is spent before the member appears
        admitted[payload["id"]] = {"name": name, "public_key": body["public_key"], "exp": int(payload["exp"])}
        st.write_json("admitted.json", admitted)
        st.members.append(m)
        st.save()
        release_claim(st, body["public_key"])
        if name in apply_wg(st):                   # WireGuard did not take it (e.g. an unresolvable endpoint)
            st.members.remove(m)
            st.save()
            apply_wg(st)
            raise JoinError("peer_rejected", 400, name=name)
    return admit_answer(st, m, role, body, secret)


def admit_answer(st, m, role, body, secret):
    ans = {"cluster": {k: st.cluster[k] for k in ("id", "cidr", "wg_if", "listen_port", "join_port", "routing",
                                                  "prefix_len", "babel_port") if k in st.cluster},
           "you": m, "members": public_members(st, role), "nonce": body.get("nonce")}
    if at.answer(st) is not None:   # a joining node learns the trusted anchor set with its first member list
        ans["anchorset"] = at.answer(st)
    if at.answer_notice(st) is not None:
        ans["anchorset_dropped"] = at.answer_notice(st)
    ab = json.dumps(ans, sort_keys=True)
    return {"body": ab, "mac": mac(secret, "resp", ab.encode())}


def public_members(st, role):
    """The member list as an anchor hands it out: anchors see everyone, sites see anchors only."""
    return [m for m in st.members if role == "anchor" or m["role"] == "anchor"]


# ------------------------------------------------------------------------------------------------ join (node side)
ANSWER_KEYS = {"cluster", "body", "error", "ok", "members", "key"}   # an answer of anchormesh, any build


def peer_check(url, code, ans, hdrs):
    """The protocol window on the asking side (CONTRACT §7.7 "Versions and upgrade"): the peer refused this build
    (426 proto_old) or answered with a protocol this build no longer talks - ProtoError naming both versions."""
    host = urllib.parse.urlsplit(url).netloc or url
    if code == 426 and isinstance(ans, dict) and ans.get("error") in ("proto_old", "wrap_old"):
        raise ProtoError("proto_refused", 426, ep=host, err=av.text(ans.get("message", ans["error"])))
    if (hdrs is None or hdrs.get(av.HDR_PROTO) is None) and not (isinstance(ans, dict) and ANSWER_KEYS & set(ans)):
        return   # no header and not an anchormesh answer (a proxy, an error page): said by the caller as it is
    p, v = av.peer(hdrs)
    if not av.compatible(p):
        raise ProtoError("peer_old", 502, ep=host, proto=p, version=v or "?", min=av.PROTO_MIN, mine=av.VERSION)


def http_json(url, data=None, timeout=10):
    req = urllib.request.Request(url, data=None if data is None else json.dumps(data).encode(),
                                 headers=dict(av.headers(), **{"Content-Type": "application/json"}))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code, ans, hdrs = r.status, json.loads(r.read() or b"{}"), r.headers
    except urllib.error.HTTPError as e:
        try:
            code, ans, hdrs = e.code, json.loads(e.read() or b"{}"), e.headers
        except (ValueError, OSError, http.client.HTTPException):
            code, ans, hdrs = e.code, {}, e.headers
    except http.client.HTTPException as e:
        raise OSError(str(e))
    peer_check(url, code, ans, hdrs)
    return code, ans


def https_json(url, data, fp=None, timeout=10):
    """POST JSON over TLS. fp (sha256 hex of the server certificate) - pinned, the chain is not checked (a self-signed
    door); without fp - the system CA store and the name. The answer is authenticated by its HMAC anyway; TLS hides
    names, keys and prefixes from an observer."""
    import ssl
    u = urllib.parse.urlsplit(url)
    if fp:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    try:
        c.connect()
        if fp and not hmac.compare_digest(hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest(), str(fp)):
            raise JoinError("door_pin", 502, ep=url)
        c.request("POST", u.path, body=json.dumps(data).encode(),
                  headers=dict(av.headers(), **{"Content-Type": "application/json"}))
        r = c.getresponse()
        raw = r.read()
        try:
            ans = json.loads(raw or b"{}")
        except ValueError:
            ans = {}
        peer_check(url, r.status, ans, r.headers)
        return r.status, ans
    except (ssl.SSLError, http.client.HTTPException) as e:
        raise OSError(str(e))
    finally:
        c.close()


def join_url(ep):
    """A token endpoint: `https://HOST[:PORT]/PREFIX` (the door of an anchor running the core bundle) or the plain
    `HOST:PORT` of a bare `serve`."""
    return f"{ep.rstrip('/')}/v1/join" if ep.startswith("https://") else f"http://{ep}/v1/join"


def join(st, token, name, endpoint=None, join_ep=None, prefixes=(), wg_if="am0", listen_port=51820, now=None,
         key_wait_s=30, log=print, cost=None, tries=JOIN_TRIES, retry_s=JOIN_RETRY_S):
    if st.exists():
        raise JoinError("state_exists", 409, dir=st.dir)
    payload, pb, secret = decode_token(token)
    role = payload.get("p")
    if role not in PURPOSES:
        raise JoinError("purpose_bad", 400, v=role)
    pv = av.parse_proto(payload.get("pv"))   # a token of a build before versions: protocol 1
    if not av.compatible(pv):   # before anything is sent: the anchor would admit a node that then drops its answer
        raise JoinError("token_proto_old", 409, anchor=payload.get("a", "?"), proto=pv, min=av.PROTO_MIN,
                        version=av.VERSION)
    if role == "anchor":
        check_endpoint(endpoint)
        check_endpoint(join_ep)
    if not IF_RE.match(wg_if):
        raise JoinError("wg_if_bad", 400, v=wg_if)
    now = int(now if now is not None else time.time())
    iat, exp = int(payload.get("iat", 0) or 0), int(payload.get("exp", 0) or 0)
    if iat > now + CLOCK_SKEW:   # issued "in the future": this node's clock is behind
        raise JoinError("clock_behind", 403, iat=utc(iat), now=utc(now), skew=iat - now)
    if exp <= now:
        raise JoinError("token_expired_node", 403, exp=utc(exp), now=utc(now))
    cidr = payload.get("cidr")
    if cidr:   # the carrier range must not take over a network this node reaches already
        st.cluster = {"wg_if": wg_if, "cidr": cidr, "members": []}
        try:
            hit = next((x for x in local_nets(st) if x.overlaps(ipaddress.IPv4Network(cidr))), None)
        except ValueError:
            raise JoinError("token_malformed", 400)
        finally:
            st.cluster = None
        if hit is not None:
            raise JoinError("cidr_local", 409, cidr=cidr, local=hit)
    if role == "site" and not prefixes:   # the prefixes bound to the token
        prefixes = [x for x in payload.get("pf", []) if isinstance(x, str)]
    priv, pub = wg_genkey()
    body = {"token": pb, "name": name, "public_key": pub, "ts": now, "nonce": secrets.token_hex(12)}
    if role == "anchor":
        body.update(endpoint=endpoint, join=join_ep)
        if check_cost(cost):
            body["cost"] = cost
    else:
        body["prefixes"] = list(prefixes)
    bs = json.dumps(body, sort_keys=True)
    req = {"body": bs, "mac": mac(secret, "req", bs.encode())}
    last = None
    for ep in [e for _ in range(max(1, tries)) for e in payload.get("ep", [])]:
        if last is not None:
            time.sleep(retry_s)
        log(T("join.cli.try", ep=ep))
        try:
            if str(ep).startswith("https://"):
                code, ans = https_json(join_url(ep), req, payload.get("fp"))
            else:
                code, ans = http_json(join_url(ep), req)
        except ProtoError:   # an anchor out of this build's window: said as such, not as unreachable
            raise
        except (OSError, ValueError) as e:
            # a lost answer is not a lost membership: the same request is answered again by the anchor
            last = JoinError("unreachable", 502, ep=ep, err=e)
            if re.search(r"certificate (has expired|is not yet valid)", str(e)):   # a TLS refusal by this clock
                last = JoinError("clock_tls", 502, ep=ep, err=e, now=utc(time.time()))
            continue
        if code >= 500 or code == 429:
            last = JoinError("refused", code, ep=ep, err=ans.get("message", ans.get("error", code)))
            continue
        if code != 200 and ans.get("error") == "clock_skew":
            raise JoinError("clock_node", code, ep=ep, err=ans.get("message", "clock_skew"))
        if code != 200:
            raise JoinError("refused", code, ep=ep, err=ans.get("message", ans.get("error", code)))
        if not hmac.compare_digest(mac(secret, "resp", str(ans.get("body", "")).encode()).encode(),
                                   str(ans.get("mac", "")).encode()):
            raise JoinError("answer_forged", 502, ep=ep)
        a = json.loads(ans["body"])
        if a.get("nonce") != body["nonce"] or a["you"]["public_key"] != pub or a["cluster"]["id"] != payload["c"]:
            raise JoinError("answer_forged", 502, ep=ep)
        st.write("wg.key", priv + "\n")
        st.cluster = dict(a["cluster"], v=av.STATE, self=name,
                          members=[x for x in a["members"] if x.get("name") != name] + [a["you"]],
                          wg_if=wg_if, listen_port=listen_port if role == "anchor" else a["cluster"]["listen_port"])
        d = a.get("anchorset")   # the trusted anchor set of the answer (its MAC vouches for it, as for the members)
        if at.valid(d, st) and d["c"] == st.cluster["id"]:
            st.cluster["anchorset"] = {k: d[k] for k in at.FIELDS}
        n = a.get("anchorset_dropped")
        if at.valid_notice(n) and n["c"] == st.cluster["id"] and (at.floor(st) is None
                                                                or at.version(n) > at.floor(st)):
            st.cluster.pop("anchorset", None)
            st.cluster[at.NOTICE] = {k: n[k] for k in at.NOTICE_FIELDS}
        if role == "anchor":
            st.cluster["join_port"] = int(join_ep.rsplit(":", 1)[1])
        elif role == "site" and ar.mode(st) == "babel":
            st.write("fast-convergence", "")
        st.save()
        apply_wg(st)
        if role == "anchor":
            try:
                fetch_cluster_key(st, a["you"]["via"], key_wait_s, log)
            except JoinError as e:   # a member already: `serve` (and `up`) keep asking every anchor for the key
                log(str(e))
                log(T("join.cli.key_pending"))
        return st.cluster
    raise last or JoinError("no_endpoint", 400)


def fetch_cluster_key(st, via=None, wait_s=0, log=print):
    """Over the carrier only: any anchor holding the cluster key gives it to an anchor member (WireGuard authenticates
    the source address) — the admitting one (`via`) first, then every other; rounds until wait_s is over (0 — one
    round). An anchor that missed the key at its join gets it this way from `serve` and `up` without a hand."""
    others = sorted((x for x in st.anchors() if x["name"] != st.name), key=lambda x: x["name"] != via)
    deadline = time.time() + wait_s
    errs = {}
    while True:
        for m in others:
            try:
                code, ans = http_json(member_url(st, m, "/v1/cluster-key"), timeout=3)
                key = ans.get("key") if isinstance(ans, dict) else None
                if code == 200 and ans.get("cluster") == st.cluster["id"] and isinstance(key, str) \
                        and len(b64d(key)) == 32:
                    st.write("cluster.key", key + "\n")
                    if rk.gen_ok(ans.get("gen"), key):   # the generation it belongs to (a later rotation is learnt)
                        with st.locked():
                            st.load()
                            st.cluster["key_gen"] = ans["gen"]
                            st.save()
                    log(T("join.cli.key_ok", via=m["name"]))
                    return m["name"]
                errs[m["name"]] = ans.get("message", code) if isinstance(ans, dict) else code
            except (OSError, ValueError) as e:
                errs[m["name"]] = e
        if time.time() >= deadline:
            break
        time.sleep(1)
    raise JoinError("key_unreachable", 502, via=", ".join(f"{k}: {v}" for k, v in errs.items()) or "-")


def has_key(st):
    return os.path.isfile(st.p("cluster.key"))


# ------------------------------------------------------------------------------------------------ sync
def valid_member(st, m):
    """A member record from another anchor: the same checks as at admission (no prefix takeover, no garbage)."""
    try:
        if not (isinstance(m, dict) and isinstance(m.get("name"), str) and NAME_RE.match(m["name"])
                and m.get("role") in PURPOSES and isinstance(m.get("public_key"), str)
                and WGKEY_RE.match(m["public_key"])):
            return False
        a = ipaddress.IPv4Interface(m["address"])
        if a.network.prefixlen != 32 or a.ip not in ipaddress.IPv4Network(st.cluster["cidr"]):
            return False
        for k in ("rev", "changed", "added", "link_n"):
            if k in m and (not isinstance(m[k], int) or isinstance(m[k], bool) or m[k] < 0):
                return False
        if "link_n" in m and not (m["role"] == "site"
                                  and 0 < m["link_n"] < ipaddress.IPv4Network(st.cluster["cidr"]).num_addresses - 1):
            return False
        if "by" in m and not (isinstance(m["by"], str) and NAME_RE.match(m["by"])):
            return False
        if "tags" in m and (m["role"] != "site" or ap.check_tags(m["tags"]) != m["tags"]):
            return False
        if m.get("prev") is not None:
            pv = m["prev"]
            if not (isinstance(pv, dict) and isinstance(pv.get("until"), int) and m["role"] == "site"):
                return False
            b = ipaddress.IPv4Interface(pv["address"])
            if b.network.prefixlen != 32 or b.ip not in ipaddress.IPv4Network(st.cluster["cidr"]):
                return False
        if m["role"] == "anchor":
            check_endpoint(m.get("endpoint"))
            check_endpoint(m.get("join"))
            if "wss" in m:
                check_wss(m["wss"])
            if "flow" in m:
                check_flow_port(m["flow"])
            check_cost(m.get("cost"))
        else:
            if not isinstance(m.get("prefixes", []), list):
                return False
            check_prefixes(st, m.get("prefixes", []), m["name"])
        return True
    except (KeyError, TypeError, ValueError, JoinError):
        return False


def rev_key(m):
    """Order of versions of one member record: (rev, changed, by) — a later change wins on every anchor alike."""
    return (int(m.get("rev", 0) or 0), int(m.get("changed", 0) or 0), str(m.get("by", "")))


UPDATABLE = ("address", "link_n", "prefixes", "tags", "endpoint", "join", "cost", "prev", "rev", "changed", "by")


def apply_update(old, new):
    """Take the changeable fields of a newer record (the WSS door stays the anchor's own business)."""
    for k in UPDATABLE:
        if new.get(k) is not None:
            old[k] = new[k]
        else:
            old.pop(k, None)


def clashes(st, m):
    """Members (other than m by name) holding the address or the link number of m (theirs, their link number or a
    former address under a move) or overlapping a prefix of m. The former address of m itself: see keep_prev."""
    mine = {ar.host_n(st, m), ar.link_n(st, m)}
    pre = [ipaddress.IPv4Network(x) for x in m.get("prefixes", [])]
    return [x["name"] for x in st.members if x["name"] != m["name"]
            and (nums(st, x) & mine or any(ipaddress.IPv4Network(a).overlaps(b) for a in x.get("prefixes", [])
                                          for b in pre))]


def keep_prev(st, m):
    """A former address of m held here by another member is not kept (no mapping of that address to m)."""
    pv = ar.prev_address(m)
    if pv and any(ar.host_n(st, {"address": pv}) in nums(st, x) for x in st.members if x["name"] != m["name"]):
        m.pop("prev", None)


TOMB_FIELDS = ("name", "role", "public_key", "address", "removed", "by", "reason")


def valid_tomb(t):
    return (isinstance(t, dict) and isinstance(t.get("name"), str) and NAME_RE.match(t["name"])
            and t.get("role") in PURPOSES and isinstance(t.get("public_key"), str) and WGKEY_RE.match(t["public_key"])
            and t.get("reason") in REASONS and isinstance(t.get("removed"), int) and not isinstance(t["removed"], bool)
            and isinstance(t.get("by"), str) and NAME_RE.match(t["by"]) is not None)


def apply_tomb(st, t, log=print):
    """A tombstone takes the member with that key out (never this node itself: it only learns it was removed). A
    `rotated` one only retires the old key of a member that stays (anchor_rekey)."""
    if t["reason"] == "rotated":
        return
    # the member's later keys go with it: a rotation done at an anchor that had not learnt the removal yet
    chain = {x["public_key"]: x.get("to") for x in st.cluster.get("tombstones", [])
             if x.get("reason") == "rotated" and x.get("name") == t["name"]}
    keys = {t["public_key"]}
    while len(keys) < 64:
        nxt = {chain[k] for k in keys if chain.get(k)} - keys
        if not nxt:
            break
        keys |= nxt
    if st.self_member()["public_key"] in keys - {t["public_key"]} and not st.cluster.get("removed"):
        st.cluster["removed"] = dict(t)
        log(T("join.life.self_removed", reason=t["reason"], by=t["by"]))
        return
    for m in [x for x in st.members if x["public_key"] in keys - {t["public_key"]} and x["name"] == t["name"]]:
        st.members.remove(m)
        log(T("join.life.buried", name=m["name"], reason=t["reason"], by=t["by"]))
    if t["public_key"] == st.self_member()["public_key"]:
        if not st.cluster.get("removed"):
            st.cluster["removed"] = dict(t)
            log(T("join.life.self_removed", reason=t["reason"], by=t["by"]))
        return
    for m in [x for x in st.members if x["public_key"] == t["public_key"]]:
        st.members.remove(m)
        log(T("join.life.buried", name=m["name"], reason=t["reason"], by=t["by"]))


def bury(st, m, reason, by, now=None, log=print):
    """Remove member m with a tombstone (the caller holds the lock and saves). The tombstone travels with the member
    list between anchors: the member never comes back from an anchor that missed the removal."""
    now = int(time.time() if now is None else now)
    t = {"name": m["name"], "role": m["role"], "public_key": m["public_key"], "address": m["address"],
         "removed": now, "by": by, "reason": reason}
    if m["public_key"] not in st.revoked():
        st.tombstones().append(t)
    apply_tomb(st, t, log)
    return t


def merge_tombs(st, incoming, source, log=print):
    changed = False
    # a key retired by a rotation may still be removed for good (the removal then follows the member's later keys)
    have = {x["public_key"] for x in st.tombstones() if x.get("reason") != "rotated"}
    rot = {x["public_key"] for x in st.tombstones() if x.get("reason") == "rotated"}
    for t in incoming if isinstance(incoming, list) else []:
        if not valid_tomb(t):
            log(T("join.sync.invalid_tomb", source=source))
            continue
        if t["public_key"] in have or t["reason"] == "rotated" and t["public_key"] in rot \
                or st.role == "site" and t["role"] != "anchor" and t["public_key"] != st.self_member()["public_key"]:
            continue
        st.tombstones().append({k: t[k] for k in TOMB_FIELDS if k in t}
                               | ({"to": t["to"]} if isinstance(t.get("to"), str) and WGKEY_RE.match(t["to"]) else {}))
        (rot if t["reason"] == "rotated" else have).add(t["public_key"])
        apply_tomb(st, t, log)
        changed = True
    return changed


def prune_tombs(st, now=None):
    now = int(time.time() if now is None else now)
    tb = st.cluster.get("tombstones", [])
    keep = [t for t in tb if t["removed"] > now - TOMB_KEEP_S]
    if len(keep) != len(tb):
        st.cluster["tombstones"] = keep
        return True
    return False


def merge(st, incoming, source, log=print, tombs=None):
    """Tombstones first (a removed member goes and never comes back), then the members: unknown ones are added, a
    known one takes a newer version of its record (rev); a known name keeps its first key; an address or prefix clash
    is refused (removing one of them resolves it)."""
    changed = merge_tombs(st, tombs, source, log)
    revoked = st.revoked()
    by_name = {m["name"]: m for m in st.members}
    for m in incoming if isinstance(incoming, list) else []:
        if not valid_member(st, m):
            log(T("join.sync.invalid", source=source))
            continue
        if st.role == "site" and m["role"] != "anchor":
            continue
        if m["public_key"] in revoked:
            continue   # removed: an anchor that missed the removal does not bring it back
        old = by_name.get(m["name"])
        if old:
            if old["public_key"] != m["public_key"]:
                # a key rotation: a newer record may change the key only when the old key is retired as `rotated`
                if rk.rotated(st, m["name"], old["public_key"]) \
                        and not any(x["public_key"] == m["public_key"] for x in st.members):
                    rk.take_key(st, old, m["public_key"], source, log=log)
                    if rev_key(m) > rev_key(old):
                        apply_update(old, m)
                        keep_prev(st, old)
                    else:   # an edit of the same version elsewhere: a newer version carries both
                        old.update(rev=max(int(old.get("rev", 0) or 0), int(m.get("rev", 0) or 0)) + 1,
                                   changed=int(time.time()), by=st.name)
                    changed = True
                    continue
                log(T("join.sync.conflict_key", name=m["name"], source=source))
            elif rev_key(m) > rev_key(old):
                clash = clashes(st, m)
                if clash:
                    log(T("join.sync.conflict_addr", name=m["name"], other=", ".join(clash), source=source))
                    continue
                apply_update(old, m)
                if m["role"] == "anchor" and m.get("by") == m["name"]:
                    # a version the anchor made itself carries its own door through any anchor (an anchor that
                    # moved is reached by its sites over its new door before they can ask it directly)
                    if m.get("wss"):
                        old["wss"] = m["wss"]
                    else:
                        old.pop("wss", None)
                keep_prev(st, old)
                changed = True
                log(T("join.life.updated", name=m["name"], rev=old.get("rev", 0), source=source))
            elif m["name"] == source and m["role"] == "anchor" and (old.get("wss"), old.get("flow")) != (m.get("wss"), m.get("flow")):
                # an anchor is the only source of its own WSS door (set by `up` or `anchormesh wss`) and of its port
                # of the probe "data flows" (set by `up --flow-port`)
                for k, key in (("wss", "join.sync.wss"), ("flow", "join.sync.flow")):
                    if old.get(k) == m.get(k):
                        continue
                    if m.get(k):
                        old[k] = m[k]
                    else:
                        old.pop(k, None)
                    log(T(key, name=m["name"], wss=m.get("wss") or "-", port=m.get("flow") or "-"))
                changed = True
            continue
        clash = clashes(st, m)
        if clash:
            log(T("join.sync.conflict_addr", name=m["name"], other=", ".join(clash), source=source))
            continue
        keep_prev(st, m)
        st.members.append(m)
        by_name[m["name"]] = m
        changed = True
        log(T("join.sync.added", name=m["name"], role=m["role"], source=source))
    return changed


def merge_self(st, you, log=print):
    """A site learns its own record from the anchors (address or prefixes changed by an anchor admin)."""
    me = st.self_member()
    if not isinstance(you, dict) or you.get("public_key") != me["public_key"] or you.get("name") != me["name"] \
            or rev_key(you) <= rev_key(me):
        return False
    try:
        a = ipaddress.IPv4Interface(you["address"])
        if a.network.prefixlen != 32 or a.ip not in ipaddress.IPv4Network(st.cluster["cidr"]):
            raise ValueError
        pre = [str(ipaddress.IPv4Network(x, strict=True)) for x in you.get("prefixes", [])]
        if any(not any(ipaddress.IPv4Network(x).subnet_of(r) for r in RFC1918) for x in pre):
            raise ValueError
        for k in ("rev", "changed", "link_n"):
            if not isinstance(you.get(k, 0), int) or isinstance(you.get(k, 0), bool):
                raise ValueError
    except (KeyError, TypeError, ValueError):
        log(T("join.sync.invalid", source=me["name"]))
        return False
    you = dict(you, prefixes=pre, prev=None, endpoint=None, join=None, cost=None, tags=None)   # tags: anchors only
    apply_update(me, you)
    log(T("join.life.self_updated", address=me["address"], prefixes=" ".join(pre) or "-", rev=me.get("rev", 0)))
    return True


def member_url(st, a, path):
    return f"http://{st.carrier_ip(a)}:{a.get('join', ':' + str(JOIN_PORT)).rsplit(':', 1)[1]}{path}"


def seen_update(st, items, now=None):
    """Merge last-seen times {public key: ts} into seen.json (max; only current members). The caller holds the lock."""
    keys = {m["public_key"] for m in st.members}
    old = st.read_json("seen.json", {}) or {}
    new = {k: v for k, v in old.items() if k in keys and isinstance(v, int)}
    now = int(time.time() if now is None else now)
    for k, v in (items or {}).items():
        if k in keys and isinstance(v, int) and not isinstance(v, bool) and 0 < v <= now + CLOCK_SKEW:
            new[k] = max(new.get(k, 0), min(v, now))
    if new != old:
        st.write_json("seen.json", new)
    return new


def sync_once(st, log=print):
    """Pull members from every other anchor over the carrier, merge, apply. Returns the number of anchors answered."""
    ok = 0
    routes = None
    pol = None   # a site: the policy answer of the newest policy version among the anchors answering this round
    vers = {}    # the product version and protocol each answering anchor told this round
    for a in [m for m in at.effective(st) if m["name"] != st.name]:
        url = member_url(st, a, "/v1/members")
        try:
            code, ans = http_json(url, timeout=3)
            if code != 200 or not isinstance(ans, dict) or ans.get("cluster") != st.cluster["id"]:
                continue
            ok += 1
            vers[a["name"]] = {"version": av.clean_version(ans.get("version")), "proto": av.parse_proto(ans.get("proto")),
                               "proto_min": av.parse_proto(ans.get("proto_min"))}
            vers[a["name"]]["wrap"] = av.wraps(vers[a["name"]]["proto"], ans.get("wrap"))
            if st.role == "site" and isinstance(ans.get("routes"), list):
                routes = (routes or set()) | {x for x in ans["routes"] if isinstance(x, str)}
            if st.role == "site" and isinstance(ans.get("policy"), dict):
                p = ap.valid_answer(ans["policy"], st.cluster["cidr"])
                if p is not None and (pol is None or p["rev"] > pol["rev"]):
                    pol = p
            with st.locked():
                st.load()
                ch = merge(st, ans.get("members", []), a["name"], log, ans.get("tombstones", []))
                # the trusted anchor set travels with the members; a site applies a new document in this very round
                # (its links follow, no agent restart), an anchor verifies the signature before taking it
                ch = at.merge(st, ans.get("anchorset"), a["name"], log) or ch
                ch = at.merge_notice(st, ans.get("anchorset_dropped"), a["name"], log) or ch
                if st.role == "site":
                    ch = merge_self(st, ans.get("you"), log) or ch
                else:
                    if isinstance(ans.get("seen"), dict):
                        seen_update(st, ans["seen"])
                    if rk.learn(st, ans.get("key_gen"), a["name"], log):
                        st.save()
                    if ap.merge(st, ans.get("policy"), a["name"], log):
                        st.save()
                        ap.apply_anchor(st, log)
                if ch:
                    st.save()
                    bad = apply_wg(st)
                    if bad:
                        log(T("join.sync.peer_failed", names=", ".join(bad)))
        except Exception as e:   # noqa: BLE001 - one bad anchor answer must not stop the anchor service
            if isinstance(e, ProtoError) and e.code == "peer_old":   # what it runs is known even when refused
                vers[a["name"]] = {"version": e.kw.get("version", ""), "proto": e.kw.get("proto", 0), "proto_min": 0}
            log(T("join.sync.failed", source=a["name"], err=e))
    if vers:
        try:   # data only: never in the way of the routes and the key below
            note_versions(st, vers, log)
        except Exception as e:   # noqa: BLE001
            log(T("join.sync.failed", source="versions", err=e))
    try:   # the trust state of a site: legacy warning hourly, anchors outside the document named once per change
        at.note(st, log)
    except Exception as e:   # noqa: BLE001
        log(T("join.sync.failed", source="anchor-set", err=e))
    if st.role == "anchor" and rk.stale(st):   # a newer cluster key: fetched at once over the carrier
        rk.fetch_newer(st, log)
    if routes is not None:   # the answering anchors this round tell the other sites' prefixes; none answered - keep
        with st.locked():
            st.load()
            if sorted(routes) != st.cluster.get("routes", []):
                st.cluster["routes"] = sorted(routes)
                st.save()
                log(T("join.sync.routes", routes=", ".join(st.cluster["routes"]) or "-"))
                bad = apply_wg(st)
                if bad:
                    log(T("join.sync.peer_failed", names=", ".join(bad)))
    if pol is not None:   # the agent refreshes the filter before reporting this round
        with st.locked():
            st.load()
            # An isolated reserve may still have the old grants. Never lower the
            # persisted revision, even on the first round after a cold start.
            current = ap.valid_answer(st.cluster.get("policy_in"), st.cluster["cidr"])
            if current is not None and pol["rev"] < current["rev"]:
                return ok
            if pol != st.cluster.get("policy_in"):
                st.cluster["policy_in"] = pol
                st.save()
                log(T("join.policy.site_in", rev=pol["rev"][0], allow=", ".join(pol["allow"]) or "-"))
    return ok


def persist_migration(st, log=print):
    """The services (`serve`, `agent`) write a migrated state at once when they start: a read-only command of a new
    build (`version --check` before the install) never changes the state the running build reads."""
    with st.locked():
        st.load()
        if st.migrated:
            frm = st.read_json("cluster.json", {}).get("v", "?")
            st.save()
            log(T("join.version.migrated", dir=st.dir, old=frm, new=av.STATE, version=av.VERSION))


def note_versions(st, vers, log=print, now=None):
    """Remember what the other nodes run (versions.json {name: {version, proto, since}}); a change is logged. Data
    only: compatibility is decided per request by the protocol headers."""
    now = int(time.time() if now is None else now)
    with st.locked():
        st.load()
        names = {m["name"] for m in st.members}
        old = st.read_json("versions.json", {}) or {}
        new = {k: v for k, v in old.items() if k in names and isinstance(v, dict)}
        for name, v in vers.items():
            v = {"version": v["version"], "proto": v["proto"], "proto_min": v.get("proto_min", 0),
                 "wrap": av.wraps(v["proto"], v.get("wrap"))}
            prev = new.get(name, {})
            if (prev.get("version"), prev.get("proto")) != (v["version"], v["proto"]):
                if prev:
                    log(T("join.version.changed", name=name, old=prev.get("version") or "?",
                          new=v["version"] or "?", proto=v["proto"]))
                new[name] = dict(v, since=now, seen=now)
            else:
                new[name] = dict(prev, **v, seen=now)
        if new != old:
            st.write_json("versions.json", new)
    return new


def cluster_versions(st):
    """{name: {version, proto}} of every member as this node knows it: itself, anchors from their answers, sites from
    their health reports (anchors keep them); '' and proto 1 for a node of a build before versions."""
    out = {st.name: {"version": av.VERSION, "proto": av.PROTO, "wrap": list(av.WRAP_KINDS), "carrier": own_kinds(st)}}
    known = st.read_json("versions.json", {}) or {}
    reps = st.read_json("reports.json", {}) or {}
    for m in st.members:
        if m["name"] == st.name:
            continue
        k = known.get(m["name"])
        r = reps.get(m["name"])
        if k and "proto" in k:
            out[m["name"]] = {"version": k.get("version", ""), "proto": k["proto"], "proto_min": k.get("proto_min", 0),
                              "wrap": av.wraps(k["proto"], k.get("wrap"))}
        elif r and "proto" in r:   # a report kept by an anchor of a build before versions has no proto: unknown
            out[m["name"]] = {"version": r.get("version", ""), "proto": r["proto"], "proto_min": 0,
                              "wrap": av.wraps(r["proto"], r.get("wrap"))}
        if m["name"] in out:
            out[m["name"]]["carrier"] = member_kinds(m, r, st)
            if m["role"] == "site" and not av.clean_kind((r or {}).get("carrier")):
                out[m["name"]]["carrier_known"] = False   # a site below the contract: any kind the anchors offer
    return out


def own_kinds(st):
    """The wrapper kinds this node's carrier uses (CONTRACT §10): an anchor - `udp` and `wss` when it publishes a door;
    a site - the transport of site.json (`udp` by default)."""
    if st.role == "site":
        return [site_cfg(st).get("transport") or "udp"]
    return member_kinds(st.self_member())


def member_kinds(m, rep=None, st=None):
    """The wrapper kinds a member's carrier uses as this node knows it: an anchor from its record (its door), a site
    from its health report (`carrier`, a node keeping the contract). A site that has not told it (a build below the
    contract) may use any kind the anchors offer - counted as all of them, so an upgrade check never misses one."""
    if m["role"] == "anchor":
        return ["udp"] + (["wss"] if m.get("wss") else [])
    k = av.clean_kind((rep or {}).get("carrier"))
    if k:
        return [k]
    doors = st is not None and any(a.get("wss") for a in st.anchors())
    return ["udp"] + (["wss"] if doors else [])


def wrap_check(st, vs):
    """The carrier wrapper side of an upgrade check: (lost - "member:kind" whose kind this build does not carry, so
    installing it would cut that carrier; noprobe - members that do not keep the wrapper contract while an anchor
    publishes the probe "data flows": their path is not checked, said, never refused)."""
    lost = sorted(f"{n}:{k}" for n, v in vs.items() for k in v.get("carrier", []) if k not in av.WRAP_KINDS)
    probe = any(m.get("flow") for m in st.anchors())
    noprobe = sorted(n for n, v in vs.items() if probe and not av.keeps_wrap(v.get("proto", 0))) if probe else []
    return lost, noprobe


def probe_versions(st):
    """Ask every other anchor now (GET /v1/members over the carrier, this node is a member): {name: {version, proto,
    proto_min}} of those that answered - an anchor refused for its protocol counts with the protocol it told."""
    out = {}
    for a in [m for m in st.anchors() if m["name"] != st.name]:
        try:
            code, ans = http_json(member_url(st, a, "/v1/members"), timeout=3)
        except ProtoError as e:
            if e.code == "peer_old":
                out[a["name"]] = {"version": e.kw.get("version", ""), "proto": e.kw.get("proto", 0), "proto_min": 0}
            continue
        except (OSError, ValueError):
            continue
        if code == 200 and isinstance(ans, dict) and ans.get("cluster") == st.cluster["id"]:
            out[a["name"]] = {"version": av.clean_version(ans.get("version")), "proto": av.parse_proto(ans.get("proto")),
                              "proto_min": av.parse_proto(ans.get("proto_min")) if ans.get("proto_min") else 0}
            out[a["name"]]["wrap"] = av.wraps(out[a["name"]]["proto"], ans.get("wrap"))
            out[a["name"]]["carrier"] = member_kinds(a)
    return out


def upgrade_check(st, live=False):
    """Can this build run in the cluster as this node knows it? (ok, the members out of its window, the unknown, the
    members whose window does not take this build). Run by the new build before it is installed: `python3
    NEW/bin/anchormesh version --check` (live: the anchors are asked now). A member of unknown version blocks only
    when this build's window starts above 1 (any build speaks protocol 1 or newer)."""
    vs = cluster_versions(st)
    if live:
        vs.update(probe_versions(st))
    old = sorted(n for n, v in vs.items() if not av.compatible(v["proto"]))
    above = sorted(n for n, v in vs.items() if v.get("proto_min", 0) > av.PROTO)
    unknown = sorted(m["name"] for m in st.members if m["name"] not in vs)
    lost, _ = wrap_check(st, vs)   # a carrier wrapper in use that this build does not carry: the upgrade would cut it
    return not old and not above and not lost and (not unknown or av.PROTO_MIN <= 1), old, unknown, above


# ------------------------------------------------------------------------------------------------ lifecycle
def lifetime(st):
    lt = dict(LIFETIME)
    lt.update({k: v for k, v in (st.cluster.get("lifetime") or {}).items() if k in LIFETIME and isinstance(v, int)})
    return lt


def set_lifetime(st, **kw):
    """`anchormesh lifetime`: limits of this anchor (every anchor keeps its own; the shortest wins in effect, since a
    tombstone travels). Values in seconds, 0 - off."""
    with st.locked():
        st.load()
        if st.role != "anchor":
            raise JoinError("not_anchor", 403, name=st.name)
        lt = dict(st.cluster.get("lifetime") or {})
        for k, v in kw.items():
            if v is not None:
                if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                    raise JoinError("lifetime_bad", 400, k=k, v=v)
                lt[k] = v
        st.cluster["lifetime"] = lt
        st.save()
    return lifetime(st)


def _anchor_locked(st, name=None):
    st.load()
    if st.role != "anchor":
        raise JoinError("not_anchor", 403, name=st.name)
    if name is None:
        return None
    m = next((x for x in st.members if x["name"] == name), None)
    if m is None:
        raise JoinError("no_member", 404, name=name)
    return m


def remove_member(st, name, now=None, log=print):
    """`anchormesh remove NAME` on any anchor: the member goes under a tombstone; the other anchors take the tombstone
    by sync and drop it too, the sites lose its routes (its links and WireGuard peers are removed)."""
    with st.locked():
        m = _anchor_locked(st, name)
        if m["name"] == st.name:
            raise JoinError("remove_self", 400, name=name)
        t = bury(st, m, "removed", st.name, now, log)
        prune_tombs(st, now)
        st.save()
        bad = apply_wg(st)
    if bad:
        log(T("join.sync.peer_failed", names=", ".join(bad)))
    if m["role"] == "anchor":   # it still knows the cluster key and could mint anchor tokens under it
        log(T("join.cli.removed_anchor_rotate", name=m["name"]))
    return t


def update_member(st, name, address=None, prefixes=None, endpoint=None, cost=None, tags=None, now=None, log=print):
    """`anchormesh member NAME ...` on any anchor: a new version of the record (rev+1). A site moved to another carrier
    address keeps its old link on the anchors for lifetime move_s, so it learns the new address over it; new prefixes
    replace the old ones (their routes go everywhere). Returns the new record, or None when nothing changed."""
    now = int(time.time() if now is None else now)
    agreed = None
    if address == "auto":   # agreed with the other anchors like an admission (not under the lock)
        with st.locked():
            m = _anchor_locked(st, name)
        if m["role"] == "site":
            agreed = agree_address(st, m["public_key"], now, log, move=True)
    with st.locked():
        m = _anchor_locked(st, name)
        new = dict(m)
        if address is not None:
            if m["role"] != "site":
                raise JoinError("move_anchor", 400, name=name)
            if address == "auto":
                check_local_hold(st, agreed, m["public_key"])
                if ar.host_n(st, {"address": agreed}) in busy(st, m["public_key"], now) | nums(st, m):
                    raise JoinError("address_busy", 503)
                addr = agreed
            else:
                net = ipaddress.IPv4Network(st.cluster["cidr"])
                try:
                    ip = ipaddress.IPv4Interface(address if "/" in address else address + "/32")
                except ValueError:
                    raise JoinError("address_bad", 400, v=address)
                if ip.network.prefixlen != 32 or ip.ip not in net or ip.ip in (net.network_address,
                                                                               net.broadcast_address):
                    raise JoinError("address_bad", 400, v=address)
                addr = str(ip)
            if addr != m["address"]:
                new["address"] = addr
                new["link_n"] = ar.link_n(st, m)   # same link interface and port: only the /32 moves
                ms = lifetime(st)["move_s"]
                new["prev"] = {"address": m["address"], "until": now + ms} if ms else None
        if prefixes is not None:
            if m["role"] != "site":
                raise JoinError("not_site", 400, name=name)
            new["prefixes"] = check_prefixes(st, prefixes, name)
        if tags is not None:   # policy between sites (anchor_policy): tags of a site, [] - none
            if m["role"] != "site":
                raise JoinError("not_site", 400, name=name)
            new["tags"] = ap.check_tags(tags) or None
        if endpoint is not None:
            if m["role"] != "anchor":
                raise JoinError("not_anchor", 400, name=name)
            new["endpoint"] = check_endpoint(endpoint)
        if cost is not None:
            if m["role"] != "anchor":
                raise JoinError("not_anchor", 400, name=name)
            new["cost"] = check_cost(cost) or None
        if {k: v for k, v in new.items() if v is not None} == m:
            return None
        clash = clashes(st, new)
        if clash:
            raise JoinError("address_taken", 409, v=new["address"], name=", ".join(clash))
        new.update(rev=int(m.get("rev", 0) or 0) + 1, changed=now, by=st.name)
        apply_update(m, new)
        st.save()
        if agreed:
            release_claim(st, m["public_key"])
        bad = apply_wg(st)
    if bad:
        log(T("join.sync.peer_failed", names=", ".join(bad)))
    return m


def accept_leave(st, src, now=None, log=print, apply=True):
    """A member leaves of its own will (POST /v1/leave over the carrier: the source address names it). apply=False:
    the caller applies later (the answer must leave over the member's link before the link goes)."""
    with st.locked():
        st.load()
        m = st.member_by_ip(src, now)
        if m is None:
            raise JoinError("not_member", 403, ip=src)
        bury(st, m, "left", st.name, now, log)
        st.save()
        if apply:
            apply_wg(st)
    return m["name"]


def apply_later(st, delay=2.0, log=print):
    def go():
        try:
            with st.locked():
                st.load()
                apply_wg(st)
        except Exception as e:   # noqa: BLE001 - the next sync round applies anyway
            log(str(e))
    t = threading.Timer(delay, go)
    t.daemon = True
    t.start()


def expire(st, synced=0, now=None, log=print):
    """Lifetime of members (an anchor, every sync round): a member no anchor has seen for ttl_s is expired, a member
    never seen by any anchor ghost_s after admission is a ghost — both go under a tombstone; an address move whose
    grace ended drops its old link. Guards: with other anchors, only in a round that merged their last-seen times;
    expiry (not ghosts) only while some other member was seen within LIVE_S — a cut-off anchor removes nobody."""
    now = int(time.time() if now is None else now)
    out = []
    with st.locked():
        st.load()
        if st.role != "anchor" or st.cluster.get("removed"):
            return out
        lt = lifetime(st)
        others = [m for m in st.members if m["name"] != st.name]
        changed = prune_tombs(st, now)
        for m in st.members:
            if "prev" in m and not ar.prev_address(m, now):
                m.pop("prev")
                changed = True
        if others and (len(st.anchors()) == 1 or synced):
            seen = st.read_json("seen.json", {}) or {}
            alive = any(now - seen.get(m["public_key"], 0) <= LIVE_S for m in others)
            for m in others:
                last = seen.get(m["public_key"])
                if last is None and lt["ghost_s"] and now - int(m.get("added", now)) > lt["ghost_s"]:
                    reason = "ghost"
                elif last is not None and lt["ttl_s"] and alive and now - last > lt["ttl_s"]:
                    reason = "expired"
                else:
                    continue
                bury(st, m, reason, st.name, now, log)
                out.append(m["name"])
        if out or changed:
            st.save()
            apply_wg(st)
    return out


def leave(st, force=False, log=print):
    """`anchormesh leave`: tell every anchor (over the carrier), then take this node down locally: the agent, links,
    carrier, babeld, safeguard, site filter and WSS clients; the state is kept aside without its keys."""
    st.load()
    others = [m for m in at.effective(st) if m["name"] != st.name]
    got = []
    for a in others:
        try:
            code, _ = http_json(member_url(st, a, "/v1/leave"), {"name": st.name}, timeout=5)
            if code == 200:
                got.append(a["name"])
        except (OSError, ValueError):
            pass
    if others and not got and not force:
        raise JoinError("leave_unheard", 502)
    log(T("join.life.leave_told", anchors=", ".join(got) or "-"))
    return got, teardown(st, log)


def teardown(st, log=print):
    role, ifc, up = st.role, st.cluster["wg_if"], os.path.isfile(st.p("up.json"))
    if role == "site":
        import anchor_site as asite
        asite.teardown(st, log)
    elif shutil.which("systemctl"):
        ar.run("systemctl", "disable", "--now", "anchormesh-serve.service")   # the unit of `up` (join-service)
    ar.babeld_stop(st)
    ar.remove_table(st)
    ar.run("nft", "delete", "table", "inet", ar.FENCE_TABLE)
    remove_guard()
    rk.undrain()
    if role == "anchor":
        ap.remove_anchor()
    for n in ar.existing_links(st):
        ar.run("ip", "link", "del", n)
    if shutil.which("systemctl") and role == "anchor":
        ar.run("systemctl", "disable", "--now", f"wg-quick@{ifc}")
    ar.run("ip", "link", "del", ifc)
    for f in ("wg.key", "cluster.key", rk.NEXT):
        try:
            os.unlink(st.p(f))
        except OSError:
            pass
    dest = f"{st.dir.rstrip('/')}.left-{int(time.time())}"
    os.rename(st.dir, dest)
    log(T("join.life.left_local", dir=dest))
    if up:
        log(T("join.life.left_bundle"))
    return dest


# ------------------------------------------------------------------------------------------------ site agent
def platform_id(root="/"):
    """`openwrt <release>` or `linux <os-release ID>` — the agent reports it, the anchor shows it."""
    try:
        with open(os.path.join(root, "etc/openwrt_release"), encoding="utf-8") as fh:
            m = re.search(r"DISTRIB_RELEASE='?([^'\n]*)", fh.read())
        return f"openwrt {m.group(1) if m else ''}".strip()
    except OSError:
        pass
    try:
        with open(os.path.join(root, "etc/os-release"), encoding="utf-8") as fh:
            m = re.search(r"^ID=\"?([^\"\n]*)", fh.read(), re.M)
        return f"linux {m.group(1) if m else ''}".strip()
    except OSError:
        return "linux"


def handshakes(st):
    """{peer key: latest handshake} over the carrier interface and the link interfaces of a babel cluster."""
    hs = {}
    lp = ar.link_prefix(st)
    p = run("wg", "show", "all", "latest-handshakes", check=False)
    for ln in p.stdout.splitlines():
        f = ln.split("\t")
        if len(f) != 3 or not (f[0] == st.cluster["wg_if"] or f[0].startswith(lp) and f[0][len(lp):].isdigit()):
            continue
        try:
            hs[f[1]] = max(hs.get(f[1], 0), int(f[2] or 0))
        except ValueError:
            pass
    return hs


def health(st, now=None, hs=None, reach=None):
    """Health of this node: every anchor peer with its handshake age; `ok` - all anchors reached, `degraded` - some,
    `down` - none (or the carrier interface is missing). `reach` - the agent's probe results: an anchor that does
    not answer a probe is not reached even with a recent handshake."""
    now = int(now if now is not None else time.time())
    hs = handshakes(st) if hs is None else hs
    anchors = {}
    for m in at.effective(st):
        if m["name"] == st.name:
            continue
        h = hs.get(m["public_key"])
        age = (now - h) if h else None
        anchors[m["name"]] = {"handshake_s": age, "ok": age is not None and age <= HEALTH_HS_MAX
                              and (reach or {}).get(m["name"]) is not False}
    n_ok = sum(1 for a in anchors.values() if a["ok"])
    state = "ok" if anchors and n_ok == len(anchors) else ("degraded" if n_ok else "down")
    me = st.self_member()
    return {"name": st.name, "role": me["role"], "ts": now, "state": state, "platform": platform_id(),
            "address": me["address"], "prefixes": list(me.get("prefixes", [])), "anchors": anchors,
            "version": av.VERSION, "proto": av.PROTO, "wrap": list(av.WRAP_KINDS), "carrier": own_kinds(st)[0]}


def not_reached(a):
    """Why an anchor is not reached (its entry of the agent's health) - for the log of the site."""
    age = a.get("handshake_s")
    if age is None:
        return T("join.agent.lost_silent")
    return T("join.agent.lost_handshake", s=age) if age > HEALTH_HS_MAX else T("join.agent.lost_probe")


def report(st, h, log=print):
    """Send the health to every anchor of the working set over the carrier. Returns the names that accepted it."""
    got = []
    for a in [m for m in at.effective(st) if m["name"] != st.name]:
        url = member_url(st, a, "/v1/report")
        try:
            code, ans = http_json(url, h, timeout=3)
            if code == 200:
                got.append(a["name"])
        except (OSError, ValueError):
            pass
    return got


def probe(ip, tries=PROBE_TRIES):
    """One-second pings of an anchor carrier address (always routed to that anchor's own peer)."""
    for _ in range(tries):
        try:
            if subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, timeout=5).returncode == 0:
                return True
        except (OSError, subprocess.TimeoutExpired):
            return None   # no ping on this system: the handshake age decides
    return False


def pick_via(st, hs=None, now=None):
    """Probe every anchor of the working set; the via anchor is the first in member order that answers — the same
    order on every site, so a flow between two sites goes through one anchor both ways. No anchor answers - keep the
    current one. Returns (via, {anchor: answered or None when there is no ping})."""
    cur = via_anchor(st)
    now = int(now if now is not None else time.time())
    reach, via = {}, None
    pool = at.effective(st)
    for a in pool:
        ok = reach[a["name"]] = probe(st.carrier_ip(a))
        if ok is None:
            hs = handshakes(st) if hs is None else hs
            ok = bool(hs.get(a["public_key"])) and now - hs[a["public_key"]] <= HEALTH_HS_MAX
        if ok and via is None:
            via = a["name"]
    return via or cur or (pool[0]["name"] if pool else None), reach


def agent_health(st, asite, reach, log):
    try:
        ready = asite.reconcile_fw4(st, log)
    except (JoinError, OSError) as exc:
        log(str(exc))
        ready = False
    h = health(st, reach=reach)
    if not ready:
        h["filter"] = False
        if h["state"] == "ok":
            h["state"] = "degraded"
    return h


def agent_once(st, log=print):
    """One agent round: re-apply the carrier (repairs a removed peer, route or interface), pick the via anchor (the
    first that answers), pull anchors and routes, report. Agent v2: before the carrier — the site side (transport WSS
    or UDP, filter zone, forwarding, the rollback timer); after the probe — auto-confirm of an armed change."""
    import anchor_site as asite
    st.load()
    asite.round_begin(st, log)
    with st.locked():
        st.load()
        bad = apply_wg(st)
        apply_guard(st, log)
    if bad:
        log(T("join.sync.peer_failed", names=", ".join(bad)))
    if ar.mode(st) == "babel":
        return agent_babel(st, asite, log)
    pending = asite.armed(st)
    via, reach = pick_via(st)
    asite.round_end(st, reach, log, pending)
    if via != via_anchor(st):
        with st.locked():
            st.load()
            st.write_json("via.json", {"via": via, "since": int(time.time())})
            apply_wg(st)
        log(T("join.agent.via", via=via))
    sync_once(st, log)
    st.load()
    asite.refresh_policy(st, log)
    h = agent_health(st, asite, reach, log)
    h["held"] = held_routes(st, log)
    h["via"] = via_anchor(st)
    h["flow"] = flow_round(st, log)
    h["reported_to"] = report(st, h, log)
    st.write_json("health.json", h)
    return h


def agent_babel(st, asite, log=print):
    """The rest of a round in a babel cluster: babeld with the config of this round (anchors, the other sites'
    prefixes), every anchor probed by its carrier address (its own link), auto-confirm, sync, health, report."""
    with st.locked():
        st.load()
        try:
            ar.babeld_ensure(st, ar.site_babeld_conf(st, site_routes(st)), log)
            ar.apply_table(st, site_routes(st), log)   # rules of the cluster table (a reboot, a netifd restart drop them)
        except (OSError, RuntimeError) as e:
            log(str(e))
    pending = asite.armed(st)
    reach = {a["name"]: probe(st.carrier_ip(a)) for a in at.effective(st)}
    asite.round_end(st, reach, log, pending)
    if sync_once(st, log):
        with st.locked():   # the routes changed by the sync: babeld gets them in this round
            st.load()
            try:
                ar.babeld_ensure(st, ar.site_babeld_conf(st, site_routes(st)), log)
            except (OSError, RuntimeError) as e:
                log(str(e))
    st.load()
    asite.refresh_policy(st, log)
    h = agent_health(st, asite, reach, log)
    h["held"] = held_routes(st, log)
    h["routing"] = "babel"
    h["paths"] = ar.active_paths(st, site_routes(st))
    h["via"] = next(iter(h["paths"].values()), None)  # legacy summary
    h["flow"] = flow_round(st, log)
    h["reported_to"] = report(st, h, log)
    st.write_json("health.json", h)
    return h


def agent_delay(st, interval):
    """A local maintenance request can shorten, never extend, the normal pause."""
    try:
        req = st.read_json("sync-window.json")
        if not isinstance(req, dict) or st.role != "site":
            return interval
        start, end = req["start"], req["until"]
        if (type(start) not in (int, float) or type(end) not in (int, float)
                or not 0 <= start <= time.monotonic() < end <= start + 150
                or req["cluster"] != st.cluster["id"] or req["site"] != st.name):
            return interval
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as boot:
            if req["boot"] == boot.read().strip():
                return min(2, interval)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return interval


def agent(st, interval=30, once=False, log=print, fence=True):
    """The site agent loop (`anchormesh agent`): systemd unit on Linux, procd service on OpenWrt. In a babel cluster
    the safeguard against a silent anchor (anchor_routing.Fence) runs beside it in its own thread."""
    persist_migration(st, log)
    st.load()
    last = None
    if not once and fence and st.role == "site" and ar.mode(st) == "babel":
        from anchor_echo import SiteFence
        SiteFence(st, log).start()
    if not once and st.role == "site" and ar.mode(st) == "babel":
        import anchor_direct as ad
        ad.start(st, log)
    while True:
        try:
            h = agent_once(st, log)
            line = (h["state"], tuple(sorted(n for n, a in h["anchors"].items() if a["ok"])), tuple(h["reported_to"]))
            if line != last or once:   # log changes only: a quiet log on a healthy router
                lost = [n for n, x in sorted(h["anchors"].items()) if not x["ok"]]
                log(T("join.agent.health", state=h["state"], ok=len(line[1]), anchors=len(h["anchors"]),
                      lost=T("join.agent.lost", names=", ".join(f"{n} - {not_reached(h['anchors'][n])}" for n in lost))
                      if lost else "",
                      reported=", ".join(h["reported_to"]) or "-"))
                last = line
        except JoinError as e:
            log(str(e))
            h = {"state": "down"}
        except Exception as e:   # noqa: BLE001 - the agent keeps running
            log(T("join.agent.failed", err=e))
            h = {"state": "down"}
        if once:
            return h
        time.sleep(agent_delay(st, interval))


def set_wss(st, url):
    """An anchor publishes (url) or withdraws (None) its WSS carrier door in its own member record — a new version of
    the record made by itself (rev+1, by = this anchor); the other members learn it by sync from this anchor, or from
    any anchor holding that version (a door is taken only from a version its own anchor made)."""
    if url is not None:
        check_wss(url)
    with st.locked():
        st.load()
        if st.role != "anchor":
            raise JoinError("not_anchor", 403, name=st.name)
        me = st.self_member()
        if me.get("wss") == url:
            return False
        if url:
            me["wss"] = url
        else:
            me.pop("wss", None)
        me.update(rev=int(me.get("rev", 0) or 0) + 1, changed=int(time.time()), by=st.name)
        st.save()
    return True


def check_flow_port(v):
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 65535:
        raise JoinError("flow_port", 400, v=v)
    return v


def set_flow(st, port):
    """An anchor publishes (port) or withdraws (None) the port of its probe "data flows" (CONTRACT §10 item 5) in its
    own member record; sites learn it by sync and check their path with `anchormesh flow`."""
    if port is not None:
        check_flow_port(port)
    with st.locked():
        st.load()
        if st.role != "anchor":
            raise JoinError("not_anchor", 403, name=st.name)
        me = st.self_member()
        if me.get("flow") == port:
            return False
        if port:
            me["flow"] = port
        else:
            me.pop("flow", None)
        st.save()
    return True


FLOW_TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "node", "anchor-flow")
FLOW_EVERY_S = 600      # the agent moves the probe (64 KiB each way per anchor) at most this often
FLOW_FILE = "flow.json"


def flow_check(st, nbytes=None, stall=5, timeout=40, names=None):
    """The probe "data flows" from this node to every anchor that publishes it: anchor-flow check over the carrier
    (at least 64 KiB each way; a freeze after the first 16 KiB is red). {anchor: {"ok", "at", "target", "msg"}}."""
    out, now = {}, int(time.time())
    for m in at.effective(st):
        if m["name"] == st.name or not m.get("flow") or (names and m["name"] not in names):
            continue
        target = f"{st.carrier_ip(m)}:{m['flow']}"
        argv = [sys.executable, "-I", FLOW_TOOL, "check", target, "--bytes", str(max(nbytes or 65536, 65536)),
                "--stall", str(stall), "--timeout", str(timeout), "--json"]
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout + 10)
            r = json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {}
            ok, msg = p.returncode == 0 and r.get("ok") is True, str(r.get("msg") or p.stderr.strip())[:200]
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            ok, msg = False, str(e)[:200]
        out[m["name"]] = {"ok": ok, "at": now, "target": target, "msg": msg}
    return out


def flow_round(st, log=print, now=None):
    """The agent's probe "data flows": at most every FLOW_EVERY_S, the result kept in flow.json and in the health."""
    now = int(now if now is not None else time.time())
    last = st.read_json(FLOW_FILE, {}) or {}
    want = {m["name"] for m in at.effective(st) if m.get("flow") and m["name"] != st.name}
    if not want:
        return {}
    due = [n for n in want if now - int((last.get(n) or {}).get("at", 0)) >= FLOW_EVERY_S]
    if due:
        got = flow_check(st, names=set(due))
        for n, r in got.items():
            if not r["ok"]:
                log(T("join.flow.fail", name=n, target=r["target"], msg=r["msg"]))
        last.update(got)
        last = {k: v for k, v in last.items() if k in want}
        st.write_json(FLOW_FILE, last)
    return {k: {"ok": v.get("ok") is True, "at": int(v.get("at", 0))} for k, v in last.items() if k in want}


def accept_report(st, src, raw, now=None):
    """An anchor accepts a health report from a member: the sender is the member owning the carrier source address
    (WireGuard authenticates it), never the name in the body; the body is checked and stored as data only."""
    now = int(now if now is not None else time.time())
    member = st.member_by_ip(src, now)
    if member is None:
        raise JoinError("not_member", 403, ip=src)
    try:
        h = json.loads(raw)
        if not (isinstance(h, dict) and h.get("state") in ("ok", "degraded", "down")
                and isinstance(h.get("anchors"), dict) and len(h["anchors"]) <= 256):
            raise ValueError
        anchors = {}
        for k, v in h["anchors"].items():
            if not (isinstance(k, str) and NAME_RE.match(k) and isinstance(v, dict)):
                raise ValueError
            age = v.get("handshake_s")
            if age is not None and (not isinstance(age, int) or isinstance(age, bool)):
                raise ValueError
            anchors[k] = {"handshake_s": age, "ok": v.get("ok") is True}
        plat = str(h.get("platform", ""))[:64]
        if not re.fullmatch(r"[A-Za-z0-9 ._-]*", plat):
            raise ValueError
        ts = int(h.get("ts", 0))
        via = h.get("via")
        paths = h.get("paths", {})
        if not isinstance(paths, dict) or any(
                str(ipaddress.IPv4Network(p)) != p or
                (v is not None and (not isinstance(v, str) or v not in anchors)) for p, v in paths.items()):
            raise ValueError
        if via is not None and not (isinstance(via, str) and NAME_RE.match(via)):
            raise ValueError
        flow = {}
        for k, v in (h.get("flow") or {}).items():   # the probe "data flows" of the member, per anchor
            if not (isinstance(k, str) and NAME_RE.match(k) and isinstance(v, dict)) or len(flow) >= 256:
                raise ValueError
            flow[k] = {"ok": v.get("ok") is True, "at": int(v.get("at", 0))}
    except (ValueError, TypeError, UnicodeDecodeError):
        raise JoinError("report_bad", 400)
    rec = {"state": h["state"], "anchors": anchors, "platform": plat, "ts": ts, "received": now,
           "report_key": member["public_key"],
           "version": av.clean_version(h.get("version")), "proto": av.parse_proto(h.get("proto"))}
    if av.keeps_wrap(rec["proto"]):   # the carrier wrapper contract (CONTRACT §10): kinds carried, the kind in use
        rec["wrap"] = av.wraps(rec["proto"], h.get("wrap"))
        if av.clean_kind(h.get("carrier")):
            rec["carrier"] = h["carrier"]
    if ts and abs(ts - now) > CLOCK_SKEW:   # the member's clock is off: said in the log, kept with the report
        rec["skew_s"] = ts - now
    if via:
        rec["via"] = via
    if paths:
        rec["paths"] = paths
    if flow:
        rec["flow"] = flow
    with st.locked():
        reps = st.read_json("reports.json", {}) or {}
        reps = {k: v for k, v in reps.items() if k in {m["name"] for m in st.members}}
        reps[member["name"]] = rec
        st.write_json("reports.json", reps)
    return member["name"], rec


# ------------------------------------------------------------------------------------------------ serve
class _Handler(BaseHTTPRequestHandler):
    server_version = "anchormesh"
    sys_version = ""
    timeout = 10   # a slow client must not hold a thread forever

    def log_message(self, fmt, *a):
        self.server.log(f"{self.peer()} {fmt % a}")

    def peer(self):
        """The client address for the log: behind the door (public listener on loopback) - X-Real-IP set by nginx."""
        ip = self.client_address[0]
        if self.server.kind == "public" and ip in ("127.0.0.1", "::1"):
            return str(self.headers.get("X-Real-IP", ip))[:64]
        return ip

    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        for k, v in av.headers().items():   # this build's protocol and version on every answer
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def refuse(self, e):
        if e.status >= 500:   # details of local failures stay in the log
            self.server.log(str(e))
            return self.send(e.status, {"error": "internal", "message": "internal error"})
        self.send(e.status, {"error": e.code, "message": str(e)})

    def gate(self):
        """The protocol window on the answering side: a node below PROTO_MIN is refused before anything else (no
        admission, no state touched) with a reason that names both versions. True - go on."""
        p, v = av.peer(self.headers)
        if av.compatible(p):
            return True
        said = self.server.proto_said   # once per address and protocol, bounded (the public listener faces anyone)
        if said.get(self.peer()) != p:
            if len(said) >= 256:
                said.clear()
            self.server.log(T("join.serve.proto_old", ip=self.peer(), proto=p, version=v or "?", min=av.PROTO_MIN))
            said[self.peer()] = p
        self.send(426, {"error": "proto_old", "proto": av.PROTO, "proto_min": av.PROTO_MIN, "version": av.VERSION,
                        "message": T("join.err.proto_old", proto=p, version=v or "?", min=av.PROTO_MIN,
                                     mine=av.VERSION)})
        return False

    def wrap_gate(self):
        """The carrier wrapper contract on joining (CONTRACT §10, §7.7): an anchor that publishes the probe "data
        flows" admits only a node that runs it - a node below WRAP_PROTO is refused before the token is read (nothing
        spent, nobody admitted) with a reason naming the versions. True - go on."""
        st = self.server.st
        p, v = av.peer(self.headers)
        flow = (st.self_member() or {}).get("flow")
        if not flow or av.keeps_wrap(p):
            return True
        said = self.server.proto_said
        if said.get(("wrap", self.peer())) != p:
            if len(said) >= 256:
                said.clear()
            self.server.log(T("join.serve.wrap_old", ip=self.peer(), proto=p, version=v or "?", need=av.WRAP_PROTO))
            said[("wrap", self.peer())] = p
        self.send(426, {"error": "wrap_old", "proto": av.PROTO, "proto_min": av.PROTO_MIN, "version": av.VERSION,
                        "wrap_proto": av.WRAP_PROTO, "wrap": list(av.WRAP_KINDS),
                        "message": T("join.err.wrap_old", anchor=st.name, port=flow, proto=p, version=v or "?",
                                     need=av.WRAP_PROTO, mine=av.VERSION)})
        return False

    def do_POST(self):
        kind = self.server.kind
        if not self.gate():
            return
        if self.path == "/v1/report" and kind != "public":
            return self.do_report()
        if self.path == "/v1/leave" and kind != "public":
            return self.do_leave()
        if self.path == "/v1/claim" and kind != "public":
            return self.do_claim()
        if self.path == "/v1/rekey" and kind != "public":
            return self.do_rekey()
        if self.path != "/v1/join" or kind == "member":
            return self.send(404, {"error": "not_found"})
        if not self.wrap_gate():
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > 16384:
                raise ValueError
            req = json.loads(self.rfile.read(n))
            if not isinstance(req, dict) or not isinstance(req.get("body"), str) or not isinstance(req.get("mac"), str):
                raise ValueError
            ans = admit(self.server.st, req, sync=True)
        except JoinError as e:
            self.server.log(T("join.serve.refused", ip=self.peer(), err=e))
            return self.refuse(e)
        except (ValueError, OSError, UnicodeDecodeError):
            return self.refuse(JoinError("token_malformed", 400))
        except Exception as e:   # noqa: BLE001
            return self.refuse(JoinError("internal", 500, err=e))
        you = json.loads(ans["body"])["you"]
        self.server.log(T("join.serve.admitted", name=you["name"], role=you["role"], address=you["address"]))
        self.send(200, ans)

    def do_report(self):
        """Health report of a member: only on the carrier address (like the member endpoints)."""
        st = self.server.st
        if self.connection.getsockname()[0] != st.carrier_ip():
            return self.send(404, {"error": "not_found"})
        if not carrier_src_ok(st, self.client_address[0]):   # the answer would not go back into WireGuard
            return self.refuse(JoinError("not_carrier", 403, ip=self.client_address[0]))
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > REPORT_MAX:
                raise JoinError("report_bad", 400)
            with st.locked():
                st.load()
            name, rec = accept_report(st, self.client_address[0], self.rfile.read(n))
        except JoinError as e:
            return self.refuse(e)
        except (ValueError, OSError):
            return self.refuse(JoinError("report_bad", 400))
        self.server.saw(st, name)
        prev = self.server.health.get(name)
        if prev != rec["state"]:   # log state changes of members, not every report
            self.server.log(T("join.serve.report", name=name, state=rec["state"], platform=rec["platform"]))
            self.server.health[name] = rec["state"]
        wrap = "ok" if av.keeps_wrap(rec["proto"]) or not st.self_member().get("flow") else "old"
        if self.server.health.get(f"{name}/wrap", "ok") != wrap:   # once per change: the probe does not run there
            if wrap == "old":
                self.server.log(T("join.serve.noprobe", name=name, version=rec["version"] or "?", proto=rec["proto"],
                                  need=av.WRAP_PROTO))
            self.server.health[f"{name}/wrap"] = wrap
        skew = "skew" if rec.get("skew_s") else "ok"
        if self.server.health.get(f"{name}/clock", "ok") != skew:
            self.server.log(T(f"join.serve.clock_{skew}", name=name, skew=rec.get("skew_s", 0), max=CLOCK_SKEW))
            self.server.health[f"{name}/clock"] = skew
        self.send(200, {"ok": True})

    def do_claim(self):
        """Another anchor claims a carrier address for an admission in progress (only on the carrier address)."""
        st = self.server.st
        if self.connection.getsockname()[0] != st.carrier_ip():
            return self.send(404, {"error": "not_found"})
        if not carrier_src_ok(st, self.client_address[0]):   # the answer would not go back into WireGuard
            return self.refuse(JoinError("not_carrier", 403, ip=self.client_address[0]))
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > REPORT_MAX:
                raise ValueError
            with st.locked():
                st.load()
            ok = accept_claim(st, self.client_address[0], self.rfile.read(n))
        except JoinError as e:
            return self.refuse(e)
        except (ValueError, OSError):
            return self.refuse(JoinError("report_bad", 400))
        if ok:
            return self.send(200, {"ok": True})
        self.send(409, {"error": "address_busy"})

    def do_rekey(self):
        """A member rotates its key (only on the carrier address; the source address names it, the old key proves it)."""
        st = self.server.st
        if self.connection.getsockname()[0] != st.carrier_ip():
            return self.send(404, {"error": "not_found"})
        if not carrier_src_ok(st, self.client_address[0]):   # the answer would not go back into WireGuard
            return self.refuse(JoinError("not_carrier", 403, ip=self.client_address[0]))
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > REPORT_MAX:
                raise ValueError
            ans, delay = rk.accept(st, self.client_address[0], self.rfile.read(n), log=self.server.log)
        except JoinError as e:
            return self.refuse(e)
        except (ValueError, OSError):
            return self.refuse(JoinError("report_bad", 400))
        self.send(200, ans)
        if delay:
            apply_later(st, delay, log=self.server.log)   # the answer leaves over the old key first

    def do_leave(self):
        """A member leaves (only on the carrier address, the source names it; the body is not trusted)."""
        st = self.server.st
        if self.connection.getsockname()[0] != st.carrier_ip():
            return self.send(404, {"error": "not_found"})
        if not carrier_src_ok(st, self.client_address[0]):   # the answer would not go back into WireGuard
            return self.refuse(JoinError("not_carrier", 403, ip=self.client_address[0]))
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > REPORT_MAX:
                raise ValueError
            self.rfile.read(n)
            name = accept_leave(st, self.client_address[0], log=self.server.log, apply=False)
        except JoinError as e:
            return self.refuse(e)
        except (ValueError, OSError):
            return self.refuse(JoinError("report_bad", 400))
        self.server.log(T("join.serve.left", name=name))
        self.send(200, {"ok": True})
        apply_later(st, log=self.server.log)   # its link goes after the answer has left over it

    def do_GET(self):
        st = self.server.st
        if self.server.kind == "public":   # the public listener answers the join only
            return self.send(404, {"error": "not_found"})
        if not self.gate():
            return
        # member endpoints: only on the carrier address, only from a member's carrier address. A spoofed source from
        # outside cannot complete the TCP handshake (the answer goes into WireGuard to the real member) and never
        # sees the answer.
        if self.connection.getsockname()[0] != st.carrier_ip():
            return self.send(404, {"error": "not_found"})
        if not carrier_src_ok(st, self.client_address[0]):   # the answer would not go back into WireGuard
            return self.refuse(JoinError("not_carrier", 403, ip=self.client_address[0]))
        with st.locked():
            st.load()
        src = self.client_address[0]
        member = st.member_by_ip(src)
        if member is None:
            return self.refuse(JoinError("not_member", 403, ip=src))
        self.server.saw(st, member["name"])
        if self.path == "/v1/members":
            ans = {"cluster": st.cluster["id"], "members": public_members(st, member["role"]),
                   "version": av.VERSION, "proto": av.PROTO, "proto_min": av.PROTO_MIN, "wrap": list(av.WRAP_KINDS)}
            if at.answer(st) is not None:   # the trusted anchor set travels with the member list
                ans["anchorset"] = at.answer(st)
            if at.answer_notice(st) is not None:   # and so does the signed removal of the document
                ans["anchorset_dropped"] = at.answer_notice(st)
            tombs = st.cluster.get("tombstones", [])
            if member["role"] == "site":   # a site learns the other sites' prefixes, not their keys or addresses
                ans["routes"] = sorted({p for m in st.members if m["role"] == "site" and m["name"] != member["name"]
                                        for p in m.get("prefixes", [])})
                ans["you"] = member   # its own record: an address or prefix change reaches it this way
                ans["tombstones"] = [t for t in tombs if t["role"] == "anchor"]
                ans["policy"] = ap.site_answer(st, member["name"])   # the sources it lets in, prefixes only
            else:
                ans["tombstones"] = tombs
                ans["seen"] = st.read_json("seen.json", {}) or {}
                ans["policy"] = ap.doc(st)
                if has_key(st):
                    ans["key_gen"] = rk.meta(st)   # the generation only: the key itself is fetched on its own
            return self.send(200, ans)
        if self.path == "/v1/drain-witness":
            if member["role"] != "anchor":
                return self.refuse(JoinError("not_anchor", 403, name=member["name"]))
            reports = st.read_json("reports.json", {}) or {}
            now = int(time.time())
            sites = {}
            for site in ar.site_views(st):
                rec = reports.get(site["name"], {})
                sites[site["name"]] = {
                    "age": now - rec.get("received", 0),
                    "paths": {p: via for p, via in rec.get("paths", {}).items()
                              if rec["anchors"].get(via, {}).get("ok")},
                    "key": rec.get("report_key"),
                }
            expected = {p: s["name"] for s in ar.site_views(st) for p in s.get("prefixes", [])}
            return self.send(200, {"cluster": st.cluster["id"], "roster": claim_roster(st), "sites": sites,
                                   "ready": ar.active_paths(st, expected) == expected})
        if self.path == "/v1/cluster-key":
            if member["role"] != "anchor":
                return self.refuse(JoinError("not_anchor", 403, name=member["name"]))
            if not has_key(st):   # an anchor that has not got it yet itself
                return self.send(404, {"error": "no_cluster_key", "message": T("join.err.no_cluster_key")})
            with open(st.p("cluster.key"), encoding="utf-8") as fh:
                key = fh.read().strip()
            self.server.log(T("join.serve.key_given", name=member["name"]))
            return self.send(200, {"cluster": st.cluster["id"], "key": key, "gen": rk.meta(st)})
        return self.send(404, {"error": "not_found"})


class _Server(ThreadingHTTPServer):
    """At most MAX_CONN requests at a time per listener; the rest are closed at once (the door limits the rate)."""
    daemon_threads = True

    def __init__(self, addr, kind, st, log, health):
        super().__init__(addr, _Handler)
        self.kind, self.st, self.log, self.health = kind, st, log, health
        self.slots = threading.BoundedSemaphore(MAX_CONN)
        # one listener for both parts (bare `serve`): members get their own slots, so slow public connections never
        # starve sync, reports and key fetches over the carrier
        self.member_slots = threading.BoundedSemaphore(MAX_CONN) if kind == "both" else self.slots
        self.taken = {}
        self.proto_said = {}
        self.seen = health.setdefault("_seen", {}) if isinstance(health, dict) else {}

    def saw(self, st, name):
        """A member spoke to us over the carrier (its source address is authenticated by WireGuard)."""
        m = next((x for x in st.members if x["name"] == name), None)
        if m:
            self.seen[m["public_key"]] = int(time.time())

    def pool(self, request):
        """The slots of a connection: member slots for one to the carrier address of a `both` listener."""
        if self.member_slots is self.slots:
            return self.slots
        try:
            return self.member_slots if request.getsockname()[0] == self.st.carrier_ip() else self.slots
        except (OSError, KeyError, StopIteration, TypeError):
            return self.slots

    def process_request(self, request, client_address):
        sem = self.pool(request)
        if not sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        self.taken[id(request)] = sem
        try:
            super().process_request(request, client_address)
        except Exception:
            self.taken.pop(id(request), sem).release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.taken.pop(id(request), self.slots).release()


def serve(st, listen=None, sync_s=30, log=print, public=None, member_port=None):
    """Two forms.
    Split (`public`, the join-service plugin of the core bundle): the public listener `public` (loopback behind the
    door :443) answers only POST /v1/join; the member listener <carrier address>:<member_port> answers only GET
    /v1/members, /v1/cluster-key and POST /v1/report from a member's carrier address (WireGuard authenticates it).
    Bare (`listen`, default 0.0.0.0:<join_port>): one listener for both parts, as in v1.
    A sync loop every sync_s seconds. Runs until killed."""
    persist_migration(st, log)
    st.load()
    if st.role != "anchor":
        raise JoinError("not_anchor", 403, name=st.name)
    apply_wg(st)
    apply_guard(st, log)
    if not has_key(st):   # missed at the join: asked of every anchor each round until it comes (no hand needed)
        log(T("join.serve.key_missing"))
        try:
            fetch_cluster_key(st, log=log)
        except JoinError as e:
            log(str(e))
    health = {"_seen": {}}
    if public:
        host, port = public.rsplit(":", 1)
        mport = int(member_port or st.cluster["join_port"])
        servers = [_Server((host, int(port)), "public", st, log, health),
                   _Server((st.carrier_ip(), mport), "member", st, log, health)]
        log(T("join.serve.listening", public=f"{host}:{port}", carrier=f"{st.carrier_ip()}:{mport}"))
    else:
        host, port = (listen or f"0.0.0.0:{st.cluster['join_port']}").rsplit(":", 1)
        servers = [_Server((host, int(port)), "both", st, log, health)]
        log(T("join.serve.listening", public=f"{host}:{port}", carrier=f"{st.carrier_ip()}:{port}"))
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    first = True
    while True:
        if not first:   # the first round at once: a newer cluster key is learnt before this anchor issues a token
            time.sleep(sync_s)
        first = False
        if not has_key(st):
            try:
                fetch_cluster_key(st, log=log)
            except JoinError as e:
                log(str(e))
        try:
            with st.locked():
                st.load()
                spoke, health["_seen"] = dict(health["_seen"]), {}
                for s_ in servers:
                    s_.seen = health["_seen"]
                hs = handshakes(st)
                seen_update(st, {k: max(hs.get(k, 0), spoke.get(k, 0)) for k in set(hs) | set(spoke)})
            n = sync_once(st, log)
            gone = expire(st, n, log=log)
            if gone:
                log(T("join.life.expired", names=", ".join(gone)))
            with st.locked():
                st.load()
                ap.apply_anchor(st, log)     # the policy table comes back when removed
                apply_guard(st, log)         # so does the guard of the member endpoints
            if ar.mode(st) == "babel":
                with st.locked():
                    st.load()
                    anchor_babeld(st, log)   # a dead babeld comes back
        except Exception as e:   # noqa: BLE001 - the service keeps running
            log(str(e))
