"""Product version and compatibility (CONTRACT §7.7 "Versions and upgrade").

    VERSION    the product version of this build (`anchormesh version`; every node tells it to the others)
    PROTO      the protocol this build speaks. Every request and every answer between nodes carries it in the header
               `Anchormesh-Proto` (and the product version in `Anchormesh-Version`); no header = protocol 1 (builds
               before versions)
    PROTO_MIN  the oldest protocol this build still talks to. A peer below it gets a clear refusal on both sides: an
               anchor answers a request of such a node `426 proto_old` before anything else (no admission, no state
               touched); a node reading an answer of such a peer drops it (`peer_old`); a joining node checks the
               protocol of the token's anchor before it sends anything (`token_proto_old`, no ghost on the anchor)
    STATE      the state format this build reads and writes (cluster.json `v`). A newer one is refused (`state_newer`:
               a downgrade never runs over a newer state, nor a save over one written meanwhile); an older one is
               migrated on load in memory, MIGRATIONS[v] takes v to v+1, and written by `serve`/`agent` at their start
    WRAP_PROTO the first protocol that keeps the carrier wrapper contract (CONTRACT §10): it knows the wrapper fields of
               an anchor's member record (`wss` - the door, `flow` - the port of the probe "data flows"), runs the probe
               and tells the wrapper kinds it carries (`wrap` in its answers and health reports, the kind its carrier
               uses as `carrier`). An anchor that publishes the probe admits only nodes that keep the contract
               (`426 wrap_old` to a joining node below it); members already in keep their control plane and are named
               in `version` and in the anchor's log as "the probe does not run there"
    WRAP_KINDS the wrapper kinds the joining path of this build carries; a peer below WRAP_PROTO carries the implied ones
               (`udp`, `wss`). `version --check` of a new build refuses (exit 1) when a member uses a kind the new
               build does not carry - the upgrade would cut that carrier

The upgrade window: a release keeps PROTO_MIN at most the PROTO of the release before it, so a cluster upgrades one
node at a time while old and new talk. Between two nodes the lower protocol of the two is used (`talk`); a build that
speaks a newer protocol keeps answering the older one until PROTO_MIN is raised in a later release.
"""
import re
import unicodedata

VERSION = "0.13.0"
PROTO = 3
PROTO_MIN = 1
STATE = 1
WRAP_PROTO = 3
WRAP_KINDS = ("udp", "wss")
WRAP_IMPLIED = ("udp", "wss")
KIND_RE = re.compile(r"\A[a-z][a-z0-9-]{0,31}\Z")
HDR_PROTO = "Anchormesh-Proto"
HDR_VERSION = "Anchormesh-Version"
VERSION_RE = re.compile(r"\A[0-9A-Za-z.+~-]{1,32}\Z")
PROTO_RE = re.compile(r"\A[0-9]{1,3}\Z")
# {format v: function(cluster dict) -> cluster dict in format v+1}; empty while the format is 1
MIGRATIONS = {}


def headers():
    """The headers this build puts on every request and answer between nodes."""
    return {HDR_PROTO: str(PROTO), HDR_VERSION: VERSION}


def clean_version(v):
    """A product version as told by a peer (data only): '' when absent or malformed."""
    v = str(v or "")
    return v if VERSION_RE.match(v) else ""


def parse_proto(v):
    """A protocol as told by a peer: no value - 1 (a build before versions); malformed - 0 (refused)."""
    if v is None or v == "":
        return 1
    if isinstance(v, int) and not isinstance(v, bool):
        v = str(v)
    if not isinstance(v, str) or not PROTO_RE.match(v):
        return 0
    return int(v) or 0


def peer(h):
    """(protocol, product version) of a peer from the headers of its request or answer (anything with .get)."""
    if h is None:
        return 1, ""
    return parse_proto(h.get(HDR_PROTO)), clean_version(h.get(HDR_VERSION))


def compatible(proto):
    return proto >= PROTO_MIN


def talk(proto):
    """The protocol used with a peer of this protocol: the lower of the two."""
    return min(PROTO, proto)


def info():
    return {"version": VERSION, "proto": PROTO, "proto_min": PROTO_MIN, "state": STATE, "wrap": list(WRAP_KINDS)}


def keeps_wrap(proto):
    """Does a peer of this protocol keep the carrier wrapper contract (CONTRACT §10: the probe, the kinds told)?"""
    return proto >= WRAP_PROTO


def clean_kind(k):
    """A wrapper kind as told by a peer (data only): '' when malformed."""
    return k if isinstance(k, str) and KIND_RE.match(k) else ""


def wraps(proto, told=None):
    """The wrapper kinds a peer carries: what it told (a peer keeping the contract), else the implied ones."""
    if keeps_wrap(proto) and isinstance(told, list):
        return sorted({clean_kind(k) for k in told[:16]} - {""})
    return list(WRAP_IMPLIED)


def text(s, n=400):
    """A peer's text for a log or a terminal: printable characters only, at most n."""
    return "".join(c for c in str(s)[:n] if unicodedata.category(c)[0] != "C")


def newer(cluster):
    """The format of a state this build does not read (newer than STATE), or None."""
    v = cluster.get("v", 1) if isinstance(cluster, dict) else 1
    return v if isinstance(v, int) and not isinstance(v, bool) and v > STATE else None


def migrate(cluster):
    """(cluster in format STATE, migrated: bool). Raises ValueError for a malformed format; a newer one is the
    caller's refusal (`newer`); a failing migration is a bug and raises as it is."""
    v = cluster.get("v", 1)
    if not isinstance(v, int) or isinstance(v, bool) or v < 1 or v > STATE:
        raise ValueError(v)
    moved = False
    while v < STATE:
        cluster = MIGRATIONS[v](cluster)
        v += 1
        cluster["v"] = v
        moved = True
    return cluster, moved
