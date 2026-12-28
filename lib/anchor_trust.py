"""Trusted anchor set (CONTRACT §7.7, "Trusted anchor set"): which anchors of the member list the sites use.

By default a site trusts every anchor of the member list (legacy trust): an anchor admitted by any anchor is used by
every site. The anchor-set document makes trust explicit — a cluster document kept by the anchors
(`cluster.json` → `anchorset`), changed on any anchor holding the cluster key with
`anchormesh anchor-set approve|revoke NAME` and carried by the member sync (`anchorset` in `/v1/members` and in the
join answer), a newer version winning like a member record:

    {"anchors": [{"name": "alfa", "key": "<sha256 of the public key>", "address": "10.100.0.1/32",
                  "endpoint": "203.0.113.1:51820"}, ...],
     "rev": 3, "changed": <ts>, "by": "<anchor>", "c": "<cluster id>", "kg": <cluster key generation>,
     "sig": "<hmac-sha256 hex>"}

The signature is HMAC(cluster key, label | canonical signed body) — the same scheme as the join tokens: only a holder
of the cluster key (an anchor) makes or rewrites the document, and a document made under another cluster key
generation is refused, like a token of an older key. A site holds no cluster key: it takes the document from an
anchor's answer over the carrier (WireGuard authenticates it), with the same trust it already gives the member list
and the policy of that answer.

While no document exists nothing changes (legacy trust; the agent says so at most once an hour). Once a document
exists, a site uses only the anchors it pins — links, Babel neighbours, sync, reports, probes; an anchor of the
member list outside the document is ignored (logged with its reason). Anchors between themselves are not limited:
the carrier and Babel of the anchors follow the member list as before. The pins follow the member list by
themselves: an entry matches only a live member with the same name and key, so an anchor removed with a tombstone
leaves the working set without a new version of the document (its entry stays as history, shown as inactive), and an
anchor whose key rotated falls out until it is approved again (the pin is the key).

Versions are monotonic (rev, changed, by), as of the policy. Revoking down to one anchor keeps the sites on that
anchor; revoking the last entry is refused (an empty set is never a document) — removing the document itself is
`anchormesh anchor-set drop --yes`, a return to legacy trust.
"""
import hashlib
import hmac
import ipaddress
import re
import time

import anchor_join as aj
import anchor_rekey as rk
from anchor_i18n import T

LABEL = b"anchormesh-anchorset-v1|"
LABEL_DROP = b"anchormesh-anchorset-drop-v1|"
FIELDS = ("anchors", "rev", "changed", "by", "c", "kg", "sig")
NOTICE = "anchorset_dropped"  # cluster.json key of the drop notice: the signed removal of the document
NOTICE_FIELDS = ("rev", "changed", "by", "c", "kg", "sig")
MAX_ANCHORS = 64
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
LEGACY_EVERY_S = 3600        # the "no document" warning of a site: at most this often
_WARNED = {}                 # state dir -> the last legacy warning time
_SAID = {}                   # state dir -> (skipped names, no effective anchor) already logged


# ------------------------------------------------------------------------------------------------ the document
def key_fp(public_key):
    """The pin of an anchor: sha256 (hex) of its carrier public key (the 32 bytes, not their base64)."""
    return hashlib.sha256(aj.b64d(public_key)).hexdigest()


def entry(m):
    """The document entry of an anchor member record."""
    return {"name": m["name"], "key": key_fp(m["public_key"]), "address": m["address"], "endpoint": m["endpoint"]}


def doc(st):
    d = st.cluster.get("anchorset")
    return d if isinstance(d, dict) else None


def body(d):
    """The signed part of a document."""
    return {"anchors": d["anchors"], "by": d["by"], "c": d["c"], "changed": d["changed"], "kg": d["kg"],
            "rev": d["rev"]}


def signature(st, d):
    return hmac.new(st.cluster_key(), LABEL + aj.canon(body(d)), hashlib.sha256).hexdigest()


def _signed(st, anchors, rev, now):
    d = {"anchors": anchors, "rev": rev, "changed": now, "by": st.name, "c": st.cluster["id"],
         "kg": rk.meta(st)["gen"]}
    return dict(d, sig=signature(st, d))


def notice(st):
    """The drop notice held here (the signed removal of the document, `anchor-set drop`), or None."""
    d = st.cluster.get(NOTICE)
    return d if isinstance(d, dict) else None


def drop_signature(st, d):
    b = {"by": d["by"], "c": d["c"], "changed": d["changed"], "kg": d["kg"], "rev": d["rev"]}
    return hmac.new(st.cluster_key(), LABEL_DROP + aj.canon(b), hashlib.sha256).hexdigest()


def _signed_notice(st, rev, now):
    d = {"rev": rev, "changed": now, "by": st.name, "c": st.cluster["id"], "kg": rk.meta(st)["gen"]}
    return dict(d, sig=drop_signature(st, d))


def version(d):
    """Order of versions of the document (and of the drop notice): (rev, changed, by) — a later change wins."""
    return (int(d.get("rev", 0) or 0), int(d.get("changed", 0) or 0), str(d.get("by", "")))


def floor(st):
    """The version a new document must beat: the held document, the held drop notice, whichever is newer."""
    vs = [version(d) for d in (doc(st), notice(st)) if d is not None]
    return max(vs) if vs else None


def valid(d, st=None):
    """The shape of a document from another member (an empty set is never a document: `anchor-set drop` removes it)."""
    try:
        if not isinstance(d, dict) or set(d) != set(FIELDS):
            return False
        if not isinstance(d["anchors"], list) or not 0 < len(d["anchors"]) <= MAX_ANCHORS:
            return False
        for k in ("rev", "changed", "kg"):
            if not isinstance(d[k], int) or isinstance(d[k], bool) or d[k] < 0:
                return False
        if d["rev"] < 1 or not (isinstance(d["by"], str) and aj.NAME_RE.match(d["by"])) \
                or not (isinstance(d["c"], str) and d["c"]) or not (isinstance(d["sig"], str) and HEX64.match(d["sig"])):
            return False
        seen = set()
        for e in d["anchors"]:
            if not isinstance(e, dict) or set(e) != {"name", "key", "address", "endpoint"}:
                return False
            if not (isinstance(e["name"], str) and aj.NAME_RE.match(e["name"])) or e["name"] in seen:
                return False
            seen.add(e["name"])
            if not (isinstance(e["key"], str) and HEX64.match(e["key"])):
                return False
            a = ipaddress.IPv4Interface(e["address"])
            if a.network.prefixlen != 32 or st is not None \
                    and a.ip not in ipaddress.IPv4Network(st.cluster["cidr"]):
                return False
            aj.check_endpoint(e["endpoint"])
        return True
    except (KeyError, TypeError, ValueError, aj.JoinError):
        return False


def valid_notice(d):
    """The shape of a drop notice from another member: the signed removal of the document."""
    try:
        if not isinstance(d, dict) or set(d) != set(NOTICE_FIELDS):
            return False
        for k in ("rev", "changed", "kg"):
            if not isinstance(d[k], int) or isinstance(d[k], bool) or d[k] < 0:
                return False
        return (d["rev"] >= 1 and isinstance(d["by"], str) and aj.NAME_RE.match(d["by"]) is not None
                and isinstance(d["c"], str) and bool(d["c"]) and isinstance(d["sig"], str) and HEX64.match(d["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def _crypto(st, incoming, source, sig, log):
    """The signature gate of a document or a notice on a node holding the cluster key. True when it passes."""
    if st.role == "anchor" and not aj.has_key(st):
        return False   # an anchor without the key yet takes nothing - it comes again after the key
    if aj.has_key(st):
        gen = rk.meta(st)["gen"]
        if incoming["kg"] != gen:
            log(T("join.trust.old_key", source=source, gen=incoming["kg"], have=gen))
            return False
        if not hmac.compare_digest(incoming["sig"], sig):
            log(T("join.trust.bad_sig", source=source))
            return False
    return True


def merge(st, incoming, source, log=print):
    """A document from another member's answer: taken when valid and newer (than the held document and the held
    drop notice). The caller holds the lock; True on a change. An anchor verifies the signature; a site holds no
    cluster key and takes the document of an anchor answer over the carrier, like the member list itself."""
    if incoming is None:
        return False
    if not valid(incoming, st) or incoming["c"] != st.cluster["id"]:
        log(T("join.trust.invalid", source=source))
        return False
    fl = floor(st)
    if fl is not None and version(incoming) <= fl:
        return False
    if not _crypto(st, incoming, source, signature(st, incoming) if aj.has_key(st) else None, log):
        return False
    st.cluster["anchorset"] = {k: incoming[k] for k in FIELDS}
    log(T("join.trust.synced", rev=incoming["rev"], n=len(incoming["anchors"]), source=source))
    return True


def merge_notice(st, incoming, source, log=print):
    """A drop notice from another member's answer: the document goes here too. Same gates as merge."""
    if incoming is None:
        return False
    if not valid_notice(incoming) or incoming["c"] != st.cluster["id"]:
        log(T("join.trust.invalid", source=source))
        return False
    fl = floor(st)
    if fl is not None and version(incoming) <= fl:
        return False
    if not _crypto(st, incoming, source, drop_signature(st, incoming) if aj.has_key(st) else None, log):
        return False
    st.cluster.pop("anchorset", None)
    st.cluster[NOTICE] = {k: incoming[k] for k in NOTICE_FIELDS}
    log(T("join.trust.drop_synced", rev=incoming["rev"], by=incoming["by"], source=source))
    return True


def answer(st):
    """`anchorset` of an anchor's answer (/v1/members, the join answer): the document, None while there is none."""
    return doc(st)


def answer_notice(st):
    """`anchorset_dropped` of an anchor's answer: the drop notice, None while there is none."""
    return notice(st)


# ------------------------------------------------------------------------------------------------ the working set
def effective(st):
    """The anchors this node uses. An anchor: every anchor of the member list (anchors are not limited between
    themselves). A site without a document: every anchor (legacy trust). A site with a document: the anchors it pins
    — an entry matches only a live member with the same name and key (a removed anchor leaves the set with its
    membership; a rotated key falls out until approved again)."""
    anchors = st.anchors()
    if st.role != "site":
        return anchors
    d = doc(st)
    if d is None:
        return anchors
    pins = {(e["name"], e["key"]) for e in d.get("anchors", []) if isinstance(e, dict)}
    return [m for m in anchors if (m["name"], key_fp(m["public_key"])) in pins]


def note(st, log=print):
    """Trust state of this site, said to the log: no document — legacy trust (at most once an hour); anchors of the
    member list outside the document — ignored, with the reason; no pinned anchor left — said as its own line."""
    if st.role != "site":
        return
    d = doc(st)
    if d is None:
        now = time.time()
        if now - _WARNED.get(st.dir, 0) >= LEGACY_EVERY_S:
            _WARNED[st.dir] = now
            log(T("join.trust.legacy"))
        _SAID.pop(st.dir, None)
        return
    skipped = sorted(m["name"] for m in st.anchors() if m not in effective(st))
    empty = not effective(st)
    said = (skipped, empty)
    if _SAID.get(st.dir) == said:
        return
    _SAID[st.dir] = said
    if skipped:
        log(T("join.trust.skipped", names=", ".join(skipped)))
    if empty:
        log(T("join.trust.none_left"))


# ------------------------------------------------------------------------------------- changes (an anchor with the key)
def _writer_checks(st):
    if st.role != "anchor":
        raise aj.JoinError("not_anchor", 403, name=st.name)
    if st.cluster.get("removed"):
        raise aj.JoinError("self_removed", 403)
    if not aj.has_key(st):
        raise aj.JoinError("no_cluster_key", 403)
    rk.check_fresh(st)   # a newer cluster key is known and not here yet: no document under the old one


def approve(st, name, now=None, log=print):
    """`anchormesh anchor-set approve NAME`: pin an anchor of the member list in the document (a new version). A
    re-approval refreshes the pin (address, endpoint, the key after its rotation)."""
    now = int(time.time() if now is None else now)
    with st.locked():
        st.load()
        _writer_checks(st)
        m = next((x for x in st.members if x["name"] == name), None)
        if m is None or m["role"] != "anchor":
            raise aj.JoinError("trust_not_anchor", 400, name=name)
        d = doc(st)
        anchors = [e for e in (d or {}).get("anchors", []) if isinstance(e, dict) and e.get("name") != name]
        anchors.append(entry(m))
        anchors.sort(key=lambda e: e["name"])
        if len(anchors) > MAX_ANCHORS:
            raise aj.JoinError("trust_many", 400, n=MAX_ANCHORS)
        new = _signed(st, anchors, (floor(st) or (0, 0, ""))[0] + 1, now)
        st.cluster["anchorset"] = new
        st.save()
    log(T("join.trust.approved", name=name, rev=new["rev"], n=len(anchors)))
    return new


def revoke(st, name, now=None, log=print):
    """`anchormesh anchor-set revoke NAME`: take an anchor out of the document (a new version). The last entry is
    refused — an empty set is never a document; removing the document itself is `anchor-set drop`."""
    now = int(time.time() if now is None else now)
    with st.locked():
        st.load()
        _writer_checks(st)
        d = doc(st)
        if d is None:
            raise aj.JoinError("trust_no_doc", 400)
        anchors = [e for e in d["anchors"] if e["name"] != name]
        if len(anchors) == len(d["anchors"]):
            return None
        if not anchors:
            raise aj.JoinError("trust_last", 400)
        new = _signed(st, anchors, int(d.get("rev", 0) or 0) + 1, now)
        st.cluster["anchorset"] = new
        st.save()
    log(T("join.trust.revoked", name=name, rev=new["rev"], n=len(anchors)))
    return new


def drop(st, now=None, log=print):
    """`anchormesh anchor-set drop --yes`: remove the document — trust is the member list again (legacy). The
    removal is a signed notice with the next version: it travels by sync like the document, and no version of the
    document it supersedes comes back."""
    now = int(time.time() if now is None else now)
    with st.locked():
        st.load()
        _writer_checks(st)
        d = doc(st)
        if d is None:
            raise aj.JoinError("trust_no_doc", 400)
        st.cluster.pop("anchorset", None)
        st.cluster[NOTICE] = _signed_notice(st, int(d.get("rev", 0) or 0) + 1, now)
        st.save()
    log(T("join.trust.dropped"))


# ------------------------------------------------------------------------------------------------ view
def entry_status(st, e):
    """An entry against the member list: live (a member with this name and key), stale (the member's key differs —
    a rotation after the approval), absent (no such member — removed, its tombstone keeps it out)."""
    m = next((x for x in st.members if x["name"] == e.get("name")), None)
    if m is None or m["role"] != "anchor":
        return "absent"
    return "live" if key_fp(m["public_key"]) == e.get("key") else "stale"


def show(st):
    d = doc(st)
    n = notice(st)
    out = {"document": None, "legacy": d is None,
           "effective": [m["name"] for m in effective(st)] if st.role == "site" else []}
    if n is not None:
        out["dropped"] = {"rev": n.get("rev"), "changed": n.get("changed"), "by": n.get("by")}
    if d is not None:
        sig = None
        if aj.has_key(st):
            gen = rk.meta(st)["gen"]
            sig = "old_key" if d.get("kg") != gen else ("ok" if hmac.compare_digest(d.get("sig", ""),
                                                                                  signature(st, d)) else "bad")
        out["document"] = {"rev": d.get("rev"), "changed": d.get("changed"), "by": d.get("by"), "kg": d.get("kg"),
                           "signature": sig, "anchors": [dict(e, status=entry_status(st, e))
                                                         for e in d.get("anchors", [])]}
    return out
