"""Policy between sites (CONTRACT §7.2, "Policy by tags"): closed by default — sites do not see each other; a rule
opens a path between the sites it names.

The policy is a cluster document kept by the anchors (`cluster.json` → `policy`), changed on any anchor with
`anchormesh policy allow|remove FROM TO` and carried between anchors by the member sync (a newer version wins by
(rev, changed, by), like a member record):

    {"rules": [{"from": "tag:office", "to": "tag:nas"}, ...], "rev": 3, "changed": <ts>, "by": "<anchor>"}

Selectors: `*` (every site), `tag:<tag>` (sites carrying the tag — `anchormesh member NAME --tag T`), `site:<name>`.
A rule FROM → TO lets a site matching FROM open connections to a site matching TO (its carrier address and LAN
prefixes); answers flow back. The one thing always open between sites is ping between their carrier /32s (not
their LANs): it is the end-to-end probe of the safeguard against a silent anchor (anchor_routing.Fence), which
tests the transit of each anchor; the sites learn those /32s from Babel anyway. Two layers enforce the rest:

  * every anchor forwards site <-> site traffic only between the pairs of a rule — own nft table
    `inet anchormesh_policy` (hook forward, priority -9, after the member endpoint guard at -10;
    a drop there is final, so the core filter and the host
    filter cannot open more). The anchor filter is stateless and lets both directions of a pair through: a flow keeps
    working when Babel or the via choice moves it to another anchor, which has no conntrack entry for it;
  * the receiving site's own filter (agent v2, policy `closed`) lets in, besides its own `allow`, exactly the sources
    the rules allow towards it (`policy` in the anchor's answer: prefixes only — a site never learns tags, rules or
    other sites' records); this layer is stateful and keeps the direction.

Without nft on an anchor the anchor layer is missing (logged once); the site layer still keeps the site closed.
"""
import hashlib
import ipaddress
import json
import re
import shutil
import time

import anchor_join as aj
import anchor_routing as ar
from anchor_i18n import T

TABLE = "anchormesh_policy"
# Keep the member endpoint guard ahead of policy even when an ACL update recreates this table.
PRIORITY = -9
TAG_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,31}\Z")
MAX_TAGS = 16
MAX_RULES = 256
_LAST = {}      # state dir -> nft text applied by this process
_TOLD = {}      # state dir -> a message already logged once (no nft)


# ------------------------------------------------------------------------------------------------ tags and selectors
def check_tags(tags):
    """Tags of a site: lowercase words, at most MAX_TAGS; returns the sorted unique list."""
    if not isinstance(tags, list):
        raise aj.JoinError("tag_bad", 400, v=tags)
    out = set()
    for t in tags:
        if not isinstance(t, str) or not TAG_RE.match(t):
            raise aj.JoinError("tag_bad", 400, v=t)
        out.add(t)
    if len(out) > MAX_TAGS:
        raise aj.JoinError("tag_many", 400, n=MAX_TAGS)
    return sorted(out)


def check_selector(s):
    """`*`, `tag:<tag>`, `site:<name>` (a bare name means a site). Returns the normalized form."""
    if not isinstance(s, str):
        raise aj.JoinError("policy_selector", 400, v=s)
    if s == "*":
        return s
    kind, _, val = s.partition(":") if ":" in s else ("site", "", s)
    if kind == "tag" and TAG_RE.match(val):
        return f"tag:{val}"
    if kind == "site" and aj.NAME_RE.match(val):
        return f"site:{val}"
    raise aj.JoinError("policy_selector", 400, v=s)


def matches(sel, m):
    if m.get("role") != "site":
        return False
    if sel == "*":
        return True
    kind, val = sel.split(":", 1)
    return val in (m.get("tags") or []) if kind == "tag" else m["name"] == val


# ------------------------------------------------------------------------------------------------ the document
def empty():
    return {"rules": [], "rev": 0}


def valid(doc):
    """A policy document from another anchor: the same shape as a local one, or False."""
    try:
        if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list) or len(doc["rules"]) > MAX_RULES:
            return False
        for k in ("rev", "changed"):
            if k in doc and (not isinstance(doc[k], int) or isinstance(doc[k], bool) or doc[k] < 0):
                return False
        if "by" in doc and not (isinstance(doc["by"], str) and aj.NAME_RE.match(doc["by"])):
            return False
        seen = set()
        for r in doc["rules"]:
            if not isinstance(r, dict) or set(r) != {"from", "to"}:
                return False
            k = (check_selector(r["from"]), check_selector(r["to"]))
            if k != (r["from"], r["to"]) or k in seen:
                return False
            seen.add(k)
        return True
    except aj.JoinError:
        return False


def doc(st):
    d = st.cluster.get("policy")
    return d if isinstance(d, dict) else empty()


def named_sites(st):
    """Site names the rules name (`site:NAME`): such a name is taken only by a token bound to it, so a new site never
    inherits the access of a removed one (or of one planned under that name)."""
    return {sel[5:] for r in doc(st).get("rules", []) if isinstance(r, dict)
            for sel in (r.get("from"), r.get("to")) if isinstance(sel, str) and sel.startswith("site:")}


def version(d):
    return [int(d.get("rev", 0) or 0), int(d.get("changed", 0) or 0), str(d.get("by", ""))]


def pairs(st):
    """Directed pairs (from, to) of site names a rule opens (a site to itself is not a pair)."""
    sites = [m for m in st.members if m["role"] == "site"]
    out = set()
    for r in doc(st)["rules"]:
        for a in sites:
            if matches(r["from"], a):
                for b in sites:
                    if b["name"] != a["name"] and matches(r["to"], b):
                        out.add((a["name"], b["name"]))
    return out


def nets(st, m):
    """What stands for a site in the policy: its carrier /32 (and the former one during an address move) and its LAN
    prefixes."""
    out = [f"{st.carrier_ip(m)}/32"]
    pv = ar.prev_address(m)
    if pv and pv != m["address"]:
        out.append(str(ipaddress.IPv4Interface(pv).network))
    return out + list(m.get("prefixes", []))


def _sorted(xs):
    return sorted(set(xs), key=lambda x: ipaddress.IPv4Network(x))


def allow_in(st, name):
    """The sources a site lets in by the policy (its anchor answer `policy.allow`)."""
    by = {m["name"]: m for m in st.members}
    return _sorted(x for a, b in pairs(st) if b == name and a in by for x in nets(st, by[a]))


def site_answer(st, name):
    return {"rev": version(doc(st)), "allow": allow_in(st, name)}


# ------------------------------------------------------------------------------------------------ anchor filter
def nft_text(st):
    """The policy table of an anchor: site <-> site forwarding only between the pairs of a rule (both directions)."""
    sites = {m["name"]: m for m in st.members if m["role"] == "site"}
    every = _sorted(x for m in sites.values() for x in nets(st, m))
    cidr = ipaddress.IPv4Network(st.cluster["cidr"])
    carriers = [x for x in every if ipaddress.IPv4Network(x).subnet_of(cidr)]
    lines = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
    for name, els in (("sites", every), ("carriers", carriers)):
        lines += [f"\tset {name} {{", "\t\ttype ipv4_addr", "\t\tflags interval", "\t\tauto-merge"]
        if els:
            lines.append("\t\telements = { " + ", ".join(els) + " }")
        lines.append("\t}")
    lines += ["\tchain forward {", f"\t\ttype filter hook forward priority {PRIORITY}; policy accept;"]
    # the policy is of the cluster: it judges only what the cluster carries (in or out of its interfaces). Transit
    # between the same sites over another layer of the host (a former mesh, the core carrier) is not the cluster's
    wg_if, lp = st.cluster["wg_if"], ar.link_prefix(st)
    lines.append(f'\t\tiifname != "{wg_if}" iifname != "{lp}*" oifname != "{wg_if}" oifname != "{lp}*" accept '
                 'comment "anchormesh: not the cluster\'s traffic"')
    done = set()
    for a, b in sorted(pairs(st)):
        key = tuple(sorted((a, b)))
        if key in done:
            continue
        done.add(key)
        na, nb = (", ".join(_sorted(nets(st, sites[x]))) for x in key)
        lines += [f'\t\tip saddr {{ {na} }} ip daddr {{ {nb} }} accept comment "{key[0]} - {key[1]}"',
                  f'\t\tip saddr {{ {nb} }} ip daddr {{ {na} }} accept comment "{key[1]} - {key[0]}"']
    # the end-to-end probe of the safeguard against a silent anchor (anchor_routing.Fence): ping between the carrier
    # /32s of sites tests the transit of this anchor; LANs and every other protocol stay closed
    lines += ['\t\tip saddr @carriers ip daddr @carriers icmp type { echo-request, echo-reply } accept '
              'comment "anchormesh: carrier ping between sites (probe of the transit)"',
              '\t\tip saddr @sites ip daddr @sites counter drop comment "anchormesh: closed between sites"',
              "\t}", "}"]
    return "\n".join(lines) + "\n"


def apply_anchor(st, log=print, force=False):
    """Keep the policy table of an anchor (idempotent: re-applied when the text changes or the table is gone)."""
    if st.role != "anchor":
        return False
    if shutil.which("nft") is None:
        if not _TOLD.get(st.dir):
            log(T("join.policy.no_nft"))
            _TOLD[st.dir] = True
        return False
    text = nft_text(st)
    if not force and _LAST.get(st.dir) == text \
            and aj.run("nft", "list", "table", "inet", TABLE, check=False).returncode == 0:
        return True
    p = aj.run("nft", "-f", "-", inp=text, check=False)
    if p.returncode != 0:
        log(T("join.policy.apply_failed", err=(p.stderr or "").strip()[-300:]))
        return False
    _LAST[st.dir] = text
    return True


def remove_anchor():
    if shutil.which("nft"):
        aj.run("nft", "delete", "table", "inet", TABLE, check=False)


# ------------------------------------------------------------------------------------------------ changes and sync
def change(st, op, frm, to, now=None, log=print):
    """`anchormesh policy allow|remove FROM TO` on an anchor: a new version of the document (rev+1). Returns it, or None
    when nothing changed."""
    rule = {"from": check_selector(frm), "to": check_selector(to)}
    now = int(time.time() if now is None else now)
    with st.locked():
        st.load()
        if st.role != "anchor":
            raise aj.JoinError("not_anchor", 403, name=st.name)
        d = doc(st)
        rules = [r for r in d["rules"] if r != rule]
        if op == "allow":
            if len(rules) != len(d["rules"]):
                return None
            if len(rules) >= MAX_RULES:
                raise aj.JoinError("policy_many", 400, n=MAX_RULES)
            rules.append(rule)
        elif len(rules) == len(d["rules"]):
            return None
        new = {"rules": rules, "rev": int(d.get("rev", 0) or 0) + 1, "changed": now, "by": st.name}
        st.cluster["policy"] = new
        st.save()
        apply_anchor(st, log)
    log(T("join.policy.changed", rev=new["rev"], n=len(rules)))
    return new


def merge(st, incoming, source, log=print):
    """A policy document from another anchor: taken when newer. The caller holds the lock; returns True on a change."""
    if incoming is None:
        return False
    if not valid(incoming):
        log(T("join.policy.invalid", source=source))
        return False
    if version(incoming) <= version(doc(st)):
        return False
    st.cluster["policy"] = {k: incoming[k] for k in ("rules", "rev", "changed", "by") if k in incoming}
    log(T("join.policy.synced", rev=incoming.get("rev", 0), n=len(incoming["rules"]), source=source))
    return True


def valid_answer(ans, cidr):
    """`policy` of an anchor's answer to a site: {rev: [n, ts, by], allow: [private or carrier CIDRs]}."""
    try:
        rv = ans["rev"]
        if not (isinstance(rv, list) and len(rv) == 3 and all(isinstance(x, int) and not isinstance(x, bool)
                                                              for x in rv[:2]) and isinstance(rv[2], str)):
            return None
        c = ipaddress.IPv4Network(cidr)
        allow = []
        for s in ans["allow"]:
            n = ipaddress.IPv4Network(s, strict=True)
            if not (n.subnet_of(c) or any(n.subnet_of(r) for r in aj.RFC1918)):
                return None
            allow.append(str(n))
        return {"rev": rv, "allow": _sorted(allow)}
    except (KeyError, TypeError, ValueError):
        return None


def site_allow(st):
    """The sources this site lets in by the cluster policy (kept by the agent from the newest anchor answer)."""
    p = st.cluster.get("policy_in")
    return list(p.get("allow", [])) if isinstance(p, dict) else []


def site_fp(st):
    return hashlib.sha256(json.dumps(site_allow(st)).encode()).hexdigest()[:16]


# ------------------------------------------------------------------------------------------------ view
def show(st):
    d = doc(st)
    return {"rules": d["rules"], "rev": d.get("rev", 0), "changed": d.get("changed"), "by": d.get("by"),
            "default": "closed",
            "tags": {m["name"]: m.get("tags", []) for m in st.members if m["role"] == "site"},
            "pairs": [f"{a} -> {b}" for a, b in sorted(pairs(st))]}
