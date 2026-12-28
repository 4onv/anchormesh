#!/usr/bin/env python3
"""A cluster next to a core that keeps its own carrier: row field `join.carrier` (join-service plugin).

An anchor host already runs the core bundle with its own carrier (rendered by provision-anchor from the host's row);
the cluster comes next to it on its own interface (`am0`), address range, WireGuard port and Babel port. The row then
carries `join.carrier {wg_if, address, listen_port}`: the join-service rules (member listener, link ports, Babel of the
links, transit between links) name the cluster carrier, and the cluster WireGuard port is opened; everything the core
rendered before stays, line for line.

Offline only: the example row with and without `join` (+ `join.carrier`) rendered by provision-anchor — every file of
the plain render is in the join render, the filter and the door only gain lines (no line lost or changed, order kept),
the added rules name am0 and the cluster address, none names the core carrier; the validator refuses a join.carrier
that reuses the core interface/link, overlaps the core range, takes the core port, has foreign/missing keys, or whose
site_links.prefix is not of the cluster interface; a row without join.carrier renders as before (`up` row).

Run: python3 tests/join-carrier-test.py   (exit 0 — all PASS)
"""
import copy
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(ROOT, "plugins", "join-service")]
fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)


JOIN = {"user": "anchormesh", "state": "/etc/anchormesh", "exec": "/opt/anchormesh/bin/anchormesh",
        "carrier": {"wg_if": "am0", "address": "10.100.110.2/26", "listen_port": 52000},
        "site_links": {"prefix": "am0l", "ports": [52001, 52063], "babel_port": 6697}}


import anchor_core as ac  # noqa: E402


def render(row, td, tag):
    sdir = os.path.join(td, "secrets")
    if not os.path.isdir(sdir):
        os.makedirs(sdir)
        for f, v in {"carrier-wss-path": "p" * 24, "wg0.key": "a" * 43 + "=", "probe.key": "b" * 43 + "=",
                     "revtun-probe": "k", "board-writer.token": "w", "board-read.token": "r",
                     "gatus-push.token": "g"}.items():
            with open(os.path.join(sdir, f), "w") as fh:
                fh.write(v + "\n")
            os.chmod(os.path.join(sdir, f), 0o600)
        with open(os.path.join(td, "dummy"), "w") as fh:
            fh.write("#!/bin/sh\n")
        ac.artifact = lambda name, adir: os.path.join(td, "dummy")
    out = os.path.join(td, tag)
    try:
        plugins = ac.resolve_plugins(row, (), {})
        ac.setup_locale({}, plugins)
        ac.render(row, sdir, td, plugins, out, os.path.join(td, "dummy"), [])
        return _R(0, ""), out
    except Exception as e:  # noqa: BLE001
        return _R(1, repr(e)), out


class _R:
    def __init__(self, rc, err):
        self.returncode, self.stderr, self.stdout = rc, err, ""


def manifest(out):
    rows = {}
    for ln in open(os.path.join(out, "manifest.tsv"), encoding="utf-8"):
        if not ln.startswith("#"):
            plane, src, dest, mode = ln.rstrip("\n").split("\t")
            rows[dest] = open(os.path.join(out, src), encoding="utf-8").read()
    return rows


def subseq(a, b):
    """Every line of a is in b in the same order (b only gains lines)."""
    it = iter(b)
    return all(any(x == y for y in it) for x in a)


def main():
    base = json.load(open(os.path.join(ROOT, "examples", "node.example.json"), encoding="utf-8"))
    core_if = base["carrier"]["wg_if"]
    with tempfile.TemporaryDirectory(prefix="join-carrier-") as td:
        r0, o0 = render(base, td, "plain")
        check("plain core row renders", r0.returncode == 0, (r0.stderr or r0.stdout)[-300:])
        row = copy.deepcopy(base)
        row["plugins"] = list(row.get("plugins", [])) + ["join-service"]
        row["join"] = copy.deepcopy(JOIN)
        r1, o1 = render(row, td, "join")
        check("core row + join.carrier renders", r1.returncode == 0, (r1.stderr or r1.stdout)[-300:])
        if r0.returncode or r1.returncode:
            return
        m0, m1 = manifest(o0), manifest(o1)
        check("every file of the plain render is in the join render", set(m0) <= set(m1), sorted(set(m0) - set(m1)))
        changed = sorted(d for d in m0 if m0[d] != m1.get(d))
        allowed = {"/etc/anchor-core/nft/anchor-core.nft", "/etc/nginx/sites-available/anchor-core.conf",
                   "/etc/anchor-core/env.sh", "/etc/anchor-core/eye.json", "/etc/anchor-core/gatus/gatus.yaml",
                   "/usr/local/lib/anchor-core/messages.json", "/usr/local/lib/anchor-core/messages.sh"}
        check("only the filter, door, env, eye, board and messages change", set(changed) <= allowed,
              sorted(set(changed) - allowed))
        for d in sorted(set(changed) - {"/etc/anchor-core/eye.json", "/usr/local/lib/anchor-core/messages.json"}):
            check(f"{d}: lines only added (none lost or changed, order kept)",
                  subseq(m0[d].splitlines(), m1[d].splitlines()))
        eye0 = json.loads(m0["/etc/anchor-core/eye.json"])
        eye1 = json.loads(m1["/etc/anchor-core/eye.json"])
        c0 = eye0.get("checks", eye0) if isinstance(eye0, dict) else eye0
        c1 = eye1.get("checks", eye1) if isinstance(eye1, dict) else eye1
        check("eye: the core checks stay, join checks added", isinstance(c0, list) and subseq(
            [json.dumps(x, sort_keys=True) for x in c0], [json.dumps(x, sort_keys=True) for x in c1]))
        nft0 = m0["/etc/anchor-core/nft/anchor-core.nft"].splitlines()
        nft1 = m1["/etc/anchor-core/nft/anchor-core.nft"].splitlines()
        added = [x for x in nft1 if x not in nft0]
        txt = "\n".join(added)
        for want in ('iifname "am0" ip daddr 10.100.110.2 tcp dport 7946 accept', "udp dport 52000 accept",
                     "udp dport 52001-52063 accept", 'iifname "am0l*" udp dport 6697 accept',
                     'iifname "am0l*" ip daddr 10.100.110.2 tcp dport 7946 accept',
                     'iifname "am0l*" oifname "am0l*" accept'):
            check(f"filter gains: {want}", want in txt, txt)
        check("added rules never name the core carrier", f'"{core_if}"' not in txt
              and base["carrier"]["address"].split("/")[0] not in txt, txt)
        env = m1["/etc/anchor-core/env.sh"]
        check("env: member listener on the cluster address", 'JOIN_MEMBER="10.100.110.2:7946"' in env, env[-300:])
        unit = m1.get("/etc/systemd/system/anchormesh-serve.service", "")
        check("unit anchormesh-serve rendered (unprivileged)", "User=anchormesh" in unit and "--member-port 7946" in unit)

    import render as js
    good = copy.deepcopy(row)
    check("validator: good join.carrier", js.validate(good, _Ctx()) == [], js.validate(good, _Ctx()))

    def bad(desc, f):
        n = copy.deepcopy(row)
        f(n)
        check(f"validator refuses: {desc}", js.validate(n, _Ctx()) != [])
    bad("the core interface", lambda n: n["join"]["carrier"].update(wg_if=core_if))
    bad("a range overlapping the core carrier", lambda n: n["join"]["carrier"].update(
        address=base["carrier"]["address"].split("/")[0] + "/24"))
    bad("the core WireGuard port", lambda n: n["join"]["carrier"].update(listen_port=base["carrier"]["listen_port"]))
    bad("a foreign key", lambda n: n["join"]["carrier"].update(extra=1))
    bad("a missing key", lambda n: n["join"]["carrier"].pop("listen_port"))
    bad("a bad interface name", lambda n: n["join"]["carrier"].update(wg_if="Am 0"))
    bad("site_links.prefix of another interface", lambda n: n["join"]["site_links"].update(prefix="wgxl"))
    bad("a port below 1024", lambda n: n["join"]["carrier"].update(listen_port=80))
    up_row = copy.deepcopy(row)
    del up_row["join"]["carrier"]
    up_row["carrier"] = dict(up_row["carrier"], wg_if="am0")
    r = js.nft(up_row)
    check("row of `up` (no join.carrier): rules on the row carrier as before, no extra port",
          not any("WireGuard" in x and "52000 accept" in x for x in r["input"])
          and r["input"][0].startswith('\t\tiifname "am0" ip daddr'), r["input"][:2])
    print(f"RESULT: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
    return 1 if fails else 0


class _Ctx:
    def take(self, *a, **k):
        pass


if __name__ == "__main__":
    sys.exit(main() or 0)
