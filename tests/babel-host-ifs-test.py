#!/usr/bin/env python3
"""Babel on host interfaces — carrier.babel.host_ifs (README "Babel"). Synthetic row examples/node.example.json, fake
secrets — no real hosts.

The anchor's Babel may also speak on interfaces the host already owns (an existing WireGuard pair per site, managed by
the host's own installer): the core does not create them, but lists them in babeld.conf, opens udp 6696 on them, and
in standby lets standby.accept name them like carrier links (installs, in/out filters, transit between sites).

1. Without the field the render is unchanged (babeld.conf and nft are the same as before the field existed).
2. host_ifs in babeld.conf as "interface X type tunnel unicast true" after the carrier interfaces.
3. nft input: udp 6696 accepted on the carrier and the host interfaces; the board port stays carrier-only.
4. standby with accept on host interfaces: in/out/install lines per interface, transit between them in the forward
   chain (only site prefixes, both directions); no WireGuard config is rendered for host interfaces.
5. Validation: an interface of the core / the uplink / lo / a duplicate / a bad name / an empty list — errors;
   standby.accept on an interface that is neither a carrier nor a host_ifs interface — error.
Run: python3 tests/babel-host-ifs-test.py   (exit 0 — all PASS)."""
import copy
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402

ROW = json.load(open(os.path.join(ROOT, "examples", "node.example.json"), encoding="utf-8"))
fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)


TMP = tempfile.mkdtemp(prefix="host-ifs-test-")
SDIR = os.path.join(TMP, "secrets")
os.makedirs(SDIR)
for f, v in {"carrier-wss-path": "p" * 24, "wg0.key": "a" * 43 + "=", "probe.key": "b" * 43 + "=",
             "revtun-probe": "k", "board-writer.token": "w", "board-read.token": "r", "gatus-push.token": "g"}.items():
    p = os.path.join(SDIR, f)
    open(p, "w").write(v + "\n")
    os.chmod(p, 0o600)
DUMMY = os.path.join(TMP, "dummy-bin")
open(DUMMY, "w").write("#!/bin/sh\n")
ac.artifact = lambda name, adir: DUMMY


def render(row):
    plugins = ac.resolve_plugins(row, (), {})
    ac.setup_locale({}, plugins)
    out = tempfile.mkdtemp(prefix="b-", dir=TMP)
    shutil.rmtree(out)
    ac.render(row, SDIR, TMP, plugins, out, DUMMY, [])
    return out


def read(out, dest):
    rows = [ln.rstrip("\n").split("\t") for ln in open(os.path.join(out, "manifest.tsv")) if not ln.startswith("#")]
    src = next(r[1] for r in rows if r[2] == dest)
    return open(os.path.join(out, src), encoding="utf-8").read()


def dests(out):
    return [ln.rstrip("\n").split("\t")[2] for ln in open(os.path.join(out, "manifest.tsv")) if not ln.startswith("#")]


def errors(row):
    plugins = ac.resolve_plugins(row, (), {})
    ac.setup_locale({}, plugins)
    return ac.validate(row, plugins=plugins, registry_fields=[])


BABEL = "/etc/anchor-core/babeld.conf"
NFT = "/etc/anchor-core/nft/anchor-core.nft"
SA, SB = ["10.100.0.4/32", "192.168.101.0/24"], ["10.100.0.5/32", "192.168.102.0/24"]
DENY = ["0.0.0.0/0", "::/0", "10.100.0.1/32"]

# 1. without the field — unchanged
base = render(ROW)
r1 = copy.deepcopy(ROW)
check("without host_ifs: no errors", not errors(r1), str(errors(r1)))
b0, n0 = read(base, BABEL), read(base, NFT)
check("without host_ifs: one babeld interface (the carrier)", [ln for ln in b0.splitlines() if ln.startswith("interface ")]
      == ["interface wg0 type tunnel unicast true"], b0)
check("without host_ifs: Babel input on the carrier only", 'iifname { "wg0" } udp dport 6696 accept' in n0)

# 2–3. observe with host_ifs
r2 = copy.deepcopy(ROW)
r2["carrier"]["babel"]["host_ifs"] = ["wg_sa", "wg_sb"]
check("observe + host_ifs: no errors", not errors(r2), str(errors(r2)))
o2 = render(r2)
b2, n2 = read(o2, BABEL), read(o2, NFT)
check("babeld.conf: host interfaces after the carrier",
      [ln for ln in b2.splitlines() if ln.startswith("interface ")]
      == ["interface wg0 type tunnel unicast true", "interface wg_sa type tunnel unicast true",
          "interface wg_sb type tunnel unicast true"], b2)
check("babeld.conf observe: install deny stays", b2.rstrip().endswith("install deny"))
check("nft: udp 6696 on carrier and host interfaces", 'iifname { "wg0", "wg_sa", "wg_sb" } udp dport 6696 accept' in n2, n2)
check("nft: the board on the mesh stays carrier-only", 'iifname { "wg0" } tcp dport' in n2 and '"wg_sa" } tcp dport' not in n2)
check("bundle: no WireGuard config for host interfaces", not any("wg_sa" in d or "wg_sb" in d for d in dests(o2)), str(dests(o2)))
check("render: only babeld.conf and nft differ from the base",
      sorted(d for d in dests(o2) if read(o2, d) != read(base, d)) == sorted([BABEL, NFT]),
      str([d for d in dests(o2) if read(o2, d) != read(base, d)]))

# 4. standby with accept on host interfaces
r3 = copy.deepcopy(r2)
r3["carrier"]["babel"]["mode"] = "standby"
r3["carrier"]["babel"]["standby"] = {"kernel_priority": 512, "accept": {"wg_sa": SA, "wg_sb": SB}, "deny": DENY}
check("standby + accept on host interfaces: no errors", not errors(r3), str(errors(r3)))
o3 = render(r3)
b3, n3 = read(o3, BABEL), read(o3, NFT)
check("standby: in per host interface", "in if wg_sa ip 192.168.101.0/24 eq 24 allow" in b3 and "in if wg_sb ip 10.100.0.5/32 eq 32 allow" in b3, b3)
check("standby: out to a site — prefixes of the other site", "out if wg_sa ip 192.168.102.0/24 eq 24 allow" in b3
      and "out if wg_sb ip 192.168.101.0/24 eq 24 allow" in b3 and "out if wg_sa ip 192.168.101.0/24" not in b3, b3)
check("standby: install with kernel-priority and pref-src", "kernel-priority 512" in b3
      and "install ip 192.168.102.0/24 eq 24 allow pref-src 10.100.0.1" in b3, b3)
check("standby: deny lines before allows", b3.index("in ip 0.0.0.0/0 eq 0 deny") < b3.index("in if wg_sa"))
check("nft: transit host interface → host interface, site prefixes only",
      'iifname "wg_sa" oifname "wg_sb" ip saddr { 10.100.0.4/32, 192.168.101.0/24 } ip daddr { 10.100.0.5/32, 192.168.102.0/24 } accept' in n3
      and 'iifname "wg_sb" oifname "wg_sa" ip saddr { 10.100.0.5/32, 192.168.102.0/24 } ip daddr { 10.100.0.4/32, 192.168.101.0/24 } accept' in n3, n3)
check("standby: carrier wg0 AllowedIPs unchanged (accept is on host interfaces)",
      read(o3, "/etc/wireguard/wg0.conf") == read(base, "/etc/wireguard/wg0.conf"))
eye = json.loads(read(o3, "/etc/anchor-core/eye/checks.json")) if "/etc/anchor-core/eye/checks.json" in dests(o3) else None
if eye is not None:
    sbc = [c for c in (eye.get("checks", eye) if isinstance(eye, dict) else eye) if c.get("name") == "babel-standby"]
    check("eye: babel-standby check lists the site prefixes", bool(sbc) and "192.168.102.0/24" in " ".join(sbc[0]["argv"]), str(sbc))

# 5. validation
for name, val, want in [("empty list", [], "host_ifs"), ("not a list", "wg_sa", "host_ifs"),
                        ("carrier interface", ["wg0"], "wg0"), ("uplink", [ROW["uplink"]], ROW["uplink"]),
                        ("lo", ["lo"], "lo"), ("duplicate", ["wg_sa", "wg_sa"], "wg_sa"), ("bad name", ["Wg SA"], "Wg SA")]:
    r = copy.deepcopy(ROW)
    r["carrier"]["babel"]["host_ifs"] = val
    e = errors(r)
    check(f"validation: {name} — error", any("host_ifs" in x and want in x for x in e), str(e))
r6 = copy.deepcopy(r3)
r6["carrier"]["babel"]["standby"]["accept"]["wg_other"] = ["10.100.0.6/32"]
check("validation: accept on an interface outside carrier and host_ifs — error",
      any("accept" in x and "wg_sa" in x for x in errors(r6)), str(errors(r6)))
r7 = copy.deepcopy(r3)
del r7["carrier"]["babel"]["host_ifs"]
check("validation: accept on host interfaces without host_ifs — error", any("accept" in x for x in errors(r7)), str(errors(r7)))

shutil.rmtree(TMP, ignore_errors=True)
print(f"ИТОГ: {'PASS' if not fails else 'FAIL'} (failures {len(fails)})")
sys.exit(1 if fails else 0)
