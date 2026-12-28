#!/usr/bin/env python3
"""Plugins and message catalogs of the core (CONTRACT §8, README "Plugins"). Synthetic row examples/node.example.json,
fake secrets and artifacts — no real hosts, no deployment data.

1. Without site settings the language is English: no Cyrillic in the rendered bundle.
2. Plugins shipped with the core (sni-split, host-roles) via the row field `plugins`: stream file first in the door
   plane, the door vhost on 127.0.0.1 with PROXY protocol, env DOOR_SPLIT, packages.list, eye checks after door-404,
   host role rules at the end of input/forward; sni-split (node hooks) goes into the bundle, host-roles (render only)
   does not.
3. Without the field the namespaces are not read (no stream file, no role rules); an unknown plugin name is an error.
4. Validators share the core port tables: a host role on a core port, an SNI backend on the wstunnel port — errors.
5. Site settings: locale ru (Russian comments), a site override of one key wins, registry_fields, a site plugin
   from <site>/plugins with every render hook (files into an existing plane go first in it, in order; a new plane goes
   to the end; transform; env; nft; eye_checks).
6. Catalogs: every T()/M key used in lib/, bin/, node/ and plugins/ exists in an `en` catalog; `ru` keys are a subset
   of `en` keys with the same placeholders.
Run: python3 tests/plugins-test.py   (exit 0 — all PASS)."""
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import anchor_core as ac  # noqa: E402
import anchor_i18n as i18n  # noqa: E402

ROW = json.load(open(os.path.join(ROOT, "examples", "node.example.json"), encoding="utf-8"))
CYR = re.compile("[Ѐ-ӿ]")
fails = []


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {msg}" if msg and not ok else ""), flush=True)
    if not ok:
        fails.append(name)


TMP = tempfile.mkdtemp(prefix="plugins-test-")
SDIR = os.path.join(TMP, "secrets")
os.makedirs(SDIR)
for f, v in {"carrier-wss-path": "p" * 24, "wg0.key": "a" * 43 + "=", "probe.key": "b" * 43 + "=",
             "revtun-probe": "k", "board-writer.token": "w", "board-read.token": "r", "gatus-push.token": "g"}.items():
    p = os.path.join(SDIR, f)
    open(p, "w").write(v + "\n")
    os.chmod(p, 0o600)
DUMMY = os.path.join(TMP, "dummy-bin")
open(DUMMY, "w").write("#!/bin/sh\n")
ac.artifact = lambda name, adir: DUMMY   # artifacts are binaries of the release; not needed for the render test


def render(row, site=None, explicit=()):
    site = site or {}
    plugins = ac.resolve_plugins(row, explicit, site)
    ac.setup_locale(site, plugins)
    out = tempfile.mkdtemp(prefix="b-", dir=TMP)
    shutil.rmtree(out)
    ac.render(row, SDIR, TMP, plugins, out, DUMMY, site.get("registry_fields", []))
    return out


def manifest(out):
    return [ln.rstrip("\n").split("\t") for ln in open(os.path.join(out, "manifest.tsv")) if not ln.startswith("#")]


def read(out, dest):
    src = next(r[1] for r in manifest(out) if r[2] == dest)
    return open(os.path.join(out, src), encoding="utf-8").read()


def errors(row, site=None):
    site = site or {}
    plugins = ac.resolve_plugins(row, (), site)
    ac.setup_locale(site, plugins)
    return ac.validate(row, plugins=plugins, registry_fields=site.get("registry_fields", []))


# 1-2. English, core plugins ------------------------------------------------------------------------------------
b = render(ROW)
cyr = []
for d, _, fs in os.walk(b):
    if "/locale/" in d + "/":   # catalogs of shipped plugins are data, not rendered text
        continue
    for f in fs:
        p = os.path.join(d, f)
        try:
            if CYR.search(open(p, encoding="utf-8").read()):
                cyr.append(os.path.relpath(p, b))
        except UnicodeDecodeError:
            pass
check("en: no Cyrillic in the bundle without site settings", not cyr, ", ".join(cyr[:8]))
rows = manifest(b)
door = [r[2] for r in rows if r[0] == "door"]
check("sni-split: stream file first in the door plane",
      door[:2] == ["/etc/nginx/modules-enabled/99-anchor-core-stream.conf", "/etc/nginx/sites-available/anchor-core.conf"],
      str(door))
st = read(b, "/etc/nginx/modules-enabled/99-anchor-core-stream.conf")
check("sni-split: map routes door names and empty SNI to the door, default to the backend unix hop",
      '"anchor-a.example.net" 127.0.0.1:8445;' in st.replace("  ", " ") or "anchor-a.example.net" in st
      and "default" in st and "unix:/run/anchor-core-sni-backend.sock" in st and '""' in st)
check("sni-split: wildcard is a one-label regex key", "~*^[a-z0-9-]+[.]apps[.]example[.]net$" in st)
vh = read(b, "/etc/nginx/sites-available/anchor-core.conf")
check("sni-split: door vhost on 127.0.0.1 with PROXY protocol, no listen 443/http2",
      "listen 127.0.0.1:8445 ssl default_server proxy_protocol;" in vh and "listen 443" not in vh and "http2" not in vh)
env = open(os.path.join(b, "env.sh")).read()
check("sni-split: env DOOR_SPLIT after the core variables", env.rstrip().endswith('DOOR_SPLIT="127.0.0.1:8446"'), env)
check("sni-split: packages.list", open(os.path.join(b, "packages.list")).read() == "libnginx-mod-stream\n")
check("bundle: plugin with node hooks is shipped, render-only plugin is not",
      os.path.isdir(os.path.join(b, "plugins", "sni-split")) and not os.path.exists(os.path.join(b, "plugins", "host-roles")))
eye = json.loads(read(b, "/etc/anchor-core/eye.json"))["checks"]
names = [c["name"] for c in eye]
check("sni-split: eye checks right after door-404", names[names.index("door-404") + 1:names.index("door-404") + 3]
      == ["sni-door", "sni-backend"], str(names))
nft = read(b, "/etc/anchor-core/nft/anchor-core.nft")
inp = nft.split("chain input {")[1].split("\t}")[0].strip().splitlines()
fwd = nft.split("chain forward {")[1].split("\t}")[0].strip().splitlines()
check("host-roles: role input rules at the end of input", "udp dport 51830 accept" in inp[-2] and 'iifname "wg-vpn" accept' in inp[-1],
      "\n".join(inp[-3:]))
check("host-roles: role forward rules after the isolation rules", 'iifname "wg-vpn" oifname "eth0" accept' in fwd[-2]
      and "established,related" in fwd[-1] and fwd.index(next(x for x in fwd if 'iifname "vh-plugin" counter drop' in x)) < len(fwd) - 2)
check("en: role comment in English", 'comment "host role vpn"' in nft)
check("node catalog: messages.json and messages.sh in the core plane",
      {"/usr/local/lib/anchor-core/messages.json", "/usr/local/lib/anchor-core/messages.sh"} <= {r[2] for r in rows})

# 3. no plugins field / unknown plugin --------------------------------------------------------------------------
r2 = copy.deepcopy(ROW)
del r2["plugins"], r2["host_roles"]
b2 = render(r2)
check("without plugins: the door namespace is not read (no stream file, plain :443)",
      "/etc/nginx/modules-enabled/99-anchor-core-stream.conf" not in {r[2] for r in manifest(b2)}
      and "listen 443 ssl default_server;" in read(b2, "/etc/nginx/sites-available/anchor-core.conf"))
r3 = copy.deepcopy(ROW)
r3["plugins"].append("no-such-plugin")
check("unknown plugin in the row: error", any("no-such-plugin" in e for e in errors(r3)), str(errors(r3)))

# 4. shared port tables ----------------------------------------------------------------------------------------
r4 = copy.deepcopy(ROW)
r4["host_roles"][0]["input"].append({"proto": "tcp", "port": 443})
check("host role on a core port: error", any("443" in e for e in errors(r4)), str(errors(r4)))
r5 = copy.deepcopy(ROW)
r5["door"]["sni_split"]["backend"] = "127.0.0.1:8443"
check("SNI backend on the wstunnel port: error", any("8443" in e for e in errors(r5)), str(errors(r5)))
r6 = copy.deepcopy(ROW)
r6["host_roles"][0]["input"].append({"iif": "eth0"})
check("host role: the whole uplink input — error", any("eth0" in e for e in errors(r6)), str(errors(r6)))

# 5. site settings ----------------------------------------------------------------------------------------------
site_dir = os.path.join(TMP, "site")
os.makedirs(os.path.join(site_dir, "locale", "ru"))
os.makedirs(os.path.join(site_dir, "plugins", "demo", "locale", "en"))
json.dump({"locale": "ru", "registry_fields": ["retired"]}, open(os.path.join(site_dir, "site.json"), "w"))
json.dump({"sni_split.stream.what": "# SITE OVERRIDE"}, open(os.path.join(site_dir, "locale", "ru", "core.json"), "w"))
json.dump({"name": "demo", "namespace": "demo", "render": "render.py"},
          open(os.path.join(site_dir, "plugins", "demo", "plugin.json"), "w"))
json.dump({"demo.title": "demo {node}"}, open(os.path.join(site_dir, "plugins", "demo", "locale", "en", "core.json"), "w"))
open(os.path.join(site_dir, "plugins", "demo", "render.py"), "w").write('''
from anchor_i18n import T
def validate(node, ctx):
    ctx.take("tcp", node["demo"]["port"], "demo")
    return [] if node["demo"].get("ok", True) else ["demo: not ok"]
def env(node):
    return {"DEMO": "1"}
def files(node, ctx):
    return [("door", "/etc/demo/first", "1", "0644"), ("door", "/etc/demo/second", "2", "0644"),
            ("demo", "/etc/demo/a", T("demo.title", node=node["name"]), "0644"), ("demo", "/etc/demo/b", "b", "0600")]
def transform(dest, text, node):
    return text + "# demo\\n" if dest == "/etc/anchor-core/gatus/gatus.yaml" else text
def nft(node):
    return {"input": ["\\t\\ttcp dport 9999 accept"], "forward": []}
def eye_checks(node, checks):
    return checks + [{"group": "demo", "name": "demo", "kind": "systemd", "unit": "demo.service"}]
''')
site = ac.load_site(site_dir)
r7 = copy.deepcopy(ROW)
r7["retired"] = "registry note"
r7["plugins"].append("demo")
r7["demo"] = {"port": 9999}
b7 = render(r7, site)
check("site ru: Russian comments in the rendered files", CYR.search(read(b7, "/etc/anchor-core/nft/anchor-core.nft")) is not None)
check("site override of a key wins", "# SITE OVERRIDE" in read(b7, "/etc/nginx/modules-enabled/99-anchor-core-stream.conf"))
check("site: registry_fields skipped by the validator", not errors(r7, site), str(errors(r7, site)))
check("no site: a scalar registry field is an error", any("retired" in e for e in errors(r7, {})))
pl = [(r[0], r[2]) for r in manifest(b7)]
dp = [d for p, d in pl if p == "door"]
check("site plugin: files into an existing plane go first in it, in order",
      dp[:4] == ["/etc/demo/first", "/etc/demo/second", "/etc/nginx/modules-enabled/99-anchor-core-stream.conf",
                 "/etc/nginx/sites-available/anchor-core.conf"] or dp[:2] == ["/etc/demo/first", "/etc/demo/second"], str(dp))
check("site plugin: a new plane goes to the end of the manifest, in order",
      pl[-2:] == [("demo", "/etc/demo/a"), ("demo", "/etc/demo/b")], str(pl[-3:]))
check("site plugin: English fallback of its own catalog", read(b7, "/etc/demo/a").strip() == "demo anchor-a")
check("site plugin: transform, env, nft, eye_checks",
      read(b7, "/etc/anchor-core/gatus/gatus.yaml").endswith("# demo\n") and 'DEMO="1"' in open(os.path.join(b7, "env.sh")).read()
      and "tcp dport 9999 accept" in read(b7, "/etc/anchor-core/nft/anchor-core.nft")
      and json.loads(read(b7, "/etc/anchor-core/eye.json"))["checks"][-1]["name"] == "demo")
r8 = copy.deepcopy(r7)
r8["demo"]["port"] = 8447
check("site plugin: ctx.take reports a taken core port", any("8447" in e for e in errors(r8, site)), str(errors(r8, site)))

# 6. catalogs ---------------------------------------------------------------------------------------------------
roots = [ROOT] + [os.path.join(ROOT, "plugins", d) for d in sorted(os.listdir(os.path.join(ROOT, "plugins")))]
en, ru_bad = {}, []
for r in roots:
    for lang in ("en", "ru"):
        d = os.path.join(r, "locale", lang)
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if not f.endswith(".json"):
                continue
            kv = {k: v for k, v in json.load(open(os.path.join(d, f), encoding="utf-8")).items() if not k.startswith("_")}
            if lang == "en":
                en.update(kv)
            else:
                ru_bad += [(k, f) for k in kv if k not in en and k not in json.load(open(os.path.join(r, "locale", "en", f)))]
used = set()
for d, _, fs in os.walk(ROOT):
    if "/.git" in d or "/tests" in d or "__pycache__" in d:
        continue
    for f in fs:
        p = os.path.join(d, f)
        try:
            t = open(p, encoding="utf-8").read()
        except (UnicodeDecodeError, IsADirectoryError):
            continue
        used |= set(re.findall(r'\bT\(\s*["\']([a-z0-9_]+\.[a-z0-9_.]+)["\']', t))
        used |= set(re.findall(r'\bM\(\s*["\']([a-z0-9_]+\.[a-z0-9_.]+)["\']', t))
        used |= set(re.findall(r'(?:^|[\s;(&|])M ([a-z0-9_]+\.[a-z0-9_.]+)', t, re.M))
missing = sorted(k for k in used if k not in en)
check(f"catalogs: every used key has English text ({len(used)} keys)", not missing, ", ".join(missing[:15]))
check("catalogs: ru keys are a subset of en keys", not ru_bad, str(ru_bad[:10]))
ph = []
i18n.setup(roots, "ru")
for k in en:
    a, c = (set(re.findall(r"{(\w+)", x.replace("{{", "").replace("}}", ""))) for x in (en[k], i18n.T(k)))
    if c - a:
        ph.append(k)
check("catalogs: ru placeholders are a subset of en placeholders", not ph, ", ".join(ph[:10]))

shutil.rmtree(TMP)
print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)
