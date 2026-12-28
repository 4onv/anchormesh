#!/usr/bin/env python3
"""troubleshooting-test: TROUBLESHOOTING.md / TROUBLESHOOTING.ru.md hold what they promise.

Offline:
  - every error code of the catalogs (join.err.*) is in the index of both guides; every message key the guides quote
    exists in the English and the Russian catalog;
  - every `anchormesh <command> --option` of the guides is a real command and option of bin/anchormesh;
  - the check blocks (```sh anchor|site|openwrt) are the same in both languages;
  - no task numbers, no words the public code keeps out, no plugin besides those the core ships; the names of
    private nodes and plugins are not listed in this repository - ANCHOR_PRIVATE_NAMES (a file of the deployment's
    private settings, one name a line) gives them.
Containers (docker, debian:trixie + OpenWrt 25.12 like stand-matrix-test): one anchor, a Debian site and an OpenWrt
site joined by token, the anchor publishes the probe "data flows". Every line of every check block runs on its kind of
node and exits 0. Then the 16 KB stall is put on the Debian site's path (nft drops the probe's reply after 16384 bytes
of the connection): `anchormesh flow` exits 1 and says "stalled at"; the stall lifted - exit 0 again. A refused
command prints `anchormesh: <code>: …` with a code the index lists.

AGENT_DOCKER=0 - offline only.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
GUIDES = {"en": os.path.join(ROOT, "TROUBLESHOOTING.md"), "ru": os.path.join(ROOT, "TROUBLESHOOTING.ru.md")}
fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}", flush=True)
    if not ok:
        fails.append(name)
        if detail:
            print("     " + str(detail)[-1500:].replace("\n", "\n     "), flush=True)
    return ok


def catalog(lang):
    d = {}
    for f in sorted(glob.glob(os.path.join(ROOT, "locale", lang, "*.json"))):
        d.update(json.load(open(f, encoding="utf-8")))
    return d


def blocks(text):
    """[(info string, [lines])] of the fenced blocks."""
    out, cur, info = [], None, None
    for line in text.splitlines():
        if line.startswith("```"):
            if cur is None:
                cur, info = [], line[3:].strip()
            else:
                out.append((info, cur))
                cur = None
        elif cur is not None:
            cur.append(line)
    return out


def checks_of(text):
    """{kind: [command lines]} of the check blocks (```sh anchor|site|openwrt), comments and blanks dropped."""
    got = {}
    for info, lines in blocks(text):
        parts = info.split()
        if len(parts) == 2 and parts[0] == "sh" and parts[1] in ("anchor", "site", "openwrt"):
            got.setdefault(parts[1], []).extend(
                x.split("  #")[0].strip() for x in lines if x.strip() and not x.strip().startswith("#"))
    return got


TEXT = {k: open(p, encoding="utf-8").read() for k, p in GUIDES.items() if os.path.exists(p)}
check("0 both guides exist", set(TEXT) == {"en", "ru"}, sorted(TEXT))
CAT = {"en": catalog("en"), "ru": catalog("ru")}
CODES = sorted(k[len("join.err."):] for k in CAT["en"] if k.startswith("join.err."))


def index_codes(text):
    sec = text.split("\n## 16.", 1)[1] if "\n## 16." in text else ""
    return set(re.findall(r"`([a-z_]+)`", "\n".join(x for x in sec.splitlines() if x.startswith("| `"))))


for lang, text in TEXT.items():
    idx = index_codes(text)
    miss = [c for c in CODES if c not in idx]
    check(f"1 {lang}: the index lists every error code of the catalog ({len(CODES)})", not miss, miss)
    extra = sorted(c for c in idx if c not in CODES)
    check(f"1 {lang}: the index lists no code the catalog does not have", not extra, extra)
    quoted = set(re.findall(r"`((?:site|serve|sync|version|rekey|ckey|cli|life|route|policy|join|core\.err|ops|"
                            r"addr|drain|up|flow)\.[a-z_]+)`", text))
    bad = []
    for q in sorted(q for q in quoted if not q.endswith(".json")):
        ok = any(k in CAT[lg] for lg in ("en", "ru") for k in (q, "join." + q)) and \
            all(any(k in CAT[lg] for k in (q, "join." + q)) for lg in ("en", "ru"))
        if not ok:
            bad.append(q)
    check(f"1 {lang}: every quoted message key ({len(quoted)}) is in the en and ru catalogs", not bad, bad)

# 2 commands and options
HELP = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "anchormesh"), "--help"], capture_output=True,
                      text=True).stdout
SUBS = set(re.search(r"\{([a-z,-]+)\}", HELP).group(1).split(","))
helps = {}
for lang, text in TEXT.items():
    bad = []
    cmds = set()
    for info, lines in blocks(text):
        for x in lines:
            x = x.split("  #")[0].strip()
            if x.startswith("anchormesh "):
                cmds.add(x)
    for x in re.findall(r"`(anchormesh [^`]+)`", text):
        cmds.add(x)
    for c in sorted(cmds):
        w = c.split()
        sub = w[1] if len(w) > 1 else ""
        if sub.startswith("<"):
            continue   # the generic form `anchormesh <command> --help`
        if sub not in SUBS:
            bad.append(c)
            continue
        if sub not in helps:
            helps[sub] = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "anchormesh"), sub, "--help"],
                                        capture_output=True, text=True).stdout
        for o in w[2:]:
            o = o.split("=")[0]
            if o.startswith("-") and o not in ("-", "…") and not re.search(rf"(^|[\s,\[]){re.escape(o)}\b", helps[sub]):
                bad.append(f"{c} ({o})")
    check(f"2 {lang}: every anchormesh command and option of the guide ({len(cmds)}) exists", not bad, bad)

if set(TEXT) == {"en", "ru"}:
    check("2 the check blocks are the same in both languages", checks_of(TEXT["en"]) == checks_of(TEXT["ru"]),
          (checks_of(TEXT["en"]), checks_of(TEXT["ru"])))

# 3 hygiene
# The names of private nodes and plugins are not written here: a public repository does not list what is private in a
# deployment. They come from the deployment's private settings: ANCHOR_PRIVATE_NAMES - a file with one name a line
# (a regular-expression alternative, mostly a plain word; case-insensitive, whole words), `#` starts a comment. Without
# the file the check covers what the repository itself knows: the guides name no plugin besides those shipped with
# the core (below), no task number, no word the public code keeps out.
CORE_PLUGINS = {d for d in os.listdir(os.path.join(ROOT, "plugins"))
                if os.path.isfile(os.path.join(ROOT, "plugins", d, "plugin.json"))}
TASK = re.compile(r"\b[TDR](?:EQ)?-20\d{6}-\d+\b")
BAD = re.compile(r"(?i)\b(masq\w*ing|mask\w*|bypass\w*|censor\w*|reality|dpi|tspu)\b|маскир|обход|тспу")
NAMED = re.compile(r"(?i)\bplugins?/[a-z0-9-]+|\bplugins?\s+`([a-z][a-z0-9-]+)`")


def private_pattern():
    """The regex of the private names of the deployment (ANCHOR_PRIVATE_NAMES), or None without the file."""
    path = os.environ.get("ANCHOR_PRIVATE_NAMES", "")
    names = []
    if path and os.path.isfile(path):
        for ln in open(path, encoding="utf-8"):
            ln = ln.split("#", 1)[0].strip()
            if ln:
                names.append(ln)
    return re.compile("(?i)\b(?:" + "|".join(names) + ")\b") if names else None


def named_plugins(text):
    """Plugins the text names (`plugins/<name>`, plugin `<name>`) that the core does not ship."""
    out = set()
    for m in NAMED.finditer(text):
        out.add(m.group(1) or m.group(0).split("/", 1)[1])
    return sorted(out - CORE_PLUGINS)


PRIV = private_pattern()
print(f"3 private names: {'ANCHOR_PRIVATE_NAMES: ' + os.environ['ANCHOR_PRIVATE_NAMES'] if PRIV else 'no list, only task numbers and plugin names are checked'}")
for lang, text in TEXT.items():
    found = sorted(set(m if isinstance(m, str) else m[0] for m in (PRIV.findall(text) if PRIV else [])))
    check(f"3 {lang}: no private node, plugin or task names", not TASK.findall(text) and not found, found + TASK.findall(text))
    check(f"3 {lang}: the guides name no plugin besides those of the core ({', '.join(sorted(CORE_PLUGINS))})",
          not named_plugins(text), named_plugins(text))
    check(f"3 {lang}: no words the public code keeps out", not BAD.findall(text), sorted(set(map(str, BAD.findall(text)))))
    check(f"3 {lang}: the wrapper section names the 16 KB stall and the probe over 16 KB",
          "16384" in text and "65536" in text and "anchormesh flow" in text and "carrier.wrap" in text)


# 4 containers
def docker_cmd():
    if os.environ.get("AGENT_DOCKER", "1") == "0" or not shutil.which("docker"):
        return None
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if subprocess.run(d + ["info"], capture_output=True).returncode == 0:
            return d
    return None


D = docker_cmd()
IMG_L = "anchormesh-matrix:trixie"
DF_L = ("FROM debian:trixie\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "
        "--no-install-recommends python3 wireguard-tools iproute2 iputils-ping nftables babeld conntrack faketime "
        "&& rm -rf /var/lib/apt/lists/*\n")
OWRT_BASE = os.environ.get("AGENT_OPENWRT", "openwrt/rootfs:aarch64_generic-25.12.5"
                           if os.uname().machine == "aarch64" else "openwrt/rootfs:x86_64-25.12.5")
IMG_W = "anchormesh-babel:openwrt-25.12"
DF_W = (f"FROM {OWRT_BASE}\nRUN mkdir -p /var/lock /var/run && apk update && apk add python3-light python3-urllib "
        "python3-email python3-logging python3-codecs wireguard-tools ip-full babeld\n")
TAG = f"amts{os.getpid()}"
AMRO = "python3 /opt/anchormesh/bin/anchormesh"
NET = "198.18.0"
IP = {"a": f"{NET}.10", "s": f"{NET}.20", "w": f"{NET}.30"}
LAN = {"s": "192.168.186.1", "w": "192.168.187.1"}
CARRIER_A = "10.99.0.1"
FLOW_PORT = 7948
KIND = {"anchor": "a", "site": "s", "openwrt": "w"}
SUBST = {"<anchor-carrier>": CARRIER_A}


def dk(*a, inp=None, timeout=180):
    return subprocess.run(D + list(a), capture_output=True, text=True, input=inp, timeout=timeout)


def ex(c, cmd, timeout=120):
    return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)


def until(fn, s=60, step=0.5):
    end = time.time() + s
    while time.time() < end:
        if fn():
            return True
        time.sleep(step)
    return False


def ping(c, dst, src=None):
    return ex(c, f"ping -c 1 -W 1 {'-I ' + src if src else ''} {dst} >/dev/null 2>&1").returncode == 0


def record(c, name):
    try:
        cl = json.loads(ex(c, "cat /etc/anchormesh/cluster.json").stdout or "{}")
    except ValueError:
        return {}
    return next((m for m in cl.get("members", []) if m["name"] == name), {})


if D is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
elif "en" in TEXT:
    try:
        for img, df in ((IMG_L, DF_L), (IMG_W, DF_W)):
            b = subprocess.run(D + ["build", "-q", "-t", img, "-"], input=df, capture_output=True, text=True,
                               timeout=900)
            check(f"4 image {img}", b.returncode == 0, b.stderr[-400:])
        r = dk("network", "create", "--internal", "--subnet", f"{NET}.0/24", f"{TAG}-wan")
        check("4 network", r.returncode == 0, r.stderr)
        for c, img in (("a", IMG_L), ("s", IMG_L), ("w", IMG_W)):
            r = dk("run", "-d", "--init", "--name", f"{TAG}-{c}", "--hostname", f"node-{c}", "--network", f"{TAG}-wan",
                   "--ip", IP[c], "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.ip_forward=1", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ANCHOR_SITE=",
                   *(["--sysctl", "net.netfilter.nf_conntrack_acct=1"] if c == "s" else []),
                   "-v", f"{ROOT}:/opt/anchormesh:ro", img, "sleep", "1000000")
            check(f"4 container {c}", r.returncode == 0, r.stderr)
        if fails:
            raise SystemExit("the stand is not up")
        r = ex("a", f"{AMRO} init --name anchor-a --endpoint {IP['a']}:51820 --cidr 10.99.0.0/24")
        check("4 init anchor-a", r.returncode == 0, r.stdout + r.stderr)
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", f"{AMRO} serve --sync-s 3 >>/var/log/anchormesh.log 2>&1")
        dk("exec", "-d", f"{TAG}-a", "sh", "-c", f"python3 /opt/anchormesh/node/anchor-flow serve --listen "
                                                f"{CARRIER_A}:{FLOW_PORT} --freebind >/var/log/anchor-flow.log 2>&1")
        r = ex("a", "python3 -c 'import sys; sys.path.insert(0, \"/opt/anchormesh/lib\"); import anchor_join as aj; "
                    f"aj.set_flow(aj.State(\"/etc/anchormesh\"), {FLOW_PORT})'")
        check("4 anchor-a publishes the probe \"data flows\"", r.returncode == 0, r.stderr)
        time.sleep(2)
        for c in ("s", "w"):
            r = ex(c, "sh /opt/anchormesh/agent/install.sh", timeout=300)
            check(f"4 install.sh on {c}", r.returncode == 0, r.stdout[-400:] + r.stderr[-400:])
            ex(c, f"ip link add lan0 type dummy; ip address add {LAN[c]}/24 dev lan0; ip link set lan0 up")
            pre = f"{LAN[c].rsplit('.', 1)[0]}.0/24"
            tok = ex("a", f"{AMRO} token site --name site-{c} --ttl 10m --prefix {pre}").stdout.strip()
            r = ex(c, f"anchormesh join '{tok}' --name site-{c} --prefix {pre}", timeout=120)
            check(f"4 site-{c} joins", r.returncode == 0, r.stdout + r.stderr)
            dk("exec", "-d", f"{TAG}-{c}", "sh", "-c", "anchormesh agent --interval 3 >>/var/log/anchormesh-agent.log 2>&1")
            if c == "s":
                used = tok
        for c in ("s", "w"):
            check(f"4 site-{c}: carrier to the anchor", until(lambda: ping(c, CARRIER_A), 90),
                  ex(c, "tail -20 /var/log/anchormesh-agent.log").stdout)
            check(f"4 site-{c} knows the probe of anchor-a", until(lambda: record(c, "anchor-a").get("flow"), 40))
        time.sleep(6)   # one or two agent rounds: health, filter, babeld in place

        # 5 every check command of the guide on its kind of node
        for kind, cmds in checks_of(TEXT["en"]).items():
            for cmd in cmds:
                run = cmd
                for k, v in SUBST.items():
                    run = run.replace(k, v)
                if run.startswith("anchormesh ") and kind == "anchor":
                    run = AMRO + run[len("anchormesh"):]
                r = ex(KIND[kind], run, timeout=150)
                check(f"5 {kind}: `{cmd}` exits 0", r.returncode == 0, (r.stdout + r.stderr)[-800:])
        r = ex("w", "anchormesh logs -n 5 --show")
        check("5 openwrt: `anchormesh logs --show` names its command", r.returncode == 0 and "logread" in r.stdout,
              r.stdout + r.stderr)

        # 6 the 16 KB stall on the path of site-s
        r = ex("s", "grep -qx 1 /proc/sys/net/netfilter/nf_conntrack_acct && nft -f - <<'EOF'\n"
                    "table inet stall { chain in { type filter hook input priority -5; policy accept;\n"
                    f"  ip saddr {CARRIER_A} tcp sport {FLOW_PORT} ct bytes > 16384 drop\n }}\n}}\nEOF")
        check("6 the stall put on site-s (conntrack byte counting on, nft drops the probe's reply after 16384 bytes)", r.returncode == 0,
              r.stderr)
        r = ex("s", "anchormesh flow", timeout=120)
        print("     " + r.stdout.strip().replace("\n", "\n     "))
        check("6 `anchormesh flow` under the stall: exit 1, FAIL … stalled at", r.returncode == 1 and
              "FAIL" in r.stdout and "stalled at" in r.stdout, r.stdout + r.stderr)
        r = ex("s", f"ping -c 2 -W 1 {CARRIER_A}")
        check("6 under the stall ping over the carrier still passes (a ping does not see it)", r.returncode == 0)
        ex("s", "nft delete table inet stall")
        r = ex("s", "anchormesh flow", timeout=120)
        check("6 the stall lifted: `anchormesh flow` exits 0", r.returncode == 0 and "each way" in r.stdout,
              r.stdout + r.stderr)

        # 7 the refusal format
        r = ex("s", f"anchormesh --state /tmp/am-fresh join '{used}' --name site-s", timeout=60)
        m = re.match(r"anchormesh: ([a-z_]+): ", (r.stderr or r.stdout).strip().splitlines()[-1] if
                     (r.stderr or r.stdout).strip() else "")
        check("7 a refused join prints `anchormesh: <code>: …`, exit non-zero", r.returncode != 0 and m is not None,
              r.stdout + r.stderr)
        if m:
            check(f"7 its code {m.group(1)} is in the index", m.group(1) in index_codes(TEXT["en"]))
    finally:
        for c in ("a", "s", "w"):
            dk("rm", "-f", f"{TAG}-{c}")
        dk("network", "rm", f"{TAG}-wan")

print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed")
sys.exit(1 if fails else 0)
