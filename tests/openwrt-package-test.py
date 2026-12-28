#!/usr/bin/env python3
"""openwrt-package-test — the OpenWrt package of the site agent, a sysupgrade, the anchor installer in one command.

    python3 tests/openwrt-package-test.py                 offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/openwrt-package-test.py  offline part only
    KEEP=1 ...                                            keep the containers

Offline: packaging/openwrt/build-pkg builds .apk (apk-tools 3) and .ipk (opkg): structure, Depends, owner root, modes,
the sysupgrade keep list, the procd service through anchormesh-agent-run; install.sh --dest moves the paths of the
service and the keep list; the join-service filter opens the probe "data flows" on the site links.

Containers (one bridge network with the internet: the package feeds of OpenWrt and Ubuntu):
  1 anchors   two clean systemd nodes (tests/stand): `bin/install-anchor --init` on a1, `--join <token>` on a2 — one
              command each; verify green (except board/board, known container limit), carrier.wrap udp and
              carrier.flow in the row, the eye check carrier/flow-data green, the safeguard disarmed by a new ssh session.
  2 package   per firmware — OpenWrt 25.12 (.apk) and 24.10 (.ipk), the stand firmware tests/stand-openwrt (procd as
              PID 1, no python): the package installs with its dependencies from the feed, the service is enabled,
              the site joins by a site token, its agent reaches both anchors, the LAN prefix is routed, `anchormesh
              flow` moves 64 KiB each way to both anchors, the anchors keep the probe in the site's report.
  3 sysupgrade `sysupgrade -b` (OpenWrt's own backup: keep.d) holds the state, the product, the service and its boot
              link; a NEW container of the clean firmware gets the backup (as preinit after a flash) and boots: the
              service brings the dependencies back from the feed, the agent starts with the same key and address,
              the site is back (anchors reached, prefix routed, flow green), nobody joined again.
  4 upgrade   a newer package release installs over the restored files, the agent keeps running.
  5 leave     `uninstall --keep-product` takes the node out of the cluster and keeps the package installed (stopped,
              not started at boot): a new `join` needs no reinstall.
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, os.path.join(ROOT, "plugins", "join-service"))
fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}", flush=True)
    if not ok:
        fails.append(name)
        if detail:
            print("     " + str(detail)[-1500:].replace("\n", "\n     "), flush=True)
    return ok


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, **kw)


# ------------------------------------------------------------------------------------------------ offline
W = tempfile.mkdtemp(prefix="am-owpkg-")
DIST = os.path.join(W, "dist")
D = None
if os.environ.get("AGENT_DOCKER", "1") != "0":
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if shutil.which(d[-1]) and run(d + ["info"]).returncode == 0:
            D = d
            break
BUILD = [sys.executable, os.path.join(ROOT, "packaging", "openwrt", "build-pkg"), "--out", DIST]
r = run(BUILD + ["--format", "both" if D else "ipk"])
check("0 build-pkg: packages built", r.returncode == 0, r.stdout + r.stderr)
import anchor_version as av  # noqa: E402
VER = f"{av.VERSION}-r1"
IPK = os.path.join(DIST, f"anchormesh_{VER}_all.ipk")
APK = os.path.join(DIST, f"anchormesh-{VER}.apk")
deps = [x.split("#")[0].strip() for x in open(os.path.join(ROOT, "agent", "openwrt-deps")) if x.split("#")[0].strip()]
if os.path.isfile(IPK):
    outer = tarfile.open(IPK, "r:gz")
    names = sorted(outer.getnames())
    check("0 ipk: debian-binary, control.tar.gz, data.tar.gz", names == ["./control.tar.gz", "./data.tar.gz", "./debian-binary"], names)
    ctl = tarfile.open(fileobj=io.BytesIO(outer.extractfile("./control.tar.gz").read()), mode="r:gz")
    control = ctl.extractfile("./control").read().decode()
    check("0 ipk: control — Package, Version, Architecture all, Depends = agent/openwrt-deps",
          "Package: anchormesh\n" in control and f"Version: {VER}\n" in control and "Architecture: all\n" in control
          and f"Depends: {', '.join(deps)}\n" in control, control)
    check("0 ipk: postinst and prerm executable", all(ctl.getmember(f"./{s}").mode & 0o111 for s in ("postinst", "prerm")))
    data = tarfile.open(fileobj=io.BytesIO(outer.extractfile("./data.tar.gz").read()), mode="r:gz")
    mem = {m.name.lstrip("."): m for m in data.getmembers()}
    want = ["/usr/lib/anchormesh/bin/anchormesh", "/usr/lib/anchormesh/lib/anchor_join.py",
            "/usr/lib/anchormesh/lib/anchor_direct.py",
            "/usr/lib/anchormesh/node/anchor-flow", "/usr/lib/anchormesh/agent/anchormesh-agent-run",
            "/usr/lib/anchormesh/agent/openwrt-deps", "/etc/init.d/anchormesh-agent", "/lib/upgrade/keep.d/anchormesh",
            "/usr/bin/anchormesh", "/usr/bin/anchor-flow"]
    check("0 ipk data: product, probe tool, start script, service, keep list, links", all(w in mem for w in want),
          [w for w in want if w not in mem])
    check("0 ipk data: owner root, nothing group/other writable, no __pycache__",
          all(m.uid == 0 and m.gid == 0 and (m.issym() or not m.mode & 0o022) for m in mem.values())
          and not any("__pycache__" in n for n in mem))
    keep = data.extractfile("./lib/upgrade/keep.d/anchormesh").read().decode()
    kl = [x for x in keep.splitlines() if x and not x.startswith("#")]
    check("0 keep list: state, product, service and its boot link, the CLI links",
          {"/etc/anchormesh/", "/usr/lib/anchormesh/", "/etc/init.d/anchormesh-agent", "/etc/rc.d/S95anchormesh-agent",
           "/usr/bin/anchormesh", "/usr/bin/anchor-flow"} <= set(kl), kl)
    init = data.extractfile("./etc/init.d/anchormesh-agent").read().decode()
    check("0 service: START=95 (boot link S95), command through anchormesh-agent-run",
          "START=95" in init and "/usr/lib/anchormesh/agent/anchormesh-agent-run --interval 30" in init, init)
if D:
    check("0 apk built (apk mkpkg)", os.path.isfile(APK) and os.path.getsize(APK) > 50000)
for s in ("agent/anchormesh-agent-run", "agent/install.sh", "agent/anchormesh-agent.init", "bin/install-anchor",
          "packaging/openwrt/postinst", "packaging/openwrt/prerm", "tests/stand-openwrt/stand-boot"):
    r = run(["sh", "-n", os.path.join(ROOT, s)])
    check(f"0 sh -n {s}", r.returncode == 0, r.stderr)
tr = os.path.join(W, "root")
r = run(["sh", os.path.join(ROOT, "agent", "install.sh"), "--root", tr, "--platform", "openwrt", "--dest", "/opt/am"])
k = open(os.path.join(tr, "lib/upgrade/keep.d/anchormesh")).read() if r.returncode == 0 else ""
i = open(os.path.join(tr, "etc/init.d/anchormesh-agent")).read() if r.returncode == 0 else ""
check("0 install.sh --dest /opt/am: keep list and service follow the destination",
      "\n/opt/am/\n" in k and "/usr/lib/anchormesh" not in k and "/opt/am/agent/anchormesh-agent-run" in i
      and os.readlink(os.path.join(tr, "usr/bin/anchor-flow")) == "/opt/am/node/anchor-flow", r.stderr + k + i)
r = run(["sh", os.path.join(ROOT, "agent", "anchormesh-agent-run"), "--check"])
check("0 anchormesh-agent-run --check answers (exit 0 or 1, no crash)", r.returncode in (0, 1), r.stderr)
import importlib.util  # noqa: E402
spec = importlib.util.spec_from_file_location("js_render", os.path.join(ROOT, "plugins", "join-service", "render.py"))
js = importlib.util.module_from_spec(spec)
spec.loader.exec_module(js)
node = {"name": "x", "carrier": {"wg_if": "am0", "address": "10.9.0.1/24", "flow": {"port": 7948}},
        "join": {"user": "anchormesh", "state": "/etc/anchormesh", "exec": "/opt/anchormesh/bin/anchormesh",
                 "public_listen": "127.0.0.1:7947", "member_port": 7946, "prefix": "/anchormesh",
                 "site_links": {"prefix": "am0l", "ports": [51900, 51999]}}}
try:
    lines = js.nft(node)["input"]
except Exception as e:   # noqa: BLE001
    lines = [repr(e)]
check("0 join-service: probe port open on the site links (am0l*) to the carrier address only",
      any('iifname "am0l*" ip daddr 10.9.0.1 tcp dport 7948 accept' in x for x in lines), lines)
import glob  # noqa: E402
badq = [f"{f}: {k}" for f in glob.glob(os.path.join(ROOT, "**", "locale", "*", "*.json"), recursive=True)
        for k, v in json.load(open(f, encoding="utf-8")).items() if ".nft." in k and '"' in str(v)]
check("0 catalogs: no double quote inside an nft comment (nft -f would refuse the whole filter)", not badq, badq)
node["carrier"].pop("flow")
check("0 join-service: no probe field — no such line", not any("7948" in x for x in js.nft(node)["input"]))

# ------------------------------------------------------------------------------------------------ containers
ARCH = {"aarch64": "arm64", "x86_64": "amd64"}.get(os.uname().machine, os.uname().machine)
OWRT_ARCH = "aarch64_generic" if ARCH == "arm64" else "x86_64"
ART = os.environ.get("ART", os.path.expanduser(f"~/.cache/anchor-core/stand-artifacts-{ARCH}"))
if not os.path.isdir(ART):
    ART = os.path.expanduser("~/.cache/anchor-core/artifacts")
WB = os.environ.get("WB", "/usr/local/lib/witness-board/witness-board")
FIRMWARES = [(v, f) for v, f in (("25.12.5", "apk"), ("24.10.5", "ipk"))
             if os.environ.get("OWRT_ONLY", f) == f]
TAG = f"amow{os.getpid()}"
NET = f"{TAG}-net"
PUB = "93.184.216.34"     # public_ipv4 of the rows (a placeholder: no probes from outside on the stand)
AM = "/opt/anchormesh/bin/anchormesh"
CIDR = "10.78.0.0/24"


def dk(*a, timeout=180, inp=None):
    return subprocess.run(D + list(a), capture_output=True, text=True, timeout=timeout, input=inp)


def ex(c, cmd, timeout=180):
    try:
        return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")


def ip_of(c):
    return dk("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{TAG}-{c}").stdout.strip()


def until(fn, s=60, step=2):
    end = time.time() + s
    while time.time() < end:
        if fn():
            return True
        time.sleep(step)
    return False


def jload(c, path):
    try:
        return json.loads(ex(c, f"cat {path}").stdout or "null")
    except ValueError:
        return None


def verify_bad(out):
    return sorted({ln.split()[1].rstrip(":") for ln in out.splitlines() if ln.startswith("FAIL")} - {"board/board"})


def install_anchor(c, args, ssh_ip):
    r = ex(c, f"sh /usr/src/amsrc/bin/install-anchor {args} --watchdog softdog --artifacts /var/cache/anchormesh/artifacts"
              f" --wb /usr/local/lib/witness-board/witness-board", timeout=900)
    out = r.stdout + r.stderr
    open(os.path.join(W, f"install-{c}.log"), "w").write(out)
    bad = verify_bad(out)
    check(f"1 {c}: install-anchor — one command, steps 1–6 done (log {W}/install-{c}.log)",
          "== install-anchor: 6 verify" in out and "APPLY OK" in out, out[-2500:])
    check(f"1 {c}: verify green except board/board (container), carrier/flow-data green",
          not bad and any(ln.startswith("ok") and "carrier/flow-data" in ln for ln in out.splitlines())
          and any(ln.startswith("ok") and "join/serve" in ln for ln in out.splitlines()), f"bad={bad}\n" + out[-1500:])
    row = jload(c, "/etc/anchormesh/row.json") or {}
    cr = row.get("carrier", {})
    check(f"1 {c}: row carries carrier.wrap udp and carrier.flow (port 7948, >= 64 KiB)",
          cr.get("wrap") == {"kind": "udp"} and cr.get("flow", {}).get("port") == 7948
          and cr.get("flow", {}).get("bytes", 0) >= 65536, cr)
    check(f"1 {c}: access safeguard armed after the install", ex(c, "systemctl is-active -q anchor-access-rollback.timer").returncode == 0)
    s = run(["ssh", "-F", os.path.join(W, "ssh_config"), ssh_ip, f"{AM} confirm"], timeout=60)
    check(f"1 {c}: confirm from a new ssh session disarms it",
          ex(c, "systemctl is-active -q anchor-access-rollback.timer").returncode != 0, s.stdout + s.stderr)
    return out


def site_state(c):
    cl = jload(c, "/etc/anchormesh/cluster.json") or {}
    me = next((m for m in cl.get("members", []) if m.get("name") == cl.get("self")), {})
    return {"name": cl.get("self"), "address": me.get("address"), "key": me.get("public_key"),
            "anchors": {m["name"]: m["address"].split("/")[0] for m in cl.get("members", []) if m.get("role") == "anchor"}}


def site_back(c, lan, label, wait=150):
    """The site is in the cluster: health ok (both anchors), prefix routed on the anchors, LAN-sourced ping, flow."""
    ok = until(lambda: (jload(c, "/etc/anchormesh/health.json") or {}).get("state") == "ok", wait, 3)
    check(f"{label}: agent — health ok, both anchors reached", ok, ex(c, "cat /etc/anchormesh/health.json; logread | grep -i anchormesh | tail -15").stdout)
    for a in ("a1", "a2"):
        check(f"{label}: {a} routes the site LAN {lan}.0/24 by Babel",
              until(lambda: f"{lan}.0/24" in ex(a, "ip -4 route show proto babel").stdout, 60),
              ex(a, "ip -4 route").stdout)
    st = site_state(c)
    for a, addr in st["anchors"].items():
        check(f"{label}: ping from the site LAN {lan}.1 to {a} {addr}",
              until(lambda: ex(c, f"ping -c 1 -W 2 -I {lan}.1 {addr} >/dev/null").returncode == 0, 30))
    r = ex(c, "anchormesh flow --json", timeout=120)
    try:
        fl = json.loads(r.stdout)
    except ValueError:
        fl = {}
    check(f"{label}: anchormesh flow — 64 KiB each way to both anchors (exit 0)",
          r.returncode == 0 and set(fl) == {"a1", "a2"} and all(v["ok"] for v in fl.values()), r.stdout + r.stderr)
    return st


if D is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
elif not (os.path.isfile(WB) and os.path.isdir(ART)):
    print(f"SKIP containers: no artifacts {ART} or board code {WB}")
else:
    started = []
    try:
        r = dk("build", "-q", "-t", "anchormesh-core-stand:noble", os.path.join(ROOT, "tests", "stand"), timeout=900)
        check("1 anchor stand image", r.returncode == 0, r.stderr)
        dk("network", "create", NET)
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owpkg-test", "-f", os.path.join(W, "admin")])
        pub = open(os.path.join(W, "admin.pub")).read().strip()
        for c in ("a1", "a2"):
            r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", c, "--network", NET,
                   "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                   "--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined", "--cgroupns=private",
                   "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp",
                   "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv4.conf.all.src_valid_mark=1", "-e", f"STAND_PUBKEY={pub}",
                   "anchormesh-core-stand:noble")
            started.append(c)
            check(f"1 container {c}", r.returncode == 0, r.stderr)
        IP = {c: ip_of(c) for c in ("a1", "a2")}
        open(os.path.join(W, "ssh_config"), "w").write(
            f"Host *\n  User root\n  StrictHostKeyChecking no\n  UserKnownHostsFile {W}/known_hosts\n"
            f"  IdentityFile {W}/admin\n  IdentitiesOnly yes\n  BatchMode yes\n  ConnectTimeout 5\n")
        # the product copy of the stand pins the local architecture of the artifacts (as tests/join-bundle-test)
        core = os.path.join(W, "core")
        shutil.copytree(ROOT, core, ignore=shutil.ignore_patterns(".git", "__pycache__", "dist"))
        m = json.load(open(os.path.join(core, "artifacts.json")))
        import hashlib  # noqa: E402
        for n in ("wstunnel", "gatus"):
            a = m["artifacts"][n]
            if a["arch"] != ARCH:
                a["arch"] = ARCH
                a["sha256"] = hashlib.sha256(open(f"{ART}/{n}-{a['version']}-{ARCH}", "rb").read()).hexdigest()
        json.dump(m, open(os.path.join(core, "artifacts.json"), "w"), indent=1)
        for c in ("a1", "a2"):
            ex(c, "for i in $(seq 1 30); do systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 1; done;"
                  f"printf '%s a1.stand.test\\n%s a2.stand.test\\n' {IP['a1']} {IP['a2']} >> /etc/hosts;"
                  "mkdir -p /var/cache/anchormesh/artifacts /usr/local/lib/witness-board /usr/local/lib/systemd")
            dk("cp", core, f"{TAG}-{c}:/usr/src/amsrc")
            for f in os.listdir(ART):
                if f.endswith("-" + ARCH):
                    dk("cp", os.path.join(ART, f), f"{TAG}-{c}:/var/cache/anchormesh/artifacts/")
            dk("cp", WB, f"{TAG}-{c}:/usr/local/lib/witness-board/witness-board")
            for u in ("witness-board.socket", "witness-board.service"):
                dk("cp", os.path.join(os.path.dirname(WB), "..", "systemd", u), f"{TAG}-{c}:/usr/local/lib/systemd/{u}")
            until(lambda: run(["ssh", "-F", os.path.join(W, "ssh_config"), IP[c], "true"], timeout=15).returncode == 0, 30)
        check("1 a1 clean: no core, no anchormesh, no wireguard-tools",
              ex("a1", "test ! -e /etc/anchor-core && test ! -e /opt/anchormesh && ! command -v wg").returncode == 0)
        install_anchor("a1", f"--init --name a1 --host a1.stand.test --public-ipv4 {PUB} --endpoint {IP['a1']}:51820 "
                             f"--cidr {CIDR}", IP["a1"])
        tok = ex("a1", f"{AM} token anchor --name a2 --ttl 30m").stdout.strip().splitlines()
        install_anchor("a2", f"--join '{tok[0] if tok else ''}' --name a2 --host a2.stand.test --public-ipv4 {PUB} "
                             f"--endpoint {IP['a2']}:51820", IP["a2"])
        check("1 a1 learns the probe port of a2 by sync (member record flow 7948)",
              until(lambda: next((mm.get("flow") for mm in (jload("a1", "/etc/anchormesh/cluster.json") or {}).get("members", [])
                                  if mm["name"] == "a2"), None) == 7948, 60))
        r = ex("a1", "sh /usr/src/amsrc/bin/install-anchor --artifacts /var/cache/anchormesh/artifacts "
                     "--wb /usr/local/lib/witness-board/witness-board", timeout=900)
        check("1 a1: install-anchor again (state present) — init skipped, up again, verify",
              "the node has joined already" in r.stdout and not verify_bad(r.stdout), r.stdout[-1500:] + r.stderr[-500:])
        run(["ssh", "-F", os.path.join(W, "ssh_config"), IP["a1"], f"{AM} confirm"], timeout=60)

        # ---- 2-4 per firmware
        rel2 = run(BUILD + ["--format", "both", "--release", "2"])
        check("4 build-pkg --release 2", rel2.returncode == 0, rel2.stderr)
        for n, (fw, fmt) in enumerate(FIRMWARES):
            s, lan = f"w{fw.split('.')[0]}", f"192.168.{83 + n}"
            label = f"OpenWrt {fw} ({fmt})"
            img = f"anchormesh-fw-stand:{fw}"
            r = dk("build", "-q", "--platform", f"linux/{OWRT_ARCH}", "--build-arg", f"BASE=openwrt/rootfs:{OWRT_ARCH}-{fw}",
                   "-t", img, os.path.join(ROOT, "tests", "stand-openwrt"), timeout=600)
            check(f"2 {label}: stand firmware image", r.returncode == 0, r.stderr)
            runargs = ["--name", f"{TAG}-{s}", "--hostname", f"site-{s}", "--network", NET,
                       "--add-host", f"a1.stand.test:{IP['a1']}", "--add-host", f"a2.stand.test:{IP['a2']}",
                       "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--sysctl", "net.ipv4.ip_forward=1",
                       "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "--platform", f"linux/{OWRT_ARCH}", img]
            r = dk("run", "-d", *runargs)
            started.append(s)
            check(f"2 {label}: router booted (procd PID 1)",
                  r.returncode == 0 and until(lambda: ex(s, "ubus call system board >/dev/null && ip -4 addr show eth0 | grep -q inet").returncode == 0, 60),
                  r.stderr)
            ex(s, f"uci set network.lan.ipaddr={lan}.1 && uci commit network && /etc/init.d/network reload")
            check(f"2 {label}: LAN {lan}.1 on br-lan",
                  until(lambda: f"{lan}.1/24" in ex(s, "ip -4 addr show br-lan").stdout, 30), ex(s, "ip a").stdout)
            check(f"2 {label}: clean firmware — no python3, no anchormesh",
                  ex(s, "! command -v python3 && ! test -e /usr/lib/anchormesh").returncode == 0)
            pkg = APK if fmt == "apk" else IPK
            dk("cp", pkg, f"{TAG}-{s}:/tmp/")
            inst = (f"apk update >/dev/null && apk add --allow-untrusted /tmp/{os.path.basename(pkg)}" if fmt == "apk"
                    else f"opkg update >/dev/null && opkg install /tmp/{os.path.basename(pkg)}")
            r = ex(s, inst, timeout=600)
            check(f"2 {label}: package installs with its dependencies from the feed", r.returncode == 0
                  and ex(s, "command -v python3 && command -v wg && command -v babeld && anchormesh version").returncode == 0,
                  r.stdout[-1500:] + r.stderr[-1500:])
            reg = "apk info -e anchormesh" if fmt == "apk" else "opkg status anchormesh | grep -q '^Status: install .* installed'"
            check(f"2 {label}: package registered, service enabled (S95), keep list in /lib/upgrade/keep.d",
                  ex(s, f"{reg} && test -L /etc/rc.d/S95anchormesh-agent && test -f /lib/upgrade/keep.d/anchormesh").returncode == 0)
            t = ex("a1", f"{AM} token site --name {s} --prefix {lan}.0/24 --ttl 30m").stdout.strip().splitlines()
            r = ex(s, f"anchormesh join '{t[0] if t else ''}' --name {s} --prefix {lan}.0/24", timeout=120)
            check(f"2 {label}: site joins by a site token through the door", r.returncode == 0, r.stdout + r.stderr)
            ex(s, "/etc/init.d/anchormesh-agent start")
            before = site_back(s, lan, f"2 {label}")
            check(f"2 {label}: health of the agent carries the probe (both anchors ok)",
                  until(lambda: all(v.get("ok") for v in ((jload(s, "/etc/anchormesh/health.json") or {}).get("flow") or {"x": {}}).values())
                        and len((jload(s, "/etc/anchormesh/health.json") or {}).get("flow") or {}) == 2, 60),
                  ex(s, "cat /etc/anchormesh/health.json").stdout)
            check(f"2 {label}: a1 keeps the probe in the site's report",
                  until(lambda: len(((jload("a1", "/etc/anchormesh/reports.json") or {}).get(s) or {}).get("flow") or {}) == 2, 60),
                  ex("a1", "cat /etc/anchormesh/reports.json").stdout)

            # 3 sysupgrade
            r = ex(s, "sysupgrade -b /tmp/sysupgrade.tgz && tar tzf /tmp/sysupgrade.tgz", timeout=300)
            lst = set(r.stdout.split())
            need = {"etc/anchormesh/wg.key", "etc/anchormesh/cluster.json", "etc/init.d/anchormesh-agent",
                    "etc/rc.d/S95anchormesh-agent", "usr/lib/anchormesh/bin/anchormesh",
                    "usr/lib/anchormesh/agent/anchormesh-agent-run", "usr/bin/anchormesh", "etc/config/firewall",
                    "etc/config/network"}
            if not check(f"3 {label}: sysupgrade -b keeps state, product, service, boot link, configs", need <= lst,
                         f"missing {sorted(need - lst)}; rc={r.returncode} {r.stderr[-1500:]}"):
                continue
            bk = os.path.join(W, f"sysupgrade-{s}.tgz")
            dk("cp", f"{TAG}-{s}:/tmp/sysupgrade.tgz", bk + ".orig")
            # stand only: /etc/hosts and /etc/resolv.conf are bind mounts of docker (plain files on a router) — busybox
            # tar of preinit stops at a file it cannot replace, so they leave the backup; everything else stays
            with tarfile.open(bk + ".orig", "r:gz") as src, tarfile.open(bk, "w:gz") as dst:
                for mm in src.getmembers():
                    if mm.name.lstrip("./") not in ("etc/hosts", "etc/resolv.conf"):
                        dst.addfile(mm, src.extractfile(mm) if mm.isreg() else None)
            dk("rm", "-f", f"{TAG}-{s}")
            r = dk("create", *runargs)
            dk("cp", bk, f"{TAG}-{s}:/sysupgrade.tgz")
            r2 = dk("start", f"{TAG}-{s}")
            check(f"3 {label}: new firmware (clean image) booted, preinit of OpenWrt restored the backup (state, boot link)",
                  r.returncode == 0 and r2.returncode == 0
                  and until(lambda: ex(s, "test ! -e /sysupgrade.tgz && test -f /etc/anchormesh/cluster.json"
                                         " && test -L /etc/rc.d/S95anchormesh-agent").returncode == 0, 60),
                  r.stderr + r2.stderr + ex(s, "ls -l /sysupgrade.tgz /etc/anchormesh /etc/rc.d | head -30").stdout)
            check(f"3 {label}: the service brings the dependencies back from the feed",
                  until(lambda: ex(s, "command -v python3 && command -v babeld && pgrep -f 'anchormesh agent'").returncode == 0, 420, 5),
                  ex(s, "logread | grep -i anchormesh | tail -20").stdout)
            check(f"3 {label}: log says so (dependencies missing, restored)",
                  "dependencies restored" in ex(s, "logread | grep anchormesh").stdout)
            after = site_back(s, lan, f"3 {label} after sysupgrade", wait=240)
            check(f"3 {label}: same key and carrier address — the state survived, no new join",
                  after["key"] == before["key"] and after["address"] == before["address"] and after["key"], (before, after))
            mem = [mm for mm in (jload("a1", "/etc/anchormesh/cluster.json") or {}).get("members", []) if mm["name"] == s]
            check(f"3 {label}: a1 has the site once, same key", len(mem) == 1 and mem[0].get("public_key") == before["key"], mem)

            # 4 a newer release over the restored files
            pkg2 = os.path.join(DIST, f"anchormesh-{av.VERSION}-r2.apk" if fmt == "apk" else f"anchormesh_{av.VERSION}-r2_all.ipk")
            dk("cp", pkg2, f"{TAG}-{s}:/tmp/")
            up2 = (f"apk add --allow-untrusted /tmp/{os.path.basename(pkg2)} && apk info -e anchormesh && apk list -I anchormesh"
                   if fmt == "apk" else f"opkg install /tmp/{os.path.basename(pkg2)} && opkg status anchormesh")
            r = ex(s, up2, timeout=300)
            check(f"4 {label}: release r2 installs over the restored files", r.returncode == 0 and "r2" in r.stdout,
                  r.stdout[-1200:] + r.stderr[-1200:])
            check(f"4 {label}: agent running after the upgrade, anchors reached",
                  until(lambda: ex(s, "pgrep -f 'anchormesh agent'").returncode == 0, 30)
                  and until(lambda: ex(s, "anchormesh agent --once >/dev/null 2>&1").returncode == 0, 60, 5))
            # 5 leave with --keep-product: the package stays installed (the product rides on the package manager)
            r = ex(s, "anchormesh uninstall --keep-product", timeout=180)
            out = r.stdout + r.stderr
            check(f"5 {label}: uninstall --keep-product left the cluster (no links, no state)",
                  ex(s, "! ip -o link show | grep -q ' am0l' && test ! -e /etc/anchormesh/cluster.json").returncode == 0,
                  out[-1500:])
            check(f"5 {label}: uninstall --keep-product keeps the package installed, its files and the CLI",
                  ex(s, f"{reg} && test -x /etc/init.d/anchormesh-agent && command -v anchormesh").returncode == 0
                  and "package anchormesh stays installed" in out
                  and r.returncode == 0 and "UNINSTALL: left" not in out, out[-1500:])
            check(f"5 {label}: the agent is stopped and not started at boot",
                  ex(s, "! pgrep -f '[a]nchormesh agent' && ! test -e /etc/rc.d/S95anchormesh-agent").returncode == 0)
    finally:
        if os.environ.get("KEEP") != "1":
            for c in started:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed (work dir {W})")
sys.exit(1 if fails else 0)
