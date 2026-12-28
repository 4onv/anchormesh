#!/usr/bin/env python3
"""ops-test — backup and restore of the state, uninstall without traces, logs (CONTRACT §7.7 "Backup, uninstall, logs").

    python3 tests/ops-test.py                  offline part + containers (docker or sudo -n docker)
    AGENT_DOCKER=0 python3 tests/ops-test.py   offline part only
    KEEP=1 ...                                 keep the containers

Offline (real state directories, WireGuard keys of `wg`, system commands stubbed):
  0 backup: an archive of MANIFEST.json + state/ only (no lock, no temp files, no links followed), the file 0600,
    never over an existing file, the secrets named in the manifest; restore --check; restore into a clean directory —
    every file byte for byte, the directory 0700, files 0600, the state loads; a state present — refused
    (restore_exists), --force keeps it aside with its keys; refused, nothing written: a changed byte (sha256), a path
    out of the state (../), a link member, a backup format of a newer build, a state format of a newer build
    (state_newer), a cluster.json of another node; uninstall never removes a source checkout (.git) or a system
    directory, nor siblings of the state that are not its own (/etc/anchormesh-other); logs — the units of the product.
Containers (one bridge network with fixed addresses, the internet for the package feeds):
  1 cluster   anchors a1 (`install-anchor --init`) and a2 (`--join`) on clean systemd nodes (tests/stand); site s1 —
              Debian (agent/install.sh, systemd unit), site w — OpenWrt 25.12 stand firmware (tests/stand-openwrt, procd)
              with the .apk package; both sites reach both anchors (health ok).
  2 backup    `anchormesh backup` on a2: the archive 0600, the keys inside, `restore --check` green.
  3 restore   a2 destroyed (container removed); a NEW clean container with the same address: product source,
              `anchormesh restore`, `install-anchor` again (the state is there: up with the saved options), confirm
              from a new ssh session; the same key and carrier address; verify green (except board/board, container);
              a1 has a fresh handshake with a2, both sites reach a2 again (health ok, ping of its carrier address).
  4 logs      `anchormesh logs` on a1 shows the journal of serve (admitted members), on w — logread of the agent.
  5 uninstall site s1 (Debian), site w (OpenWrt, the package through apk), anchor a2 (the core bundle of up):
              UNINSTALL OK, no unit/service, no nft table, no carrier/link interface, no route over them, no state, no
              product and commands; the default route and sshd stay — a NEW ssh session logs in (dropbear on w: the
              WAN address and the default route stay); a1 knows them as left (tombstones); the watchdog config of
              a2 stays (never removed).
Exit 0 — all PASS.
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
import anchor_core as ac  # noqa: E402
import anchor_join as aj  # noqa: E402
import anchor_ops as aops  # noqa: E402
import anchor_version as av  # noqa: E402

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


def refused(fn, code):
    try:
        fn()
    except aj.JoinError as e:
        return e.code == code
    return False


# ------------------------------------------------------------------------------------------------ offline
ac.setup_locale({})
W = tempfile.mkdtemp(prefix="am-ops-")
aj.apply_wg = lambda st, via=None: []
st = aj.State(os.path.join(W, "etc", "anchormesh"))
aj.init(st, "anchor-a", "203.0.113.10:51820", "203.0.113.10:7946", "10.66.0.0/24", "am0", 51820)
os.symlink("/etc/passwd", st.p("planted-link"))
open(st.p("x.tmp"), "w").write("temp")
with st.locked():
    pass
bk = os.path.join(W, "a.tgz")
path, man = aops.backup(st, bk, log=lambda m: None)
tf = tarfile.open(bk)
names = tf.getnames()
check("0 backup: MANIFEST.json + state/ only; no lock, no temp file, no link followed",
      names[0] == "MANIFEST.json" and all(n.startswith("state/") for n in names[1:]) and "state/cluster.json" in names
      and not {"state/lock", "state/x.tmp", "state/planted-link"} & set(names), names)
check("0 backup: the file 0600, the secrets named (wg.key, cluster.key), every file with sha256",
      os.stat(bk).st_mode & 0o777 == 0o600 and man["secrets"] == ["cluster.key", "wg.key"]
      and len(man["files"]) == len(names) - 1 and man["format"] == aops.FORMAT and man["name"] == "anchor-a")
check("0 backup: never over an existing file (backup_exists)",
      refused(lambda: aops.backup(st, bk, log=lambda m: None), "backup_exists"))
m2, _ = aops.restore(aj.State(os.path.join(W, "nowhere")), bk, check_only=True, log=lambda m: None)
check("0 restore --check: green, nothing written", m2["name"] == "anchor-a" and not os.path.exists(os.path.join(W, "nowhere")))
dst = aj.State(os.path.join(W, "clean", "anchormesh"))
aops.restore(dst, bk, log=lambda m: None)
same = all(open(st.p(f["path"]), "rb").read() == open(dst.p(f["path"]), "rb").read() for f in man["files"])
modes = {os.stat(dst.p(f["path"])).st_mode & 0o777 for f in man["files"]}
check("0 restore into a clean directory: every file byte for byte, directory 0700, files 0600, the state loads",
      same and modes == {0o600} and os.stat(dst.dir).st_mode & 0o777 == 0o700 and dst.load().name == "anchor-a"
      and dst.self_member()["public_key"] == st.self_member()["public_key"])
check("0 restore over a state: refused (restore_exists)", refused(lambda: aops.restore(dst, bk, log=lambda m: None), "restore_exists"))
aops.services_running = lambda: []   # the host's own services are not asked
_, aside = aops.restore(dst, bk, force=True, log=lambda m: None)
check("0 restore --force: the state that was there kept aside with its keys",
      aside and os.path.isfile(os.path.join(aside, "wg.key")) and dst.load().name == "anchor-a")


def forged(edit=None, extra=None, man_edit=None):
    raw = {}
    with tarfile.open(bk) as t:
        for m in t.getmembers():
            raw[m.name] = t.extractfile(m).read()
    mf = json.loads(raw["MANIFEST.json"])
    if edit:
        edit(raw, mf)
    if man_edit:
        man_edit(mf)
    raw["MANIFEST.json"] = json.dumps(mf).encode()
    p = os.path.join(W, f"forged-{len(os.listdir(W))}.tgz")
    with tarfile.open(p, "w:gz") as t:
        for n, b in raw.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
        for ti in extra or []:
            t.addfile(ti, io.BytesIO(b"x" * ti.size) if ti.isreg() else None)
    return p


def bump_state(raw, mf):
    c = json.loads(raw["state/cluster.json"])
    c["v"] = av.STATE + 1
    c["product"] = "99.0.0"
    raw["state/cluster.json"] = json.dumps(c).encode()
    next(f for f in mf["files"] if f["path"] == "cluster.json")["sha256"] = aops.sha(raw["state/cluster.json"])


def other_node(raw, mf):
    c = json.loads(raw["state/cluster.json"])
    c["self"] = "someone-else"
    raw["state/cluster.json"] = json.dumps(c).encode()
    next(f for f in mf["files"] if f["path"] == "cluster.json")["sha256"] = aops.sha(raw["state/cluster.json"])


def nokey(raw, mf):
    raw.pop("state/wg.key")
    mf["files"] = [f for f in mf["files"] if f["path"] != "wg.key"]


def flip(raw, mf):
    raw["state/wg.key"] = raw["state/wg.key"][:-2] + b"A\n"


trav = tarfile.TarInfo("state/../../etc/cron.d/x")
trav.size = 1
lnk = tarfile.TarInfo("state/link")
lnk.type, lnk.linkname = tarfile.SYMTYPE, "/etc/shadow"
cases = [("a changed byte (sha256)", forged(flip), "restore_bad"),
         ("a path out of the state (../)", forged(extra=[trav]), "restore_bad"),
         ("a link member", forged(extra=[lnk]), "restore_bad"),
         ("a backup format of a newer build", forged(man_edit=lambda m: m.update(v=aops.FORMAT_V + 1)), "restore_format"),
         ("a state format of a newer build", forged(bump_state), "state_newer"),
         ("cluster.json of another node", forged(other_node), "restore_bad"),
         ("no wg.key (a copy that cannot bring the node back)", forged(nokey), "restore_bad"),
         ("a name of the manifest outside the name rules", forged(man_edit=lambda m: m.update(name="../../x")), "restore_bad")]
for label, p, code in cases:
    t = aj.State(os.path.join(W, "refused", label.replace(" ", "_")))
    check(f"0 restore refused, nothing written: {label} ({code})",
          refused(lambda: aops.restore(t, p, log=lambda m: None), code) and not os.path.exists(t.dir))

# uninstall guards (no system command runs: stubbed)
calls = []
aops.run = lambda *a, **k: calls.append(a) or subprocess.CompletedProcess(a, 1, "", "")
aops.systemd = lambda: False
aops.pkg_installed = lambda: None
git_tree = os.path.join(W, "src")
for d in ("bin", "lib", ".git"):
    os.makedirs(os.path.join(git_tree, d))
open(os.path.join(git_tree, "bin", "anchormesh"), "w").close()
open(os.path.join(git_tree, "lib", "anchor_join.py"), "w").close()
inst = os.path.join(W, "opt", "anchormesh")
shutil.copytree(git_tree, inst, ignore=shutil.ignore_patterns(".git"))
check("0 uninstall: a source checkout (.git) and system directories are never removed; an installed copy is",
      not aops.product_removable(git_tree) and not aops.product_removable("/usr") and not aops.product_removable("/opt")
      and aops.product_removable(inst))
# install-anchor copies the whole source tree (without .git, __pycache__, dist): every top-level entry of it is a
# product entry - a file added to the tree and not listed here would stay after `uninstall` (found 20.12.2026)
tree = {f for f in os.listdir(ROOT) if f not in (".git", "__pycache__", "dist")}
check("0 uninstall: install-anchor copies the whole tree - every top-level entry of it is a product entry",
      not (tree - aops.PRODUCT_ENTRIES), sorted(tree - aops.PRODUCT_ENTRIES))
base = os.path.join(W, "u", "anchormesh")
for d in (base, base + ".left-123", base + ".before-restore-5", base + "-other", base + ".left-x"):
    os.makedirs(d)
for k, v in {"UNITS": os.path.join(W, "u", "units"), "INIT": os.path.join(W, "u", "init"),
             "RC_LINK": os.path.join(W, "u", "rc"), "KEEP": os.path.join(W, "u", "keep"), "LINKS": (),
             "CORE_DIR": os.path.join(W, "u", "core"), "CORE_REMOVE": os.path.join(W, "u", "remove.sh"),
             "BACKUP_DIR": os.path.join(W, "u", "backups"), "PRODUCT": git_tree}.items():
    setattr(aops, k, v)
aops.leftovers = lambda *a, **k: []
done, rest = aops.uninstall(aj.State(base), log=lambda m: None)
left = sorted(os.listdir(os.path.join(W, "u")))
check("0 uninstall: the state and its own siblings (.left-N, .before-restore-N) removed; others stay; the checkout stays",
      left == ["anchormesh-other", "anchormesh.left-x"] and os.path.isdir(git_tree), left)
argv = aops.logs(aj.State(os.path.join(W, "nowhere")), show=True)
check("0 logs: journalctl of the units anchormesh-*, anchor-*, wg-quick@<carrier> (systemd)",
      argv[:2] == ["journalctl", "--no-pager"] and "anchormesh-*" in argv and "wg-quick@am0.service" in argv
      if shutil.which("journalctl") else argv[0] in ("logread", "sh"), argv)
import importlib  # noqa: E402
importlib.reload(aops)   # the containers use the real module (and the CLI)

# ------------------------------------------------------------------------------------------------ containers
D = None
if os.environ.get("AGENT_DOCKER", "1") != "0":
    for d in (["docker"], ["sudo", "-n", "docker"]):
        if shutil.which(d[-1]) and run(d + ["info"]).returncode == 0:
            D = d
            break
ARCH = {"aarch64": "arm64", "x86_64": "amd64"}.get(os.uname().machine, os.uname().machine)
OWRT_ARCH = "aarch64_generic" if ARCH == "arm64" else "x86_64"
FW = "25.12.5"
ART = os.environ.get("ART", os.path.expanduser(f"~/.cache/anchor-core/stand-artifacts-{ARCH}"))
if not os.path.isdir(ART):
    ART = os.path.expanduser("~/.cache/anchor-core/artifacts")
WB = os.environ.get("WB", "/usr/local/lib/witness-board/witness-board")
TAG = f"amops{os.getpid()}"
NET = f"{TAG}-net"
SUB = os.environ.get("OPS_SUBNET", "172.31.231")
IP = {"a1": f"{SUB}.11", "a2": f"{SUB}.12", "s1": f"{SUB}.21", "w1": f"{SUB}.22"}
PUB = "93.184.216.34"
AM = "/opt/anchormesh/bin/anchormesh"
CIDR = "10.79.0.0/24"
LAN = {"s1": "192.168.91", "w1": "192.168.92"}


def dk(*a, timeout=180, inp=None):
    return subprocess.run(D + list(a), capture_output=True, text=True, timeout=timeout, input=inp)


def ex(c, cmd, timeout=180):
    try:
        return dk("exec", f"{TAG}-{c}", "sh", "-c", cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")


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


def ssh(ip, cmd, timeout=30):
    try:
        return run(["ssh", "-F", os.path.join(W, "ssh_config"), ip, cmd], timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")


def verify_bad(out):
    return sorted({ln.split()[1].rstrip(":") for ln in out.splitlines() if ln.startswith("FAIL")} - {"board/board"})


def start_anchor_box(c, pub):
    r = dk("run", "-d", "--name", f"{TAG}-{c}", "--hostname", c, "--network", NET, "--ip", IP[c],
           "--add-host", f"a1.stand.test:{IP['a1']}", "--add-host", f"a2.stand.test:{IP['a2']}",
           "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
           "--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined", "--cgroupns=private",
           "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp",
           "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
           "--sysctl", "net.ipv4.conf.all.src_valid_mark=1", "-e", f"STAND_PUBKEY={pub}", "anchormesh-core-stand:noble")
    ex(c, "for i in $(seq 1 30); do systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 1; done;"
          "mkdir -p /var/cache/anchormesh/artifacts /usr/local/lib/witness-board /usr/local/lib/systemd")
    dk("cp", CORE, f"{TAG}-{c}:/usr/src/amsrc")
    if c in ("a1", "a2"):
        for f in os.listdir(ART):
            if f.endswith("-" + ARCH):
                dk("cp", os.path.join(ART, f), f"{TAG}-{c}:/var/cache/anchormesh/artifacts/")
        dk("cp", WB, f"{TAG}-{c}:/usr/local/lib/witness-board/witness-board")
        for u in ("witness-board.socket", "witness-board.service"):
            dk("cp", os.path.join(os.path.dirname(WB), "..", "systemd", u), f"{TAG}-{c}:/usr/local/lib/systemd/{u}")
    until(lambda: ssh(IP[c], "true", 15).returncode == 0, 40)
    return r


def install_anchor(c, args, label):
    r = ex(c, f"sh /usr/src/amsrc/bin/install-anchor {args} --watchdog softdog --artifacts /var/cache/anchormesh/artifacts"
              f" --wb /usr/local/lib/witness-board/witness-board", timeout=900)
    out = r.stdout + r.stderr
    open(os.path.join(W, f"install-{c}-{label}.log"), "w").write(out)
    bad = verify_bad(out)
    check(f"{label} {c}: install-anchor done, verify green except board/board (container)",
          "== install-anchor: 6 verify" in out and "APPLY OK" in out and not bad, f"bad={bad}\n" + out[-2000:])
    s = ssh(IP[c], f"{AM} confirm", 60)
    check(f"{label} {c}: confirm from a new ssh session disarms the access safeguard",
          ex(c, "systemctl is-active -q anchor-access-rollback.timer").returncode != 0, s.stdout + s.stderr)
    return out


def me(c):
    cl = jload(c, "/etc/anchormesh/cluster.json") or {}
    m = next((x for x in cl.get("members", []) if x.get("name") == cl.get("self")), {})
    return {"key": m.get("public_key"), "address": m.get("address"),
            "anchors": {x["name"]: x["address"].split("/")[0] for x in cl.get("members", []) if x.get("role") == "anchor"}}


def health_ok(c):
    return (jload(c, "/etc/anchormesh/health.json") or {}).get("state") == "ok"


def handshake_age(c, key):
    now = int(ex(c, "date +%s").stdout.strip() or 0)
    best = 0
    for ln in ex(c, "wg show all latest-handshakes").stdout.splitlines():
        f = ln.split("\t")
        if len(f) == 3 and f[1] == key and f[2].isdigit():
            best = max(best, int(f[2]))
    return now - best if best else None


def defroute(c):
    """'default via GW dev IF' (busybox ip prints no 'proto static' once ip-full is gone)."""
    f = ex(c, "ip route show default").stdout.split()
    return " ".join(f[:5]) if len(f) >= 5 else ""


def tomb(c, name):
    cl = jload(c, "/etc/anchormesh/cluster.json") or {}
    return [t for t in cl.get("tombstones", []) if t.get("name") == name]


def traces(c, openwrt=False):
    """What of anchormesh is on a node (the test's own view, independent of the product's leftover check)."""
    cmd = ("nft list tables 2>/dev/null | grep -E 'anchormesh|anchor_core';"
           "ip -o link show | grep -oE ' am0[a-z0-9]*' ;"
           "ip route show table all | grep -E 'dev am0' ;"
           "ls -d /etc/anchormesh /etc/anchormesh.* /etc/anchor-core /usr/lib/anchormesh /opt/anchormesh /usr/bin/anchormesh"
           " /usr/bin/anchor-flow /usr/local/lib/anchor-core 2>/dev/null;")
    if openwrt:
        cmd += ("ls /etc/init.d/anchormesh-agent /etc/rc.d/S95anchormesh-agent /lib/upgrade/keep.d/anchormesh 2>/dev/null;"
                "uci show firewall 2>/dev/null | grep -i anchormesh | head -3; pgrep -f '[a]nchormesh agent';"
                "apk info -e anchormesh 2>/dev/null")
    else:
        cmd += ("ls /etc/systemd/system | grep -E '^(anchormesh|anchor-)' | grep -v softdog;"
                "systemctl list-units --all --plain --no-legend 'anchormesh*' 'anchor-*' 'wg-quick@*' 2>/dev/null"
                " | grep -v -E 'not-found|softdog| inactive +dead ';"   # a unit still referenced in memory, no file: gone at a reboot
                "id anchormesh 2>/dev/null; pgrep -x babeld")
    return [x for x in ex(c, cmd).stdout.splitlines() if x.strip()]


if D is None:
    print("SKIP containers: no docker (or AGENT_DOCKER=0)")
elif not (os.path.isfile(WB) and os.path.isdir(ART)):
    print(f"SKIP containers: no artifacts {ART} or board code {WB}")
else:
    started = []
    try:
        r = dk("build", "-q", "-t", "anchormesh-core-stand:noble", os.path.join(ROOT, "tests", "stand"), timeout=900)
        check("1 anchor stand image", r.returncode == 0, r.stderr)
        img_w = f"anchormesh-fw-stand:{FW}"
        r = dk("build", "-q", "--platform", f"linux/{OWRT_ARCH}", "--build-arg", f"BASE=openwrt/rootfs:{OWRT_ARCH}-{FW}",
               "-t", img_w, os.path.join(ROOT, "tests", "stand-openwrt"), timeout=600)
        check("1 OpenWrt stand firmware image", r.returncode == 0, r.stderr)
        DIST = os.path.join(W, "dist")
        r = run([sys.executable, os.path.join(ROOT, "packaging", "openwrt", "build-pkg"), "--out", DIST, "--format", "apk"])
        APK = os.path.join(DIST, f"anchormesh-{av.VERSION}-r1.apk")
        check("1 build-pkg: the .apk", r.returncode == 0 and os.path.isfile(APK), r.stdout + r.stderr)
        r = dk("network", "create", "--subnet", f"{SUB}.0/24", NET)
        check(f"1 network {SUB}.0/24", r.returncode == 0, r.stderr)
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ops-test", "-f", os.path.join(W, "admin")])
        pub = open(os.path.join(W, "admin.pub")).read().strip()
        open(os.path.join(W, "ssh_config"), "w").write(
            f"Host *\n  User root\n  StrictHostKeyChecking no\n  UserKnownHostsFile {W}/known_hosts\n"
            f"  IdentityFile {W}/admin\n  IdentitiesOnly yes\n  BatchMode yes\n  ConnectTimeout 5\n")
        CORE = os.path.join(W, "core")
        shutil.copytree(ROOT, CORE, ignore=shutil.ignore_patterns(".git", "__pycache__", "dist"))
        m = json.load(open(os.path.join(CORE, "artifacts.json")))
        import hashlib  # noqa: E402
        for n in ("wstunnel", "gatus"):
            a = m["artifacts"][n]
            if a["arch"] != ARCH:
                a["arch"] = ARCH
                a["sha256"] = hashlib.sha256(open(f"{ART}/{n}-{a['version']}-{ARCH}", "rb").read()).hexdigest()
        json.dump(m, open(os.path.join(CORE, "artifacts.json"), "w"), indent=1)

        # ---- 1 cluster
        for c in ("a1", "a2", "s1"):
            start_anchor_box(c, pub)
            started.append(c)
        install_anchor("a1", f"--init --name a1 --host a1.stand.test --public-ipv4 {PUB} --endpoint {IP['a1']}:51820 --cidr {CIDR}", "1")
        tok = ex("a1", f"{AM} token anchor --name a2 --ttl 30m").stdout.strip().splitlines()
        install_anchor("a2", f"--join '{tok[0] if tok else ''}' --name a2 --host a2.stand.test --public-ipv4 {PUB} "
                             f"--endpoint {IP['a2']}:51820", "1")
        # site s1: Debian with systemd, the agent of agent/install.sh
        r = ex("s1", "apt-get -qq update >/dev/null && apt-get -qq install -y --no-install-recommends wireguard-tools nftables"
                     " babeld iputils-ping >/dev/null 2>&1 && sh /usr/src/amsrc/agent/install.sh"
                     f" && ip link add lan0 type dummy && ip addr add {LAN['s1']}.1/24 dev lan0 && ip link set lan0 up", 600)
        check("1 s1: agent installed (systemd unit), LAN on lan0", r.returncode == 0 and
              ex("s1", "systemctl is-enabled -q anchormesh-agent").returncode == 0, r.stdout + r.stderr)
        t = ex("a1", f"{AM} token site --name s1 --prefix {LAN['s1']}.0/24 --ttl 30m").stdout.strip().splitlines()
        r = ex("s1", f"anchormesh join '{t[0] if t else ''}' --name s1 --prefix {LAN['s1']}.0/24 && systemctl start anchormesh-agent", 120)
        check("1 s1: joins by a site token, the agent service runs", r.returncode == 0, r.stdout + r.stderr)
        # site w: OpenWrt 25.12, the package
        r = dk("run", "-d", "--name", f"{TAG}-w1", "--hostname", "site-w", "--network", NET, "--ip", IP["w1"],
               "--add-host", f"a1.stand.test:{IP['a1']}", "--add-host", f"a2.stand.test:{IP['a2']}",
               "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--sysctl", "net.ipv4.ip_forward=1",
               "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "--platform", f"linux/{OWRT_ARCH}", img_w)
        started.append("w1")
        check("1 w1: router booted (procd PID 1)", r.returncode == 0 and until(
            lambda: ex("w1", "ubus call system board >/dev/null && ip -4 addr show eth0 | grep -q inet").returncode == 0, 60), r.stderr)
        ex("w1", f"uci set network.lan.ipaddr={LAN['w1']}.1 && uci commit network && /etc/init.d/network reload")
        until(lambda: f"{LAN['w1']}.1/24" in ex("w1", "ip -4 addr show br-lan").stdout, 30)
        dk("cp", APK, f"{TAG}-w1:/tmp/")
        r = ex("w1", f"apk update >/dev/null && apk add --allow-untrusted /tmp/{os.path.basename(APK)}", 600)
        check("1 w1: the package installs with its dependencies", r.returncode == 0, r.stdout[-1200:] + r.stderr[-1200:])
        t = ex("a1", f"{AM} token site --name w1 --prefix {LAN['w1']}.0/24 --ttl 30m").stdout.strip().splitlines()
        r = ex("w1", f"anchormesh join '{t[0] if t else ''}' --name w1 --prefix {LAN['w1']}.0/24 && /etc/init.d/anchormesh-agent start", 120)
        check("1 w1: joins by a site token, the procd service runs", r.returncode == 0, r.stdout + r.stderr)
        for s in ("s1", "w1"):
            check(f"1 {s}: health ok — both anchors reached", until(lambda: health_ok(s), 150, 3),
                  ex(s, "cat /etc/anchormesh/health.json").stdout)
        before = me("a2")

        # ---- 2 backup
        r = ex("a2", f"{AM} backup /root/a2-state.tgz")
        check("2 a2: anchormesh backup — written, the secrets named",
              r.returncode == 0 and "wg.key" in r.stdout and "cluster.key" in r.stdout, r.stdout + r.stderr)
        check("2 a2: the archive 0600, root", ex("a2", "stat -c '%a %U' /root/a2-state.tgz").stdout.strip() == "600 root")
        r = ex("a2", f"{AM} restore --check /root/a2-state.tgz")
        check("2 a2: restore --check green", r.returncode == 0, r.stdout + r.stderr)
        dk("cp", f"{TAG}-a2:/root/a2-state.tgz", os.path.join(W, "a2-state.tgz"))

        # ---- 3 a2 destroyed, a clean node restored
        dk("rm", "-f", f"{TAG}-a2")
        start_anchor_box("a2", pub)
        check("3 new a2: a clean node — no state, no core, no product",
              ex("a2", "test ! -e /etc/anchormesh && test ! -e /etc/anchor-core && test ! -e /opt/anchormesh").returncode == 0)
        dk("cp", os.path.join(W, "a2-state.tgz"), f"{TAG}-a2:/root/a2-state.tgz")
        r = ex("a2", "python3 /usr/src/amsrc/bin/anchormesh restore /root/a2-state.tgz")
        check("3 new a2: anchormesh restore — the state in place, the next step named (up)",
              r.returncode == 0 and "anchormesh up" in r.stdout, r.stdout + r.stderr)
        check("3 new a2: state 0700, files 0600",
              ex("a2", "stat -c %a /etc/anchormesh; find /etc/anchormesh -type f -perm /077 | wc -l").stdout.split() == ["700", "0"])
        install_anchor("a2", "", "3")
        after = me("a2")
        check("3 new a2: the same WireGuard key and carrier address as before",
              after["key"] == before["key"] and after["address"] == before["address"] and after["key"], (before, after))
        check("3 a1: a fresh handshake with the restored a2",
              until(lambda: (handshake_age("a1", after["key"]) or 999) < 60, 90, 3), ex("a1", "wg show all").stdout)
        for s in ("s1", "w1"):
            addr = me(s)["anchors"].get("a2", "")
            check(f"3 {s}: a fresh handshake with the restored a2 and a ping of its carrier address {addr}",
                  until(lambda: (handshake_age(s, after["key"]) or 999) < 60
                        and ex(s, f"ping -c 1 -W 2 {addr} >/dev/null").returncode == 0, 150, 3),
                  ex(s, "wg show all; cat /etc/anchormesh/health.json").stdout)
            check(f"3 {s}: health ok — both anchors", until(lambda: health_ok(s), 120, 3))
        r = ex("a2", f"{AM} status")
        check("3 a2: status lists a1, s1, w1", all(f"\n{n} " in "\n" + r.stdout for n in ("a1", "s1", "w1")), r.stdout)

        # ---- 4 logs
        r = ex("a1", f"{AM} logs -n 400")
        check("4 a1: anchormesh logs — the journal of serve (anchormesh-serve) with admissions",
              r.returncode == 0 and "anchormesh-serve" in r.stdout, r.stdout[-800:])
        r = ex("w1", "anchormesh logs -n 200")
        check("4 w1: anchormesh logs — logread of the agent (tag anchormesh-agent-run)",
              r.returncode == 0 and "anchormesh" in r.stdout, r.stdout[-800:] + ex("w1", "logread | tail -20").stdout)

        # ---- 5 uninstall
        for s, ow in (("s1", False), ("w1", True)):
            gw = defroute(s)
            r = ex(s, "anchormesh uninstall", 300)
            open(os.path.join(W, f"uninstall-{s}.log"), "w").write(r.stdout + r.stderr)
            check(f"5 {s}: anchormesh uninstall — UNINSTALL OK (exit 0)", r.returncode == 0 and "UNINSTALL OK" in r.stdout,
                  r.stdout[-1500:] + r.stderr[-800:])
            tr = traces(s, openwrt=ow)
            check(f"5 {s}: no trace — units/services, nft tables, interfaces, routes, state, product, commands", not tr, tr)
            check(f"5 {s}: the default route stays ({gw})", gw and defroute(s) == gw, ex(s, "ip route").stdout)
            if not ow:
                check(f"5 {s}: management kept — a NEW ssh session logs in", ssh(IP[s], "echo in").stdout.strip() == "in")
            else:
                check(f"5 {s}: management kept — the WAN address stays, the router answers (ping from s1)",
                      ex("s1", f"ping -c 2 -W 2 {IP[s]} >/dev/null").returncode == 0
                      and f"{IP[s]}/" in ex(s, "ip -4 addr show eth0").stdout)
                check(f"5 {s}: the packages the product pulled in stay (wireguard-tools, ip-full, python3-light), named",
                      ex(s, "apk info -e wireguard-tools ip-full python3-light >/dev/null").returncode == 0
                      and "wireguard-tools" in r.stdout, r.stdout[-600:])
                check(f"5 {s}: the fw4 filter is valid after the zone is gone (fw4 check)",
                      ex(s, "fw4 check >/dev/null 2>&1 || fw4 -q print >/dev/null").returncode == 0)
            check(f"5 a1: {s} is known as left (tombstone)", until(lambda: bool(tomb("a1", s)), 60, 3), jload("a1", "/etc/anchormesh/cluster.json"))
        gw = defroute("a2")
        r = ex("a2", f"{AM} uninstall", 600)
        open(os.path.join(W, "uninstall-a2.log"), "w").write(r.stdout + r.stderr)
        check("5 a2: anchormesh uninstall — the core bundle of up removed, UNINSTALL OK (exit 0)",
              r.returncode == 0 and "UNINSTALL OK" in r.stdout, r.stdout[-2000:] + r.stderr[-800:])
        tr = traces("a2")
        check("5 a2: no trace — units, nft tables, interfaces, routes, /etc/anchor-core, the serve user, state, product", not tr, tr)
        check(f"5 a2: the default route stays ({gw})", gw and defroute("a2") == gw)
        check("5 a2: management kept — a NEW ssh session logs in", ssh(IP["a2"], "echo in").stdout.strip() == "in")
        check("5 a2: the watchdog config stays (never removed)",
              ex("a2", "ls /etc/systemd/system.conf.d/ /etc/sysctl.d/ 2>/dev/null | grep -qE 'watchdog|panic'").returncode == 0,
              ex("a2", "ls /etc/systemd/system.conf.d/ /etc/sysctl.d/").stdout)
        check("5 a2: the source copy of the admin stays (/usr/src/amsrc)", ex("a2", "test -d /usr/src/amsrc").returncode == 0)
        check("5 a1: a2 is known as left (tombstone)", until(lambda: bool(tomb("a1", "a2")), 60, 3))
        r = ex("a1", f"{AM} status")
        check("5 a1: status — the cluster is a1 alone", not any(f"\n{n} " in "\n" + r.stdout for n in ("a2", "s1", "w1")), r.stdout)
    finally:
        if os.environ.get("KEEP") != "1":
            for c in started:
                dk("rm", "-f", f"{TAG}-{c}")
            dk("network", "rm", NET)

print(f"\n{'OK' if not fails else 'FAILED'}: {len(fails)} failed (work dir {W})")
sys.exit(1 if fails else 0)
