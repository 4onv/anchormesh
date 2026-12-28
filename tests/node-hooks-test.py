#!/usr/bin/env python3
"""Node phases of plugins (CONTRACT §3): `preflight.d` run by anchor-preflight from the bundle and `remove.d`.
Synthetic row examples/node.example.json, fake secrets/artifacts, a node-root stand in a temp dir, a fake `ss` —
no real hosts, nothing outside the temp dir is touched.

1. anchor-preflight of a rendered bundle on an empty stand root: exit 0, the sni-split hook runs (stand -> skip).
2. A failing preflight.d hook of a plugin: its exit code is the preflight code, the node root is not changed,
   later hooks do not run.
3. sni-split 10-port-443 on a "node" (ANCHOR_ROOT empty, fake ss): :443 held by another process -> exit 5 with the
   backend and the listener in stderr; held by nginx -> 0 and the ok message; free -> 0; a bundle without the split
   (DOOR_SPLIT absent) -> 0 silently. Messages come from the bundle catalog (messages.sh, function M).
4. sni-split remove.d: removes only the stream file under ANCHOR_ROOT.
5. remove.sh runs remove.d hooks of the installed plugins before the core reloads nginx (order in the script).
6. The install hook of join-service (10-serve) on a stand - fake systemctl/journalctl in PATH, the state directory, the
   product file and the node root in the temp dir: the directory is made when the node has none; the service is not
   started without the product or without the cluster state (the unit disabled, a message, exit 0); started when both
   are there and it does not run (the fingerprint of its code written down); not restarted when nothing of it changed
   (ANCHOR_CHANGED names other planes); restarted when its unit file, its code or the owner of the state directory
   changed; a start that fails - exit 1 with the journal; the texts come from the catalog of a rendered bundle.
7. apply.sh: a failed hook of a plugin stops the hooks of that plugin only, the other plugins run theirs, the apply
   ends with an error naming the plugin (no "APPLY OK", the pending list kept); without a failure - "APPLY OK".
Root (euid 0 or sudo -n) for the owner checks; without it the hook runs as the current user and that check is skipped.
Run: python3 tests/node-hooks-test.py   (exit 0 — all PASS)."""
import atexit
import copy
import grp
import hashlib
import json
import os
import pwd
import shutil
import stat
import subprocess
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


TMP = tempfile.mkdtemp(prefix="node-hooks-test-")
SUDO = []
if os.geteuid() != 0 and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
    SUDO = ["sudo", "-n"]   # root for the owner checks (sections 6, 7)


def cleanup():
    if SUDO:
        subprocess.run(SUDO + ["rm", "-rf", TMP])
    shutil.rmtree(TMP, ignore_errors=True)


atexit.register(cleanup)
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
    ac.render(row, SDIR, TMP, plugins, out, DUMMY)
    return out


def tree(d):
    return sorted(os.path.relpath(os.path.join(a, f), d) for a, _, fs in os.walk(d) for f in fs)


def run(argv, **env):
    return subprocess.run(argv, capture_output=True, text=True, env=dict(os.environ, **env), timeout=60)


B = render(ROW)
HOOK = os.path.join(B, "plugins", "sni-split", "hooks", "preflight.d", "10-port-443")
check("bundle: sni-split preflight hook shipped and executable", os.access(HOOK, os.X_OK))

# 1. preflight on an empty stand root
stand = os.path.join(TMP, "root")   # the board of board.managed_by is there and knows the eye tokens
os.makedirs(os.path.join(stand, "etc/systemd/system"))
os.makedirs(os.path.join(stand, "etc/witness-board"))
open(os.path.join(stand, "etc/systemd/system/witness-board.socket"), "w").write("[Socket]\n")
json.dump({"tokens": {hashlib.sha256(t.encode()).hexdigest(): {"name": t} for t in ("w", "r")}},
          open(os.path.join(stand, "etc/witness-board/tokens.json"), "w"))
STAND0 = tree(stand)
r = run(["bash", os.path.join(B, "anchor-preflight"), B], ANCHOR_ROOT=stand)
check("preflight: empty stand root — exit 0", r.returncode == 0, r.stdout + r.stderr)
check("preflight: stand root untouched", tree(stand) == STAND0, str(tree(stand)))

# 2. a failing plugin hook stops preflight with its code
B2 = os.path.join(TMP, "b-fail")
shutil.copytree(B, B2)
pd = os.path.join(B2, "plugins", "zz-demo", "hooks", "preflight.d")
os.makedirs(pd)
for name, body in (("10-fail", "echo demo-refuses >&2; exit 7\n"), ("20-after", f"touch {TMP}/after-ran\n")):
    p = os.path.join(pd, name)
    open(p, "w").write("#!/usr/bin/env bash\n" + body)
    os.chmod(p, 0o755)
r = run(["bash", os.path.join(B2, "anchor-preflight"), B2], ANCHOR_ROOT=stand)
check("preflight: failing plugin hook — its exit code (7)", r.returncode == 7 and "demo-refuses" in r.stderr,
      (r.returncode, r.stderr))
check("preflight: later hooks do not run, no 'ok'", not os.path.exists(f"{TMP}/after-ran") and "[preflight] ok" not in r.stdout)
check("preflight: stand root still untouched", tree(stand) == STAND0, str(tree(stand)))

# 3. sni-split 10-port-443 with a fake ss (node mode: ANCHOR_ROOT empty)
fake = os.path.join(TMP, "fakebin")
os.makedirs(fake)
SS = os.path.join(fake, "ss")


def fake_ss(text):
    open(SS, "w").write("#!/bin/sh\ncat <<'EOF'\n" + text + "EOF\n" if text else "#!/bin/sh\nexit 0\n")
    os.chmod(SS, os.stat(SS).st_mode | stat.S_IEXEC)


def hook(bundle):
    return run([os.path.join(bundle, "plugins", "sni-split", "hooks", "preflight.d", "10-port-443")],
               ANCHOR_BUNDLE=bundle, ANCHOR_ROOT="", ANCHOR_MESSAGES=os.path.join(bundle, "messages.sh"),
               PATH=fake + ":" + os.environ["PATH"])


fake_ss('LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("other-tls",pid=101,fd=3))\n')
r = hook(B)
check("10-port-443: :443 held by another process — exit 5, backend and listener named",
      r.returncode == 5 and "127.0.0.1:8446" in r.stderr and "other-tls" in r.stderr, (r.returncode, r.stderr))
fake_ss('LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=7,fd=6))\n')
r = hook(B)
check("10-port-443: :443 held by nginx — exit 0, ok message from the catalog",
      r.returncode == 0 and "127.0.0.1:8446" in r.stdout and "door.sni_split" in r.stdout, (r.returncode, r.stdout, r.stderr))
fake_ss("")
r = hook(B)
check("10-port-443: :443 free — exit 0", r.returncode == 0, r.stderr)
row_nosplit = copy.deepcopy(ROW)
del row_nosplit["door"]
B3 = render(row_nosplit)
fake_ss('LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("other-tls",pid=101,fd=3))\n')
r = hook(B3)
check("10-port-443: bundle without the split — exit 0 silently", r.returncode == 0 and not r.stdout and not r.stderr,
      (r.returncode, r.stdout, r.stderr))
check("bundle without the split: no libnginx-mod-stream in packages.list",
      "libnginx-mod-stream" not in open(os.path.join(B3, "packages.list")).read())

# 4. remove.d of sni-split
rr = os.path.join(TMP, "rm-root")
os.makedirs(os.path.join(rr, "etc/nginx/modules-enabled"))
for f in ("99-anchor-core-stream.conf", "50-mod-stream.conf"):
    open(os.path.join(rr, "etc/nginx/modules-enabled", f), "w").write("x\n")
r = run([os.path.join(B, "plugins", "sni-split", "hooks", "remove.d", "10-stream")], ANCHOR_ROOT=rr)
left = sorted(os.listdir(os.path.join(rr, "etc/nginx/modules-enabled")))
check("remove.d: only the stream file removed", r.returncode == 0 and left == ["50-mod-stream.conf"], (r.returncode, left))

# 5. remove.sh order: plugin remove.d hooks before the nginx reload of the core
rs = open(os.path.join(ROOT, "node", "remove.sh"), encoding="utf-8").read()
check("remove.sh: remove.d hooks run before nginx reload", 0 <= rs.find("hooks/remove.d") < rs.find("systemctl reload nginx"))

# 6. the install hook of join-service on a stand
HOOK_I = os.path.join(ROOT, "plugins", "join-service", "hooks", "install.d", "10-serve")
ROOTED = bool(SUDO) or os.geteuid() == 0
me = pwd.getpwuid(os.getuid())
users = [u.pw_name for u in pwd.getpwall() if u.pw_uid != 0 and grp.getgrgid(u.pw_gid).gr_name == u.pw_name]
U = ("daemon" if "daemon" in users else users[0]) if (ROOTED and users) else \
    (me.pw_name if grp.getgrgid(me.pw_gid).gr_name == me.pw_name else None)   # `U:U` of the hook
if not shutil.which("jq") or U is None:
    print(f"SKIP 6 join-service install hook: {'no jq' if not shutil.which('jq') else 'no user with a group of the same name'}")
else:
    FB = os.path.join(TMP, "fakebin6")   # section 3 has its own fakebin (ss)
    os.makedirs(FB)

    def fake(name, body):
        p = os.path.join(FB, name)
        open(p, "w").write(body)
        os.chmod(p, 0o755)

    fake("systemctl", """#!/usr/bin/env bash
echo "$*" >> "$FAKE/log"
case "$1" in
  daemon-reload) ;;
  is-active) [ "$(cat "$FAKE/state" 2>/dev/null)" = active ] ;;
  enable) touch "$FAKE/enabled" ;;
  disable) rm -f "$FAKE/enabled"; [ "${2:-}" = --now ] && echo inactive > "$FAKE/state"; true ;;
  restart) cat "$FAKE/on_restart" > "$FAKE/state" 2>/dev/null || echo active > "$FAKE/state" ;;
esac
""")
    fake("journalctl", '#!/usr/bin/env bash\necho "fake journal: anchormesh serve exited"\n')
    fake("useradd", '#!/usr/bin/env bash\necho "useradd $*" >> "$FAKE/log"; exit 1\n')   # the user exists: never called
    fake("apt-get", '#!/usr/bin/env bash\necho "apt-get $*" >> "$FAKE/log"; exit 1\n')    # no site_links: never called
    fake("sleep", '#!/bin/sh\nexec /bin/sleep "$(awk -v t="$1" \'BEGIN{print t/20}\')"')  # the waits of the hook: 20 x faster
    KEY = "join_service.install."

    def hook(case, state, product, active=None, changed=None, on_restart=None, owner=None, code=None):
        """One apply on the stand `case` (the same name - the same node again)."""
        d = os.path.join(TMP, "h-" + case)
        os.makedirs(d, exist_ok=True)
        S = os.path.join(d, "state")
        if state is not None and SUDO:   # as root: after a run the directory is the service user's (0700)
            subprocess.run(SUDO + ["sh", "-c",
                                   'mkdir -p "$1"; [ -n "$2" ] && [ ! -e "$1/cluster.json" ] && echo "{}" > "$1/cluster.json"; true',
                                   "sh", S, state], check=True)
        elif state is not None:   # None: the node has no state directory yet
            os.makedirs(S, exist_ok=True)
            if state:
                open(os.path.join(S, "cluster.json"), "w").write("{}")
        if owner:   # who owns the state directory before the hook: the service user, or root (the owner changes)
            subprocess.run(SUDO + ["chown", "-R", f"{U}:{U}" if owner == "U" else "root:root", S], check=True)
        X = os.path.join(d, "product", "anchormesh")
        if product:
            os.makedirs(os.path.dirname(X), exist_ok=True)
            open(X, "w").write(code or "#!/usr/bin/env python3\n")
        fk = os.path.join(d, "fake")
        os.makedirs(fk, exist_ok=True)
        open(os.path.join(fk, "log"), "w").close()   # the calls of this apply only
        if active is not None:
            open(os.path.join(fk, "state"), "w").write("active" if active else "inactive")
        if on_restart:   # what the start comes to: the service does not stay up
            open(os.path.join(fk, "on_restart"), "w").write(on_restart)
        row = os.path.join(d, "node.json")
        json.dump({"join": {"user": U, "state": S, "exec": X}}, open(row, "w"))
        env = {"PATH": FB + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "FAKE": fk, "HOME": d,
               "LANG": "C.UTF-8", "ANCHOR_NODE_JSON": row, "ANCHOR_ROOT": d}   # the root of the stand: the stamp too
        if changed is not None:
            env["ANCHOR_CHANGED"] = changed
        r = subprocess.run(SUDO + ["env", "-i"] + [f"{k}={v}" for k, v in env.items()] + ["bash", HOOK_I],
                           capture_output=True, text=True, timeout=120)
        log = open(os.path.join(fk, "log")).read()
        return r, S, log, fk

    def own(path):
        i = os.stat(path)
        return f"{pwd.getpwuid(i.st_uid).pw_name}:{grp.getgrgid(i.st_gid).gr_name}"

    def stamp(case):
        return os.path.join(TMP, "h-" + case, "var", "lib", "anchor-core", "join-service.code")

    if SUDO:   # started from the service user's directory; then root's directory before the next apply: the owner changed
        hook("owner", "{}", True, active=False, owner="U")
        r, S, log, fk = hook("owner", "{}", True, active=True, owner="root")
        check("6 running, the owner of the state directory changed - restarted",
              r.returncode == 0 and "restart anchormesh-serve.service" in log and KEY + "ok" in r.stdout
              and own(S) == f"{U}:{U}", (r.returncode, r.stdout, r.stderr[-300:], log, own(S)))

    r, S, log, fk = hook("empty", None, False)
    i = os.stat(S)
    check("6 no state directory, no product: the directory is made (0700, the service user), the service is not started",
          r.returncode == 0 and stat.S_IMODE(i.st_mode) == 0o700 and i.st_uid == pwd.getpwnam(U).pw_uid
          and KEY + "wait" in r.stdout and "disable --now anchormesh-serve.service" in log
          and "enable" not in log and "restart" not in log and "useradd" not in log and "apt-get" not in log,
          (r.returncode, r.stdout, r.stderr[-300:], log))
    r, S, log, fk = hook("nostate", "", True, active=False)
    check("6 product, no cluster state: not started (the unit disabled), exit 0",
          r.returncode == 0 and KEY + "wait" in r.stdout and "enable" not in log and "restart" not in log
          and open(os.path.join(fk, "state")).read().strip() == "inactive",
          (r.returncode, r.stdout, r.stderr[-300:], log))
    r, S, log, fk = hook("start", "{}", True, active=False, owner="U")
    check("6 product and state, the service does not run: enabled and started; the code it runs is written down",
          r.returncode == 0 and "enable anchormesh-serve.service" in log and "restart anchormesh-serve.service" in log
          and KEY + "ok" in r.stdout and open(os.path.join(fk, "state")).read().strip() == "active"
          and os.path.isfile(stamp("start")) and len(open(stamp("start")).read().strip()) == 64,
          (r.returncode, r.stdout, r.stderr[-300:], log))
    # one node, four applies: nothing of the service changed / its unit file / its code
    hook("node", "{}", True, active=False, owner="U")
    r, S, log, fk = hook("node", "{}", True, active=True, changed="door firewall", owner="U")
    check("6 running, nothing of the service changed: not restarted",
          r.returncode == 0 and KEY + "kept" in r.stdout and "restart" not in log and "enable anchormesh-serve.service" in log,
          (r.returncode, r.stdout, r.stderr[-300:], log))
    r, S, log, fk = hook("node", "{}", True, active=True, changed="door join-service firewall", owner="U")
    check("6 running, the unit file changed: restarted", r.returncode == 0 and KEY + "ok" in r.stdout
          and "restart anchormesh-serve.service" in log, (r.returncode, r.stdout, r.stderr[-300:], log))
    r, S, log, fk = hook("node", "{}", True, active=True, owner="U", code="#!/usr/bin/env python3\n# build 2\n")
    check("6 running, the product code changed (a build installed over the service): restarted",
          r.returncode == 0 and KEY + "ok" in r.stdout and "restart anchormesh-serve.service" in log,
          (r.returncode, r.stdout, r.stderr[-300:], log))
    r, S, log, fk = hook("fail", "{}", True, active=False, on_restart="fail")
    check("6 the start fails: exit 1, the journal and the failure in stderr",
          r.returncode == 1 and "fake journal" in r.stderr and KEY + "failed" in r.stderr and not os.path.exists(stamp("fail")),
          (r.returncode, r.stdout, r.stderr[-300:]))
    r, S, log, fk = hook("gone", "", True, active=True)
    check("6 running, the cluster state is gone: stopped and disabled, exit 0",
          r.returncode == 0 and "disable --now anchormesh-serve.service" in log and KEY + "wait" in r.stdout
          and open(os.path.join(fk, "state")).read().strip() == "inactive", (r.returncode, r.stdout, r.stderr[-300:], log))

    # the texts of the catalog: a bundle with join-service
    row_j = copy.deepcopy(ROW)
    row_j["plugins"] = ROW["plugins"] + ["join-service"]
    S9 = os.path.join(TMP, "h-catalog", "state")
    os.makedirs(S9)
    open(os.path.join(S9, "cluster.json"), "w").write("{}")
    X9 = os.path.join(TMP, "h-catalog", "product", "anchormesh")
    os.makedirs(os.path.dirname(X9))
    open(X9, "w").write("#!/usr/bin/env python3\n")
    row_j["join"] = {"user": U, "state": S9, "exec": X9, "public_listen": "127.0.0.1:7947", "member_port": 7946}
    plugins = ac.resolve_plugins(row_j, (), {})
    ac.setup_locale({}, plugins)
    out9 = tempfile.mkdtemp(prefix="b-join-", dir=TMP)
    shutil.rmtree(out9)
    ac.render(row_j, SDIR, TMP, plugins, out9, DUMMY)
    ac.setup_locale({}, [])
    FK9 = os.path.join(TMP, "h-catalog", "fake")
    os.makedirs(FK9)
    r = subprocess.run(SUDO + ["env", "-i", f"PATH={FB}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                               f"FAKE={FK9}", f"ANCHOR_NODE_JSON={out9}/node.json", f"ANCHOR_ROOT={os.path.dirname(FK9)}",
                               f"ANCHOR_MESSAGES={out9}/messages.sh", "bash", os.path.join(out9, "plugins", "join-service",
                               "hooks", "install.d", "10-serve")],
                      capture_output=True, text=True, timeout=120)
    check("6 the message comes from the catalog of the bundle (en), the hook as shipped",
          r.returncode == 0 and r.stdout.strip() == f"[apply] join-service: anchormesh serve runs as {U}, state {S9}",
          (r.returncode, r.stdout, r.stderr[-400:]))

# 7. apply.sh: the plugin section word for word, the node paths moved into a stand root
apply = open(os.path.join(ROOT, "node", "apply.sh"), encoding="utf-8").read()
mark = "# --- plugins: install hooks"
i = apply.find(mark)
check("7 apply.sh: the plugin section is the end of the script", i > 0 and apply.rstrip().endswith('echo "APPLY OK $NODE"'))
R = os.path.join(TMP, "aroot")
BP = os.path.join(TMP, "abundle")
os.makedirs(os.path.join(R, "etc", "anchor-core"))
os.makedirs(os.path.join(BP, "plugins"))
open(os.path.join(R, "etc", "anchor-core", "node.json"), "w").write('{"name": "n1"}\n')
tail = apply[i:].replace("/usr/local/lib/anchor-core", R + "/usr/local/lib/anchor-core").replace("/etc/anchor-core", R + "/etc/anchor-core")
open(os.path.join(TMP, "tail.sh"), "w").write(
    'set -euo pipefail\nB="$1"; PENDING="$2"; NODE=n1; NETNS=x\nM() { echo "$*"; }\nlog() { echo "[apply] $*"; }\n'
    'declare -A CHANGED=([door]=1 [join-service]=1)\n' + tail)


def phook(plugin, phase, name, body, executable=True):
    d = os.path.join(BP, "plugins", plugin, "hooks", phase + ".d")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name)
    open(p, "w").write("#!/usr/bin/env bash\n" + body)
    os.chmod(p, 0o755 if executable else 0o644)


phook("aa-fail", "pre", "10-pre", f'touch {R}/ran-aa-pre\n')
phook("aa-fail", "install", "10-nope", 'echo "aa-fail refuses" >&2; exit 7\n')
phook("aa-fail", "install", "20-later", f'touch {R}/ran-aa-later\n')
phook("aa-fail", "post", "10-post", f'touch {R}/ran-aa-post\n')
phook("bb-ok", "install", "10-run", f'printf "%s\\n" "$ANCHOR_CHANGED" > {R}/ran-bb; cat > {R}/ran-bb-stdin\n')
phook("bb-ok", "install", "20-notexec", f'touch {R}/ran-notexec\n', executable=False)
phook("cc-ok", "install", "10-run", f'touch {R}/ran-cc\n')
PEND = os.path.join(TMP, "apply.pending")
open(PEND, "w").write("door\n")
r = subprocess.run(["bash", os.path.join(TMP, "tail.sh"), BP, PEND], capture_output=True, text=True, timeout=60)
check("7 a failed hook: the other plugins ran theirs (pre, install, later plugins), not the rest of the failed one",
      os.path.exists(f"{R}/ran-aa-pre") and os.path.exists(f"{R}/ran-bb") and os.path.exists(f"{R}/ran-cc")
      and not os.path.exists(f"{R}/ran-aa-later") and not os.path.exists(f"{R}/ran-aa-post")
      and not os.path.exists(f"{R}/ran-notexec"), sorted(os.listdir(R)))
check("7 a failed hook: exit 1, the plugin and its hook named, no APPLY OK, the pending list kept",
      r.returncode == 1 and "APPLY OK" not in r.stdout + r.stderr
      and "node.apply.plugin_failed name aa-fail phase install hook 10-nope" in r.stderr
      and "node.apply.plugins_failed list aa-fail node n1" in r.stderr and os.path.exists(PEND),
      (r.returncode, r.stdout[-300:], r.stderr[-400:]))
check("7 the hooks get ANCHOR_CHANGED (the changed planes) and the row on stdin",
      sorted(open(f"{R}/ran-bb").read().split()) == ["door", "join-service"]
      and json.load(open(f"{R}/ran-bb-stdin")) == {"name": "n1"}, open(f"{R}/ran-bb").read())
phook("aa-fail", "install", "10-nope", "exit 0\n")
r = subprocess.run(["bash", os.path.join(TMP, "tail.sh"), BP, PEND], capture_output=True, text=True, timeout=60)
check("7 no failure: APPLY OK, every hook ran, the pending list removed",
      r.returncode == 0 and r.stdout.strip().endswith("APPLY OK n1") and not os.path.exists(PEND)
      and os.path.exists(f"{R}/ran-aa-later") and os.path.exists(f"{R}/ran-aa-post"),
      (r.returncode, r.stdout[-300:], r.stderr[-300:]))

cleanup()
print(f"TOTAL: {'PASS' if not fails else 'FAIL'} ({len(fails)} failed)")
sys.exit(1 if fails else 0)
