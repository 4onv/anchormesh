"""Operations of a node (CONTRACT §7.7 "Backup, uninstall, logs"): a backup of the state and its restore on a clean
node, the removal of the product without traces, the logs of the product.

Backup — one tar.gz: MANIFEST.json (format, product version, state format, node name, role, cluster id, time, every
file with its sha256 and size) and the state directory under state/. It carries the private WireGuard key and, on an
anchor, the cluster key — the file is created 0600 and is kept like a secret (an anchor's copy is as powerful as an
anchor token). Taken under the state lock: a consistent copy while `serve`/`agent` run.

Restore — on a clean node (no state; `--force` keeps an existing one aside as <dir>.before-restore-<ts>): the archive
is checked first (only plain files under state/ with safe names, every sha256, the state format this build reads),
written next to the state directory and renamed into place; the node then comes back with its own key and address —
an anchor with `anchormesh up` (the saved options) or its `serve`, a site with its agent service. The original node
must be gone: two nodes with one key fight over one WireGuard peer.

Uninstall — `leave` (the anchors are told; the carrier, links, babeld, site filter, guard go), then what the product
installed: the core bundle of `up` (its remove.sh: units, the core filter, sshd drop-ins back to the system's own
config; the watchdog stays armed), the unit of `serve` and its user, the site agent service (systemd unit or procd
service, boot link, sysupgrade keep list; the OpenWrt package through apk/opkg), the commands in /usr/bin, the product
directory, the state (unless --keep-state). Backups in BACKUP_DIR stay. At the end the node is checked for leftovers.
The management path is not touched: the uplink, its addresses and routes, sshd itself.

Logs — the journal of the services (systemd: units anchormesh-* and anchor-*, wg-quick@<carrier>; OpenWrt: logread,
tag anchormesh-agent-run); `anchormesh logs` reads them; files: the door access log of `up` and the state files of the
last health (health.json) and of the reports of members (reports.json, anchors).
"""
import hashlib
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time

import anchor_join as aj
import anchor_version as av
from anchor_i18n import T

FORMAT = "anchormesh-state-backup"
FORMAT_V = 1
BACKUP_DIR = "/var/backups/anchormesh"
MAX_FILE = 4 << 20            # bytes of one state file in a backup
MAX_ARCHIVE = 64 << 20        # bytes of an archive read by restore
MAX_TOTAL = 64 << 20          # bytes of all files of an archive, unpacked
MAX_MEMBERS = 4096
SKIP = ("lock",)              # not state: the lock file
NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
PRODUCT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
CORE_REMOVE = "/usr/local/lib/anchor-core/remove.sh"
CORE_DIR = "/etc/anchor-core"
UNITS = "/etc/systemd/system"
AGENT_UNIT = "anchormesh-agent.service"
SERVE_UNIT = "anchormesh-serve.service"
INIT = "/etc/init.d/anchormesh-agent"
RC_LINK = "/etc/rc.d/S95anchormesh-agent"
KEEP = "/lib/upgrade/keep.d/anchormesh"
LINKS = ("/usr/bin/anchormesh", "/usr/bin/anchor-flow", "/usr/local/bin/anchormesh", "/usr/local/bin/anchor-flow")
PKG = "anchormesh"
SERVE_COMMENT = "anchormesh join service"   # the account the join-service plugin creates (useradd --comment)
# what an installed product directory holds (agent/install.sh, install-anchor, the package): only these are removed
PRODUCT_ENTRIES = {"bin", "lib", "locale", "node", "agent", "plugins", "templates", "packaging", "tests", "demo",
                   "examples", "docs", "artifacts.json", "CONTRACT.md", "THREAT-MODEL.md", "MANAGEMENT.md",
                   "TROUBLESHOOTING.md", "TROUBLESHOOTING.ru.md", "LICENSE", "README.md",
                   "README.en.md", "README.ru.md", "__pycache__", ".gitignore", ".gitattributes"}
OWRT_TAG = "anchormesh-agent-run"   # procd logs the agent's output under the name of its command


def run(*argv, timeout=120):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(argv, 127, "", str(e))


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------------------------------------ backup
def state_files(st):
    """{relative path: bytes} of the state directory: plain files only, no links followed, no lock, no temp files."""
    out = {}
    for d, dirs, files in os.walk(st.dir, followlinks=False):
        dirs[:] = sorted(x for x in dirs if not os.path.islink(os.path.join(d, x)))
        for f in sorted(files):
            p = os.path.join(d, f)
            rel = os.path.relpath(p, st.dir)
            if f in SKIP and d == st.dir or f.endswith(".tmp") or os.path.islink(p) or not os.path.isfile(p):
                continue
            if not all(NAME_RE.match(x) for x in rel.split(os.sep)):
                raise aj.JoinError("backup_name", 409, path=p)
            if os.path.getsize(p) > MAX_FILE:
                raise aj.JoinError("backup_big", 409, path=p, max=MAX_FILE)
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as fh:
                out[rel.replace(os.sep, "/")] = fh.read()
    return out


def backup_bytes(st, now=None):
    """(archive bytes, manifest) of the state, taken under the state lock."""
    st.load()
    with st.locked():
        st.load()
        if os.path.islink(st.p("wg.key")) or not os.path.isfile(st.p("wg.key")):
            raise aj.JoinError("backup_key", 409, path=st.p("wg.key"))
        files = state_files(st)
    c = json.loads(files["cluster.json"])
    man = {"format": FORMAT, "v": FORMAT_V, "product": av.VERSION, "state": c.get("v", 0), "name": st.name,
           "role": st.role, "cluster": st.cluster.get("id", ""), "created": int(now or time.time()),
           "secrets": sorted(f for f in files if f.startswith(("wg.key", "cluster.key"))),
           "files": [{"path": f, "sha256": sha(b), "size": len(b)} for f, b in sorted(files.items())]}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime, ti.uname, ti.gname = len(data), 0o600, man["created"], "root", "root"
            tf.addfile(ti, io.BytesIO(data))
        add("MANIFEST.json", (json.dumps(man, indent=1, sort_keys=True) + "\n").encode())
        for f, b in sorted(files.items()):
            add(f"state/{f}", b)
    return buf.getvalue(), man


def backup(st, out=None, log=print):
    """`anchormesh backup [FILE|-]`: the archive into FILE (0600, never over an existing file), by default
    BACKUP_DIR/<name>-<UTC time>.tar.gz; '-' — to stdout (e.g. over ssh to the admin's machine)."""
    if out == "-":
        fd = sys.stdout.fileno()
        if os.isatty(fd):
            raise aj.JoinError("backup_tty", 400)
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)   # `backup - > file`: the shell created it with its umask
    data, man = backup_bytes(st)
    if out == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        log_err(T("ops.backup.ok", path="-", name=man["name"], role=man["role"], files=len(man["files"]),
                  size=len(data)))
        if man["secrets"]:
            log_err(T("ops.backup.secret", secrets=", ".join(man["secrets"])))
        return "-", man
    if not out:
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
        os.chmod(BACKUP_DIR, 0o700)
        out = os.path.join(BACKUP_DIR, f"{man['name']}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.tar.gz")
    if os.path.lexists(out):
        raise aj.JoinError("backup_exists", 409, path=out)
    part = out + ".part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.link(part, out)   # never over a file that appeared meanwhile
    except FileExistsError:
        raise aj.JoinError("backup_exists", 409, path=out)
    finally:
        try:
            os.unlink(part)
        except OSError:
            pass
    log(T("ops.backup.ok", path=out, name=man["name"], role=man["role"], files=len(man["files"]), size=len(data)))
    if man["secrets"]:
        log(T("ops.backup.secret", secrets=", ".join(man["secrets"])))
    return out, man


def log_err(msg):
    print(msg, file=sys.stderr, flush=True)


# ------------------------------------------------------------------------------------------------ restore
def read_archive(path):
    if path == "-":
        data = sys.stdin.buffer.read(MAX_ARCHIVE + 1)
    else:
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_ARCHIVE + 1)
        except OSError as e:
            raise aj.JoinError("restore_read", 400, path=path, err=e)
    if len(data) > MAX_ARCHIVE:
        raise aj.JoinError("restore_bad", 400, path=path, why=f"> {MAX_ARCHIVE} bytes")
    return data


def check_archive(data, path="-"):
    """(manifest, {relative path: bytes}) of a backup, every rule checked; JoinError restore_bad / state_newer."""
    def bad(why):
        return aj.JoinError("restore_bad", 400, path=path, why=why)
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        members = tf.getmembers()
    except (tarfile.TarError, OSError, EOFError) as e:
        raise bad(f"not a tar.gz: {e}")
    raw = {}
    if len(members) > MAX_MEMBERS or sum(m.size for m in members) > MAX_TOTAL:
        raise bad(f"more than {MAX_MEMBERS} files or {MAX_TOTAL} bytes unpacked")
    for m in members:
        if not m.isreg():
            raise bad(f"not a plain file: {m.name}")
        if m.name != "MANIFEST.json":
            parts = m.name.split("/")
            if parts[0] != "state" or len(parts) < 2 or not all(NAME_RE.match(x) for x in parts[1:]):
                raise bad(f"a path outside the state: {m.name}")
        if m.size > MAX_FILE or m.name in raw:
            raise bad(f"too big or twice: {m.name}")
        raw[m.name] = tf.extractfile(m).read()
    try:
        man = json.loads(raw.pop("MANIFEST.json"))
    except (KeyError, ValueError):
        raise bad("no MANIFEST.json")
    if not isinstance(man, dict) or man.get("format") != FORMAT:
        raise bad("not an anchormesh state backup")
    if not isinstance(man.get("v"), int) or man["v"] > FORMAT_V:
        raise aj.JoinError("restore_format", 409, path=path, v=man.get("v"), max=FORMAT_V, by=man.get("product", "?"),
                           version=av.VERSION)
    files = {k[len("state/"):]: v for k, v in raw.items()}
    dirs = {"/".join(f.split("/")[:i]) for f in files for i in range(1, f.count("/") + 1)}
    if dirs & set(files):
        raise bad("a file and a directory of the same name")
    if not isinstance(man.get("name"), str) or not aj.NAME_RE.match(man["name"]) or man.get("role") not in ("anchor", "site"):
        raise bad("name or role of the manifest")
    if "wg.key" not in files:
        raise bad("no wg.key")
    fl = man.get("files")
    if not isinstance(fl, list) or not all(isinstance(f, dict) and isinstance(f.get("path"), str) for f in fl):
        raise bad("the file list of the manifest")
    listed = {f["path"]: f for f in fl}
    if set(listed) != set(files):
        raise bad("files differ from the manifest: " + ", ".join(sorted(set(listed) ^ set(files))))
    for f, b in files.items():
        if listed[f].get("sha256") != sha(b):
            raise bad(f"sha256 of {f} differs from the manifest")
    if "cluster.json" not in files:
        raise bad("no cluster.json")
    try:
        c = json.loads(files["cluster.json"])
    except ValueError:
        raise bad("cluster.json is not JSON")
    if not isinstance(c, dict):
        raise bad("cluster.json is not an object")
    if av.newer(c) is not None:
        raise aj.JoinError("state_newer", 409, dir=path, v=av.newer(c), by=c.get("product") or "?", state=av.STATE,
                           version=av.VERSION)
    try:
        av.migrate(c)
        ok = c["self"] == man["name"] and any(m.get("name") == c["self"] and m.get("role") == man["role"]
                                              for m in c["members"])
    except Exception:   # noqa: BLE001 - whatever a crafted file holds, it is a refusal
        ok = False
    if not ok:
        raise bad("cluster.json is not a state of this node")
    return man, files


def next_steps(files, man):
    if man["role"] == "anchor":
        return T("ops.restore.next_up") if "up.json" in files else T("ops.restore.next_serve")
    return T("ops.restore.next_site")


def restore(st, path, force=False, check_only=False, log=print):
    """`anchormesh restore FILE|- [--force] [--check]`: the checked archive becomes the state directory."""
    man, files = check_archive(read_archive(path), path)
    log(T("ops.restore.checked", path=path, name=man["name"], role=man["role"], files=len(files),
          created=aj.utc(man.get("created", 0)), product=man.get("product", "?")))
    if check_only:
        return man, None
    aside = None
    if os.path.lexists(st.dir) and (not os.path.isdir(st.dir) or os.listdir(st.dir)):
        if not force:
            raise aj.JoinError("restore_exists", 409, dir=st.dir)
        busy = services_running()
        if busy:
            raise aj.JoinError("restore_busy", 409, what=", ".join(busy))
        aside = f"{st.dir.rstrip('/')}.before-restore-{int(time.time())}"
        os.rename(st.dir, aside)
    elif os.path.isdir(st.dir):
        os.rmdir(st.dir)
    tmp = f"{st.dir.rstrip('/')}.restore-{os.getpid()}"
    shutil.rmtree(tmp, ignore_errors=True)
    old = os.umask(0o077)
    try:
        os.makedirs(tmp, mode=0o700)
        for f, b in sorted(files.items()):
            p = os.path.join(tmp, *f.split("/"))
            os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(b)
                fh.flush()
                os.fsync(fh.fileno())
        os.rename(tmp, st.dir)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        if aside and not os.path.lexists(st.dir):
            os.rename(aside, st.dir)
        raise
    finally:
        os.umask(old)
    st.load()
    if aside:
        log(T("ops.restore.aside", dir=aside))
    log(T("ops.restore.ok", dir=st.dir, name=st.name, address=st.self_member()["address"]))
    log(next_steps(files, man))
    return man, aside


def services_running():
    """The product's services that use the state now (restore over a live state is refused)."""
    busy = []
    if systemd():
        for u in (SERVE_UNIT, AGENT_UNIT):
            if run("systemctl", "is-active", "-q", u).returncode == 0:
                busy.append(u)
    elif os.path.isfile(INIT) and run(INIT, "running").returncode == 0:
        busy.append(INIT)
    return busy


# ------------------------------------------------------------------------------------------------ uninstall
def systemd():
    return os.path.isdir("/run/systemd/system") and shutil.which("systemctl") is not None


def pkg_installed():
    """'apk' / 'opkg' when the product is installed as the OpenWrt package, else None."""
    if shutil.which("apk") and run("apk", "info", "-e", PKG).returncode == 0:
        return "apk"
    if shutil.which("opkg") and PKG in run("opkg", "list-installed", PKG).stdout.split(" ", 1)[0:1]:
        return "opkg"
    return None


def product_removable(d):
    """The product directory may be removed: it looks like an installed product (bin/anchormesh, lib/anchor_join.py)
    and is not a source checkout or a system directory."""
    d = os.path.realpath(d)
    return (os.path.isfile(os.path.join(d, "bin", "anchormesh")) and os.path.isfile(os.path.join(d, "lib", "anchor_join.py"))
            and not os.path.exists(os.path.join(d, ".git")) and d.count("/") >= 2
            and d not in ("/usr", "/usr/lib", "/usr/local", "/usr/local/lib", "/opt", "/etc", "/root", "/home"))


def rm(p, done, failed=None):
    try:
        if os.path.islink(p) or os.path.isfile(p):
            os.unlink(p)
            done.append(p)
        elif os.path.isdir(p):
            shutil.rmtree(p)
            done.append(p)
        return True
    except OSError as e:
        if failed is not None:
            failed.append(f"{p}: {e.strerror or e}")
        return False


def rm_product(d, done, failed, log):
    """Only the entries an installed product holds; the directory itself only when nothing else is in it."""
    other = []
    for f in sorted(os.listdir(d)):
        if f in PRODUCT_ENTRIES:
            rm(os.path.join(d, f), [], failed)
        else:
            other.append(f)
    if other:
        log(T("ops.un.product_other", dir=d, other=", ".join(other)))
        done.append(f"{d} (product files)")
        return
    try:
        os.rmdir(d)
        done.append(d)
    except OSError as e:
        failed.append(f"{d}: {e.strerror or e}")


def serve_user(row):
    j = (row or {}).get("join") if isinstance(row, dict) else None
    return (j or {}).get("user") or "anchormesh"


def pkg_deps():
    """The OpenWrt dependencies of the package (agent/openwrt-deps of the installed product)."""
    try:
        with open(os.path.join(PRODUCT, "agent", "openwrt-deps"), encoding="utf-8") as fh:
            return [x.split("#")[0].strip() for x in fh if x.split("#")[0].strip()]
    except OSError:
        return []


def remove_pkg(pm, purge_deps, log):
    """The OpenWrt package removed by its package manager (its prerm stops the service). The dependencies stay unless
    purge_deps: apk would purge them as orphans — another configuration of the router may use them since (a WireGuard
    tunnel of its own needs kmod-wireguard after the next reboot), so they are kept in the world first, as installed
    packages are kept on Debian."""
    kept = []
    if pm == "apk":
        if not purge_deps:
            world = set()
            try:
                with open("/etc/apk/world", encoding="utf-8") as fh:
                    world = {x.strip() for x in fh if x.strip()}
            except OSError:
                pass
            kept = [d for d in pkg_deps() if d not in world and run("apk", "info", "-e", d).returncode == 0]
            if kept and run("apk", "--no-network", "add", *kept).returncode != 0:
                run("apk", "add", *kept)
            try:
                with open("/etc/apk/world", encoding="utf-8") as fh:
                    world = {x.strip() for x in fh if x.strip()}
            except OSError:
                world = set()
            if set(kept) - world:   # not pinned: apk del would purge them — the package stays, said so
                log(T("ops.un.deps_unpinned", deps=" ".join(sorted(set(kept) - world))))
                return False
        p = run("apk", "del", PKG)
    else:
        p = run("opkg", "remove", *(["--autoremove"] if purge_deps else []), PKG)
    log(T("ops.un.pkg", pm=pm, rc=p.returncode))
    if kept:
        log(T("ops.un.deps_kept", deps=" ".join(kept), pm=pm))
    return p.returncode == 0


def stop_orphan_units():
    """Units of the product still loaded after their files are gone (a slice outlives its services until stopped);
    transient units (not the product's files) are left alone."""
    p = run("systemctl", "list-units", "--all", "--plain", "--no-legend", "anchormesh*", "anchor-*")
    stopped = False
    for ln in p.stdout.splitlines():
        u = (ln.split() or [""])[0]
        if not u or u.startswith("anchor-softdog"):
            continue
        sh = run("systemctl", "show", "-p", "FragmentPath", "-p", "Transient", u).stdout
        prop = dict(x.split("=", 1) for x in sh.splitlines() if "=" in x)
        if prop.get("Transient") == "yes":
            continue
        frag = prop.get("FragmentPath", "")
        if not frag or not os.path.exists(frag):
            run("systemctl", "stop", u)
            stopped = True
    if stopped:
        run("systemctl", "daemon-reload")


def own_user(u):
    """The serve account was created by the product (join-service: system account, its comment, no home)."""
    if not aj.NAME_RE.match(u or ""):
        return False
    p = run("getent", "passwd", u)
    f = p.stdout.strip().split(":")
    return p.returncode == 0 and len(f) >= 7 and f[4] == SERVE_COMMENT and f[5] == "/nonexistent" and int(f[2] or 0) < 1000


def over_carrier(st):
    """This ssh session reaches the node over the product's carrier (its address is inside the cluster range)."""
    import ipaddress
    try:
        local = os.environ.get("SSH_CONNECTION", "").split()[2]
        return ipaddress.ip_address(local) in ipaddress.ip_network(st.cluster["cidr"], strict=False)
    except (IndexError, ValueError, KeyError, TypeError):
        return False


def uninstall(st, force=False, keep_state=False, keep_product=False, purge_deps=False, log=print):
    """`anchormesh uninstall`: leave, then remove everything the product put on the node; returns the leftovers."""
    done, failed = [], []
    prod = PRODUCT
    removable = not keep_product and product_removable(prod)   # judged before the package manager takes its files
    left = None
    joined = st.exists()
    had_up = joined and os.path.isfile(st.p("up.json"))
    wg_if, lp = "am0", "am0l"
    if joined:
        st.load()
        if over_carrier(st) and not force:
            raise aj.JoinError("uninstall_carrier", 409, ip=os.environ.get("SSH_CONNECTION", "").split()[2])
        wg_if = st.cluster["wg_if"]
        lp = wg_if[:9] + "l"
        signal.signal(signal.SIGHUP, signal.SIG_IGN)   # a closed terminal does not stop it half-way
        _, left = aj.leave(st, force=force, log=log)
    else:   # a run broken after leave: the state set aside tells whether `up` installed the core
        base = st.dir.rstrip("/")
        parent = os.path.dirname(base) or "/"
        for f in sorted(os.listdir(parent), reverse=True) if os.path.isdir(parent) else []:
            if re.fullmatch(re.escape(os.path.basename(base)) + r"\.left-\d+", f):
                left = left or os.path.join(parent, f)
                had_up = had_up or os.path.isfile(os.path.join(parent, f, "up.json"))
    row = None
    if left:
        try:
            with open(os.path.join(left, "row.json"), encoding="utf-8") as fh:
                row = json.load(fh)
        except (OSError, ValueError):
            row = None
    # the core bundle of `up` (a core rolled out by provision-anchor is not the product's: left to its owner)
    if had_up and os.path.isfile(CORE_REMOVE):
        p = run("bash", CORE_REMOVE, timeout=300)
        ok = p.returncode == 0 and "REMOVE OK" in p.stdout
        log(T("ops.un.core_ok") if ok else T("ops.un.core_fail", rc=p.returncode,
                                                  err=(p.stderr or p.stdout).strip()[-400:]))
        (done if ok else failed).append(CORE_DIR)
    elif os.path.isdir(CORE_DIR):
        log(T("ops.un.core_foreign", dir=CORE_DIR))
    # the unit of `serve` (join-service) and its user
    if systemd():
        run("systemctl", "disable", "--now", SERVE_UNIT)
    rm(os.path.join(UNITS, SERVE_UNIT), done)
    if had_up:
        u = serve_user(row)
        if own_user(u) and run("userdel", "--", u).returncode == 0:
            done.append(f"user {u}")
    # the site agent service; the OpenWrt package through its package manager (its prerm stops the service)
    pm = pkg_installed()
    if pm and keep_product:   # --keep-product: the package stays installed (its files are its own), the agent stops
        log(T("ops.un.pkg_kept", pkg=PKG, pm=pm))
    elif pm:
        if not remove_pkg(pm, purge_deps, log):
            failed.append(f"package {PKG} ({pm})")
            removable = False   # its files stay with the package
        else:
            done.append(f"package {PKG} ({pm})")
    if os.path.isfile(INIT):
        run(INIT, "stop")
        run(INIT, "disable")
    for p in (INIT, RC_LINK, KEEP) if not (pm and keep_product) else ():
        rm(p, done)
    if systemd():
        run("systemctl", "disable", "--now", AGENT_UNIT)
    rm(os.path.join(UNITS, AGENT_UNIT), done)
    if systemd():
        for ln in run("systemctl", "list-units", "--all", "--plain", "--no-legend", "anchormesh-site-rollback-*").stdout.splitlines():
            if ln.split():
                run("systemctl", "stop", ln.split()[0])
        run("systemctl", "daemon-reload")
        stop_orphan_units()
    # the state: the directory leave set aside (no keys), older ones of leave and restore
    if not keep_state:
        base = st.dir.rstrip("/")
        parent = os.path.dirname(base) or "/"
        for f in sorted(os.listdir(parent)) if os.path.isdir(parent) else []:
            p = os.path.join(parent, f)
            if p == base or re.fullmatch(re.escape(os.path.basename(base)) + r"\.(left|before-restore|restore)-\d+", f):
                rm(p, done)
    # the commands and the product itself (last: this very process runs from it)
    for ln in LINKS if not (pm and keep_product) else ():   # a kept package keeps its own CLI links
        if os.path.islink(ln) and os.path.realpath(ln).startswith(prod + "/"):
            rm(ln, done)
    if removable and os.path.isdir(prod):
        rm_product(prod, done, failed, log)   # after a package removal: what it did not own (byte code of python)
    elif not keep_product:
        log(T("ops.un.product_kept", dir=prod))
    for x in done:
        log(T("ops.un.removed", what=x))
    rest = failed + leftovers(wg_if, lp, st.dir if not keep_state else None, prod if removable else None,
                             kept_pkg=bool(pm and keep_product))
    if os.path.isdir(BACKUP_DIR):
        log(T("ops.un.backups", dir=BACKUP_DIR))
    log(T("ops.un.ok") if not rest else T("ops.un.rest", rest="; ".join(rest)))
    return done, rest


def leftovers(wg_if="am0", lp="am0l", state=None, product=None, kept_pkg=False):
    """What of the product is still on the node (empty — nothing). kept_pkg: the package stays by --keep-product, so
    its own files (the service script, the keep list, the CLI links) and the package itself are not leftovers; the
    boot link must still be gone (the agent is disabled)."""
    rest = []
    if shutil.which("nft"):
        for ln in run("nft", "list", "tables").stdout.splitlines():
            f = ln.split()
            if len(f) == 3 and (f[2].startswith("anchormesh") or f[2] in ("anchor_core", "anchor_core_rollback")):
                rest.append(f"nft {f[1]} {f[2]}")
    if shutil.which("ip"):
        for ln in run("ip", "-o", "link", "show").stdout.splitlines():
            f = ln.split(":")
            n = f[1].strip().split("@")[0] if len(f) > 1 else ""
            if n == wg_if or (n.startswith(lp) and n[len(lp):].isdigit()):
                rest.append(f"link {n}")
        for ln in run("ip", "route", "show", "table", "all").stdout.splitlines():
            if re.search(rf"\bdev ({re.escape(wg_if)}|{re.escape(lp)}\d+)\b", ln):
                rest.append(f"route {ln.strip()}")
    if os.path.isdir(UNITS):
        for f in sorted(os.listdir(UNITS)):
            if f.startswith(("anchormesh-", "anchor-")) and not f.startswith("anchor-softdog"):
                rest.append(f"unit {f}")
    for p in ((RC_LINK, CORE_DIR) if kept_pkg else (INIT, RC_LINK, KEEP, CORE_DIR) + LINKS):
        if os.path.lexists(p):
            rest.append(p)
    for p in (state, product):
        if p and os.path.lexists(p):
            rest.append(p)
    if state:
        base = state.rstrip("/")
        parent = os.path.dirname(base) or "/"
        for f in sorted(os.listdir(parent)) if os.path.isdir(parent) else []:
            if re.fullmatch(re.escape(os.path.basename(base)) + r"\.(left|before-restore|restore)-\d+", f):
                rest.append(os.path.join(parent, f))
    if not kept_pkg and pkg_installed():
        rest.append(f"package {PKG}")
    if shutil.which("systemctl") and os.path.isdir("/run/systemd/system"):
        for ln in run("systemctl", "list-units", "--all", "--plain", "--no-legend", "anchormesh*", "anchor-*").stdout.splitlines():
            u = (ln.split() or [""])[0]
            if u and not u.startswith("anchor-softdog") and " not-found " not in f" {ln} " and " active " in f" {ln} ":
                rest.append(f"active {u}")
    return rest


# ------------------------------------------------------------------------------------------------ logs
def log_units(wg_if="am0"):
    return ["anchormesh-*", "anchor-*", f"wg-quick@{wg_if}.service"]


def logs(st, lines=100, follow=False, since=None, show=False):
    """`anchormesh logs`: the journal of the product's services (systemd) or logread (OpenWrt)."""
    wg_if = "am0"
    if st.exists():
        try:
            wg_if = st.load().cluster["wg_if"]
        except aj.JoinError:
            pass
    if os.path.isfile("/etc/openwrt_release") or not shutil.which("journalctl"):
        if not shutil.which("logread"):
            raise aj.JoinError("logs_none", 500)
        argv = ["logread", "-e", "anchormesh"] + (["-f"] if follow else [])
        if not follow:
            argv = ["sh", "-c", f"logread -e anchormesh | tail -n {int(lines)}"]
    else:
        argv = ["journalctl", "--no-pager", "-o", "short-iso", "-n", str(int(lines))]
        for u in log_units(wg_if):
            argv += ["-u", u]
        if since:
            argv += ["--since", since]
        if follow:
            argv.append("-f")
    if show:
        return argv
    return subprocess.call(argv)
