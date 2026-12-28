"""Disposable --network none test: lose a console and a shared target WAN."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import anchor_management as management


def run(*args, rc=0, **kwargs):
    p = sp.run(args, text=True, capture_output=True, timeout=40, **kwargs)
    assert p.returncode == rc, (args[0], p.returncode, p.stderr[-600:])
    return p.stdout.strip()


def ns(node, *args):
    return ["ip", "netns", "exec", node, *args]


def lab(base, processes):
    nodes = ["branch", "east", "west", "primary", "reserve", "hub", "other"]
    ips = {node: f"198.18.40.{i}" for i, node in enumerate(nodes, 1)}
    run("ip", "link", "add", "lan", "type", "bridge")
    run("ip", "link", "set", "lan", "up")
    for node in nodes:
        run("ip", "netns", "add", node)
        run("ip", "link", "add", node, "type", "veth", "peer", "name", "wan", "netns", node)
        run("ip", "link", "set", node, "master", "lan")
        run("ip", "link", "set", node, "up")
        run("ip", "-n", node, "addr", "add", ips[node]+"/24", "dev", "wan")
        for dev in ("lo", "wan"):
            run("ip", "-n", node, "link", "set", dev, "up")

    def key(label):
        path = base/label
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path)
        return Path(str(path)+".pub").read_text()

    def start(node, *args):
        processes.append(sp.Popen(ns(node, *args), stdin=sp.DEVNULL))

    def wait_port(node, port):
        end = time.monotonic()+7
        while time.monotonic() < end:
            if run(*ns(node, "ss", "-Htl", "sport", "=", ":"+str(port))):
                return
            time.sleep(.1)
        raise RuntimeError("missing listener: "+node)

    admins = key("primary-user")+key("reserve-user")
    jumps = key("primary-hop")+key("reserve-hop")
    tunnel = key("tunnel")
    known = base/"known"
    for node in ("branch", "east", "west"):
        with known.open("a") as f:
            f.write(node+" "+key(node))
        auth = base/(node+".auth")
        auth.write_text(admins if node == "branch" else
                        'restrict,port-forwarding,permitlisten="127.0.0.1:22000" '+tunnel+jumps)
        conf = base/(node+".conf")
        addr = "127.0.0.1" if node == "branch" else ips[node]
        conf.write_text(f"""ListenAddress {addr}:21000
HostKey {base/node}
AuthorizedKeysFile {auth}
PidFile {base}/{node}.pid
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
GatewayPorts no
LogLevel ERROR
""")
        start(node, "/usr/sbin/sshd", "-D", "-e", "-f", conf)
        wait_port(node, 21000)

    def receiver(node, identity):
        return dict(alias=node, host=ips[node], port=21000, identity=str(base/identity), user="root")

    for node in ("east", "west"):
        command = management.reverse(dict(known_hosts=str(known), receiver=receiver(node, "tunnel"),
                                          listen=22000, local_port=21000))
        start("branch", *command)
        wait_port(node, 22000)

    for node in ("primary", "reserve"):
        pins = base/(node+".known")
        pins.write_bytes(known.read_bytes())
        config = dict(known_hosts=str(pins), target=dict(alias="branch", user="root",
                      identity=str(base/(node+"-user"))), channels=[
            dict(name=relay, jump=receiver(relay, node+"-hop"), host="127.0.0.1", port=22000,
                 domains=["branch-wan", relay]) for relay in ("east", "west")])
        (base/(node+".json")).write_text(json.dumps(config))

    def check(node, action, rc):
        return json.loads(run(*ns(node, sys.executable, "-IB", ROOT/"bin/anchormesh", "management",
                                  action, base/(node+".json")), rc=rc))

    initial = check("primary", "guard", 1)
    assert initial["status"] == "single-domain" and list(initial["channels"].values()) == ["login"]*2
    print("PASS shared WAN blocks guard despite two working reverse SSH relays", flush=True)
    state = base/"state"
    state.mkdir()
    roots = {"hub": base/"hub-state", "branch": state, "other": base/"other-state"}
    members = []
    for i, (node, root) in enumerate(roots.items(), 1):
        root.mkdir(exist_ok=True)
        private = run("wg", "genkey")
        (root/"wg.key").write_text(private+"\n")
        row = dict(name=node, role="anchor" if node == "hub" else "site", address=f"10.99.0.{i}/32",
                   public_key=run("wg", "pubkey", input=private+"\n"), prefixes=[], via="hub", added=i)
        if node == "hub":
            row.update(endpoint=ips[node]+":51820", join=ips[node]+":7946")
        members.append(row)
    run(*ns("hub", "sysctl", "-w", "net.ipv4.ip_forward=1"))
    for node, root in roots.items():
        view = members if node == "hub" else [m for m in members if m["name"] in ("hub", node)]
        (root/"cluster.json").write_text(json.dumps(dict(v=1, id="abcdef0123456789",
            self=node, members=view, cidr="10.99.0.0/26", wg_if="am0",
            listen_port=51820, join_port=7946, routing="babel")))
        run(*ns(node, sys.executable, "-IB", "-c", """
import sys
sys.path.insert(0, sys.argv[1])
import anchor_join as aj
import anchor_core as ac
ac.setup_locale({})
st = aj.State(sys.argv[2])
st.load()
assert not aj.apply_wg(st)
conf = aj.ar.anchor_babeld_conf(st) if st.role == "anchor" else aj.ar.site_babeld_conf(st, [])
try:
    aj.ar.babeld_ensure(st, conf)
except RuntimeError:
    from pathlib import Path
    logfile = Path(st.p("babeld.log"))
    print(st.name, logfile.read_text()[-300:] if logfile.exists() else conf, file=sys.stderr)
    raise
assert aj.ar.babeld_pid(st)
""", ROOT/"lib", root))

    def routed():
        rows = json.loads(run("ip", "-n", "branch", "-j", "-4", "route", "show", "proto", "babel"))
        return any(row.get("dst") in ("10.99.0.3", "10.99.0.3/32")
                   and row.get("type", "unicast") == "unicast" and row.get("dev") == "am0l1"
                   for row in rows)

    def verify_data():
        echo = """
import os, socket, struct, sys, time
sys.path.insert(0, sys.argv[1])
from anchor_routing import _csum
packet = struct.pack("!BBHHH", 8, 0, 0, 4411, 1) + os.urandom(1200)
with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
    sock.bind(("10.99.0.2", 0))
    sock.connect(("10.99.0.3", 0))
    sock.send(packet[:2] + struct.pack("!H", _csum(packet)) + packet[4:])
    end = time.monotonic() + 1
    while (left := end - time.monotonic()) > 0:
        sock.settimeout(left)
        try:
            data = sock.recv(2048)
        except socket.timeout:
            break
        reply = data[4*(data[0] & 15):]
        if reply[:2] == bytes(2) and reply[4:] == packet[4:]:
            sys.exit(0)
sys.exit(1)
"""
        deadline = time.monotonic()+30
        while time.monotonic() < deadline:
            if routed():
                result = sp.run(ns("branch", sys.executable, "-IB", "-c", echo, ROOT/"lib"), timeout=4,
                                capture_output=True, text=True)
                if result.returncode == 0:
                    return
                if result.stderr:
                    raise RuntimeError(result.stderr)
            time.sleep(.25)
        raise RuntimeError("no data through Babel")
    # Establish the fixture baseline at the local console, before failure injection.
    site = ns("branch", sys.executable, "-IB", ROOT/"bin/anchormesh", "--state", state, "site")
    pending = state/"rollback/rollback.json"
    run(*site, "--mtu", "1360", "--rollback-s", "60")
    baseline = json.loads(pending.read_text())["id"]
    run(*site, "confirm", "--id", baseline)
    verify_data()
    print("PASS remote site reachable through WireGuard and Babel before change", flush=True)
    def remote(console, relay, command):
        profile = json.loads((base/(console+".json")).read_text())
        ssh = management.channels(profile)[relay][0]
        return run(*ns(console, *ssh, command))

    # Deliberately leave the change unconfirmed. No guard override.
    remote("primary", "east", f"python3 -IB {ROOT}/bin/anchormesh --state {state} site --mtu 1320 --rollback-s 15")
    record = json.loads(pending.read_text())
    assert record["id"] != baseline and not record["auto"]
    assert "mtu 1320 " in run("ip", "-n", "branch", "link", "show", "am0l1")
    run("ip", "link", "del", "primary")
    assert check("primary", "check", 1)["status"] == "down"
    other = check("reserve", "check", 0)
    assert other["boot_id"] == initial["boot_id"] and other["channels"] == initial["channels"]
    assert json.loads(remote("reserve", "west", f"cat {pending}"))["id"] == record["id"]
    print("PASS independent console keys and fresh logins after primary link removal", flush=True)
    run("ip", "link", "set", "branch", "down")
    assert check("reserve", "check", 1)["status"] == "down"
    print("PASS both sessions unavailable during shared WAN failure", flush=True)
    deadline = time.monotonic()+22
    while time.monotonic() < deadline:
        if not pending.exists() and "mtu 1360 " in run("ip", "-n", "branch", "link", "show", "am0l1"):
            break
        time.sleep(.2)
    else:
        raise RuntimeError("local rollback did not restore WireGuard during WAN outage")
    rolled = json.loads((state/"site-rolled-back.json").read_text())
    assert rolled["why"] == "timer" and rolled["fp"] == record["fp"]
    print("WAN down routes", run("ip", "-n", "branch", "-4", "route", "show"), flush=True)
    assert not routed(), "stale Babel route during WAN failure"
    run(*ns("branch", sys.executable, "-IB", "-c", """
import errno, socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    error = sock.connect_ex(("10.99.0.3", 20080))
    assert error in (errno.EHOSTUNREACH, errno.ENETUNREACH), error
"""))
    print("PASS detached timer restored WireGuard MTU while WAN remained down", flush=True)
    run("ip", "link", "set", "branch", "up")
    # The two reverse SSH connections can recover on different TCP retransmissions.
    # Retry only loss of connectivity. A new boot or a false redundancy claim must fail.
    started = time.monotonic()
    while True:
        restored = check("reserve", "guard", 1)
        elapsed = time.monotonic() - started
        assert restored["status"] in ("down", "single-domain")
        if restored["status"] == "single-domain":
            assert restored["boot_id"] == initial["boot_id"]
        if elapsed > 30:
            raise RuntimeError(f"reverse SSH did not recover in 30s: {restored['channels']}")
        if restored["channels"] == initial["channels"]:
            print(f"Both reverse SSH logins restored after {elapsed:.1f}s", flush=True)
            break
        time.sleep(.5)
    assert restored["boot_id"] == initial["boot_id"] and restored["channels"] == initial["channels"]
    assert restored["status"] == "single-domain"
    assert json.loads(remote("reserve", "west", f"cat {state}/site-applied.json"))["confirmed"] == baseline
    verify_data()
    print("PASS Babel route and 1200-byte echo recovered after WAN restoration", flush=True)
    print("PASS restored target boot and logins; guard still refuses shared WAN", flush=True)


if __name__ == "__main__":
    if not Path("/.dockerenv").exists() or os.listdir("/sys/class/net") != ["lo"]:
        raise SystemExit("requires disposable --network none container")
    os.umask(0o077)
    processes = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            lab(Path(tmp), processes)
        finally:
            for proc in reversed(processes):
                proc.terminate()
                proc.wait(timeout=5)
