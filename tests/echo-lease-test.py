"""Two independent WireGuard paths, no routable underlay outside a disposable container."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

lib = Path(__file__).resolve().parents[1]/"lib"
sys.path.insert(0, str(lib))
from anchor_echo import lease, command, SiteFence
from anchor_join import State

if not Path("/.dockerenv").exists() or os.listdir("/sys/class/net") != ["lo"]:
    raise SystemExit("requires isolated container")

remote = ["ip", "netns", "exec", "peer"]
command("ip", "netns", "add", "peer")
command("ip", "link", "add", "left", "type", "veth", "peer", "name", "right", "netns", "peer")
with tempfile.TemporaryDirectory() as tmp:
    keys = {}
    for i in (1, 2):
        for n in (1, 2):
            secret = command("wg", "genkey")
            keys[i, n] = secret, command("wg", "pubkey", data=secret).strip()
    for i, prefix, dev in [(1, [], "left"), (2, remote, "right")]:
        j = 3-i
        command(*prefix, "ip", "link", "set", dev, "up")
        command(*prefix, "ip", "addr", "add", f"198.18.0.{i}/30", "dev", dev)
        members = [dict(role="site", name=dev, address=f"10.99.0.{i+2}/32")]
        for n in (1, 2):
            link = f"am0l{n}"
            command(*prefix, "ip", "link", "add", link, "type", "wireguard")
            command(*prefix, "wg", "set", link, "private-key", "/dev/stdin", "listen-port", str(52000+n),
                    "peer", keys[j,n][1], "endpoint", f"198.18.0.{j}:{52000+n}", "allowed-ips", "10.99.0.0/26",
                    data=keys[i,n][0])
            command(*prefix, "ip", "addr", "add", members[0]["address"], "dev", link)
            command(*prefix, "ip", "link", "set", link, "up")
            command(*prefix, "sysctl", "-w", f"net.ipv4.conf.{link}.rp_filter=2")
            members.append(dict(name=f"a{n}", role="anchor", address=f"10.99.0.{n}/32", public_key=keys[j,n][1]))
        command(*prefix, "ip", "route", "add", f"10.99.0.{j+2}/32", "dev", "am0l1")
        root = Path(tmp)/dev
        root.mkdir()
        (root/"cluster.json").write_text(json.dumps(dict(v=1, id="abcdef0123456789", self=dev,
            members=members, cidr="10.99.0.0/26", wg_if="am0", routing="babel")))
        (root/"pins").write_text(json.dumps(dict(cluster="abcdef0123456789", site=dev,
                                                 targets={f"10.99.0.{j+2}": []})))

    def clean(*prefix):
        routes = command(*prefix, "ip", "-4", "route", "show", "table", "all", "proto", "196")
        rules = command(*prefix, "ip", "-4", "rule", "show")
        return not routes and "19601:" not in rules and "19602:" not in rules and \
            "anchormesh_echo" not in command(*prefix, "nft", "list", "tables")

    st = State(Path(tmp)/"left").load()
    pins = st.read_json("pins")
    command("nft", "add", "table", "ip", "anchormesh_echo")
    try:
        with lease(st, pins, 10):
            raise AssertionError("foreign table accepted")
    except RuntimeError:
        command("nft", "delete", "table", "ip", "anchormesh_echo")
    assert clean()
    print("PASS late collision preserves foreign table and unwinds additions", flush=True)
    with lease(st, pins, 15) as probe:
        args = ("10.99.0.4", "10.99.0.3")
        assert probe(*args, "am0l1") is True
        assert probe(*args, "am0l2") is False
        assert probe("10.99.0.5", args[1], "am0l1") is None
        child = sp.Popen([*remote, sys.executable, "-IB", "-c", """
import sys, time
sys.path.insert(0, sys.argv[1])
from anchor_echo import lease
from anchor_join import State
st = State(sys.argv[2]).load()
with lease(st, st.read_json("pins"), 20):
    print("armed", flush=True)
    time.sleep(25)
""", lib, Path(tmp)/"right"], stdout=sp.PIPE)
        assert child.stdout.readline() == b"armed\n"
        assert probe(*args, "am0l2") is True
        print("PASS asymmetric return rejected, symmetric return verified", flush=True)
        child.kill()
        child.wait(timeout=3)
        end = time.monotonic()+4
        while time.monotonic() < end and not clean(*remote):
            time.sleep(.1)
        assert clean(*remote) and probe(*args, "am0l2") is False
    assert clean()
    with lease(st, pins, 2) as probe:
        time.sleep(2.3)
        assert clean() and probe(*args, "am0l1") is None
    print("PASS cleanup after caller death, normal close and expiry")
    fence = SiteFence(st, print)
    fence.step()
    assert clean() and fence.path_probe is None
    now = time.monotonic()
    request = dict(start=now, until=now+25, boot="wrong", pins=pins)
    fence.request.write_text(json.dumps(request))
    fence.step()
    assert clean() and fence.path_probe is None
    request["boot"] = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    fence.request.write_text(json.dumps(request))
    fence.step()
    check = fence.path_probe
    assert check(*args, "am0l1") is True and check(*args, "am0l2") is False
    fence.step()
    assert fence.path_probe is check
    fence.request.unlink()
    fence.step()
    assert clean() and fence.path_probe is None and check(*args, "am0l1") is None
    print("PASS agent tick: absent, wrong boot, armed, retained, withdrawn")
