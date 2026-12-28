"""Run only in a disposable Linux container with --network none and netns support."""
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import anchor_routing as routing
from anchor_window import PathWindow

if not Path("/.dockerenv").exists() or os.listdir("/sys/class/net") != ["lo"]:
    raise SystemExit("requires isolated loopback-only container")


def ip(*args):
    subprocess.run(["ip", *args], check=True, timeout=4)


def peer(*args):
    ip("-n", "receiver", *args)


def check():
    return routing.path_echo("192.0.2.2", "192.0.2.1", "leg1", 31001, 31001, 9273, b"test")


ip("netns", "add", "receiver")
try:
    peer("link", "set", "lo", "up")
    ip("address", "add", "192.0.2.1/32", "dev", "lo")
    peer("address", "add", "192.0.2.2/32", "dev", "lo")
    for n in ("1", "2"):
        ip("link", "add", "leg"+n, "type", "veth", "peer", "name", "rx"+n, "netns", "receiver")
        ip("link", "set", "leg"+n, "up")
        peer("link", "set", "rx"+n, "up")
        ip("address", "add", "198.18."+n+".1/30", "dev", "leg"+n)
        peer("address", "add", "198.18."+n+".2/30", "dev", "rx"+n)
        Path("/proc/sys/net/ipv4/conf/leg"+n+"/rp_filter").write_text("2")
        ip("netns", "exec", "receiver", "sh", "-c", "echo 2 > /proc/sys/net/ipv4/conf/rx"+n+"/rp_filter")
    ip("route", "add", "192.0.2.2", "via", "198.18.1.2", "dev", "leg1")
    peer("route", "add", "192.0.2.1", "via", "198.18.1.1", "dev", "rx1")
    assert check() is None, "main route must not substitute for missing probe policy"
    ip("route", "add", "table", "31001", "192.0.2.2", "via", "198.18.1.2", "dev", "leg1")
    ip("rule", "add", "pref", "31001", "fwmark", "31001", "lookup", "31001")
    assert check() is True
    peer("route", "replace", "192.0.2.1", "via", "198.18.2.1", "dev", "rx2")
    assert routing.icmp_probe("192.0.2.2", "192.0.2.1") is True, "asymmetric control must still work"
    assert check() is False, "wrong ingress device"
    peer("route", "replace", "192.0.2.1", "via", "198.18.1.1", "dev", "rx1")
    assert check() is True
    print("PASS missing rule, marked round trip, asymmetric reply rejected, recovery")
    src = "192.0.2.1"
    first, second = "192.0.2.2", "192.0.2.3"
    peer("address", "add", second+"/32", "dev", "lo")
    ip("route", "add", second, "via", "198.18.1.2", "dev", "leg1")
    ip("route", "add", "table", "31001", second, "via", "198.18.1.2", "dev", "leg1")
    for dst in (first, second):
        ip("route", "add", "table", "31002", dst, "via", "198.18.2.2", "dev", "leg2")
        ip("route", "add", "table", "110", dst, "via", "198.18.1.2", "dev", "leg1", "proto", "babel")
    ip("rule", "add", "pref", "31002", "fwmark", "31002", "lookup", "31002")
    peer("route", "add", "table", "31002", src, "via", "198.18.2.1", "dev", "rx2")
    peer("rule", "add", "pref", "31002", "from", first, "to", src, "lookup", "31002")

    def strict(dst, local, dev):
        mark = 31000 + int(dev[-1])
        return routing.path_echo(dst, local, dev, mark, mark, mark, b"test")

    class TestFence(routing.Fence):
        def links(self):
            return ["leg1", "leg2"]

    fence = TestFence(src, "192.0.2.0/24", "leg", table=110, path_probe=strict)
    for _ in range(3):
        fence.step()
    assert not fence.fenced(), "one healthy target still uses leg1"
    events = []
    def move(dst, dev):
        assert events == ["abort"] and dst == first and dev == "leg2"
        ip("route", "replace", dst, "via", "198.18.2.2", "dev", dev)
        events.append(dst)

    window = PathWindow(dict.fromkeys((first, second), ("leg1", "leg2")), time.monotonic()+15,
                        lambda dev, dst: strict(dst, src, dev), lambda: events.append("abort"), move)
    window.step()
    window.step()
    assert events == ["abort", first]
    for dst, dev in ((first, "leg2"), (second, "leg1")):
        assert "dev "+dev in subprocess.check_output(["ip", "route", "get", dst, "from", src], text=True)
        assert routing.icmp_probe(dst, src)
    print("PASS only the asymmetric destination moved after two verified alternate replies")
    peer("rule", "add", "pref", "31003", "from", second, "to", src, "lookup", "31002")
    for _ in range(3):
        fence.step()
    assert fence.fenced() == {"leg1"}
    print("PASS complete group failure fenced only with a common bidirectional alternate")
finally:
    ip("netns", "del", "receiver")
