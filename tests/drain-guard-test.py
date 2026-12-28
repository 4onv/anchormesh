"""Linux integration test: run only in a disposable --network none container with NET_ADMIN."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

if not Path("/.dockerenv").exists() or os.listdir("/sys/class/net") != ["lo"]:
    print("SKIP requires a disposable isolated container")
    raise SystemExit(0)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import anchor_join
import anchor_rekey as rk


def ip(*args):
    return subprocess.check_output(["ip", "-4", *args], text=True)


def routes():
    return ip("route", "show", "table", "110", "proto", "static")


site = dict(name="east", role="site", address="10.99.0.2/32", prefixes=["192.0.2.0/24"])
state = SimpleNamespace(role="anchor", cluster=dict(routing="babel", wg_if="am0", cidr="10.99.0.0/24",
                                                    babel_port=6697), members=[site],
                        carrier_ip=lambda m=None: "10.99.0.2" if m else "10.99.0.1")
ip("link", "add", "am0l2", "type", "dummy")
ip("link", "set", "am0l2", "up")
ip("addr", "add", "10.99.0.1/32", "dev", "am0l2")
for prefix in (site["address"], *site["prefixes"]):
    ip("route", "add", prefix, "dev", "am0l2", "table", "110", "proto", "babel", "metric", "512")

with rk.return_paths(state, 10):
    assert routes().count("metric 513") == 2
assert not routes()
print("PASS clean exit")

r, w = os.pipe()
pid = os.fork()
if not pid:
    os.close(r)
    with rk.return_paths(state, 20):
        os.write(w, b"1")
        signal.pause()
    os._exit(1)
os.close(w)
assert os.read(r, 1) == b"1"
os.close(r)
assert routes().count("metric 513") == 2
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
for _ in range(50):
    if not routes():
        break
    time.sleep(.04)
assert not routes()
print("PASS CLI killed, guard released by EOF")

try:
    with rk.return_paths(state, 1):
        assert routes().count("metric 513") == 2
        time.sleep(1.3)
        assert not routes()
    raise AssertionError("expired guard accepted")
except anchor_join.JoinError:
    pass
print("PASS deadline cleanup with stalled CLI")

ip("route", "add", site["prefixes"][0], "dev", "am0l2", "table", "110", "proto", "static", "metric", "513")
before = routes()
try:
    with rk.return_paths(state, 10):
        raise AssertionError("overwrote foreign route")
except anchor_join.JoinError:
    pass
assert routes() == before
print("PASS partial install rolled back, foreign route unchanged")
