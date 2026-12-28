"""Run in a disposable Linux network namespace; no Docker or live peer needed."""
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"lib"))
import anchor_routing as ar


class State:
    cluster = dict(routing="babel", route_table=110, cidr="10.99.0.0/26", wg_if="am0")

    def self_member(self):
        return {"role": "anchor"}


def ip(*args, check=True):
    return subprocess.run(["ip", "-4", *args], capture_output=True, text=True, check=check)


if __name__ == "__main__":
    if os.stat("/proc/1/ns/net") == os.stat("/proc/self/ns/net"):
        sys.exit("use sudo unshare -n python3 -B tests/carrier-return-test.py")
    st = State()
    peer = "10.99.0.3"
    link = "am0l3"
    wanted = {(peer+"/32", link)}
    ip("link", "add", link, "type", "dummy")
    ip("link", "set", link, "up")
    ip("addr", "add", "10.99.0.6/32", "dev", link)
    ip("route", "add", peer, "dev", link)
    ip("rule", "add", "pref", "32700", "to", st.cluster["cidr"], "lookup", "110")
    ip("route", "add", "unreachable", peer, "table", "110", "proto", "babel", "metric", "4294967295")
    assert ip("route", "get", peer, check=False).returncode
    for _ in range(2):
        ar.carrier_returns(st, wanted)
        assert "metric 514" in ip("route", "get", "fibmatch", peer).stdout
    for metric in ("513", "512", "511"):
        ip("route", "add", peer, "table", "110", "dev", link, "metric", metric)
        assert "metric "+metric in ip("route", "get", "fibmatch", peer).stdout
    ar.carrier_returns(st, {("10.99.0.4/32", link)})
    rows = ip("route", "show", "table", "110", "proto", "197").stdout.splitlines()
    assert len(rows) == 1 and rows[0].startswith("10.99.0.4 ")
    ar.carrier_returns(st, set())
    assert not ip("route", "show", "table", "110", "proto", "197").stdout
    assert "metric 511" in ip("route", "get", "fibmatch", peer).stdout
    print("PASS unreachable, direct return, priority, address move and withdrawal")
