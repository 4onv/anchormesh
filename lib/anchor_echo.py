"""Temporary symmetric carrier probes. The separate owner removes only its own additions."""
import contextlib
import json
import math
import os
from pathlib import Path
import select
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import anchor_routing as ar
import anchor_trust as at
from anchor_window import site_route_groups

TABLE = "anchormesh_echo"
PREFIX = b"AME1"


def command(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, timeout=3, check=True).stdout


def plan(st, pins):
    groups = site_route_groups(st, pins)
    links = {}
    for peer in at.effective(st):   # the links this site has (the anchor-set document of a site)
        dev = ar.link_if(st, peer)
        # The carrier address, unlike the local interface index, is common to both sites.
        mark = 19600 + ar.host_n(st, peer)
        if not 19600 < mark < 32766 or mark in links.values() or dev in links:
            raise ValueError("invalid probe link")
        if command("wg", "show", dev, "peers").split() != [peer["public_key"]]:
            raise ValueError("wrong probe peer")
        links[dev] = mark
    if len(links) < 2 or len(links)*len(groups) > 64:
        raise ValueError("probe window requires multiple links and at most 64 paths")
    return st.carrier_ip(), groups, links


def install(src, groups, links, deadline, stack):
    ids = set(links.values())
    for kind, args in (("rule", ["show"]), ("route", ["show", "table", "all"])):
        for row in json.loads(command("ip", "-j", "-N", "-4", kind, *args)):
            if row.get("priority") in ids or str(row.get("table")) in set(map(str, ids)):
                raise RuntimeError("probe table or priority already in use")
    rules = []
    for dev, mark in links.items():
        key = str(mark)
        for dst in groups:
            for kind, args in (
                ("route", ["table", key, dst+"/32", "dev", dev, "src", src, "proto", "196"]),
                ("rule", ["pref", key, "from", src+"/32", "to", dst+"/32", "fwmark", key, "lookup", key]),
            ):
                if time.monotonic() >= deadline:
                    raise TimeoutError("probe installation expired")
                command("ip", "-4", kind, "add", *args)
                stack.callback(command, "ip", "-4", kind, "del", *args)
            rules.append(f"ip saddr {src} ip daddr {dst} ip length 1228 icmp type echo-reply "
                         f"icmp id {key} @th,64,32 0x{PREFIX.hex()} meta mark set {key}")
    # Exclusive creation and all chains in one transaction: never reuse another owner's table.
    command("nft", "-f", "-", data=f"create table ip {TABLE}\ntable ip {TABLE} {{\n"
            "chain reply { type route hook output priority -150; policy accept;\n"
            + "\n".join(rules) + "\n}\n}\n")
    stack.callback(command, "nft", "delete", "table", "ip", TABLE)


def owner(directory, deadline):
    from anchor_join import State
    if not time.monotonic() < deadline <= time.monotonic()+150:
        raise ValueError("invalid probe deadline")
    pins = json.loads(sys.stdin.buffer.readline(65536))
    spec = plan(State(directory).load(), pins)
    with contextlib.ExitStack() as stack:
        install(*spec, deadline, stack)
        if time.monotonic() >= deadline:
            raise TimeoutError("probe setup expired")
        print(json.dumps(spec), flush=True)
        select.select([sys.stdin], [], [], max(0, deadline-time.monotonic()))


@contextlib.contextmanager
def lease(st, pins, seconds, *, until=None):
    """Yield a Fence.path_probe callback. EOF, including caller death, releases the policy."""
    if type(seconds) is not int or not 1 <= seconds <= 150:
        raise ValueError("invalid probe duration")
    src, groups, links = plan(st, pins)
    deadline = time.monotonic() + seconds
    if until is not None:
        deadline = min(deadline, until)
        if deadline <= time.monotonic():
            raise TimeoutError("expired probe request")
    proc = subprocess.Popen([sys.executable, "-IB", __file__, st.dir, str(deadline)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
    try:
        proc.stdin.write(json.dumps(pins).encode()+b"\n")
        proc.stdin.flush()
        if not select.select([proc.stdout], [], [], min(seconds, 15))[0]:
            raise TimeoutError("probe owner unavailable")
        if proc.stdout.readline().strip() != json.dumps([src, groups, links]).encode():
            raise RuntimeError("probe owner did not confirm plan")

        def probe(dst, source, dev):
            if (source != src or dst not in groups or dev not in links or proc.poll() is not None
                    or time.monotonic() >= deadline):
                return None
            mark = links[dev]
            result = ar.path_echo(dst, source, dev, mark, mark, mark, PREFIX)
            return result if time.monotonic() < deadline and proc.poll() is None else None

        yield probe
    finally:
        proc.stdin.close()
        proc.stdout.close()
        if proc.wait(timeout=15):
            raise RuntimeError("probe owner failed; verify cleanup")


class SiteFence(ar.Fence):
    """Optional local request, read only at tick boundaries. Never extend a lease on restart."""
    def __init__(self, st, log):
        super().__init__(lambda: st.carrier_ip(), st.cluster["cidr"], ar.link_prefix(st), log,
                         port=ar.babel_port(st), table=ar.route_table(st))
        self.directory = st.dir
        self.request = Path(st.p("echo-window.json"))
        self.active = None
        self.resources = contextlib.ExitStack()

    def release(self):
        self.active = self.path_probe = None
        self.fails.clear()
        self.ups.clear()
        self.resources.close()

    def refresh(self):
        from anchor_join import State
        state = State(self.directory)
        current = state.read_json(self.request)
        if current is None:
            if self.active:
                self.release()
            return
        start, end = current["start"], current["until"]
        if (not all(type(t) in (int, float) and math.isfinite(t) for t in (start, end))
                or not start <= time.monotonic() < end <= start+150
                or current["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()):
            if self.active:
                self.release()
            return
        state.load()
        pins = current["pins"]
        snapshot = (current, plan(state, pins))
        if self.active == snapshot:
            return
        self.release()
        self.path_probe = self.resources.enter_context(lease(state, pins, 150, until=end))
        self.active = snapshot

    def step(self, now=None):
        try:
            self.refresh()
        except Exception as exc:
            self.release()
            self.log(f"echo-window: {exc}")
        return super().step(now)

    def loop(self):
        try:
            super().loop()
        finally:
            self.release()


if __name__ == "__main__":
    owner(sys.argv[1], float(sys.argv[2]))
