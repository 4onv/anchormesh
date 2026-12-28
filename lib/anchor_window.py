"""Per-destination protection during a bounded routing change.

The owner installs and removes the temporary routes. Its abort callback must
start rollback independently of the caller. Never restore the primary inside
an aborted window: the owner releases the routes after revision agreement.
"""
import ipaddress
import math
import time


def site_route_groups(st, pins):
    """Use only local, cluster-bound probe pins and the site's filtered routes.

    A site doesn't get the remote site roster. The caller supplies the approved
    carrier-to-prefix bindings for this operation, never a membership response.
    """
    from anchor_join import site_routes

    if (st.role != "site" or pins.get("cluster") != st.cluster["id"]
            or pins.get("site") != st.cluster["self"] or not pins.get("targets")
            or not isinstance(pins["targets"], dict)):
        raise ValueError("wrong probe profile")
    allowed = set(site_routes(st))
    network = ipaddress.IPv4Network(st.cluster["cidr"])
    occupied = {ipaddress.IPv4Interface(m["address"]).ip for m in st.cluster["members"]}
    occupied.update((network.network_address, network.broadcast_address))
    groups, used = {}, []
    for address, prefixes in pins["targets"].items():
        carrier = ipaddress.IPv4Address(address)
        if (str(carrier) != address or carrier not in network or carrier in occupied
                or not isinstance(prefixes, list)):
            raise ValueError("invalid probe target")
        groups[address] = _group(str(carrier)+"/32", prefixes, allowed, network, used)
    return groups


def _group(carrier, prefixes, allowed, network, used):
    group = [carrier]
    for prefix in prefixes:
        lan = ipaddress.IPv4Network(prefix)
        if (str(lan) != prefix or prefix not in allowed or lan.overlaps(network)
                or any(lan.overlaps(other) for other in used)):
            raise ValueError("unapproved or overlapping LAN")
        used.append(lan)
        group.append(prefix)
    return tuple(group)


def route_groups(cluster, approved):
    """Group locally approved LANs with their site's mandatory echo /32.

    approved maps remote site names to exact allowed LAN prefixes. An empty
    prefix list is a carrier-only peer. Never infer LAN access from membership.
    """
    network = ipaddress.IPv4Network(cluster["cidr"])
    groups = {}
    used = []
    for name, prefixes in approved.items():
        member, = [m for m in cluster["members"] if m["name"] == name]
        carrier = ipaddress.IPv4Network(member["address"])
        if (member["role"] != "site" or name == cluster["self"] or carrier.prefixlen != 32
                or not carrier.subnet_of(network)
                or any(m is not member and ipaddress.IPv4Interface(m["address"]).ip == carrier.network_address
                       for m in cluster["members"])):
            raise ValueError("invalid remote site carrier")
        groups[str(carrier.network_address)] = _group(
            str(carrier), prefixes, member.get("prefixes", ()), network, used)
    return groups


class PathWindow:
    def __init__(self, paths, deadline, probe, abort, replace, clock=time.monotonic, sleep=time.sleep):
        """paths maps each destination to its ordered, locally approved links."""
        self.paths = {dst: tuple(links) for dst, links in paths.items()}
        if not self.paths or any(len(p) < 2 or len(set(p)) != len(p) for p in self.paths.values()):
            raise ValueError("distinct primary and alternate links required")
        if not math.isfinite(deadline) or deadline <= clock():
            raise ValueError("expired path window")
        self.deadline, self.clock, self.sleep = deadline, clock, sleep
        self.probe, self.abort, self.replace = probe, abort, replace
        self.selected = {dst: links[0] for dst, links in self.paths.items()}
        self.misses = dict.fromkeys(self.paths, 0)
        self.aborted = False
        self.closed = False

    def _abort(self):
        if not self.aborted:
            self.aborted = True
            self.abort()

    def _alternate(self, dst):
        limit = min(self.deadline, self.clock() + 5)
        streaks = dict.fromkeys(self.paths[dst][1:], 0)
        while self.clock() < limit:
            for link in sorted(streaks, key=streaks.get, reverse=True):
                if self.clock() >= limit:
                    return None
                ok = self.probe(link, dst)
                streaks[link] = streaks[link] + 1 if ok is True else 0
                if streaks[link] == 2 and self.clock() < limit:
                    return link
                if streaks[link]:
                    break  # confirm before spending the budget on slower links
            self.sleep(min(.15, max(0, limit - self.clock())))
        return None

    def step(self):
        """Call once per sampling interval. Any exception requires owner cleanup."""
        if self.closed:
            raise RuntimeError("closed path window")
        try:
            for dst, link in self.selected.items():
                if self.clock() >= self.deadline:
                    raise TimeoutError("path window expired")
                ok = self.probe(link, dst)
                if self.clock() >= self.deadline:
                    raise TimeoutError("path window expired")
                if ok is None:
                    raise RuntimeError("unverified probe policy")
                self.misses[dst] = 0 if ok is True else self.misses[dst] + 1
                if self.misses[dst] < 2:
                    continue
                self._abort()
                if link != self.paths[dst][0]:
                    raise RuntimeError("alternate failed; release to Babel")
                alternate = self._alternate(dst)
                if alternate is None or self.clock() >= self.deadline:
                    raise RuntimeError("no verified alternate; release to Babel")
                self.replace(dst, alternate)
                self.selected[dst] = alternate
                self.misses[dst] = 0
        except Exception:
            self.closed = True
            self._abort()
            raise
