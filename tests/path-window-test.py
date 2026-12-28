"""Path decisions with deterministic probe failures and a monotonic clock."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from anchor_window import PathWindow, route_groups, site_route_groups
from types import SimpleNamespace
from unittest.mock import patch


class GroupsTest(unittest.TestCase):
    def setUp(self):
        self.cluster = {"cidr": "10.99.0.0/26", "self": "hub", "members": [
            {"name": "left", "role": "site", "address": "10.99.0.7/32",
             "prefixes": ["192.168.7.0/24", "192.168.8.0/24"]},
            {"name": "right", "role": "site", "address": "10.99.0.9/32",
             "prefixes": ["192.168.7.0/25"]}]}

    def test_cover_transit_echo_without_expanding_access(self):
        self.assertEqual(route_groups(self.cluster, {"left": ["192.168.7.0/24"], "right": []}),
                         {"10.99.0.7": ("10.99.0.7/32", "192.168.7.0/24"),
                          "10.99.0.9": ("10.99.0.9/32",)})

    def test_reject_ambiguous_or_unadvertised_routes(self):
        for approved in ({"left": ["192.168.7.0/24"], "right": ["192.168.7.0/25"]},
                         {"left": ["192.168.7.0/25"]}, {"unknown": []}):
            with self.assertRaises(ValueError):
                route_groups(self.cluster, approved)

    def test_unselected_member_cannot_share_carrier(self):
        self.cluster["members"][1]["address"] = "10.99.0.7/32"
        with self.assertRaises(ValueError):
            route_groups(self.cluster, {"left": []})

    @patch("anchor_join.site_routes", return_value=["192.168.7.0/24"])
    def test_local_profile_without_remote_roster(self, filtered):
        self.cluster.update(id="test", self="left", routes=["192.168.8.0/24", "192.168.7.0/24"])
        self.cluster["members"] = [dict(name="left", address="10.99.0.3/32", role="site"),
                                   dict(name="hub", address="10.99.0.1/32", role="anchor")]
        st = SimpleNamespace(role="site", cluster=self.cluster)
        pins = dict(cluster="test", site="left", targets={"10.99.0.9": ["192.168.7.0/24"], "10.99.0.8": []})
        self.assertEqual(site_route_groups(st, pins), {"10.99.0.9": ("10.99.0.9/32", "192.168.7.0/24"),
                                                      "10.99.0.8": ("10.99.0.8/32",)})
        filtered.assert_called_once_with(st)
        for change in [dict(cluster="other"), dict(site="right"), dict(targets={"10.99.0.9": ["192.168.8.0/24"]}),
                       *(dict(targets={f"10.99.0.{i}": []}) for i in (0, 1, 3, 63, 64))]:
            with self.assertRaises(ValueError):
                site_route_groups(st, dict(pins, **change))


class WindowTest(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.events = []
        self.fail = {("a", "one")}
        self.window = PathWindow({"one": ("a", "b", "c"), "two": ("a", "c")}, 30,
                                 self.probe, lambda: self.events.append("abort"),
                                 lambda d, l: self.events.append((d, l)), lambda: self.now, self.advance)

    def advance(self, seconds):
        self.now += seconds

    def probe(self, link, dst):
        self.advance(.1)
        return (link, dst) not in self.fail

    def test_selective_and_sticky(self):
        self.fail.add(("b", "one"))
        self.window.step()
        self.assertEqual(self.events, [])
        self.window.step()
        self.assertEqual(self.events, ["abort", ("one", "c")])
        self.fail.clear()
        self.window.step()
        self.assertEqual(self.window.selected, {"one": "c", "two": "a"})
        self.fail.add(("a", "two"))
        self.window.step()
        self.window.step()
        self.assertEqual(self.events, ["abort", ("one", "c"), ("two", "c")])
        self.fail.add(("c", "one"))
        self.window.step()
        with self.assertRaisesRegex(RuntimeError, "alternate failed"):
            self.window.step()
        self.assertEqual(len(self.events), 3)

    def test_flapping_alternates(self):
        counts = {"b": 0, "c": 1}

        def probe(link, dst):
            if link == "a":
                return self.probe(link, dst)
            counts[link] += 1
            return counts[link] % 2 == 0

        self.window.probe = probe
        self.window.step()
        with self.assertRaisesRegex(RuntimeError, "no verified"):
            self.window.step()
        self.assertEqual(self.events, ["abort"])
        self.assertLess(self.now, 6)

    def test_late_reply(self):
        self.window.deadline = .6
        self.window.step()
        with self.assertRaisesRegex(RuntimeError, "no verified"):
            self.window.step()
        self.assertEqual(self.events, ["abort"])

    def test_partial_write_not_replayed(self):
        def partial(dst, link):
            self.events.append("partial")
            raise OSError("route write")

        self.window.replace = partial
        self.window.step()
        with self.assertRaises(OSError):
            self.window.step()
        with self.assertRaisesRegex(RuntimeError, "closed"):
            self.window.step()
        self.assertEqual(self.events, ["abort", "partial"])

    def test_unknown_probe(self):
        self.window.probe = lambda *_: None
        with self.assertRaisesRegex(RuntimeError, "unverified"):
            self.window.step()
        self.assertEqual(self.events, ["abort"])


if __name__ == "__main__":
    unittest.main()
