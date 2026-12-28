"""Offline tests for optional per-peer adapters on Babel links."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch, call, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import anchor_join as aj
import anchor_routing as ar
import anchor_ops as ops


class PeerLinks(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.st = aj.State(tmp.name)
        self.path = Path(tmp.name) / "peer-links.json"
        self.st.cluster = dict(cidr="10.99.0.0/24", routing="babel", wg_if="am0",
                               listen_port=51820, members=[
            dict(name=n, role="site" if n == "client" else "anchor", public_key=n,
                 endpoint=f"192.0.2.{i}:51820", address=f"10.99.0.{i}/32")
            for i, n in enumerate(("east", "west", "client"), 1)])
        self.st.cluster["self"] = "client"

    def test_site(self):
        a, b, _ = self.st.members
        before = aj.site_endpoint(self.st, b)
        self.path.write_text('{"east":52001,"unused":60000}')
        self.assertEqual(aj.site_endpoint(self.st, a), "127.0.0.1:52001")
        self.assertEqual(aj.site_endpoint(self.st, b), before)
        self.assertIn(self.path.name, ops.state_files(self.st))
        with patch.object(ar, "apply_table"), patch.object(ar, "apply_links", return_value=[]) as links:
            self.assertEqual(aj.apply_wg(self.st), [])
            args, kwargs = links.call_args
            self.assertEqual(args[3], 1420)
            self.assertEqual(args[1](a), "127.0.0.1:52001")
            self.assertEqual(kwargs["link_mtu"]["east"], 1280)
            self.assertNotIn("west", kwargs["link_mtu"])

    def test_mtu_per_link(self):
        run = Mock(return_value=Mock(returncode=0, stdout=""))
        with patch.multiple(ar, run=run, existing_links=lambda st: [], sysctl=Mock(),
                            prune_addrs=Mock(return_value=[]), prune_addrs6=Mock(return_value=[]),
                            prune_routes=Mock(return_value=[]), carrier_returns=Mock(), apply_table=Mock()):
            self.path.write_text('{"east":52001}')
            self.assertEqual(aj.apply_wg(self.st), [])
        self.assertIn(call("ip", "link", "set", "am0l1", "mtu", "1280"), run.mock_calls)
        self.assertIn(call("ip", "link", "set", "am0l2", "mtu", "1420"), run.mock_calls)
        self.assertEqual(len([c for c in run.mock_calls if "mtu" in c.args]), 2)

    def test_anchor(self):
        self.st.cluster["self"] = "east"
        for value, expected in [(None, None), (60000, "127.0.0.1:60000")]:
            self.path.write_text(json.dumps({"west":value, "unused": 12345}))
            peers = aj.peer_view(self.st)
            self.assertEqual([p["name"] for p in peers], ["west"])
            self.assertEqual(peers[0]["endpoint"], expected)
            self.assertEqual(peers[0]["allowed_ips"], ["10.99.0.2/32"])
        self.path.unlink()
        self.assertEqual(aj.peer_view(self.st)[0]["endpoint"], "192.0.2.2:51820")

    def test_invalid_before_apply(self):
        with patch.object(ar, "apply_links") as apply, patch.object(aj, "run") as run:
            for raw in ('[]', '{', '{"east":true}', '{"east":0}', '{"east":65536}',
                        '{"east":null}', '{"east":1.5}', '{"east":"2000"}', '{"east":1,"east":2}',
                        '{"!":90}', ' '*65537):
                self.path.write_text(raw)
                with self.assertRaises(aj.JoinError):
                    aj.apply_wg(self.st)
            self.st.cluster["self"] = "west"
            self.path.unlink()
            self.path.symlink_to("nonexistent")
            with self.assertRaises(aj.JoinError):
                aj.apply_wg(self.st)
            apply.assert_not_called()
            run.assert_not_called()

    def test_no_transport_conflict(self):
        self.path.write_text('{"east":52001}')
        self.st.write_json("site.json", {"transport":"wss"})
        with self.assertRaises(aj.JoinError):
            aj.peer_links(self.st)
        self.st.cluster["routing"] = "static"
        with self.assertRaises(aj.JoinError):
            aj.peer_links(self.st)


if __name__ == "__main__":
    unittest.main()
