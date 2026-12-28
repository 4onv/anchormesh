#!/usr/bin/env python3
"""Offline direct-link regressions. No network, privileges, real timer or kernel commands."""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib"))
import anchor_direct as ad
import anchor_join as aj
import anchor_site as site


class DirectLink(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.st = aj.State(tmp.name)
        self.d = dict(wg="wg-peer", lan="br-lan", local="172.21.0.0/24",
                      remote="172.22.0.0/24", probe="192.0.2.2")
        self.st.cluster = dict(v=1, id="c0ffee", cidr="10.99.0.0/24", wg_if="am0",
                               routing="babel", route_table=110, routes=[self.d["remote"]],
                               members=[dict(name="s1", role="site", prefixes=[self.d["local"]])])
        self.st.cluster["self"] = "s1"
        self.st.save()
        self.stub(aj, "local_nets", return_value=[])
        self.run_cmd = self.stub(aj, "run", side_effect=AssertionError("unexpected kernel command"))

    def stub(self, mod, name, **kw):
        p = patch.object(mod, name, **kw)
        self.addCleanup(p.stop)
        return p.start()

    def test_validation(self):
        self.assertEqual(ad.validate(self.st, self.d), self.d)
        for bad in [dict(lan="wg-peer"), dict(wg="am0l1"), dict(wg='wg"'),
                    dict(remote="172.21.0.0/25"), dict(probe="10.99.0.1"),
                    dict(remote="198.51.100.0/24")]:
            with self.assertRaises(aj.JoinError):
                ad.validate(self.st, dict(self.d, **bad))
        for table in [254, 111]:
            self.st.cluster["route_table"] = table
            with self.assertRaises(aj.JoinError):
                ad.validate(self.st, self.d)

    def test_one_peer_covers_both(self):
        for ips, want in [("key 172.22.0.0/24 192.0.2.2/32", True),
                          ("key 172.22.0.0/24", False),
                          ("key 172.22.0.0/25 192.0.2.2/32", False),
                          ("key 172.22.0.0/24\nother 192.0.2.2/32", False)]:
            self.run_cmd.side_effect = [subprocess.CompletedProcess([], 0, ips)]
            self.assertEqual(ad.valid_peer(self.d), want)

    def test_grant_and_withdrawal_on_both_paths(self):
        self.st.write_json(site.SITE_FILE, {"policy": "open", "allow": [self.d["remote"]]})
        for allow in [[], [self.d["remote"]], []]:
            self.st.cluster["policy_in"] = {"allow": allow}
            text = ad.nft_text(self.st, self.d, ad.permitted(self.st, self.d))
            for path in ("direct", "reserve"):
                self.assertEqual(f'"in-{path}"' in text, bool(allow))
            self.assertEqual(text.count("ct direction reply ct state established,related"), 2)
            self.assertIn('drop comment "in-deny"', text)
            self.assertIn('drop comment "out-deny"', text)

    def test_conflict_does_not_take_ownership(self):
        self.stub(ad, "valid_peer", return_value=True)
        self.stub(ad, "present", return_value=False)
        self.stub(ad, "route_rows", return_value=[])
        self.stub(ad, "rules_at", return_value=[{"priority": 28901}])
        with self.assertRaises(aj.JoinError):
            ad.claim(self.st, self.d)
        self.assertIsNone(self.st.read_json(ad.OWNED))
        ad.restore(self.st, None)
        self.run_cmd.assert_not_called()

    def test_manual_confirmation_required_on_enable_and_disable(self):
        timer = self.stub(site, "spawn_timer")
        self.stub(site, "snapshot", side_effect=lambda st: {"site": st.read_json(site.SITE_FILE)})
        for old, new in [({}, {"direct": self.d}), ({"direct": self.d}, {})]:
            self.st.write_json(site.SITE_FILE, old)
            with self.assertRaises(aj.JoinError) as err:
                site.change(self.st, site.validate(self.st, new), 300, True, print)
            self.assertEqual(err.exception.code, "site_bad")
            self.assertEqual(self.st.read_json(site.SITE_FILE), old)
            self.assertFalse(site.armed(self.st))
        timer.assert_not_called()

    def test_rollback_removes_only_owned_objects(self):
        self.stub(ad, "valid_peer", return_value=True)
        self.stub(ad, "present", side_effect=[False, True])
        self.stub(ad, "route_rows", return_value=[])
        self.stub(ad, "rules_at", return_value=[])
        self.run_cmd.side_effect = None
        ad.claim(self.st, self.d)
        deny, select = self.st.read_json(ad.OWNED)["rules"]
        self.assertEqual((deny[1], deny[-1], select[1], select[-1]), ("28901", "unreachable", "28899", "111"))
        self.run_cmd.reset_mock()
        ad.restore(self.st, None)
        self.assertEqual(self.run_cmd.call_args_list, [
            call("ip", "-4", "rule", "del", *select, check=False),
            call("ip", "-4", "rule", "del", *deny, check=False),
            call("ip", "-4", "route", "del", self.d["remote"], "dev", "wg-peer", "table", "111", check=False),
            call("nft", "delete", "table", "inet", "anchormesh_direct")])
        self.assertIsNone(self.st.read_json(ad.OWNED))

    def test_recovery_first_miss_and_removal_during_probe(self):
        self.st.write_json(ad.OWNED, {"settings": self.d, "rules": ad.routing(self.st, self.d)})
        self.stub(ad, "ensure", return_value=True)
        times = [0, 7, 8, 9, 10, 17, 18]
        self.stub(ad.time, "sleep", side_effect=[None] * len(times))
        clock = self.stub(ad.time, "monotonic", side_effect=times)

        def probe(d):
            if clock.call_count == 6:
                self.st.write_json(ad.OWNED, None)
            return clock.call_count != 3

        self.stub(ad, "probe", side_effect=probe)
        nft = self.stub(ad, "load_nft")
        with self.assertRaises(StopIteration):
            ad.watch(self.st.dir, lambda msg: None)
        flush = "flush set inet anchormesh_direct live\n"
        self.assertEqual(nft.call_args_list, [
            call(flush + "add element inet anchormesh_direct live { 172.22.0.0/24 timeout 4s }\n"),
            call(flush)])


if __name__ == "__main__":
    unittest.main()
