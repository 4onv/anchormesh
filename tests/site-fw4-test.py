"""Offline checks for a missing kernel grant with an intact OpenWrt UCI zone."""
import contextlib
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import anchor_site as site


class RuntimeGrant(unittest.TestCase):
    def setUp(self):
        self.st = Mock(role="site")
        self.st.locked.side_effect = contextlib.nullcontext
        self.rec = {"fp": "local", "pfp": "cluster", "fw4_config": "saved"}
        self.st.read_json.side_effect = lambda *args: dict(self.rec)
        self.st.write_json.side_effect = lambda key, rec: self.rec.update(rec)
        for obj, name, value in (
            (site, "load_cfg", {"policy": "closed", "lan_zone": "lan"}),
            (site, "allow_eff", ["10.99.0.1/32"]), (site, "armed", None),
            (site, "is_openwrt", True), (site, "fingerprint", "local"),
            (site.ap, "site_fp", "cluster"), (site, "fw4_config", "saved"),
        ):
            mock = patch.object(obj, name, return_value=value)
            self.addCleanup(mock.stop)
            mock.start()
        self.reloads = 0
        self.rule = ""
        self.restore = True

    def run_cmd(self, *args, **kw):
        if args == ("fw4", "-q", "reload"):
            self.reloads += 1
            if self.restore:
                self.rule = 'ip saddr 10.99.0.1 jump accept_to_lan comment "!fw4: anchormesh-allow-fwd"'
        else:
            self.assertEqual(args, ("nft", "list", "chain", "inet", "fw4", "forward_anchormesh"))
        return Mock(returncode=0, stdout=self.rule)

    def reconcile(self):
        with patch.object(site.aj, "run", self.run_cmd):
            return site.reconcile_fw4(self.st, lambda msg: None)

    def test_recheck_and_idempotence(self):
        self.assertTrue(self.reconcile())
        self.assertTrue(self.reconcile())
        self.assertEqual(self.reloads, 1)

    def test_failed_reload_not_repeated(self):
        self.restore = False
        self.assertFalse(self.reconcile())
        self.assertFalse(self.reconcile())
        self.assertEqual(self.reloads, 1)

    def test_unconfirmed_or_changed(self):
        for value in ("edited", None):
            site.fw4_config.return_value = value
            self.assertFalse(self.reconcile())
        site.fw4_config.return_value = "saved"
        site.armed.return_value = {"id": "pending"}
        self.assertFalse(self.reconcile())
        self.assertEqual(self.reloads, 0)

    def test_health_never_upgrades_failure(self):
        for before, after in (("ok", "degraded"), ("down", "down")):
            with patch.object(site.aj, "health", return_value={"state": before}):
                result = site.aj.agent_health(self.st, Mock(reconcile_fw4=lambda *_: False), {}, print)
                self.assertEqual(result, {"state": after, "filter": False})


if __name__ == "__main__":
    unittest.main()
