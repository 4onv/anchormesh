"""Offline checks for site failover evidence and idempotent Babel updates."""
import io
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import anchor_join as aj
import anchor_rekey as rk
import anchor_routing as ar


class Pool(unittest.TestCase):
    def test_unsupported_mtu_probe_keeps_running_daemon(self):
        with tempfile.TemporaryDirectory() as root:
            st = Mock()
            st.p.side_effect = lambda name: str(Path(root, name))
            old = "interface am0l1 type tunnel\n"
            Path(root, "babeld.conf").write_text(old)
            self.assertEqual(ar.cluster_babel_conf(st, old), old)
            Path(root, "probe-mtu").touch()
            with patch.object(ar, "babeld_pid", return_value=42), \
                 patch.object(ar, "site_control", return_value=None), \
                 patch.object(ar.shutil, "which", return_value="/usr/sbin/babeld"), \
                 patch.object(ar, "run", return_value=Mock(returncode=1, stderr="bad option")) as run, \
                 patch.object(ar, "_babeld_kill") as kill:
                with self.assertRaises(RuntimeError):
                    ar.babeld_ensure(st, ar.cluster_babel_conf(st, old))
                run.assert_called_once_with("/usr/sbin/babeld", "-C", "default probe-mtu true", "-V")
                run.reset_mock()
                with self.assertRaises(RuntimeError):
                    ar.babeld_ensure(st, "default hello-interval 0.5\n" + old)
                run.assert_called_once_with("/usr/sbin/babeld", "-C", "default hello-interval 0.5", "-V")
                kill.assert_not_called()
                st.write.assert_not_called()

    def setUp(self):
        self.st = Mock()
        self.st.cluster = {"wg_if": "am0"}
        self.st.members = [{"role": "site", "name": s, "prefixes": [p], "public_key": s+"-key"}
                           for s, p in (("east", "192.0.2.0/24"), ("west", "198.51.100.0/24"))]
        self.reports = {s: {"received": 10, "report_key": s+"-key", "via": "old", "anchors": {"new": {"ok": True}}}
                        for s in ("east", "west")}
        self.st.read_json.return_value = self.reports

    def test_both_sites_must_have_a_fresh_common_alternative(self):
        self.assertTrue(rk.alternate_sites(self.st, {"new"}, 10))
        self.assertFalse(rk.alternate_sites(self.st, {"new"}, 11))
        self.reports["west"]["report_key"] = "retired"
        self.assertFalse(rk.alternate_sites(self.st, {"new"}, 10))
        self.reports["west"]["report_key"] = "west-key"
        self.reports["west"]["anchors"] = {"other": {"ok": True}}
        self.assertFalse(rk.alternate_sites(self.st, {"new", "other"}, 10))

    def test_witness_requires_all_paths_and_current_identities(self):
        sites = self.st.members + [{"name": "client", "prefixes": []}]
        for s in sites:
            s["public_key"] = s["name"]+"-key"
        reports = {s["name"]: {"key": s["public_key"], "age": 1,
                               "paths": {p: "new" for t in sites if s != t for p in t["prefixes"]}}
                   for s in sites}
        self.assertTrue(rk.switched_sites(sites, reports, {"new"}, 5))
        self.assertFalse(rk.switched_sites(sites, reports, {"new"}, 2))
        reports["client"]["paths"]["198.51.100.0/24"] = "old"
        self.assertFalse(rk.switched_sites(sites, reports, {"new"}, 5))
        del reports["client"]["paths"]["198.51.100.0/24"]
        self.assertFalse(rk.switched_sites(sites, reports, {"new"}, 5))

    def test_rekey_aborts_and_releases_incomplete_drain(self):
        for installed in (True, False):
            with patch.object(rk, "drain", return_value=installed), \
                    patch.object(rk, "wait_drained", return_value=False) as wait, \
                    patch.object(rk, "undrain") as release:
                with self.assertRaises(aj.JoinError):
                    rk.require_drain(self.st, ["am0l1"], 2, print)
                self.assertEqual(wait.called, installed)
                release.assert_called_once_with(["am0l1"])

    def test_only_orphaned_socket_is_reclaimed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "control"
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(path))
                listener.listen()
                with self.assertRaises(RuntimeError):
                    ar.clear_dead_control(str(path))
                self.assertTrue(path.is_socket())
            ar.clear_dead_control(str(path))
            self.assertFalse(path.exists())
            path.write_text("foreign")
            with self.assertRaises(RuntimeError):
                ar.clear_dead_control(str(path))
            self.assertEqual(path.read_text(), "foreign")

    def test_resume_after_partial_control_reply(self):
        self.st.read_json.return_value = {}
        old = "interface am0l1 type tunnel\nin deny\n"
        new = "interface am0l4 type tunnel\nin deny\n"
        sock = MagicMock()
        sock.getsockopt.return_value = struct.pack("3i", 42, 0, 0)
        sock.makefile.return_value = io.BytesIO(
            b"BABEL 1.0\nok\nadd interface am0l1 up false\nadd interface am0l4 up true\nok\n"
            b"ok\nadd interface am0l4 up true\nok\n")
        with patch.object(ar.socket, "socket") as factory, patch.object(ar.os, "unlink"):
            factory.return_value.__enter__.return_value = sock
            self.assertTrue(ar.hot_links(self.st, old, new, 42, "/unused"))
        self.assertEqual([c.args[0] for c in sock.sendall.call_args_list],
                         [b"dump\n", b"flush interface am0l1\n", b"dump\n"])
        self.st.write.assert_called_once_with("babeld.conf", new)

    def test_membership_changes_again_before_config_commit(self):
        for target in ("am0l1", "am0l5"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as folder:
                st = aj.State(folder)
                st.cluster = {"wg_if": "am0"}
                old = "interface am0l1 type tunnel\nin deny\n"
                st.write("babeld.conf", old)
                sock = MagicMock()
                sock.getsockopt.return_value = struct.pack("3i", 42, 0, 0)
                sock.makefile.side_effect = [
                    io.BytesIO(b"ok\nadd interface am0l1 up true\nok\nok\n"),
                    io.BytesIO(b"ok\nadd interface am0l4 up true\nok\nok\nok\nadd interface "
                               + target.encode() + b" up true\nok\n")]
                with patch.object(ar.socket, "socket") as factory, patch.object(ar, "babeld_pid", return_value=42), \
                     patch.object(ar, "site_control", return_value=st.p("babeld.sock")):
                    Path(st.p("babeld.sock")).touch()
                    factory.return_value.__enter__.return_value = sock
                    with self.assertRaises(RuntimeError):
                        ar.babeld_ensure(st, old.replace("am0l1", "am0l4"))
                    self.assertEqual(st.read_json(ar.PENDING_LINKS)["links"], ["am0l1", "am0l4"])
                    new = old.replace("am0l1", target)
                    self.assertFalse(ar.babeld_ensure(st, new))
                    self.assertIsNone(st.read_json(ar.PENDING_LINKS))
                    self.assertEqual(Path(st.p("babeld.conf")).read_text(), new)
                    sock.sendall.assert_any_call(b"flush interface am0l4\n")

    def test_filter_change_requires_full_reconfigure(self):
        self.assertFalse(ar.hot_links(self.st, "interface am0l1 type tunnel\nin deny\n",
                                     "interface am0l2 type tunnel\nin allow\n", 42, "/unused"))
        self.st.write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
