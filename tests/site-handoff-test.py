"""Explicit handoff: rollback on ambiguous writes, never overwrite a replacement."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import anchor_routing as routing


class Handoff(unittest.TestCase):
    def setUp(self):
        self.direct, self.local = "192.0.2.1:52005", "127.0.0.1:51941"
        self.endpoint, self.port, self.index = self.direct, "45555", 5
        self.moves = []
        self.fail = False
        for name, effect in (("socket.if_nametoindex", lambda dev: self.index),
                             ("subprocess.check_output", self.wg)):
            mock = patch(name, side_effect=effect)
            mock.start()
            self.addCleanup(mock.stop)

    def wg(self, command, **kwargs):
        _, action, dev, *args = command
        self.assertEqual(dev, "wg5")
        if action == "show":
            return {"public-key": "own", "peers": "peer", "listen-port": self.port,
                    "endpoints": "peer\t"+self.endpoint}[args[0]]
        self.assertEqual(args[::2], ["listen-port", "peer", "endpoint"])
        self.moves.append(args[1])
        self.port = "46666" if args[1] == "0" else args[1]
        self.endpoint = args[-1]
        if self.fail and len(self.moves) == 1:
            raise subprocess.CalledProcessError(-9, command)
        return ""

    def move(self, results, target=None):
        with patch.object(routing, "wait_link_ready", side_effect=results):
            return routing.handoff_site_link("wg5", "own", "peer", "10.99.0.5", "10.99.0.1",
                                             self.direct, target or self.local)

    def test_success(self):
        self.assertEqual(self.move([2, 2]), 46666)
        self.assertEqual(self.moves, ["0"])

    def test_reject(self):
        self.assertIsNone(self.move([2, None, 2]))
        self.assertEqual((self.endpoint, self.port), (self.direct, "45555"))

    def test_unconfirmed_rollback(self):
        with self.assertRaisesRegex(RuntimeError, "rollback unverified"):
            self.move([2, None, None])

    def test_lost_reply(self):
        self.fail = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.move([2, 2])
        self.assertEqual(self.moves, ["0", "45555"])

    def test_replaced_device(self):
        def probe(*args):
            if self.moves:
                self.index += 1
            return 2
        with self.assertRaisesRegex(RuntimeError, "identity"):
            self.move(probe)
        self.assertEqual(self.moves, ["0"])

    def test_no_write(self):
        with self.assertRaises(ValueError):
            self.move([], "192.0.2.2:52005")
        with self.assertRaises(RuntimeError):
            self.move([None])
        self.assertFalse(self.moves)


if __name__ == "__main__":
    unittest.main()
