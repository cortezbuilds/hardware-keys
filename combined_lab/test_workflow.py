# SPDX-License-Identifier: GPL-3.0-only
from contextlib import contextmanager
import unittest
from unittest.mock import Mock, patch

from acceptance.isolation import Stop
from . import workflow as run
from .target import Binding


class Supervision(unittest.TestCase):
    def setUp(self):
        self.board = Binding("1-2", "1-3", 1, 2, 3)
        self.after = Binding("1-2", "1-3", 4, 5, 6)
        self.enterContext(patch.object(Binding, "check"))
        self.peers = run.Peers(Mock(), bytes(range(8)))

    def test_require_both_new_enumerations_on_same_ports(self):
        run._rebound(self.board, self.after)
        for invalid in [self.board, Binding("1-2", "1-3", 1, 5, 6),
                        Binding("1-2", "1-3", 4, 2, 6), Binding("1-3", "1-2", 4, 5, 6)]:
            with self.assertRaises(Stop):
                run._rebound(self.board, invalid)

    def test_no_enroll_on_unknown_inventory(self):
        with patch.object(run.applet, "Applet") as build, patch.object(run.cards, "enroll") as enroll:
            build.return_value.inventory.return_value = {"unknown": 1}
            with self.assertRaises(Stop):
                run.enroll(Mock(), b"", b"")
            enroll.assert_not_called()

    def test_browser_and_oath_order(self):
        for stop in ("handle", "login", "cleanup", None):
            audit = []

            @contextmanager
            def connect(board):
                @contextmanager
                def raw():
                    yield Mock()
                yield raw, Mock()

            @contextmanager
            def origin():
                yield "http://localhost:9000"

            client = Mock(logins=0, registered=False)
            client.browser = origin

            def browser(url, action):
                audit.append(action)
                if action == "register":
                    client.registered = True
                elif stop != "login" or not client.logins:
                    client.logins += 1

            def cycle():
                audit.append("unpowered")
                return self.after

            with patch.object(run, "_unchanged"), patch.object(run.cards, "observe"), \
                    patch.object(run.flow, "start", side_effect=lambda *a, **k: audit.append("start")), \
                    patch.object(run.flow, "finish", side_effect=lambda *a: audit.append("finish")), \
                    patch.object(run.applet, "Applet") as build:
                build.return_value.handle = None if stop == "handle" else self.peers.handle
                build.return_value.inventory.return_value = run.flow.TYPES
                args = (connect, self.board, self.peers, client, browser, cycle, lambda: stop != "cleanup")
                if stop:
                    with self.assertRaises(Stop):
                        run.resident(*args)
                    client.delete.assert_not_called()
                    if stop != "cleanup":
                        self.assertNotIn("finish", audit)
                    if stop == "handle":
                        client.reconnect.assert_not_called()
                else:
                    self.assertIs(run.resident(*args), self.after)
                    client.delete.assert_called_once_with()
                    self.assertEqual(audit, ["register", "login", "start", "unpowered", "login", "finish"])
