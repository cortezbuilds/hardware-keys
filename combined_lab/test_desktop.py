# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic identity and process-boundary cases only."""
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from combined_lab import desktop as app
from combined_lab.target import Binding, _Node
from device_profiles.adapters.combined import Target


def board(n):
    def node(i):
        return _Node(Path("/synthetic"), 1, i, 2)
    return Binding("2-3", "2-4", node(n), node(4), node(n + 50)), node(5)


def values():
    return dict(pgp_count=13, user_tries=3, admin_tries=3, piv_tries=3, fido_tries=8,
                touch=[False] * 3, peer_digest="ab" * 32)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.target = Target("2-3", "2-4", "/dev/ttyACM9", bytes(range(32)))
        self.session = app.Session(self.target)
        self.capture = self.enterContext(patch.object(Target, "capture", return_value=board(1)))
        self.unpatched_run = app._run
        self.run = self.enterContext(patch.object(app, "_run", side_effect=self.success))
        self.cancel = Mock(return_value=False)

    def success(self, target, selected, compare, cancelled):
        self.assertIs(target, self.target)
        self.assertEqual(self.capture.return_value, selected)
        if compare:
            self.capture.return_value = board(selected[0]._native.inode + 1)
        return app._stamp(self.capture.return_value[0]), values()

    def verify(self):
        self.assertTrue(self.session.select())
        self.assertFalse(self.session.select())
        result = self.session.inspect(self.cancel)
        self.assertTrue(self.session.bound())
        self.assertNotIn("peer_digest", result)
        self.assertEqual(result["touch"], (False,) * 3)
        return result

    def test_new_tuple_on_every_sysfs_read(self):
        # Linux returns new objects even when the underlying devices are unchanged.
        self.capture.side_effect = lambda: tuple(replace(x) for x in self.capture.return_value)
        self.verify()
        self.assertEqual(self.session.inspect(self.cancel)["pgp_count"], 13)
        self.assertTrue(self.session.bound())

    def test_explicit_verification_and_refresh(self):
        with self.assertRaises(app.Unavailable):
            self.session.inspect(self.cancel)
        self.run.assert_not_called()
        result = self.verify()
        result["pgp_count"] = 0
        self.assertEqual(self.session.inspect(self.cancel)["pgp_count"], 13)
        self.assertEqual([c.args[2] for c in self.run.call_args_list], [True, False])

    def test_removal_retires_selection_and_never_resets_on_refresh(self):
        self.verify()
        original = self.capture.return_value
        self.capture.side_effect = OSError("private")
        self.assertFalse(self.session.available())
        self.capture.side_effect = None
        self.capture.return_value = original
        self.assertFalse(self.session.bound())
        with self.assertRaises(app.Unavailable):
            self.session.inspect(self.cancel)
        self.run.assert_called_once()
        self.verify()
        self.assertTrue(self.run.call_args.args[2])

    def test_change_in_flight_or_before_verify(self):
        self.session.select()
        self.capture.return_value = board(2)
        with self.assertRaises(app.Unavailable):
            self.session.inspect(self.cancel)
        self.run.assert_not_called()
        self.verify()
        self.run.side_effect = self.success
        for wrong in ("unrelated", app._stamp(board(40)[0])):
            self.run.side_effect = None
            self.run.return_value = (wrong, values())
            with self.assertRaises(app.Unavailable):
                self.session.inspect(self.cancel)
            self.assertFalse(self.session.bound())
            self.run.side_effect = self.success
            self.verify()

    def test_changed_peer_after_replug_never_adopted(self):
        self.verify()
        self.session.invalidate()
        self.capture.return_value = board(3)
        self.assertTrue(self.session.select())
        def changed(*args):
            stamp, result = self.success(*args)
            result["peer_digest"] = "df" * 32
            return stamp, result
        self.run.side_effect = changed
        with self.assertRaises(app.Unavailable):
            self.session.inspect(self.cancel)
        self.assertFalse(self.session.bound())

    def test_invalid_results_do_not_cross_the_ui_boundary(self):
        for bad in ({"pgp_count": True}, {"pgp_count": 1 << 24}, {"admin_tries": 2},
                    {"touch": [0] * 3}, {"touch": [True] * 3}, {"piv_tries": 0},
                    {"unknown": "private"}, {"fido_tries": 9}, {"peer_digest": "secret"},
                    {"peer_digest": "0" * 64}):
            with self.subTest(field=next(iter(bad))), self.assertRaises(app.Unavailable):
                app._summary(values() | bad)

    def test_exceptions_cancellation_and_racing_result(self):
        self.run.side_effect = ValueError("private")
        self.session.select()
        with self.assertRaises(app.Unavailable) as error:
            self.session.inspect(self.cancel)
        self.assertIsNone(error.exception.__context__)
        self.assertNotIn("private", str(error.exception))
        self.session.select()
        with self.assertRaises(app.Unavailable):
            self.session.inspect(lambda: True)
        self.run.assert_called_once()
        self.session.select()
        self.run.side_effect = self.success
        with self.assertRaises(app.Unavailable):
            self.session.inspect(Mock(side_effect=[False, True]))
        self.assertFalse(self.session.bound())

    def test_preflight_failure_and_cancel_do_not_reach_applets(self):
        with patch("combined_lab.compare.verify") as compare, patch("combined_lab.overview.observe") as read:
            with self.assertRaises(app.Unavailable):
                app._inspect(self.target, board(2), True, self.cancel)
            compare.assert_not_called()
            compare.return_value = board(2)[0]
            with self.assertRaises(app.Unavailable):
                app._inspect(self.target, board(1), True, Mock(side_effect=[False, False, True]))
            read.assert_not_called()

    def test_no_bridge_or_tty_replacement(self):
        for which in ("tty", "bridge", "hid", "native"):
            self.capture.return_value = board(1)
            self.session.select()
            new, tty = board(2)
            if which == "tty":
                tty = replace(tty, inode=77)
            else:
                new = replace(new, **{"_" + which: replace(getattr(new, "_" + which),
                               inode={"bridge": 77, "hid": 51, "native": 1}[which])})
            def swapped(*args):
                self.capture.return_value = (new, tty)
                return app._stamp(new), values()
            self.run.side_effect = swapped
            with self.subTest(which=which), self.assertRaises(app.Unavailable):
                self.session.inspect(self.cancel)

    def test_parent_reclaims_private_files_after_worker_failure(self):
        created = []

        def fail(*args):
            path = Path(args[-1]) / "child"
            path.mkdir()
            (path / "fixture").touch()
            created.append(path)
            raise TimeoutError

        with patch.object(app, "_supervise", side_effect=fail), self.assertRaises(TimeoutError):
            self.unpatched_run(self.target, board(1), True, self.cancel)
        self.assertFalse(created[0].parent.exists())

    def test_real_worker_with_invalid_target_exits_without_discovery(self):
        # No possible path to a device. Exercise startup, pipe EOF and shutdown.
        with self.assertRaises(EOFError):
            self.unpatched_run(None, None, False, self.cancel)
