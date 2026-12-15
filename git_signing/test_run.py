"""Only mocked card and tool calls. No prompts or real signatures."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call, patch

from acceptance.isolation import Stop
from git_signing import __main__ as runner


class RunChecks(unittest.TestCase):
    def exercise(self, counts, *, failure=None):
        with tempfile.TemporaryDirectory() as work, \
                patch.object(runner, "ready") as ready, patch.object(runner, "git") as git, \
                patch.object(runner, "verify", side_effect=failure) as verify:
            root = Path(work)
            card = Mock(expected=("A" * 40,), env={"mode": "fixture"})
            card.inspect.side_effect = counts
            public, ring = {"mode": "public"}, root / "public.gpg"
            events = Mock()
            events.attach_mock(ready, "ready")
            events.attach_mock(git, "git")
            events.attach_mock(verify, "verify")
            evidence = {}
            try:
                runner.exercise(root, card, public, ring, evidence)
            finally:
                self.actions = [action[1][2] if action[0] == "git" else action[0]
                                for action in events.mock_calls]
            self.assertEqual(evidence["counter_delta"], 2)
            self.assertEqual(verify.call_args_list,
                             [call(root / "repo", public, ring, card.expected[0], tag=tag)
                              for tag in (False, True)])
            commit, tag = git.call_args_list[1:]
            self.assertIn("-S" + card.expected[0] + "!", commit.args)
            self.assertEqual(tag.args[3:5], ("-u", card.expected[0] + "!"))

    def test_exact_key_one_pause_and_two_separate_verifications(self):
        self.exercise([4, 4, 5, 6])
        self.assertEqual(self.actions, ["init", "ready", "commit", "verify", "tag", "verify"])

    def test_no_retry_or_tag_after_failure(self):
        for counts, failure in (([4, 5], None), ([4, 4, 4], None), ([4, 4, 6], None),
                                ([4, 4, 5], Stop("invalid"))):
            with self.assertRaises(Stop):
                self.exercise(counts, failure=failure)
            self.assertNotIn("tag", self.actions)
            self.assertLessEqual(self.actions.count("commit"), 1)

    @patch.object(runner, "emit")
    @patch.object(runner, "baseline", side_effect=["before", "after"])
    @patch.object(runner, "run")
    def test_changed_host_blocks_success_and_removes_repo(self, run, baseline, emit):
        self.assertEqual(runner.main("port", Path("test")), 1)
        self.assertFalse(run.call_args.args[0].exists())
        emit.assert_called_once_with("N01", "fail", reason="host-state-changed", host_unchanged=False)
