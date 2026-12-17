# Contributing

Start with the [project map](docs/alpha.md) and [offline preview](docs/preview.md).
Choose an issue on the [alpha board](https://github.com/users/cortezbuilds/projects/2/views/3)
or [follow-up list](https://github.com/users/cortezbuilds/projects/2/views/4).
Check its blockers and move it to In Progress when starting work. Keep
`main` as the only long-lived branch. Use a separate worktree and a
short-lived topic branch from current `origin/main`, such as
`codex/74-linux-preview`. Keep unrelated changes separate.

For refactors, follow the [coding conventions](docs/clean-code.md) and pin
the behavior with [shared test cases](contracts/host/README.md). Check the
[data flows](docs/security-boundaries.md) before changing an operation or
moving it between processes.

## Signed pull requests

1. Review the complete diff, including new files. Run independent checks
   on the proposed tree. Record revisions, commands, expected and observed
   results, and remaining risks. Label simulations and omit raw device logs.
2. Sign every contributor commit with a GitHub-registered signing key.
   For [delegated work](docs/coordinator.md), the maintainer must explicitly
   authorize each signing prompt and sign with the approved hardware key.
   Verify each outgoing commit locally with `git verify-commit` and check
   the signer against the approved key. Confirm the committed tree matches
   the tested tree. Keep the local pre-push hook enabled.
3. Push the topic branch. Check its exact head before opening a PR against
   `main`. Verify every signature on GitHub. Use `Refs #N` for partial work
   and `Closes #N` only for completed acceptance criteria. Wait for
   independent review, address findings and resolve all conversations.
   If the base advances, rebase locally. Retest, sign any rewritten commits
   afresh and repeat verification and review on each changed head.
4. Use **Squash and merge** with the reviewed head SHA as a guard.
   [GitHub signs the squash](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-signed-commits).
   The contributor signature stays on the PR head. Record both SHAs.
   Fetch `main` and check that the squash is verified, has the tested base
   as its sole parent and has the same tree as the reviewed head.
5. Preserve any remaining local work before retiring the worktree and branch.
   Move an issue to Done only after verifying the merge and all acceptance
   evidence. Keep unfinished issues open.

## License and review

By submitting original work, you confirm that you have the right to contribute
it under the [terms for the affected component](LICENSE). Contributors keep
their copyright. Keep firmware port files (MPL-2.0) separate from the desktop
and host tools (GPL-3.0-only). Use the corresponding SPDX identifier in new
source files. Preserve upstream notices and the existing terms of patches.
Document the source, revision, license and use of new dependencies in the
[inventory](docs/third-party.md).

Review [SECURITY.md](SECURITY.md) and [AGENTS.md](AGENTS.md). Use synthetic
data for public regressions. Confirm which device profiles a change affects
and why unverified devices remain ineligible. A build check never authorizes
installation.
