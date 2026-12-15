# Contributing

Choose an open issue on the [board](https://github.com/users/cortezbuilds/projects/2/views/2). Move it to In Progress and use a separate worktree and branch named issue/<number>-<topic> from current main. Keep unrelated changes out of the branch.

Sign each commit using a GitHub-registered signing key. Verify locally with git verify-commit and check GitHub verification after pushing. Open a PR against main. Use “Closes #number” only for completed acceptance criteria and “Refs #number” for partial work.

Include the test command, revisions, expected result, observed result and remaining uncertainty. Clearly label simulations. Never publish raw device logs. Review the complete diff, resolve conversations and repeat affected checks on the final head before merging. Use a merge commit to preserve signed history. Only move a task to Done after the merge and acceptance evidence are confirmed.

See the [coordination prompt](docs/coordinator.md) for running the first milestone with multiple workers.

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
