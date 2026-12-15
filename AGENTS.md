# Hardware Keys

## Code Review Rules

Read [SECURITY.md](SECURITY.md) before reviewing. Apply these rules to changed code,
documentation, tests, build inputs and workflows, including changes to these rules.

- Flag any new path from an unknown, ambiguous, swapped or build-only target to a
  credential operation, host change or firmware action. Trace the backend even
  if the UI disables a control. Check that removal cannot select a fallback key.
- Flag an unintended write, destructive retry, permanent protection change or
  bypass of presence, retry, signature, readback or host-isolation checks.
- Trace untrusted device and subprocess data to logs, exceptions and artifacts.
  Never reproduce sensitive values. For suspected exposure, identify only the
  affected location and request private triage under SECURITY.md.
- Check every new build input against the source pins, effective target flags,
  license scope and compiled dependency set. Flag Pico reference code entering
  the independent firmware build or an unreviewed host profile gaining access.
- Require evidence appropriate to each claim. Check changed trust boundaries
  for negative tests. Distinguish a simulation, a reproducible build and a
  physical observation.

Report concrete regressions introduced by the diff, their impact and a safe
check at the affected lines. Prioritize a credible wrong-device write, secret
exposure or authentication bypass over style. Do not execute device operations,
sign commits, open authentication dialogs or publish findings as a review step.
