# Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/cortezbuilds/hardware-keys/security/advisories/new) for suspected key exposure, authentication failures, unsafe updates or other security-sensitive findings. Keep these out of public issues and pull requests.

Include affected revisions, board family, expected and observed behavior, impact and a minimal reproduction with dummy data. Remove credentials, key material, identifiers, raw flash and eFuse contents. If a credential was exposed, revoke or rotate it through its issuer.

This lab has no production release. The current development branch is the triage target. Coordinate affected upstream components privately with their maintainers.

## Device boundaries

A complete flash erase destroys stored data and leaves eFuses intact. [First boot can permanently initialize hardware keys](https://docs.picokeys.com/production/otp-fuses/). Inspect protection flags before writing. Keep signing tokens separate from test devices. Do not change production credentials, enable permanent locks or modify host login policies during bring-up.
