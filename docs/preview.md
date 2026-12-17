# Try the Linux preview

The first exercise works with **no hardware attached**. It compares a fixed
Ed25519 signature with the exact bytes of a message. The example uses a
disposable software public key. It contains no private key, account, USB
transport or firmware. It cannot verify an arbitrary file or identify its author.

## Install from source

Use a Linux desktop, Python 3.11 or newer, pip and a virtual environment. From
the repository root, build a wheel and install it. Pip may fetch build and
runtime dependencies. Use the versions in [pyproject.toml](../pyproject.toml).

```sh
python3 -m venv .venv
.venv/bin/python -m pip wheel --no-deps --wheel-dir dist .
.venv/bin/python -m pip install dist/hardware_keys-0.1.0.dev0-py3-none-any.whl
.venv/bin/hardware-keys --version
.venv/bin/hardware-keys --check-sample
.venv/bin/hardware-keys
```

With the dependencies already installed, you can also run
`python3 -m hardware_keys` in the source checkout. The command-line self-test
does not start Qt. It exits successfully only if the original verifies and
the edit fails. The window needs a working desktop session.

The wheel installs a launcher and icon under the install prefix. A virtual
environment keeps them local to that environment. Start the app using the
explicit command above. Desktop menu integration in a distribution package
is tracked in [#83](https://github.com/cortezbuilds/hardware-keys/issues/83).

## Test the preview from a clean checkout

Use the preview environment above with the build tool installed. The tests
run Qt offscreen and build a second wheel with stale files under `build/lib`.
Both installs must include only the preview, launcher, icon, license and
package metadata. No lab dependencies or device permissions are needed.

```sh
.venv/bin/python -m pip install setuptools==84.2.1
.venv/bin/python -B -m unittest discover -s tests -p test_preview.py
```

## Change a signed message

1. Check that the window says **Offline preview**. Choose **Verify signature**.
   The room announcement for 19:00 matches the signature.
2. Choose **Change time**. The old result clears. Verify the 19:30 announcement.
   The signature now fails because the message changed.
3. Choose **Restore original**. Verify once more to recover the matching result.

If either result is unexpected, stop and rerun `--check-sample`. Check the
package version and dependencies. No device, service or permission change can
fix a failed offline example. To remove the installed preview, run
`.venv/bin/python -m pip uninstall hardware-keys` in that environment.

## Cross-check with the OpenSSL command line

The following example uses OpenSSL with Ed25519 support. Run it from the
checkout with the preview environment. The temporary directory contains
only public example values. The first verification must succeed and the
second must fail.

```sh
.venv/bin/python - <<'PY'
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from hardware_keys.verification import EDITED, ORIGINAL, PUBLIC_KEY, SIGNATURE

with TemporaryDirectory() as work:
    root = Path(work)
    key = Ed25519PublicKey.from_public_bytes(PUBLIC_KEY)
    (root / "public.pem").write_bytes(key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    (root / "sample.sig").write_bytes(SIGNATURE)
    for message, expected in [(ORIGINAL, 0), (EDITED, 1)]:
        (root / "message.txt").write_bytes(message.encode("utf-8"))
        result = run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                      "-inkey", "public.pem", "-sigfile", "sample.sig",
                      "-in", "message.txt"], cwd=work)
        if result.returncode != expected:
            raise SystemExit("Unexpected verification result")
PY
```

The [source-only tools](../key_overview/README.md) require separately
identified lab hardware and additional dependencies. They are excluded from
the preview wheel. See the [alpha plan](alpha.md) for what remains.
