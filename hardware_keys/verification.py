# SPDX-License-Identifier: GPL-3.0-only
"""One public Ed25519 example shared by the desktop and command line."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ORIGINAL = "Room B opens at 19:00."
EDITED = "Room B opens at 19:30."

# Generated once with a disposable software key. Only the public half and the
# detached signature remain. Never use this example as a release trust root.
PUBLIC_KEY = bytes.fromhex(
    "3783775d1b313503125c79794ea41fb6833c53f256456cb1421036fa12e05d21"
)
SIGNATURE = bytes.fromhex(
    "084e27ec5f62f972f82f1fdc58f6cc0bb774abbd91ba1a5f870b54c78209e77e"
    "6f0dd28cdeca83cb829ba2e570b3780a5bcbe7da33d78e68321adb6f5738f206"
)


def matches_sample(message: str) -> bool:
    """Verify the exact UTF-8 bytes against the fixed sample signature."""
    try:
        Ed25519PublicKey.from_public_bytes(PUBLIC_KEY).verify(
            SIGNATURE, message.encode("utf-8")
        )
    except InvalidSignature:
        return False
    return True
