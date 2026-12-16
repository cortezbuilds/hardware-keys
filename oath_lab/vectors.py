# SPDX-License-Identifier: GPL-3.0-only
"""Public OATH fixtures only. No caller-supplied keys or implicit clock."""

import hmac


# https://www.rfc-editor.org/rfc/rfc4226.html#appendix-D
HOTP = ("755224", "287082", "359152", "969429", "338314",
        "254676", "287922", "162583", "399871", "520489")

# https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B
# Each row is Unix seconds, SHA-1, SHA-256, SHA-512.
TOTP = (
    (59, "94287082", "46119246", "90693936"),
    (1_111_111_109, "07081804", "68084774", "25091201"),
    (1_111_111_111, "14050471", "67062674", "99943326"),
    (1_234_567_890, "89005924", "91819424", "93441116"),
    (2_000_000_000, "69279037", "90698825", "38618901"),
    (20_000_000_000, "65353130", "77737706", "47863826"),
)


def seed(algorithm: str) -> bytes:
    """Return the public ASCII test key used in RFC 6238 Appendix A."""
    lengths = {"sha1": 20, "sha256": 32, "sha512": 64}
    if type(algorithm) is not str or algorithm not in lengths:
        raise ValueError("unsupported algorithm")
    return (b"1234567890" * 7)[:lengths[algorithm]]


def moving_factor(unix_seconds: int) -> int:
    """Count complete 30-second steps since the Unix epoch using integer math."""
    if type(unix_seconds) is not int or not 0 <= unix_seconds < (1 << 64) * 30:
        raise ValueError("invalid Unix seconds")
    return unix_seconds // 30


# Exercise the second before, at and after each rollover, then roll back.
BOUNDARY_SECONDS = tuple(30 * step + delta for step in (1, 1 << 32)
                         for delta in (-1, 0, 1, -1))
FACTORS = (frozenset(moving_factor(row[0]) for row in TOTP)
           | frozenset(map(moving_factor, BOUNDARY_SECONDS)))


def hotp(algorithm: str, counter: int, digits: int) -> str:
    """Calculate an expected code for the public fixture at one counter."""
    if type(counter) is not int or not 0 <= counter < 1 << 64:
        raise ValueError("invalid counter")
    if type(digits) is not int or digits not in (6, 8):
        raise ValueError("invalid digit count")
    digest = hmac.digest(seed(algorithm), counter.to_bytes(8, "big"), algorithm)
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def validate() -> None:
    """Check all published answers before comparing the device to this model."""
    if len(HOTP) != 10 or len(TOTP) != 6:
        raise ValueError("incomplete test vectors")
    for counter, expected in enumerate(HOTP):
        if hotp("sha1", counter, 6) != expected:
            raise ValueError("HOTP vector mismatch")
    for seconds, *expected in TOTP:
        counter = moving_factor(seconds)
        actual = [hotp(algorithm, counter, 8) for algorithm in ("sha1", "sha256", "sha512")]
        if actual != expected:
            raise ValueError("TOTP vector mismatch")
