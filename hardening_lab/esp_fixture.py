# SPDX-License-Identifier: GPL-3.0-only
"""Standalone Linux software fixture. Never reads or produces a firmware file."""
import contextlib
import hashlib
from io import BytesIO, StringIO
import os
import resource
import sys
import tempfile

SYNTHETIC_BYTES = 316_592  # Size only, from firmware/bringup/expected.json.
PAGE = 65_536
SECTOR = 4096


def require(condition):
    if not condition:
        raise ValueError("unexpected fixture result")


def exercise():
    import espsecure
    import esptool
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa

    require(esptool.__version__ == "5.7.0")
    require(espsecure.SECTOR_SIZE == SECTOR and espsecure.SIG_BLOCK_SIZE == 1216)
    identity = rsa.generate_private_key(65537, 3072)
    private = identity.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())

    def pem(key):
        return key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)

    trusted = pem(identity)
    unrelated = pem(rsa.generate_private_key(65537, 3072))
    pin = espsecure._digest_sbv2_public_key(BytesIO(trusted))

    def signed(payload):
        padded = payload + b"\xff" * (-len(payload) % PAGE)
        block = espsecure.generate_signature_block_using_private_key([BytesIO(private)], padded)
        require(len(block) == 1216 and block[:2] == b"\xe7\x02")
        # RSA public parameters at bytes 36..811 of the V2 block.
        require(hashlib.sha256(block[36:812]).digest() == pin)
        return padded + block.ljust(SECTOR, b"\xff")

    def verify(data, public=trusted, reject=None):
        try:
            espsecure.verify_signature_v2(False, None, BytesIO(public), BytesIO(data))
        except esptool.FatalError as error:
            require(reject is not None and str(error).startswith(reject))
        else:
            require(reject is None)

    # These bytes deliberately have no executable header, partition or real firmware.
    sample = b"S" * SYNTHETIC_BYTES
    original = signed(sample)
    require(len(original) == 331_776)
    verify(original)
    verify(original, unrelated, reject="Checked all blocks.")
    verify(b"T" + original[1:], reject="Signature block image digest does not match")
    verify(original[:-SECTOR] + bytes(SECTOR), reject="Checked all blocks.")
    verify(original[:-1], reject="Invalid datafile.")

    # AES-XTS with a disposable pair of AES-128 keys. Only BytesIO reaches espsecure.
    key = os.urandom(32)

    def xts(data, *, decrypt=False, address=0x20000, secret=key):
        output = BytesIO()
        operation = espsecure.decrypt_flash_data if decrypt else espsecure.encrypt_flash_data
        operation(BytesIO(secret), output, address, 0, True, BytesIO(data))
        return output.getvalue()

    # A raw erased sector is not a logical erased marker under XTS.
    blank = b"\xff" * SECTOR
    require(xts(blank, decrypt=True, address=0x300000) != blank)
    encrypted = xts(original)
    require(len(encrypted) == len(original) and encrypted != original)
    require(xts(encrypted, decrypt=True) == original)
    require(xts(encrypted, decrypt=True, address=0x110000) != original)
    require(xts(encrypted, decrypt=True, secret=os.urandom(32)) != original)
    damaged = bytes([encrypted[0] ^ 1]) + encrypted[1:]
    altered = xts(damaged, decrypt=True)
    require(len(altered) == len(original) and altered != original)
    verify(altered, reject="Signature block image digest does not match")

    # A newer signed sample cannot make the earlier ciphertext expire.
    replacement = signed(b"T" + sample[1:])
    verify(xts(xts(replacement), decrypt=True))
    replay = xts(encrypted, decrypt=True)
    require(replay == original and replay != replacement)
    verify(replay)
    return len(original) - len(sample)


def main():
    require(len(sys.argv) == 1 and sys.flags.isolated and sys.dont_write_bytecode)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, contextlib.chdir(tmp):
        # Isolate espsecure's tool configuration and suppress diagnostic digests.
        os.environ.clear()
        os.environ.update(HOME=tmp, TMPDIR=tmp, OPENSSL_CONF="/dev/null", PATH="/usr/bin:/bin")
        with contextlib.redirect_stdout(StringIO()), contextlib.redirect_stderr(StringIO()):
            overhead = exercise()
    print("Software RSA-PSS and AES-XTS checks passed. Same-address replay still verifies.")
    print("Synthetic input, padding and signature sector in bytes", SYNTHETIC_BYTES,
          overhead - SECTOR, SECTOR)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Software fixture failed. Use python3 -IB with the documented dependencies.")
