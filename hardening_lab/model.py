# SPDX-License-Identifier: GPL-3.0-only
"""In-memory admission and restart policy, separate from the IDF boot experiment."""
from dataclasses import dataclass, replace
from hashlib import sha256
from struct import Struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PAGE = 65536
SECTOR = 4096
SLOTS = (0x20000, 0x110000)
CAPACITY = 0xf0000
PROFILE = sha256(b"ESP32-S3/lab36/4MiB/10000/11000/20000/110000/store-v2").digest()
# Domain, target and schema, release sequence, security epoch, signed size, digest.
HEADER = Struct(">8s32sQBI32s")
DOMAIN = b"HK36LAB1"


class Refused(Exception):
    """Fixed failure labels only."""


def check(ok, label):
    if not ok:
        raise Refused(label)


def digest(blob):
    return sha256(blob).digest()


@dataclass(frozen=True, kw_only=True)
class Platform:
    release_key: Ed25519PublicKey
    # Simulator oracle for a *separate* boot verifier's (image hash, descriptor epoch).
    verified: frozenset[tuple[bytes, int]]
    session: bytes
    profile: bytes = PROFILE
    paired: bool
    secure_boot: bool
    encrypted: bool
    debug_closed: bool
    download_closed: bool
    online: bool  # Independent witness reachable.


@dataclass(frozen=True)
class Bundle:
    manifest: bytes
    image: bytes


@dataclass(frozen=True)
class Seal:
    slot: int
    manifest_hash: bytes
    store_root: bytes


@dataclass(frozen=True)
class State:
    slots: tuple[Bundle | None, Bundle | None]
    store: bytes
    witness: Seal  # Assumed atomic, available and outside replayable flash.
    floor: int


@dataclass(frozen=True)
class Intent:
    session: bytes
    before: Seal
    target: bytes


def verify(platform, bundle):
    check(platform.profile == PROFILE and type(platform.session) is bytes and platform.session
          and platform.paired is True and platform.online is True, "binding")
    check(all(value is True for value in (platform.secure_boot, platform.encrypted,
                                         platform.debug_closed, platform.download_closed)),
          "protection")
    check(isinstance(bundle, Bundle) and type(bundle.manifest) is bytes
          and len(bundle.manifest) == HEADER.size + 64, "envelope")
    header, signature = bundle.manifest[:-64], bundle.manifest[-64:]
    try:
        platform.release_key.verify(signature, header)
    except InvalidSignature:
        raise Refused("release signature") from None
    domain, target, sequence, epoch, size, expected = HEADER.unpack(header)
    check(domain == DOMAIN and target == platform.profile, "profile")
    check(sequence > 0 and epoch <= 16, "version")
    check(type(bundle.image) is bytes and len(bundle.image) == size
          and PAGE + SECTOR <= size <= CAPACITY and size % PAGE == SECTOR, "size")
    check(digest(bundle.image) == expected, "readback")
    check((expected, epoch) in platform.verified, "boot verification")
    return sequence, epoch


def pinned(platform, state):
    seal = state.witness
    check(isinstance(seal, Seal) and type(seal.slot) is int and seal.slot in (0, 1)
          and type(state.slots) is tuple and len(state.slots) == 2, "witness")
    check(type(state.store) is bytes and state.store and digest(state.store) == seal.store_root, "store")
    active = state.slots[seal.slot]
    sequence, epoch = verify(platform, active)
    check(digest(active.manifest) == seal.manifest_hash, "replay")
    check(type(state.floor) is int and 0 <= state.floor <= epoch <= state.floor + 1, "floor")
    return sequence, epoch


def resume(platform, state):
    """Return a release number only if the confirmed service can safely resume."""
    sequence, epoch = pinned(platform, state)
    check(epoch == state.floor, "floor pending")
    return sequence


def advance(platform, state, permission):
    """Model the one approved virtual step after a durable witness handover."""
    _, epoch = pinned(platform, state)
    check(type(permission) is tuple and len(permission) == 3 and type(permission[2]) is int
          and permission == (platform.session, state.witness, epoch)
          and epoch == state.floor + 1, "authorization")
    return replace(state, floor=epoch)


def install(platform, state, candidate, *, intent, healthy, readback=bytes):
    """One uninterrupted attempt. Discard its session on cancellation, failure or reset."""
    current = resume(platform, state)
    sequence, epoch = verify(platform, candidate)
    check(intent == Intent(platform.session, state.witness, digest(candidate.manifest)), "intent")
    check(sequence > current and state.floor <= epoch <= state.floor + 1, "downgrade or jump")
    slot = 1 - state.witness.slot
    start = SLOTS[slot]
    size = len(candidate.image)
    check(start % PAGE == 0 and start + size <= start + CAPACITY <= 0x200000, "layout")
    banks = list(state.slots)
    banks[slot] = None
    yield "erased", replace(state, slots=tuple(banks))
    for end in range(SECTOR, size + 1, SECTOR):
        banks[slot] = replace(candidate, image=candidate.image[:end])
        yield "writing", replace(state, slots=tuple(banks))
    banks[slot] = replace(candidate, image=readback(banks[slot].image))
    trial = replace(state, slots=tuple(banks))
    verify(platform, trial.slots[slot])
    yield "new", trial
    yield "pending", trial
    check(healthy is True, "trial failed")
    # Single writer. No applet writes in trial. Atomic publication is an assumption.
    seal = Seal(slot, digest(candidate.manifest), state.witness.store_root)
    confirmed = replace(trial, witness=seal)
    yield "confirmed", confirmed
    # A higher epoch still requires a separate virtual approval via advance().
