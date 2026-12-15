"""Verify the disposable Git objects with Git and a standalone public keyring."""

from pathlib import Path
import re
import subprocess as sp
import tempfile

from acceptance.checks import HEX, statuses
from acceptance.isolation import Stop, require

BEGIN = b"-----BEGIN PGP SIGNATURE-----"
END = b"-----END PGP SIGNATURE-----"


def split_object(raw, head, tag):
    """Recover the exact signed bytes, preserving message whitespace."""
    if tag:
        require(raw.startswith(b"object " + head + b"\ntype commit\ntag lab-v1\n"),
                "wrong-tag-target")
        payload, marker, tail = raw.partition(BEGIN)
        require(marker and payload.endswith(b"\n"), "missing-tag-signature")
        signature = marker + tail
    else:
        headers, separator, body = raw.partition(b"\n\n")
        lines = headers.split(b"\n")
        field = b"gpgsig " if len(head) == 40 else b"gpgsig-sha256 "
        starts = [i for i, line in enumerate(lines) if line.startswith(field)]
        require(separator and len(starts) == 1, "missing-or-ambiguous-commit-signature")
        first = starts[0]
        last = first + 1
        while last < len(lines) and lines[last].startswith(b" "):
            last += 1
        # The leading space on each continuation line belongs to Git's header.
        armor = [lines[first][len(field):], *(line[1:] for line in lines[first + 1:last])]
        signature = b"\n".join(armor) + b"\n"
        payload = b"\n".join(lines[:first] + lines[last:]) + separator + body

    require(signature.startswith(BEGIN + b"\n") and signature.endswith(END + b"\n")
            and signature.count(BEGIN) == signature.count(END) == 1, "invalid-armor")
    return payload, signature


def valid(raw, signer):
    require(statuses(raw, "VALIDSIG") == [signer.encode("ascii")]
            and len(statuses(raw, "GOODSIG")) == 1
            and not any(statuses(raw, t) for t in
                        ("BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY")),
            "unexpected-signature")


def verify(repository: Path, env: dict, keyring: Path, signer: str, *, tag: bool = False) -> None:
    require(re.fullmatch(HEX, signer) and keyring.is_absolute() and keyring.is_file()
            and env.get("GNUPGHOME"), "missing-verification-input")

    def run(args, data=b""):
        try:
            return sp.run(args, cwd=repository, env={**env, "GIT_NO_REPLACE_OBJECTS": "1"},
                          input=data, capture_output=True, timeout=30)
        except (OSError, sp.TimeoutExpired):
            raise Stop("verification-command-failed") from None

    def git(*args):
        result = run(["git", *args])
        require(result.returncode == 0, "git-verification-failed")
        return result

    def resolve(ref):
        oid = git("rev-parse", "--verify", ref).stdout.strip()
        require(re.fullmatch(rb"[a-f0-9]{40}(?:[a-f0-9]{24})?", oid), "invalid-object-id")
        return oid

    head = resolve("HEAD")
    oid = (resolve("refs/tags/lab-v1") if tag else head).decode("ascii")
    kind = "tag" if tag else "commit"
    valid(git("verify-" + kind, "--raw", oid).stderr, signer)
    payload, signature = split_object(git("cat-file", kind, oid).stdout, head, tag)

    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "signature.asc"
        path.write_bytes(signature)
        args = ["gpgv", "--homedir", work, "--keyring", str(keyring),
                "--status-fd", "1", str(path), "-"]
        good = run(args, payload)
        require(good.returncode == 0, "public-verification-failed")
        valid(good.stdout, signer)
        bad = run(args, payload + b"x")
        require(bad.returncode == 1 and len(statuses(bad.stdout, "BADSIG")) == 1
                and not statuses(bad.stdout, "VALIDSIG"), "tamper-check-failed")
