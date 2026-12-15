"""Lead-only hardware operations for the disposable M09 home."""

import hashlib
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import termios
import time
import tty

from device_profiles import OPENPGP

from . import checks
from .isolation import Stop, agent_socket, environment, private, require, stop_agent


M09_AGENT = b"enable-ssh-support\n"
PRIVATE_AGENT = M09_AGENT + b"no-allow-external-cache\n"
QT = Path("/usr/bin/pinentry-qt")
QT_AGENT = PRIVATE_AGENT + b"pinentry-program /usr/bin/pinentry-qt\n"
CONFIRM = "GET_CONFIRMATION Hardware+Keys+local+prompt+test.+Choose+OK+to+continue.+No+PIN+needed."


def exact_config(path, expected):
    info = path.lstat()
    require(path.is_file() and not path.is_symlink() and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o022 and path.read_bytes() == expected,
            "wrong-middleware-config")


def attached(bus=Path("/sys/bus/usb/devices")):
    native, bridge = [], []
    for path in bus.iterdir():
        if not (path / "idVendor").is_file():
            continue
        vidpid = tuple((path / field).read_text().strip().lower()
                       for field in ("idVendor", "idProduct"))
        if vidpid == OPENPGP.adapter.usb.sysfs:
            native.append(path)
        if vidpid == OPENPGP.board.bridge.sysfs:
            bridge.append(path.name)
    require(len(native) <= 1 and len(bridge) <= 1, "ambiguous-usb")
    if native:
        serial = (native[0] / "serial").read_text().strip()
        require(OPENPGP.adapter.valid_serial(serial), "wrong-usb")
        native = [hashlib.sha256(f"{native[0].name}/{serial}".encode()).hexdigest()]
    return native, bridge


def wait_for(expected):
    deadline = time.monotonic() + 180
    while attached() != expected:
        require(time.monotonic() < deadline, "usb-transition-timeout")
        time.sleep(0.25)


def generate(command, env):
    """Use card generation only. PIN collection stays inside GnuPG pinentry."""
    used = set()
    created = False
    with sp.Popen(command, env=env, cwd=env["GNUPGHOME"], stdin=sp.PIPE,
                  stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
        try:
            signal.alarm(300)
            for line in proc.stdout:
                reply = checks.generation_reply(line, used)
                if reply is not None:
                    proc.stdin.write(reply)
                    proc.stdin.flush()
                if line.startswith(b"[GNUPG:] KEY_CREATED "):
                    created = True
            require(proc.wait(timeout=5) == 0, "generation-failed")
            require(created, "missing-key-created")
        finally:
            signal.alarm(0)
            if proc.poll() is None:
                proc.kill()


class Session:
    def __init__(self, root, work, *, pinentry_qt=False, step=False):
        self.step = step
        self.pinentry_qt = pinentry_qt
        self.agent_config = M09_AGENT
        require(not step or os.isatty(0), "step-needs-terminal")
        self.home = root / "gnupg"
        self.work = work
        private(self.home, True)
        binding = root / "m07-usb.sha256"
        marker = self.home / "m09-card.sha256"
        private(binding)
        private(marker)
        self.expected = marker.read_text().strip()
        self.usb = attached()
        require(self.usb[0] == [binding.read_text().strip()] and self.usb[1], "wrong-usb")
        self.env = environment(self.home)
        self.gpg = ["gpg", "--no-options", "--no-tty", "--auto-key-locate", "clear",
                    "--no-auto-key-retrieve"]
        self.fprs = checks.EMPTY

    def ready(self, message):
        if not self.step:
            return
        require(os.isatty(0), "step-needs-terminal")
        original = termios.tcgetattr(0)
        try:
            # One non-echoed keystroke. Discard pasted input and never record it.
            tty.setcbreak(0)
            print(f"{message} Press Enter only when ready. Never type a PIN here.",
                  file=sys.stderr, flush=True)
            require(os.read(0, 1) in (b"\n", b"\r"), "step-canceled")
        finally:
            termios.tcsetattr(0, termios.TCSAFLUSH, original)

    def prepare_pinentry(self):
        config = self.home / "gpg-agent.conf"
        exact_config(config, M09_AGENT)
        if self.pinentry_qt:
            helpers = [QT]
        else:
            bindir = Path(self.call(["gpgconf", "--list-dirs", "bindir"]).stdout.decode().strip())
            require(bindir.is_absolute(), "invalid-gnupg-bindir")
            helpers = [bindir / name for name in ("pinentry", "pinentry-basic")]
        require(any(p.is_file() and os.access(p, os.X_OK) for p in helpers), "pinentry-unavailable")
        stop_agent(self.home, self.env)
        exact_config(config, M09_AGENT)
        self.agent_config = QT_AGENT if self.pinentry_qt else PRIVATE_AGENT
        pending = self.home / "gpg-agent.conf.new"
        with pending.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(self.agent_config)
        pending.replace(config)
        exact_config(config, self.agent_config)
        self.ready("Open the non-secret prompt check.")
        self.agent(CONFIRM)

    def call(self, cmd, data=b"", *, check=True):
        return sp.run(cmd, input=data, capture_output=True, check=check, timeout=120,
                      cwd=self.work, env=self.env)

    def gpg_run(self, *args, data=b"", absent=False):
        options = ["--pinentry-mode", "error"] if absent else []
        return self.call([*self.gpg, "--batch", "--status-fd", "2", *options, *args],
                         data, check=not absent)

    def inspect(self, *, new=False):
        from usb_checks.middleware import reader_name

        require(attached() == self.usb, "usb-changed")
        reader = reader_name()
        exact_config(self.home / "scdaemon.conf",
                     f"disable-ccid\nreader-port {reader}\n".encode("ascii"))
        exact_config(self.home / "gpg-agent.conf", self.agent_config)
        status = self.gpg_run("--with-colons", "--card-status").stdout
        aid, fprs = checks.card(status, reader, self.expected)
        if new:
            require(fprs != checks.EMPTY, "missing-card-keys")
            self.fprs = fprs
        require(fprs == self.fprs, "unexpected-card-keys")
        return aid

    def agent(self, command):
        # Use stdin so the card identifier also stays out of argv.
        result = self.call(["gpg-connect-agent"], (command + "\n").encode(), check=False)
        out = result.stdout.splitlines()
        for line in out:
            if line.startswith(b"ERR"):
                # The low 16 bits hold a libgpg-error code. Discard all free text.
                match = re.match(rb"ERR ([0-9]{1,10})\b", line)
                code = int(match[1]) & 0xFFFF if match else None
                reasons = {62: "agent-timeout", 85: "pinentry-unavailable",
                           87: "bad-pin", 99: "agent-canceled", 112: "card-absent",
                           130: "pin-blocked", 198: "agent-canceled"}
                raise Stop(reasons.get(code, "agent-rejected"))
        require(result.returncode == 0 and out and out[-1].split()[:1] == [b"OK"],
                "agent-response-failed")

    def pins(self):
        self.pin_step = "preflight"
        marker = self.home / "m10-started"
        require(not os.path.lexists(marker), "pin-stage-already-started")
        self.inspect()
        require(not list(self.home.glob("private-keys-v1.d/*")), "existing-local-keys")
        self.pin_step = "prompt-check"
        self.prepare_pinentry()
        # Set the independent admin credential first, before any user PIN changes.
        for role, number in (("admin", 3), ("user", 1)):
            self.pin_step = f"before-change-{role}"
            self.ready(f"Change the disposable {role} PIN in local pinentry.")
            self.inspect()
            # Claim the one attempt only after the prompt test and operator readiness.
            if number == 3:
                with marker.open("x"):
                    pass
            self.pin_step = f"change-{role}"
            print(f"Change the disposable {role} PIN in local pinentry.", file=sys.stderr)
            self.agent(f"SCD PASSWD {number}")
        for role, number in (("user", 1), ("admin", 3)):
            self.pin_step = f"before-verify-{role}"
            self.ready(f"Verify the disposable {role} PIN in local pinentry.")
            stop_agent(self.home, self.env)
            aid = self.inspect()
            self.pin_step = f"verify-{role}"
            print(f"Verify the new {role} PIN in local pinentry.", file=sys.stderr)
            self.agent("SCD CHECKPIN " + aid + ("[CHV3]" if number == 3 else ""))
        self.pin_step = "postflight"
        self.inspect()
        return {"retries": [3, 0, 3], "changed_and_verified": ["admin", "user"]}

    def inventory(self, aid):
        files = {f.name for f in (self.home / "private-keys-v1.d").iterdir()}
        require(not list(self.home.rglob("*.gpg-backup")), "unexpected-backup")
        data = self.gpg_run("--with-colons", "--with-keygrip", "--list-secret-keys").stdout
        return checks.key_inventory(data, aid, self.fprs, files)

    def provision(self):
        self.ready("Generate three disposable keys on the card.")
        self.inspect()
        # GnuPG 2.5.24 skips the first card-edit argument. Listing is safe either way.
        generate([*self.gpg, "--status-fd", "1", "--command-fd", "0",
                  "--card-edit", "list", "admin on", "generate", "quit"], self.env)
        algorithms = self.inventory(self.inspect(new=True))
        pub = self.gpg_run("--export", self.fprs[0]).stdout
        require(pub, "public-export-failed")
        (self.work / "public.gpg").write_bytes(pub)
        key = self.gpg_run("--export-ssh-key", self.fprs[2] + "!").stdout.split()
        require(len(key) >= 2 and key[0].startswith((b"ssh-", b"ecdsa-")), "ssh-export-failed")
        self.ssh_key = key[:2]
        public = b" ".join(self.ssh_key) + b"\n"
        (self.work / "challenge.pub").write_bytes(public)
        (self.work / "allowed").write_bytes(b"lab " + public)
        return {"card_slots": 3, "algorithms": algorithms, "local_secret_keys": 0}

    def confirm_absence(self):
        from usb_checks.middleware import readers

        require(self.usb[1] and attached() == ([], self.usb[1]), "unexpected-reconnect")
        require(len(readers()) == 0, "reader-still-present")
        response = self.call(["gpg-connect-agent"], b"SCD SERIALNO\n", check=False)
        error = re.fullmatch(rb"ERR ([0-9]{1,10})(?: [^\r\n]*)?\r?\n?", response.stdout)
        # ENODEV, CARD_REMOVED or CARD_NOT_PRESENT from this lab's scdaemon.
        require(response.returncode in (0, 1) and error and
                int(error[1]) & 0xFFFF in (32848, 110, 112), "unconfirmed-card-absence")

    def signature(self, absent=False):
        data = os.urandom(64)
        if absent:
            self.confirm_absence()
        result = self.gpg_run("--local-user", self.fprs[0] + "!", "--detach-sign",
                              "--output", "-", data=data, absent=absent)
        if absent:
            self.confirm_absence()
            if checks.refused_insertion(result, self.fprs[0]):
                return
            return checks.prove_rejection(result, "SIG_CREATED")
        (self.work / "detached.sig").write_bytes(result.stdout)
        verify = ["gpgv", "--homedir", str(self.work), "--keyring", str(self.work / "public.gpg"),
                  "--status-fd", "1", "detached.sig", "-"]
        ok = self.call(verify, data)
        require(checks.statuses(ok.stdout, "VALIDSIG") == [self.fprs[0].encode()],
                "wrong-signature")
        bad = self.call(verify, data + b"x", check=False)
        require(bad.returncode == 1 and checks.statuses(bad.stdout, "BADSIG")
                and not checks.statuses(bad.stdout, "VALIDSIG"), "tamper-check-failed")
        return {"public_only": True, "tamper_rejected": True}

    def decrypt(self, absent=False):
        if not absent:
            self.data = bytes(range(256)) + os.urandom(64)
            self.cipher = self.gpg_run("--trust-model", "always", "--recipient",
                                       self.fprs[1] + "!", "--encrypt", "--output", "-",
                                       data=self.data).stdout
        else:
            self.confirm_absence()
        result = self.gpg_run("--decrypt", data=self.cipher, absent=absent)
        if absent:
            self.confirm_absence()
            return checks.prove_rejection(result, "DECRYPTION_OKAY")
        require(result.stdout == self.data and
                checks.statuses(result.stderr, "DECRYPTION_KEY") == [self.fprs[1].encode()],
                "decryption-mismatch")
        return {"matched_bytes": len(self.data)}

    def challenge(self, absent=False):
        sock = agent_socket(self.home, self.env)
        require(sock.is_socket() and sock.stat().st_uid == os.getuid(), "ssh-agent-unavailable")
        self.env["SSH_AUTH_SOCK"] = str(sock)
        if absent:
            self.confirm_absence()
        keys = self.call(["ssh-add", "-L"], check=False)
        if absent:
            require(keys.returncode == 1 and b"no identities" in keys.stdout + keys.stderr,
                    "identity-still-offered")
        else:
            require(keys.returncode == 0 and
                    [s.split()[:2] for s in keys.stdout.splitlines()] == [self.ssh_key],
                    "wrong-ssh-identity")
        nonce = os.urandom(64)
        signed = self.call(["ssh-keygen", "-Y", "sign", "-n", "hardware-keys",
                            "-f", "challenge.pub"], nonce, check=not absent)
        if absent:
            self.confirm_absence()
            require(signed.returncode > 0 and not signed.stdout, "ssh-fallback")
            return
        (self.work / "challenge.sig").write_bytes(signed.stdout)
        self.call(["ssh-keygen", "-Y", "verify", "-I", "lab", "-n", "hardware-keys",
                   "-f", "allowed", "-s", "challenge.sig"], nonce)
        return {"local_challenge_verified": True, "agent_identities": 1}

    def cycle(self, cold):
        stop_agent(self.home, self.env)
        self.ready("Prepare to disconnect both power paths for a cold boot." if cold
                   else "Prepare to disconnect native USB only.")
        print("Disconnect both board cables." if cold else "Remove only native USB.",
              file=sys.stderr, flush=True)
        off = ([], [] if cold else self.usb[1])
        wait_for(off)
        if cold:
            time.sleep(3)
            require(attached() == off, "power-restored-early")
            if self.step:
                self.ready("Confirm both cables are disconnected and the board has no power.")
            else:
                self.agent("GET_CONFIRMATION Confirm+both+USB+cables+are+disconnected+"
                           "and+the+board+has+no+power.")
                stop_agent(self.home, self.env)
            require(attached() == off, "power-restored-early")
        else:
            self.call(["gpgconf", "--launch", "gpg-agent"])
            for operation in (self.signature, self.decrypt, self.challenge):
                require(attached() == off, "unexpected-reconnect")
                operation(absent=True)
            stop_agent(self.home, self.env)
        self.ready("Prepare to reconnect the board to the same ports.")
        print("Reconnect to the same ports.", file=sys.stderr, flush=True)
        wait_for(self.usb)
        time.sleep(2)
        self.inventory(self.inspect())
        for operation in (self.signature, self.decrypt, self.challenge):
            self.ready("Repeat the next cryptographic check on the reconnected board.")
            self.inspect()
            operation()
        return {"matched_fingerprints": 3, "recovered_operations": 3,
                "both_usb_paths_absent": True, "power_off_confirmed": True} if cold else {
                    "absent_operations_rejected": 3, "recovered_operations": 3}
