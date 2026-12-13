"""M17. Keep state local and bind cleanup to a new disposable lab directory."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import shutil
import time


class Stop(Exception):
    """Only constant, public diagnostic codes belong here."""


def require(condition, reason):
    if not condition:
        raise Stop(reason)


def private(path, directory=False):
    mode = stat.S_IFDIR | 0o700 if directory else stat.S_IFREG | 0o600
    info = path.lstat()
    require(path.is_absolute() and path.resolve() == path and info.st_uid == os.getuid()
            and info.st_mode == mode and (directory or info.st_nlink == 1), "unsafe-path")


def snapshot(home, keyring, git):
    entries = {}
    locations = {
        home / ".ssh": ("config", "config.d/**/*", "*.pub", "known_hosts*", "authorized_keys*"),
        home: (".gitconfig", ".config/git/config", ".config/git/allowed_signers"),
    }
    for folder in {home / ".gnupg", keyring}:
        locations[folder] = ("*.conf", "*.gpg", "*.kbx", "*.db", "public-keys.d/*.db",
                             "private-keys-v1.d/*.key", "openpgp-revocs.d/*.rev")
    for folder, patterns in locations.items():
        for pattern in patterns:
            for file in folder.glob(pattern):
                if file.is_file():
                    entries[str(file)] = [str(file.resolve()), file.stat().st_mode,
                                          hashlib.sha256(file.read_bytes()).hexdigest()]
    digest = hashlib.sha256(git)
    digest.update(json.dumps(entries, sort_keys=True).encode())
    return digest.hexdigest()


def current():
    # Keep config queries local and include the worktree's effective signing override.
    git = subprocess.check_output(
        ["git", "config", "--null", "--get-regexp", r"^(user\.|gpg\.|commit\.gpgsign|tag\.gpgsign)"],
        stderr=subprocess.DEVNULL, timeout=10,
    )
    home = Path.home()
    return snapshot(home, Path(os.getenv("GNUPGHOME", home / ".gnupg")), git)


def begin(root):
    require(root.parent == Path("/tmp") and root.name.startswith("keys-m1-")
            and root.resolve() == root, "require-fresh-private-root")
    root.mkdir(mode=0o700)
    private(root, True)
    manifest = root / "baseline.json"
    with manifest.open("x") as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump({"inode": root.stat().st_ino, "digest": current()}, out)


def validate(root):
    private(root, True)
    manifest = root / "baseline.json"
    private(manifest)
    info = json.loads(manifest.read_text())
    require(root.parent == Path("/tmp") and root.name.startswith("keys-m1-")
            and root.stat().st_ino == info["inode"], "wrong-lab-directory")
    home = root / "gnupg"
    require(home != Path(os.getenv("GNUPGHOME", Path.home() / ".gnupg")).resolve(),
            "inherited-test-home")
    return info["digest"]


def environment(home):
    # Discard inherited agent sockets, GPG options and SSH askpass configuration.
    env = {k: os.environ[k] for k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
                                     "DBUS_SESSION_BUS_ADDRESS") if k in os.environ}
    env.update(PATH="/usr/local/bin:/usr/bin:/bin", LC_ALL="C", HOME=str(home.parent),
               GNUPGHOME=str(home), SSH_ASKPASS_REQUIRE="never")
    if os.isatty(0):
        env["GPG_TTY"] = os.ttyname(0)
    return env


def agent_socket(home, env):
    sock = Path(subprocess.check_output(
        ["gpgconf", "--list-dirs", "agent-ssh-socket"], env=env,
        stderr=subprocess.DEVNULL, timeout=10).decode().strip())
    runtime = Path("/run/user") / str(os.getuid()) / "gnupg"
    require(sock.name == "S.gpg-agent.ssh" and sock.resolve() == sock and
            (sock.parent == home or (sock.parent.parent == runtime and
                                     sock.parent.name.startswith("d."))), "unsafe-socket")
    return sock


def stop_agent(home, env):
    private(home, True)
    socket = agent_socket(home, env)
    subprocess.run(["gpgconf", "--kill", "all"], env=env, stdin=subprocess.DEVNULL,
                   capture_output=True, timeout=15, check=True)
    # KILLAGENT can return before the agent finishes removing its sockets.
    # Wait only for this home. Never delete sockets or send a second signal.
    deadline = time.monotonic() + 5
    while socket.exists() or socket.with_name("S.gpg-agent").exists():
        require(time.monotonic() < deadline, "agent-still-running")
        time.sleep(0.05)


def finish(root):
    baseline = validate(root)
    home = root / "gnupg"
    if home.exists() or home.is_symlink():
        private(home, True)
        stop_agent(home, environment(home))
        require(shutil.rmtree.avoids_symlink_attacks, "unsafe-platform")
        shutil.rmtree(home)
    require(current() == baseline, "host-state-changed")
    binding = root / "m07-usb.sha256"
    if binding.exists():
        private(binding)
        binding.unlink()
    require(set(root.iterdir()) == {root / "baseline.json"}, "unexpected-files")
    (root / "baseline.json").unlink()
    root.rmdir()
