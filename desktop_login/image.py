# SPDX-License-Identifier: GPL-3.0-only
"""Build a RAM-only Arch Linux guest from an explicit list of public runtime files."""
from pathlib import Path
import os
import re
import shutil
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BIN = ("mount stty timeout setsid id xkbcomp Xvfb xdm xdotool xmessage "
       "pamu2fcfg fido2-token unix_chkpwd twm").split()
MODULES = "unix deny exec succeed_if u2f".split()


def runtime(root, prefix):
    """Use only the system runtime or the operator's verified extracted packages."""
    (root / "usr/lib").mkdir(parents=True)

    def install(path):
        dest = root / path.lstrip("/")
        src = prefix / path.lstrip("/")
        if not src.is_file():
            src = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        dest.chmod(0o755)
        output = subprocess.check_output(["/usr/bin/ldd", src], text=True,
                                         env={"LC_ALL": "C", "PATH": "/usr/bin"})
        if "not found" in output:
            raise RuntimeError("unresolved guest dependency")
        for library in re.findall(r"(?:=> |^\s*)(/\S+) \(", output, re.M):
            lib = Path(library)
            if lib.parent not in (Path("/usr/lib64"), Path("/usr/lib"), Path("/lib"), Path("/lib64")):
                raise RuntimeError("unexpected library search path")
            target = root / "usr/lib" / lib.name
            if not target.is_file():
                shutil.copyfile(lib, target)
                target.chmod(0o755)

    for name in BIN:
        install("/usr/bin/" + name)
    for name in MODULES:
        install("/usr/lib/security/pam_" + name + ".so")
    install("/usr/lib/X11/xdm/libXdmGreet.so")
    install("/usr/lib/initcpio/busybox")
    subprocess.run(["/usr/bin/cc", "-Wall", "-Werror", "-fPIC", "-shared", "-Wl,-z,defs",
                    HERE / "guest/prompt.c", "-lpam", "-o", root / "usr/lib/security/pam_n15_prompt.so"],
                   check=True)
    for item in ("bin", "sbin", "lib", "lib64"):
        (root / item).symlink_to("usr/bin" if "bin" in item else "usr/lib")
    (root / "usr/bin/busybox").symlink_to("../lib/initcpio/busybox")
    applets = "sh false sleep printf head xxd readlink stat sha256sum base64 mkdir chmod chown rm touch cat awk grep wc mkpasswd poweroff"
    for name in applets.split():
        (root / "usr/bin" / name).symlink_to("busybox")

    (root / "etc/fonts").mkdir()
    (root / "etc/fonts/fonts.conf").write_text(
        '<fontconfig><dir>/usr/share/fonts</dir><cachedir>/tmp/fonts</cachedir></fontconfig>\n')
    (root / "usr/share/fonts").mkdir(parents=True)
    shutil.copyfile("/usr/share/fonts/TTF/DejaVuSans.ttf", root / "usr/share/fonts/DejaVuSans.ttf")
    for path in ("usr/share/X11/locale", "usr/share/xkeyboard-config-2"):
        shutil.copytree("/" + path, root / path)
    (root / "usr/share/X11/xkb").symlink_to("../xkeyboard-config-2")
    fonts = root / "usr/share/fonts/misc"
    fonts.mkdir(parents=True)
    for name in ("6x13.pcf.gz", "7x13.pcf.gz", "9x15.pcf.gz", "cursor.pcf.gz"):
        shutil.copyfile("/usr/share/fonts/misc/" + name, fonts / name)
    (fonts / "fonts.alias").write_text("fixed 6x13\nvariable 6x13\n")
    subprocess.run([prefix / "usr/bin/mkfontscale", "-b", "-s", "-l", fonts], check=True)


def populate(root, prefix):
    for directory in ("dev", "proc", "sys", "run", "tmp", "root", "home/lab",
                      "home/rescue", "var/log", "var/lib/xdm", "var/tmp", "etc/pam.d"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    (root / "var/run").symlink_to("../run")
    runtime(root, prefix)
    for source, target in (("init", "init"), ("session", "usr/bin/lab-session"),
                           ("trace", "usr/bin/lab-trace"), ("pam", "etc/pam.d/xdm"),
                           ("xdm-config", "etc/xdm-config")):
        path = root / target
        shutil.copyfile(HERE / "guest" / source, path)
        path.chmod(0o755 if source in {"init", "session", "trace"} else 0o644)
    (root / "etc/nsswitch.conf").write_text("passwd: files\ngroup: files\nshadow: files\nhosts: files\n")
    (root / "etc/hosts").write_text("127.0.0.1 localhost n15\n")
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n"
                                     "lab:x:1001:1001:lab:/home/lab:/bin/sh\n"
                                     "rescue:x:1002:1002:rescue:/home/rescue:/bin/sh\n")
    (root / "etc/group").write_text("root:x:0:\nlab:x:1001:\nrescue:x:1002:\n")
    (root / "etc/twmrc").write_text('RandomPlacement\nNoGrabServer\nTitleFont "fixed"\n'
                                    'MenuFont "fixed"\nIconFont "fixed"\nIconManagerFont "fixed"\n'
                                    'ResizeFont "fixed"\n')


def build(prefix, output):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        populate(root, prefix.resolve(strict=True))
        for path in root.rglob("*"):
            if not path.is_symlink():
                path.chmod(stat.S_IMODE(path.stat().st_mode) | (0o755 if path.is_dir() else 0o444))
        entries = b"".join(os.fsencode(str(p.relative_to(root))) + b"\0" for p in sorted(root.rglob("*")))
        with output.open("xb") as stream:
            subprocess.run(["/usr/bin/cpio", "--null", "-o", "-H", "newc",
                            "--owner=0:0", "--quiet"], cwd=root, input=entries,
                           stdout=stream, check=True)
