"""Offline ESP32-S3 build checks and dry-run validation. No device I/O."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

SOURCE = "9b232765dc32859ff5ba59856aa13562be18e51c"
SDK = "c9a722795cc8ded53738fd5a7d2a854c4d2d7e48"
FIX = "44f657c02700d37fe1d820ccd2bddef20ae6b3bb"
MBEDTLS = "82e69999f91126589a28b70dd75b69fbcabe2711"
LIBCVC = "54562afc4d620c8bdb118183c0db49048baa0b2c"
LOCK_SHA256 = "0428a950670c89ae43329cb719fb5a909fddc6f18a8c5a8c8c477edc9c0d17c9"
# Expected layout from the pinned SDK defaults and config/esp32/partitions.csv.
# Use the actual build's offsets only after comparing against this layout.
LAYOUT = {
    "bootloader/bootloader.bin": (0, 0x8000),
    "partition_table/partition-table.bin": (0x8000, 0x1000),
    "pico_openpgp.bin": (0x20000, 0x100000),
}


class Blocked(Exception):
    """Only constant, publishable messages. Never echo exceptions or input."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate JSON field")
    return result


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", repo, *args],
        stderr=subprocess.DEVNULL, text=True, timeout=30
    ).strip()


def revision(repo):
    require(Path(git(repo, "rev-parse", "--show-toplevel")).resolve() == repo.resolve(),
            "missing Git checkout")
    git(repo, "diff", "--quiet", "--ignore-submodules=all", "HEAD", "--")
    commit = git(repo, "rev-parse", "HEAD")
    require(re.fullmatch("[0-9a-f]{40}", commit), "invalid revision")
    return commit


def pins(source):
    sdk = source / "pico-keys-sdk"
    require(revision(source) == SOURCE, "unexpected OpenPGP source")
    require(revision(sdk) == SDK, "unexpected SDK revision")
    git(sdk, "merge-base", "--is-ancestor", FIX, "HEAD")
    require(git(source, "rev-list", "--count", "HEAD") == "517", "incomplete Git history")
    return {"source": SOURCE, "sdk": SDK, "ancestor": FIX, "build_number": 517}


def dependencies(source):
    import yaml  # Available in ESP-IDF's Python environment.
    lock = (source / "dependencies.lock").read_bytes()
    require(hashlib.sha256(lock).hexdigest() == LOCK_SHA256, "component lock changed")
    try:
        data = yaml.safe_load(lock)
    except yaml.YAMLError:
        raise Blocked("invalid IDF dependency lock") from None
    require(data["target"] == "esp32s3", "wrong dependency target")
    versions = {key: item["version"] for key, item in data["dependencies"].items()}
    require({"espressif/esp_tinyusb", "espressif/tinyusb", "zorxx/neopixel", "idf"}
            <= versions.keys(), "missing IDF dependencies")
    require(versions["idf"] == "5.5.0", "expected ESP-IDF v5.5")
    for name, version in versions.items():
        require(re.fullmatch(r"[a-z0-9_-]+(?:/[a-z0-9_-]+)?", name)
                and re.fullmatch(r"\d+\.\d+\.\d+(?:~\d+)?", version),
                "invalid dependency name or version")
    vendor = source / "pico-keys-sdk/third-party"
    require(revision(vendor / "mbedtls") == MBEDTLS and revision(vendor / "libcvc") == LIBCVC,
            "third-party revision changed")
    return {"components": versions, "lock_sha256": LOCK_SHA256,
            "mbedtls": MBEDTLS, "libcvc": LIBCVC}


def images(build):
    args = read_json(build / "flasher_args.json")
    labels = dict(zip(LAYOUT, ("bootloader", "partition-table", "app")))
    require(args.keys() == {"write_flash_args", "flash_settings", "flash_files",
                            "extra_esptool_args", *labels.values()}, "unexpected flash metadata")
    require(args["extra_esptool_args"] == {"chip": "esp32s3", "before": "default_reset",
                                          "after": "hard_reset", "stub": True}
            and args["extra_esptool_args"]["stub"] is True, "unexpected esptool settings")
    settings = args["flash_settings"]
    require(settings == {"flash_mode": "dio", "flash_size": "4MB", "flash_freq": "80m"}
            and args["write_flash_args"] == ["--flash_mode", "dio", "--flash_size", "4MB",
                                             "--flash_freq", "80m"], "unexpected flash options")
    entries = args["flash_files"]
    require(len(entries) == len(LAYOUT) and set(entries.values()) == LAYOUT.keys(),
            "unexpected flash image set")
    result = {}
    for location, name in entries.items():
        require(args[labels[name]] == {"offset": location, "file": name, "encrypted": "false"},
                "inconsistent or encrypted flash entry")
        offset = int(location, 0)
        expected, limit = LAYOUT[name]
        require(offset == expected, "generated offset differs from approved layout")
        path = build / name
        require(path.resolve() == build.resolve() / name and path.is_file()
                and 0 < path.stat().st_size <= limit, "invalid image path or size")
        binary = path.read_bytes()
        if name.startswith("partition_table/"):
            # Factory app partition, including type, subtype, offset and size.
            entry = bytes.fromhex("aa 50 00 00 00 00 02 00 00 00 10 00")
            require(any(binary[i:i+12] == entry for i in range(0, len(binary), 32)),
                    "wrong factory partition")
        else:
            require(len(binary) >= 24 and binary[0] == 0xE9 and binary[12:14] == b"\x09\x00",
                    "expected an ESP32-S3 image")
        result[name] = {"offset": hex(offset), "bytes": len(binary),
                        "sha256": hashlib.sha256(binary).hexdigest()}
    return result


def manifest(source, build):
    result = dict(pins(source))
    project = read_json(build / "project_description.json")
    config = read_json(build / "config/sdkconfig.json")
    require(project["project_name"] == "pico_openpgp" and project["target"] == "esp32s3"
            and project["git_revision"] == "v5.5", "wrong project, target or IDF")
    require(project["project_version"] == "nightly-main-dirty", "unexpected project version")
    require(config["IDF_TARGET"] == "esp32s3" and config["APP_REPRODUCIBLE_BUILD"] is True
            and config["ESPTOOLPY_FLASHSIZE"] == "4MB", "unexpected SDK configuration")
    require(config["SECURE_BOOT"] is False and config["SECURE_FLASH_ENC_ENABLED"] is False,
            "boot protection requested by build")
    result.update(dependencies(source), target="esp32s3", idf="v5.5", images=images(build),
                  flasher_sha256=hashlib.sha256((build / "flasher_args.json").read_bytes()).hexdigest())
    return result


def compare(source_a, build_a, source_b, build_b):
    require(not build_a.samefile(build_b), "need two independent builds")
    first = manifest(source_a, build_a)
    second = manifest(source_b, build_b)
    for name in LAYOUT:
        require(not (build_a / name).samefile(build_b / name), "shared build artifact")
    require(first == second, "builds differ, compare dependencies and image hashes")
    return first


def identity(obs):
    require(obs["chip"] == "ESP32-S3" and re.fullmatch(r"v[0-9]\.[0-9]{1,2}", obs["revision"]),
            "unconfirmed chip or revision")
    require(type(obs["flash_mib"]) is int and obs["flash_mib"] in (4, 8, 16, 32),
            "unsupported or unknown flash size")
    # Counts of matching WCH adapters and native Pico Keys around serial reset.
    for field, counts in (("serial", [1, 1, 1]), ("native", [1, 0, 1])):
        require(obs[field] == counts and all(type(n) is int for n in obs[field]),
                "missing or ambiguous reset correlation")
    require(obs["same_ports"] is True and obs["new_enumeration"] is True,
            "target changed or no new USB enumeration")
    return {"chip": obs["chip"], "revision": obs["revision"],
            "flash_mib": obs["flash_mib"], "reset_correlated": True}


# ESP-IDF v5.5 components/efuse/esp32s3/esp_efuse_table.csv, only protection fields.
ZERO_FLAGS = {
    "RD_DIS", "SECURE_BOOT_EN", "SPI_BOOT_CRYPT_CNT", "ENABLE_SECURITY_DOWNLOAD",
    "DIS_DOWNLOAD_MODE", "DIS_FORCE_DOWNLOAD", "DIS_DOWNLOAD_MANUAL_ENCRYPT",
    "DIS_USB_OTG", "DIS_USB_OTG_DOWNLOAD_MODE", "DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE",
    "DIS_USB_SERIAL_JTAG", "SOFT_DIS_JTAG", "DIS_USB_JTAG", "DIS_PAD_JTAG",
    "SECURE_VERSION", "SECURE_BOOT_AGGRESSIVE_REVOKE",
    *(f"SECURE_BOOT_KEY_REVOKE{i}" for i in range(3)),
    *(f"KEY_PURPOSE_{i}" for i in range(6)),
}
# Existing USER key blocks 3 and 4 and their purposes must already be write protected.
PICO_LOCKS = (1 << 26) | (1 << 27) | (1 << 11) | (1 << 12)
FACTORY_LOCKS = (1 << 20) | (1 << 21)


def protections(flags):
    require(flags.keys() == ZERO_FLAGS | {"WR_DIS"}
            and all(type(v) is int for v in flags.values()), "invalid protection inventory")
    require(all(flags[name] == 0 for name in ZERO_FLAGS), "unexpected protection or purpose")
    locks = flags["WR_DIS"]
    require(locks & PICO_LOCKS == PICO_LOCKS, "possible automatic eFuse initialization")
    require(locks & ~(PICO_LOCKS | FACTORY_LOCKS) == 0, "unexpected write locks")
    return {"secure_boot": False, "flash_encryption": False, "download_restricted": False,
            "otp_slots": "existing write locks on USER key blocks and purposes"}


def plan(observed, artifacts):
    require(observed["approved_disposable"] is True and observed["same_target"] is True,
            "approval or target continuity missing")
    require(type(observed["prior_erases"]) is int and observed["prior_erases"] == 0,
            "stop and review previous erase attempt")
    require(observed["accepted_images"] == artifacts, "image set changed after M01")
    return {"dry_run": True, "full_erases": 1, "write_and_verify": artifacts,
            "serial_boot_check_required": True}


def verify(observed, artifacts):
    require(type(observed["full_erases"]) is int and observed["full_erases"] == 1
            and observed["same_target"] is True, "unconfirmed erase or target")
    require(observed["verified_images"] == artifacts, "image verification incomplete")
    require(observed["serial_app_started"] is True and observed["reset_loop"] is False,
            "serial boot unhealthy or inconclusive")
    return {"full_erases": 1, "verified_images": artifacts, "serial_boot": "stable"}


def emit(gate, mode, status, evidence):
    print(json.dumps(dict(gate=gate, mode=mode, status=status, evidence=evidence),
                     sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("pins", "build", "plan", "verify"):
        sub = commands.add_parser(command)
        sub.add_argument("source", type=Path)
        if command != "pins":
            sub.add_argument("first", type=Path)
            sub.add_argument("second", type=Path)
            sub.add_argument("--second-source", type=Path)
        if command in ("plan", "verify"):
            sub.add_argument("--observed", action="store_true", help="lead's physical observations")
    args = parser.parse_args()
    gate, mode = "M01", "build"
    try:
        if args.command == "pins":
            emit(gate, mode, "blocked", {**pins(args.source), "pending": "two clean builds"})
            return 0
        result = compare(args.source, args.first, args.second_source or args.source, args.second)
        emit(gate, mode, "pass", result)
        if args.command == "build":
            return 0
        gate, mode = "M02", "hardware" if args.observed else "fixture"
        data = json.load(sys.stdin, object_pairs_hook=unique)
        emit(gate, mode, "pass", identity(data["identity"]))
        gate = "M03"
        emit(gate, mode, "pass", protections(data["protections"]))
        gate = "M04"
        proposal = plan(data["plan"], result["images"])
        if args.command == "plan":
            emit(gate, "host" if args.observed else mode, "blocked", proposal)
        else:
            emit(gate, mode, "pass", verify(data["outcome"], result["images"]))
        return 0
    except Blocked as error:
        reason = str(error)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ImportError,
            RecursionError, subprocess.SubprocessError):
        reason = "unavailable or invalid evidence, Git check or dependency"
    emit(gate, mode, "blocked", {"reason": reason})
    return 1


if __name__ == "__main__":
    sys.exit(main())
