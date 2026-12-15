"""Validate N04 build metadata or a sanitized lead record. No hardware I/O."""

import argparse
import json
from pathlib import Path
import re
import sys

from prep.check import images, pins, read_json, require


EVENTS = ["READY", "QUIET", "TIMEOUT", "WHITE", "DOWN", "UP", "DONE"]


def profile(source):
    build = source / "build"
    accepted = read_json(Path(__file__).resolve().parents[1] / "prep/m01.json")["evidence"]
    require(all(accepted[k] == v for k, v in pins(source).items()), "source mismatch")
    require(images(build) == accepted["images"], "image mismatch")
    config = read_json(build / "config/sdkconfig.json")
    require(config["IDF_TARGET"] == "esp32s3", "wrong target")
    commands = read_json(build / "compile_commands.json")
    for unit in ("button.c", "led/led.c", "led/led_neopixel.c"):
        matches = [row["command"].split() for row in commands
                   if row["file"].endswith("/pico-keys-sdk/src/" + unit)]
        require(len(matches) == 1 and "-DESP_PLATFORM" in matches[0]
                and not any(opt.startswith("-DENABLE_EMULATION") for opt in matches[0]),
                "missing ESP32 driver")
    linked = (build / "pico_openpgp.map").read_text()
    for symbol in ("button_task", "led_driver_init_neopixel"):
        require(re.search(r"(?m)^ +0x[0-9a-f]+ +" + symbol + "$", linked), "missing symbol")
    # These are source defaults for the exact M01 revision pair, not readback.
    return {"m01_match": True, "button_default_gpio": 0, "button_active_low": True,
            "neopixel_default_gpio": 48}


def trials(record):
    require(record.keys() == {"same_board", "reset_between", "openpgp_restored", "trials"},
            "unexpected record")
    for field in ("same_board", "reset_between", "openpgp_restored"):
        require(record[field] is True, "missing continuity")
    rows = record["trials"]
    require(isinstance(rows, list) and len(rows) == 2, "need two trials")
    for row in rows:
        require(row.keys() == {"events", "quiet_ms", "press_ms", "held_ms", "led_sequence_seen"},
                "unexpected observation")
        require(row["events"] == EVENTS and row["led_sequence_seen"] is True, "missing observation")
        quiet, press, held = row["quiet_ms"], row["press_ms"], row["held_ms"]
        require(all(type(n) is int for n in (quiet, press, held)), "invalid timing")
        # Host UART receipt times allow for scheduler and adapter jitter.
        require(4800 <= quiet <= 5500 and press >= 20 and held >= 20 and press + held <= 90200,
                "unexpected timing")
    return {"runs": 2, "press_release": True, "timeout": True, "led_observed": True,
            "reset_between": True, "openpgp_restored": True}


def main(mode, path):
    result = {"gate": "N04", "mode": "build" if mode == "profile" else "lead_record"}
    try:
        evidence = profile(path) if mode == "profile" else trials(read_json(path))
    except Exception:
        # Even JSON field names, local paths and Git errors may contain private data.
        result.update(status="blocked", reason="incomplete_or_invalid_evidence")
    else:
        result.update(status="pass", evidence=evidence)
    print(json.dumps(result))
    return int(result["status"] != "pass")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["profile", "trials"])
    parser.add_argument("path", type=Path)
    sys.exit(main(**vars(parser.parse_args())))
