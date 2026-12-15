"""Read-only N02 probes for the pinned M1 board. Results contain only fixed labels."""

from pathlib import Path
import subprocess
import tempfile

from acceptance import isolation
from device_profiles import OPENPGP
from usb_checks import ATR, SELECT, STANDARD, WEB, CheckFailed, middleware, slot_status
from usb_checks.__main__ import target

from .inventory import inventory

LAYERS = ("usb", "ccid", "pcsc", "applet", "agent")
DESCRIPTOR_FAILURES = {"interface_count", "interface_type", "ccid_descriptor",
                       "endpoint_count", "endpoint_layout"}
USB_FAILURES = {"missing_target", "multiple_targets", "wrong_usb_port", "invalid_usb_identity"}
GET_AID = bytes.fromhex("00ca004f00")


def raw_status(dev):
    import usb.util

    # target() disposes both claims even on partial failure. Never detach a driver.
    for interface in (STANDARD, WEB):
        usb.util.claim_interface(dev, interface)
    slot_status(dev)


def agent_status(reader, serial, *, details):
    with tempfile.TemporaryDirectory(prefix="keys-n02-", dir="/tmp") as work:
        home = Path(work) / "gnupg"
        middleware.check_home(home)
        home.mkdir(mode=0o700)
        env = isolation.environment(home)
        (home / "common.conf").touch()
        (home / "scdaemon.conf").write_text(f"disable-ccid\nreader-port {reader}\n")
        (home / "gpg-agent.conf").write_text(
            "no-allow-external-cache\npinentry-program /usr/bin/false\n")
        try:
            status = subprocess.run(
                ["gpg", "--no-options", "--batch", "--no-tty", "--pinentry-mode", "error",
                 "--auto-key-locate", "clear", "--no-auto-key-retrieve",
                 "--with-colons", "--card-status"],
                env=env, cwd=home, stdin=subprocess.DEVNULL, capture_output=True,
                timeout=20, check=True,
            ).stdout
            middleware.card_id(status, reader, serial)
            if details:
                return inventory(status)
        finally:
            isolation.stop_agent(home, env)


class Probe:
    def __init__(self):
        self.layer = "usb"
        self.reason = "usb_access"

    def read(self, connection, command, reason):
        # A transport exception is different from a negative applet response.
        self.layer, self.reason = "pcsc", "card_transport"
        data, sw1, sw2 = connection.transmit(list(command))
        self.layer, self.reason = "applet", reason
        if (sw1, sw2) != (0x90, 0):
            raise CheckFailed()
        return bytes(data)

    def check(self, port, raw, details):
        try:
            with target(port) as dev:
                serial, address = dev.serial_number, dev.address
                if raw:
                    self.layer, self.reason = "ccid", "slot_status"
                    raw_status(dev)
        except CheckFailed as error:
            # Never include arbitrary error text, even from a library exception.
            code = error.args[0] if error.args and type(error.args[0]) is str else None
            if code in DESCRIPTOR_FAILURES:
                self.layer, self.reason = "ccid", "descriptors"
            elif code in USB_FAILURES:
                self.reason = code
            raise
        if raw:
            return

        self.layer, self.reason = "pcsc", "reader_service"
        readers = middleware.readers()
        self.reason = "reader_selection"
        if details and len(readers) > 1:
            self.reason = "multiple_readers"
        reader = middleware.only_reader(readers)
        name = str(reader)
        self.reason = "card_connection"
        connection = reader.createConnection()
        try:
            connection.connect()
            atr = bytes(connection.getATR())
            if atr != ATR:
                self.reason = "unexpected_atr"
                raise CheckFailed()
            self.read(connection, SELECT, "openpgp_select")
            aid = self.read(connection, GET_AID, "application_identity")
            if aid != OPENPGP.adapter.aid(serial):
                raise CheckFailed()
        finally:
            try:
                connection.release()
            except Exception:
                self.layer, self.reason = "pcsc", "card_release"
                raise

        self.layer, self.reason = "pcsc", "reader_changed"
        if middleware.reader_name() != name:
            raise CheckFailed()
        # The card AID contains only half the USB serial. Recheck the full
        # identity and enumeration before handing the reader to GnuPG.
        self.layer, self.reason = "usb", "changed_target"
        with target(port) as current:
            if (current.serial_number, current.address) != (serial, address):
                raise CheckFailed()
        self.layer, self.reason = "agent", "isolated_card_status"
        return agent_status(name, serial, details=details)


def report(port, *, raw_ccid=False, details=False):
    """Stop at the first failed boundary. Never return driver or card data."""
    probe = Probe()
    result = {"gate": "N02", "mode": "hardware", "status": "pass",
              "scope": "raw_ccid" if raw_ccid else "stack"}
    layers = {key: "skipped" for key in LAYERS}
    try:
        card = probe.check(port, raw_ccid, details)
        if card is not None:
            result["card"] = card
    except (Exception, KeyboardInterrupt) as error:
        if isinstance(error, KeyboardInterrupt):
            probe.reason = "interrupted"
        elif isinstance(error, ImportError):
            probe.reason = "missing_dependency"
        elif isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
            probe.reason = "timeout"
        result.update(status="fail", failed_layer=probe.layer, reason=probe.reason)
    for layer in LAYERS:
        if result.get("failed_layer") == layer:
            layers[layer] = "fail"
            break
        layers[layer] = "pass"
        if raw_ccid and layer == "ccid":
            break
    result["evidence"] = layers
    return result
