"""Upload firmware to the RP2350 CAN bootloader with UDS (ISO 14229) over ISO-TP (ISO 15765-2).

Sequence (service IDs in hex):
    10 02        DiagnosticSessionControl: programming session
    37           RequestTransferExit: clear a transfer left over from an aborted run
    31 01 FF00   RoutineControl: erase memory, ERASE_BLOCK bytes per request
    34           RequestDownload
    36 ...       TransferData
    37           RequestTransferExit
    31 01 0202   RoutineControl: check memory (SHA-256)
    11 01        ECUReset: hard reset

Both routines take: 44 | address (4 bytes) | size (4 bytes), big-endian; check memory
also gets the 32-byte SHA-256 digest. 3E 80 (TesterPresent) is sent between requests
so the programming session does not time out.
"""

import importlib.util
import subprocess
import sys

REQUIRED = {
    "can": "python-can",
    "isotp": "can-isotp",
    "udsoncan": "udsoncan",
    "libusb_package": "libusb-package",
    "usb": "pyusb",
    "gs_usb": "gs-usb",
}

def ensure_dependencies():
    missing = [pip for mod, pip in REQUIRED.items()
               if importlib.util.find_spec(mod) is None]
    if missing:
        print(f"Installing missing packages: {', '.join(missing)}")
        subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])

ensure_dependencies()

import argparse
import hashlib
import logging
import os
import struct
import time
from contextlib import contextmanager
from datetime import datetime

import can
import isotp
import libusb_package
import udsoncan
from udsoncan import services
from udsoncan.client import Client
from udsoncan.connections import PythonIsoTpConnection
from udsoncan.exceptions import (InvalidResponseException, NegativeResponseException,
                                 TimeoutException, UnexpectedResponseException)

KB = 1024
BITRATE = 1000000
MAX_FIRMWARE_SIZE = 448 * KB

APPLICATION_BASE = 0x10020000   # linker_script.ld: FLASH_BASE + BOOT_SIZE (128K)
PAGE_SIZE = 256             # flash program unit
SECTOR_SIZE = 4 * KB        # smallest flash erase unit
ERASE_BLOCK = 64 * KB       # bytes erased per request, so each one answers quickly

# UDS IDs, must match UDSServerTpISOTpCInit(&tp, 0x7E0, 0x7E8, 0x7DF) on the node
TX_ID = 0x7E0               # tester -> node
RX_ID = 0x7E8               # node -> tester
FUNC_ID = 0x7DF             # tester -> all nodes

ROUTINE_ERASE = 0xFF00      # ISO 14229-1 eraseMemory
ROUTINE_CHECK = 0x0202      # check memory, takes a SHA-256 digest

# Seconds to wait for a response. These are used instead of the P2/P2* the node
# reports, because iso14229 advertises P2* = 1.5 s but only repeats "response
# pending" every 1.5 s, which would be a race.
TIMEOUT_CONNECT = 0.3
TIMEOUT_DEFAULT = 2.0
TIMEOUT_ERASE = 10.0        # one ERASE_BLOCK
TIMEOUT_TRANSFER = 5.0
TIMEOUT_CHECK = 10.0

KEEPALIVE_SECONDS = 2.0     # node drops the session after 5.1 s without TesterPresent


def parse_args():
    def number(text):
        return int(text, 0)

    parser = argparse.ArgumentParser(
        description="CAN bootloader firmware uploader (UDS over ISO-TP)")
    parser.add_argument("-l", "--list", action="store_true",
                        help="send a functional TesterPresent, print the nodes that answer and exit")
    parser.add_argument("-t", "--time", type=float, default=2.0,
                        help="seconds to listen when using -l (default: 2)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="print every UDS request and response")
    parser.add_argument("-w", "--wait", type=float, default=5.0,
                        help="seconds to keep trying to reach the node (default: 5)")
    parser.add_argument("--gap-us", type=float, default=None,
                        help="microseconds between consecutive frames "
                             "(default: the STmin requested by the node)")
    parser.add_argument("--tx-id", type=number, default=TX_ID,
                        help=f"request ID (default: 0x{TX_ID:X})")
    parser.add_argument("--rx-id", type=number, default=RX_ID,
                        help=f"response ID (default: 0x{RX_ID:X})")
    parser.add_argument("--func-id", type=number, default=FUNC_ID,
                        help=f"functional request ID used by -l (default: 0x{FUNC_ID:X})")
    parser.add_argument("--address", type=number, default=APPLICATION_BASE,
                        help=f"flash address to write to (default: 0x{APPLICATION_BASE:X})")
    parser.add_argument("firmware", nargs="?", default="./firmware.bin",
                        help="firmware binary to upload (default: ./firmware.bin)")
    args = parser.parse_args()
    if args.address < APPLICATION_BASE or args.address % SECTOR_SIZE:
        parser.error(f"--address must be 4 KB aligned and at least 0x{APPLICATION_BASE:X} "
                     "(below that is the bootloader)")
    return args


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
def ts():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


class Step:
    """Prints a timestamp when a step starts and when it ends, with its duration."""

    def __init__(self, start_msg, end_msg=None):
        self.start_msg = start_msg
        self.end_msg = end_msg or start_msg + " done"

    def __enter__(self):
        self.t0 = time.perf_counter()
        print(f"[{ts()}] {self.start_msg}...")
        return self

    def __exit__(self, exc_type, exc, tb):
        dt = time.perf_counter() - self.t0
        if exc_type is None:
            print(f"[{ts()}] {self.end_msg} ({dt:.3f} s)")
        else:
            print(f"[{ts()}] {self.start_msg} FAILED after {dt:.3f} s")
        return False  # never swallow exceptions (sys.exit still works)


class ProgressBar:
    """picotool-style bar: 'Label:    [=====     ]  33%'.

    Prints one line for each multiple of `step` percent, so every line grows
    the bar by the same amount (step=10, width=30 -> 3 '=' per line).
    """

    def __init__(self, label, step=10, width=30):
        self.prefix = f"{label + ':':<20}"
        self.step = step
        self.width = width
        self.shown = 0
        self._show(0)

    def update(self, done, total):
        percent = 100 * done // total if total else 100
        # One update can cross several steps (big blocks); print each of them
        while self.shown < 100 and self.shown + self.step <= percent:
            self._show(self.shown + self.step)

    def _show(self, percent):
        self.shown = percent
        filled = self.width * percent // 100
        bar = "=" * filled + " " * (self.width - filled)
        print(f"{self.prefix}[{bar}]  {percent}%", flush=True)


# ---------------------------------------------------------------------------
# CAN bus / ISO-TP / UDS
# ---------------------------------------------------------------------------
def open_bus():
    dll_dir = os.path.dirname(libusb_package.get_library_path())
    os.environ["PATH"] = dll_dir + os.pathsep + os.environ["PATH"]

    try:
        return can.Bus(interface="gs_usb", channel=0, index=0, bitrate=BITRATE)

    except can.exceptions.CanInterfaceNotImplementedError as e:
        print(f"ERROR: CAN interface 'gs_usb' is not supported or not available: {e}")

    except can.exceptions.CanInitializationError as e:
        print(f"ERROR: Failed to initialize CAN interface: {e}")

    except OSError as e:
        print(f"ERROR: Operating system error while accessing CAN adapter: {e}")

    except Exception as e:
        print(f"ERROR: Unexpected failure while initializing CAN bus: {type(e).__name__}: {e}")

    sys.exit(1)


class Connection(PythonIsoTpConnection):
    """ISO-TP connection that can print the UDS messages going through it."""

    def __init__(self, stack, verbose=False):
        super().__init__(stack)
        self.verbose = verbose

    def _log(self, direction, payload):
        if self.verbose and payload:
            text = bytes(payload[:24]).hex(" ")
            if len(payload) > 24:
                text += f" ... ({len(payload)} bytes)"
            print(f"{direction} {text}")

    def specific_send(self, payload, timeout=None):
        self._log("TX", payload)
        super().specific_send(payload, timeout)

    def specific_wait_frame(self, timeout=None):
        payload = super().specific_wait_frame(timeout)
        self._log("RX", payload)
        return payload


@contextmanager
def uds_client(bus, args):
    def isotp_error(error):
        # Failures reach the user through the UDS client; this adds the transport detail
        if args.verbose:
            print(f"ISO-TP: {type(error).__name__}: {error}")

    params = {
        "tx_padding": 0xAA,         # same padding byte as the node (always send 8 bytes)
        "stmin": 0,
        "blocksize": 8,
        "blocking_send": True,      # raise if the node stops sending flow control
        "override_receiver_stmin": None if args.gap_us is None else args.gap_us / 1e6,
    }
    extended = max(args.tx_id, args.rx_id) > 0x7FF
    address = isotp.Address(
        isotp.AddressingMode.Normal_29bits if extended else isotp.AddressingMode.Normal_11bits,
        txid=args.tx_id, rxid=args.rx_id)

    config = dict(udsoncan.configs.default_client_config)
    config["use_server_timing"] = False
    config["request_timeout"] = config["p2_timeout"] = config["p2_star_timeout"] = TIMEOUT_DEFAULT
    config["server_address_format"] = 32
    config["server_memorysize_format"] = 32

    notifier = can.Notifier(bus, [], timeout=0.1)
    try:
        stack = isotp.NotifierBasedCanStack(bus, notifier, address=address,
                                            error_handler=isotp_error, params=params)
        with Client(Connection(stack, args.verbose), config=config) as client:
            yield client
    finally:
        notifier.stop(timeout=1.0)


@contextmanager
def response_timeout(client, seconds):
    """Use a different response timeout for the requests made inside the block."""
    keys = ("request_timeout", "p2_timeout", "p2_star_timeout")
    saved = {key: client.config[key] for key in keys}
    for key in keys:
        client.set_config(key, seconds)
    try:
        yield
    finally:
        for key in keys:
            client.set_config(key, saved[key])


class KeepAlive:
    """Sends TesterPresent (no response wanted) before the session can go stale."""

    def __init__(self, client):
        self.client = client
        self.last = time.monotonic()

    def poll(self):
        if time.monotonic() - self.last >= KEEPALIVE_SECONDS:
            with self.client.suppress_positive_response:
                self.client.tester_present()
            self.last = time.monotonic()


# ---------------------------------------------------------------------------
# Firmware
# ---------------------------------------------------------------------------
def read_firmware(path):
    with open(path, "rb") as f:
        data = f.read()

    if not data:
        raise ValueError("Firmware file is empty")

    # Pad the data with FF bytes to 4-byte alignment
    data += b"\xFF" * (-len(data) % 4)

    if len(data) > MAX_FIRMWARE_SIZE:
        raise ValueError(f"Firmware larger than {MAX_FIRMWARE_SIZE} bytes ({len(data)} bytes)")

    return data, hashlib.sha256(data).digest()


def memory_record(address, size):
    """addressAndLengthFormatIdentifier 0x44, then address and size (big-endian)."""
    return struct.pack(">BII", 0x44, address, size)


# ---------------------------------------------------------------------------
# Flashing
# ---------------------------------------------------------------------------
def connect(client, wait):
    """Request the programming session until the node answers or `wait` seconds pass."""
    deadline = time.monotonic() + wait
    with response_timeout(client, TIMEOUT_CONNECT):
        while True:
            try:
                client.change_session(
                    services.DiagnosticSessionControl.Session.programmingSession)
                return
            except TimeoutException:
                if time.monotonic() >= deadline:
                    raise


def clear_stale_transfer(client):
    """End a transfer left open by an aborted run; otherwise RequestDownload is refused.

    Must happen before erasing, in case the node flushes buffered data on exit.
    """
    try:
        client.request_transfer_exit()
    except NegativeResponseException:
        pass  # normal case: no transfer was active


def run_routine(client, routine_id, record, timeout):
    with response_timeout(client, timeout):
        response = client.start_routine(routine_id, record)

    # A status record is optional; if present its first byte is 0 on success
    status = response.service_data.routine_status_record
    if status and status[0] != 0:
        raise ValueError(f"Routine 0x{routine_id:04X} failed with status 0x{status[0]:02X}")


def erase(client, keepalive, address, size):
    total = -(-size // SECTOR_SIZE) * SECTOR_SIZE   # round up to whole sectors
    bar = ProgressBar("Erasing")

    for offset in range(0, total, ERASE_BLOCK):
        length = min(ERASE_BLOCK, total - offset)
        run_routine(client, ROUTINE_ERASE, memory_record(address + offset, length), TIMEOUT_ERASE)
        bar.update(offset + length, total)
        keepalive.poll()


def upload(client, keepalive, address, data):
    location = udsoncan.MemoryLocation(address=address, memorysize=len(data))
    response = client.request_download(location)

    # max_length counts the whole TransferData request: SID + sequence counter + data.
    # ISO-TP carries at most 4095 bytes. Keep blocks a whole number of flash pages.
    block = min(response.service_data.max_length, 4095) - 2
    if block >= PAGE_SIZE:
        block -= block % PAGE_SIZE
    if block < 1:
        raise ValueError(f"Node reported block length {response.service_data.max_length}")

    bar = ProgressBar("Uploading")
    sequence = 1

    with response_timeout(client, TIMEOUT_TRANSFER):
        for offset in range(0, len(data), block):
            chunk = data[offset:offset + block]
            # Never retried: the node aborts the transfer on a repeated sequence number
            client.transfer_data(sequence, chunk)
            sequence = (sequence + 1) & 0xFF
            bar.update(offset + len(chunk), len(data))
            keepalive.poll()

        client.request_transfer_exit()


def flash(bus, args):
    t_total = time.perf_counter()

    with Step("Reading firmware / computing SHA-256", "SHA-256 computed"):
        data, digest = read_firmware(args.firmware)
    print(f"Size: {len(data)} bytes")
    print(f"SHA-256: {digest.hex()}")

    with uds_client(bus, args) as client:
        with Step("Entering programming session", "Programming session active"):
            connect(client, args.wait)
        keepalive = KeepAlive(client)

        clear_stale_transfer(client)

        with Step("Erasing flash", "Erased flash"):
            erase(client, keepalive, args.address, len(data))

        t_up = time.perf_counter()
        with Step("Uploading", "Upload complete"):
            upload(client, keepalive, args.address, data)
        up_time = time.perf_counter() - t_up

        with Step("Verifying SHA-256", "SHA-256 matches"):
            run_routine(client, ROUTINE_CHECK,
                        memory_record(args.address, len(data)) + digest, TIMEOUT_CHECK)

        with Step("Resetting node", "Node reset"):
            client.ecu_reset(services.ECUReset.ResetType.hardReset)

    print(f"[{ts()}] Total: {time.perf_counter() - t_total:.3f} s "
          f"(upload {up_time:.3f} s, avg {len(data) * 8 / up_time / 1000:.1f} Kbps payload)")


def list_nodes(bus, args):
    """Print every node that answers a functional TesterPresent within args.time seconds."""
    bus.send(can.Message(arbitration_id=args.func_id, is_extended_id=args.func_id > 0x7FF,
                         data=bytes([0x02, 0x3E, 0x00]) + b"\xAA" * 5))
    print(f"Listening for {args.time:.1f}s...")

    seen = set()
    deadline = time.monotonic() + args.time
    while (remaining := deadline - time.monotonic()) > 0:
        msg = bus.recv(timeout=remaining)
        if msg is None or not msg.is_rx or msg.is_error_frame or msg.is_remote_frame:
            continue
        # Single frame: positive response 7E 00, or negative response 7F 3E xx
        payload = bytes(msg.data[1:1 + msg.data[0]]) if msg.dlc and msg.data[0] <= 7 else b""
        answered = payload[:2] in (b"\x7E\x00", b"\x7F\x3E")
        if answered and msg.arbitration_id not in seen:
            seen.add(msg.arbitration_id)
            print(f"  node answering on 0x{msg.arbitration_id:X}")

    print(f"{len(seen)} node(s) found" if seen else "No nodes found")


def main():
    args = parse_args()
    # udsoncan and isotp log every timeout and negative response; those are reported below
    logging.basicConfig(level=logging.CRITICAL)
    bus = open_bus()
    try:
        if args.list:
            list_nodes(bus, args)
        else:
            flash(bus, args)
    except NegativeResponseException as e:
        print(f"Node refused {e.response.service.get_name()}: "
              f"{e.response.code_name} (0x{e.response.code:02X})")
        sys.exit(1)
    except (TimeoutException, isotp.BlockingSendFailure) as e:
        print(f"Communication with the node failed: {e or type(e).__name__}")
        print("Is it powered and in the bootloader? Re-run with -v to see the UDS messages.")
        sys.exit(1)
    except (InvalidResponseException, UnexpectedResponseException) as e:
        print(f"Unexpected response from the node: {e}")
        sys.exit(1)
    except can.CanError as e:
        print(f"ERROR: CAN adapter: {e}")
        sys.exit(1)
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("Aborted")
        sys.exit(1)
    finally:
        bus.shutdown()


if __name__ == "__main__":
    main()
