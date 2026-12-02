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
    missing = [pip for mod, pip in REQUIRED.items() if importlib.util.find_spec(mod) is None]
    
    if missing:
        print(f"Installing packages: {', '.join(missing)}")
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

import can, isotp, udsoncan.configs
from udsoncan.client import Client
from udsoncan.connections import PythonIsoTpConnection
from udsoncan import services

import can
import isotp
import udsoncan
from udsoncan.client import Client
from udsoncan.connections import PythonIsoTpConnection
from udsoncan.services import DiagnosticSessionControl
from udsoncan.exceptions import NegativeResponseException, TimeoutException

KB = 1024
BITRATE = 1000000
MAX_FIRMWARE_SIZE = 448 * KB

ID_RANGE = [0x00, 0x40]

def open_bus(bitrate):
    dll_dir = os.path.dirname(libusb_package.get_library_path())
    os.environ["PATH"] = dll_dir + os.pathsep + os.environ["PATH"]

    try:
        return can.Bus(interface="gs_usb", channel=0, index=0, bitrate=bitrate)

    except can.exceptions.CanInterfaceNotImplementedError as e:
        print(f"ERROR: CAN interface 'gs_usb' is not supported or not available: {e}")

    except can.exceptions.CanInitializationError as e:
        print(f"ERROR: Failed to initialize CAN interface: {e}")

    except OSError as e:
        print(f"ERROR: Operating system error while accessing CAN adapter: {e}")

    except Exception as e:
        print(f"ERROR: Unexpected failure while initializing CAN bus: {type(e).__name__}: {e}")

    sys.exit(1)

bus = open_bus(BITRATE)

class AsciiCodec(udsoncan.DidCodec):
    def __init__(self, n): self.n = n
    def decode(self, payload): return payload.decode("ascii").rstrip(" \x00")
    def encode(self, val): return val.ljust(self.n).encode("ascii")
    def __len__(self): return self.n

def main():
    try:
        addr = isotp.Address(isotp.AddressingMode.Normal_11bits, txid=0x7E0, rxid=0x7E8)
        params = {
            "tx_padding": 0x00,
            "tx_data_min_length": 8,
            "stmin": 0,
            "blocksize": 0,
        }
        stack = isotp.CanStack(bus, address=addr, params=params)  # params must be passed in
        conn = PythonIsoTpConnection(stack)

        cfg = dict(udsoncan.configs.default_client_config)
        cfg["request_timeout"] = 2
        cfg["data_identifiers"] = {0xF18C: AsciiCodec(16)}

        with Client(conn, config=cfg) as client:
            # Some ECUs only answer 0xF18C in the extended session; the default session usually works
            try:
                client.change_session(DiagnosticSessionControl.Session.extendedDiagnosticSession)
            except NegativeResponseException as e:
                print(f"Extended session refused ({e.response.code_name}); trying the default session")

            try:
                resp = client.read_data_by_identifier(0xF18C)
                print("ECU serial number:", resp.service_data.values[0xF18C])
            except NegativeResponseException as e:
                print(f"ECU rejected the request: {e.response.code_name}")
            except TimeoutException:
                print("No response. Check the IDs (0x7E0/0x7E8), bitrate and termination.")
    finally:
        bus.shutdown()

if __name__ == "__main__":
    main()

main()
