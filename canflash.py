import argparse
import getpass
import hashlib
import hmac
import importlib.metadata
import subprocess
import sys
import os
import random
import struct
import time
import logging
import copy
import traceback
from dataclasses import dataclass

REQUIRED = [
    "python-can",
    "can-isotp",
    "udsoncan",
    "libusb-package",
    "pyusb",
    "gs-usb",
    "cryptography",
]

def is_installed(pkg):
    try:
        importlib.metadata.version(pkg)
        return True
    except importlib.metadata.PackageNotFoundError:
        return False

missing = [pkg for pkg in REQUIRED if not is_installed(pkg)]
if missing:
    print(f"Installing packages: {', '.join(missing)}")
    subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])

import can
import isotp
import libusb_package
import udsoncan
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from udsoncan import CommunicationType, DataFormatIdentifier, DataIdentifier, MemoryLocation
from udsoncan.client import Client
from udsoncan.connections import PythonIsoTpConnection
from udsoncan.exceptions import NegativeResponseException, TimeoutException
from udsoncan.services import (
    CommunicationControl as CC,
    DiagnosticSessionControl as DSC,
    ECUReset,
)

BITRATE = 1_000_000

BASE_ID = 0x2000
MAX_DEVICES = 16

FUNC_ID = 0x7DF

TESTER_PRESENT_REQUEST = b"\x02\x3E\x00"
TESTER_PRESENT_RESPONSE = b"\x02\x7E\x00"
DISCOVERY_WINDOW = 0.5

# -r: TesterPresent is repeated this often while waiting for a node to reset.
# A booting bootloader that sees it within its 500 ms window stays in the bootloader.
CATCH_PERIOD = 0.05

TESTER_PRESENT_KEEPALIVE = b"\x02\x3E\x80"
TESTER_PRESENT_PERIOD = 2.0

NORMAL_MSGS = CommunicationType(subnet=0, normal_msg=True)

# Application area: FLASH_BASE + BOOT_SIZE .. EEPROM_BASE (flash_layout.h).
APP_BASE = 0x10020000
APP_SIZE = 0x200000 - 0x20000 - 0x1000
SECTOR_SIZE = 4096
ADDR_FORMAT = 32
SIZE_FORMAT = 32
SECURITY_LEVEL = 0x01
ROUTINE_ERASE = 0xFF00
ROUTINE_CHECK = 0x0202
ROUTINE_OK = b"\x00"
ROUTINE_SHA256_MISMATCH = b"\x01"
ROUTINE_BAD_SIGNATURE = b"\x02"

CORRUPT_PROBABILITY = 0.1  # --corrupt: chance per TransferData block

# Public-key security, see src/Security/Security.h. Two key pairs:
#   signing key  Ed25519, private half here (-s), public half on the node.
#                Signs unlocks, images and re-keys.
#   node key     X25519, private half on the node, public half here (-e).
#                Images and new node keys are encrypted ("sealed") to it.
KEY_LEN = 32
SIGNATURE_LEN = 64
CHALLENGE_LEN = 16
IV_LEN = 16

# Every signed message starts with its label (LABEL_* in src/Security/Security.h).
LABEL_UNLOCK = b"rp2350-bootloader unlock"
LABEL_INTEGRITY = b"rp2350-bootloader integrity"
LABEL_REKEY_SIGNING = b"rp2350-bootloader rekey signing"
LABEL_REKEY_NODE = b"rp2350-bootloader rekey node"
LABEL_ENCRYPTION = b"rp2350-bootloader encryption"

ENCRYPTION_SEALED = 3  # dataFormatIdentifier 0x03, DATA_FORMAT_SEALED in src/Download.cpp

# Re-keying (src/UDS/UDS.cpp)
DID_CHALLENGE = 0xFD01    # read: challenge for one re-key write
DID_SIGNING_KEY = 0xFD02  # write: new public key | signature (current key) | signature (new key)
DID_NODE_KEY = 0xFD03     # write: sealed new private key | new public key | signature
SEALED_KEY_LEN = KEY_LEN + IV_LEN + KEY_LEN


@dataclass
class Keys:
    signing: Ed25519PrivateKey = None      # -s
    node: X25519PublicKey = None           # -e
    new_signing: Ed25519PrivateKey = None  # --rekey-signing
    new_node: X25519PrivateKey = None      # --rekey-node


class AsciiDid(udsoncan.DidCodec):
    def decode(self, payload):
        return payload.decode("ascii", errors="replace").rstrip("\x00 ")

    def __len__(self):
        raise udsoncan.DidCodec.ReadAllRemainingData


class BytesDid(udsoncan.DidCodec):
    """Raw bytes of a fixed length."""
    def __init__(self, length):
        self.length = length

    def encode(self, value):
        if len(value) != self.length:
            raise ValueError(f"expected {self.length} bytes, got {len(value)}")
        return bytes(value)

    def decode(self, payload):
        return bytes(payload)

    def __len__(self):
        return self.length


def seed_to_key(level, seed, params):
    """SecurityAccess key: Ed25519 signature over LABEL_UNLOCK | seed.
    params is the signing key. Must match the key check in src/UDS/UDS.cpp."""
    return params.sign(LABEL_UNLOCK + seed)


def _make_config():
    cfg = copy.deepcopy(udsoncan.configs.default_client_config)
    cfg.update(
        use_server_timing=True,
        standard_version=2013,
        p2_timeout=1,
        p2_star_timeout=5,
        security_algo=seed_to_key,
        data_identifiers={
            DataIdentifier.SystemNameOrEngineType: AsciiDid,
            DID_CHALLENGE: BytesDid(CHALLENGE_LEN),
            DID_SIGNING_KEY: BytesDid(KEY_LEN + 2 * SIGNATURE_LEN),
            DID_NODE_KEY: BytesDid(SEALED_KEY_LEN + KEY_LEN + SIGNATURE_LEN),
        },
    )
    return cfg

CLIENT_CONFIG = _make_config()

# Names from ISO 14229-1 (services) and ISO 15765-2 (ISO-TP frame types).
SERVICE_NAMES = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x22: "ReadDataByIdentifier",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x2E: "WriteDataByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x36: "TransferData",
    0x37: "RequestTransferExit",
    0x3E: "TesterPresent",
    0x7F: "NegativeResponse",
}


def frame_name(data):
    frame_type = data[0] >> 4 if data else None
    if frame_type == 2:
        return "ConsecutiveFrame"
    if frame_type == 3:
        return "FlowControl"
    if frame_type == 0 and len(data) > 1:
        sid = data[1]
    elif frame_type == 1 and len(data) > 2:
        sid = data[2]
    else:
        return ""
    if sid != 0x7F:
        sid &= ~0x40  # positive response = request SID + 0x40
    return SERVICE_NAMES.get(sid, f"Service 0x{sid:02X}")


class UdsPrinter(can.Listener):
    """Like can.Printer, with the UDS service name after each frame."""
    def __init__(self, out=None):
        self.out = out or sys.stdout

    def on_message_received(self, msg):
        print(f"{msg}    {frame_name(msg.data)}", file=self.out, flush=True)


# Assigned in main(); read-only everywhere else.
bus = None
notifier = None


def open_bus():
    dll_dir = os.path.dirname(libusb_package.get_library_path())
    os.environ["PATH"] = dll_dir + os.pathsep + os.environ["PATH"]

    try:
        return can.Bus(interface="gs_usb", channel=0, index=0, bitrate=BITRATE)
    except Exception as e:
        sys.exit(f"ERROR: could not open gs_usb adapter: {type(e).__name__}: {e}")


def open_firmware(path):
    try:
        with open(path, "rb") as fh:
            image = fh.read()
    except OSError as e:
        raise SystemExit(f"ERROR: cannot read {path}: {e.strerror}")
    if not image:
        raise SystemExit(f"ERROR: {path} is empty")
    return image


def raw_public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_private(key):
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def read_pem(path):
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as e:
        raise SystemExit(f"ERROR: cannot read {path}: {e.strerror}")


def load_private_key(path, key_type):
    """A private key (PEM) of key_type. Asks for the password if the file has one."""
    pem = read_pem(path)
    try:
        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except TypeError:  # password protected
            password = getpass.getpass(f"Password for {path}: ").encode()
            key = serialization.load_pem_private_key(pem, password=password)
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:
        raise SystemExit(f"ERROR: cannot load {path}: {e}")
    if not isinstance(key, key_type):
        kind = "Ed25519 (--gen-key)" if key_type is Ed25519PrivateKey else "X25519 (--gen-node-key)"
        raise SystemExit(f"ERROR: {path} is not an {kind} private key")
    return key


def load_signing_key(path):
    return load_private_key(path, Ed25519PrivateKey)


def load_node_key(path):
    return load_private_key(path, X25519PrivateKey)


def load_node_public_key(path):
    """The node key to encrypt to: an X25519 public key PEM, or the private key
    PEM (only its public half is used)."""
    pem = read_pem(path)
    if b"PRIVATE KEY" in pem:
        return load_node_key(path).public_key()
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as e:
        raise SystemExit(f"ERROR: cannot load {path}: {e}")
    if not isinstance(key, X25519PublicKey):
        raise SystemExit(f"ERROR: {path} is not an X25519 key (--gen-node-key)")
    return key


def gen_key(path, key_type):
    """Create a private key of key_type in path (an existing one is kept) and
    print the bootloader build flag for it."""
    if os.path.exists(path):
        key = load_private_key(path, key_type)
        print(f"{path} already exists, keeping it")
    else:
        key = key_type.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        with open(path, "xb") as fh:
            fh.write(pem)
        print(f"Created {path}. Keep it private.")
    print("Bootloader build flag (build_flags in platformio.ini):")
    if key_type is Ed25519PrivateKey:
        print(f'\t-D SIGNING_PUBLIC_KEY=\\"{raw_public(key).hex()}\\"')
    else:
        print(f'\t-D NODE_PRIVATE_KEY=\\"{raw_private(key).hex()}\\"')
        print("This is the node's private key: platformio.ini is then as secret as the key file.")


def request_id_from_response(response_id: int) -> int:
    return response_id ^ MAX_DEVICES


def response_id_from_request(request_id: int) -> int:
    return request_id ^ MAX_DEVICES


def build_client(node_id, functional=False):
    txid = FUNC_ID if functional else node_id
    rxid = response_id_from_request(node_id)

    mode = isotp.AddressingMode.Normal_29bits
    addr = isotp.Address(mode, txid=txid, rxid=rxid)
    stack = isotp.NotifierBasedCanStack(bus, notifier, address=addr)

    return Client(PythonIsoTpConnection(stack), config=CLIENT_CONFIG)


def discover(catch_reset=False):
    """Find nodes with a functional TesterPresent.

    catch_reset: keep sending it until a node answers (Ctrl+C to stop),
    so a node that is reset meanwhile stays in its bootloader.
    """
    reader = can.BufferedReader()
    notifier.add_listener(reader)

    # Create a list of the IDs in range
    resp_ids = set()
    for id in range(BASE_ID, BASE_ID + MAX_DEVICES):
        resp_ids.add(response_id_from_request(id))

    replies = []

    try:
        tester_present_msg = can.Message(arbitration_id=FUNC_ID, data=TESTER_PRESENT_REQUEST, is_extended_id=True)
        bus.send(tester_present_msg)
        if catch_reset:
            print("Reset the node(s) now (Ctrl+C to stop)")
            deadline = float("inf")
            next_send = time.monotonic() + CATCH_PERIOD
        else:
            deadline = time.monotonic() + DISCOVERY_WINDOW

        while (remaining := deadline - time.monotonic()) > 0:
            if catch_reset:
                if time.monotonic() >= next_send:
                    bus.send(tester_present_msg)
                    next_send += CATCH_PERIOD
                remaining = min(remaining, max(0.0, next_send - time.monotonic()))
            msg = reader.get_message(timeout=remaining)
            if msg is None:
                if catch_reset:
                    continue
                break

            resp_id = msg.arbitration_id

            # ID is in range
            id_match = resp_id in resp_ids
            if(not id_match):
                continue

            # Response matches
            response_match = msg.data[:3] == TESTER_PRESENT_RESPONSE
            if(not response_match):
                continue

            req_id = request_id_from_response(resp_id)
            if(req_id in replies):
                if catch_reset:
                    continue  # it answers every repeated request
                raise Exception("Duplicate node found")

            replies.append(req_id)
            if catch_reset and len(replies) == 1:
                # First node caught; give others reset at the same time a moment.
                deadline = min(deadline, time.monotonic() + DISCOVERY_WINDOW)
        if catch_reset:
            wait_until_quiet(reader, resp_ids)
    finally:
        notifier.remove_listener(reader)

    return sorted(replies)


def find_name_by_id(node_id):
    with build_client(node_id) as phys:
        try:
            return phys.read_data_by_identifier_first(DataIdentifier.SystemNameOrEngineType)
        except TimeoutException as e:
            raise RuntimeError(f"node {node_id:#06x}: no response") from e


def catch_node(node_id):
    """Send TesterPresent to node_id until it answers.

    A node that is reset meanwhile sees it during its boot window and stays
    in the bootloader. A node already in the bootloader answers at once.
    """
    reader = can.BufferedReader()
    notifier.add_listener(reader)
    resp_id = response_id_from_request(node_id)
    request = can.Message(arbitration_id=node_id, data=TESTER_PRESENT_REQUEST, is_extended_id=True)
    print(f"Waiting for node {node_id:#06x}: reset it now (Ctrl+C to stop)")
    try:
        while True:
            bus.send(request)
            deadline = time.monotonic() + CATCH_PERIOD
            while (remaining := deadline - time.monotonic()) > 0:
                msg = reader.get_message(timeout=remaining)
                if (msg is not None and msg.arbitration_id == resp_id
                        and msg.data[:3] == TESTER_PRESENT_RESPONSE):
                    wait_until_quiet(reader, {resp_id})
                    return
    finally:
        notifier.remove_listener(reader)


def wait_until_quiet(reader, resp_ids, quiet=0.2):
    """Swallow late answers to repeated TesterPresents.

    The node answers queued requests one by one, at least 50 ms apart. Those
    replies must not reach discovery (looks like a duplicate node) or the next
    UDS request (looks like the wrong response).
    """
    deadline = time.monotonic() + quiet
    while (remaining := deadline - time.monotonic()) > 0:
        msg = reader.get_message(timeout=remaining)
        if msg is not None and msg.arbitration_id in resp_ids:
            deadline = time.monotonic() + quiet


def discover_names(catch_reset=False):
    return {node_id: find_name_by_id(node_id) for node_id in discover(catch_reset)}


def pre_programming(node_id):
    with build_client(node_id, functional=True) as func:
        with func.suppress_positive_response:
            func.change_session(DSC.Session.extendedDiagnosticSession)
            func.communication_control(CC.ControlType.disableRxAndTx, NORMAL_MSGS)


def print_nodes(names):
    if not names:
        print("No devices found")
        return
    print(f"{'ID':<6}  Name")
    for req_id, name in names.items():
        print(f"{req_id:#06x}  {name}")


def unlock(client, signing_key):
    client.set_config("security_algo_params", signing_key)
    client.unlock_security_access(SECURITY_LEVEL)


def read_challenge(client):
    return client.read_data_by_identifier_first(DID_CHALLENGE)


def rekey_node(client, keys):
    """Replace the node key: the new private key goes sealed to the current
    node key, signed with the signing key. Must match rekey_node() in src/UDS/UDS.cpp."""
    challenge = read_challenge(client)
    sealed = seal(keys.node, raw_private(keys.new_node))
    new_public = raw_public(keys.new_node)
    signature = keys.signing.sign(LABEL_REKEY_NODE + challenge + sealed + new_public)
    client.write_data_by_identifier(DID_NODE_KEY, sealed + new_public + signature)
    keys.node = keys.new_node.public_key()
    print("Node key replaced: use the new key with -e from now on")


def rekey_signing(client, keys):
    """Replace the signing key: signed by the current key, and by the new one
    to prove it is usable. Must match rekey_signing() in src/UDS/UDS.cpp."""
    challenge = read_challenge(client)
    new_public = raw_public(keys.new_signing)
    message = LABEL_REKEY_SIGNING + challenge + new_public
    client.write_data_by_identifier(DID_SIGNING_KEY,
                                    new_public + keys.signing.sign(message) + keys.new_signing.sign(message))
    keys.signing = keys.new_signing
    print("Signing key replaced: use the new key with -s from now on")


def programming(node_id, image, keys, corrupt=False, corrupt_sha256=False, noise=None, stop_before_data=False,
                replay=False):
    with build_client(node_id) as client:
        client.change_session(DSC.Session.extendedDiagnosticSession)
        client.change_session(DSC.Session.programmingSession)
        unlock(client, keys.signing)
        print("SecurityAccess unlocked")
        if keys.new_node is not None:
            rekey_node(client, keys)
        if keys.new_signing is not None:
            rekey_signing(client, keys)
        if image is not None:
            return download(client, image, keys, corrupt, corrupt_sha256, stop_before_data, replay)
        if noise is not None:
            return noise_test(client, noise, corrupt, corrupt_sha256, stop_before_data)


def corrupt_block(data):
    """Test fault: the same block with one random byte changed."""
    data = bytearray(data)
    data[random.randrange(len(data))] ^= random.randint(1, 0xFF)
    return bytes(data)


def seal(node_public, plaintext):
    """Encrypt to the node key: ephemeral X25519 public key (32) | IV (16) |
    AES-256-CTR ciphertext. Must match Security::openSeal() in src/Security/Security.cpp."""
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = raw_public(ephemeral)
    shared = ephemeral.exchange(node_public)
    key = hmac.new(shared, LABEL_ENCRYPTION + ephemeral_public, hashlib.sha256).digest()
    iv = os.urandom(IV_LEN)
    # The whole IV counts up as one 128-bit big-endian number, as CTR<AES256> does on the node.
    encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return ephemeral_public + iv + encryptor.update(plaintext) + encryptor.finalize()


def sign_integrity(signing_key, challenge, digest):
    """Ed25519 signature for CheckProgrammingIntegrity. Must match signatureValid() in src/Download.cpp."""
    return signing_key.sign(LABEL_INTEGRITY + challenge + digest)


def check_status(status):
    if status == ROUTINE_SHA256_MISMATCH:
        raise RuntimeError("SHA-256 mismatch")
    if status == ROUTINE_BAD_SIGNATURE:
        raise RuntimeError("signature rejected: -s is not the node's signing key, "
                           "or the challenge was not this download's")
    if status != ROUTINE_OK:
        raise RuntimeError(f"integrity check failed, status {status.hex() or 'missing'}")


def download(client, image, keys, corrupt=False, corrupt_sha256=False, stop_before_data=False, replay=False):
    size = len(image)
    if size > APP_SIZE:
        raise RuntimeError(f"image is {size} bytes, the application area holds {APP_SIZE}")
    start = time.monotonic()

    # 1. RoutineControl EraseMemory: 0x44, address, size. The node answers
    #    ResponsePending (0x78) while it erases; udsoncan waits for the result.
    erase_size = -(-size // SECTOR_SIZE) * SECTOR_SIZE
    print(f"Erasing {erase_size} bytes at {APP_BASE:#010x}")
    client.start_routine(ROUTINE_ERASE, data=struct.pack(">BII", 0x44, APP_BASE, erase_size))
    erased = time.monotonic()

    # 2. RequestDownload, encrypted: dataFormatIdentifier 0x03 (sealed to the
    #    node key), memorySize = length of the sealed stream. The node says how
    #    long each TransferData may be.
    stream = seal(keys.node, image)
    location = MemoryLocation(APP_BASE, len(stream), address_format=ADDR_FORMAT, memorysize_format=SIZE_FORMAT)
    dfi = DataFormatIdentifier(compression=0, encryption=ENCRYPTION_SEALED)
    block = client.request_download(location, dfi=dfi).service_data.max_length - 2  # minus SID and counter
    if stop_before_data:
        print("Stopping before TransferData (--stop-before-data)")
        return None

    # --corrupt: each block has a CORRUPT_PROBABILITY chance of one bad byte, at least one block always.
    offsets = range(0, len(stream), block)
    bad_blocks = set()
    if corrupt:
        bad_blocks = {n for n in range(1, len(offsets) + 1) if random.random() < CORRUPT_PROBABILITY}
        bad_blocks = bad_blocks or {random.randint(1, len(offsets))}

    # 3. TransferData: counter starts at 1 and wraps 0xFF -> 0x00.
    for n, offset in enumerate(offsets, start=1):
        data = stream[offset:offset + block]
        if n in bad_blocks:
            data = corrupt_block(data)
        client.transfer_data(n & 0xFF, data)
        print(f"\rDownloading {min(offset + block, len(stream))}/{len(stream)} bytes", end="", flush=True)
    print()
    if bad_blocks:
        print(f"TEST: corrupted block(s) {', '.join(map(str, sorted(bad_blocks)))} of {len(offsets)}")

    # 4. RequestTransferExit: the node answers with a fresh challenge to sign.
    challenge = client.request_transfer_exit().service_data.parameter_records
    if len(challenge) != CHALLENGE_LEN:
        raise RuntimeError(f"expected a {CHALLENGE_LEN}-byte challenge from RequestTransferExit, "
                           f"got {len(challenge)} bytes (old bootloader?)")
    downloaded = time.monotonic()

    # 5. RoutineControl CheckProgrammingIntegrity: SHA-256 of the image and an
    #    Ed25519 signature over label | challenge | SHA-256. The node answers
    #    ResponsePending while it hashes and verifies.
    digest = hashlib.sha256(image).digest()
    if corrupt_sha256:
        digest = corrupt_block(digest)  # signed as is: the signature passes, the hash does not
        print("TEST: sending a wrong SHA-256")
    if replay:
        challenge = os.urandom(CHALLENGE_LEN)  # stands in for an earlier download's challenge
        print("TEST: signing a stale challenge, like replaying an earlier integrity check")
    signature = sign_integrity(keys.signing, challenge, digest)
    status = client.start_routine(ROUTINE_CHECK, data=digest + signature)
    check_status(status.service_data.routine_status_record)
    print("Image verified: signature and SHA-256 accepted")

    # 6. ECUReset hardReset
    client.ecu_reset(ECUReset.ResetType.hardReset)
    print("Node reset")

    return {"size": size, "erase": erased - start, "download": downloaded - erased,
            "total": time.monotonic() - start}


def noise_test(client, size, corrupt=False, corrupt_sha256=False, stop_before_data=False):
    """Transfer test: send random bytes the node only hashes (nothing is written to flash),
    then check the SHA-256 with CheckProgrammingIntegrity. Must match src/Download.cpp."""
    data = os.urandom(size)
    start = time.monotonic()

    # RequestDownload, plain: dataFormatIdentifier 0x00 at address 0 selects the test.
    location = MemoryLocation(0, size, address_format=ADDR_FORMAT, memorysize_format=SIZE_FORMAT)
    block = client.request_download(location, dfi=DataFormatIdentifier(0, 0)).service_data.max_length - 2
    if stop_before_data:
        print("Stopping before TransferData (--stop-before-data)")
        return None

    offsets = range(0, size, block)
    bad_blocks = set()
    if corrupt:
        bad_blocks = {n for n in range(1, len(offsets) + 1) if random.random() < CORRUPT_PROBABILITY}
        bad_blocks = bad_blocks or {random.randint(1, len(offsets))}

    for n, offset in enumerate(offsets, start=1):
        chunk = data[offset:offset + block]
        if n in bad_blocks:
            chunk = corrupt_block(chunk)
        client.transfer_data(n & 0xFF, chunk)
        print(f"\rSending noise {min(offset + block, size)}/{size} bytes", end="", flush=True)
    print()
    if bad_blocks:
        print(f"TEST: corrupted {len(bad_blocks)} of {len(offsets)} blocks")

    client.request_transfer_exit()
    downloaded = time.monotonic()

    digest = hashlib.sha256(data).digest()
    if corrupt_sha256:
        digest = corrupt_block(digest)
        print("TEST: sending a wrong SHA-256")
    status = client.start_routine(ROUTINE_CHECK, data=digest)  # test: no signature
    check_status(status.service_data.routine_status_record)
    print("SHA-256 matches")

    return {"size": size, "download": downloaded - start, "total": time.monotonic() - start}


def print_timing(t):
    print()
    if "erase" in t:
        print(f"Erase:    {t['erase']:.2f} s")
    print(f"Download: {t['download']:.2f} s ({t['size'] / 1024 / t['download']:.2f} KB/s)")
    print(f"Total:    {t['total']:.2f} s for {t['size']} bytes")


def post_programming(node_id):
    with build_client(node_id, functional=True) as func:
        with func.suppress_positive_response:
            func.communication_control(CC.ControlType.enableRxAndTx, NORMAL_MSGS)
            func.change_session(DSC.Session.defaultSession)


def run(node_id, image, keys, corrupt=False, corrupt_sha256=False, noise=None, stop_before_data=False,
        replay=False):
    tester_present_msg = can.Message(arbitration_id=FUNC_ID, data=TESTER_PRESENT_KEEPALIVE, is_extended_id=True)
    task = bus.send_periodic(tester_present_msg, TESTER_PRESENT_PERIOD)
    try:
        pre_programming(node_id)
        return programming(node_id, image, keys, corrupt, corrupt_sha256, noise, stop_before_data, replay)
    finally:
        task.stop()
        try:
            post_programming(node_id)  # other nodes talk again, all back to default session
        except Exception as e:
            print(f"WARNING: post-programming failed: {e}", file=sys.stderr)


def main():
    global bus, notifier

    parser = argparse.ArgumentParser()
    parser.add_argument("-v", action="store_true", help="Verbose")
    parser.add_argument("-r", action="store_true",
                        help="Bootloader mode: keep sending TesterPresent until the node answers; reset it "
                             "meanwhile and it stays in the bootloader. Without -f, stop there")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-l", action="store_true", help="List nodes")
    group.add_argument("-i", metavar="ID", type=lambda x: int(x, 0), help="Node ID, e.g. 0x2000")
    group.add_argument("-n", metavar="NAME", help="Node name, e.g. NODE_0")
    group.add_argument("--gen-key", metavar="FILE",
                       help="Create an Ed25519 signing key in FILE (an existing one is kept) and print the "
                            "SIGNING_PUBLIC_KEY build flag for platformio.ini")
    group.add_argument("--gen-node-key", metavar="FILE",
                       help="Create an X25519 node key in FILE (an existing one is kept) and print the "
                            "NODE_PRIVATE_KEY build flag for platformio.ini")
    parser.add_argument("-f", metavar="FILENAME", help="RP2350 firmware image (.bin)")
    parser.add_argument("-s", metavar="KEYFILE",
                        help="Signing key (Ed25519 private key PEM): unlocks the node and signs images and re-keys")
    parser.add_argument("-e", metavar="KEYFILE",
                        help="Node key to encrypt to (X25519 PEM, private or public); needed with -f and "
                             "--rekey-node")
    parser.add_argument("--rekey-signing", metavar="NEWKEYFILE",
                        help="Replace the node's signing key with NEWKEYFILE's (Ed25519 private key PEM); "
                             "use -s NEWKEYFILE from then on")
    parser.add_argument("--rekey-node", metavar="NEWKEYFILE",
                        help="Replace the node key with NEWKEYFILE (X25519 private key PEM), sent encrypted to "
                             "the current one (-e); use -e NEWKEYFILE from then on")
    parser.add_argument("--corrupt", "-corrupt", action="store_true",
                        help="Test: randomly change a byte in some TransferData blocks (at least one)")
    parser.add_argument("--corrupt-sha256", "-corrupt-sha256", action="store_true",
                        help="Test: send a wrong SHA-256 to the integrity check")
    parser.add_argument("--replay", "-replay", action="store_true",
                        help="Test: sign a challenge other than the node's, as a replayed integrity check "
                             "would; the node must reject it")
    parser.add_argument("--noise", "-noise", metavar="SIZE", nargs="?", const=512 * 1024, type=lambda x: int(x, 0),
                        help="Test: send SIZE random bytes (default 512 KiB) and check the SHA-256; "
                             "nothing is written to flash")
    parser.add_argument("--stop-before-data", "-stop-before-data", action="store_true",
                        help="Test: run everything up to and including RequestDownload, then stop before the "
                             "first TransferData (with -f the application area is already erased)")
    args = parser.parse_args()

    if args.gen_key is not None:
        gen_key(args.gen_key, Ed25519PrivateKey)
        return 0
    if args.gen_node_key is not None:
        gen_key(args.gen_node_key, X25519PrivateKey)
        return 0

    # --stop-before-data: only the frames (with -v) and errors. Status lines go nowhere.
    frames_out = sys.stdout
    if args.stop_before_data:
        sys.stdout = open(os.devnull, "w")
        logging.disable(logging.CRITICAL)  # udsoncan's own exception log

    programming_requested = args.i is not None or args.n is not None
    rekey = args.rekey_signing is not None or args.rekey_node is not None
    bootloader_only = args.r and args.f is None and not rekey and args.noise is None
    if args.f is not None and args.noise is not None:
        parser.error("use -f or --noise, not both")
    if args.noise is not None and args.noise <= 0:
        parser.error("--noise SIZE must be positive")
    if programming_requested and args.f is None and not rekey and args.noise is None and not args.r:
        parser.error("missing -f")
    if programming_requested and args.s is None and not bootloader_only:
        parser.error("missing -s (signing key)")
    if (args.f is not None or args.rekey_node is not None) and args.e is None:
        parser.error("missing -e (node key)")
    if args.replay and args.f is None:
        parser.error("--replay needs -f")
    if rekey and not programming_requested:
        parser.error("--rekey-signing / --rekey-node need -i or -n")
    if args.noise is not None and not programming_requested:
        parser.error("--noise needs -i or -n")
    if args.stop_before_data and args.f is None and args.noise is None:
        parser.error("--stop-before-data needs -f or --noise")

    image = open_firmware(args.f) if args.f is not None else None
    keys = Keys()
    if programming_requested and not bootloader_only:
        keys.signing = load_signing_key(args.s)
        keys.node = load_node_public_key(args.e) if args.e is not None else None
        keys.new_signing = load_signing_key(args.rekey_signing) if args.rekey_signing is not None else None
        keys.new_node = load_node_key(args.rekey_node) if args.rekey_node is not None else None

    try:
        bus = open_bus()
        notifier = can.Notifier(bus, [UdsPrinter(frames_out)] if args.v else [])

        if args.r and args.i is not None:
            catch_node(args.i)
            names = {args.i: find_name_by_id(args.i)}  # known present: no discovery needed
        else:
            names = discover_names(catch_reset=args.r)

        if args.l:
            print_nodes(names)
            return 0

        if args.i is not None:
            if args.i not in names:
                raise RuntimeError(f"node {args.i:#06x} did not respond to discovery")
            node_id = args.i
            node_name = names[args.i]
        else:
            ids = [node_id for node_id, name in names.items() if name == args.n]
            if not ids:
                found = ", ".join(map(str, names.values())) or "none"
                raise RuntimeError(f"no node named {args.n!r} (found: {found})")
            if len(ids) > 1:
                raise RuntimeError(f"name {args.n!r} matches several nodes: "
                                   + ", ".join(f"{i:#06x}" for i in ids))
            node_id = ids[0]
            node_name = args.n

        if bootloader_only:
            print(f"Node {node_id:#06x} ({node_name}) is in bootloader mode")
            return 0

        print(f"Programming node {node_id:#06x} ({node_name})")
        timing = run(node_id, image, keys, args.corrupt, args.corrupt_sha256, args.noise, args.stop_before_data,
                     args.replay)
        if timing is not None:
            notifier.stop()  # no more frame printing: the timing is the very last output
            notifier = None
            print_timing(timing)
        return 0
    except KeyboardInterrupt:
        print("Stopped", file=sys.stderr)
    except NegativeResponseException as e:
        print(f"ERROR: negative response: {e}", file=sys.stderr)
    except TimeoutException as e:
        print(f"ERROR: timeout: {e}", file=sys.stderr)
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        if args.v:
            traceback.print_exc()
    finally:
        if notifier is not None:
            notifier.stop()
        if bus is not None:
            bus.shutdown()
    return 1


if __name__ == "__main__":
    sys.exit(main())
