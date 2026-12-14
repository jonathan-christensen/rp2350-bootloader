# Security: public keys only

Scope: the CAN bus. Someone on the bus can read every frame and send their
own. They must not be able to read firmware, unlock a node, get firmware
accepted, change keys, or replay anything they recorded. Reading a board's
flash with the board in hand is out of scope.

There is no shared secret. Two key pairs:

| Key | Type | Tester has | Node has | Used for |
|---|---|---|---|---|
| Signing key | Ed25519 | private half (`signing_key.pem`, `-s`) | public half | unlocking, accepting images, re-keying |
| Node key | X25519 | public half (`node_key.pem`, `-e`) | private half | encrypting images and new node keys to the node |

Both node-side halves live in the node's settings flash. A blank board starts
with `SIGNING_PUBLIC_KEY` and `NODE_PRIVATE_KEY` from platformio.ini; after
that, re-keying over CAN replaces them. No private key goes on the bus in the
clear.

Every signed message starts with a label (`LABEL_*` in
`src/Security/Security.h`), so a signature made for one purpose is useless for
another. Every signature covers a random value the node just made up, so none
can be replayed.

## SecurityAccess (0x27)

```mermaid
sequenceDiagram
    autonumber
    participant T as Tester (canflash.py)
    participant N as Node (bootloader)

    T->>N: 10 02 programming session
    N-->>T: 50 02 (P2 = 1000 ms)

    T->>N: 27 01 request seed
    Note over N: seed = 16 random bytes (TRNG), single use
    N-->>T: 67 01 + seed (16)

    Note over T: key = Ed25519(signing private key,<br/>"rp2350-bootloader unlock" | seed)
    T->>N: 27 02 + signature (64)

    Note over N: seed marked used<br/>verify with the signing public key

    alt signature good
        N-->>T: 67 02 unlocked
        Note over N: unlocked until session change,<br/>S3 timeout (5.1 s) or reset
    else bad signature
        N-->>T: 7F 27 35 InvalidKey
        Note over N: 1 s lockout, next try needs a new seed
    end
```

The node checks the signature before it answers and can't send 0x78 meanwhile
(iso14229 would count it as a wrong key), so P2 is 1000 ms.

## Firmware download

```mermaid
sequenceDiagram
    autonumber
    participant T as Tester (canflash.py)
    participant N as Node (bootloader)

    Note over T,N: programming session, unlocked
    T->>N: 31 01 FF00 erase application area
    N-->>T: 7F 31 78 ... 71 01 FF00

    Note over T: seal the image to the node key (below)
    T->>N: 34 03 (sealed), address, 48 + image size
    N-->>T: 74 ... max block length
    loop TransferData
        T->>N: 36 nn, ephemeral key (32) | IV (16) | ciphertext
        Note over N: open the seal with the node private key,<br/>decrypt, write to flash
    end

    T->>N: 37 RequestTransferExit
    Note over N: challenge = 16 random bytes,<br/>good for one integrity check
    N-->>T: 77 + challenge

    Note over T: digest = SHA-256(image)<br/>signature = Ed25519(signing private key,<br/>"rp2350-bootloader integrity" | challenge | digest)
    T->>N: 31 01 0202 + digest (32) + signature (64)
    N-->>T: 7F 31 78 (pending)
    Note over N: challenge marked used<br/>verify signature, SHA-256 of flash = digest?

    alt both good
        N-->>T: 71 01 0202 00
        Note over N: size + SHA-256 saved, image valid, boots
    else SHA-256 differs
        N-->>T: 71 01 0202 01
    else bad signature
        N-->>T: 71 01 0202 02
    end
```

Another integrity check without a new download gets `7F 31 24`
RequestSequenceError. An erase, a new RequestDownload or an S3 timeout also
drops the challenge.

### Sealing (encrypting to the node key)

```mermaid
flowchart LR
    E["ephemeral X25519 key pair<br/>(new for every seal)"] --> DH["X25519"]
    NP["node public key"] --> DH
    DH --> H["HMAC-SHA256(shared,<br/>'rp2350-bootloader encryption' | ephemeral public)"]
    H --> K["AES-256 key"]
    K --> C["AES-256-CTR<br/>(random 16-byte IV)"]
    P["plaintext"] --> C
    C --> OUT["ephemeral public (32) | IV (16) | ciphertext"]
```

Only the node private key can redo the X25519 step, so only the node can read
the image. Anyone can seal to a public key, so sealing proves nothing about
the sender: the signed integrity check does that.

## Re-keying

Both keys can be replaced over CAN, in the programming session, once
unlocked. Each write needs a challenge read just before it (`22 FD01`, 16
bytes), which that write uses up, pass or fail. A refused write changes
nothing and answers `7F 2E 33` SecurityAccessDenied.

### Node key: `2E FD03`

```
sealed new private key (80) | new public key (32) | signature (64)
```

- The new private key is sealed to the **current** node key, the key being
  replaced. Only the node can read it.
- The signing key signs `"rp2350-bootloader rekey node" | challenge | sealed
  key | new public key`, so only the signing key holder can change it.
- The node decrypts the new key and checks it gives the signed public key. A
  key sealed to the wrong node key decrypts to garbage and is refused instead
  of being stored.

### Signing key: `2E FD02`

```
new public key (32) | signature by the current key (64) | signature by the new key (64)
```

Both sign `"rp2350-bootloader rekey signing" | challenge | new public key`.
A public key needs no hiding, so the key being replaced protects the new one
by signing it rather than encrypting it. The second signature proves
the new private key exists and works, so a typo can't lock the node out.

### Doing it

```powershell
python canflash.py --gen-node-key node_key_2.pem
```

```powershell
python canflash.py -i 0x2000 -s signing_key.pem -e node_key.pem --rekey-node node_key_2.pem
```

```powershell
python canflash.py --gen-key signing_key_2.pem
```

```powershell
python canflash.py -i 0x2000 -s signing_key.pem --rekey-signing signing_key_2.pem
```

From then on, use `-e node_key_2.pem` and `-s signing_key_2.pem` with that
node. Both re-keys can be in one run (node key first, then signing key), also
together with `-f`, which then uses the new keys. Keep the new key files: a
node's keys can't be read back, and without the signing key the only way back
is flashing the bootloader over USB with blank settings.

## What it stops on the bus

| Attack | Stopped by |
|---|---|
| Reading firmware from recorded frames | sealed to the node key; nothing on the bus opens it |
| Unlocking | needs a signature over a fresh seed |
| Replaying a recorded unlock | the seed is new every time |
| Changing frames of a download | the signed SHA-256 no longer matches (status `01`) |
| Sending an image of your own | no signing key, no valid signature (status `02`) |
| Replaying a recorded download or integrity check | its signature covers an old challenge (status `02`) |
| Replacing keys, or replaying a recorded re-key | needs a signature over a fresh challenge |
| Learning a new node key from a re-key | it is sealed to the old node key |

Not stopped: CAN frames carry no sender. While a tester is unlocked, someone
else on the bus can send requests too. That can't produce a signature, so it
can't get firmware accepted or change keys, but it can erase the application
or abort a download (the node then stays in the bootloader).
