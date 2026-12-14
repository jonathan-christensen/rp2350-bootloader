# Bootloader state chart

```mermaid
stateDiagram-v2
    direction TB

    [*] --> Listen : power-up / reset

    state "Listen window (500 ms, default session)" as Listen
    state "Check application" as Check
    state "Application running" as App

    Listen --> Check : 500 ms, no tester frame
    Listen --> Bootloader : TesterPresent on 0x7DF or any frame to own ID
    Check --> App : stored size + SHA-256 match flash, vector table sane
    Check --> Bootloader : no valid application
    App --> [*] : reset (canflash.py -r catches it in the listen window)

    state "Stay in bootloader (UDS server)" as Bootloader {
        state "Default session (01)" as Default
        state "Extended session (03)" as Extended
        state "Programming session (02), locked" as Locked
        state "Programming session (02), unlocked" as Unlocked

        [*] --> Default
        Default --> Extended : 10 03
        Extended --> Locked : 10 02
        Default --> Locked : 10 02 (allowed, not used by canflash.py)
        Locked --> Locked : 27 01 seed / 27 02 bad signature (1 s lockout)
        Locked --> Unlocked : 27 02 seed signed with the signing key
        Extended --> Default : 10 01 or S3 timeout (5.1 s)
        Locked --> Default : 10 01 or S3 timeout
        Unlocked --> Default : 10 01 or S3 timeout (re-locks, aborts download)

        state Unlocked {
            state "Idle" as Idle
            state "Erasing (answers 0x78 until done)" as Erasing
            state "Downloading firmware (decrypt, write flash)" as Downloading
            state "Noise test (hash only, no flash)" as Noise
            state "Integrity check" as Integrity

            [*] --> Idle
            Idle --> Erasing : 31 01 FF00 address, size
            Erasing --> Idle : erased + read-back OK
            Idle --> Downloading : 34 DFI 03, address in erased area
            Downloading --> Downloading : 36 TransferData blocks
            Downloading --> Idle : 37 TransferExit, challenge issued
            Idle --> Noise : 34 DFI 00, address 0
            Noise --> Noise : 36 TransferData blocks
            Noise --> Idle : 37 TransferExit
            Idle --> Integrity : 31 01 0202 SHA-256 + signature
            Integrity --> Idle : 00 signed + match, size + hash saved / 01 mismatch / 02 bad signature
            Idle --> Idle : 22 FD01 challenge, then 2E FD02 signing key / 2E FD03 node key (re-key)
        }
    }

    Bootloader --> [*] : 11 01 ECUReset (hard reset)
```

## Notes

- **Listen window:** the bootloader runs the UDS server from power-up. A tester frame during the first 500 ms keeps it in the bootloader; otherwise it validates and jumps to the application at `0x10020000` (vector table at `+0x3000`).
- **Default session:** TesterPresent, ReadDataByIdentifier (F197 name, F18C unique ID), ECUReset and session changes only.
- **Unlocked:** "unlocked" is a security state inside the programming session, not a session of its own. Any session change, S3 timeout or reset re-locks it.
- **Valid image:** only a passing integrity check (`31 01 0202`, status `00`: Ed25519 signature over this download's challenge and the SHA-256, and the SHA-256 matching flash) records the size and SHA-256. See [security.md](security.md). Every later boot re-hashes flash against them before jumping.
- **Other nodes:** during `canflash.py` they are in the extended session with normal messages off (`28 03 01` sent to `0x7DF`), and get `28 00 01` and `10 01` at the end.
