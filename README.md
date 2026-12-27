# RP2350 CAN bootloader
<img width="2560" height="600" alt="bootloader-banner" src="https://github.com/user-attachments/assets/34cae4a3-28a9-4144-85f9-ab80b82cbedd" />

CAN bootloader using UDS (ISO 14229-1) on ISO-TP for the Colorado State FSAE RP2350 module.

| Repository | Contents |
|---|---|
| `rp2350-bootloader` | Bootloader |
| `rp2350-application` | Example application |
| `rp2350-bootloader-common` | Library for the bootloader and applications: UDS server, settings, linker script, `canflash.py` |

## 1. PlatformIO setup

1. Install [Git](https://git-scm.com/downloads). PlatformIO uses it to download the RP2350 platform and the common library.
2. On Windows, allow long paths (see below).
3. Install [VS Code](https://code.visualstudio.com) and its **PlatformIO IDE** extension, then restart VS Code.

### Windows long paths

Without this, the first build can fail with `Filename too long`. Run this once in PowerShell as administrator, then restart the PC:

```powershell
git config --system core.longpaths true
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -Value 1 -Type DWord
```

### Windows PATH

If PowerShell does not find `pio`, add PlatformIO to your `PATH`. Run this once, then restart VS Code or your terminal:

```powershell
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$env:USERPROFILE\.platformio\penv\Scripts", "User")
```

## 2. bootloader setup

Clone the `rp2350-bootloader` repository and open its folder in VS Code.

Set the node's values at the top of `src/constants.h`:

```cpp
const uint32_t NODE_ID = 0;           // 0-15 and unique on the bus
const char NODE_NAME[] = "NODE_0";    // up to 31 characters and unique on the bus
const uint32_t CAN_BITRATE = 1000000; // bit/s
```

Update the common library. Skip this the first time, because the first build downloads the newest version:

```
pio pkg update -l rp2350-bootloader-common
```

Then flash the bootloader over USB:

```
pio run -t upload
```

The bootloader stores these values in EEPROM. To change them, edit `src/constants.h` and flash the bootloader again. The installed application is kept.

### canflash.py

`canflash.py` is in `rp2350-bootloader-common`. It needs a gs_usb (candleLight) CAN adapter. Required Python packages are installed on the first run.

| Command | What it does |
|---|---|
| `python canflash.py -l` | Lists all nodes |
| `python canflash.py -n NODE_0 -f firmware.bin` | Installs an application, node chosen by name |
| `python canflash.py -i 0x4000 -f firmware.bin` | Installs an application, node chosen by ID |
| `python canflash.py -r` | Puts all nodes into recovery mode |
| `python canflash.py -r ID=0x4001` | Puts one node into recovery mode by ID |
| `python canflash.py -r NAME="NODE_1"` | Puts one node into recovery mode by name |
| `python canflash.py -r ID=0x4001 NAME="NODE_2"` | Puts several nodes into recovery mode |
| `python canflash.py -m` | Shows the `CAN.print()` text of all nodes until Ctrl+C |

| Option | Meaning |
|---|---|
| `-b BITRATE` | CAN bitrate in bit/s, default 1000000. Must match `CAN_BITRATE` in the bootloader |
| `-v` | Prints all CAN messages |

IDs are read literally: `0x4001` is hexadecimal, `16385` is decimal and `0b100000000000001` is binary.

## Bootloader structure

### Flash

| Address | Size | Contents |
|---|---|---|
| `0x10000000` | 128 KB | Bootloader |
| `0x10020000` | 1916 KB | Application |
| `0x101FF000` | 4 KB | EEPROM, the first 256 bytes are the bootloader settings |

### CAN IDs

All messages use 29-bit IDs.

| ID | Direction |
|---|---|
| `0x4000 + ID` | Tester to node |
| `0x4010 + ID` | Node to tester |
| `0x4020 + ID` | `CAN.print()` text from the node |
| `0x7DF` | Tester to all nodes |

## 3. Application integration

`rp2350-application` is a complete example.

### platformio.ini

The ID, name, and CAN bitrate come from the bootloader and they can be changed in section 2. bootloader setup.

```ini
[env:rp2350]
platform = https://github.com/maxgerhardt/platform-raspberrypi.git
board = generic_rp2350
framework = arduino
board_build.core = earlephilhower

; 2 MB flash: 128 KB bootloader, application, 4 KB EEPROM
custom_flash_size = 2097152
board_upload.maximum_size = 1961984

board_build.ldscript = ${platformio.libdeps_dir}/${this.__env__}/rp2350-bootloader-common/ld/linker_script.ld
board_build.picotool_uf2_extra_flags = --family rp2350-arm-s --abs-block
build_flags =
    -Wl,--defsym=APPLICATION=1

lib_deps =
    https://github.com/jonathan-christensen/rp2350-bootloader-common.git

; Use the same name as in the bootloader
custom_name = "NODE_0"
upload_protocol = custom
upload_command =
    python ${platformio.libdeps_dir}/${this.__env__}/rp2350-bootloader-common/canflash.py -f .pio/build/rp2350/firmware.bin -n ${this.custom_name}

; Show CAN.print() text: pio run -t console
extra_scripts = post:${platformio.libdeps_dir}/${this.__env__}/rp2350-bootloader-common/console.py
custom_console_command =
    python ${platformio.libdeps_dir}/${this.__env__}/rp2350-bootloader-common/canflash.py -m
```

```cpp
#include <Arduino.h>
#include <rp2350_bootloader.h>

ACAN2515 can(CAN_CS, SPI1, CAN_INT);
BootloaderSettings bootloaderSettings;

void setup() {
    Serial.begin();

    // Reboots to the bootloader on a fault or init error
    watchdog_enable(5000, true);

    while (!bootloaderSettings.begin()) {
        Serial.println("No bootloader settings");
        delay(500);
    }

    SPI1.setSCK(CAN_SCK_PIN);
    SPI1.setTX(CAN_MOSI_PIN);
    SPI1.setRX(CAN_MISO_PIN);
    SPI1.begin();

    ACAN2515Settings canSettings(QUARTZ_FREQUENCY, bootloaderSettings.getBitrate());
    const uint16_t errorCode = can.begin(canSettings, [] { can.isr(); });
    while (errorCode != 0) {
        Serial.printf("CAN init error 0x%X\n", errorCode);
        delay(500);
    }

    uds_server_init(can, bootloaderSettings);
}

uint32_t lastPrintTime = 0;

void loop() {
    CANMessage msg;
    while (can.receive(msg)) {
        isotp_recv(msg);

        // Handle non-bootloader CAN frames here
    }
    uds_server_poll();

    if (millis() - lastPrintTime >= 1000) {
        lastPrintTime = millis();
        CAN.println("Application");
    }

    watchdog_update();
}
```

### 4. Install

Update the common library. Skip this the first time, because the first build downloads the newest version:

```
pio pkg update -l rp2350-bootloader-common
```

Then install the application over CAN:

```
pio run -t upload
```

This builds the application and installs it with `canflash.py`. Change `custom_name` in `platformio.ini` to choose another node.

### 5. Print over CAN

`CAN.print()`, `CAN.println()` and `CAN.printf()` work like `Serial`, but send the text over CAN. Use them after `uds_server_init()`:

```cpp
CAN.println("Hello");
```

Use `Serial` only for init errors, because CAN does not work yet at that point.

Show the text on the PC, and stop with Ctrl+C:

```
pio run -t console
```

Only one program can use the CAN adapter at a time. Close the console before you upload from another window.

### 6. Update the common library

PlatformIO downloads the common library once and it can get out of date. Update it with:

```
pio pkg update -l rp2350-bootloader-common
```
