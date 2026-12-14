#include <Arduino.h>
#include <SPI.h>
#include <Wire.h>
#include <ACAN2515.h>
#include <stdint.h>
#include <pico/unique_id.h>
#include <pico/time.h>
#include <pico/sha256.h>
#include "rp2350_bootloader.h"
#include "UDS/UDS.h"
#include "BootloaderSettings/BootloaderSettings.h"
#include "Flash/Flash.h"

static_assert(ID >= BASE_ID && ID < BASE_ID + MAX_DEVICES, "ID in platformio.ini must be 0x2000-0x200F");
static_assert(sizeof(NAME) - 1 <= BootloaderSettings::NAME_LENGTH, "NAME in platformio.ini must be at most 16 characters");

BootloaderSettings bootloaderSettings(ID, NAME);
ACAN2515 can(CAN_CS, SPI1, CAN_INT);
Flash flash;

// After boot the bootloader listens this long. If a tester shows up (canflash.py -r)
// it stays; otherwise it starts the application, if there is a valid one.
static constexpr uint32_t BOOT_WINDOW_MS = 500;

static uint32_t windowStart = 0;
static bool stayInBootloader = false;

// A tester is here: TesterPresent sent to everyone, or anything sent to this node.
static bool isTesterFrame(const CANMessage &m) {
    if (m.id == bootloaderSettings.getId()) {
        return true;
    }
    return m.id == FUNC_ID && m.len >= 2 && (m.data[0] >> 4) == 0 && m.data[1] == 0x3E;
}

// The SSD1306 keeps its picture through an MCU reset (no reset pin is wired),
// so clear its memory and switch the panel off. The application's
// display.begin() switches it on again. Does nothing if no display answers.
static void resetDisplay() {
    Wire.setSDA(OLED_SDA_PIN);
    Wire.setSCL(OLED_SCL_PIN);
    Wire.setClock(400000);
    Wire.begin();

    auto command = [](std::initializer_list<uint8_t> bytes) {
        Wire.beginTransmission(OLED_ADDR);
        Wire.write(0x00);                       // control byte: commands follow
        for (uint8_t b : bytes) {
            Wire.write(b);
        }
        return Wire.endTransmission() == 0;
    };

    // Horizontal addressing over the whole 128x64 screen, then write zeros.
    if (!command({0x20, 0x00, 0x21, 0, 127, 0x22, 0, 7})) {
        Wire.end();
        return;                                 // no display
    }
    for (int i = 0; i < 128 * 64 / 8; i += 16) {
        Wire.beginTransmission(OLED_ADDR);
        Wire.write(0x40);                       // control byte: display data follows
        for (int j = 0; j < 16; j++) {
            Wire.write(0x00);
        }
        Wire.endTransmission();
    }
    command({0xAE});                            // display off
    Wire.end();
}

static bool applicationValid() {
    const uint32_t size = bootloaderSettings.getApplicationSize();
    const BootloaderSettings::SHA256 sha = bootloaderSettings.getApplicationSHA256();
    if (size == 0 || !Flash::sha256Matches(APP_BASE, size, sha.data())) {
        return false;
    }

    // Sanity check the vector table: stack pointer in SRAM, reset handler in the image.
    const uint32_t *vt = (const uint32_t *)(APP_BASE + APP_VECTOR_OFFSET);
    const uint32_t sp = vt[0], pc = vt[1] & ~1u;
    return sp > 0x20000000 && sp <= 0x20082000 && pc >= APP_BASE && pc < APP_BASE + size;
}

static void startApplication() {
    if (!applicationValid()) {
        Serial.println("No valid application, staying in bootloader");
        stayInBootloader = true;
        return;
    }
    Serial.println("Starting application");
    Serial.flush();
    can.end();
    SPI1.end();
    jumpTo(APP_BASE + APP_VECTOR_OFFSET);
}

void setup() {
    Serial.begin(9600);

    resetDisplay();

    bootloaderSettings.begin();

    SPI1.setSCK(CAN_SCK_PIN);
    SPI1.setTX(CAN_MOSI_PIN);
    SPI1.setRX(CAN_MISO_PIN);
    SPI1.begin();

    ACAN2515Settings canSettings(QUARTZ_FREQUENCY, CAN_BITRATE);
    const uint16_t errorCode = can.begin(canSettings, [] { can.isr(); });
    if (errorCode != 0) {
        Serial.print("CAN init error 0x");
        Serial.println(errorCode, HEX);
    }

    uds_server_init(can, bootloaderSettings);
    windowStart = millis();
}

void loop() {
    CANMessage msg;
    while(can.receive(msg)) {
        if (!stayInBootloader && isTesterFrame(msg)) {
            stayInBootloader = true;
            Serial.println("Tester present, staying in bootloader");
        }
        isotp_recv(&tp, msg);
    }

    UDSServerPoll(&srv);

    if (!stayInBootloader && millis() - windowStart >= BOOT_WINDOW_MS) {
        startApplication();
    }
}
