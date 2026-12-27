#include <Arduino.h>
#include <SPI.h>
#include <Wire.h>
#include <ACAN2515.h>
#include <stdint.h>
#include <pico/unique_id.h>
#include <pico/time.h>
#include <pico/sha256.h>
#include "constants.h"
#include "rp2350_bootloader.h"
#include "UDS/UDS.h"
#include "BootloaderSettings/BootloaderSettings.h"
#include "RequestDownload/RequestDownload.h"
#include "Application/Application.h"

static_assert(NODE_ID < UDS_MAX_DEVICES, "NODE_ID must be 0-15");
static_assert(sizeof(NODE_NAME) <= BootloaderSettings::NAME_LENGTH, "NODE_NAME must be at most 31 characters");
static_assert(CAN_BITRATE > 0 && CAN_BITRATE <= 1000000, "CAN_BITRATE must be at most 1000000");

BootloaderSettings bootloaderSettings;
ACAN2515 can(CAN_CS, SPI1, CAN_INT);
RequestDownload requestDownload(bootloaderSettings);

static bool programming = false;
static uint32_t lastLedTime = 0;

UDSErr_t uds_user_event(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    return requestDownload.handle(srv, ev, arg);
}

// Listens for recovery mode for BOOT_WINDOW_MS
static bool testerPresent() {
    const uint32_t start = millis();
    while (millis() - start < BOOT_WINDOW_MS) {
        uds_server_poll();

        CANMessage msg;
        if (!can.receive(msg)) {
            continue;
        }

        isotp_recv(msg);
        if (uds_is_tester_frame(msg)) {
            return true;
        }
    }
    return false;
}

void setup() {
    Serial.begin(9600);
    pinMode(LED_BUILTIN, OUTPUT);

    bootloaderSettings.begin(NODE_ID, NODE_NAME, CAN_BITRATE);

    SPI1.setSCK(CAN_SCK_PIN);
    SPI1.setTX(CAN_MOSI_PIN);
    SPI1.setRX(CAN_MISO_PIN);
    SPI1.begin();

    ACAN2515Settings canSettings(QUARTZ_FREQUENCY, bootloaderSettings.getBitrate());
    const uint16_t errorCode = can.begin(canSettings, [] { can.isr(); });
    if (errorCode != 0) {
        Serial.print("CAN init error 0x");
        Serial.println(errorCode, HEX);
    }

    bootloader_mode = true;
    uds_server_init(can, bootloaderSettings);

    bool watchdogReset = rp2040.getResetReason() == RP2040::WDT_RESET;

    if (bootloaderSettings.isRecovery()) {
        bootloaderSettings.setRecovery(false);
    } else if (!watchdogReset && !testerPresent()) {
        startApplication(bootloaderSettings, can);
    }
}

void loop() {
    CANMessage msg;
    while (can.receive(msg)) {
        isotp_recv(msg);
    }

    uds_server_poll();
    requestDownload.update();

    if (millis() - lastLedTime >= LED_PERIOD_MS) {
        lastLedTime = millis();
        digitalWrite(LED_BUILTIN, !digitalRead(LED_BUILTIN));
    }

    // ISO 14229-1: back in defaultSession, by request or timeout, restarts the application.
    if (uds_session_type() == UDS_LEV_DS_PRGS) {
        programming = true;
    } else if (programming && uds_session_type() == UDS_LEV_DS_DS) {
        programming = false;
        startApplication(bootloaderSettings, can);
    }
}
