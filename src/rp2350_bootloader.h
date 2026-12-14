#pragma once
#include <Arduino.h>
#include <ACAN2515.h>
#include <string>
#include "constants.h"
#include "flash_layout.h"
#include "BootloaderSettings/BootloaderSettings.h"
#include "UDS/UDS.h"

static inline CANMessage getAnnounceMsg(std::string name) {
    CANMessage msg;
    return msg;
}
