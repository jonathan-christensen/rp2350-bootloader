#include "Application.h"
#include <rp2350_bootloader.h>

static bool applicationValid(BootloaderSettings &settings) {
    const uint32_t size = settings.getApplicationSize();
    if (!settings.applicationMatches()) {
        return false;
    }

    // Sanity check the vector table: stack pointer in SRAM, reset handler in the image.
    const uint32_t *vt = (const uint32_t *)(APPLICATION_BASE + APP_VECTOR_OFFSET);
    const uint32_t sp = vt[0], pc = vt[1] & ~1u;
    return sp > 0x20000000 && sp <= 0x20082000 && pc >= APPLICATION_BASE && pc < APPLICATION_BASE + size;
}

void startApplication(BootloaderSettings &settings, ACAN2515 &can) {
    if (!applicationValid(settings)) {
        Serial.println("No valid application, staying in bootloader");
        return;
    }

    Serial.println("Starting application");
    Serial.flush();
    can.end();
    SPI1.end();

    jumpTo(APPLICATION_BASE + APP_VECTOR_OFFSET);
}
