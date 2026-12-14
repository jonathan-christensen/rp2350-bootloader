#pragma once
#include <Arduino.h>
#include <hardware/flash.h>
#include "../rp2350_bootloader.h"

// Erases and programs the application area (APP_BASE .. APP_BASE + APP_SIZE).
//
// A download must land inside a range erased earlier in the same session.
// Data is collected in RAM and programmed one CHUNK_SIZE block at a time.
class Flash {
public:
    static constexpr uint32_t CHUNK_SIZE = 16 * KB;  // programmed in one go
    static constexpr uint32_t ERASE_STEP = 64 * KB;  // erased per eraseStep() call

    static_assert(CHUNK_SIZE % FLASH_PAGE_SIZE == 0, "CHUNK_SIZE must be a multiple of the flash page size");
    static_assert(APP_BASE % ERASE_STEP == 0, "APP_BASE must be 64 KB aligned");

    // Erase: addr sector aligned, size rounded up to whole sectors.
    bool beginErase(uint32_t addr, uint32_t size);
    // Erases the next step. PICO_OK when finished, 1 while more is left, < 0 on error.
    int eraseStep();

    // Download: addr page aligned, [addr, addr + size) already erased.
    bool beginWrite(uint32_t addr, uint32_t size);
    int write(const uint8_t *data, uint32_t len);
    int endWrite();             // programs what is left in the buffer
    void abort();               // drops an erase or download in progress

    // True when the last download completed and its SHA-256 matches.
    bool imageMatches(const uint8_t expected[32]);

    // True when the SHA-256 of [addr, addr + size) in flash is `expected`.
    static bool sha256Matches(uint32_t addr, uint32_t size, const uint8_t expected[32]);
    uint32_t imageSize() const { return complete ? writeSize : 0; }

private:
    static bool inAppArea(uint32_t addr, uint32_t size);
    static bool isErased(uint32_t addr, uint32_t size);  // all 0xFF; addr and size 4-byte aligned
    static int program(uint32_t addr, const uint8_t *data, uint32_t len);

    uint32_t eraseNext = 0, eraseEnd = 0;       // erase in progress
    uint32_t erasedStart = 0, erasedEnd = 0;    // range known to be erased

    bool writing = false, complete = false;
    uint32_t writeStart = 0, writeSize = 0, written = 0;
    uint32_t bufAddr = 0, bufLen = 0;
    alignas(4) uint8_t buf[CHUNK_SIZE];
};
