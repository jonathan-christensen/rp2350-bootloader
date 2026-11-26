#include "Flash.h"

Flash::Flash() {
        
}

void Flash::unlock() {
    chunk = NO_CHUNK;
    locked = false;
}

void Flash::lock() {
    chunk = NO_CHUNK;   // drops anything not flushed
    locked = true;
}

bool Flash::crcMatch(uint32_t expected, uint32_t sizeWords) {
    // if (sizeWords == 0 || sizeWords > APPLICATION.size / 4) {
    //     return false;
    // }

    return true;
}

int Flash::eraseActive(uint32_t sizeBytes) {
    uint32_t sectors = (sizeBytes + FLASH_SECTOR_SIZE - 1) / FLASH_SECTOR_SIZE;
    uint32_t len = sectors * FLASH_SECTOR_SIZE;

    if (len == 0 || PART_SIZE < len) {
        return PICO_ERROR_INVALID_ARG;
    }

    Serial.println("SIZE: " + String(len));

    return flash_safe_execute([](void *p) {
        uint32_t start = micros();
        flash_range_erase(PART_A_BASE - FLASH_BASE, *static_cast<uint32_t *>(p));
        uint32_t end = micros();
        Serial.println(end - start);
    }, &len, 1000);
}

bool Flash::writeWord(uint32_t index, uint32_t word) {
    if (locked || index >= PART_A_SIZE / sizeof(uint32_t)) {
        return false;
    }

    uint32_t target = index / CHUNK_WORDS;

    if (chunk == NO_CHUNK) {
        // Erased flash reads 0xFF; programming 0xFF leaves those bytes untouched,
        // so any word that never arrives stays erased.
        memset(buf, 0xFF, sizeof(buf));
        chunk = target;
        count = 0;
        used  = 0;
    } else if (target != chunk) {
        return false;
    }

    uint32_t offset = index % CHUNK_WORDS;
    buf[offset] = word;
    count++;
    if (offset + 1 > used) {
        used = offset + 1;
    }
    return true;
}

int Flash::flush() {
    if (chunk == NO_CHUNK) {
        return PICO_OK;
    }

    // flash_range_program needs a whole number of 256-byte pages.
    uint32_t bytes = used * sizeof(uint32_t);
    bytes = (bytes + FLASH_PAGE_SIZE - 1) / FLASH_PAGE_SIZE * FLASH_PAGE_SIZE;

    struct Args {
        uint32_t offset;
        const uint8_t *data;
        uint32_t len;
    } args = {
        PART_A_BASE - FLASH_BASE + chunk * CHUNK_SIZE,
        reinterpret_cast<const uint8_t *>(buf),
        bytes,
    };

    chunk = NO_CHUNK;

    // flash_safe_execute also parks the other core while XIP is off.
    return flash_safe_execute([](void *p) {
        auto *a = static_cast<Args *>(p);
        uint32_t irq = save_and_disable_interrupts();
        flash_range_program(a->offset, a->data, a->len);
        restore_interrupts(irq);
    }, &args, 1000);
}
