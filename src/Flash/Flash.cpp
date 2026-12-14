#include "Flash.h"
#include <pico/flash.h>
#include <pico/sha256.h>

bool Flash::inAppArea(uint32_t addr, uint32_t size) {
    return size > 0 && addr >= APP_BASE && size <= APP_SIZE && addr - APP_BASE <= APP_SIZE - size;
}

// flash_range_erase() flushes the XIP cache, so this reads the flash itself.
bool Flash::isErased(uint32_t addr, uint32_t size) {
    const uint32_t *p = reinterpret_cast<const uint32_t *>(addr);
    for (uint32_t i = 0; i < size / sizeof(uint32_t); i++) {
        if (p[i] != 0xFFFFFFFFu) {
            return false;
        }
    }
    return true;
}

bool Flash::beginErase(uint32_t addr, uint32_t size) {
    abort();
    size = (size + FLASH_SECTOR_SIZE - 1) / FLASH_SECTOR_SIZE * FLASH_SECTOR_SIZE;
    if (addr % FLASH_SECTOR_SIZE != 0 || !inAppArea(addr, size)) {
        return false;
    }
    eraseNext = addr;
    eraseEnd = addr + size;
    erasedStart = erasedEnd = addr;  // nothing usable until steps complete
    return true;
}

int Flash::eraseStep() {
    if (eraseNext >= eraseEnd) {
        return PICO_OK;
    }

    // Up to the next 64 KB boundary, so the SDK can use a fast block erase.
    uint32_t stepEnd = (eraseNext / ERASE_STEP + 1) * ERASE_STEP;
    if (stepEnd > eraseEnd) {
        stepEnd = eraseEnd;
    }

    struct Args { uint32_t offset, len; } args = { eraseNext - FLASH_BASE, stepEnd - eraseNext };
    int rc = flash_safe_execute([](void *p) {
        auto *a = static_cast<Args *>(p);
        flash_range_erase(a->offset, a->len);
    }, &args, 1000);
    if (rc != PICO_OK) {
        abort();
        return rc;
    }

    // Read it back: an erased range must be all 0xFF. Without this, a skipped
    // erase goes unnoticed when the same image is flashed again, because
    // programming identical bytes over them leaves the SHA-256 unchanged.
    if (!isErased(eraseNext, stepEnd - eraseNext)) {
        Serial.printf("Erase check failed at 0x%08lX\n", (unsigned long)eraseNext);
        abort();
        return PICO_ERROR_GENERIC;
    }

    eraseNext = stepEnd;
    erasedEnd = stepEnd;
    return eraseNext < eraseEnd ? 1 : PICO_OK;
}

bool Flash::beginWrite(uint32_t addr, uint32_t size) {
    if (eraseNext < eraseEnd) {
        return false;  // still erasing
    }
    if (addr % FLASH_PAGE_SIZE != 0 || !inAppArea(addr, size) ||
        addr < erasedStart || addr + size > erasedEnd) {
        return false;
    }
    writing = true;
    complete = false;
    writeStart = addr;
    writeSize = size;
    written = 0;
    bufAddr = addr;
    bufLen = 0;
    return true;
}

int Flash::program(uint32_t addr, const uint8_t *data, uint32_t len) {
    struct Args { uint32_t offset; const uint8_t *data; uint32_t len; } args = { addr - FLASH_BASE, data, len };
    // flash_safe_execute also parks the other core while XIP is off.
    return flash_safe_execute([](void *p) {
        auto *a = static_cast<Args *>(p);
        flash_range_program(a->offset, a->data, a->len);
    }, &args, 1000);
}

int Flash::write(const uint8_t *data, uint32_t len) {
    if (!writing || len > writeSize - written) {
        return PICO_ERROR_INVALID_ARG;
    }
    written += len;

    while (len > 0) {
        uint32_t n = min(len, CHUNK_SIZE - bufLen);
        memcpy(buf + bufLen, data, n);
        bufLen += n;
        data += n;
        len -= n;

        if (bufLen == CHUNK_SIZE) {
            int rc = program(bufAddr, buf, CHUNK_SIZE);
            if (rc != PICO_OK) {
                abort();
                return rc;
            }
            bufAddr += CHUNK_SIZE;
            bufLen = 0;
        }
    }
    return PICO_OK;
}

int Flash::endWrite() {
    if (!writing || written != writeSize) {
        abort();
        return PICO_ERROR_INVALID_ARG;
    }

    if (bufLen > 0) {
        // flash_range_program needs whole 256-byte pages; 0xFF leaves erased bytes as they are.
        uint32_t len = (bufLen + FLASH_PAGE_SIZE - 1) / FLASH_PAGE_SIZE * FLASH_PAGE_SIZE;
        memset(buf + bufLen, 0xFF, len - bufLen);
        int rc = program(bufAddr, buf, len);
        if (rc != PICO_OK) {
            abort();
            return rc;
        }
    }

    writing = false;
    complete = true;
    return PICO_OK;
}

void Flash::abort() {
    if (eraseNext < eraseEnd) {
        erasedStart = erasedEnd = 0;  // half-erased range: not usable
    }
    eraseNext = eraseEnd = 0;
    writing = false;
    complete = false;
    bufLen = 0;
}

bool Flash::imageMatches(const uint8_t expected[32]) {
    return complete && sha256Matches(writeStart, writeSize, expected);
}

bool Flash::sha256Matches(uint32_t addr, uint32_t size, const uint8_t expected[32]) {
    if (!inAppArea(addr, size)) {
        return false;
    }

    pico_sha256_state_t st;
    if (pico_sha256_start_blocking(&st, SHA256_BIG_ENDIAN, false) != PICO_OK) {
        return false;
    }
    pico_sha256_update_blocking(&st, reinterpret_cast<const uint8_t *>(addr), size);
    sha256_result_t r;
    pico_sha256_finish(&st, &r);

    return memcmp(r.bytes, expected, 32) == 0;
}
