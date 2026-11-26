#pragma once
#include <Arduino.h>
#include <hardware/flash.h>
#include <pico/flash.h>
#include <hardware/resets.h>
#include <rp2350_bootloader.h>

class Flash {
public:
    // Words are collected in RAM one chunk at a time, then the whole chunk is
    // programmed in one go. The sender waits for an ack after every chunk, so
    // no CAN frames arrive while interrupts are off for programming.
    // Must match CHUNK_SIZE in flash.py.
    static constexpr uint32_t CHUNK_SIZE  = 16 * KB;
    static constexpr uint32_t CHUNK_WORDS = CHUNK_SIZE / sizeof(uint32_t);

    static_assert(CHUNK_SIZE % FLASH_PAGE_SIZE == 0, "CHUNK_SIZE must be a multiple of the flash page size");

    Flash();

    void unlock();

    void lock();

    bool crcMatch(uint32_t expected, uint32_t sizeWords);

    int eraseActive(uint32_t sizeBytes);

    // Stores a word destined for partition A at word offset `index` in the
    // chunk buffer. Fails if the word belongs to a different chunk than the
    // one currently buffered (call flush() first).
    bool writeWord(uint32_t index, uint32_t word);

    // Number of words stored in the chunk buffer since the last flush().
    uint32_t buffered() const { return count; }

    // Programs the buffered chunk into partition A with interrupts disabled.
    int flush();

private:
    static constexpr uint32_t NO_CHUNK = 0xFFFFFFFF;

    bool locked = true;

    uint32_t chunk = NO_CHUNK;   // chunk number (from PART_A_BASE) held in buf
    uint32_t count = 0;          // words written into buf
    uint32_t used  = 0;          // highest word offset in buf + 1
    uint32_t buf[CHUNK_WORDS];
};
