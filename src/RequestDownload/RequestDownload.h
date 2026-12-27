#pragma once
#include <Arduino.h>
#include <hardware/flash.h>
#include <rp2350_bootloader.h>

// Installs an application over UDS: the download services of ISO 14229-1 and the
// erase and integrity check routines around them.
//
// BootloaderSettings is the only record of the installed application. Its size is
// 0 from the erase until RequestTransferExit. It always starts at APPLICATION_BASE.
class RequestDownload {
public:
    explicit RequestDownload(BootloaderSettings &_settings) : settings(_settings) {}

    // Call from uds_user_event().
    UDSErr_t handle(UDSServer_t *srv, UDSEvent_t ev, void *arg);

    // Call from loop(): drops a download the tester abandoned.
    void update();

private:

    static constexpr uint32_t ERASE_STEP = 64 * KB;

    static_assert(CHUNK_SIZE % FLASH_PAGE_SIZE == 0, "CHUNK_SIZE must be a multiple of the flash page size");
    static_assert(APPLICATION_BASE % ERASE_STEP == 0, "APPLICATION_BASE must be 64 KB aligned");

    UDSErr_t eraseMemory(UDSServer_t *srv, UDSRoutineCtrlArgs_t *a);
    UDSErr_t checkIntegrity(UDSServer_t *srv, UDSRoutineCtrlArgs_t *a);
    UDSErr_t requestDownload(UDSRequestDownloadArgs_t *a);
    UDSErr_t transferData(UDSTransferDataArgs_t *a);
    UDSErr_t transferExit();

    void abort();
    void reset(UDSServer_t *srv);

    int eraseStep();
    static int program(uint32_t addr, const uint8_t *data, uint32_t len);
    static bool inAppArea(uint32_t addr, uint32_t size);

    BootloaderSettings &settings;
    UDSServer_t *server = nullptr;

    uint32_t eraseNext = 0, eraseEnd = 0;
    uint32_t erasedStart = 0, erasedEnd = 0;

    bool writing = false;
    uint32_t writeSize = 0, written = 0;
    uint32_t bufAddr = 0, bufLen = 0;
    alignas(4) uint8_t buf[CHUNK_SIZE];
};
