#include "RequestDownload.h"
#include <pico/flash.h>

// RoutineControl (0x31): routineIdentifier
static constexpr uint16_t ROUTINE_ERASE_MEMORY = 0xFF00;
static constexpr uint16_t ROUTINE_CHECK_INTEGRITY = 0x0202;

// eraseMemory routineControlOptionRecord: addressAndLengthFormatIdentifier,
// bits 7-4 = bytes in memorySize, bits 3-0 = bytes in memoryAddress
static constexpr uint8_t  ADDR_LEN_FORMAT = 0x44;

// RequestDownload (0x34)
static constexpr uint8_t  DATA_FORMAT_PLAIN = 0x00;

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

bool RequestDownload::inAppArea(uint32_t addr, uint32_t size) {
    if (size == 0 || addr < APPLICATION_BASE) {
        return false;
    }

    const uint32_t offset = addr - APPLICATION_BASE;
    if (offset >= APPLICATION_SIZE) {
        return false;
    }

    return size <= APPLICATION_SIZE - offset;
}

int RequestDownload::eraseStep() {
    // 64 KB erase blocks
    uint32_t stepEnd = (eraseNext / ERASE_STEP + 1) * ERASE_STEP;
    if (stepEnd > eraseEnd) {
        stepEnd = eraseEnd;
    }

    struct Args { uint32_t offset, len; } args = { eraseNext - FLASH_BASE, stepEnd - eraseNext };
    int rc = flash_safe_execute([](void *p) {
        auto *a = static_cast<Args *>(p);
        flash_range_erase(a->offset, a->len);
    }, &args, FLASH_TIMEOUT_MS);

    if (rc != PICO_OK) {
        abort();
        return rc;
    }

    eraseNext = stepEnd;
    erasedEnd = stepEnd;
    return eraseNext < eraseEnd ? 1 : PICO_OK;
}

struct ProgramArgs {
    uint32_t offset;
    const uint8_t *data;
    uint32_t len;
};

static void programFlash(void *param) {
    const auto *args = static_cast<const ProgramArgs *>(param);
    flash_range_program(args->offset, args->data, args->len);
}

int RequestDownload::program(uint32_t addr, const uint8_t *data, uint32_t len) {
    ProgramArgs args = { addr - FLASH_BASE, data, len };
    return flash_safe_execute(programFlash, &args, FLASH_TIMEOUT_MS);
}

void RequestDownload::abort() {
    if (eraseNext < eraseEnd) {
        erasedStart = erasedEnd = 0;  // half-erased range: not usable
    }
    eraseNext = eraseEnd = 0;
    writing = false;
    bufLen = 0;
}

void RequestDownload::reset(UDSServer_t *srv) {
    abort();
    srv->xferIsActive = false;   // iso14229 keeps a half-done transfer active otherwise
}

// The common library does not report session changes, and iso14229 refuses the
// next RequestDownload while an abandoned one is active.
void RequestDownload::update() {
    if (server != nullptr && server->sessionType != UDS_LEV_DS_PRGS) {
        reset(server);
        server = nullptr;
    }
}

UDSErr_t RequestDownload::eraseMemory(UDSServer_t *srv, UDSRoutineCtrlArgs_t *a) {
    if (eraseNext >= eraseEnd) {
        if (a->len != 9 || a->optionRecord[0] != ADDR_LEN_FORMAT) {
            return UDS_NRC_IncorrectMessageLengthOrInvalidFormat;
        }
        reset(srv);

        const uint32_t addr = be32(&a->optionRecord[1]);
        const uint32_t size = (be32(&a->optionRecord[5]) + FLASH_SECTOR_SIZE - 1) / FLASH_SECTOR_SIZE * FLASH_SECTOR_SIZE;
        if (addr % FLASH_SECTOR_SIZE != 0 || !inAppArea(addr, size)) {
            return UDS_NRC_RequestOutOfRange;
        }
        eraseNext = addr;
        eraseEnd = addr + size;
        erasedStart = erasedEnd = addr;

        return UDS_NRC_RequestCorrectlyReceived_ResponsePending;
    }

    if (settings.getApplicationSize() != 0) {
        settings.setApplicationSize(0);
        return UDS_NRC_RequestCorrectlyReceived_ResponsePending;
    }

    int rc = eraseStep();
    if (rc > 0) {
        return UDS_NRC_RequestCorrectlyReceived_ResponsePending;
    }
    return rc == PICO_OK ? UDS_OK : UDS_NRC_GeneralProgrammingFailure;
}

UDSErr_t RequestDownload::checkIntegrity(UDSServer_t *srv, UDSRoutineCtrlArgs_t *a) {
    if (a->len != BootloaderSettings::SHA256_SIZE) {
        return UDS_NRC_IncorrectMessageLengthOrInvalidFormat;
    }
    if (settings.getApplicationSize() == 0) {
        return UDS_NRC_RequestSequenceError; // nothing installed
    }

    BootloaderSettings::SHA256 sha256;
    memcpy(sha256.data(), a->optionRecord, sha256.size());
    const bool ok = settings.applicationMatches(sha256);
    if (ok) {
        settings.setSHA256(sha256);  // the bootloader only starts an application that matches this
    }
    Serial.println(ok ? "Integrity check: SHA-256 matches" : "Integrity check: SHA-256 mismatch");

    const uint8_t status = ok ? STATUS_CORRECT : STATUS_SHA256_MISMATCH;
    return (UDSErr_t)a->copyStatusRecord(srv, &status, 1);
}

UDSErr_t RequestDownload::requestDownload(UDSRequestDownloadArgs_t *a) {
    a->maxNumberOfBlockLength = MAX_BLOCK_LENGTH;
    if (a->dataFormatIdentifier != DATA_FORMAT_PLAIN) {
        return UDS_NRC_RequestOutOfRange;
    }
    // Must start where the bootloader starts it, fit in the application area and be erased first.
    if (a->addr != APPLICATION_BASE || !inAppArea(a->addr, a->size) ||
        a->addr < erasedStart || a->addr + a->size > erasedEnd) {
        return UDS_NRC_RequestOutOfRange;
    }

    erasedStart = erasedEnd = 0;  // about to be written
    writing = true;
    writeSize = a->size;
    written = 0;
    bufAddr = APPLICATION_BASE;
    bufLen = 0;
    return UDS_OK;
}

UDSErr_t RequestDownload::transferData(UDSTransferDataArgs_t *a) {
    const uint8_t *data = a->data;
    uint32_t len = a->len;
    if (!writing || len > writeSize - written) {
        return UDS_NRC_GeneralProgrammingFailure;
    }
    written += len;

    while (len > 0) {
        uint32_t n = min(len, CHUNK_SIZE - bufLen);
        memcpy(buf + bufLen, data, n);
        bufLen += n;
        data += n;
        len -= n;

        if (bufLen == CHUNK_SIZE) {
            if (program(bufAddr, buf, CHUNK_SIZE) != PICO_OK) {
                abort();
                return UDS_NRC_GeneralProgrammingFailure;
            }
            bufAddr += CHUNK_SIZE;
            bufLen = 0;
        }
    }
    return UDS_OK;
}

UDSErr_t RequestDownload::transferExit() {
    if (!writing || written != writeSize) {
        abort();
        return UDS_NRC_GeneralProgrammingFailure;
    }

    if (bufLen > 0) {
        // flash_range_program needs whole 256-byte pages; 0xFF leaves erased bytes as they are.
        uint32_t len = (bufLen + FLASH_PAGE_SIZE - 1) / FLASH_PAGE_SIZE * FLASH_PAGE_SIZE;
        memset(buf + bufLen, 0xFF, len - bufLen);
        if (program(bufAddr, buf, len) != PICO_OK) {
            abort();
            return UDS_NRC_GeneralProgrammingFailure;
        }
    }

    writing = false;
    settings.setApplicationSize(writeSize);
    return UDS_OK;
}

UDSErr_t RequestDownload::handle(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    // S3Server timeout: the server falls back to defaultSession (0x01) by itself,
    // and update() then drops any unfinished download.
    if (ev == UDS_EVT_SessionTimeout) {
        return UDS_OK;
    }

    // Only the download services are handled here: RoutineControl (0x31),
    // RequestDownload (0x34), TransferData (0x36) and RequestTransferExit (0x37).
    // Anything else gets serviceNotSupported (NRC 0x11).
    if (ev != UDS_EVT_RoutineCtrl && ev != UDS_EVT_RequestDownload &&
        ev != UDS_EVT_TransferData && ev != UDS_EVT_RequestTransferExit) {
        return UDS_NRC_ServiceNotSupported;
    }

    // They need programmingSession (0x02), otherwise
    // serviceNotSupportedInActiveSession (NRC 0x7F).
    if (srv->sessionType != UDS_LEV_DS_PRGS) {
        return UDS_NRC_ServiceNotSupportedInActiveSession;
    }

    // Lets update() notice when the tester leaves programmingSession.
    server = srv;

    // Any request restarts S3 (ISO 14229-2). iso14229 only does it for 0x10
    // and 0x3E, and the tester's TesterPresent doesn't get through during a
    // long transfer or erase, so without this the session ends after ~5 s.
    srv->s3_session_timeout_timer = UDSMillis() + srv->s3_ms;

    switch (ev) {
        case UDS_EVT_RoutineCtrl: {
            UDSRoutineCtrlArgs_t *a = (UDSRoutineCtrlArgs_t *)arg;
            if (a->ctrlType != UDS_LEV_RCTP_STR) {
                return UDS_NRC_SubFunctionNotSupported;
            }
            switch (a->id) {
                case ROUTINE_ERASE_MEMORY:    return eraseMemory(srv, a);
                case ROUTINE_CHECK_INTEGRITY: return checkIntegrity(srv, a);
                default:                      return UDS_NRC_RequestOutOfRange;
            }
        }
        case UDS_EVT_RequestDownload:     return requestDownload((UDSRequestDownloadArgs_t *)arg);
        case UDS_EVT_TransferData:        return transferData((UDSTransferDataArgs_t *)arg);
        case UDS_EVT_RequestTransferExit: return transferExit();
        default:                          return UDS_NRC_ServiceNotSupported;
    }
}
