// UDS firmware download: the services the bootloader handles on top of the
// common UDS server (uds_user_event() in UDS/UDS.cpp).
//
//   RoutineControl 0x31 01 FF00  EraseMemory: 0x44, address (4), size (4)
//   RequestDownload 0x34         dataFormatIdentifier 0x03 (X25519 +
//                                AES-256-CTR), address, size of the stream
//   TransferData 0x36            the image sealed to the node key
//                                (Security/Security.h), in order:
//                                ephemeral X25519 key (32) | IV (16) |
//                                ciphertext (= image size)
//   RequestTransferExit 0x37     programs what is left; the positive response
//                                carries a fresh challenge (16)
//   RoutineControl 0x31 01 0202  CheckProgrammingIntegrity: SHA-256 (32) |
//                                Ed25519 signature (64) by the signing key
//                                over LABEL_INTEGRITY | challenge | SHA-256
//                                status record 0x00 = correct, 0x01 = SHA-256
//                                mismatch, 0x02 = signature rejected
//
// All of them need the programming session and SecurityAccess unlocked.
//
// Encryption keeps the image secret on the bus: only the node key can open
// it. It does not authenticate it (anyone can encrypt to a public key). What
// makes an image valid is the signature: only the holder of the signing
// private key can produce it.
//
// Replay: each challenge is random, issued by the node and good for one
// integrity check. A signature captured from an earlier download signs another
// challenge and is rejected.
//
// The image is decrypted as it arrives and written to flash before anything
// is verified. That is safe: until a signed integrity check passes, the image
// is never recorded as valid or started.
//
// Transfer test (canflash.py --noise): RequestDownload with dataFormatIdentifier
// 0x00 and address 0 sends plain data that is only hashed, never written to
// flash. CheckProgrammingIntegrity then takes just the SHA-256 (no signature),
// compares it against that hash and records nothing, so the application is
// left alone.
#include <Arduino.h>
#include <AES.h>
#include <CTR.h>
#include <SHA256.h>
#include "UDS/UDS.h"
#include "UDS/Pending.h"
#include "BootloaderSettings/BootloaderSettings.h"
#include "Flash/Flash.h"
#include "Security/Security.h"

extern Flash flash;
extern BootloaderSettings bootloaderSettings;

using Security::CHALLENGE_LEN;
using Security::SIGNATURE_LEN;
using Security::SEAL_HEADER_LEN;

static constexpr uint16_t ROUTINE_ERASE_MEMORY = 0xFF00;
static constexpr uint16_t ROUTINE_CHECK_INTEGRITY = 0x0202;
static constexpr uint8_t  ADDR_LEN_FORMAT = 0x44;          // 4-byte size, 4-byte address
static constexpr uint16_t MAX_BLOCK_LENGTH = 2 + 2048;     // SID + counter + 2048 data bytes

static constexpr uint8_t  DATA_FORMAT_SEALED = 0x03;   // compression 0, encryption method 3
static constexpr uint32_t SHA256_LEN = 32;

// Integrity check status record
static constexpr uint8_t STATUS_CORRECT = 0x00;
static constexpr uint8_t STATUS_SHA256_MISMATCH = 0x01;
static constexpr uint8_t STATUS_BAD_SIGNATURE = 0x02;

static bool erasing = false;

// Decryption of the TransferData stream. CTR<> counts the whole 16-byte IV up
// as one big-endian number, like AES-CTR in Python's cryptography.
static CTR<AES256> ctr;
static uint32_t streamPos = 0;   // bytes of the stream received
static uint32_t imageLen = 0;    // = stream size - SEAL_HEADER_LEN
static bool streamOk = false;
static uint8_t header[SEAL_HEADER_LEN];
static uint8_t plain[MAX_BLOCK_LENGTH];

// Challenge for the signed integrity check: issued by RequestTransferExit,
// used up by the next CheckProgrammingIntegrity, pass or fail.
static uint8_t challenge[CHALLENGE_LEN];
static bool challengeValid = false;

// The integrity check hashes the image and verifies an Ed25519 signature,
// which together can take longer than the tester waits (P2): 0x78 first.
static PendingWork checkWork;

// Transfer test: plain data, hashed in software (the hardware SHA would stay
// locked between TransferData requests).
static constexpr uint8_t  DATA_FORMAT_PLAIN = 0x00;
static constexpr uint32_t TEST_ADDR = 0;
static SHA256 testSha;
static bool testMode = false;    // the last RequestDownload was a transfer test
static bool testOk = false;
static uint32_t testPos = 0;
static uint32_t testLen = 0;
static uint8_t testDigest[32];

static void beginTest(uint32_t size) {
    testSha.reset();
    testPos = 0;
    testLen = size;
    testOk = size > 0;
    testMode = true;
}

static bool feedTest(const uint8_t *data, uint32_t len) {
    testOk = testOk && len <= testLen - testPos;
    if (testOk) {
        testSha.update(data, len);
        testPos += len;
    }
    return testOk;
}

static bool finishTest() {
    testOk = testOk && testPos == testLen;
    testSha.finalize(testDigest, sizeof(testDigest));
    Serial.printf("Transfer test: %lu bytes received\n", (unsigned long)testPos);
    return testOk;
}

static void endStream() {
    ctr.clear();                  // wipes the key
    streamOk = false;
}

static bool beginStream(uint32_t addr, uint32_t streamLen) {
    endStream();
    if (streamLen <= SEAL_HEADER_LEN) {
        return false;
    }
    imageLen = streamLen - SEAL_HEADER_LEN;
    if (!flash.beginWrite(addr, imageLen)) {
        return false;
    }
    streamPos = 0;
    streamOk = true;
    return true;
}

// Splits the stream into seal header and ciphertext; decrypts the ciphertext into flash.
static bool feedStream(const uint8_t *data, uint32_t len) {
    while (streamOk && len > 0) {
        uint32_t n;
        if (streamPos < SEAL_HEADER_LEN) {
            n = min(len, (uint32_t)SEAL_HEADER_LEN - streamPos);
            memcpy(header + streamPos, data, n);
            if (streamPos + n == SEAL_HEADER_LEN) {
                BootloaderSettings::Key nodeKey = bootloaderSettings.getNodeKey();
                streamOk = Security::openSeal(ctr, nodeKey.data(), header);
                nodeKey.fill(0);
            }
        } else {
            // Flash::write() refuses more than the image size.
            n = min(len, (uint32_t)sizeof(plain));
            ctr.decrypt(plain, data, n);
            streamOk = flash.write(plain, n) == PICO_OK;
        }
        streamPos += n;
        data += n;
        len -= n;
    }
    return streamOk;
}

// True when the whole stream arrived and flash is written.
static bool finishStream() {
    bool ok = streamOk && streamPos == SEAL_HEADER_LEN + imageLen;
    endStream();
    if (!ok) {
        Serial.println("Firmware download incomplete");
        flash.abort();
        return false;
    }
    return flash.endWrite() == PICO_OK;
}

static void newChallenge() {
    Security::newChallenge(challenge);
    challengeValid = true;
}

// Drops any erase, download, challenge or pending check.
static void resetDownload(UDSServer_t *srv) {
    flash.abort();
    endStream();
    erasing = false;
    testMode = false;
    challengeValid = false;
    checkWork.cancel();
    srv->xferIsActive = false;   // iso14229 keeps a half-done transfer active otherwise
}

static bool signatureValid(const uint8_t sha[SHA256_LEN], const uint8_t sig[SIGNATURE_LEN]) {
    BootloaderSettings::Key signing = bootloaderSettings.getSigningKey();
    return Security::verify(signing.data(), Security::LABEL_INTEGRITY, challenge, CHALLENGE_LEN,
                            sha, SHA256_LEN, sig);
}

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static UDSErr_t eraseMemory(UDSServer_t *srv, UDSRoutineCtrlArgs_t *a) {
    if (!erasing) {
        if (a->len != 9 || a->optionRecord[0] != ADDR_LEN_FORMAT) {
            return UDS_NRC_IncorrectMessageLengthOrInvalidFormat;
        }
        challengeValid = false;   // the flash it was issued for is going away
        if (!flash.beginErase(be32(&a->optionRecord[1]), be32(&a->optionRecord[5]))) {
            return UDS_NRC_RequestOutOfRange;
        }
        erasing = true;
        // Answer 0x78 now; the library calls again on every poll until we finish.
        return UDS_NRC_RequestCorrectlyReceived_ResponsePending;
    }

    // The tester's TesterPresent can't get through while we are busy.
    srv->s3_session_timeout_timer = UDSMillis() + srv->s3_ms;

    int rc = flash.eraseStep();
    if (rc > 0) {
        return UDS_NRC_RequestCorrectlyReceived_ResponsePending;
    }
    erasing = false;
    return rc == PICO_OK ? UDS_OK : UDS_NRC_GeneralProgrammingFailure;
}

static UDSErr_t checkIntegrity(UDSServer_t *srv, UDSRoutineCtrlArgs_t *a) {
    if (testMode) {
        if (a->len != SHA256_LEN) {
            return UDS_NRC_IncorrectMessageLengthOrInvalidFormat;
        }
        const uint8_t ok = testOk && memcmp(testDigest, a->optionRecord, SHA256_LEN) == 0
                         ? STATUS_CORRECT : STATUS_SHA256_MISMATCH;
        Serial.println(ok == STATUS_CORRECT ? "Transfer test: SHA-256 matches" : "Transfer test: SHA-256 mismatch");
        return (UDSErr_t)a->copyStatusRecord(srv, &ok, 1);
    }

    if (a->len != SHA256_LEN + SIGNATURE_LEN) {
        return UDS_NRC_IncorrectMessageLengthOrInvalidFormat;
    }
    if (!challengeValid) {
        return UDS_NRC_RequestSequenceError; // no finished download, or its challenge is used up
    }
    if (!checkWork.ready()) {
        return UDS_NRC_RequestCorrectlyReceived_ResponsePending;
    }
    challengeValid = false;      // single use: pass or fail, another try needs another download

    const uint8_t *sha = a->optionRecord;
    const uint8_t *sig = a->optionRecord + SHA256_LEN;
    uint8_t status;
    if (!signatureValid(sha, sig)) {
        Serial.println("Integrity check: signature rejected");
        status = STATUS_BAD_SIGNATURE;
    } else if (!flash.imageMatches(sha)) {
        Serial.println("Integrity check: SHA-256 mismatch");
        status = STATUS_SHA256_MISMATCH;
    } else {
        BootloaderSettings::SHA256 stored;
        memcpy(stored.data(), sha, stored.size());
        bootloaderSettings.setApplicationSHA256(stored);
        bootloaderSettings.setApplicationSize(flash.imageSize());
        Serial.println("Integrity check: image signed and intact");
        status = STATUS_CORRECT;
    }
    return (UDSErr_t)a->copyStatusRecord(srv, &status, 1);
}

UDSErr_t uds_user_event(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    if (ev == UDS_EVT_SessionTimeout) {
        resetDownload(srv);
        return UDS_OK;
    }

    if (ev != UDS_EVT_RoutineCtrl && ev != UDS_EVT_RequestDownload &&
        ev != UDS_EVT_TransferData && ev != UDS_EVT_RequestTransferExit) {
        return UDS_NRC_ServiceNotSupported;
    }

    UDSErr_t allowed = uds_programming_allowed(srv);
    if (allowed != UDS_OK) {
        resetDownload(srv);
        return allowed;
    }

    // Any request restarts S3 (ISO 14229-2). iso14229 only does it for 0x10
    // and 0x3E, and the tester's TesterPresent doesn't get through during a
    // long transfer, so without this the session ends after ~5 s of TransferData.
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

        case UDS_EVT_RequestDownload: {
            UDSRequestDownloadArgs_t *a = (UDSRequestDownloadArgs_t *)arg;
            a->maxNumberOfBlockLength = MAX_BLOCK_LENGTH;
            challengeValid = false;   // a new download needs a new challenge
            if (a->dataFormatIdentifier == DATA_FORMAT_PLAIN && a->addr == TEST_ADDR) {
                endStream();
                flash.abort();
                beginTest(a->size);
                return a->size > 0 ? UDS_OK : UDS_NRC_RequestOutOfRange;
            }
            testMode = false;
            if (a->dataFormatIdentifier != DATA_FORMAT_SEALED) {
                return UDS_NRC_RequestOutOfRange; // only images sealed to the node key are accepted
            }
            if (!beginStream(a->addr, a->size)) {
                return UDS_NRC_RequestOutOfRange; // too short, not page aligned or not erased
            }
            return UDS_OK;
        }

        case UDS_EVT_TransferData: {
            UDSTransferDataArgs_t *a = (UDSTransferDataArgs_t *)arg;
            if (testMode) {
                return feedTest(a->data, a->len) ? UDS_OK : UDS_NRC_TransferDataSuspended;
            }
            return feedStream(a->data, a->len) ? UDS_OK : UDS_NRC_GeneralProgrammingFailure;
        }

        case UDS_EVT_RequestTransferExit: {
            // The transfer is over, whatever happens below.
            srv->xferIsActive = false;
            if (testMode) {
                return finishTest() ? UDS_OK : UDS_NRC_GeneralProgrammingFailure;
            }
            if (!finishStream()) {
                return UDS_NRC_GeneralProgrammingFailure;
            }
            // The image is in flash: hand out the challenge to sign.
            UDSRequestTransferExitArgs_t *a = (UDSRequestTransferExitArgs_t *)arg;
            newChallenge();
            return (UDSErr_t)a->copyResponse(srv, challenge, CHALLENGE_LEN);
        }

        default:
            return UDS_NRC_ServiceNotSupported;
    }
}
