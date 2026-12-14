#include "UDS.h"
#include <string.h>
#include <Crypto.h>
#include <pico/unique_id.h>
#include "Pending.h"
#include "../Security/Security.h"

UDSServer_t srv;
UDSTpISOTpC_t tp;

static ACAN2515 *can_ptr = nullptr;
static BootloaderSettings *settings_ptr = nullptr;

// ---------------------------------------------------------------------------
// SecurityAccess (0x27), public key (see Security/Security.h)
//
// seed = 16 random bytes, single use
// key  = the tester's Ed25519 signature over LABEL_UNLOCK | seed, checked with
//        the signing public key in BootloaderSettings. Only the holder of the
//        signing private key can unlock; nothing on the bus helps anyone else.
//
// Re-keying (programming session, unlocked). Each write needs a challenge read
// just before it, used up by that write, pass or fail:
//   22 FD01  challenge (16)
//   2E FD02  signing key: new public key (32) | signature by the current
//            signing key (64) | signature by the new one (64), both over
//            LABEL_REKEY_SIGNING | challenge | new public key.
//            The new one proves the tester holds the new private key, so the
//            node can't be locked out by a key nobody can sign with.
//   2E FD03  node key: the new private key sealed to the current node key
//            (ephemeral key 32 | IV 16 | encrypted key 32) | new public key
//            (32) | signature by the signing key (64) over
//            LABEL_REKEY_NODE | challenge | sealed key | new public key.
//            The node checks that the decrypted key gives that public key, so
//            a key sealed to the wrong node key is refused, not stored.
// Bad signature or key: SecurityAccessDenied (0x33), nothing changes.
// ---------------------------------------------------------------------------
static constexpr uint16_t DID_CHALLENGE   = 0xFD01; // read: re-key challenge
static constexpr uint16_t DID_SIGNING_KEY = 0xFD02; // write-only
static constexpr uint16_t DID_NODE_KEY    = 0xFD03; // write-only
static constexpr uint16_t DID_ECU_SERIAL  = 0xF18C; // ECU serial number = RP2350 unique chip ID

using Security::KEY_LEN;
using Security::SIGNATURE_LEN;
using Security::CHALLENGE_LEN;
using Security::SEAL_HEADER_LEN;

static constexpr size_t SEED_LEN = 16;
static constexpr size_t REKEY_SIGNING_LEN = KEY_LEN + 2 * SIGNATURE_LEN;
static constexpr size_t SEALED_KEY_LEN = SEAL_HEADER_LEN + KEY_LEN;
static constexpr size_t REKEY_NODE_LEN = SEALED_KEY_LEN + KEY_LEN + SIGNATURE_LEN;

static uint8_t s_seed[SEED_LEN];
static bool    s_seedValid = false;

static uint8_t s_challenge[CHALLENGE_LEN];
static bool    s_challengeValid = false;
static PendingWork s_rekeyWork;     // a re-key answers 0x78 first: verify + X25519 + flash write

// Seed and re-key challenge are only good for the session and unlock they were issued in.
static void discard_challenges() {
    s_seedValid = false;
    s_challengeValid = false;
    s_rekeyWork.cancel();
}

static UDSErr_t rekey_allowed(const UDSServer_t *srv) {
    if (srv->sessionType != UDS_LEV_DS_PRGS) {
        return UDS_NRC_ConditionsNotCorrect;
    }
    if (srv->securityLevel != SEC_LEVEL) {
        return UDS_NRC_SecurityAccessDenied;
    }
    return UDS_OK;
}

static UDSErr_t rekey_signing(const uint8_t *data) {
    const uint8_t *newKey = data;
    const uint8_t *sigCurrent = data + KEY_LEN;
    const uint8_t *sigNew = sigCurrent + SIGNATURE_LEN;
    BootloaderSettings::Key current = settings_ptr->getSigningKey();
    if (!Security::verify(current.data(), Security::LABEL_REKEY_SIGNING, s_challenge, CHALLENGE_LEN,
                          newKey, KEY_LEN, sigCurrent) ||
        !Security::verify(newKey, Security::LABEL_REKEY_SIGNING, s_challenge, CHALLENGE_LEN,
                          newKey, KEY_LEN, sigNew)) {
        Serial.println("Re-key: signing key refused");
        return UDS_NRC_SecurityAccessDenied;
    }
    BootloaderSettings::Key key;
    memcpy(key.data(), newKey, key.size());
    settings_ptr->setSigningKey(key);
    Serial.println("Re-key: signing key replaced");
    return UDS_OK;
}

static UDSErr_t rekey_node(const uint8_t *data) {
    const uint8_t *sealed = data;
    const uint8_t *newPublic = data + SEALED_KEY_LEN;
    const uint8_t *sig = newPublic + KEY_LEN;
    BootloaderSettings::Key signing = settings_ptr->getSigningKey();
    if (!Security::verify(signing.data(), Security::LABEL_REKEY_NODE, s_challenge, CHALLENGE_LEN,
                          sealed, SEALED_KEY_LEN + KEY_LEN, sig)) {
        Serial.println("Re-key: node key refused (signature)");
        return UDS_NRC_SecurityAccessDenied;
    }

    BootloaderSettings::Key current = settings_ptr->getNodeKey();
    BootloaderSettings::Key fresh;
    uint8_t derived[KEY_LEN];
    CTR<AES256> ctr;
    bool ok = Security::openSeal(ctr, current.data(), sealed);
    ctr.decrypt(fresh.data(), sealed + SEAL_HEADER_LEN, KEY_LEN);
    ctr.clear();
    Security::nodePublicKey(derived, fresh.data());
    ok = ok && memcmp(derived, newPublic, KEY_LEN) == 0;
    if (ok) {
        settings_ptr->setNodeKey(fresh);
    }
    clean(current);
    clean(fresh);
    Serial.println(ok ? "Re-key: node key replaced" : "Re-key: node key refused (not sealed to this node's key)");
    return ok ? UDS_OK : UDS_NRC_SecurityAccessDenied;
}

UDSErr_t uds_programming_allowed(const UDSServer_t *srv) {
    if (srv->sessionType != UDS_LEV_DS_PRGS) {
        return UDS_NRC_ServiceNotSupportedInActiveSession;
    }
    if (srv->securityLevel != SEC_LEVEL) {
        return UDS_NRC_SecurityAccessDenied;
    }
    return UDS_OK;
}

__attribute__((weak))
UDSErr_t uds_user_event(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    (void)srv; (void)ev; (void)arg;
    return UDS_NRC_ServiceNotSupported;
}

static UDSErr_t fn(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    Serial.print("Got event ");
    Serial.print(ev);
    Serial.print(", (");
    Serial.print(UDSEventToStr(ev));
    Serial.println(")");

    switch (ev) {
        case UDS_EVT_SessionTimeout: {
            // The library drops back to the default session and level 0 itself.
            discard_challenges();
            uds_user_event(srv, ev, arg); // e.g. abort a download
            return UDS_OK;
        }

        case UDS_EVT_Err: {
            UDSErr_t *p_err = (UDSErr_t *)arg;
            Serial.print("Err: ");
            Serial.println(*p_err);
            return UDS_OK;
        }

        case UDS_EVT_DiagSessCtrl: {
            UDSDiagSessCtrlArgs_t *a = (UDSDiagSessCtrlArgs_t *)arg;
            a->p2_ms = P2_MS;
            a->p2_star_ms = P2_STAR_MS;
            // ISO 14229-1: changing session re-locks SecurityAccess.
            // iso14229 does not do this on 0x10, so do it here.
            if (a->type != srv->sessionType) {
                srv->securityLevel = 0;
                discard_challenges();
            }
            return UDS_OK;
        }

        case UDS_EVT_CommCtrl: {
            return UDS_OK;
        }

        case UDS_EVT_SecAccessRequestSeed: {
            // Note: if this level is already unlocked, iso14229 answers with a
            // zero seed itself and never raises this event.
            UDSSecAccessRequestSeedArgs_t *a = (UDSSecAccessRequestSeedArgs_t *)arg;
            if (a->level != SEC_LEVEL) {
                return UDS_NRC_SubFunctionNotSupported;
            }
            if (srv->sessionType != UDS_LEV_DS_PRGS) {
                return UDS_NRC_ConditionsNotCorrect;
            }
            static_assert(SEED_LEN == CHALLENGE_LEN, "the seed is a challenge");
            Security::newChallenge(s_seed); // RP2350 TRNG
            s_seed[0] |= 0x01;              // an all-zero seed means "already unlocked"
            s_seedValid = true;
            return (UDSErr_t)a->copySeed(srv, s_seed, SEED_LEN);
        }

        case UDS_EVT_SecAccessValidateKey: {
            // a->level is the requestSeed level (sendKey sub-function - 1).
            // On a negative return, iso14229 starts its auth-fail delay
            // (UDS_SERVER_0x27_BRUTE_FORCE_MITIGATION_AUTH_FAIL_DELAY_MS).
            // On UDS_OK it sets srv->securityLevel itself.
            UDSSecAccessValidateKeyArgs_t *a = (UDSSecAccessValidateKeyArgs_t *)arg;
            if (a->level != SEC_LEVEL) {
                return UDS_NRC_SubFunctionNotSupported;
            }
            if (srv->sessionType != UDS_LEV_DS_PRGS) {
                return UDS_NRC_ConditionsNotCorrect;
            }
            if (!s_seedValid) {
                return UDS_NRC_RequestSequenceError; // sendKey without a fresh seed
            }
            s_seedValid = false; // single use: pass or fail, the next try needs a new seed

            if (a->len != SIGNATURE_LEN) {
                return UDS_NRC_IncorrectMessageLengthOrInvalidFormat;
            }

            // Answered directly, not with 0x78 (iso14229 counts that as a wrong
            // key), so this has to fit in P2 (UDS.h).
            BootloaderSettings::Key signing = settings_ptr->getSigningKey();
            return Security::verify(signing.data(), Security::LABEL_UNLOCK, s_seed, SEED_LEN,
                                    nullptr, 0, a->key) ? UDS_OK : UDS_NRC_InvalidKey;
        }

        case UDS_EVT_EcuReset: {
            UDSECUResetArgs_t *a = (UDSECUResetArgs_t *)arg;
            if (a->type != UDS_LEV_RT_HR) {
                return UDS_NRC_SubFunctionNotSupported; // only hardReset (0x01)
            }
            return UDS_OK; // the library answers, then raises DoScheduledReset
        }

        case UDS_EVT_DoScheduledReset: {
            Serial.flush();
            rp2040.reboot();
            return UDS_OK;
        }

        case UDS_EVT_ReadDataByIdent: {
            UDSRDBIArgs_t *r = (UDSRDBIArgs_t *)arg;
            switch (r->dataId) {
                case 0xF197: {
                    std::string name = settings_ptr->getName();
                    return (UDSErr_t)r->copy(srv, name.data(), name.size());
                }

                case DID_ECU_SERIAL: {
                    // Lets the tester look up which secret belongs to this board.
                    pico_unique_board_id_t uid;
                    pico_get_unique_board_id(&uid);
                    return (UDSErr_t)r->copy(srv, uid.id, sizeof(uid.id));
                }

                case DID_CHALLENGE: {
                    UDSErr_t allowed = rekey_allowed(srv);
                    if (allowed != UDS_OK) {
                        return allowed;
                    }
                    Security::newChallenge(s_challenge);
                    s_challengeValid = true;
                    s_rekeyWork.cancel();
                    return (UDSErr_t)r->copy(srv, s_challenge, CHALLENGE_LEN);
                }

                // The keys are deliberately not readable.
                default: {
                    return UDS_NRC_RequestOutOfRange;
                }
            }
        }

        case UDS_EVT_WriteDataByIdent: {
            UDSWDBIArgs_t *w = (UDSWDBIArgs_t *)arg;
            switch (w->dataId) {
                case DID_SIGNING_KEY:
                case DID_NODE_KEY: {
                    UDSErr_t allowed = rekey_allowed(srv);
                    if (allowed != UDS_OK) {
                        return allowed;
                    }
                    const bool signing = w->dataId == DID_SIGNING_KEY;
                    if (w->len != (signing ? REKEY_SIGNING_LEN : REKEY_NODE_LEN)) {
                        return UDS_NRC_IncorrectMessageLengthOrInvalidFormat;
                    }
                    if (!s_challengeValid) {
                        return UDS_NRC_RequestSequenceError; // read DID_CHALLENGE first
                    }
                    if (!s_rekeyWork.ready()) {
                        // iso14229 calls again with the same request; the
                        // tester's TesterPresent can't get through meanwhile.
                        srv->s3_session_timeout_timer = UDSMillis() + srv->s3_ms;
                        return UDS_NRC_RequestCorrectlyReceived_ResponsePending;
                    }
                    s_challengeValid = false;  // single use: pass or fail
                    return signing ? rekey_signing(w->data) : rekey_node(w->data);
                }

                default: {
                    return UDS_NRC_RequestOutOfRange;
                }
            }
        }

        default: {
            UDSErr_t err = uds_user_event(srv, ev, arg);
            if (err == UDS_NRC_ServiceNotSupported) {
                Serial.printf("Unhandled event %s (%d)\n", UDSEventToStr(ev), ev);
            }
            return err;
        }
        }
}

void uds_server_init(ACAN2515 &_can, BootloaderSettings &_settings) {
    can_ptr = &_can;
    settings_ptr = &_settings; // _settings.begin() must have run before this

    // The node id is its physical request CAN ID.
    const uint32_t req_id = settings_ptr->getId();
    if (req_id < BASE_ID || req_id >= BASE_ID + MAX_DEVICES) {
        Serial.printf("Node id 0x%lX out of range (0x%lX-0x%lX)\n", (unsigned long)req_id,
                      (unsigned long)BASE_ID, (unsigned long)(BASE_ID + MAX_DEVICES - 1));
        while (1);
    }
    const uint32_t resp_id = req_id ^ MAX_DEVICES;

    UDSErr_t err = UDSServerInit(&srv);
    if (UDS_OK != err) {
        Serial.print("UDSServerInit failed with err: ");
        Serial.println(UDSErrToStr(err));
        while (1);
    }

    err = UDSServerTpISOTpCInit(&tp, req_id, resp_id, FUNC_ID);
    if (UDS_OK != err) {
        Serial.print("UDSServerTpISOTpCInit failed with err: ");
        Serial.println(UDSErrToStr(err));
        while (1);
    }

    srv.tp = &tp.hdl;
    srv.fn = fn;
}

extern "C" __attribute__((used))
uint32_t isotp_user_get_us(void) { return micros(); }

extern "C" __attribute__((used))
void isotp_user_debug(const char *fmt, ...) { (void)fmt; }

extern "C" __attribute__((used))
int isotp_user_send_can(uint32_t arb_id, const uint8_t *data, const uint8_t size, void *ud) {
    if (size > 8) {
        return ISOTP_RET_ERROR;
    }

    CANMessage frame;
    frame.id  = arb_id;
    frame.ext = (arb_id > 0x7FF);
    frame.len = size;
    memcpy(frame.data, data, size);

    const uint32_t start = millis();
    while(!can_ptr->tryToSend(frame)) {
        if (millis() - start > 10) {
            return ISOTP_RET_ERROR;
        }
    }
    return ISOTP_RET_OK;
}

extern void isotp_recv(UDSTpISOTpC_t *tp, const CANMessage& msg) {
    const uint32_t id   = msg.id;
    const uint8_t  len  = msg.len;
    const uint8_t *data = msg.data;

    if (8 < len || msg.rtr) {
        return;
    }

    if (id == tp->phys_sa) {
        isotp_on_can_message(&tp->phys_link, data, len);

    } else if (id == tp->func_sa) {
        if (tp->phys_link.receive_status != ISOTP_RECEIVE_STATUS_IDLE) {
            return;
        }
        isotp_on_can_message(&tp->func_link, data, len);
    }
}
