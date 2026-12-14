#pragma once
#include <ACAN2515.h>
#include <iso14229.h>
#include "../BootloaderSettings/BootloaderSettings.h"

static constexpr uint32_t FUNC_ID = 0x7DF;

// Physical addressing, must match BASE_ID / MAX_DEVICES in canflash.py:
// request ID = node id (BASE_ID .. BASE_ID + MAX_DEVICES - 1),
// response ID = request ID ^ MAX_DEVICES.
static constexpr uint32_t BASE_ID     = 0x2000;
static constexpr uint32_t MAX_DEVICES = 16;

// SecurityAccess checks an Ed25519 signature before it answers and can't
// answer 0x78 meanwhile (iso14229 counts that as a wrong key), so P2 leaves
// room for it.
static constexpr uint16_t P2_MS = 1000;
// After a ResponsePending (0x78) the tester waits up to P2*. The server
// repeats 0x78 every 0.3 * P2*, and long jobs (erase) rely on it.
static constexpr uint16_t P2_STAR_MS = 5000;

static constexpr uint8_t SEC_LEVEL = 0x01;

static uint8_t seed[4];
static bool seed_valid = false;

extern UDSServer_t srv;
extern UDSTpISOTpC_t tp;
extern ACAN2515 can;

void uds_server_init(ACAN2515 &_can, BootloaderSettings &_settings);

// UDS_OK in the programming session with SecurityAccess unlocked, else the NRC to return.
UDSErr_t uds_programming_allowed(const UDSServer_t *srv);

// Events this library does not handle (e.g. the download services) go here.
// Weak default: ServiceNotSupported. Also called on UDS_EVT_SessionTimeout.
UDSErr_t uds_user_event(UDSServer_t *srv, UDSEvent_t ev, void *arg);
void isotp_recv(UDSTpISOTpC_t *tp, const CANMessage &msg);
