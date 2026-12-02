#include <Arduino.h>
#include <SPI.h>
#include <ACAN2515.h>
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <pico/unique_id.h>
#include <pico/time.h>
#include <pico/sha256.h>
#include <rp2350_bootloader.h>
#include "Settings/Settings.h"
#include "Flash/Flash.h"
#include <iso14229.h>

Settings settings(ID, NAME);
Flash flash;

ACAN2515 can(CAN_CS, SPI1, CAN_INT);

static UDSServer_t srv;
static UDSTpISOTpC_t tp;

extern "C" __attribute__((used)) uint32_t isotp_user_get_us(void) { return micros(); }

extern "C" __attribute__((used)) int isotp_user_send_can(uint32_t arb_id, const uint8_t *data, const uint8_t size, void *ud) {
  (void)ud;
  if (size > 8) {
    return ISOTP_RET_ERROR;
  }

  CANMessage frame;
  frame.id  = arb_id;
  frame.ext = (arb_id > 0x7FF);
  frame.len = size;
  memcpy(frame.data, data, size);

  // ACAN2515 queues frames instead of blocking. If the queue is full,
  // wait briefly for the ISR to drain it rather than dropping the frame.
  const uint32_t start = millis();
  while (!can.tryToSend(frame)) {
    if (millis() - start > 10) {
      return ISOTP_RET_ERROR;  // bus stuck (no ACK / bus-off)
    }
  }
  return ISOTP_RET_OK;
}

extern "C" __attribute__((used, noinline)) void isotp_user_debug(const char *fmt, ...) {
  (void)fmt;
}

static void CANRecv(UDSTpISOTpC_t *tp) {
    assert(tp);
    CANMessage frame;
    if (!can.receive(frame) || frame.rtr) {
        return;
    }

    uint8_t len = frame.len;
    if (len > 8) {
        Serial.println("CAN packet too long, truncating");
        len = 8;
    }

    UDS_LOGI(__FILE__, "can recv\n");
    if (frame.id == tp->phys_sa) {
        UDS_LOGI(__FILE__, "phys frame received\n");
        isotp_on_can_message(&tp->phys_link, frame.data, len);
    } else if (frame.id == tp->func_sa) {
        if (ISOTP_RECEIVE_STATUS_IDLE != tp->phys_link.receive_status) {
        UDS_LOGI(__FILE__, "func frame received but cannot process because link is not idle");
        return;
        }
        isotp_on_can_message(&tp->func_link, frame.data, len);
    }
}

static UDSErr_t fn(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    (void)srv;
    Serial.print("Got event ");
    Serial.print(ev);
    Serial.print(", (");
    Serial.print(UDSEventToStr(ev));
    Serial.println(")");

    switch (ev) {
    case UDS_EVT_Err: {
        UDSErr_t *p_err = (UDSErr_t *)arg;
        Serial.print("Err: ");
        Serial.println(*p_err);
        break;
    }

    case UDS_EVT_DiagSessCtrl:
        return UDS_OK;

    case UDS_EVT_EcuReset:
        Serial.println("EcuReset");
        return UDS_OK;

    case UDS_EVT_DoScheduledReset:
        Serial.flush();
        rp2040.reboot();  // works on RP2040 and RP2350 (ARM or RISC-V)
        return UDS_OK;
    
    case UDS_EVT_ReadDataByIdent: {
        UDSRDBIArgs_t *r = (UDSRDBIArgs_t *)arg;
        switch (r->dataId) {
            case 0xF18C:                                    // ECUSerialNumberDataIdentifier
                return (UDSErr_t)r->copy(srv, "AAAABBBBCCCCDDDD", 16);
            default:
                return UDS_NRC_RequestOutOfRange;             // NRC 0x31
        }
    }

    default:
        Serial.printf("Unhandled event %s (%d)\n", UDSEventToStr(ev), ev);
        return UDS_NRC_ServiceNotSupported;
    }
    return UDS_NRC_ServiceNotSupported;
}

void setup() {
    Serial.begin(9600);
    while(!Serial) delay(10);
    
    UDSErr_t err = UDSServerInit(&srv);
    if (UDS_OK != err) {
        Serial.print("UDSServerInit failed with err: ");
        Serial.println(UDSErrToStr(err));
        while (1);
    }

    err = UDSServerTpISOTpCInit(&tp, 0x7E0, 0x7E8, 0x7DF);
    if (UDS_OK != err) {
        Serial.print("UDSServerTpISOTpCInit failed with err: ");
        Serial.println(UDSErrToStr(err));
        while (1);
    }

    srv.tp = &tp.hdl;
    srv.fn = fn;
    
    SPI1.setSCK(CAN_SCK_PIN);
    SPI1.setTX(CAN_MOSI_PIN);
    SPI1.setRX(CAN_MISO_PIN);
    SPI1.begin();

    ACAN2515Settings canSettings(QUARTZ_FREQUENCY, CAN_BITRATE);
    const uint16_t errorCode = can.begin(canSettings, [] { can.isr(); });
    if (errorCode != 0) {
        Serial.print("CAN init error 0x");
        Serial.println(errorCode, HEX);
    }

    settings.begin();
}

void loop() {
    UDSServerPoll(&srv);
    CANRecv(&tp);
}
