#pragma once
#include <Arduino.h>

// For a handler whose work can take longer than the tester waits (P2): it
// answers 0x78 (ResponsePending) first and does the work on a later call.
//
// iso14229 calls the handler again on every poll while it answers 0x78, but
// only sends the 0x78 once its own P2 timer (50 ms after its last response)
// runs out. Working on the very next call would hold the 0x78 back, so the
// work waits DELAY_MS, by when the 0x78 is out and the tester waits P2*.
//
// Works for RoutineControl and WriteDataByIdentifier. Not for SecurityAccess:
// iso14229 counts a 0x78 from the key check as a wrong key.
class PendingWork {
public:
    // false: answer UDS_NRC_RequestCorrectlyReceived_ResponsePending.
    // true: do the work now and give the real answer.
    bool ready() {
        if (!pending) {
            pending = true;
            start = millis();
            return false;
        }
        if (millis() - start < DELAY_MS) {
            return false;
        }
        pending = false;
        return true;
    }

    void cancel() { pending = false; }

private:
    static constexpr uint32_t DELAY_MS = 100;
    bool pending = false;
    uint32_t start = 0;
};
