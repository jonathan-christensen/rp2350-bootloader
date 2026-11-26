#include <Arduino.h>
#include "STM32_CAN.h"
#include <string>

// using namespace std;

class Can {
public:
    Can(STM32_CAN &can1) : can(can1) {
        
    }

    void update() {
        
    }

    bool write(CAN_message_t &msg, size_t retries = 3, unsigned long timeout = 10) {
        for(size_t i = 0; i < retries; i++) {
            if(can.write(msg)) {
                return true;
            }
            delay(timeout);
        };

        return false;
    }

    void print(const std::string& str) {
        CAN_message_t msg;
        msg.id = 0x124;
        msg.len = 8;
        memset(msg.buf, 0x55, 8);
        // uint8_t idx = 0;

        // for (char c : str) {
        //     txMsg.buf[idx++] = c;
        //     if (idx == 8) {
        //         write(txMsg);
        //         memset(txMsg.buf, 0, 8);
        //         idx = 0;
        //     }
        // }

        can.write(msg);
        Serial.println(str.c_str());
    }

private:
    STM32_CAN &can;
};
