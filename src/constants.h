#pragma once

#define CAN_SCK_PIN  10
#define CAN_MOSI_PIN 11
#define CAN_MISO_PIN 12
#define CAN_CS       9
#define CAN_INT      8

// SSD1306 128x64 OLED used by the application (I2C0 = Wire). The bootloader blanks it.
#define OLED_SDA_PIN 0
#define OLED_SCL_PIN 1
#define OLED_ADDR    0x3C

#define QUARTZ_FREQUENCY 16UL * 1000UL * 1000UL
#define CAN_BITRATE      1000000

#define WATCHDOG_TIMER_MS 3000
