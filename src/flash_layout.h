#pragma once
#include <cstdint>

#ifndef FLASH_SIZE
  #error "FLASH_SIZE in bytes must be defined in platformio.ini"
#endif

constexpr uint32_t KB = 1024;

constexpr uint32_t FLASH_BASE       = 0x10000000;

constexpr uint32_t BOOT_BASE        = FLASH_BASE;
constexpr uint32_t BOOT_SIZE        = 128 * KB;

constexpr uint32_t EEPROM_SIZE      = 4 * KB;
constexpr uint32_t EEPROM_BASE      = FLASH_BASE + FLASH_SIZE - EEPROM_SIZE;

constexpr uint32_t APP_AREA         = EEPROM_BASE - (FLASH_BASE + BOOT_SIZE);

// The application image: everything between the bootloader and the settings.
constexpr uint32_t APP_BASE         = FLASH_BASE + BOOT_SIZE;
constexpr uint32_t APP_SIZE         = APP_AREA;
constexpr uint32_t PART_SIZE        = ((APP_AREA / 2) / (4 * KB)) * (4 * KB);

// ld/linker_script.ld puts a 16-byte partition table at image + 0x2ff0, so an
// image's vector table (.text start) is always at image + 0x3000.
constexpr uint32_t APP_VECTOR_OFFSET = 0x3000;

#define SYST_CSR   (*(volatile uint32_t *) 0xE000E010u)
#define SYST_RVR   (*(volatile uint32_t *) 0xE000E014u)
#define SYST_CVR   (*(volatile uint32_t *) 0xE000E018u)
#define NVIC_ICER  ((volatile uint32_t *)  0xE000E180u)
#define NVIC_ICPR  ((volatile uint32_t *)  0xE000E280u)
#define SCB_ICSR   (*(volatile uint32_t *) 0xE000ED04u)
#define SCB_VTOR   (*(volatile uint32_t *) 0xE000ED08u)

#define ICSR_PENDSVCLR (1u << 27)
#define ICSR_PENDSTCLR (1u << 25)

__attribute__((noreturn))
static inline void jumpTo(uint32_t addr) {
    const volatile uint32_t *vt = (const volatile uint32_t *)addr;
    uint32_t sp = vt[0];
    uint32_t pc = vt[1];

    noInterrupts();

    SYST_CSR = 0;
    SYST_RVR = 0;
    SYST_CVR = 0;

    for (int i = 0; i < 16; i++) {
        NVIC_ICER[i] = 0xFFFFFFFFu;
        NVIC_ICPR[i] = 0xFFFFFFFFu;
    }
    SCB_ICSR = ICSR_PENDSVCLR | ICSR_PENDSTCLR;

    SCB_VTOR = addr;

    __asm volatile (
        "dsb                \n\t"
        "isb                \n\t"
        "movs r2, #0        \n\t"
        "msr  msplim, r2    \n\t"
        "msr  psplim, r2    \n\t"
        "msr  basepri, r2   \n\t"
        "msr  control, r2   \n\t"
        "isb                \n\t"
        "msr  msp, %0       \n\t"
        "bx   %1            \n\t"
        :
        : "r" (sp), "r" (pc)
        : "r2", "memory");

    __builtin_unreachable();
}
