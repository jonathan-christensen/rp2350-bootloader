#pragma once
#include <ACAN2515.h>
#include "BootloaderSettings/BootloaderSettings.h"

// Only returns if there is no valid application
void startApplication(BootloaderSettings &settings, ACAN2515 &can);
