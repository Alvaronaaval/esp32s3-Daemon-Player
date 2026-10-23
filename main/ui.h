#pragma once

#include "st7789.h"
#include "encoder.h"

void ui_start(spi_device_handle_t spi, QueueHandle_t cola_eventos);