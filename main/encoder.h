#pragma once

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

typedef enum {
    ACCION_DERECHA,
    ACCION_IZQUIERDA,
    ACCION_CLICK
} accion_encoder_t;

void encoder_start(QueueHandle_t cola_eventos);