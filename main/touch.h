#pragma once

#include <stdint.h>
#include <stdbool.h>

#define CAL_P1_X 30
#define CAL_P1_Y 30
#define CAL_P2_X 210
#define CAL_P2_Y 290

void touch_init(void);

// Lectura de valores brutos del ADC con promediado (sin mapear)
bool touch_read_raw(uint16_t *raw_x, uint16_t *raw_y);

// Lectura calibrada a coordenadas de pantalla (0 a 240, 0 a 320)
bool touch_read(uint16_t *x, uint16_t *y);

// Establece la calibración a partir de los puntos brutos leídos en CAL_P1 y CAL_P2
void touch_set_calibration(uint16_t ax, uint16_t ay, uint16_t bx, uint16_t by);