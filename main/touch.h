#pragma once

#include <stdint.h>
#include <stdbool.h>

#define TOUCH_PIN_IRQ 2

#define CAL_P1_X 30
#define CAL_P1_Y 30
#define CAL_P2_X 210
#define CAL_P2_Y 290

void touch_init(void);

// true mientras haya un dedo sobre la pantalla (línea IRQ a nivel bajo)
bool touch_pressed(void);

// Lectura de valores brutos del ADC con promediado (sin mapear)
bool touch_read_raw(uint16_t *raw_x, uint16_t *raw_y);

// Lectura calibrada a coordenadas de pantalla (0 a 239, 0 a 319)
bool touch_read(uint16_t *x, uint16_t *y);

// Aplica la calibración en RAM y la guarda en NVS. Devuelve false si falla el guardado.
bool touch_set_calibration(uint16_t ax, uint16_t ay, uint16_t bx, uint16_t by);