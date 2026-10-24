#pragma once

#include <stdint.h>
#include <stdbool.h>
#include "driver/spi_master.h"

#define LCD_WIDTH   240
#define LCD_HEIGHT  320

// Paleta de colores RGB565
#define COLOR_NEGRO      0x0000
#define COLOR_BLANCO     0xFFFF
#define COLOR_GRIS_OSC   0x18E3
#define COLOR_GRIS_CLARO 0x7BEF
#define COLOR_CYAN       0x07FF
#define COLOR_VERDE      0x07E0
#define COLOR_ROJO       0xF800
#define COLOR_MAGENTA    0xF81F
#define COLOR_AMARILLO   0xFFE0

spi_device_handle_t st7789_init(void);
void lcd_draw_rect_fill(spi_device_handle_t spi, uint16_t x, uint16_t y, uint16_t w, uint16_t h, uint16_t color);
void lcd_fill_color(spi_device_handle_t spi, uint16_t color);
void lcd_draw_string(spi_device_handle_t spi, uint16_t x, uint16_t y, const char *str, uint16_t color, uint16_t bg, uint8_t scale);
void lcd_draw_bitmap16(spi_device_handle_t spi, uint16_t x, uint16_t y, const uint16_t *bmp,
                       uint8_t scale, uint16_t color, uint16_t bg);