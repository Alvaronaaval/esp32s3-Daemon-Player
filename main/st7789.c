#include "st7789.h"
#include "font5x7.h"
#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define LCD_HOST       SPI2_HOST
#define PIN_NUM_MISO   13
#define PIN_NUM_MOSI   11
#define PIN_NUM_CLK    12
#define PIN_NUM_CS     10
#define PIN_NUM_DC     9
#define PIN_NUM_RST    14

static void lcd_cmd(spi_device_handle_t spi, const uint8_t cmd) {
    gpio_set_level(PIN_NUM_DC, 0);
    spi_transaction_t t = { .length = 8, .tx_buffer = &cmd };
    spi_device_polling_transmit(spi, &t);
}

static void lcd_data(spi_device_handle_t spi, const uint8_t *data, int len) {
    if (len == 0) return;
    gpio_set_level(PIN_NUM_DC, 1);
    spi_transaction_t t = { .length = len * 8, .tx_buffer = data };
    spi_device_polling_transmit(spi, &t);
}

static void lcd_set_window(spi_device_handle_t spi, uint16_t x0, uint16_t y0, uint16_t x1, uint16_t y1) {
    lcd_cmd(spi, 0x2A);
    uint8_t data_x[] = { x0 >> 8, x0 & 0xFF, x1 >> 8, x1 & 0xFF };
    lcd_data(spi, data_x, 4);

    lcd_cmd(spi, 0x2B);
    uint8_t data_y[] = { y0 >> 8, y0 & 0xFF, y1 >> 8, y1 & 0xFF };
    lcd_data(spi, data_y, 4);
    lcd_cmd(spi, 0x2C);
}

void lcd_draw_rect_fill(spi_device_handle_t spi, uint16_t x, uint16_t y, uint16_t w, uint16_t h, uint16_t color) {
    if (x >= LCD_WIDTH || y >= LCD_HEIGHT) return;
    if (x + w > LCD_WIDTH)  w = LCD_WIDTH - x;
    if (y + h > LCD_HEIGHT) h = LCD_HEIGHT - y;
    if (w == 0 || h == 0) return;

    lcd_set_window(spi, x, y, x + w - 1, y + h - 1);
    uint16_t swapped = (color >> 8) | (color << 8);

    uint16_t line[LCD_WIDTH];
    for (int i = 0; i < w; i++) line[i] = swapped;

    gpio_set_level(PIN_NUM_DC, 1);
    for (int i = 0; i < h; i++) {
        spi_transaction_t t = {
            .length = w * 16,
            .tx_buffer = line,
        };
        spi_device_polling_transmit(spi, &t);
    }
}

void lcd_fill_color(spi_device_handle_t spi, uint16_t color) {
    lcd_draw_rect_fill(spi, 0, 0, LCD_WIDTH, LCD_HEIGHT, color);
}

static void lcd_draw_char(spi_device_handle_t spi, uint16_t x, uint16_t y, char c, uint16_t color, uint16_t bg, uint8_t scale) {
    const uint8_t *glyph = font5x7_obtener_glifo(c);

    for (int col = 0; col < 5; col++) {
        uint8_t line = glyph[col];
        for (int row = 0; row < 7; row++) {
            uint16_t px = (line & (1 << row)) ? color : bg;
            lcd_draw_rect_fill(spi, x + (col * scale), y + (row * scale), scale, scale, px);
        }
    }
    lcd_draw_rect_fill(spi, x + (5 * scale), y, scale, 7 * scale, bg);
}

void lcd_draw_string(spi_device_handle_t spi, uint16_t x, uint16_t y, const char *str, uint16_t color, uint16_t bg, uint8_t scale) {
    while (*str) {
        if (x + (6 * scale) > LCD_WIDTH) break;
        lcd_draw_char(spi, x, y, *str, color, bg, scale);
        x += (6 * scale);
        str++;
    }
}

spi_device_handle_t st7789_init(void) {
    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << PIN_NUM_DC) | (1ULL << PIN_NUM_RST),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&io_conf);

    spi_bus_config_t buscfg = {
        .miso_io_num = PIN_NUM_MISO,
        .mosi_io_num = PIN_NUM_MOSI,
        .sclk_io_num = PIN_NUM_CLK,
        .quadwp_io_num = -1, 
        .quadhd_io_num = -1, 
        .max_transfer_sz = 4096,
    };
    spi_bus_initialize(LCD_HOST, &buscfg, SPI_DMA_CH_AUTO);

    spi_device_handle_t spi;
    spi_device_interface_config_t devcfg = {
        .clock_speed_hz = 20 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = PIN_NUM_CS,
        .queue_size = 7,
    };
    spi_bus_add_device(LCD_HOST, &devcfg, &spi);

    // Secuencia física de encendido
    gpio_set_level(PIN_NUM_RST, 0);
    vTaskDelay(pdMS_TO_TICKS(100));
    gpio_set_level(PIN_NUM_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(100));

    lcd_cmd(spi, 0x01); // Software Reset
    vTaskDelay(pdMS_TO_TICKS(150));
    lcd_cmd(spi, 0x11); // Sleep Out
    vTaskDelay(pdMS_TO_TICKS(120));

    lcd_cmd(spi, 0x3A);
    const uint8_t color_mode[] = { 0x55 }; // RGB565
    lcd_data(spi, color_mode, 1);

    lcd_cmd(spi, 0x36);
    const uint8_t madctl[] = { 0x48 }; // Quita espejo horizontal
    lcd_data(spi, madctl, 1);

    lcd_cmd(spi, 0x29); // Display ON
    vTaskDelay(pdMS_TO_TICKS(50));

    return spi;
}