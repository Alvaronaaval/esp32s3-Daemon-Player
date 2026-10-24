#include "st7789.h"
#include "font5x7.h"
#include <string.h>
#include <assert.h>
#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define LCD_HOST       SPI2_HOST
#define PIN_NUM_MISO   13
#define PIN_NUM_MOSI   11
#define PIN_NUM_CLK    12
#define PIN_NUM_CS     10
#define PIN_NUM_DC     9
#define PIN_NUM_RST    14

#define DMA_BUF_BYTES  4096                      // = max_transfer_sz del bus
#define DMA_BUF_PX     (DMA_BUF_BYTES / 2)

// Buffer compartido de dibujado. SOLO se debe dibujar desde UNA tarea (la de UI).
static uint16_t *s_dma_buf = NULL;

static inline uint16_t swap16(uint16_t c) { return (c >> 8) | (c << 8); }

static void lcd_cmd(spi_device_handle_t spi, uint8_t cmd) {
    gpio_set_level(PIN_NUM_DC, 0);
    spi_transaction_t t = { .length = 8, .flags = SPI_TRANS_USE_TXDATA };
    t.tx_data[0] = cmd;
    spi_device_polling_transmit(spi, &t);
}

static void lcd_data(spi_device_handle_t spi, const uint8_t *data, int len) {
    if (len <= 0) return;
    gpio_set_level(PIN_NUM_DC, 1);
    spi_transaction_t t = { .length = len * 8 };
    if (len <= 4) {
        t.flags = SPI_TRANS_USE_TXDATA;
        memcpy(t.tx_data, data, len);
    } else {
        t.tx_buffer = data;
    }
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

// Envía n píxeles (n <= DMA_BUF_PX) ya en orden de bytes del panel
static void lcd_send_pixels(spi_device_handle_t spi, const uint16_t *px, uint32_t n) {
    gpio_set_level(PIN_NUM_DC, 1);
    spi_transaction_t t = {
        .length = n * 16,
        .tx_buffer = px,
    };
    spi_device_polling_transmit(spi, &t);
}

void lcd_draw_rect_fill(spi_device_handle_t spi, uint16_t x, uint16_t y, uint16_t w, uint16_t h, uint16_t color) {
    if (x >= LCD_WIDTH || y >= LCD_HEIGHT) return;
    if (x + w > LCD_WIDTH)  w = LCD_WIDTH - x;
    if (y + h > LCD_HEIGHT) h = LCD_HEIGHT - y;
    if (w == 0 || h == 0) return;

    uint32_t total = (uint32_t)w * h;
    uint32_t n = (total < DMA_BUF_PX) ? total : DMA_BUF_PX;

    uint16_t c = swap16(color);
    for (uint32_t i = 0; i < n; i++) s_dma_buf[i] = c;

    lcd_set_window(spi, x, y, x + w - 1, y + h - 1);
    while (total > 0) {
        uint32_t chunk = (total < DMA_BUF_PX) ? total : DMA_BUF_PX;
        lcd_send_pixels(spi, s_dma_buf, chunk);
        total -= chunk;
    }
}

void lcd_fill_color(spi_device_handle_t spi, uint16_t color) {
    lcd_draw_rect_fill(spi, 0, 0, LCD_WIDTH, LCD_HEIGHT, color);
}

static void lcd_draw_char(spi_device_handle_t spi, uint16_t x, uint16_t y, char c,
                          uint16_t color, uint16_t bg, uint8_t scale) {
    const int w = 6 * scale;   // 5 columnas del glifo + 1 de separación
    const int h = 7 * scale;
    if (scale == 0 || w * h > DMA_BUF_PX) return;
    if (x + w > LCD_WIDTH || y + h > LCD_HEIGHT) return;

    const uint8_t *glyph = font5x7_obtener_glifo(c);
    uint16_t fg = swap16(color), bk = swap16(bg);

    for (int row = 0; row < 7; row++) {
        for (int col = 0; col < 6; col++) {
            uint16_t px = (col < 5 && (glyph[col] & (1 << row))) ? fg : bk;
            for (int dy = 0; dy < scale; dy++) {
                uint16_t *dst = &s_dma_buf[(row * scale + dy) * w + col * scale];
                for (int dx = 0; dx < scale; dx++) dst[dx] = px;
            }
        }
    }

    lcd_set_window(spi, x, y, x + w - 1, y + h - 1);
    lcd_send_pixels(spi, s_dma_buf, (uint32_t)w * h);
}

void lcd_draw_string(spi_device_handle_t spi, uint16_t x, uint16_t y, const char *str,
                     uint16_t color, uint16_t bg, uint8_t scale) {
    while (*str) {
        if (x + (6 * scale) > LCD_WIDTH) break;
        lcd_draw_char(spi, x, y, *str, color, bg, scale);
        x += (6 * scale);
        str++;
    }
}

void lcd_draw_bitmap16(spi_device_handle_t spi, uint16_t x, uint16_t y, const uint16_t *bmp,
                       uint8_t scale, uint16_t color, uint16_t bg) {
    const int w = 16 * scale;
    const int h = 16 * scale;
    if (scale == 0 || w * scale > DMA_BUF_PX) return;      // una banda = w * scale píxeles
    if (x + w > LCD_WIDTH || y + h > LCD_HEIGHT) return;

    uint16_t fg = swap16(color), bk = swap16(bg);

    for (int row = 0; row < 16; row++) {
        uint16_t bits = bmp[row];
        // Primera línea de la banda
        for (int col = 0; col < 16; col++) {
            uint16_t px = (bits & (0x8000 >> col)) ? fg : bk;
            for (int dx = 0; dx < scale; dx++) s_dma_buf[col * scale + dx] = px;
        }
        // Resto de líneas de la banda = copia de la primera
        for (int dy = 1; dy < scale; dy++) {
            memcpy(&s_dma_buf[dy * w], s_dma_buf, w * sizeof(uint16_t));
        }
        uint16_t y0 = y + row * scale;
        lcd_set_window(spi, x, y0, x + w - 1, y0 + scale - 1);
        lcd_send_pixels(spi, s_dma_buf, (uint32_t)w * scale);
    }
}

spi_device_handle_t st7789_init(void) {
    s_dma_buf = heap_caps_malloc(DMA_BUF_BYTES, MALLOC_CAP_DMA);
    assert(s_dma_buf != NULL);

    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << PIN_NUM_DC) | (1ULL << PIN_NUM_RST),
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_ERROR_CHECK(gpio_config(&io_conf));

    spi_bus_config_t buscfg = {
        .miso_io_num = PIN_NUM_MISO,
        .mosi_io_num = PIN_NUM_MOSI,
        .sclk_io_num = PIN_NUM_CLK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = DMA_BUF_BYTES,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(LCD_HOST, &buscfg, SPI_DMA_CH_AUTO));

    spi_device_handle_t spi;
    spi_device_interface_config_t devcfg = {
        .clock_speed_hz = 20 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = PIN_NUM_CS,
        .queue_size = 7,
    };
    ESP_ERROR_CHECK(spi_bus_add_device(LCD_HOST, &devcfg, &spi));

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
    const uint8_t madctl[] = { 0x48 };     // Quita espejo horizontal
    lcd_data(spi, madctl, 1);

    lcd_cmd(spi, 0x29); // Display ON
    vTaskDelay(pdMS_TO_TICKS(50));

    return spi;
}