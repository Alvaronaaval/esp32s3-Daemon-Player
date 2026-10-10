#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/spi_master.h"
#include "driver/gpio.h"
#include "esp_log.h"

#define LCD_HOST       SPI2_HOST
#define PIN_NUM_MISO   -1
#define PIN_NUM_MOSI   11
#define PIN_NUM_CLK    12
#define PIN_NUM_CS     10
#define PIN_NUM_DC     9
#define PIN_NUM_RST    14

#define LCD_WIDTH      240
#define LCD_HEIGHT     320

static spi_device_handle_t spi;

// Enviar un comando al ST7789 (DC = 0)
static void lcd_cmd(spi_device_handle_t spi, const uint8_t cmd)
{
    gpio_set_level(PIN_NUM_DC, 0);
    spi_transaction_t t = {
        .length = 8,
        .tx_buffer = &cmd,
    };
    spi_device_polling_transmit(spi, &t);
}

// Enviar datos al ST7789 (DC = 1)
static void lcd_data(spi_device_handle_t spi, const uint8_t *data, int len)
{
    if (len == 0) return;
    gpio_set_level(PIN_NUM_DC, 1);
    spi_transaction_t t = {
        .length = len * 8,
        .tx_buffer = data,
    };
    spi_device_polling_transmit(spi, &t);
}

// Secuencia de arranque del controlador ST7789
static void lcd_init(spi_device_handle_t spi)
{
    // Reset por hardware
    gpio_set_level(PIN_NUM_RST, 0);
    vTaskDelay(pdMS_TO_TICKS(100));
    gpio_set_level(PIN_NUM_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(100));

    lcd_cmd(spi, 0x01); // Software Reset
    vTaskDelay(pdMS_TO_TICKS(150));

    lcd_cmd(spi, 0x11); // Salir de Sleep Mode
    vTaskDelay(pdMS_TO_TICKS(120));

    // Formato de color: 16-bit RGB565
    lcd_cmd(spi, 0x3A);
    const uint8_t color_mode[] = { 0x55 };
    lcd_data(spi, color_mode, sizeof(color_mode));

    // Orientacion de pantalla con orden RGB/BGR corregido
    lcd_cmd(spi, 0x36);
    const uint8_t madctl[] = { 0x08 }; // El bit 3 (0x08) conmuta entre RGB y BGR
    lcd_data(spi, madctl, sizeof(madctl));

    lcd_cmd(spi, 0x29); // Encender pantalla (Display ON)
    vTaskDelay(pdMS_TO_TICKS(50));
}

// Rellenar toda la pantalla con un color uniforme (RGB565)
static void lcd_fill_color(spi_device_handle_t spi, uint16_t color)
{
    // Definir ventana de dibujo (0,0 a 239,319)
    lcd_cmd(spi, 0x2A); // Column Address Set
    uint8_t data_x[] = { 0, 0, (LCD_WIDTH - 1) >> 8, (LCD_WIDTH - 1) & 0xFF };
    lcd_data(spi, data_x, sizeof(data_x));

    lcd_cmd(spi, 0x2B); // Row Address Set
    uint8_t data_y[] = { 0, 0, (LCD_HEIGHT - 1) >> 8, (LCD_HEIGHT - 1) & 0xFF };
    lcd_data(spi, data_y, sizeof(data_y));

    lcd_cmd(spi, 0x2C); // Memory Write

    // Buffer temporal de una linea para volcar rapido por SPI
    static uint16_t line[LCD_WIDTH];
    for (int i = 0; i < LCD_WIDTH; i++) {
        // Enviar byte alto primero (Big Endian)
        line[i] = (color >> 8) | (color << 8);
    }

    gpio_set_level(PIN_NUM_DC, 1);
    for (int y = 0; y < LCD_HEIGHT; y++) {
        spi_transaction_t t = {
            .length = LCD_WIDTH * 16,
            .tx_buffer = line,
        };
        spi_device_polling_transmit(spi, &t);
    }
}

void app_main(void)
{
    printf("Iniciando bus SPI para pantalla ST7789...\n");

    // Configurar pines GPIO para DC y RST
    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << PIN_NUM_DC) | (1ULL << PIN_NUM_RST),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&io_conf);

    // Inicializar el bus SPI
    spi_bus_config_t buscfg = {
        .miso_io_num = PIN_NUM_MISO,
        .mosi_io_num = PIN_NUM_MOSI,
        .sclk_io_num = PIN_NUM_CLK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = LCD_WIDTH * 2 * sizeof(uint16_t),
    };
    spi_bus_initialize(LCD_HOST, &buscfg, SPI_DMA_CH_AUTO);

    // Configurar el dispositivo LCD en el bus
    spi_device_interface_config_t devcfg = {
        .clock_speed_hz = 20 * 1000 * 1000, // 20 MHz
        .mode = 0,                          // SPI mode 0
        .spics_io_num = PIN_NUM_CS,
        .queue_size = 7,
    };
    spi_bus_add_device(LCD_HOST, &devcfg, &spi);

    printf("Inicializando ST7789...\n");
    lcd_init(spi);
    printf("¡Pantalla lista!\n");

    while (1) {
        printf("Pintando ROJO...\n");
        lcd_fill_color(spi, 0xF800);
        vTaskDelay(pdMS_TO_TICKS(2000));

        printf("Pintando VERDE...\n");
        lcd_fill_color(spi, 0x07E0);
        vTaskDelay(pdMS_TO_TICKS(2000));

        printf("Pintando AZUL...\n");
        lcd_fill_color(spi, 0x001F);
        vTaskDelay(pdMS_TO_TICKS(2000));

        printf("Pintando NEGRO...\n");
        lcd_fill_color(spi, 0x0000);
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
}