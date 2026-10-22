#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "driver/spi_master.h"
#include "driver/gpio.h"
#include "esp_log.h"

// --- PINES PANTALLA ST7789 ---
#define LCD_HOST       SPI2_HOST
#define PIN_NUM_MISO   -1
#define PIN_NUM_MOSI   11
#define PIN_NUM_CLK    12
#define PIN_NUM_CS     10
#define PIN_NUM_DC     9
#define PIN_NUM_RST    14

#define LCD_WIDTH      240
#define LCD_HEIGHT     320

// --- PINES ENCODER EC11 ---
#define ENCODER_CLK    6
#define ENCODER_DT     7
#define ENCODER_SW     5

// --- COLORES RGB565 ---
#define COLOR_NEGRO      0x0000
#define COLOR_BLANCO     0xFFFF
#define COLOR_GRIS_OSC   0x18E3
#define COLOR_GRIS_CLARO 0x7BEF
#define COLOR_CYAN       0x07FF
#define COLOR_VERDE      0x07E0
#define COLOR_ROJO       0xF800
#define COLOR_MAGENTA    0xF81F

static const char *TAG __attribute__((unused)) = "MENU_SYSTEM";

typedef enum {
    ACCION_DERECHA,
    ACCION_IZQUIERDA,
    ACCION_CLICK
} accion_encoder_t;

typedef enum {
    ESTADO_MENU,
    ESTADO_EJECUTANDO
} estado_ui_t;

typedef struct {
    const char *titulo;
    uint16_t color_acento;
} item_menu_t;

#define TOTAL_OPCIONES 3
static const item_menu_t menu_items[TOTAL_OPCIONES] __attribute__((unused)) = {
    { "1. ESCANEO RED",   COLOR_CYAN },
    { "2. AUDITORIA BLE",  COLOR_MAGENTA },
    { "3. MONITOR SPI",    COLOR_VERDE }
};

static QueueHandle_t cola_acciones = NULL;

// ====================================================================
// DRIVER ST7789
// ====================================================================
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

static void lcd_init(spi_device_handle_t spi) {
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

    // 0x48 quita el efecto espejo horizontal
    lcd_cmd(spi, 0x36);
    const uint8_t madctl[] = { 0x48 }; 
    lcd_data(spi, madctl, 1);

    lcd_cmd(spi, 0x29); // Display ON
    vTaskDelay(pdMS_TO_TICKS(50));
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

static void lcd_draw_rect_fill(spi_device_handle_t spi, uint16_t x, uint16_t y, uint16_t w, uint16_t h, uint16_t color) {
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

static void lcd_fill_color(spi_device_handle_t spi, uint16_t color) {
    lcd_draw_rect_fill(spi, 0, 0, LCD_WIDTH, LCD_HEIGHT, color);
}

// ====================================================================
// FUENTE BÁSICA
// ====================================================================
static const uint8_t* obtener_glifo(char c) {
    static const uint8_t g_space[] = { 0x00, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t g_dot[]   = { 0x00, 0x60, 0x60, 0x00, 0x00 };
    static const uint8_t g_colon[] = { 0x00, 0x36, 0x36, 0x00, 0x00 };
    static const uint8_t g_1[]     = { 0x00, 0x42, 0x7F, 0x40, 0x00 };
    static const uint8_t g_2[]     = { 0x42, 0x61, 0x51, 0x49, 0x46 };
    static const uint8_t g_3[]     = { 0x21, 0x41, 0x45, 0x4B, 0x31 };
    static const uint8_t g_A[]     = { 0x7C, 0x12, 0x11, 0x12, 0x7C };
    static const uint8_t g_B[]     = { 0x7F, 0x49, 0x49, 0x49, 0x36 };
    static const uint8_t g_C[]     = { 0x3E, 0x41, 0x41, 0x41, 0x22 };
    static const uint8_t g_D[]     = { 0x7F, 0x41, 0x41, 0x22, 0x1C };
    static const uint8_t g_E[]     = { 0x7F, 0x49, 0x49, 0x49, 0x41 };
    static const uint8_t g_I[]     = { 0x00, 0x41, 0x7F, 0x41, 0x00 };
    static const uint8_t g_J[]     = { 0x20, 0x40, 0x41, 0x3F, 0x01 };
    static const uint8_t g_K[]     = { 0x7F, 0x08, 0x14, 0x22, 0x41 };
    static const uint8_t g_L[]     = { 0x7F, 0x40, 0x40, 0x40, 0x40 };
    static const uint8_t g_M[]     = { 0x7F, 0x02, 0x0C, 0x02, 0x7F };
    static const uint8_t g_N[]     = { 0x7F, 0x04, 0x08, 0x10, 0x7F };
    static const uint8_t g_O[]     = { 0x3E, 0x41, 0x41, 0x41, 0x3E };
    static const uint8_t g_P[]     = { 0x7F, 0x09, 0x09, 0x09, 0x06 };
    static const uint8_t g_R[]     = { 0x7F, 0x09, 0x19, 0x29, 0x46 };
    static const uint8_t g_S[]     = { 0x46, 0x49, 0x49, 0x49, 0x31 };
    static const uint8_t g_T[]     = { 0x01, 0x01, 0x7F, 0x01, 0x01 };
    static const uint8_t g_U[]     = { 0x3F, 0x40, 0x40, 0x40, 0x3F };

    switch (c) {
        case ' ': return g_space;
        case '.': return g_dot;
        case ':': return g_colon;
        case '1': return g_1;
        case '2': return g_2;
        case '3': return g_3;
        case 'A': return g_A;
        case 'B': return g_B;
        case 'C': return g_C;
        case 'D': return g_D;
        case 'E': return g_E;
        case 'I': return g_I;
        case 'J': return g_J;
        case 'K': return g_K;
        case 'L': return g_L;
        case 'M': return g_M;
        case 'N': return g_N;
        case 'O': return g_O;
        case 'P': return g_P;
        case 'R': return g_R;
        case 'S': return g_S;
        case 'T': return g_T;
        case 'U': return g_U;
        default:  return g_space;
    }
}

static void lcd_draw_char(spi_device_handle_t spi, uint16_t x, uint16_t y, char c, uint16_t color, uint16_t bg, uint8_t scale) {
    const uint8_t *glyph = obtener_glifo(c);

    for (int col = 0; col < 5; col++) {
        uint8_t line = glyph[col];
        for (int row = 0; row < 7; row++) {
            uint16_t px = (line & (1 << row)) ? color : bg;
            lcd_draw_rect_fill(spi, x + (col * scale), y + (row * scale), scale, scale, px);
        }
    }
    lcd_draw_rect_fill(spi, x + (5 * scale), y, scale, 7 * scale, bg);
}

static void lcd_draw_string(spi_device_handle_t spi, uint16_t x, uint16_t y, const char *str, uint16_t color, uint16_t bg, uint8_t scale) {
    while (*str) {
        if (x + (6 * scale) > LCD_WIDTH) break;
        lcd_draw_char(spi, x, y, *str, color, bg, scale);
        x += (6 * scale);
        str++;
    }
}

// ====================================================================
// ELEMENTOS DEL MENÚ
// ====================================================================
#define ITEM_X        15
#define ITEM_W        210
#define ITEM_H        55
#define ITEM_GAP      15
#define PRIMER_ITEM_Y 70

static void dibujar_cabecera(spi_device_handle_t spi) {
    lcd_draw_rect_fill(spi, 0, 0, LCD_WIDTH, 45, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(spi, 0, 43, LCD_WIDTH, 2, COLOR_CYAN);
    lcd_draw_string(spi, 42, 15, "AUDITOR ESP32", COLOR_BLANCO, COLOR_GRIS_OSC, 2);
}

static void dibujar_opcion(spi_device_handle_t spi, int index, bool seleccionada) {
    uint16_t y = PRIMER_ITEM_Y + (index * (ITEM_H + ITEM_GAP));
    uint16_t bg_color     = seleccionada ? COLOR_GRIS_OSC : COLOR_NEGRO;
    uint16_t border_color = seleccionada ? menu_items[index].color_acento : COLOR_GRIS_OSC;
    uint16_t text_color   = seleccionada ? COLOR_BLANCO : COLOR_GRIS_CLARO;

    lcd_draw_rect_fill(spi, ITEM_X, y, ITEM_W, ITEM_H, bg_color);

    uint16_t barra_ancho = seleccionada ? 8 : 3;
    lcd_draw_rect_fill(spi, ITEM_X, y, barra_ancho, ITEM_H, border_color);

    if (seleccionada) {
        lcd_draw_rect_fill(spi, ITEM_X, y, ITEM_W, 2, border_color);
        lcd_draw_rect_fill(spi, ITEM_X, y + ITEM_H - 2, ITEM_W, 2, border_color);
        lcd_draw_rect_fill(spi, ITEM_X + ITEM_W - 2, y, 2, ITEM_H, border_color);
    } else {
        lcd_draw_rect_fill(spi, ITEM_X + barra_ancho, y, ITEM_W - barra_ancho, 2, COLOR_NEGRO);
        lcd_draw_rect_fill(spi, ITEM_X + barra_ancho, y + ITEM_H - 2, ITEM_W - barra_ancho, 2, COLOR_NEGRO);
        lcd_draw_rect_fill(spi, ITEM_X + ITEM_W - 2, y, 2, ITEM_H, COLOR_NEGRO);
    }

    lcd_draw_string(spi, ITEM_X + 20, y + 20, menu_items[index].titulo, text_color, bg_color, 2);
}

static void mostrar_pantalla_ejecucion(spi_device_handle_t spi, int index) {
    lcd_fill_color(spi, COLOR_NEGRO);
    lcd_draw_rect_fill(spi, 0, 0, LCD_WIDTH, 45, menu_items[index].color_acento);
    lcd_draw_string(spi, 50, 15, "MODO ACTIVO", COLOR_NEGRO, menu_items[index].color_acento, 2);

    lcd_draw_string(spi, 20, 120, "EJECUTANDO:", COLOR_GRIS_CLARO, COLOR_NEGRO, 2);
    lcd_draw_string(spi, 20, 155, menu_items[index].titulo, menu_items[index].color_acento, COLOR_NEGRO, 2);

    lcd_draw_string(spi, 25, 260, "CLICK PARA SALIR", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
}

// ====================================================================
// ISR Y TAREAS FREERTOS
// ====================================================================
static void IRAM_ATTR encoder_isr_handler(void* arg) {
    static uint32_t ultimo_disparo = 0;
    uint32_t ahora = xTaskGetTickCountFromISR();

    if (ahora - ultimo_disparo > 5) {
        ultimo_disparo = ahora;
        int clk = gpio_get_level(ENCODER_CLK);
        int dt  = gpio_get_level(ENCODER_DT);

        accion_encoder_t accion = (dt != clk) ? ACCION_DERECHA : ACCION_IZQUIERDA;
        BaseType_t xHigherPriorityTaskWoken = pdFALSE;
        xQueueSendFromISR(cola_acciones, &accion, &xHigherPriorityTaskWoken);
        if (xHigherPriorityTaskWoken) portYIELD_FROM_ISR();
    }
}

void tarea_boton(void *pvParameters) {
    while (1) {
        if (gpio_get_level(ENCODER_SW) == 0) {
            vTaskDelay(pdMS_TO_TICKS(50));
            if (gpio_get_level(ENCODER_SW) == 0) {
                accion_encoder_t accion = ACCION_CLICK;
                xQueueSend(cola_acciones, &accion, 0);

                while (gpio_get_level(ENCODER_SW) == 0) {
                    vTaskDelay(pdMS_TO_TICKS(20));
                }
            }
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

void tarea_interfaz(void *pvParameters) {
    spi_device_handle_t spi = (spi_device_handle_t) pvParameters;
    accion_encoder_t accion;

    estado_ui_t estado_actual = ESTADO_MENU;
    int opcion_seleccionada = 0;

    lcd_fill_color(spi, COLOR_NEGRO);
    dibujar_cabecera(spi);
    for (int i = 0; i < TOTAL_OPCIONES; i++) {
        dibujar_opcion(spi, i, (i == opcion_seleccionada));
    }

    while (1) {
        if (xQueueReceive(cola_acciones, &accion, portMAX_DELAY) == pdTRUE) {
            
            if (estado_actual == ESTADO_MENU) {
                int opcion_anterior = opcion_seleccionada;

                if (accion == ACCION_DERECHA) {
                    opcion_seleccionada = (opcion_seleccionada + 1) % TOTAL_OPCIONES;
                } else if (accion == ACCION_IZQUIERDA) {
                    opcion_seleccionada = (opcion_seleccionada - 1 + TOTAL_OPCIONES) % TOTAL_OPCIONES;
                } else if (accion == ACCION_CLICK) {
                    estado_actual = ESTADO_EJECUTANDO;
                    mostrar_pantalla_ejecucion(spi, opcion_seleccionada);
                    continue;
                }

                if (opcion_anterior != opcion_seleccionada) {
                    dibujar_opcion(spi, opcion_anterior, false);
                    dibujar_opcion(spi, opcion_seleccionada, true);
                }

            } else if (estado_actual == ESTADO_EJECUTANDO) {
                if (accion == ACCION_CLICK) {
                    estado_actual = ESTADO_MENU;
                    lcd_fill_color(spi, COLOR_NEGRO);
                    dibujar_cabecera(spi);
                    for (int i = 0; i < TOTAL_OPCIONES; i++) {
                        dibujar_opcion(spi, i, (i == opcion_seleccionada));
                    }
                }
            }
        }
    }
}

// ====================================================================
// PROGRAMA PRINCIPAL
// ====================================================================
void app_main(void) {
    ESP_LOGI(TAG, "Iniciando sistema del dispositivo auditor...");

    gpio_reset_pin(ENCODER_SW);
    gpio_set_direction(ENCODER_SW, GPIO_MODE_INPUT);
    gpio_set_pull_mode(ENCODER_SW, GPIO_PULLUP_ONLY);

    gpio_config_t enc_conf = {
        .pin_bit_mask = (1ULL << ENCODER_CLK) | (1ULL << ENCODER_DT),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .intr_type = GPIO_INTR_NEGEDGE,
    };
    gpio_config(&enc_conf);

    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << PIN_NUM_DC) | (1ULL << PIN_NUM_RST),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&io_conf);

    spi_bus_config_t buscfg = {
        .miso_io_num = PIN_NUM_MISO,
        .mosi_io_num = PIN_NUM_MOSI,
        .sclk_io_num = PIN_NUM_CLK,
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

    lcd_init(spi);

    cola_acciones = xQueueCreate(10, sizeof(accion_encoder_t));

    gpio_install_isr_service(0);
    gpio_isr_handler_add(ENCODER_CLK, encoder_isr_handler, NULL);

    xTaskCreate(tarea_interfaz, "UI_Task", 4096, (void*)spi, 2, NULL);
    xTaskCreate(tarea_boton, "Btn_Task", 2048, NULL, 1, NULL);
}