#include "ui.h"
#include "touch.h"
#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define TOUCH_PIN_IRQ 2

typedef enum {
    ESTADO_MENU_PRINCIPAL,
    ESTADO_EJECUTANDO,
    ESTADO_SUBMENU_TACTIL,
    ESTADO_TEST_DIBUJO,
    ESTADO_CALIBRACION
} estado_ui_t;

typedef struct {
    const char *titulo;
    uint16_t color_acento;
} item_menu_t;

#define TOTAL_PRINCIPAL 4
static const item_menu_t menu_principal[TOTAL_PRINCIPAL] = {
    { "1. ESCANEO RED",   COLOR_CYAN },
    { "2. AUDITORIA BLE",  COLOR_MAGENTA },
    { "3. MONITOR SPI",    COLOR_VERDE },
    { "4. MODO TACTIL",    COLOR_AMARILLO }
};

#define TOTAL_SUBMENU 3
static const item_menu_t submenu_tactil[TOTAL_SUBMENU] = {
    { "1. DIBUJAR",       COLOR_CYAN },
    { "2. CALIBRAR",      COLOR_AMARILLO },
    { "3. VOLVER",        COLOR_GRIS_CLARO }
};

#define ITEM_X        15
#define ITEM_W        210
#define ITEM_H        48
#define ITEM_GAP      12
#define PRIMER_ITEM_Y 58

static spi_device_handle_t s_spi;
static QueueHandle_t s_cola;

static void dibujar_cabecera(const char *titulo, uint16_t color_linea) {
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 45, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 43, LCD_WIDTH, 2, color_linea);
    lcd_draw_string(s_spi, 42, 15, titulo, COLOR_BLANCO, COLOR_GRIS_OSC, 2);
}

static void dibujar_tarjeta(const item_menu_t *items, int index, bool seleccionada) {
    uint16_t y = PRIMER_ITEM_Y + (index * (ITEM_H + ITEM_GAP));
    uint16_t bg_color     = seleccionada ? COLOR_GRIS_OSC : COLOR_NEGRO;
    uint16_t border_color = seleccionada ? items[index].color_acento : COLOR_GRIS_OSC;
    uint16_t text_color   = seleccionada ? COLOR_BLANCO : COLOR_GRIS_CLARO;

    lcd_draw_rect_fill(s_spi, ITEM_X, y, ITEM_W, ITEM_H, bg_color);

    uint16_t barra_ancho = seleccionada ? 8 : 3;
    lcd_draw_rect_fill(s_spi, ITEM_X, y, barra_ancho, ITEM_H, border_color);

    if (seleccionada) {
        lcd_draw_rect_fill(s_spi, ITEM_X, y, ITEM_W, 2, border_color);
        lcd_draw_rect_fill(s_spi, ITEM_X, y + ITEM_H - 2, ITEM_W, 2, border_color);
        lcd_draw_rect_fill(s_spi, ITEM_X + ITEM_W - 2, y, 2, ITEM_H, border_color);
    } else {
        lcd_draw_rect_fill(s_spi, ITEM_X + barra_ancho, y, ITEM_W - barra_ancho, 2, COLOR_NEGRO);
        lcd_draw_rect_fill(s_spi, ITEM_X + barra_ancho, y + ITEM_H - 2, ITEM_W - barra_ancho, 2, COLOR_NEGRO);
        lcd_draw_rect_fill(s_spi, ITEM_X + ITEM_W - 2, y, 2, ITEM_H, COLOR_NEGRO);
    }

    lcd_draw_string(s_spi, ITEM_X + 20, y + 17, items[index].titulo, text_color, bg_color, 2);
}

static void render_menu_completo(const item_menu_t *items, int total, int seleccionado, const char *cabecera, uint16_t color) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera(cabecera, color);
    for (int i = 0; i < total; i++) {
        dibujar_tarjeta(items, i, (i == seleccionado));
    }
}

static void mostrar_pantalla_ejecucion(int index) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 45, menu_principal[index].color_acento);
    lcd_draw_string(s_spi, 50, 15, "MODO ACTIVO", COLOR_NEGRO, menu_principal[index].color_acento, 2);

    lcd_draw_string(s_spi, 20, 120, "EJECUTANDO:", COLOR_GRIS_CLARO, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 20, 155, menu_principal[index].titulo, menu_principal[index].color_acento, COLOR_NEGRO, 2);

    lcd_draw_string(s_spi, 25, 260, "CLICK PARA SALIR", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
}

static void mostrar_pantalla_dibujo(void) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 33, LCD_WIDTH, 2, COLOR_CYAN);
    lcd_draw_string(s_spi, 15, 10, "LIENZO DE PRUEBA", COLOR_CYAN, COLOR_GRIS_OSC, 2);
    lcd_draw_string(s_spi, 25, 300, "CLICK PARA SALIR", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
}

static void dibujar_diana(uint16_t cx, uint16_t cy, uint16_t color) {
    // Cruz centrada de 15x15 px
    lcd_draw_rect_fill(s_spi, cx - 7, cy - 1, 15, 3, color);
    lcd_draw_rect_fill(s_spi, cx - 1, cy - 7, 3, 15, color);
    // Cuadrado central de 3x3
    lcd_draw_rect_fill(s_spi, cx - 1, cy - 1, 3, 3, COLOR_BLANCO);
}

// Rutina asistida de calibración
static void ejecutar_calibracion_tactil(void) {
    uint16_t raw_ax = 0, raw_ay = 0;
    uint16_t raw_bx = 0, raw_by = 0;

    // --- PASO 1: Diana Superior Izquierda ---
    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 33, LCD_WIDTH, 2, COLOR_AMARILLO);
    lcd_draw_string(s_spi, 15, 10, "CALIBRACION 1/2", COLOR_AMARILLO, COLOR_GRIS_OSC, 2);

    lcd_draw_string(s_spi, 30, 140, "TOCA EL CENTRO", COLOR_BLANCO, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 30, 165, "DE LA DIANA", COLOR_BLANCO, COLOR_NEGRO, 2);
    dibujar_diana(CAL_P1_X, CAL_P1_Y, COLOR_AMARILLO);

    // Esperar toque estable
    while (!touch_read_raw(&raw_ax, &raw_ay)) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    // Esperar a que se retire el contacto
    while (gpio_get_level(TOUCH_PIN_IRQ) == 0) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    vTaskDelay(pdMS_TO_TICKS(200));

    // --- PASO 2: Diana Inferior Derecha ---
    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 33, LCD_WIDTH, 2, COLOR_CYAN);
    lcd_draw_string(s_spi, 15, 10, "CALIBRACION 2/2", COLOR_CYAN, COLOR_GRIS_OSC, 2);

    lcd_draw_string(s_spi, 30, 140, "TOCA EL CENTRO", COLOR_BLANCO, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 30, 165, "DE LA DIANA", COLOR_BLANCO, COLOR_NEGRO, 2);
    dibujar_diana(CAL_P2_X, CAL_P2_Y, COLOR_CYAN);

    while (!touch_read_raw(&raw_bx, &raw_by)) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    while (gpio_get_level(TOUCH_PIN_IRQ) == 0) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    vTaskDelay(pdMS_TO_TICKS(200));

    // Registrar los nuevos parámetros calculados
    touch_set_calibration(raw_ax, raw_ay, raw_bx, raw_by);

    // Mensaje de éxito
    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_VERDE);
    lcd_draw_string(s_spi, 30, 10, "CALIBRADO OK", COLOR_NEGRO, COLOR_VERDE, 2);
    lcd_draw_string(s_spi, 30, 130, "DATOS GUARDADOS", COLOR_VERDE, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 25, 260, "CLICK PARA SALIR", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    // Esperar confirmación con clic del encoder para salir
    accion_encoder_t ev;
    while (1) {
        if (xQueueReceive(s_cola, &ev, portMAX_DELAY) == pdTRUE) {
            if (ev == ACCION_CLICK) break;
        }
    }
}

static void tarea_interfaz(void *pvParameters) {
    accion_encoder_t accion;
    estado_ui_t estado_actual = ESTADO_MENU_PRINCIPAL;
    int opcion_principal = 0;
    int opcion_submenu = 0;

    render_menu_completo(menu_principal, TOTAL_PRINCIPAL, opcion_principal, "AUDITOR ESP32", COLOR_CYAN);

    while (1) {
        TickType_t wait_time = (estado_actual == ESTADO_TEST_DIBUJO) ? pdMS_TO_TICKS(15) : portMAX_DELAY;

        if (xQueueReceive(s_cola, &accion, wait_time) == pdTRUE) {
            
            // --- NAVEGACIÓN MENÚ PRINCIPAL ---
            if (estado_actual == ESTADO_MENU_PRINCIPAL) {
                int ant = opcion_principal;
                if (accion == ACCION_DERECHA) {
                    opcion_principal = (opcion_principal + 1) % TOTAL_PRINCIPAL;
                } else if (accion == ACCION_IZQUIERDA) {
                    opcion_principal = (opcion_principal - 1 + TOTAL_PRINCIPAL) % TOTAL_PRINCIPAL;
                } else if (accion == ACCION_CLICK) {
                    if (opcion_principal == 3) { // Opción 4: Modo Táctil
                        estado_actual = ESTADO_SUBMENU_TACTIL;
                        opcion_submenu = 0;
                        render_menu_completo(submenu_tactil, TOTAL_SUBMENU, opcion_submenu, "SUBMENU TACTIL", COLOR_AMARILLO);
                    } else {
                        estado_actual = ESTADO_EJECUTANDO;
                        mostrar_pantalla_ejecucion(opcion_principal);
                    }
                    continue;
                }

                if (ant != opcion_principal) {
                    dibujar_tarjeta(menu_principal, ant, false);
                    dibujar_tarjeta(menu_principal, opcion_principal, true);
                }

            // --- NAVEGACIÓN SUBMENÚ TÁCTIL ---
            } else if (estado_actual == ESTADO_SUBMENU_TACTIL) {
                int ant_sub = opcion_submenu;
                if (accion == ACCION_DERECHA) {
                    opcion_submenu = (opcion_submenu + 1) % TOTAL_SUBMENU;
                } else if (accion == ACCION_IZQUIERDA) {
                    opcion_submenu = (opcion_submenu - 1 + TOTAL_SUBMENU) % TOTAL_SUBMENU;
                } else if (accion == ACCION_CLICK) {
                    if (opcion_submenu == 0) { // 1. DIBUJAR
                        estado_actual = ESTADO_TEST_DIBUJO;
                        mostrar_pantalla_dibujo();
                    } else if (opcion_submenu == 1) { // 2. CALIBRAR
                        estado_actual = ESTADO_CALIBRACION;
                        ejecutar_calibracion_tactil();
                        // Al terminar la calibración, vuelve al submenú
                        estado_actual = ESTADO_SUBMENU_TACTIL;
                        render_menu_completo(submenu_tactil, TOTAL_SUBMENU, opcion_submenu, "SUBMENU TACTIL", COLOR_AMARILLO);
                    } else if (opcion_submenu == 2) { // 3. VOLVER
                        estado_actual = ESTADO_MENU_PRINCIPAL;
                        render_menu_completo(menu_principal, TOTAL_PRINCIPAL, opcion_principal, "AUDITOR ESP32", COLOR_CYAN);
                    }
                    continue;
                }

                if (ant_sub != opcion_submenu) {
                    dibujar_tarjeta(submenu_tactil, ant_sub, false);
                    dibujar_tarjeta(submenu_tactil, opcion_submenu, true);
                }

            // --- SALIDA DESDE MODO DIBUJO O EJECUCIÓN ---
            } else if (estado_actual == ESTADO_EJECUTANDO) {
                if (accion == ACCION_CLICK) {
                    estado_actual = ESTADO_MENU_PRINCIPAL;
                    render_menu_completo(menu_principal, TOTAL_PRINCIPAL, opcion_principal, "AUDITOR ESP32", COLOR_CYAN);
                }
            } else if (estado_actual == ESTADO_TEST_DIBUJO) {
                if (accion == ACCION_CLICK) {
                    estado_actual = ESTADO_SUBMENU_TACTIL;
                    render_menu_completo(submenu_tactil, TOTAL_SUBMENU, opcion_submenu, "SUBMENU TACTIL", COLOR_AMARILLO);
                }
            }
        }

        // Bucle de dibujo interactivo
        if (estado_actual == ESTADO_TEST_DIBUJO) {
            uint16_t tx = 0, ty = 0;
            if (touch_read(&tx, &ty)) {
                if (ty > 36 && ty < 295) {
                    uint16_t px = (tx >= 2) ? (tx - 2) : 0;
                    uint16_t py = (ty >= 2) ? (ty - 2) : 0;
                    lcd_draw_rect_fill(s_spi, px, py, 5, 5, COLOR_CYAN);
                }
            }
        }
    }
}

void ui_start(spi_device_handle_t spi, QueueHandle_t cola_eventos) {
    s_spi = spi;
    s_cola = cola_eventos;
    xTaskCreate(tarea_interfaz, "UI_Task", 4096, NULL, 2, NULL);
}