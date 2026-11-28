#include "encoder.h"
#include <stdbool.h>
#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/task.h"

#define ENCODER_CLK    6
#define ENCODER_DT     7
#define ENCODER_SW     5

// Tiempo mínimo entre pasos emitidos. Si aún se "vuelve loco": súbelo (40000-60000).
// Si pierdes demasiados giros reales: bájalo (15000).
#define ENCODER_MIN_STEP_US  25000

// Tiempo manteniendo el botón para que cuente como pulsación larga ("atrás")
#define ENCODER_LONG_PRESS_MS  700

// Estados del decodificador (tabla de transiciones de cuadratura, paso completo)
#define R_START      0x0
#define R_CW_FINAL   0x1
#define R_CW_BEGIN   0x2
#define R_CW_NEXT    0x3
#define R_CCW_BEGIN  0x4
#define R_CCW_FINAL  0x5
#define R_CCW_NEXT   0x6

#define DIR_NONE     0x00
#define DIR_CW       0x10
#define DIR_CCW      0x20

// Índice de columna = (CLK << 1) | DT
static DRAM_ATTR const uint8_t s_tabla[7][4] = {
    /* R_START     */ { R_START,    R_CW_BEGIN,  R_CCW_BEGIN, R_START },
    /* R_CW_FINAL  */ { R_CW_NEXT,  R_START,     R_CW_FINAL,  R_START | DIR_CW },
    /* R_CW_BEGIN  */ { R_CW_NEXT,  R_CW_BEGIN,  R_START,     R_START },
    /* R_CW_NEXT   */ { R_CW_NEXT,  R_CW_BEGIN,  R_CW_FINAL,  R_START },
    /* R_CCW_BEGIN */ { R_CCW_NEXT, R_START,     R_CCW_BEGIN, R_START },
    /* R_CCW_FINAL */ { R_CCW_NEXT, R_CCW_FINAL, R_START,     R_START | DIR_CCW },
    /* R_CCW_NEXT  */ { R_CCW_NEXT, R_CCW_FINAL, R_CCW_BEGIN, R_START },
};

static const char *TAG = "ENCODER";
static QueueHandle_t s_cola_acciones = NULL;

static void IRAM_ATTR encoder_isr_handler(void *arg) {
    static uint8_t estado = R_START;
    static int64_t ultimo_us = 0;

    uint8_t clk = gpio_get_level(ENCODER_CLK);
    uint8_t dt  = gpio_get_level(ENCODER_DT);

    estado = s_tabla[estado & 0x0F][(clk << 1) | dt];
    uint8_t dir = estado & 0x30;
    if (dir == DIR_NONE) return;

    // Paso completo detectado: limitar velocidad
    int64_t ahora = esp_timer_get_time();
    if (ahora - ultimo_us < ENCODER_MIN_STEP_US) return;
    ultimo_us = ahora;

    accion_encoder_t accion = (dir == DIR_CW) ? ACCION_DERECHA : ACCION_IZQUIERDA;

    BaseType_t xHigherPriorityTaskWoken = pdFALSE;
    xQueueSendFromISR(s_cola_acciones, &accion, &xHigherPriorityTaskWoken);
    portYIELD_FROM_ISR(xHigherPriorityTaskWoken);
}

// Click corto: se envía al SOLTAR (única forma de distinguirlo de uno largo).
// Click largo: se envía MIENTRAS se mantiene, al cumplir el tiempo, para dar
// respuesta inmediata sin esperar a soltar.
static void tarea_boton(void *pvParameters) {
    while (1) {
        if (gpio_get_level(ENCODER_SW) == 0) {
            vTaskDelay(pdMS_TO_TICKS(50));                 // Antirrebote
            if (gpio_get_level(ENCODER_SW) == 0) {
                int64_t t0 = esp_timer_get_time();
                bool largo_enviado = false;

                while (gpio_get_level(ENCODER_SW) == 0) {
                    if (!largo_enviado &&
                        (esp_timer_get_time() - t0) >= (int64_t)ENCODER_LONG_PRESS_MS * 1000) {
                        accion_encoder_t accion = ACCION_CLICK_LARGO;
                        xQueueSend(s_cola_acciones, &accion, 0);
                        largo_enviado = true;
                    }
                    vTaskDelay(pdMS_TO_TICKS(20));
                }

                if (!largo_enviado) {                      // Se soltó antes: click corto
                    accion_encoder_t accion = ACCION_CLICK;
                    xQueueSend(s_cola_acciones, &accion, 0);
                }
            }
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

void encoder_start(QueueHandle_t cola_eventos) {
    s_cola_acciones = cola_eventos;

    gpio_config_t sw_conf = {
        .pin_bit_mask = 1ULL << ENCODER_SW,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&sw_conf));

    // CLK y DT: interrupción en AMBOS flancos, el decodificador filtra los rebotes
    gpio_config_t enc_conf = {
        .pin_bit_mask = (1ULL << ENCODER_CLK) | (1ULL << ENCODER_DT),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .intr_type = GPIO_INTR_ANYEDGE,
    };
    ESP_ERROR_CHECK(gpio_config(&enc_conf));

    esp_err_t err = gpio_install_isr_service(0);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {   // INVALID_STATE = ya instalado
        ESP_ERROR_CHECK(err);
    }
    ESP_ERROR_CHECK(gpio_isr_handler_add(ENCODER_CLK, encoder_isr_handler, NULL));
    ESP_ERROR_CHECK(gpio_isr_handler_add(ENCODER_DT,  encoder_isr_handler, NULL));

    if (xTaskCreate(tarea_boton, "Btn_Task", 2048, NULL, 1, NULL) != pdPASS) {
        ESP_LOGE(TAG, "No se pudo crear la tarea del boton");
    } else {
        ESP_LOGI(TAG, "Encoder listo (CLK=%d, DT=%d, SW=%d)", ENCODER_CLK, ENCODER_DT, ENCODER_SW);
    }
}