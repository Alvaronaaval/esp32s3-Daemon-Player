#include "encoder.h"
#include "driver/gpio.h"
#include "freertos/task.h"

#define ENCODER_CLK    6
#define ENCODER_DT     7
#define ENCODER_SW     5

static QueueHandle_t s_cola_acciones = NULL;

static void IRAM_ATTR encoder_isr_handler(void* arg) {
    static uint32_t ultimo_disparo = 0;
    uint32_t ahora = xTaskGetTickCountFromISR();

    if (ahora - ultimo_disparo > 5) {
        ultimo_disparo = ahora;
        int clk = gpio_get_level(ENCODER_CLK);
        int dt  = gpio_get_level(ENCODER_DT);

        accion_encoder_t accion = (dt != clk) ? ACCION_DERECHA : ACCION_IZQUIERDA;
        BaseType_t xHigherPriorityTaskWoken = pdFALSE;
        xQueueSendFromISR(s_cola_acciones, &accion, &xHigherPriorityTaskWoken);
        if (xHigherPriorityTaskWoken) portYIELD_FROM_ISR();
    }
}

static void tarea_boton(void *pvParameters) {
    while (1) {
        if (gpio_get_level(ENCODER_SW) == 0) {
            vTaskDelay(pdMS_TO_TICKS(50));
            if (gpio_get_level(ENCODER_SW) == 0) {
                accion_encoder_t accion = ACCION_CLICK;
                xQueueSend(s_cola_acciones, &accion, 0);

                while (gpio_get_level(ENCODER_SW) == 0) {
                    vTaskDelay(pdMS_TO_TICKS(20));
                }
            }
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

void encoder_start(QueueHandle_t cola_eventos) {
    s_cola_acciones = cola_eventos;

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

    gpio_install_isr_service(0);
    gpio_isr_handler_add(ENCODER_CLK, encoder_isr_handler, NULL);

    xTaskCreate(tarea_boton, "Btn_Task", 2048, NULL, 1, NULL);
}