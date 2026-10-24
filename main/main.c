#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_log.h"

#include "st7789.h"
#include "encoder.h"
#include "touch.h"
#include "wifi_audit.h"
#include "ui.h"

static const char *TAG = "MAIN";

void app_main(void) {
    ESP_LOGI(TAG, "Iniciando sistema modular...");

    QueueHandle_t cola_acciones = xQueueCreate(10, sizeof(accion_encoder_t));

    spi_device_handle_t spi = st7789_init();
    touch_init(); // Registra el XPT2046 en el bus SPI
    encoder_start(cola_acciones);
    wifi_audit_init(); // Prepara NVS y la radio Wi-Fi

    ui_start(spi, cola_acciones);
}