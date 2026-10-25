#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_log.h"

#include "st7789.h"
#include "encoder.h"
#include "touch.h"
#include "wifi_audit.h"
#include "ble_audit.h"
#include "ui.h"
#include "nvs_flash.h"
#include "esp_err.h"

static const char *TAG = "MAIN";

static void nvs_init_una_vez(void) {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

void app_main(void) {
    ESP_LOGI(TAG, "Iniciando sistema modular...");

    nvs_init_una_vez();   
    ble_audit_init();

    QueueHandle_t cola_acciones = xQueueCreate(10, sizeof(accion_encoder_t));

    spi_device_handle_t spi = st7789_init();
    touch_init(); // Registra el XPT2046 en el bus SPI
    encoder_start(cola_acciones);
    wifi_audit_init(); // Prepara NVS y la radio Wi-Fi

    ui_start(spi, cola_acciones);
}