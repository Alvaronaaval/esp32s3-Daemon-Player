#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_psram.h"
#include "esp_flash.h"

void app_main(void)
{
    printf("\n=========================================\n");
    printf("   ESP32-S3 N16R8: TEST DE MEMORIA       \n");
    printf("=========================================\n");

    // 1. Comprobacion de Flash
    uint32_t flash_size = 0;
    esp_flash_get_size(NULL, &flash_size);
    printf("Flash configurada: %lu MB\n", flash_size / (1024 * 1024));

    // 2. Comprobacion de PSRAM
    if (esp_psram_is_initialized()) {
        size_t psram_size = esp_psram_get_size();
        printf("PSRAM detectada y activa: %d MB\n", (int)(psram_size / (1024 * 1024)));
    } else {
        printf("AVISO: La PSRAM no esta inicializada en sdkconfig.\n");
    }

    // 3. Memoria libre
    printf("RAM interna libre: %lu bytes\n", esp_get_free_internal_heap_size());
    printf("=========================================\n\n");

    while (1) {
        printf("Sistema operativo en ejecucion... Latido OK\n");
        vTaskDelay(pdMS_TO_TICKS(3000));
    }
}