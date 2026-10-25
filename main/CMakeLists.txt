idf_component_register(
    SRCS 
        "main.c"
        "st7789.c"
        "encoder.c"
        "ui.c"
        "touch.c"
        "wifi_audit.c"
        "ble_audit.c"
        "ble_spoofer.c"
    INCLUDE_DIRS "."
    REQUIRES esp_driver_spi esp_driver_gpio esp_timer nvs_flash esp_wifi esp_netif esp_event bt 
)