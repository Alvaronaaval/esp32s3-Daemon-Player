#include "touch.h"
#include <inttypes.h>
#include "driver/spi_master.h"
#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_log.h"
#include "nvs.h"

#define TOUCH_HOST      SPI2_HOST
#define TOUCH_PIN_CS    1

#define CMD_READ_X      0xD0
#define CMD_READ_Y      0x90

#define NVS_NAMESPACE   "touch_cfg"

static const char *TAG = "TOUCH";
static spi_device_handle_t s_touch_spi;

typedef struct {
    int32_t ax, ay; // Valores brutos leídos en (CAL_P1_X, CAL_P1_Y)
    int32_t bx, by; // Valores brutos leídos en (CAL_P2_X, CAL_P2_Y)
} calib_datos_t;

// Calibración por defecto (se usa si aún no hay datos guardados en NVS)
static calib_datos_t s_calib = {
    .ax = 3800, .ay = 240,
    .bx = 300,  .by = 3800,
};

// Requiere que NVS ya esté inicializado (se hace en app_main)
static void touch_cargar_calibracion_nvs(void) {
    nvs_handle_t handle;
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle) != ESP_OK) {
        ESP_LOGI(TAG, "Sin calibracion previa en NVS. Usando valores por defecto.");
        return;
    }

    int32_t ax, ay, bx, by;
    if (nvs_get_i32(handle, "ax", &ax) == ESP_OK &&
        nvs_get_i32(handle, "ay", &ay) == ESP_OK &&
        nvs_get_i32(handle, "bx", &bx) == ESP_OK &&
        nvs_get_i32(handle, "by", &by) == ESP_OK) {

        s_calib.ax = ax;
        s_calib.ay = ay;
        s_calib.bx = bx;
        s_calib.by = by;
        ESP_LOGI(TAG, "Calibracion recuperada de NVS: A(%" PRId32 ", %" PRId32 "), B(%" PRId32 ", %" PRId32 ")",
                 s_calib.ax, s_calib.ay, s_calib.bx, s_calib.by);
    }

    nvs_close(handle);
}

void touch_init(void) {
    gpio_reset_pin(TOUCH_PIN_IRQ);
    gpio_set_direction(TOUCH_PIN_IRQ, GPIO_MODE_INPUT);
    gpio_set_pull_mode(TOUCH_PIN_IRQ, GPIO_PULLUP_ONLY);

    spi_device_interface_config_t devcfg = {
        .clock_speed_hz = 2 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = TOUCH_PIN_CS,
        .queue_size = 3,
    };
    ESP_ERROR_CHECK(spi_bus_add_device(TOUCH_HOST, &devcfg, &s_touch_spi));

    touch_cargar_calibracion_nvs();
}

bool touch_pressed(void) {
    return gpio_get_level(TOUCH_PIN_IRQ) == 0;
}

static uint16_t touch_read_single_axis(uint8_t cmd) {
    uint8_t tx_data[3] = { cmd, 0x00, 0x00 };
    uint8_t rx_data[3] = { 0 };

    spi_transaction_t t = {
        .length = 24,
        .tx_buffer = tx_data,
        .rx_buffer = rx_data,
    };

    spi_device_polling_transmit(s_touch_spi, &t);
    uint16_t val = ((rx_data[1] << 8) | rx_data[2]) >> 3;
    return val & 0x0FFF;
}

bool touch_read_raw(uint16_t *raw_x, uint16_t *raw_y) {
    if (!touch_pressed()) {
        return false;
    }

    // Promedio de 4 muestras consecutivas para eliminar ruido eléctrico
    uint32_t sum_x = 0, sum_y = 0;
    const int muestras = 4;
    for (int i = 0; i < muestras; i++) {
        sum_x += touch_read_single_axis(CMD_READ_X);
        sum_y += touch_read_single_axis(CMD_READ_Y);
    }

    *raw_x = (uint16_t)(sum_x / muestras);
    *raw_y = (uint16_t)(sum_y / muestras);

    // Descartar lecturas fuera del rango analógico real
    if (*raw_x < 100 || *raw_x > 4000 || *raw_y < 100 || *raw_y > 4000) {
        return false;
    }

    return true;
}

bool touch_set_calibration(uint16_t ax, uint16_t ay, uint16_t bx, uint16_t by) {
    s_calib.ax = (int32_t)ax;
    s_calib.ay = (int32_t)ay;
    s_calib.bx = (int32_t)bx;
    s_calib.by = (int32_t)by;
    ESP_LOGI(TAG, "Calibrado en RAM: A(%" PRId32 ", %" PRId32 "), B(%" PRId32 ", %" PRId32 ")",
             s_calib.ax, s_calib.ay, s_calib.bx, s_calib.by);

    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err == ESP_OK) {
        err = nvs_set_i32(handle, "ax", s_calib.ax);
        if (err == ESP_OK) err = nvs_set_i32(handle, "ay", s_calib.ay);
        if (err == ESP_OK) err = nvs_set_i32(handle, "bx", s_calib.bx);
        if (err == ESP_OK) err = nvs_set_i32(handle, "by", s_calib.by);
        if (err == ESP_OK) err = nvs_commit(handle);   // vuelca a Flash
        nvs_close(handle);
    }

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "No se pudo guardar la calibracion en NVS: %s", esp_err_to_name(err));
        return false;
    }
    ESP_LOGI(TAG, "Calibracion guardada en NVS correctamente.");
    return true;
}

bool touch_read(uint16_t *x, uint16_t *y) {
    uint16_t rx, ry;
    if (!touch_read_raw(&rx, &ry)) {
        return false;
    }

    int32_t delta_raw_x = s_calib.bx - s_calib.ax;
    int32_t delta_raw_y = s_calib.by - s_calib.ay;
    if (delta_raw_x == 0) delta_raw_x = 1;
    if (delta_raw_y == 0) delta_raw_y = 1;

    // Proyección lineal que gestiona la orientación e inversión de forma natural
    int32_t calc_x = CAL_P1_X + (((int32_t)rx - s_calib.ax) * (CAL_P2_X - CAL_P1_X)) / delta_raw_x;
    int32_t calc_y = CAL_P1_Y + (((int32_t)ry - s_calib.ay) * (CAL_P2_Y - CAL_P1_Y)) / delta_raw_y;

    if (calc_x < 0) calc_x = 0;
    if (calc_x > 239) calc_x = 239;
    if (calc_y < 0) calc_y = 0;
    if (calc_y > 319) calc_y = 319;

    *x = (uint16_t)calc_x;
    *y = (uint16_t)calc_y;
    return true;
}