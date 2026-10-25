#pragma once
#include <stdint.h>
#include <stdbool.h>

// Intervalo en unidades de 0.625 ms
// 20 ms  = 32  → agresivo (ráfaga, comportamiento de herramienta de ataque real)
// 100 ms = 160 → normal   (intervalo estándar de beacon, más discreto)
#define BLE_SPOOF_ITVL_AGRESIVO  32
#define BLE_SPOOF_ITVL_NORMAL    160

typedef enum {
    BLE_SPOOF_AIRPODS = 0,
    BLE_SPOOF_APPLE_WATCH,
    BLE_SPOOF_APPLE_TV,
    BLE_SPOOF_SAMSUNG_BUDS,
    BLE_SPOOF_GOOGLE_PAIR,
    BLE_SPOOF_TOTAL             // Siempre al final — sirve de contador
} ble_spoof_perfil_t;

typedef struct {
    const char *nombre;         // ≤15 chars, para la UI
    const char *descripcion;    // Qué popup dispara
    const char *objetivo;       // "iOS" / "Samsung" / "Android"
    uint8_t     payload_len;
} ble_spoof_info_t;

// Info del perfil (nombre, descripción, objetivo, longitud del payload)
const ble_spoof_info_t *ble_spoofer_info(ble_spoof_perfil_t perfil);

// Inicia el advertising. agresivo=true → 20 ms entre beacons, false → 100 ms.
// Devuelve false si NimBLE rechaza la operación.
bool ble_spoofer_iniciar(ble_spoof_perfil_t perfil, bool agresivo);

// Detiene el advertising.
void ble_spoofer_detener(void);

// True si el spoofer está emitiendo.
bool ble_spoofer_activo(void);

// Perfil actualmente seleccionado.
ble_spoof_perfil_t ble_spoofer_perfil_actual(void);

// Estimación del número de beacons emitidos desde el inicio.
uint32_t ble_spoofer_beacons_emitidos(void);