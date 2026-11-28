#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define BLE_MAX_DISPOSITIVOS  30    // Tamaño de la tabla de dispositivos
#define BLE_NOMBRE_MAX        28    // Bytes para el nombre (+ '\0')
#define BLE_MOTIVO_MAX        39    // Bytes para el motivo de sospecha (+ '\0')

// Subtipo de dirección MAC aleatoria BLE.
// Los dos bits más significativos de la MAC codifican el subtipo.
typedef enum {
    MAC_PUBLICA = 0,       // Dirección de hardware, fija y trazable
    MAC_ALEAT_ESTATICA,    // Aleatoria pero estable hasta el reinicio
    MAC_ALEAT_RPA,         // Resolvable Private Address — rota periódicamente, legítimo
    MAC_ALEAT_NRPA,        // Non-Resolvable Private Address — no trazable, sospechoso
} mac_tipo_t;

typedef struct {
    uint8_t     addr[6];
    mac_tipo_t  mac_tipo;
    char        nombre[BLE_NOMBRE_MAX + 1];
    int8_t      rssi;
    uint16_t    company_id;           // 0xFFFF = sin datos de fabricante
    const char *company_nombre;       // Puntero a cadena estática en tabla interna
    uint32_t    primer_ms;            // esp_timer_get_time() / 1000 del primer paquete
    uint32_t    ultimo_ms;            // Ídem del último
    uint32_t    pkt_total;            // Paquetes recibidos en total
    bool        sospechoso;
    char        motivo[BLE_MOTIVO_MAX + 1];
} ble_dispositivo_t;

// Devuelve la descripción corta del tipo de MAC (para mostrar en pantalla)
const char *ble_mac_tipo_texto(mac_tipo_t tipo);

// Formatea los 6 bytes de una MAC como "AA:BB:CC:DD:EE:FF"
void ble_mac_a_texto(const uint8_t addr[6], char *out, size_t len);

// API principal

// Inicializa el stack NimBLE y arranca la tarea interna del host.
// Llámalo UNA VEZ desde app_main, después de nvs_flash_init.
// No inicia el escaneo: solo deja el stack listo.
void ble_audit_init(void);

// Inicia el escaneo pasivo. Seguro llamarlo desde la tarea de UI.
// Si el stack aún no ha sincronizado con el controlador, espera hasta 2 s.
void ble_scanner_iniciar(void);

// Detiene el escaneo.
void ble_scanner_detener(void);

// Devuelve true si el escaneo está activo.
bool ble_scanner_activo(void);

// Copia hasta 'max' dispositivos en 'out', del más reciente al más antiguo.
// Devuelve cuántos se copiaron.
int  ble_scanner_leer(ble_dispositivo_t *out, int max);

// Total de dispositivos en tabla (puede ser menor que BLE_MAX_DISPOSITIVOS).
int  ble_scanner_total(void);

// Vacía la tabla de dispositivos y reinicia los contadores.
void ble_scanner_limpiar(void);

// ===========================================================================
// Detector de BLE Spam (defensivo)
// ===========================================================================
typedef struct {
    bool     alerta_activa;          // true durante 3 s desde el último paquete que superó umbrales
    uint32_t pkts_ventana;           // Paquetes con firma de spam en los últimos 3 s (ventana deslizante)
    uint32_t macs_ventana;           // MACs distintas con firma en los últimos 10 s
    uint32_t total_alertas;          // Episodios de ataque detectados desde el inicio
    uint32_t total_pkts_spam;        // Acumulado de paquetes con firma sospechosa
    uint32_t total_pkts_ble;         // Total de paquetes BLE vistos (prueba de vida)
    int8_t   ultimo_rssi;            // Potencia de la ultima trama sospechosa
    char     ultimo_ataque[24];      // Tipo de firma detectada ("APPLE POPUP", etc.)
} ble_spam_stats_t;

// Reinicia contadores y ventanas del detector de spam
void ble_spam_reset(void);

// Copia una instantanea thread-safe de las estadisticas del detector
void ble_spam_obtener_stats(ble_spam_stats_t *out);