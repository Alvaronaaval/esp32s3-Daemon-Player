#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define MAX_REDES_WIFI 20
#define MAX_CANALES_WIFI 13
#define MAX_EVENTOS_DEAUTH 32   // 28 B por evento -> ~900 B de RAM

typedef enum {
    RIESGO_BAJO,   // WPA2-CCMP / WPA3 / Enterprise (Verde)
    RIESGO_MEDIO,  // WPA1, TKIP, modos mixtos o de transición (Amarillo)
    RIESGO_ALTO    // Abierta o WEP (Rojo - Vulnerable)
} nivel_riesgo_t;

typedef struct {
    char ssid[33];
    uint8_t bssid[6];
    int8_t rssi;
    uint8_t canal;
    const char *seguridad_txt;
    nivel_riesgo_t riesgo;
} red_auditada_t;

typedef struct {
    uint32_t pkts_por_canal[MAX_CANALES_WIFI + 1]; // Índices 1 a 13
    uint32_t total_pkts;
    uint32_t deauth_total;
    uint32_t deauth_broadcast_total; // Deauth/disassoc dirigidos a dirección de grupo
    uint32_t deauth_ventana;         // Tramas deauth desde la última lectura con reinicio
    uint8_t  ultimo_canal_deauth;
    int8_t   ultimo_rssi;
} stats_monitor_t;

typedef struct {
    uint8_t  src[6];     // Quien envía la trama (addr2)
    uint8_t  dst[6];     // Destinatario (addr1)
    uint8_t  bssid[6];   // addr3
    uint16_t reason;     // 0 si la trama está protegida (PMF) y no es legible
    uint8_t  canal;
    bool     disassoc;   // false = deauth, true = disassoc
    bool     broadcast;  // destino es dirección de grupo
    bool     protegido;  // trama cifrada (802.11w)
    uint32_t t_ms;       // ms desde el arranque
} evento_deauth_t;

// Inicialización general (requiere NVS ya inicializado)
void wifi_audit_init(void);

// Herramienta 1: Network Finder (Escáner de puntos de acceso)
int wifi_audit_escanear(red_auditada_t *resultados, int max_redes);

// Herramientas 2 y 3: Modo Promiscuo (Sniffer y Detector Deauth)
void wifi_monitor_iniciar(uint8_t canal_inicial);
void wifi_monitor_detener(void);
void wifi_monitor_set_canal(uint8_t canal);
void wifi_monitor_obtener_stats(stats_monitor_t *out_stats, bool reiniciar_ventana);
void wifi_monitor_limpiar_stats(void);

// Copia hasta 'max' eventos de deauth, del más reciente al más antiguo. Devuelve cuántos.
int wifi_monitor_leer_eventos(evento_deauth_t *out, int max);

// Formatea una MAC como "AA:BB:CC:DD:EE:FF". 'out' necesita al menos 18 bytes.
void wifi_mac_a_texto(const uint8_t mac[6], char *out, size_t len);