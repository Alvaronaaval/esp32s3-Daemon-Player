#pragma once

#include <stdint.h>
#include <stdbool.h>

#define MAX_REDES_WIFI 20
#define MAX_CANALES_WIFI 13

typedef enum {
    RIESGO_BAJO,   // WPA2 / WPA3 (Verde)
    RIESGO_MEDIO,  // WPA1 legado (Amarillo)
    RIESGO_ALTO    // Abierta o WEP (Rojo - Vulnerable)
} nivel_riesgo_t;

typedef struct {
    char ssid[33];
    int8_t rssi;
    uint8_t canal;
    const char *seguridad_txt;
    nivel_riesgo_t riesgo;
} red_auditada_t;

typedef struct {
    uint32_t pkts_por_canal[MAX_CANALES_WIFI + 1]; // Índices 1 a 13
    uint32_t total_pkts;
    uint32_t deauth_total;
    uint32_t deauth_ventana;     // Tramas Deauth en el último segundo
    uint8_t  ultimo_canal_deauth;
    int8_t   ultimo_rssi;
} stats_monitor_t;

// Inicialización general
void wifi_audit_init(void);

// Herramienta 1: Network Finder (Escáner de puntos de acceso)
int wifi_audit_escanear(red_auditada_t *resultados, int max_redes);

// Herramientas 2 y 3: Modo Promiscuo (Sniffer y Detector Deauth)
void wifi_monitor_iniciar(uint8_t canal_inicial);
void wifi_monitor_detener(void);
void wifi_monitor_set_canal(uint8_t canal);
void wifi_monitor_obtener_stats(stats_monitor_t *out_stats, bool reiniciar_ventana);
void wifi_monitor_limpiar_stats(void);