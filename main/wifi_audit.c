#include "wifi_audit.h"
#include <string.h>
#include "nvs_flash.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_wifi.h"
#include "esp_log.h"

static const char *TAG = "WIFI_AUDIT";

static wifi_ap_record_t s_ap_records[MAX_REDES_WIFI];
static bool s_wifi_iniciado = false;
static bool s_monitor_activo = false;

// Variables actualizadas desde la interrupción/callback del modo promiscuo
static volatile uint32_t s_pkts_canal[MAX_CANALES_WIFI + 1] = {0};
static volatile uint32_t s_total_pkts = 0;
static volatile uint32_t s_deauth_total = 0;
static volatile uint32_t s_deauth_ventana = 0;
static volatile uint8_t  s_ultimo_canal_deauth = 0;
static volatile int8_t   s_ultimo_rssi = -100;

// Callback que se ejecuta automáticamente por cada paquete IEEE 802.11 capturado en el aire
static void wifi_sniffer_packet_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (type == WIFI_PKT_MISC) return;

    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    uint8_t ch = pkt->rx_ctrl.channel;

    if (ch >= 1 && ch <= MAX_CANALES_WIFI) {
        s_pkts_canal[ch]++;
    }
    s_total_pkts++;
    s_ultimo_rssi = pkt->rx_ctrl.rssi;

    // Si es una trama de gestión (Management Frame), revisamos el primer byte (Frame Control)
    if (type == WIFI_PKT_MGMT && pkt->rx_ctrl.sig_len >= 24) {
        uint8_t frame_subtype = pkt->payload[0];
        // 0xC0 = Deauthentication, 0xA0 = Disassociation
        if (frame_subtype == 0xC0 || frame_subtype == 0xA0) {
            s_deauth_total++;
            s_deauth_ventana++;
            s_ultimo_canal_deauth = ch;
        }
    }
}

static void clasificar_seguridad(wifi_auth_mode_t authmode, const char **texto, nivel_riesgo_t *riesgo) {
    switch (authmode) {
        case WIFI_AUTH_OPEN:
            *texto = "ABIERTA";
            *riesgo = RIESGO_ALTO;
            break;
        case WIFI_AUTH_WEP:
            *texto = "WEP";
            *riesgo = RIESGO_ALTO;
            break;
        case WIFI_AUTH_WPA_PSK:
            *texto = "WPA";
            *riesgo = RIESGO_MEDIO;
            break;
        case WIFI_AUTH_WPA2_PSK:
        case WIFI_AUTH_WPA_WPA2_PSK:
            *texto = "WPA2";
            *riesgo = RIESGO_BAJO;
            break;
        case WIFI_AUTH_WPA3_PSK:
        case WIFI_AUTH_WPA2_WPA3_PSK:
            *texto = "WPA3";
            *riesgo = RIESGO_BAJO;
            break;
        case WIFI_AUTH_WPA2_ENTERPRISE:
            *texto = "WPA2-E";
            *riesgo = RIESGO_BAJO;
            break;
        default:
            *texto = "OTRA";
            *riesgo = RIESGO_MEDIO;
            break;
    }
}

void wifi_audit_init(void) {
    if (s_wifi_iniciado) return;

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }

    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    esp_wifi_set_mode(WIFI_MODE_STA);
    esp_wifi_start();

    s_wifi_iniciado = true;
    ESP_LOGI(TAG, "Motor Wi-Fi inicializado correctamente.");
}

int wifi_audit_escanear(red_auditada_t *resultados, int max_redes) {
    if (!s_wifi_iniciado) wifi_audit_init();
    if (s_monitor_activo) wifi_monitor_detener();

    wifi_scan_config_t scan_conf = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = true
    };

    if (esp_wifi_scan_start(&scan_conf, true) != ESP_OK) {
        ESP_LOGE(TAG, "Error al iniciar escaneo Wi-Fi");
        return 0;
    }

    uint16_t cantidad = (max_redes > MAX_REDES_WIFI) ? MAX_REDES_WIFI : max_redes;
    esp_wifi_scan_get_ap_records(&cantidad, s_ap_records);

    for (int i = 0; i < cantidad; i++) {
        if (s_ap_records[i].ssid[0] == '\0') {
            strncpy(resultados[i].ssid, "<RED OCULTA>", sizeof(resultados[i].ssid) - 1);
        } else {
            strncpy(resultados[i].ssid, (const char *)s_ap_records[i].ssid, sizeof(resultados[i].ssid) - 1);
        }
        resultados[i].ssid[32] = '\0';

        resultados[i].rssi = s_ap_records[i].rssi;
        resultados[i].canal = s_ap_records[i].primary;
        clasificar_seguridad(s_ap_records[i].authmode, &resultados[i].seguridad_txt, &resultados[i].riesgo);
    }

    return (int)cantidad;
}

void wifi_monitor_limpiar_stats(void) {
    for (int i = 0; i <= MAX_CANALES_WIFI; i++) {
        s_pkts_canal[i] = 0;
    }
    s_total_pkts = 0;
    s_deauth_total = 0;
    s_deauth_ventana = 0;
    s_ultimo_canal_deauth = 0;
    s_ultimo_rssi = -100;
}

void wifi_monitor_iniciar(uint8_t canal_inicial) {
    if (!s_wifi_iniciado) wifi_audit_init();
    if (s_monitor_activo) return;

    wifi_monitor_limpiar_stats();

    // Filtramos para escuchar tramas de Gestión, Datos y Control
    wifi_promiscuous_filter_t filtro = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL
    };
    esp_wifi_set_promiscuous_filter(&filtro);
    esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_packet_cb);
    esp_wifi_set_promiscuous(true);

    if (canal_inicial >= 1 && canal_inicial <= MAX_CANALES_WIFI) {
        esp_wifi_set_channel(canal_inicial, WIFI_SECOND_CHAN_NONE);
    }

    s_monitor_activo = true;
    ESP_LOGI(TAG, "Modo Promiscuo ACTIVADO en canal %d", canal_inicial);
}

void wifi_monitor_detener(void) {
    if (!s_monitor_activo) return;

    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);
    s_monitor_activo = false;
    ESP_LOGI(TAG, "Modo Promiscuo DESACTIVADO");
}

void wifi_monitor_set_canal(uint8_t canal) {
    if (s_monitor_activo && canal >= 1 && canal <= MAX_CANALES_WIFI) {
        esp_wifi_set_channel(canal, WIFI_SECOND_CHAN_NONE);
    }
}

void wifi_monitor_obtener_stats(stats_monitor_t *out_stats, bool reiniciar_ventana) {
    for (int i = 1; i <= MAX_CANALES_WIFI; i++) {
        out_stats->pkts_por_canal[i] = s_pkts_canal[i];
    }
    out_stats->total_pkts = s_total_pkts;
    out_stats->deauth_total = s_deauth_total;
    out_stats->deauth_ventana = s_deauth_ventana;
    out_stats->ultimo_canal_deauth = s_ultimo_canal_deauth;
    out_stats->ultimo_rssi = s_ultimo_rssi;

    if (reiniciar_ventana) {
        s_deauth_ventana = 0;
        for (int i = 1; i <= MAX_CANALES_WIFI; i++) {
            s_pkts_canal[i] = 0;
        }
    }
}