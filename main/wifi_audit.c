#include "wifi_audit.h"
#include <string.h>
#include <stdio.h>
#include <stdatomic.h>
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

// País para los canales permitidos. 
#define WIFI_AUDIT_PAIS "ES"

static const char *TAG = "WIFI_AUDIT";

static wifi_ap_record_t s_ap_records[MAX_REDES_WIFI];
static bool s_wifi_iniciado = false;
static bool s_monitor_activo = false;

// Estadísticas del modo promiscuo
// Escritas desde la tarea Wi-Fi (callback) y leídas desde la tarea de UI:
// atómicas para no perder cuentas ni leer valores a medias.
static atomic_uint s_pkts_canal[MAX_CANALES_WIFI + 1];
static atomic_uint s_total_pkts;
static atomic_uint s_deauth_total;
static atomic_uint s_deauth_bcast_total;
static atomic_uint s_deauth_ventana;
static volatile uint8_t s_ultimo_canal_deauth = 0;   // accesos de 1 byte: atómicos
static volatile int8_t  s_ultimo_rssi = -100;

// Ring buffer de eventos de deauth 
static evento_deauth_t s_eventos[MAX_EVENTOS_DEAUTH];
static uint32_t s_ev_total = 0;                       // eventos escritos desde el último limpiar
static portMUX_TYPE s_ev_mux = portMUX_INITIALIZER_UNLOCKED;

static void registrar_evento(const evento_deauth_t *ev) {
    portENTER_CRITICAL(&s_ev_mux);
    s_eventos[s_ev_total % MAX_EVENTOS_DEAUTH] = *ev;
    s_ev_total++;
    portEXIT_CRITICAL(&s_ev_mux);
}

// Callback por cada paquete 802.11 capturado (se ejecuta en la tarea Wi-Fi, no en una ISR)
static void wifi_sniffer_packet_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (type == WIFI_PKT_MISC) return;

    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    uint8_t ch = pkt->rx_ctrl.channel;

    if (ch >= 1 && ch <= MAX_CANALES_WIFI) {
        atomic_fetch_add_explicit(&s_pkts_canal[ch], 1, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(&s_total_pkts, 1, memory_order_relaxed);
    s_ultimo_rssi = pkt->rx_ctrl.rssi;

    // Cabecera de gestión (24 bytes) + reason code (2 bytes)
    if (type != WIFI_PKT_MGMT || pkt->rx_ctrl.sig_len < 26) return;

    const uint8_t *p = pkt->payload;
    // Primer byte de Frame Control: 0xC0 = Deauthentication, 0xA0 = Disassociation
    if (p[0] != 0xC0 && p[0] != 0xA0) return;

    evento_deauth_t ev = {
        .canal     = ch,
        .disassoc  = (p[0] == 0xA0),
        .broadcast = (p[4] & 0x01) != 0,        // bit de grupo en addr1
        .protegido = (p[1] & 0x40) != 0,        // bit Protected Frame
        .t_ms      = (uint32_t)(esp_timer_get_time() / 1000),
    };
    memcpy(ev.dst,   p + 4,  6);   // addr1
    memcpy(ev.src,   p + 10, 6);   // addr2
    memcpy(ev.bssid, p + 16, 6);   // addr3
    // Si la trama va cifrada (PMF), en p[24..25] no hay un reason code legible
    ev.reason = ev.protegido ? 0 : (uint16_t)(p[24] | (p[25] << 8));

    atomic_fetch_add_explicit(&s_deauth_total, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&s_deauth_ventana, 1, memory_order_relaxed);
    if (ev.broadcast) {
        atomic_fetch_add_explicit(&s_deauth_bcast_total, 1, memory_order_relaxed);
    }
    s_ultimo_canal_deauth = ch;
    registrar_evento(&ev);
}

static void clasificar_seguridad(const wifi_ap_record_t *ap, const char **texto, nivel_riesgo_t *riesgo) {
    bool tkip = (ap->pairwise_cipher == WIFI_CIPHER_TYPE_TKIP ||
                 ap->pairwise_cipher == WIFI_CIPHER_TYPE_TKIP_CCMP);

    switch (ap->authmode) {
        case WIFI_AUTH_OPEN:
            *texto = "ABIERTA";   *riesgo = RIESGO_ALTO;  break;
        case WIFI_AUTH_WEP:
            *texto = "WEP";       *riesgo = RIESGO_ALTO;  break;
        case WIFI_AUTH_WPA_PSK:
            *texto = "WPA";       *riesgo = RIESGO_MEDIO; break;
        case WIFI_AUTH_WPA_WPA2_PSK:
            *texto = "WPA/WPA2";  *riesgo = RIESGO_MEDIO; break;   // admite WPA1
        case WIFI_AUTH_WPA2_PSK:
            if (tkip) { *texto = "WPA2-TKIP"; *riesgo = RIESGO_MEDIO; }
            else      { *texto = "WPA2";      *riesgo = RIESGO_BAJO;  }
            break;
        case WIFI_AUTH_WPA2_WPA3_PSK:
            *texto = "WPA2/3";    *riesgo = RIESGO_MEDIO; break;   // transición: downgrade posible
        case WIFI_AUTH_WPA3_PSK:
            *texto = "WPA3";      *riesgo = RIESGO_BAJO;  break;
        case WIFI_AUTH_WPA2_ENTERPRISE:
            *texto = "WPA2-E";    *riesgo = RIESGO_BAJO;  break;
        case WIFI_AUTH_WPA3_ENT_192:
            *texto = "WPA3-E";    *riesgo = RIESGO_BAJO;  break;
        case WIFI_AUTH_OWE:
            *texto = "OWE";       *riesgo = RIESGO_MEDIO; break;   // cifrada pero sin autenticación
        default:
            *texto = "OTRA";      *riesgo = RIESGO_MEDIO; break;
    }
}

void wifi_audit_init(void) {
    if (s_wifi_iniciado) return;

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());

    esp_err_t err = esp_wifi_set_country_code(WIFI_AUDIT_PAIS, true);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "No se pudo fijar el pais %s: %s", WIFI_AUDIT_PAIS, esp_err_to_name(err));
    }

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
    if (esp_wifi_scan_get_ap_records(&cantidad, s_ap_records) != ESP_OK) {
        ESP_LOGE(TAG, "Error al leer resultados del escaneo");
        return 0;
    }

    for (int i = 0; i < cantidad; i++) {
        const wifi_ap_record_t *ap = &s_ap_records[i];

        if (ap->ssid[0] == '\0') {
            strncpy(resultados[i].ssid, "<RED OCULTA>", sizeof(resultados[i].ssid) - 1);
        } else {
            strncpy(resultados[i].ssid, (const char *)ap->ssid, sizeof(resultados[i].ssid) - 1);
        }
        resultados[i].ssid[sizeof(resultados[i].ssid) - 1] = '\0';

        memcpy(resultados[i].bssid, ap->bssid, 6);
        resultados[i].rssi = ap->rssi;
        resultados[i].canal = ap->primary;
        clasificar_seguridad(ap, &resultados[i].seguridad_txt, &resultados[i].riesgo);
    }

    return (int)cantidad;
}

void wifi_monitor_limpiar_stats(void) {
    for (int i = 0; i <= MAX_CANALES_WIFI; i++) {
        atomic_store(&s_pkts_canal[i], 0);
    }
    atomic_store(&s_total_pkts, 0);
    atomic_store(&s_deauth_total, 0);
    atomic_store(&s_deauth_bcast_total, 0);
    atomic_store(&s_deauth_ventana, 0);
    s_ultimo_canal_deauth = 0;
    s_ultimo_rssi = -100;

    portENTER_CRITICAL(&s_ev_mux);
    s_ev_total = 0;
    portEXIT_CRITICAL(&s_ev_mux);
}

void wifi_monitor_iniciar(uint8_t canal_inicial) {
    if (!s_wifi_iniciado) wifi_audit_init();
    if (s_monitor_activo) return;

    wifi_monitor_limpiar_stats();

    // Escuchamos tramas de Gestión, Datos y Control
    wifi_promiscuous_filter_t filtro = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL
    };
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filtro));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_packet_cb));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));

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
    memset(out_stats, 0, sizeof(*out_stats));

    for (int i = 1; i <= MAX_CANALES_WIFI; i++) {
        // exchange = leer y poner a 0 en una sola operación (no se pierden cuentas)
        out_stats->pkts_por_canal[i] = reiniciar_ventana ? atomic_exchange(&s_pkts_canal[i], 0)
                                                         : atomic_load(&s_pkts_canal[i]);
    }
    out_stats->deauth_ventana = reiniciar_ventana ? atomic_exchange(&s_deauth_ventana, 0)
                                                  : atomic_load(&s_deauth_ventana);

    out_stats->total_pkts = atomic_load(&s_total_pkts);
    out_stats->deauth_total = atomic_load(&s_deauth_total);
    out_stats->deauth_broadcast_total = atomic_load(&s_deauth_bcast_total);
    out_stats->ultimo_canal_deauth = s_ultimo_canal_deauth;
    out_stats->ultimo_rssi = s_ultimo_rssi;
}

int wifi_monitor_leer_eventos(evento_deauth_t *out, int max) {
    int n = 0;
    portENTER_CRITICAL(&s_ev_mux);
    uint32_t disponibles = (s_ev_total < MAX_EVENTOS_DEAUTH) ? s_ev_total : MAX_EVENTOS_DEAUTH;
    n = ((int)disponibles < max) ? (int)disponibles : max;
    for (int i = 0; i < n; i++) {
        out[i] = s_eventos[(s_ev_total - 1 - i) % MAX_EVENTOS_DEAUTH];
    }
    portEXIT_CRITICAL(&s_ev_mux);
    return n;
}

void wifi_mac_a_texto(const uint8_t mac[6], char *out, size_t len) {
    snprintf(out, len, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}