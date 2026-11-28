#include "ble_audit.h"

#include <string.h>
#include <stdio.h>

// NimBLE
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_gap.h"
#include "services/gap/ble_svc_gap.h"
#include "host/util/util.h"

// IDF
#include "esp_log.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

static const char *TAG = "BLE_AUDIT";

// ===========================================================================
// Tabla de Company IDs (Bluetooth Assigned Numbers, los más relevantes para
// un auditor: grandes fabricantes de consumo y marcas que aparecen en ataques)
// ===========================================================================
typedef struct { uint16_t id; const char *nombre; } company_entry_t;

static const company_entry_t COMPANY_TABLE[] = {
    { 0x004C, "Apple"      },
    { 0x0075, "Samsung"    },
    { 0x00E0, "Google"     },
    { 0x0006, "Microsoft"  },
    { 0x0059, "Nordic Semi"},
    { 0x0171, "Amazon"     },
    { 0x0157, "Fitbit"     },
    { 0x038F, "Xiaomi"     },
    { 0x01D7, "Tile"       },
    { 0x004F, "Motorola"   },
    { 0x0499, "Ruuvi"      },
    { 0x0046, "Sony"       },
    { 0x0310, "Polar"      },
    { 0x0822, "Jabra"      },
    { 0x008A, "Garmin"     },
};
#define COMPANY_TABLE_LEN (sizeof(COMPANY_TABLE) / sizeof(COMPANY_TABLE[0]))

static const char *buscar_company(uint16_t id) {
    for (size_t i = 0; i < COMPANY_TABLE_LEN; i++) {
        if (COMPANY_TABLE[i].id == id) return COMPANY_TABLE[i].nombre;
    }
    return "Desconocido";
}

// ===========================================================================
// Tabla de dispositivos (compartida entre la tarea NimBLE y la tarea de UI)
// ===========================================================================
static ble_dispositivo_t s_tabla[BLE_MAX_DISPOSITIVOS];
static int               s_total = 0;
static SemaphoreHandle_t s_mutex = NULL;
static bool              s_scan_activo = false;
static bool              s_stack_listo = false; // true cuando on_sync ha disparado

// ===========================================================================
// Estado interno del Detector de BLE Spam
// Ventana deslizante de 3 s dividida en 6 tramos de 500 ms.
// ===========================================================================
#define SPAM_VENTANA_MS          3000   // Ventana de paquetes (deslizante, 6 tramos)
#define SPAM_VENTANA_MACS_MS     10000  // Ventana de rotación de identidad
#define SPAM_TRAMO_MS            500
#define SPAM_NUM_TRAMOS          (SPAM_VENTANA_MS / SPAM_TRAMO_MS)   // 6
#define SPAM_ALERTA_HOLD_MS      3000   // La alerta se mantiene 3 s tras el último disparo
#define SPAM_MAX_MACS_VENTANA    24

// Regla 1 (principal): rotación de identidad + volumen mínimo.
#define SPAM_UMBRAL_MACS         4      // MACs distintas con firma en 10 s
#define SPAM_UMBRAL_PKTS         12     // Volumen mínimo en 3 s que las acompaña

// Regla 2 (respaldo): inundación extrema, sin mirar MACs.
// Medido: dos AirPods abriéndose a la vez dan 160-180 pkt/3 s -> margen de ~2x.
#define SPAM_UMBRAL_PKTS_EXTREMO 300

typedef struct {
    uint32_t id_tramo;   // ahora_ms / SPAM_TRAMO_MS del tramo que guarda este hueco
    uint32_t pkts;
} spam_tramo_t;

typedef struct {
    uint8_t  addr[6];
    uint32_t ultimo_ms;  // 0 = hueco libre
} spam_mac_t;

static spam_tramo_t s_spam_tramos[SPAM_NUM_TRAMOS];
static spam_mac_t   s_spam_macs[SPAM_MAX_MACS_VENTANA];
static uint32_t     s_spam_alerta_hasta_ms = 0;

static uint32_t s_spam_total_alertas  = 0;
static uint32_t s_spam_total_pkts     = 0;
static uint32_t s_spam_total_ble      = 0;
static int8_t   s_spam_ultimo_rssi    = 0;
static char     s_spam_ultimo_tipo[24] = "NONE";

// ===========================================================================
// Helpers de MAC
// ===========================================================================

// En BLE, la dirección se almacena como val[0]=byte menos significativo, val[5]=más significativo.
// Los 2 bits más altos de val[5] codifican el subtipo de dirección aleatoria:
//   11 → estática, 01 → RPA, 00 → NRPA
static mac_tipo_t clasificar_mac(const ble_addr_t *addr) {
    if (addr->type == BLE_ADDR_PUBLIC) return MAC_PUBLICA;

    uint8_t msb_bits = (addr->val[5] >> 6) & 0x03;
    if (msb_bits == 0x03) return MAC_ALEAT_ESTATICA;
    if (msb_bits == 0x01) return MAC_ALEAT_RPA;
    return MAC_ALEAT_NRPA;    // 0x00 = NRPA
}

const char *ble_mac_tipo_texto(mac_tipo_t tipo) {
    switch (tipo) {
        case MAC_PUBLICA:        return "PUB";
        case MAC_ALEAT_ESTATICA: return "RND";
        case MAC_ALEAT_RPA:      return "RPA";
        case MAC_ALEAT_NRPA:     return "NRPA";
        default:                 return "???";
    }
}

void ble_mac_a_texto(const uint8_t addr[6], char *out, size_t len) {
    // BLE transmite LSB primero; mostramos MSB primero (convención humana)
    snprintf(out, len, "%02X:%02X:%02X:%02X:%02X:%02X",
             addr[5], addr[4], addr[3], addr[2], addr[1], addr[0]);
}

// ===========================================================================
// Detección de patrones sospechosos
// Reglas simples pero útiles para un primer scanner:
//
//   1. NRPA  → poco común en dispositivos legítimos, usado en herramientas
//              de ataque para evitar el rastreo entre escaneos.
//   2. Tasa muy alta (>20 pkt/s durante >2 s) → posible spam BLE.
//              Un beacon normal aparece cada 100-1000 ms. Tasas altas en
//              un mismo dispositivo indican un transmisor anómalo.
//
// En la Feature 3 (Detector de BLE Spam) añadiremos patrones más elaborados
// basados en el contenido del payload de Apple/Samsung.
// ===========================================================================
static void evaluar_sospecha(ble_dispositivo_t *d) {
    d->sospechoso = false;
    d->motivo[0] = '\0';

    if (d->mac_tipo == MAC_ALEAT_NRPA) {
        d->sospechoso = true;
        strncpy(d->motivo, "NRPA: MAC no rastreable", BLE_MOTIVO_MAX);
        return;
    }

    uint32_t ventana_ms = d->ultimo_ms - d->primer_ms;
    if (ventana_ms > 2000 && d->pkt_total > 0) {
        uint32_t tasa = (d->pkt_total * 1000) / ventana_ms;  // pkt/s
        if (tasa > 20) {
            d->sospechoso = true;
            snprintf(d->motivo, BLE_MOTIVO_MAX, "Alta tasa: %lu pkt/s", (unsigned long)tasa);
        }
    }
}

// ===========================================================================
// Callback de escaneo — se ejecuta en la tarea del host NimBLE, NO en la UI.
// Cada paquete de advertisement recibido llega aquí.
// ===========================================================================
// Inspecciona los campos parseados por NimBLE buscando firmas conocidas de BLE Spam.
// Devuelve el nombre del ataque o NULL si es trafico normal.

static const char *detectar_firma_spam(const struct ble_hs_adv_fields *fields) {
    // 1. Manufacturer Specific Data (AD Type 0xFF)
    if (fields->mfg_data != NULL && fields->mfg_data_len >= 5) {
        uint16_t cid = (uint16_t)(fields->mfg_data[0] | (fields->mfg_data[1] << 8));
        uint8_t b2 = fields->mfg_data[2];
        uint8_t b3 = fields->mfg_data[3];
        uint8_t b4 = fields->mfg_data[4];

        // Apple Continuity:
        // - 0x07: Proximity Pairing (AirPods, Beats...)
        // - 0x0F: Nearby Action (popups de configuracion)
        // - 0x04 0x04 0x2A: cabecera exacta de tu spoofer para Watch/TV
        if (cid == 0x004C) {
            if (b2 == 0x07 || b2 == 0x0F || (b2 == 0x04 && b3 == 0x04 && b4 == 0x2A)) {
                return "APPLE POPUP";
            }
        }

        // Samsung Easy Setup (solo popups de Buds/Watch: 0x42 0x09 0x81)
        // Descarta el trafico normal de teles y moviles Samsung (SmartThings)
        if (cid == 0x0075 && b2 == 0x42 && b3 == 0x09 && b4 == 0x81) {
            return "SAMSUNG BUDS";
        }

        // Microsoft Swift Pair (0x03 0x00)
        if (cid == 0x0006 && b2 == 0x03 && b3 == 0x00) {
            return "MS SWIFT PAIR";
        }
    }

    // 2. Service Data 16-bit UUID (AD Type 0x16) -> Google Fast Pair (0xFE2C)
    if (fields->svc_data_uuid16 != NULL && fields->svc_data_uuid16_len >= 2) {
        uint16_t uuid16 = (uint16_t)(fields->svc_data_uuid16[0] |
                                    (fields->svc_data_uuid16[1] << 8));
        if (uuid16 == 0xFE2C) {
            return "GOOGLE PAIR";
        }
    }

    return NULL;
}

// Suma un paquete con firma al tramo de 500 ms actual. Llamar CON s_mutex.
static void spam_sumar_pkt(uint32_t ahora_ms) {
    uint32_t id = ahora_ms / SPAM_TRAMO_MS;
    spam_tramo_t *t = &s_spam_tramos[id % SPAM_NUM_TRAMOS];
    if (t->id_tramo != id) {        // El hueco tenía un tramo viejo: lo reciclamos
        t->id_tramo = id;
        t->pkts = 0;
    }
    t->pkts++;
}

// Paquetes con firma en los últimos 3 s. Solo lectura. Llamar CON s_mutex.
static uint32_t spam_pkts_en_ventana(uint32_t ahora_ms) {
    uint32_t id_actual = ahora_ms / SPAM_TRAMO_MS;
    uint32_t total = 0;
    for (int i = 0; i < SPAM_NUM_TRAMOS; i++) {
        if (id_actual - s_spam_tramos[i].id_tramo < SPAM_NUM_TRAMOS) {
            total += s_spam_tramos[i].pkts;
        }
    }
    return total;
}

// Registra/actualiza la MAC: reutiliza su hueco, uno libre/caducado o el más viejo.
// No se hace break al encontrar un hueco libre: la MAC podría estar más adelante
// y se duplicaría. Solo se corta cuando coincide la MAC.
static void spam_registrar_mac(const uint8_t addr[6], uint32_t ahora_ms) {
    int destino = -1, mas_vieja = 0;
    for (int i = 0; i < SPAM_MAX_MACS_VENTANA; i++) {
        spam_mac_t *m = &s_spam_macs[i];
        if (m->ultimo_ms != 0 && memcmp(m->addr, addr, 6) == 0) { destino = i; break; }
        bool libre = (m->ultimo_ms == 0) || (ahora_ms - m->ultimo_ms >= SPAM_VENTANA_MACS_MS);
        if (libre && destino < 0) destino = i;
        if (m->ultimo_ms < s_spam_macs[mas_vieja].ultimo_ms) mas_vieja = i;
    }
    if (destino < 0) destino = mas_vieja;
    memcpy(s_spam_macs[destino].addr, addr, 6);
    s_spam_macs[destino].ultimo_ms = ahora_ms;
}

// MACs distintas vistas con firma en los últimos 10 s. Solo lectura.
static uint32_t spam_macs_en_ventana(uint32_t ahora_ms) {
    uint32_t n = 0;
    for (int i = 0; i < SPAM_MAX_MACS_VENTANA; i++) {
        if (s_spam_macs[i].ultimo_ms != 0 &&
            ahora_ms - s_spam_macs[i].ultimo_ms < SPAM_VENTANA_MACS_MS) n++;
    }
    return n;
}

// Procesa un paquete BLE para el detector de spam. Llamar CON s_mutex tomado.
static void spam_procesar_paquete(const uint8_t addr[6], int8_t rssi,
                                  const struct ble_hs_adv_fields *fields,
                                  uint32_t ahora_ms) {
    s_spam_total_ble++;

    const char *firma = detectar_firma_spam(fields);
    if (firma == NULL) return;

    s_spam_total_pkts++;
    s_spam_ultimo_rssi = rssi;
    snprintf(s_spam_ultimo_tipo, sizeof(s_spam_ultimo_tipo), "%s", firma);

    spam_sumar_pkt(ahora_ms);
    spam_registrar_mac(addr, ahora_ms);

    uint32_t pkts = spam_pkts_en_ventana(ahora_ms);
    uint32_t macs = spam_macs_en_ventana(ahora_ms);

    // Regla 1: rotación de identidad. Un dispositivo real mantiene su MAC
    // (p. ej. AirPods al abrir el estuche) y no alerta por mucho que emita.
    bool rotacion   = (macs >= SPAM_UMBRAL_MACS && pkts >= SPAM_UMBRAL_PKTS);
    // Regla 2: inundación extrema, imposible para dispositivos legítimos.
    bool inundacion = (pkts >= SPAM_UMBRAL_PKTS_EXTREMO);
    bool es_ataque  = rotacion || inundacion;
    if (!es_ataque) return;

    bool ya_activa = (ahora_ms < s_spam_alerta_hasta_ms);
    if (!ya_activa) {                 // Nuevo episodio de ataque
        s_spam_total_alertas++;
        ESP_LOGW(TAG, "BLE SPAM DETECTADO [%s]: %s (pkts3s=%lu, macs10s=%lu, rssi=%d)",
                 rotacion ? "ROTACION" : "INUNDACION",
                 firma, (unsigned long)pkts, (unsigned long)macs, (int)rssi);
    }
    s_spam_alerta_hasta_ms = ahora_ms + SPAM_ALERTA_HOLD_MS;   // Extiende la alerta
}

static int scan_event_cb(struct ble_gap_event *event, void *arg) {
    if (event->type != BLE_GAP_EVENT_DISC) return 0;

    const struct ble_gap_disc_desc *desc = &event->disc;

    // Extraer campos del advertisement payload
    struct ble_hs_adv_fields fields;
    memset(&fields, 0, sizeof(fields));
    // ble_hs_adv_parse_fields devuelve 0 si OK, pero puede fallar en payloads
    // malformados (p.ej. en ataques de beacon flood). Lo ignoramos si falla.
    ble_hs_adv_parse_fields(&fields, desc->data, desc->length_data);

    // Company ID: primeros 2 bytes del campo manufacturer specific, little-endian
    uint16_t company_id = 0xFFFF;
    if (fields.mfg_data_len >= 2) {
        company_id = (uint16_t)(fields.mfg_data[0] | (fields.mfg_data[1] << 8));
    }

    uint32_t ahora_ms = (uint32_t)(esp_timer_get_time() / 1000);
    mac_tipo_t tipo_mac = clasificar_mac(&desc->addr);

    // --- Acceso exclusivo a la tabla ---
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(10)) != pdTRUE) return 0;
    spam_procesar_paquete(desc->addr.val, desc->rssi, &fields, ahora_ms);

    // Buscar si ya conocemos este dispositivo (mismo addr)
    int idx = -1;
    for (int i = 0; i < s_total; i++) {
        if (memcmp(s_tabla[i].addr, desc->addr.val, 6) == 0) {
            idx = i;
            break;
        }
    }

    if (idx < 0) {
        // Dispositivo nuevo
        if (s_total >= BLE_MAX_DISPOSITIVOS) {
            // Tabla llena: reemplaza el más antiguo (el de menor último_ms)
            int oldest = 0;
            for (int i = 1; i < s_total; i++) {
                if (s_tabla[i].ultimo_ms < s_tabla[oldest].ultimo_ms) oldest = i;
            }
            idx = oldest;
        } else {
            idx = s_total++;
        }
        memset(&s_tabla[idx], 0, sizeof(ble_dispositivo_t));
        memcpy(s_tabla[idx].addr, desc->addr.val, 6);
        s_tabla[idx].mac_tipo   = tipo_mac;
        s_tabla[idx].company_id = company_id;
        s_tabla[idx].company_nombre = (company_id != 0xFFFF)
                                        ? buscar_company(company_id) : "";
        s_tabla[idx].primer_ms  = ahora_ms;

        // Nombre del dispositivo (puede no estar en todos los advertisements)
        if (fields.name != NULL && fields.name_len > 0) {
            size_t n = fields.name_len < BLE_NOMBRE_MAX ? fields.name_len : BLE_NOMBRE_MAX;
            memcpy(s_tabla[idx].nombre, fields.name, n);
            s_tabla[idx].nombre[n] = '\0';
        }
    }

    // Actualizar campos que cambian en cada paquete
    s_tabla[idx].rssi       = desc->rssi;
    s_tabla[idx].ultimo_ms  = ahora_ms;
    s_tabla[idx].pkt_total++;

    // Actualizar nombre si llegó en este paquete y aún no lo teníamos
    if (s_tabla[idx].nombre[0] == '\0' && fields.name != NULL && fields.name_len > 0) {
        size_t n = fields.name_len < BLE_NOMBRE_MAX ? fields.name_len : BLE_NOMBRE_MAX;
        memcpy(s_tabla[idx].nombre, fields.name, n);
        s_tabla[idx].nombre[n] = '\0';
    }

    evaluar_sospecha(&s_tabla[idx]);

    xSemaphoreGive(s_mutex);
    return 0;
}

// ===========================================================================
// Callbacks de ciclo de vida del host NimBLE
// ===========================================================================
static void on_reset(int reason) {
    ESP_LOGW(TAG, "Host NimBLE reseteado, razon=%d", reason);
    s_stack_listo = false;
}

static void on_sync(void) {
    // Asegura que el controlador tenga asignada una dirección MAC válida
    ble_hs_util_ensure_addr(0);

    ESP_LOGI(TAG, "Host NimBLE sincronizado con el controlador.");
    s_stack_listo = true;
}

// Tarea del host NimBLE — corre en segundo plano mientras el firmware esté activo.
// nimble_port_run() bloquea hasta que se llame nimble_port_stop().
static void ble_host_task(void *param) {
    ESP_LOGI(TAG, "Tarea NimBLE arrancada.");
    nimble_port_run();
    nimble_port_freertos_deinit();
}

// ===========================================================================
// API pública
// ===========================================================================

void ble_audit_init(void) {
    s_mutex = xSemaphoreCreateMutex();
    if (s_mutex == NULL) {
        ESP_LOGE(TAG, "No se pudo crear el mutex");
        return;
    }

    ESP_ERROR_CHECK(nimble_port_init());

    // Inicializar el servicio GAP antes de configurar el nombre
    ble_svc_gap_init();
    ble_svc_gap_device_name_set("ESP32-DAEMON");

    ble_hs_cfg.sync_cb  = on_sync;
    ble_hs_cfg.reset_cb = on_reset;

    nimble_port_freertos_init(ble_host_task);
    ESP_LOGI(TAG, "Stack NimBLE inicializado.");
}

void ble_scanner_iniciar(void) {
    if (s_scan_activo) return;

    // Esperar sincronización (máx 2 s)
    for (int i = 0; i < 20 && !s_stack_listo; i++) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    if (!s_stack_listo) {
        ESP_LOGE(TAG, "Stack BLE no listo, no se puede escanear.");
        return;
    }

    struct ble_gap_disc_params params = {
        .itvl            = 0,   // Intervalo por defecto (NimBLE: ~100 ms)
        .window          = 0,   // Ventana por defecto (coexiste bien con Wi-Fi)
        .filter_policy   = 0,   // Aceptar todos los dispositivos
        .limited         = 0,   // Discovery general (no solo limited-discoverable)
        .passive         = 1,   // Pasivo: no enviamos scan request, solo escuchamos
        .filter_duplicates = 0, // Ver todos los paquetes para contar la tasa
    };

    // BLE_OWN_ADDR_PUBLIC: usamos la MAC pública del S3 como identidad local
    // BLE_HS_FOREVER (0): escanear indefinidamente hasta que lo paremos
    int rc = ble_gap_disc(BLE_OWN_ADDR_PUBLIC, BLE_HS_FOREVER, &params, scan_event_cb, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "Error al iniciar escaneo BLE: rc=%d", rc);
        return;
    }

    s_scan_activo = true;
    ESP_LOGI(TAG, "Escaneo BLE pasivo activo.");
}

void ble_scanner_detener(void) {
    if (!s_scan_activo) return;
    ble_gap_disc_cancel();
    s_scan_activo = false;
    ESP_LOGI(TAG, "Escaneo BLE detenido.");
}

bool ble_scanner_activo(void) {
    return s_scan_activo;
}

int ble_scanner_leer(ble_dispositivo_t *out, int max) {
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(50)) != pdTRUE) return 0;

    // Copiar del más reciente al más antiguo
    int n = (s_total < max) ? s_total : max;
    for (int i = 0; i < n; i++) {
        // Ordenar por ultimo_ms descendente de forma simple (burbuja in-place sobre índices)
        int mas_reciente = i;
        for (int j = i + 1; j < s_total; j++) {
            if (s_tabla[j].ultimo_ms > s_tabla[mas_reciente].ultimo_ms) {
                mas_reciente = j;
            }
        }
        out[i] = s_tabla[mas_reciente];
        // Swap para no repetir
        if (mas_reciente != i) {
            ble_dispositivo_t tmp = s_tabla[i];
            s_tabla[i] = s_tabla[mas_reciente];
            s_tabla[mas_reciente] = tmp;
        }
    }

    xSemaphoreGive(s_mutex);
    return n;
}

int ble_scanner_total(void) {
    return s_total;
}

void ble_scanner_limpiar(void) {
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    memset(s_tabla, 0, sizeof(s_tabla));
    s_total = 0;
    xSemaphoreGive(s_mutex);
}

void ble_spam_reset(void) {
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    memset(s_spam_tramos, 0, sizeof(s_spam_tramos));
    memset(s_spam_macs,   0, sizeof(s_spam_macs));
    s_spam_alerta_hasta_ms = 0;
    s_spam_total_alertas   = 0;
    s_spam_total_pkts      = 0;
    s_spam_total_ble       = 0;
    s_spam_ultimo_rssi     = 0;
    snprintf(s_spam_ultimo_tipo, sizeof(s_spam_ultimo_tipo), "NONE");
    xSemaphoreGive(s_mutex);
}

void ble_spam_obtener_stats(ble_spam_stats_t *out) {
    memset(out, 0, sizeof(*out));
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(50)) != pdTRUE) return;

    // Solo lectura: la ventana se calcula al vuelo, ya no se modifica aquí
    uint32_t ahora_ms = (uint32_t)(esp_timer_get_time() / 1000);
    out->alerta_activa   = (ahora_ms < s_spam_alerta_hasta_ms);
    out->pkts_ventana    = spam_pkts_en_ventana(ahora_ms);
    out->macs_ventana    = spam_macs_en_ventana(ahora_ms);
    out->total_alertas   = s_spam_total_alertas;
    out->total_pkts_spam = s_spam_total_pkts;
    out->total_pkts_ble  = s_spam_total_ble;
    out->ultimo_rssi     = s_spam_ultimo_rssi;
    snprintf(out->ultimo_ataque, sizeof(out->ultimo_ataque), "%s", s_spam_ultimo_tipo);

    xSemaphoreGive(s_mutex);
}