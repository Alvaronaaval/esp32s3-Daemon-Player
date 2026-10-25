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