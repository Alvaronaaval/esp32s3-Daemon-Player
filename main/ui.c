#include "ui.h"
#include "touch.h"
#include "wifi_audit.h"
#include "ble_audit.h"
#include <stdio.h>
#include <string.h>
#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "ble_spoofer.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "sdkconfig.h"

typedef enum {
    ESTADO_MENU_PRINCIPAL,
    ESTADO_SUBMENU_WIFI,
    ESTADO_SUBMENU_TRAFFIC,
    ESTADO_WIFI_FINDER,
    ESTADO_WIFI_DETALLE,
    ESTADO_WIFI_SNIFFER,
    ESTADO_WIFI_DEAUTH,
    ESTADO_SUBMENU_BLE,
    ESTADO_BLE_SCAN,
    ESTADO_BLE_DETALLE,
    ESTADO_BLE_SPOOFER,  
    ESTADO_BLE_SPAM,
    ESTADO_EJECUTANDO,
    ESTADO_SUBMENU_TACTIL,
    ESTADO_TEST_DIBUJO,
    ESTADO_CALIBRACION
} estado_ui_t;

typedef struct {
    const char *titulo;
    uint16_t color_acento;
} item_menu_t;

// --- Mapitas de bits 16x16 para los iconos chulos de la interfaz ---

static const uint16_t bmp_wifi[16] = {
    0x0000, 0x07E0, 0x3FF8, 0x781E, 0xE007, 0x43C2, 0x0FF0, 0x1E78,
    0x381C, 0x1008, 0x0180, 0x03C0, 0x03C0, 0x0180, 0x0000, 0x0000
};

static const uint16_t bmp_ble[16] = {
    0x0180, 0x01C0, 0x01E0, 0x11B0, 0x0998, 0x05B0, 0x03E0, 0x01C0,
    0x03E0, 0x05B0, 0x0998, 0x11B0, 0x01E0, 0x01C0, 0x0180, 0x0000
};

static const uint16_t bmp_spi[16] = {
    0x0A50, 0x0A50, 0x3FFC, 0x2004, 0xE7E7, 0x2424, 0xE427, 0x2424,
    0xE427, 0x2424, 0xE7E7, 0x2004, 0x3FFC, 0x0A50, 0x0A50, 0x0000
};

static const uint16_t bmp_gear[16] = {
    0x0180, 0x1998, 0x3FFC, 0x1E78, 0x381C, 0x318C, 0xF3CF, 0xF24F,
    0xF24F, 0xF3CF, 0x318C, 0x381C, 0x1E78, 0x3FFC, 0x1998, 0x0180
};

static const uint16_t bmp_flecha_izq[16] = {
    0x0000, 0x0000, 0x0200, 0x0600, 0x0A00, 0x13FF, 0x2001, 0x4001,
    0x2001, 0x13FF, 0x0A00, 0x0600, 0x0200, 0x0000, 0x0000, 0x0000
};

static const uint16_t bmp_flecha_der[16] = {
    0x0000, 0x0000, 0x0040, 0x0060, 0x0050, 0xFF48, 0x8004, 0x8002,
    0x8004, 0xFF48, 0x0050, 0x0060, 0x0040, 0x0000, 0x0000, 0x0000
};

// El típico icono de recargar para la esquina superior derecha
static const uint16_t bmp_refresh[16] = {
    0x0000, 0x07E0, 0x1FF8, 0x381C, 0x300E, 0x001F, 0x000E, 0x0004,
    0x2000, 0x7000, 0xF800, 0x700C, 0x381C, 0x1FF8, 0x07E0, 0x0000
};

// Flechita para bajar en la lista (botón inferior izquierdo)
static const uint16_t bmp_chevron_down[16] = {
    0x0000, 0x0000, 0x0000, 0xC003, 0xE007, 0x700E, 0x381C, 0x1C38,
    0x0E70, 0x07E0, 0x03C0, 0x0180, 0x0000, 0x0000, 0x0000, 0x0000
};

// Flechita para subir en la lista (botón inferior derecho)
static const uint16_t bmp_chevron_up[16] = {
    0x0000, 0x0000, 0x0000, 0x0180, 0x03C0, 0x07E0, 0x0E70, 0x1C38,
    0x381C, 0x700E, 0xE007, 0xC003, 0x0000, 0x0000, 0x0000, 0x0000
};

typedef struct {
    const char *nombre_corto;
    const char *subtitulo;
    uint16_t color_acento;
    const uint16_t *icono_bmp;
} item_carrusel_t;

#define TOTAL_PRINCIPAL 4
static const item_carrusel_t menu_carrusel[TOTAL_PRINCIPAL] = {
    { "WIFI",   "2.4GHZ AUDITOR",  COLOR_CYAN,     bmp_wifi },
    { "BLE",    "BLUETOOTH AUDIT", COLOR_MAGENTA,  bmp_ble  },
    { "SPI",    "PLANNED: TFG",    COLOR_VERDE,    bmp_spi  },   // Bus monitor: trabajo futuro
    { "CONFIG", "TOUCH & SYSTEM",  COLOR_AMARILLO, bmp_gear }
};

#define TOTAL_SUB_WIFI 3
static const item_menu_t submenu_wifi[TOTAL_SUB_WIFI] = {
    { "1. NET FINDER",     COLOR_CYAN },
    { "2. TRAFFIC",        COLOR_VERDE },
    { "3. RETURN",         COLOR_GRIS_CLARO }
};

#define TOTAL_SUB_TRAFFIC 3
static const item_menu_t submenu_traffic[TOTAL_SUB_TRAFFIC] = {
    { "1. SNIFFER",        COLOR_CYAN },
    { "2. DEAUTH DETECT",  COLOR_ROJO },
    { "3. RETURN",         COLOR_GRIS_CLARO }
};

// Submenú de Bluetooth: escáner, spoofer de pruebas y detector de spam
#define TOTAL_SUB_BLE 4
static const item_menu_t submenu_ble[TOTAL_SUB_BLE] = {
    { "1. BLE SCANNER",    COLOR_MAGENTA },
    { "2. BLE SPOOFER",    COLOR_ROJO    },
    { "3. SPAM DETECT",    COLOR_AMARILLO },
    { "4. RETURN",         COLOR_GRIS_CLARO }
};

#define TOTAL_SUB_TACTIL 4
static const item_menu_t submenu_tactil[TOTAL_SUB_TACTIL] = {
    { "1. DRAW",           COLOR_CYAN },
    { "2. CALIBRATE",      COLOR_AMARILLO },
    { "3. EXPORT TO PC",   COLOR_VERDE },
    { "4. RETURN",         COLOR_GRIS_CLARO }
};

// Medidas base para dibujar las tarjetas de los menús
#define ITEM_X        15
#define ITEM_W        210
#define ITEM_H        48
#define ITEM_GAP      12
#define PRIMER_ITEM_Y 58

// Detector de deauth
#define DEAUTH_UMBRAL_LECTURA  2      // Deauth en una lectura de 200 ms para disparar
#define DEAUTH_ALERTA_HOLD_MS  3000   // Tiempo que se mantiene la alerta visible

static spi_device_handle_t s_spi;
static QueueHandle_t s_cola;

static red_auditada_t s_redes[MAX_REDES_WIFI];
static int s_total_redes = 0;

static ble_dispositivo_t s_ble_devs[BLE_MAX_DISPOSITIVOS];
static int s_total_ble = 0;

// Marcas de tiempo de la última sesión de cada herramienta, para la exportación
// (ms desde el arranque; 0 = no se ha usado todavía)
static uint32_t    s_t_wifi_scan_ms  = 0;
static uint32_t    s_t_mon_ini_ms    = 0;
static uint32_t    s_t_mon_fin_ms    = 0;
static const char *s_mon_herramienta = "NONE";      // "SNIFFER" | "DEAUTH"
static uint32_t    s_t_ble_scan_ms   = 0;
static uint32_t    s_ble_scan_dur_ms = 0;
static uint32_t    s_t_spam_ini_ms   = 0;
static uint32_t    s_t_spam_fin_ms   = 0;

static uint32_t uptime_ms(void) {
    return (uint32_t)(esp_timer_get_time() / 1000);
}

// Duración de una sesión; si sigue abierta (fin == 0) cuenta hasta ahora
static uint32_t duracion_sesion(uint32_t ini, uint32_t fin) {
    if (ini == 0) return 0;
    return (fin >= ini ? fin : uptime_ms()) - ini;
}

// Flag para no registrar mil toques si el usuario deja el dedo pegado
static bool s_esperando_soltar_touch = false;

// Helpersillo para asegurarnos de que detectamos un toque a la vez
static bool detectar_toque_unico(uint16_t *tx, uint16_t *ty) {
    if (!touch_pressed()) {
        s_esperando_soltar_touch = false;
        return false;
    }
    if (s_esperando_soltar_touch) {
        return false;
    }
    if (touch_read(tx, ty)) {
        s_esperando_soltar_touch = true;
        return true;
    }
    return false;
}

// --- Rutinas para pintar la UI del menú principal ---

static void dibujar_bitmap16(uint16_t x, uint16_t y, const uint16_t *bmp,
                              uint8_t scale, uint16_t color, uint16_t bg) {
    lcd_draw_bitmap16(s_spi, x, y, bmp, scale, color, bg);
}

static void dibujar_barra_estado_daemon(uint16_t color_linea) {
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 32, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 32, LCD_WIDTH, 2, color_linea);

    lcd_draw_string(s_spi, 8, 12, "ESP32 DAEMON PLAYER", COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    // (Sin indicador de batería: no hay medición real del nivel de carga)
}

static void actualizar_carrusel_principal(int seleccionado, bool redibujar_fondo) {
    uint16_t color = menu_carrusel[seleccionado].color_acento;

    if (redibujar_fondo) {
        lcd_fill_color(s_spi, COLOR_NEGRO);
        dibujar_bitmap16(10, 118, bmp_flecha_izq, 2, COLOR_BLANCO, COLOR_NEGRO);
        dibujar_bitmap16(198, 118, bmp_flecha_der, 2, COLOR_BLANCO, COLOR_NEGRO);
        lcd_draw_rect_fill(s_spi, 0, 260, LCD_WIDTH, 60, COLOR_GRIS_OSC);
    }

    dibujar_barra_estado_daemon(color);
    dibujar_bitmap16(80, 68, menu_carrusel[seleccionado].icono_bmp, 5, color, COLOR_NEGRO);

    // Borramos la info del ítem anterior
    lcd_draw_rect_fill(s_spi, 45, 165, 150, 75, COLOR_NEGRO);

    const char *titulo = menu_carrusel[seleccionado].nombre_corto;
    int len_t = 0;
    while (titulo[len_t]) len_t++;
    uint16_t x_titulo = (LCD_WIDTH - (len_t * 18)) / 2;
    lcd_draw_string(s_spi, x_titulo, 178, titulo, COLOR_BLANCO, COLOR_NEGRO, 3);

    const char *sub = menu_carrusel[seleccionado].subtitulo;
    int len_s = 0;
    while (sub[len_s]) len_s++;
    uint16_t x_sub = (LCD_WIDTH - (len_s * 6)) / 2;
    lcd_draw_string(s_spi, x_sub, 218, sub, color, COLOR_NEGRO, 1);

    lcd_draw_rect_fill(s_spi, 0, 258, LCD_WIDTH, 2, color);

    // Renderizamos los mini-iconos de navegación en la base
    int idx_izq = (seleccionado - 1 + TOTAL_PRINCIPAL) % TOTAL_PRINCIPAL;
    int idx_der = (seleccionado + 1) % TOTAL_PRINCIPAL;

    dibujar_bitmap16(36, 272, menu_carrusel[idx_izq].icono_bmp, 2, COLOR_GRIS_CLARO, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 36, 308, 32, 3, COLOR_GRIS_OSC);

    dibujar_bitmap16(104, 272, menu_carrusel[seleccionado].icono_bmp, 2, color, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 104, 308, 32, 3, color);

    dibujar_bitmap16(172, 272, menu_carrusel[idx_der].icono_bmp, 2, COLOR_GRIS_CLARO, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 172, 308, 32, 3, COLOR_GRIS_OSC);
}

// --- Funciones para los submenús (pantallas de listas) ---

static void dibujar_cabecera(const char *titulo, uint16_t color_linea) {
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 45, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 43, LCD_WIDTH, 2, color_linea);
    lcd_draw_string(s_spi, 16, 15, titulo, COLOR_BLANCO, COLOR_GRIS_OSC, 2);
}

static void dibujar_tarjeta(const item_menu_t *items, int index, bool seleccionada) {
    uint16_t y = PRIMER_ITEM_Y + (index * (ITEM_H + ITEM_GAP));
    uint16_t bg_color     = seleccionada ? COLOR_GRIS_OSC : COLOR_NEGRO;
    uint16_t border_color = seleccionada ? items[index].color_acento : COLOR_GRIS_OSC;
    uint16_t text_color   = seleccionada ? COLOR_BLANCO : COLOR_GRIS_CLARO;

    lcd_draw_rect_fill(s_spi, ITEM_X, y, ITEM_W, ITEM_H, bg_color);

    uint16_t barra_ancho = seleccionada ? 8 : 3;
    lcd_draw_rect_fill(s_spi, ITEM_X, y, barra_ancho, ITEM_H, border_color);

    if (seleccionada) {
        lcd_draw_rect_fill(s_spi, ITEM_X, y, ITEM_W, 2, border_color);
        lcd_draw_rect_fill(s_spi, ITEM_X, y + ITEM_H - 2, ITEM_W, 2, border_color);
        lcd_draw_rect_fill(s_spi, ITEM_X + ITEM_W - 2, y, 2, ITEM_H, border_color);
    } else {
        lcd_draw_rect_fill(s_spi, ITEM_X + barra_ancho, y, ITEM_W - barra_ancho, 2, COLOR_NEGRO);
        lcd_draw_rect_fill(s_spi, ITEM_X + barra_ancho, y + ITEM_H - 2, ITEM_W - barra_ancho, 2, COLOR_NEGRO);
        lcd_draw_rect_fill(s_spi, ITEM_X + ITEM_W - 2, y, 2, ITEM_H, COLOR_NEGRO);
    }

    lcd_draw_string(s_spi, ITEM_X + 16, y + 17, items[index].titulo, text_color, bg_color, 2);
}

static void render_menu_completo(const item_menu_t *items, int total, int seleccionado, const char *cabecera, uint16_t color) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera(cabecera, color);
    for (int i = 0; i < total; i++) {
        dibujar_tarjeta(items, i, (i == seleccionado));
    }
}

static int detectar_tarjeta_tocada(uint16_t tx, uint16_t ty, int total) {
    if (tx < ITEM_X || tx > (ITEM_X + ITEM_W)) return -1;
    for (int i = 0; i < total; i++) {
        uint16_t y_ini = PRIMER_ITEM_Y + (i * (ITEM_H + ITEM_GAP));
        uint16_t y_fin = y_ini + ITEM_H;
        if (ty >= y_ini && ty <= y_fin) {
            return i;
        }
    }
    return -1;
}

// --- Componentes comunes de las pantallas de herramientas (Wi-Fi y BLE) ---
//
// Cabecera en bloques:  [ < ] [ texto ............ ] [ refresh (opcional) ]
//   Zona táctil "atrás":   ty <= 44 && tx <= 55
//   Zona táctil "refresh": ty <= 44 && tx >= 184
// Barra inferior (y >= 282) partida en dos mitades: izquierda | derecha.

static void dibujar_cabecera_lista(const char *texto, uint16_t color, bool con_refresh) {
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 42, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 42, LCD_WIDTH, 2, color);

    // Bloque izquierdo: botón de volver
    lcd_draw_rect_fill(s_spi, 54, 0, 2, 42, color);
    lcd_draw_string(s_spi, 18, 11, "<", COLOR_BLANCO, COLOR_GRIS_OSC, 3);

    // Bloque central: título o contador
    lcd_draw_string(s_spi, 76, 14, texto, COLOR_BLANCO, COLOR_GRIS_OSC, 2);

    // Bloque derecho: refrescar
    if (con_refresh) {
        lcd_draw_rect_fill(s_spi, 184, 0, 2, 42, color);
        dibujar_bitmap16(196, 5, bmp_refresh, 2, COLOR_CYAN, COLOR_GRIS_OSC);
    }
}

static void dibujar_barra_inferior(uint16_t color) {
    lcd_draw_rect_fill(s_spi, 0, 282, LCD_WIDTH, 38, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 282, LCD_WIDTH, 2, color);
    lcd_draw_rect_fill(s_spi, 119, 282, 2, 38, color);
}

// Listas: izquierda = bajar (siguiente), derecha = subir (anterior)
static void dibujar_controles_lista(uint16_t color) {
    dibujar_barra_inferior(color);
    dibujar_bitmap16(44, 286, bmp_chevron_down, 2, COLOR_BLANCO, COLOR_GRIS_OSC);
    dibujar_bitmap16(164, 286, bmp_chevron_up, 2, COLOR_BLANCO, COLOR_GRIS_OSC);
}

// Monitores: izquierda = canal anterior, derecha = canal siguiente
static void dibujar_controles_canal(uint16_t color) {
    dibujar_barra_inferior(color);
    lcd_draw_string(s_spi, 36, 294, "CH -", COLOR_BLANCO, COLOR_GRIS_OSC, 2);
    lcd_draw_string(s_spi, 156, 294, "CH +", COLOR_BLANCO, COLOR_GRIS_OSC, 2);
}

// --- Vistas de las tools Wi-Fi: Escáner, Sniffer y Detección de Deauths ---

static uint16_t obtener_color_riesgo(nivel_riesgo_t riesgo) {
    if (riesgo == RIESGO_ALTO)  return COLOR_ROJO;
    if (riesgo == RIESGO_MEDIO) return COLOR_AMARILLO;
    return COLOR_VERDE;
}

static void dibujar_cabecera_wifi(int total_redes) {
    char buf[16];
    snprintf(buf, sizeof(buf), "NETS: %-2d", total_redes);
    dibujar_cabecera_lista(buf, COLOR_CYAN, true);
}

// Misma rejilla que la lista BLE: 4 tarjetas de 52 px desde y=48, paso 58
static void render_lista_wifi(int seleccion) {
    dibujar_cabecera_wifi(s_total_redes);
    dibujar_controles_lista(COLOR_CYAN);

    if (s_total_redes == 0) {
        lcd_draw_rect_fill(s_spi, 0, 45, LCD_WIDTH, 236, COLOR_NEGRO);
        lcd_draw_string(s_spi, 12, 125, "NO NETWORKS FOUND", COLOR_ROJO, COLOR_NEGRO, 2);
        lcd_draw_string(s_spi, 24, 160, "TOUCH REFRESH ICON", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
        return;
    }

    int pagina_inicio = (seleccion / 4) * 4;

    for (int slot = 0; slot < 4; slot++) {
        int idx = pagina_inicio + slot;
        uint16_t y = 48 + (slot * 58);

        if (idx >= s_total_redes) {
            lcd_draw_rect_fill(s_spi, 10, y, 220, 52, COLOR_NEGRO);
            continue;
        }

        bool activa = (idx == seleccion);
        uint16_t color_seg = obtener_color_riesgo(s_redes[idx].riesgo);
        uint16_t bg = activa ? COLOR_GRIS_OSC : COLOR_NEGRO;

        lcd_draw_rect_fill(s_spi, 10, y, 220, 52, bg);
        lcd_draw_rect_fill(s_spi, 10, y, activa ? 8 : 4, 52, color_seg);

        if (activa) {
            lcd_draw_rect_fill(s_spi, 10, y, 220, 2, COLOR_CYAN);
            lcd_draw_rect_fill(s_spi, 10, y + 50, 220, 2, COLOR_CYAN);
            lcd_draw_rect_fill(s_spi, 228, y, 2, 52, COLOR_CYAN);
        }

        char ssid_corto[16];
        snprintf(ssid_corto, sizeof(ssid_corto), "%.15s", s_redes[idx].ssid);
        lcd_draw_string(s_spi, 24, y + 7, ssid_corto, activa ? COLOR_BLANCO : COLOR_GRIS_CLARO, bg, 2);

        char info_linea[40];
        snprintf(info_linea, sizeof(info_linea), "CH:%02d  %ddBm  [%s]",
                 (int)s_redes[idx].canal, (int)s_redes[idx].rssi, s_redes[idx].seguridad_txt);
        lcd_draw_string(s_spi, 24, y + 32, info_linea, color_seg, bg, 1);
    }
}

// Escanea (bloqueante, ~2-3 s), guarda la foto en s_redes y pinta la lista
static void ejecutar_escaneo_wifi_ui(int *seleccion) {
    *seleccion = 0;

    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera_lista("SCANNING", COLOR_CYAN, true);
    dibujar_controles_lista(COLOR_CYAN);
    lcd_draw_string(s_spi, 20, 120, "SCANNING...", COLOR_CYAN, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 20, 155, "CHANNELS 1 TO 13", COLOR_GRIS_CLARO, COLOR_NEGRO, 2);

    s_total_redes = wifi_audit_escanear(s_redes, MAX_REDES_WIFI);
    s_t_wifi_scan_ms = uptime_ms();

    // Evitamos toques/giros fantasma acumulados durante el escaneo
    xQueueReset(s_cola);

    lcd_draw_rect_fill(s_spi, 0, 45, LCD_WIDTH, 236, COLOR_NEGRO);
    render_lista_wifi(*seleccion);
}

static void mostrar_detalle_wifi(int idx) {
    if (idx < 0 || idx >= s_total_redes) return;
    const red_auditada_t *r = &s_redes[idx];
    uint16_t color_riesgo = obtener_color_riesgo(r->riesgo);

    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera("NET INSPECTOR", color_riesgo);

    lcd_draw_string(s_spi, 12, 56, "SSID:", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
    char ssid[19];
    snprintf(ssid, sizeof(ssid), "%.18s", r->ssid);
    lcd_draw_string(s_spi, 12, 70, ssid, COLOR_BLANCO, COLOR_NEGRO, 2);

    char bssid[20];
    wifi_mac_a_texto(r->bssid, bssid, sizeof(bssid));
    lcd_draw_string(s_spi, 12, 102, "BSSID:", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
    lcd_draw_string(s_spi, 12, 116, bssid, COLOR_CYAN, COLOR_NEGRO, 2);

    char linea[40];
    snprintf(linea, sizeof(linea), "CHANNEL: %02d   SIGNAL: %ddBm", (int)r->canal, (int)r->rssi);
    lcd_draw_string(s_spi, 12, 150, linea, COLOR_BLANCO, COLOR_NEGRO, 1);

    snprintf(linea, sizeof(linea), "SECURITY: %s", r->seguridad_txt);
    lcd_draw_string(s_spi, 12, 170, linea, color_riesgo, COLOR_NEGRO, 1);

    lcd_draw_rect_fill(s_spi, 12, 215, 216, 48, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 12, 215, 6, 48, color_riesgo);
    if (r->riesgo == RIESGO_ALTO) {
        lcd_draw_string(s_spi, 24, 224, "STATUS: VULNERABLE", COLOR_ROJO, COLOR_GRIS_OSC, 1);
        lcd_draw_string(s_spi, 24, 242, "NO OR BROKEN ENCRYPTION", COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    } else if (r->riesgo == RIESGO_MEDIO) {
        lcd_draw_string(s_spi, 24, 224, "STATUS: WEAK CONFIG", COLOR_AMARILLO, COLOR_GRIS_OSC, 1);
        lcd_draw_string(s_spi, 24, 242, "LEGACY OR TRANSITION MODE", COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    } else {
        lcd_draw_string(s_spi, 24, 224, "STATUS: SECURE", COLOR_VERDE, COLOR_GRIS_OSC, 1);
        lcd_draw_string(s_spi, 24, 242, "MODERN ENCRYPTION IN USE", COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    }

    lcd_draw_rect_fill(s_spi, 20, 278, 200, 32, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 20, 278, 200, 2, COLOR_CYAN);
    lcd_draw_string(s_spi, 55, 287, "BACK TO LIST", COLOR_BLANCO, COLOR_GRIS_OSC, 2);
}

static void iniciar_pantalla_sniffer(void) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera_lista("WIFI SNIFFER", COLOR_CYAN, false);
    lcd_draw_rect_fill(s_spi, 10, 250, 220, 2, COLOR_GRIS_CLARO);

    for (int ch = 1; ch <= 13; ch++) {
        uint16_t x = 12 + ((ch - 1) * 16);
        char num_str[4];
        snprintf(num_str, sizeof(num_str), "%d", ch);
        lcd_draw_string(s_spi, x, 256, num_str, COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
    }

    dibujar_controles_canal(COLOR_CYAN);
}

static void actualizar_pantalla_sniffer(uint8_t canal_fijo, uint8_t canal_actual) {
    stats_monitor_t stats;
    wifi_monitor_obtener_stats(&stats, false);

    char linea_sup[40];
    if (canal_fijo == 0) {
        snprintf(linea_sup, sizeof(linea_sup), "MODE: AUTO (CH %02d)  ", (int)canal_actual);
    } else {
        snprintf(linea_sup, sizeof(linea_sup), "MODE: FIXED CH %02d   ", (int)canal_fijo);
    }
    lcd_draw_string(s_spi, 15, 55, linea_sup, COLOR_AMARILLO, COLOR_NEGRO, 1);

    char linea_pkts[40];
    snprintf(linea_pkts, sizeof(linea_pkts), "PKTS: %-7lu RSSI: %ddBm  ",
             (unsigned long)stats.total_pkts, (int)stats.ultimo_rssi);
    lcd_draw_string(s_spi, 15, 72, linea_pkts, COLOR_BLANCO, COLOR_NEGRO, 1);

    // Ajuste dinámico del límite del gráfico para que no se salga de la pantalla
    uint32_t max_val = 20;
    for (int ch = 1; ch <= 13; ch++) {
        if (stats.pkts_por_canal[ch] > max_val) {
            max_val = stats.pkts_por_canal[ch];
        }
    }

    for (int ch = 1; ch <= 13; ch++) {
        uint16_t x = 12 + ((ch - 1) * 16);
        uint16_t h = (uint16_t)((stats.pkts_por_canal[ch] * 140) / max_val);
        if (h > 140) h = 140;

        if (140 - h > 0) {
            lcd_draw_rect_fill(s_spi, x, 108, 12, 140 - h, COLOR_NEGRO);
        }
        if (h > 0) {
            uint16_t bar_color = (ch == canal_actual) ? COLOR_CYAN : COLOR_VERDE;
            if (stats.pkts_por_canal[ch] > (max_val * 3) / 4) {
                bar_color = COLOR_MAGENTA;
            }
            lcd_draw_rect_fill(s_spi, x, 248 - h, 12, h, bar_color);
        }
    }
}

static void iniciar_pantalla_deauth(void) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera_lista("DEAUTH DETECT", COLOR_ROJO, false);
    dibujar_controles_canal(COLOR_ROJO);
}

static void actualizar_pantalla_deauth(uint8_t canal_fijo, uint8_t canal_actual, uint32_t *pico_deauth) {
    stats_monitor_t stats;
    wifi_monitor_obtener_stats(&stats, true);

    if (stats.deauth_ventana > *pico_deauth) {
        *pico_deauth = stats.deauth_ventana;
    }

    // La alerta se mantiene 3 s desde la última lectura que superó el umbral,
    // para que no parpadee con el salto de canal (200 ms por canal)
    static uint32_t s_deauth_alerta_hasta_ms = 0;
    uint32_t ahora_ms = (uint32_t)(esp_timer_get_time() / 1000);
    if (stats.deauth_ventana >= DEAUTH_UMBRAL_LECTURA) {
        s_deauth_alerta_hasta_ms = ahora_ms + DEAUTH_ALERTA_HOLD_MS;
    }
    bool bajo_ataque = (ahora_ms < s_deauth_alerta_hasta_ms);
    uint16_t color_estado = bajo_ataque ? COLOR_ROJO : COLOR_VERDE;

    lcd_draw_rect_fill(s_spi, 15, 60, 210, 65, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 15, 60, 210, 4, color_estado);

    if (bajo_ataque) {
        lcd_draw_string(s_spi, 28, 75, "DEAUTH ALERT", COLOR_ROJO, COLOR_GRIS_OSC, 2);
        lcd_draw_string(s_spi, 28, 102, "ACTIVE ATTACK", COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    } else {
        lcd_draw_string(s_spi, 35, 75, "STATUS: OK   ", COLOR_VERDE, COLOR_GRIS_OSC, 2);
        lcd_draw_string(s_spi, 28, 102, "MONITORING...   ", COLOR_GRIS_CLARO, COLOR_GRIS_OSC, 1);
    }

    char buf_ch[40];
    if (canal_fijo == 0) {
        snprintf(buf_ch, sizeof(buf_ch), "SWEEPING CH: %02d   ", (int)canal_actual);
    } else {
        snprintf(buf_ch, sizeof(buf_ch), "FIXED CH:    %02d   ", (int)canal_fijo);
    }
    lcd_draw_string(s_spi, 20, 148, buf_ch, COLOR_CYAN, COLOR_NEGRO, 1);

    char buf_tot[40];
    snprintf(buf_tot, sizeof(buf_tot), "CAUGHT DEAUTHS: %-6lu", (unsigned long)stats.deauth_total);
    lcd_draw_string(s_spi, 20, 175, buf_tot, stats.deauth_total > 0 ? COLOR_AMARILLO : COLOR_BLANCO, COLOR_NEGRO, 1);

    char buf_ult[40];
    if (stats.ultimo_canal_deauth > 0) {
        snprintf(buf_ult, sizeof(buf_ult), "LAST ATTACK:    CH %02d ", (int)stats.ultimo_canal_deauth);
    } else {
        snprintf(buf_ult, sizeof(buf_ult), "LAST ATTACK:    NONE");
    }
    lcd_draw_string(s_spi, 20, 200, buf_ult, COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    char buf_pkts[40];
    snprintf(buf_pkts, sizeof(buf_pkts), "PACKETS SEEN:   %-7lu", (unsigned long)stats.total_pkts);
    lcd_draw_string(s_spi, 20, 225, buf_pkts, COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    char buf_pico[40];
    snprintf(buf_pico, sizeof(buf_pico), "PEAK / 200ms:   %-7lu", (unsigned long)*pico_deauth);
    lcd_draw_string(s_spi, 20, 250, buf_pico,
                    *pico_deauth >= DEAUTH_UMBRAL_LECTURA ? COLOR_AMARILLO : COLOR_GRIS_CLARO,
                    COLOR_NEGRO, 1);
}

// --- Vistas Bluetooth (Cabecera custom y controles táctiles) ---

static uint16_t obtener_color_ble(const ble_dispositivo_t *d) {
    if (d->sospechoso) return COLOR_ROJO;
    if (d->mac_tipo == MAC_PUBLICA) return COLOR_AMARILLO;
    return COLOR_VERDE;
}

// Monta la cabecera del scanner dividida en 3 bloques
static void dibujar_cabecera_ble_custom(int total_dispositivos) {
    char buf_centro[16];
    snprintf(buf_centro, sizeof(buf_centro), "BLE: %-2d", total_dispositivos);
    dibujar_cabecera_lista(buf_centro, COLOR_MAGENTA, true);
}

// Botones inferiores de la lista BLE para navegar con la pantalla si no quieren usar encoder
static void dibujar_controles_inferiores_ble(void) {
    dibujar_controles_lista(COLOR_MAGENTA);
}

static void render_lista_ble(int seleccion) {
    dibujar_cabecera_ble_custom(s_total_ble);
    dibujar_controles_inferiores_ble();

    if (s_total_ble == 0) {
        lcd_draw_rect_fill(s_spi, 0, 45, LCD_WIDTH, 236, COLOR_NEGRO);
        lcd_draw_string(s_spi, 20, 125, "NO DEVICES FOUND", COLOR_ROJO, COLOR_NEGRO, 2);
        lcd_draw_string(s_spi, 24, 160, "TOUCH REFRESH ICON", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
        return;
    }

    int pagina_inicio = (seleccion / 4) * 4;

    for (int slot = 0; slot < 4; slot++) {
        int idx = pagina_inicio + slot;
        uint16_t y = 48 + (slot * 58);

        if (idx >= s_total_ble) {
            lcd_draw_rect_fill(s_spi, 10, y, 220, 52, COLOR_NEGRO);
            continue;
        }

        const ble_dispositivo_t *d = &s_ble_devs[idx];
        bool activa = (idx == seleccion);
        uint16_t color_estado = obtener_color_ble(d);
        uint16_t bg = activa ? COLOR_GRIS_OSC : COLOR_NEGRO;

        lcd_draw_rect_fill(s_spi, 10, y, 220, 52, bg);
        lcd_draw_rect_fill(s_spi, 10, y, activa ? 8 : 4, 52, color_estado);

        if (activa) {
            lcd_draw_rect_fill(s_spi, 10, y, 220, 2, COLOR_MAGENTA);
            lcd_draw_rect_fill(s_spi, 10, y + 50, 220, 2, COLOR_MAGENTA);
            lcd_draw_rect_fill(s_spi, 228, y, 2, 52, COLOR_MAGENTA);
        }

        char titulo_card[16];
        if (d->nombre[0] != '\0') {
            snprintf(titulo_card, sizeof(titulo_card), "%.15s", d->nombre);
        } else if (d->company_id != 0xFFFF && d->company_nombre[0] != '\0') {
            snprintf(titulo_card, sizeof(titulo_card), "[%.13s]", d->company_nombre);
        } else {
            snprintf(titulo_card, sizeof(titulo_card), "BLE %02X:%02X:%02X",
                     d->addr[2], d->addr[1], d->addr[0]);
        }
        lcd_draw_string(s_spi, 24, y + 7, titulo_card, activa ? COLOR_BLANCO : COLOR_GRIS_CLARO, bg, 2);

        char info_linea[38];
        if (d->sospechoso) {
            snprintf(info_linea, sizeof(info_linea), "ALERT: %.24s", d->motivo);
        } else {
            snprintf(info_linea, sizeof(info_linea), "%ddBm [%s] PKT:%lu",
                     (int)d->rssi, ble_mac_tipo_texto(d->mac_tipo), (unsigned long)d->pkt_total);
        }
        lcd_draw_string(s_spi, 24, y + 32, info_linea, color_estado, bg, 1);
    }
}

// Purga los datos viejos, enciende el escáner 2.5s y guarda el resultado
static void ejecutar_refresco_ble_ui(int *seleccion) {
    *seleccion = 0;

    dibujar_cabecera_ble_custom(0);
    dibujar_controles_inferiores_ble();
    lcd_draw_rect_fill(s_spi, 0, 45, LCD_WIDTH, 236, COLOR_NEGRO);

    lcd_draw_string(s_spi, 24, 115, "SCANNING BLE...", COLOR_MAGENTA, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 36, 150, "LOADING...", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    // Barra de progreso del escáner
    lcd_draw_rect_fill(s_spi, 30, 180, 180, 14, COLOR_GRIS_OSC);

    ble_scanner_limpiar();
    uint32_t t_ini_scan = uptime_ms();
    ble_scanner_iniciar();

    // Actualizamos la barra de progreso poquito a poco
    for (int step = 1; step <= 10; step++) {
        vTaskDelay(pdMS_TO_TICKS(250));
        lcd_draw_rect_fill(s_spi, 32, 182, step * 17, 10, COLOR_CYAN);

        char buf_cnt[16];
        snprintf(buf_cnt, sizeof(buf_cnt), "BLE: %-2d", ble_scanner_total());
        lcd_draw_string(s_spi, 76, 14, buf_cnt, COLOR_BLANCO, COLOR_GRIS_OSC, 2);
    }

    // Congelamos la foto para que el usuario pueda mirarla tranquilo
    ble_scanner_detener();
    s_total_ble = ble_scanner_leer(s_ble_devs, BLE_MAX_DISPOSITIVOS);
    s_t_ble_scan_ms   = t_ini_scan;
    s_ble_scan_dur_ms = uptime_ms() - t_ini_scan;

    // Evitamos toques fantasma que se hayan acumulado en la espera
    xQueueReset(s_cola);

    lcd_draw_rect_fill(s_spi, 0, 45, LCD_WIDTH, 236, COLOR_NEGRO);
    render_lista_ble(*seleccion);
}

static void mostrar_detalle_ble(int idx) {
    if (idx < 0 || idx >= s_total_ble) return;
    const ble_dispositivo_t *d = &s_ble_devs[idx];
    uint16_t color_est = obtener_color_ble(d);

    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera("BLE INSPECTOR", color_est);

    lcd_draw_string(s_spi, 12, 56, "NAME:", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
    const char *nom = (d->nombre[0] != '\0') ? d->nombre : "<HIDDEN / NO NAME>";
    lcd_draw_string(s_spi, 12, 70, nom, COLOR_BLANCO, COLOR_NEGRO, 2);

    char mac_str[20];
    ble_mac_a_texto(d->addr, mac_str, sizeof(mac_str));
    lcd_draw_string(s_spi, 12, 102, "MAC ADDRESS:", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
    lcd_draw_string(s_spi, 12, 116, mac_str, COLOR_CYAN, COLOR_NEGRO, 2);

    char linea_tipo[40];
    snprintf(linea_tipo, sizeof(linea_tipo), "MAC TYPE:   %s", ble_mac_tipo_texto(d->mac_tipo));
    lcd_draw_string(s_spi, 12, 150, linea_tipo, color_est, COLOR_NEGRO, 1);

    char linea_fab[40];
    if (d->company_id != 0xFFFF) {
        snprintf(linea_fab, sizeof(linea_fab), "VENDOR: %s (0x%04X)", d->company_nombre, d->company_id);
    } else {
        snprintf(linea_fab, sizeof(linea_fab), "VENDOR: N/A");
    }
    lcd_draw_string(s_spi, 12, 170, linea_fab, COLOR_BLANCO, COLOR_NEGRO, 1);

    char linea_stats[40];
    snprintf(linea_stats, sizeof(linea_stats), "SIGNAL: %ddBm | PKTS: %lu",
             (int)d->rssi, (unsigned long)d->pkt_total);
    lcd_draw_string(s_spi, 12, 190, linea_stats, COLOR_BLANCO, COLOR_NEGRO, 1);

    lcd_draw_rect_fill(s_spi, 12, 215, 216, 48, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 12, 215, 6, 48, color_est);
    if (d->sospechoso) {
        lcd_draw_string(s_spi, 24, 224, "STATUS: SUSPICIOUS", COLOR_ROJO, COLOR_GRIS_OSC, 1);
        lcd_draw_string(s_spi, 24, 242, d->motivo, COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    } else if (d->mac_tipo == MAC_PUBLICA) {
        lcd_draw_string(s_spi, 24, 224, "STATUS: TRACKABLE", COLOR_AMARILLO, COLOR_GRIS_OSC, 1);
        lcd_draw_string(s_spi, 24, 242, "PUBLIC FIXED MAC EXPOSED", COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    } else {
        lcd_draw_string(s_spi, 24, 224, "STATUS: PRIVACY OK", COLOR_VERDE, COLOR_GRIS_OSC, 1);
        lcd_draw_string(s_spi, 24, 242, "MAC ROTATION ACTIVE", COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    }

    lcd_draw_rect_fill(s_spi, 20, 278, 200, 32, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 20, 278, 200, 2, COLOR_MAGENTA);
    lcd_draw_string(s_spi, 55, 287, "BACK TO LIST", COLOR_BLANCO, COLOR_GRIS_OSC, 2);
}

// --- Utilidades, canvas de dibujo y calibración del touch ---

static void mostrar_pantalla_ejecucion(int index) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 45, menu_carrusel[index].color_acento);
    // Pantalla para herramientas aún no implementadas (p. ej. SPI Bus Monitor)
    lcd_draw_string(s_spi, 30, 15, "NOT AVAILABLE", COLOR_NEGRO, menu_carrusel[index].color_acento, 2);

    lcd_draw_string(s_spi, 20, 120, menu_carrusel[index].nombre_corto, menu_carrusel[index].color_acento, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 20, 155, "PLANNED FOR THE TFG", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    lcd_draw_string(s_spi, 25, 260, "CLICK TO EXIT", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
}

static void mostrar_pantalla_dibujo(void) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 33, LCD_WIDTH, 2, COLOR_CYAN);
    lcd_draw_string(s_spi, 15, 10, "TEST CANVAS", COLOR_CYAN, COLOR_GRIS_OSC, 2);
    lcd_draw_string(s_spi, 25, 300, "CLICK TO EXIT", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
}

static void dibujar_diana(uint16_t cx, uint16_t cy, uint16_t color) {
    lcd_draw_rect_fill(s_spi, cx - 7, cy - 1, 15, 3, color);
    lcd_draw_rect_fill(s_spi, cx - 1, cy - 7, 3, 15, color);
    lcd_draw_rect_fill(s_spi, cx - 1, cy - 1, 3, 3, COLOR_BLANCO);
}

static void ejecutar_calibracion_tactil(void) {
    uint16_t raw_ax = 0, raw_ay = 0;
    uint16_t raw_bx = 0, raw_by = 0;

    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 33, LCD_WIDTH, 2, COLOR_AMARILLO);
    lcd_draw_string(s_spi, 15, 10, "CALIBRATION 1/2", COLOR_AMARILLO, COLOR_GRIS_OSC, 2);

    lcd_draw_string(s_spi, 30, 140, "TOUCH THE CENTER", COLOR_BLANCO, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 30, 165, "OF THE TARGET", COLOR_BLANCO, COLOR_NEGRO, 2);
    dibujar_diana(CAL_P1_X, CAL_P1_Y, COLOR_AMARILLO);

    while (!touch_read_raw(&raw_ax, &raw_ay)) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    while (touch_pressed()) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    vTaskDelay(pdMS_TO_TICKS(200));

    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 0, 33, LCD_WIDTH, 2, COLOR_CYAN);
    lcd_draw_string(s_spi, 15, 10, "CALIBRATION 2/2", COLOR_CYAN, COLOR_GRIS_OSC, 2);

    lcd_draw_string(s_spi, 30, 140, "TOUCH THE CENTER", COLOR_BLANCO, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 30, 165, "OF THE TARGET", COLOR_BLANCO, COLOR_NEGRO, 2);
    dibujar_diana(CAL_P2_X, CAL_P2_Y, COLOR_CYAN);

    while (!touch_read_raw(&raw_bx, &raw_by)) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    while (touch_pressed()) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    vTaskDelay(pdMS_TO_TICKS(200));

    touch_set_calibration(raw_ax, raw_ay, raw_bx, raw_by);
    s_esperando_soltar_touch = true;

    lcd_fill_color(s_spi, COLOR_NEGRO);
    lcd_draw_rect_fill(s_spi, 0, 0, LCD_WIDTH, 35, COLOR_VERDE);
    lcd_draw_string(s_spi, 30, 10, "CALIBRATION OK", COLOR_NEGRO, COLOR_VERDE, 2);
    lcd_draw_string(s_spi, 30, 130, "DATA SAVED", COLOR_VERDE, COLOR_NEGRO, 2);
    lcd_draw_string(s_spi, 25, 260, "CLICK TO EXIT", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    accion_encoder_t ev;
    while (1) {
        if (xQueueReceive(s_cola, &ev, portMAX_DELAY) == pdTRUE) {
            if (ev == ACCION_CLICK || ev == ACCION_CLICK_LARGO) break;
        }
    }
}

// Imprime una cadena escapando caracteres que romperian el JSON
static void json_print_escaped(const char *s) {
    putchar('"');
    if (s != NULL) {
        for (; *s != '\0'; s++) {
            unsigned char c = (unsigned char)*s;
            if (c == '"' || c == '\\') {
                putchar('\\');
                putchar(c);
            } else if (c >= 0x20 && c <= 0x7E) {
                putchar(c);
            } else {
                putchar(' ');
            }
        }
    }
    putchar('"');
}

static void exportar_auditoria_uart(void) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera("EXPORT TO PC", COLOR_VERDE);
    lcd_draw_string(s_spi, 20, 110, "SENDING JSON...", COLOR_VERDE, COLOR_NEGRO, 2);

    stats_monitor_t wstats;
    wifi_monitor_obtener_stats(&wstats, false);

    ble_spam_stats_t bspam;
    ble_spam_obtener_stats(&bspam);

    // Silenciamos los logs de otras tareas (NimBLE, Wi-Fi...) para que no
    // se cuelen a mitad de la línea JSON y la corrompan
    esp_log_level_set("*", ESP_LOG_NONE);

    // static: 32 eventos x 28 B no deben ir a la pila de la tarea de UI
    static evento_deauth_t evs[MAX_EVENTOS_DEAUTH];
    int n_ev = wifi_monitor_leer_eventos(evs, MAX_EVENTOS_DEAUTH);   // más reciente primero

    printf("\n===AUDIT_JSON_START===\n");

    // --- Metadatos: permiten a la IA saber cuándo se tomó cada dato ---
    printf("{\"meta\":{\"schema\":2,\"uptime_ms\":%lu},", (unsigned long)uptime_ms());
    printf("\"wifi_scan\":{\"t_ms\":%lu},", (unsigned long)s_t_wifi_scan_ms);

    // --- Redes Wi-Fi ---
    printf("\"wifi_networks\":[");
    for (int i = 0; i < s_total_redes; i++) {
        const char *riesgo_txt = (s_redes[i].riesgo == RIESGO_ALTO) ? "HIGH" :
                                 (s_redes[i].riesgo == RIESGO_MEDIO) ? "MEDIUM" : "LOW";
        char bssid[20];
        wifi_mac_a_texto(s_redes[i].bssid, bssid, sizeof(bssid));
        printf("%s{\"ssid\":", (i > 0) ? "," : "");
        json_print_escaped(s_redes[i].ssid);
        printf(",\"bssid\":\"%s\",\"ch\":%d,\"rssi\":%d,\"sec\":",
               bssid, (int)s_redes[i].canal, (int)s_redes[i].rssi);
        json_print_escaped(s_redes[i].seguridad_txt);
        printf(",\"risk\":\"%s\"}", riesgo_txt);
    }

    // --- Monitor (Sniffer / Deauth): última sesión ---
    printf("],\"wifi_monitor\":{\"tool\":\"%s\",\"t_start_ms\":%lu,\"duration_ms\":%lu,"
           "\"pkts\":%lu,\"deauth_total\":%lu,\"deauth_broadcast_total\":%lu,\"last_deauth_ch\":%d",
           s_mon_herramienta,
           (unsigned long)s_t_mon_ini_ms,
           (unsigned long)duracion_sesion(s_t_mon_ini_ms, s_t_mon_fin_ms),
           (unsigned long)wstats.total_pkts,
           (unsigned long)wstats.deauth_total,
           (unsigned long)wstats.deauth_broadcast_total,
           (int)wstats.ultimo_canal_deauth);

    printf(",\"events\":[");
    for (int i = 0; i < n_ev; i++) {
        char src[20], dst[20], bss[20];
        wifi_mac_a_texto(evs[i].src, src, sizeof(src));
        wifi_mac_a_texto(evs[i].dst, dst, sizeof(dst));
        wifi_mac_a_texto(evs[i].bssid, bss, sizeof(bss));
        printf("%s{\"t_ms\":%lu,\"ch\":%u,\"type\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\","
               "\"bssid\":\"%s\",\"reason\":%u,\"broadcast\":%s,\"protected\":%s}",
               (i > 0) ? "," : "", (unsigned long)evs[i].t_ms, (unsigned)evs[i].canal,
               evs[i].disassoc ? "DISASSOC" : "DEAUTH", src, dst, bss,
               (unsigned)evs[i].reason,
               evs[i].broadcast ? "true" : "false",
               evs[i].protegido ? "true" : "false");
    }
    printf("]},");

    // --- BLE ---
    printf("\"ble_scan\":{\"t_ms\":%lu,\"duration_ms\":%lu},",
           (unsigned long)s_t_ble_scan_ms, (unsigned long)s_ble_scan_dur_ms);

    printf("\"ble_devices\":[");
    for (int i = 0; i < s_total_ble; i++) {
        const ble_dispositivo_t *d = &s_ble_devs[i];
        char mac_str[20];
        ble_mac_a_texto(d->addr, mac_str, sizeof(mac_str));

        printf("%s{\"mac\":\"%s\",\"mac_type\":\"%s\",\"name\":",
               (i > 0) ? "," : "", mac_str, ble_mac_tipo_texto(d->mac_tipo));
        json_print_escaped(d->nombre);
        printf(",\"vendor\":");
        json_print_escaped((d->company_id != 0xFFFF) ? d->company_nombre : "N/A");
        printf(",\"rssi\":%d,\"pkts\":%lu,\"seen_ms\":%lu,\"suspicious\":%s,\"reason\":",
               (int)d->rssi,
               (unsigned long)d->pkt_total,
               (unsigned long)(d->ultimo_ms - d->primer_ms),
               d->sospechoso ? "true" : "false");
        json_print_escaped(d->motivo);
        printf("}");
    }

    printf("],\"ble_spam\":{\"duration_ms\":%lu,\"alerts\":%lu,\"spam_pkts\":%lu,\"all_ble_pkts\":%lu,\"last_type\":",
           (unsigned long)duracion_sesion(s_t_spam_ini_ms, s_t_spam_fin_ms),
           (unsigned long)bspam.total_alertas,
           (unsigned long)bspam.total_pkts_spam,
           (unsigned long)bspam.total_pkts_ble);
    json_print_escaped(bspam.ultimo_ataque);
    printf("}}\n===AUDIT_JSON_END===\n");
    fflush(stdout);

    esp_log_level_set("*", CONFIG_LOG_DEFAULT_LEVEL);   // Restaurar nivel por defecto

    // Confirmacion visual en pantalla
    lcd_draw_rect_fill(s_spi, 0, 95, LCD_WIDTH, 160, COLOR_NEGRO);
    lcd_draw_string(s_spi, 32, 105, "EXPORT OK!", COLOR_VERDE, COLOR_NEGRO, 2);

    char buf[40];
    snprintf(buf, sizeof(buf), "WIFI NETS: %-3d", s_total_redes);
    lcd_draw_string(s_spi, 24, 150, buf, COLOR_CYAN, COLOR_NEGRO, 2);

    snprintf(buf, sizeof(buf), "BLE DEVS:  %-3d", s_total_ble);
    lcd_draw_string(s_spi, 24, 180, buf, COLOR_MAGENTA, COLOR_NEGRO, 2);

    lcd_draw_string(s_spi, 20, 260, "CLICK TO RETURN", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    // Esperar click del encoder para volver
    xQueueReset(s_cola);
    accion_encoder_t ev;
    while (1) {
        if (xQueueReceive(s_cola, &ev, portMAX_DELAY) == pdTRUE) {
            if (ev == ACCION_CLICK || ev == ACCION_CLICK_LARGO) break;
        }
    }
}

// --- Vistas del flamante Spoofer Bluetooth ---

static void mostrar_pantalla_spoofer(ble_spoof_perfil_t perfil) {
    const ble_spoof_info_t *info = ble_spoofer_info(perfil);

    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera("BLE SPOOFER", COLOR_ROJO);

    // Número de perfil a la vista en la esquina superior
    char buf_idx[16];
    snprintf(buf_idx, sizeof(buf_idx), "%d/%d", (int)perfil + 1, (int)BLE_SPOOF_TOTAL);
    lcd_draw_string(s_spi, 190, 10, buf_idx, COLOR_GRIS_CLARO, COLOR_GRIS_OSC, 1);

    lcd_draw_rect_fill(s_spi, 10, 55, 220, 50, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 10, 55, 6, 50, COLOR_ROJO);
    lcd_draw_string(s_spi, 24, 68, info->nombre, COLOR_BLANCO, COLOR_GRIS_OSC, 2);

    char buf_desc[40];
    snprintf(buf_desc, sizeof(buf_desc), "%.36s", info->descripcion);
    lcd_draw_string(s_spi, 14, 116, buf_desc, COLOR_AMARILLO, COLOR_NEGRO, 1);

    char buf_obj[32];
    snprintf(buf_obj, sizeof(buf_obj), "TARGET: %s", info->objetivo);
    lcd_draw_string(s_spi, 14, 134, buf_obj, COLOR_CYAN, COLOR_NEGRO, 1);

    // Limpiamos la zona de datos de abajo a machete rellenando de negro
    lcd_draw_rect_fill(s_spi, 10, 160, 220, 100, COLOR_NEGRO);

    // Pistas rápidas de qué hacer con el encoder
    if (ble_spoofer_activo()) {
        lcd_draw_string(s_spi, 10, 302, "CLICK: STOP & EXIT                ", COLOR_ROJO, COLOR_NEGRO, 1);
    } else {
        lcd_draw_string(s_spi, 10, 302, "TURN=PROFILE CLICK=SPOOF HOLD=BACK", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
    }
}

static void actualizar_estado_spoofer(ble_spoof_perfil_t perfil) {
    if (ble_spoofer_activo()) {
        // Alerta roja: ¡Estamos tirando tramas al aire!
        lcd_draw_rect_fill(s_spi, 10, 162, 220, 40, COLOR_ROJO);
        lcd_draw_string(s_spi, 35, 174, "EMITTING BEACONS...", COLOR_BLANCO, COLOR_ROJO, 2);

        // Subimos el contador para que vean que la cosa avanza
        char buf_cnt[40];
        // Estimación (tiempo / intervalo), no un recuento real del controlador
        snprintf(buf_cnt, sizeof(buf_cnt), "EST. BEACONS: %-6lu", (unsigned long)ble_spoofer_beacons_emitidos());
        lcd_draw_string(s_spi, 14, 214, buf_cnt, COLOR_CYAN, COLOR_NEGRO, 1);

        char buf_pl[40];
        snprintf(buf_pl, sizeof(buf_pl), "PAYLOAD: %d bytes | 3 BLE channels",
                 (int)ble_spoofer_info(perfil)->payload_len);
        lcd_draw_string(s_spi, 14, 232, buf_pl, COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

        lcd_draw_string(s_spi, 10, 302, "CLICK: STOP & EXIT                ", COLOR_ROJO, COLOR_NEGRO, 1);
    } else {
        // En espera: caja gris apagada
        lcd_draw_rect_fill(s_spi, 10, 162, 220, 40, COLOR_GRIS_OSC);
        lcd_draw_string(s_spi, 50, 174, "READY TO EMIT", COLOR_GRIS_CLARO, COLOR_GRIS_OSC, 2);

        lcd_draw_rect_fill(s_spi, 14, 214, 212, 30, COLOR_NEGRO);
        lcd_draw_string(s_spi, 10, 302, "TURN=PROFILE CLICK=SPOOF HOLD=BACK", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
    }
}

static void iniciar_pantalla_ble_spam(void) {
    lcd_fill_color(s_spi, COLOR_NEGRO);
    dibujar_cabecera("BLE SPAM DETECT", COLOR_AMARILLO);
    lcd_draw_string(s_spi, 25, 302, "CLICK OR TOUCH TO EXIT", COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
}

static void actualizar_pantalla_ble_spam(void) {
    ble_spam_stats_t st;
    ble_spam_obtener_stats(&st);

    uint16_t color_estado = st.alerta_activa ? COLOR_ROJO : COLOR_VERDE;

    lcd_draw_rect_fill(s_spi, 15, 58, 210, 62, COLOR_GRIS_OSC);
    lcd_draw_rect_fill(s_spi, 15, 58, 210, 4, color_estado);

    if (st.alerta_activa) {
        lcd_draw_string(s_spi, 26, 72, "SPAM ALERT!  ", COLOR_ROJO, COLOR_GRIS_OSC, 2);
        lcd_draw_string(s_spi, 26, 98, st.ultimo_ataque, COLOR_BLANCO, COLOR_GRIS_OSC, 1);
    } else {
        lcd_draw_string(s_spi, 35, 72, "STATUS: OK   ", COLOR_VERDE, COLOR_GRIS_OSC, 2);
        lcd_draw_string(s_spi, 26, 98, "MONITORING 2.4GHZ", COLOR_GRIS_CLARO, COLOR_GRIS_OSC, 1);
    }

    char buf[40];
    snprintf(buf, sizeof(buf), "3S: %3lu PKT | 10S: %2lu MAC",
             (unsigned long)st.pkts_ventana, (unsigned long)st.macs_ventana);
    lcd_draw_string(s_spi, 16, 138, buf, COLOR_CYAN, COLOR_NEGRO, 1);

    snprintf(buf, sizeof(buf), "ALERTS CAUGHT: %-6lu   ", (unsigned long)st.total_alertas);
    lcd_draw_string(s_spi, 16, 165, buf,
                    st.total_alertas > 0 ? COLOR_AMARILLO : COLOR_BLANCO, COLOR_NEGRO, 1);

    snprintf(buf, sizeof(buf), "LAST TYPE: %-13s", st.ultimo_ataque);
    lcd_draw_string(s_spi, 16, 190, buf, COLOR_BLANCO, COLOR_NEGRO, 1);

    snprintf(buf, sizeof(buf), "SPAM PKTS: %-7lu      ", (unsigned long)st.total_pkts_spam);
    lcd_draw_string(s_spi, 16, 215, buf, COLOR_GRIS_CLARO, COLOR_NEGRO, 1);

    snprintf(buf, sizeof(buf), "ALL BLE:   %-7lu      ", (unsigned long)st.total_pkts_ble);
    lcd_draw_string(s_spi, 16, 240, buf, COLOR_GRIS_CLARO, COLOR_NEGRO, 1);
}

// =========================================================================
// CORAZÓN DEL INTERFAZ: PROCESADOR PRINCIPAL (ENCODER + TOUCH)
// =========================================================================

static void tarea_interfaz(void *pvParameters) {
    accion_encoder_t accion;
    estado_ui_t estado_actual = ESTADO_MENU_PRINCIPAL;
    ble_spoof_perfil_t op_spoof_perfil = BLE_SPOOF_AIRPODS;

    int op_principal = 0;
    int op_sub_wifi = 0;
    int op_sub_traffic = 0;
    int op_sub_ble = 0;
    int op_sub_tactil = 0;
    int op_lista_wifi = 0;
    int op_lista_ble = 0;

    uint8_t canal_fijo_sniffer = 0;
    uint8_t canal_hopping = 1;
    uint8_t canal_fijo_deauth = 0;
    uint32_t pico_deauth = 0;

    actualizar_carrusel_principal(op_principal, true);

    while (1) {
        // Ajustamos la velocidad de refresco base en función de si estamos en un modo "estresante"
        TickType_t wait_time = pdMS_TO_TICKS(30);
        if (estado_actual == ESTADO_TEST_DIBUJO) {
            wait_time = pdMS_TO_TICKS(15);
        } else if (estado_actual == ESTADO_WIFI_SNIFFER || estado_actual == ESTADO_WIFI_DEAUTH || estado_actual == ESTADO_BLE_SPAM) {
            wait_time = pdMS_TO_TICKS(200);
        } else if (estado_actual == ESTADO_BLE_SPOOFER) {
            wait_time = pdMS_TO_TICKS(500); // 0.5s le sobra para ir refrescando los contadores de beacons
        }

        bool hay_evento = (xQueueReceive(s_cola, &accion, wait_time) == pdTRUE);

        // --- Atendemos los dedazos a la pantalla según la vista ---
        if (!hay_evento) {
            uint16_t tx = 0, ty = 0;

            if (estado_actual == ESTADO_MENU_PRINCIPAL && detectar_toque_unico(&tx, &ty)) {
                if ((tx < 60 && ty >= 90 && ty <= 190) || (ty >= 258 && tx < 85)) {
                    accion = ACCION_IZQUIERDA;
                    hay_evento = true;
                } else if ((tx > 180 && ty >= 90 && ty <= 190) || (ty >= 258 && tx > 155)) {
                    accion = ACCION_DERECHA;
                    hay_evento = true;
                } else if ((tx >= 60 && tx <= 180 && ty >= 50 && ty <= 245) ||
                           (ty >= 258 && tx >= 85 && tx <= 155)) {
                    accion = ACCION_CLICK;
                    hay_evento = true;
                }
            } else if (estado_actual == ESTADO_SUBMENU_WIFI && detectar_toque_unico(&tx, &ty)) {
                int tocada = detectar_tarjeta_tocada(tx, ty, TOTAL_SUB_WIFI);
                if (tocada >= 0) {
                    if (tocada != op_sub_wifi) {
                        dibujar_tarjeta(submenu_wifi, op_sub_wifi, false);
                        op_sub_wifi = tocada;
                        dibujar_tarjeta(submenu_wifi, op_sub_wifi, true);
                        vTaskDelay(pdMS_TO_TICKS(80));
                    }
                    accion = ACCION_CLICK;
                    hay_evento = true;
                }
            } else if (estado_actual == ESTADO_SUBMENU_TRAFFIC && detectar_toque_unico(&tx, &ty)) {
                int tocada = detectar_tarjeta_tocada(tx, ty, TOTAL_SUB_TRAFFIC);
                if (tocada >= 0) {
                    if (tocada != op_sub_traffic) {
                        dibujar_tarjeta(submenu_traffic, op_sub_traffic, false);
                        op_sub_traffic = tocada;
                        dibujar_tarjeta(submenu_traffic, op_sub_traffic, true);
                        vTaskDelay(pdMS_TO_TICKS(80));
                    }
                    accion = ACCION_CLICK;
                    hay_evento = true;
                }
            } else if (estado_actual == ESTADO_WIFI_FINDER && detectar_toque_unico(&tx, &ty)) {
                if (ty <= 44) {
                    if (tx <= 55) {
                        // Atrás SIN borrar s_redes: la foto se conserva para EXPORT TO PC
                        estado_actual = ESTADO_SUBMENU_WIFI;
                        render_menu_completo(submenu_wifi, TOTAL_SUB_WIFI, op_sub_wifi, "WIFI AUDIT", COLOR_CYAN);
                        continue;
                    } else if (tx >= 184) {
                        ejecutar_escaneo_wifi_ui(&op_lista_wifi);
                        continue;
                    }
                } else if (ty >= 280) {
                    accion = (tx < 120) ? ACCION_DERECHA : ACCION_IZQUIERDA;
                    hay_evento = true;
                } else if (s_total_redes > 0 && ty >= 48) {
                    int slot = (ty - 48) / 58;
                    int idx = ((op_lista_wifi / 4) * 4) + slot;
                    if (slot < 4 && idx < s_total_redes) {
                        op_lista_wifi = idx;
                        estado_actual = ESTADO_WIFI_DETALLE;
                        mostrar_detalle_wifi(op_lista_wifi);
                        continue;
                    }
                }
            } else if (estado_actual == ESTADO_WIFI_DETALLE && detectar_toque_unico(&tx, &ty)) {
                accion = ACCION_CLICK;
                hay_evento = true;
            } else if ((estado_actual == ESTADO_WIFI_SNIFFER || estado_actual == ESTADO_WIFI_DEAUTH) &&
                       detectar_toque_unico(&tx, &ty)) {
                if (ty <= 44 && tx <= 55) {
                    accion = ACCION_CLICK;                 // Botón "<": salir
                    hay_evento = true;
                } else if (ty >= 280) {
                    accion = (tx < 120) ? ACCION_IZQUIERDA : ACCION_DERECHA;   // CH- | CH+
                    hay_evento = true;
                }
            } else if (estado_actual == ESTADO_SUBMENU_BLE && detectar_toque_unico(&tx, &ty)) {
                int tocada = detectar_tarjeta_tocada(tx, ty, TOTAL_SUB_BLE);
                if (tocada >= 0) {
                    if (tocada != op_sub_ble) {
                        dibujar_tarjeta(submenu_ble, op_sub_ble, false);
                        op_sub_ble = tocada;
                        dibujar_tarjeta(submenu_ble, op_sub_ble, true);
                        vTaskDelay(pdMS_TO_TICKS(80));
                    }
                    accion = ACCION_CLICK;
                    hay_evento = true;
                }
            } else if (estado_actual == ESTADO_BLE_SCAN && detectar_toque_unico(&tx, &ty)) {
                // ¿Han tapizado la barra superior?
                if (ty <= 44) {
                    if (tx <= 55) {
                        // Limpiamos y volvemos al submenú general del Bluetooth
                        // No borramos s_ble_devs: es la foto que usa EXPORT TO PC
                        ble_scanner_detener();
                        ble_scanner_limpiar();
                        estado_actual = ESTADO_SUBMENU_BLE;
                        render_menu_completo(submenu_ble, TOTAL_SUB_BLE, op_sub_ble, "BLE AUDIT", COLOR_MAGENTA);
                        continue;
                    } else if (tx >= 184) {
                        // Tiramos a escanear otra vez de cero
                        ejecutar_refresco_ble_ui(&op_lista_ble);
                        continue;
                    }
                }
                // ¿Están toqueteando los botones de subir/bajar?
                else if (ty >= 280) {
                    if (tx < 120) {
                        accion = ACCION_DERECHA;
                        hay_evento = true;
                    } else {
                        accion = ACCION_IZQUIERDA;
                        hay_evento = true;
                    }
                }
                // ¿Pulsaron directo sobre un item de la lista del medio?
                else if (s_total_ble > 0 && ty >= 48 && ty < 280) {
                    int slot = (ty - 48) / 58;
                    int idx = ((op_lista_ble / 4) * 4) + slot;
                    if (idx < s_total_ble) {
                        op_lista_ble = idx;
                        estado_actual = ESTADO_BLE_DETALLE;
                        mostrar_detalle_ble(op_lista_ble);
                        continue;
                    }
                }
            } else if (estado_actual == ESTADO_BLE_DETALLE && detectar_toque_unico(&tx, &ty)) {
                accion = ACCION_CLICK;
                hay_evento = true;
            } else if (estado_actual == ESTADO_SUBMENU_TACTIL && detectar_toque_unico(&tx, &ty)) {
                int tocada = detectar_tarjeta_tocada(tx, ty, TOTAL_SUB_TACTIL);
                if (tocada >= 0) {
                    if (tocada != op_sub_tactil) {
                        dibujar_tarjeta(submenu_tactil, op_sub_tactil, false);
                        op_sub_tactil = tocada;
                        dibujar_tarjeta(submenu_tactil, op_sub_tactil, true);
                        vTaskDelay(pdMS_TO_TICKS(80));
                    }
                    accion = ACCION_CLICK;
                    hay_evento = true;
                }
            } else if (estado_actual == ESTADO_BLE_SPAM && detectar_toque_unico(&tx, &ty)) {
                accion = ACCION_CLICK;
                hay_evento = true;
            }

        }

        // --- Motor principal de eventos (si tocó algo el encoder o emulamos una acción táctil) ---
        if (hay_evento) {

            if (estado_actual == ESTADO_MENU_PRINCIPAL) {
                int ant = op_principal;
                if (accion == ACCION_DERECHA) {
                    op_principal = (op_principal + 1) % TOTAL_PRINCIPAL;
                } else if (accion == ACCION_IZQUIERDA) {
                    op_principal = (op_principal - 1 + TOTAL_PRINCIPAL) % TOTAL_PRINCIPAL;
                } else if (accion == ACCION_CLICK) {
                    if (op_principal == 0) {
                        estado_actual = ESTADO_SUBMENU_WIFI;
                        op_sub_wifi = 0;
                        render_menu_completo(submenu_wifi, TOTAL_SUB_WIFI, op_sub_wifi, "WIFI AUDIT", COLOR_CYAN);
                    } else if (op_principal == 1) {
                        estado_actual = ESTADO_SUBMENU_BLE;
                        op_sub_ble = 0;
                        render_menu_completo(submenu_ble, TOTAL_SUB_BLE, op_sub_ble, "BLE AUDIT", COLOR_MAGENTA);
                    } else if (op_principal == 3) {
                        estado_actual = ESTADO_SUBMENU_TACTIL;
                        op_sub_tactil = 0;
                        render_menu_completo(submenu_tactil, TOTAL_SUB_TACTIL, op_sub_tactil, "SETTINGS", COLOR_AMARILLO);
                    } else {
                        estado_actual = ESTADO_EJECUTANDO;
                        mostrar_pantalla_ejecucion(op_principal);
                    }
                    continue;
                }

                if (ant != op_principal) {
                    actualizar_carrusel_principal(op_principal, false);
                }

            } else if (estado_actual == ESTADO_SUBMENU_WIFI) {
                int ant = op_sub_wifi;
                if (accion == ACCION_DERECHA) {
                    op_sub_wifi = (op_sub_wifi + 1) % TOTAL_SUB_WIFI;
                } else if (accion == ACCION_IZQUIERDA) {
                    op_sub_wifi = (op_sub_wifi - 1 + TOTAL_SUB_WIFI) % TOTAL_SUB_WIFI;
                } else if (accion == ACCION_CLICK) {
                    if (op_sub_wifi == 0) {
                        estado_actual = ESTADO_WIFI_FINDER;
                        ejecutar_escaneo_wifi_ui(&op_lista_wifi);
                    } else if (op_sub_wifi == 1) {
                        estado_actual = ESTADO_SUBMENU_TRAFFIC;
                        op_sub_traffic = 0;
                        render_menu_completo(submenu_traffic, TOTAL_SUB_TRAFFIC, op_sub_traffic, "TRAFFIC ANALYZ", COLOR_VERDE);
                    } else if (op_sub_wifi == 2) {
                        estado_actual = ESTADO_MENU_PRINCIPAL;
                        actualizar_carrusel_principal(op_principal, true);
                    }
                    continue;
                } else if (accion == ACCION_CLICK_LARGO) {
                    estado_actual = ESTADO_MENU_PRINCIPAL;
                    actualizar_carrusel_principal(op_principal, true);
                    continue;
                }

                if (ant != op_sub_wifi) {
                    dibujar_tarjeta(submenu_wifi, ant, false);
                    dibujar_tarjeta(submenu_wifi, op_sub_wifi, true);
                }

            } else if (estado_actual == ESTADO_SUBMENU_TRAFFIC) {
                int ant = op_sub_traffic;
                if (accion == ACCION_DERECHA) {
                    op_sub_traffic = (op_sub_traffic + 1) % TOTAL_SUB_TRAFFIC;
                } else if (accion == ACCION_IZQUIERDA) {
                    op_sub_traffic = (op_sub_traffic - 1 + TOTAL_SUB_TRAFFIC) % TOTAL_SUB_TRAFFIC;
                } else if (accion == ACCION_CLICK) {
                    if (op_sub_traffic == 0) {
                        estado_actual = ESTADO_WIFI_SNIFFER;
                        canal_fijo_sniffer = 0;
                        canal_hopping = 1;
                        iniciar_pantalla_sniffer();
                        wifi_monitor_iniciar(canal_hopping);
                        s_mon_herramienta = "SNIFFER";
                        s_t_mon_ini_ms = uptime_ms();
                        s_t_mon_fin_ms = 0;
                    } else if (op_sub_traffic == 1) {
                        estado_actual = ESTADO_WIFI_DEAUTH;
                        canal_fijo_deauth = 0;     
                        canal_hopping = 1;
                        pico_deauth = 0;
                        iniciar_pantalla_deauth();
                        wifi_monitor_iniciar(canal_hopping);
                        s_mon_herramienta = "DEAUTH";
                        s_t_mon_ini_ms = uptime_ms();
                        s_t_mon_fin_ms = 0;
                    } else if (op_sub_traffic == 2) {
                        estado_actual = ESTADO_SUBMENU_WIFI;
                        render_menu_completo(submenu_wifi, TOTAL_SUB_WIFI, op_sub_wifi, "WIFI AUDIT", COLOR_CYAN);
                    }
                    continue;
                } else if (accion == ACCION_CLICK_LARGO) {
                    estado_actual = ESTADO_SUBMENU_WIFI;
                    render_menu_completo(submenu_wifi, TOTAL_SUB_WIFI, op_sub_wifi, "WIFI AUDIT", COLOR_CYAN);
                    continue;
                }

                if (ant != op_sub_traffic) {
                    dibujar_tarjeta(submenu_traffic, ant, false);
                    dibujar_tarjeta(submenu_traffic, op_sub_traffic, true);
                }

            } else if (estado_actual == ESTADO_SUBMENU_BLE) {
                int ant = op_sub_ble;
                if (accion == ACCION_DERECHA) {
                    op_sub_ble = (op_sub_ble + 1) % TOTAL_SUB_BLE;
                } else if (accion == ACCION_IZQUIERDA) {
                    op_sub_ble = (op_sub_ble - 1 + TOTAL_SUB_BLE) % TOTAL_SUB_BLE;
                } else if (accion == ACCION_CLICK) {
                    if (op_sub_ble == 0) {
                        // A mirar bichos por el aire
                        estado_actual = ESTADO_BLE_SCAN;
                        lcd_fill_color(s_spi, COLOR_NEGRO);
                        ejecutar_refresco_ble_ui(&op_lista_ble);

                    } else if (op_sub_ble == 1) {
                        // Arrancamos el menú del spoofer
                        estado_actual = ESTADO_BLE_SPOOFER;
                        op_spoof_perfil = BLE_SPOOF_AIRPODS;
                        mostrar_pantalla_spoofer(op_spoof_perfil);
                        actualizar_estado_spoofer(op_spoof_perfil);

                    } else if (op_sub_ble == 2) {
                        estado_actual = ESTADO_BLE_SPAM;
                        ble_spam_reset();
                        s_t_spam_ini_ms = uptime_ms();
                        s_t_spam_fin_ms = 0;
                        iniciar_pantalla_ble_spam();
                        ble_scanner_iniciar();
                        actualizar_pantalla_ble_spam();
                    } else if (op_sub_ble == 3) {
                        ble_scanner_detener();
                        ble_scanner_limpiar();
                        estado_actual = ESTADO_MENU_PRINCIPAL;
                        actualizar_carrusel_principal(op_principal, true);
                    }
                    continue;
                } else if (accion == ACCION_CLICK_LARGO) {
                    ble_scanner_detener();
                    ble_scanner_limpiar();
                    estado_actual = ESTADO_MENU_PRINCIPAL;
                    actualizar_carrusel_principal(op_principal, true);
                    continue;
                }

                if (ant != op_sub_ble) {
                    dibujar_tarjeta(submenu_ble, ant, false);
                    dibujar_tarjeta(submenu_ble, op_sub_ble, true);
                }

            } else if (estado_actual == ESTADO_BLE_SCAN) {
                if (accion == ACCION_CLICK_LARGO) {        // Atrás con el encoder
                    ble_scanner_detener();
                    ble_scanner_limpiar();
                    estado_actual = ESTADO_SUBMENU_BLE;
                    render_menu_completo(submenu_ble, TOTAL_SUB_BLE, op_sub_ble, "BLE AUDIT", COLOR_MAGENTA);
                    continue;
                }
                if (accion == ACCION_CLICK) {
                    if (s_total_ble > 0) {
                        estado_actual = ESTADO_BLE_DETALLE;
                        mostrar_detalle_ble(op_lista_ble);
                    } else {
                        ble_scanner_detener();
                        ble_scanner_limpiar();
                        estado_actual = ESTADO_SUBMENU_BLE;
                        render_menu_completo(submenu_ble, TOTAL_SUB_BLE, op_sub_ble, "BLE AUDIT", COLOR_MAGENTA);
                    }
                    continue;
                } else if (s_total_ble > 0) {
                    int ant = op_lista_ble;
                    if (accion == ACCION_DERECHA) {
                        op_lista_ble = (op_lista_ble + 1) % s_total_ble;
                    } else if (accion == ACCION_IZQUIERDA) {
                        op_lista_ble = (op_lista_ble - 1 + s_total_ble) % s_total_ble;
                    }
                    if (ant != op_lista_ble) {
                        render_lista_ble(op_lista_ble);
                    }
                }

            } else if (estado_actual == ESTADO_BLE_DETALLE) {
                if (accion == ACCION_CLICK || accion == ACCION_CLICK_LARGO) {
                    estado_actual = ESTADO_BLE_SCAN;
                    lcd_fill_color(s_spi, COLOR_NEGRO);
                    render_lista_ble(op_lista_ble);
                    continue;
                }
                
            } else if (estado_actual == ESTADO_BLE_SPOOFER) {
                if (accion == ACCION_CLICK_LARGO) {
                    // Atrás: se puede salir sin llegar a emitir (antes solo click = emitir)
                    ble_spoofer_detener();                 // No hace nada si no está activo
                    estado_actual = ESTADO_SUBMENU_BLE;
                    render_menu_completo(submenu_ble, TOTAL_SUB_BLE, op_sub_ble, "BLE AUDIT", COLOR_MAGENTA);
                    continue;
                }
                if (accion == ACCION_CLICK) {
                    if (ble_spoofer_activo()) {
                        // Si ya está lanzando cosas, lo paramos y vamos pa'trás
                        ble_spoofer_detener();
                        estado_actual = ESTADO_SUBMENU_BLE;
                        render_menu_completo(submenu_ble, TOTAL_SUB_BLE, op_sub_ble, "BLE AUDIT", COLOR_MAGENTA);
                    } else {
                        // Empezamos a marear en el perfil seleccionado
                        if (ble_spoofer_iniciar(op_spoof_perfil, false)) {
                            actualizar_estado_spoofer(op_spoof_perfil);
                        } else {
                            // Si falla, mostramos error en pantalla y pausamos un segundo
                            lcd_draw_rect_fill(s_spi, 10, 162, 220, 40, COLOR_ROJO);
                            lcd_draw_string(s_spi, 25, 174, "ERROR AL INICIAR", COLOR_BLANCO, COLOR_ROJO, 2);
                            lcd_draw_string(s_spi, 14, 214, "REVISA EL PUERTO SERIE", COLOR_AMARILLO, COLOR_NEGRO, 1);
                            vTaskDelay(pdMS_TO_TICKS(1000)); // Damos tiempo a leer el error
                        }
                    }
                    continue; // <--- ESTO ES VITAL PARA QUE EL TÁCTIL SIGA VIVO
                } else if (!ble_spoofer_activo()) {
                    // Si NO está activo, dejamos que naveguen por los perfiles
                    int ant = (int)op_spoof_perfil;
                    if (accion == ACCION_DERECHA) {
                        op_spoof_perfil = (ble_spoof_perfil_t)((op_spoof_perfil + 1) % BLE_SPOOF_TOTAL);
                    } else if (accion == ACCION_IZQUIERDA) {
                        op_spoof_perfil = (ble_spoof_perfil_t)((op_spoof_perfil - 1 + BLE_SPOOF_TOTAL) % BLE_SPOOF_TOTAL);
                    }
                    if ((int)op_spoof_perfil != ant) {
                        mostrar_pantalla_spoofer(op_spoof_perfil);
                        actualizar_estado_spoofer(op_spoof_perfil);
                    }
                }  
            } else if (estado_actual == ESTADO_BLE_SPAM) {
                if (accion == ACCION_CLICK || accion == ACCION_CLICK_LARGO) {
                    ble_scanner_detener();
                    s_t_spam_fin_ms = uptime_ms();
                    estado_actual = ESTADO_SUBMENU_BLE;
                    render_menu_completo(submenu_ble, TOTAL_SUB_BLE, op_sub_ble, "BLE AUDIT", COLOR_MAGENTA);
                    continue;
                }
            } else if (estado_actual == ESTADO_WIFI_FINDER) {
                if (accion == ACCION_CLICK_LARGO) {
                    // Atrás sin borrar s_redes (se conserva para EXPORT TO PC)
                    estado_actual = ESTADO_SUBMENU_WIFI;
                    render_menu_completo(submenu_wifi, TOTAL_SUB_WIFI, op_sub_wifi, "WIFI AUDIT", COLOR_CYAN);
                    continue;
                }
                if (accion == ACCION_CLICK) {
                    if (s_total_redes > 0) {
                        estado_actual = ESTADO_WIFI_DETALLE;
                        mostrar_detalle_wifi(op_lista_wifi);
                    } else {
                        estado_actual = ESTADO_SUBMENU_WIFI;
                        render_menu_completo(submenu_wifi, TOTAL_SUB_WIFI, op_sub_wifi, "WIFI AUDIT", COLOR_CYAN);
                    }
                    continue;
                } else if (s_total_redes > 0) {
                    int ant = op_lista_wifi;
                    if (accion == ACCION_DERECHA) {
                        op_lista_wifi = (op_lista_wifi + 1) % s_total_redes;
                    } else if (accion == ACCION_IZQUIERDA) {
                        op_lista_wifi = (op_lista_wifi - 1 + s_total_redes) % s_total_redes;
                    }
                    if (ant != op_lista_wifi) {
                        render_lista_wifi(op_lista_wifi);
                    }
                }

            } else if (estado_actual == ESTADO_WIFI_DETALLE) {
                if (accion == ACCION_CLICK || accion == ACCION_CLICK_LARGO) {
                    estado_actual = ESTADO_WIFI_FINDER;
                    lcd_fill_color(s_spi, COLOR_NEGRO);
                    render_lista_wifi(op_lista_wifi);
                    continue;
                }

            } else if (estado_actual == ESTADO_WIFI_SNIFFER) {
                if (accion == ACCION_CLICK || accion == ACCION_CLICK_LARGO) {
                    wifi_monitor_detener();
                    s_t_mon_fin_ms = uptime_ms();
                    estado_actual = ESTADO_SUBMENU_TRAFFIC;
                    render_menu_completo(submenu_traffic, TOTAL_SUB_TRAFFIC, op_sub_traffic, "TRAFFIC ANALYZ", COLOR_VERDE);
                    continue;
                } else if (accion == ACCION_DERECHA) {
                    canal_fijo_sniffer = (canal_fijo_sniffer + 1) % 14;
                    if (canal_fijo_sniffer > 0) wifi_monitor_set_canal(canal_fijo_sniffer);
                } else if (accion == ACCION_IZQUIERDA) {
                    canal_fijo_sniffer = (canal_fijo_sniffer + 13) % 14;
                    if (canal_fijo_sniffer > 0) wifi_monitor_set_canal(canal_fijo_sniffer);
                }

            } else if (estado_actual == ESTADO_WIFI_DEAUTH) {
                if (accion == ACCION_CLICK || accion == ACCION_CLICK_LARGO) {
                    wifi_monitor_detener();
                    s_t_mon_fin_ms = uptime_ms();
                    estado_actual = ESTADO_SUBMENU_TRAFFIC;
                    render_menu_completo(submenu_traffic, TOTAL_SUB_TRAFFIC, op_sub_traffic, "TRAFFIC ANALYZ", COLOR_VERDE);
                    continue;
                } else if (accion == ACCION_DERECHA) {
                    canal_fijo_deauth = (canal_fijo_deauth + 1) % 14;
                    if (canal_fijo_deauth > 0) wifi_monitor_set_canal(canal_fijo_deauth);
                } else if (accion == ACCION_IZQUIERDA) {
                    canal_fijo_deauth = (canal_fijo_deauth + 13) % 14;
                    if (canal_fijo_deauth > 0) wifi_monitor_set_canal(canal_fijo_deauth);
                }

            } else if (estado_actual == ESTADO_SUBMENU_TACTIL) {
                int ant_sub = op_sub_tactil;
                if (accion == ACCION_DERECHA) {
                    op_sub_tactil = (op_sub_tactil + 1) % TOTAL_SUB_TACTIL;
                } else if (accion == ACCION_IZQUIERDA) {
                    op_sub_tactil = (op_sub_tactil - 1 + TOTAL_SUB_TACTIL) % TOTAL_SUB_TACTIL;
                } else if (accion == ACCION_CLICK) {
                    if (op_sub_tactil == 0) {
                        estado_actual = ESTADO_TEST_DIBUJO;
                        mostrar_pantalla_dibujo();
                    } else if (op_sub_tactil == 1) {
                        estado_actual = ESTADO_CALIBRACION;
                        ejecutar_calibracion_tactil();
                        estado_actual = ESTADO_SUBMENU_TACTIL;
                        render_menu_completo(submenu_tactil, TOTAL_SUB_TACTIL, op_sub_tactil, "SETTINGS", COLOR_AMARILLO);
                    } else if (op_sub_tactil == 2) {
                        exportar_auditoria_uart();
                        render_menu_completo(submenu_tactil, TOTAL_SUB_TACTIL, op_sub_tactil, "SETTINGS", COLOR_AMARILLO);
                    } else if (op_sub_tactil == 3) {
                        estado_actual = ESTADO_MENU_PRINCIPAL;
                        actualizar_carrusel_principal(op_principal, true);
                    }
                    continue;
                } else if (accion == ACCION_CLICK_LARGO) {
                    estado_actual = ESTADO_MENU_PRINCIPAL;
                    actualizar_carrusel_principal(op_principal, true);
                    continue;
                }

                if (ant_sub != op_sub_tactil) {
                    dibujar_tarjeta(submenu_tactil, ant_sub, false);
                    dibujar_tarjeta(submenu_tactil, op_sub_tactil, true);
                }

            } else if (estado_actual == ESTADO_EJECUTANDO) {
                if (accion == ACCION_CLICK || accion == ACCION_CLICK_LARGO) {
                    estado_actual = ESTADO_MENU_PRINCIPAL;
                    actualizar_carrusel_principal(op_principal, true);
                }
            } else if (estado_actual == ESTADO_TEST_DIBUJO) {
                if (accion == ACCION_CLICK || accion == ACCION_CLICK_LARGO) {
                    estado_actual = ESTADO_SUBMENU_TACTIL;
                    render_menu_completo(submenu_tactil, TOTAL_SUB_TACTIL, op_sub_tactil, "SETTINGS", COLOR_AMARILLO);
                }
            }
        }

        // --- Refrescado dinámico (sólo para vistas que están vivas y actualizándose) ---
        if (estado_actual == ESTADO_WIFI_SNIFFER) {
            if (canal_fijo_sniffer == 0) {
                canal_hopping = (canal_hopping % 13) + 1;
                wifi_monitor_set_canal(canal_hopping);
                actualizar_pantalla_sniffer(0, canal_hopping);
            } else {
                actualizar_pantalla_sniffer(canal_fijo_sniffer, canal_fijo_sniffer);
            }
        } else if (estado_actual == ESTADO_WIFI_DEAUTH) {
            if (canal_fijo_deauth == 0) {
                canal_hopping = (canal_hopping % 13) + 1;
                wifi_monitor_set_canal(canal_hopping);
            }
            actualizar_pantalla_deauth(canal_fijo_deauth, canal_hopping, &pico_deauth);
        } else if (estado_actual == ESTADO_TEST_DIBUJO) {
            uint16_t tx = 0, ty = 0;
            if (touch_read(&tx, &ty)) {
                if (ty > 36 && ty < 295) {
                    uint16_t px = (tx >= 2) ? (tx - 2) : 0;
                    uint16_t py = (ty >= 2) ? (ty - 2) : 0;
                    lcd_draw_rect_fill(s_spi, px, py, 5, 5, COLOR_CYAN);
                }
            }
        } else if (estado_actual == ESTADO_BLE_SPOOFER) {
            // Actualizamos la caja del spoofer para que se vea el contador subir
            if (ble_spoofer_activo()) {
                actualizar_estado_spoofer(op_spoof_perfil);
            }
        } else if (estado_actual == ESTADO_BLE_SPAM) {
            actualizar_pantalla_ble_spam();
        }
    }
}

void ui_start(spi_device_handle_t spi, QueueHandle_t cola_eventos) {
    s_spi = spi;
    s_cola = cola_eventos;
    xTaskCreate(tarea_interfaz, "UI_Task", 8192, NULL, 2, NULL);
}