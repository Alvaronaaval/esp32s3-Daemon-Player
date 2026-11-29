# ESP32-S3 Daemon Player

[English](README.md) · **Español**

![Daemon Player](docs/img/device.jpg)

Dispositivo portátil de auditoría inalámbrica basado en un ESP32-S3. Escucha de forma pasiva el tráfico Wi-Fi de 2,4 GHz y Bluetooth Low Energy, detecta comportamientos típicos de ataque directamente en la placa y permite exportar cada sesión al PC, donde un script en Python genera un informe de auditoría con un modelo de lenguaje que se ejecuta en local.

Proyecto de la asignatura Proyectos de Ciberseguridad (U-tad), base del futuro Trabajo de Fin de Grado.

## Funcionalidades

**Wi-Fi**

- Network Finder: lista táctil de redes cercanas con canal, señal y cifrado. Al tocar una red se abre su ficha (NET INSPECTOR) con el BSSID y una valoración del cifrado.
- Sniffer: recuento de paquetes y beacons por canal en tiempo real, con cambio de canal desde la pantalla.
- Deauth Detect: detecta ráfagas de tramas de desautenticación y desasociación, guarda canal, código de motivo, origen y destino, y muestra el pico por cada 200 ms.

**Bluetooth LE**

- BLE Scanner: lista de dispositivos con fabricante, tipo de dirección y valoración de privacidad.
- Spam Detect: detector de spam de anuncios BLE (ventanas emergentes falsas en Apple, Samsung, Windows y Android). Usa una ventana deslizante con dos reglas: rotación de direcciones (4 o más MACs en 10 s y al menos 12 paquetes en 3 s) e inundación (300 o más paquetes en 3 s). Reconoce las firmas de Apple, Samsung, Microsoft Swift Pair y Google Fast Pair.
- BLE Spoofer: emisor de anuncios de prueba, pensado únicamente para validar el detector en un entorno controlado.

**Exportación y análisis con IA**

- Export to PC: envía la sesión completa por USB como un JSON delimitado entre `===AUDIT_JSON_START===` y `===AUDIT_JSON_END===`, con los logs silenciados durante el envío.
- `pc_analyzer/audit_analyzer.py`: recibe el JSON, lo guarda como evidencia, lo sanea, calcula los hallazgos de forma determinista y pide al modelo que redacte el informe en castellano.

## Capturas

| Detector de desautenticación | Detector de spam BLE |
| --- | --- |
| ![Deauth Detect](docs/img/deauth_detect.jpg) | ![BLE Spam Detect](docs/img/ble_spam_detect.jpg) |

En `pc_analyzer/examples/` hay una captura real anonimizada y el informe que generó el modelo.

## Hardware

| Componente | Modelo |
| --- | --- |
| Microcontrolador | ESP32-S3-DevKitC-1 N16R8 (16 MB flash, 8 MB PSRAM octal) |
| Pantalla | ST7789 240×320 por SPI |
| Panel táctil | XPT2046 (comparte el bus SPI2) |
| Encoder | EC11 con pulsador |

| Señal | GPIO |
| --- | --- |
| SPI2 MOSI / MISO / SCLK | 11 / 13 / 12 |
| LCD CS / DC / RST | 10 / 9 / 14 |
| Táctil CS / IRQ | 1 / 2 |
| Encoder CLK / DT / SW | 6 / 7 / 5 |

## Estructura del proyecto

```
├── CMakeLists.txt
├── sdkconfig.defaults        Configuración base (flash 16 MB, PSRAM, NimBLE, 1000 Hz)
├── main
│   ├── main.c                Arranque e inicialización
│   ├── ui.c / ui.h           Máquina de estados de la interfaz y exportación JSON
│   ├── wifi_audit.c / .h     Escaneo, sniffer y detector de desautenticación
│   ├── ble_audit.c / .h      Escáner BLE y detector de spam
│   ├── ble_spoofer.c / .h    Emisor de anuncios de prueba
│   ├── st7789.c / .h         Driver de la pantalla
│   ├── touch.c / .h          Driver táctil y calibración (guardada en NVS)
│   ├── encoder.c / .h        Encoder con click corto y pulsación larga
│   └── font5x7.h             Fuente de mapa de bits
└── pc_analyzer
    ├── audit_analyzer.py     Recepción, saneado y análisis con IA
    ├── requirements.txt
    ├── examples/             Captura anonimizada e informe de ejemplo
    └── capturas/             Evidencias e informes generados (ignorada por git)
```

## Compilar y flashear el firmware

Requiere ESP-IDF 6.1.

```bash
idf.py set-target esp32s3
idf.py build
idf.py -p COM3 flash
```

Para ver los logs sin reiniciar la placa (y sin perder los datos de la sesión):

```bash
idf.py -p COM3 monitor --no-reset
```

## Uso del dispositivo

El menú principal es un carrusel con las secciones WIFI, BLE, SPI (reservada para el TFG) y CONFIG. Todo se maneja indistintamente con la pantalla táctil o con el encoder: girar para moverse, click para entrar y pulsación larga (700 ms) para volver atrás desde cualquier pantalla. En el primer arranque conviene calibrar el táctil desde CONFIG > CALIBRATE.

Para exportar una sesión: CONFIG > EXPORT TO PC, con el analizador ya escuchando en el PC.

## Analizador en el PC

### Instalación

```bash
cd pc_analyzer
python -m venv .venv
.venv\Scripts\activate          # en Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

Además hace falta [Ollama](https://ollama.com) con un modelo descargado. El proyecto se ha validado con `qwen3:14b`:

```bash
ollama pull qwen3:14b
```

### Ejecución

```powershell
python audit_analyzer.py COM3
```

Antes de lanzarlo hay que cerrar el monitor serie de ESP-IDF, ya que el puerto solo puede abrirlo un programa. El script abre el puerto sin reiniciar la placa, espera la exportación y genera en `capturas/`:

- `captura_<fecha>.json`: evidencia original.
- `wifi_<fecha>.csv`, `ble_<fecha>.csv`, `deauth_<fecha>.csv`: tablas para revisar a mano.
- `informe_ia_<fecha>_<modelo>_<hora>.md`: informe generado.
- `comparativa_modelos.csv`: tiempos y tokens de cada ejecución.

Para reanalizar una captura ya guardada sin usar la placa:

```bash
python audit_analyzer.py --archivo capturas/captura_<fecha>.json
```

### Variables de entorno

| Variable | Por defecto | Uso |
| --- | --- | --- |
| `ESP32_PORT` | `COM3` | Puerto serie si no se pasa como argumento |
| `ESP32_BAUD` | `115200` | Velocidad del puerto |
| `AI_PROVIDER` | `ollama` | `ollama` (local) u `openai` |
| `AI_MODEL` | `qwen3:14b` | Modelo a usar (si no está instalado, el script lista los disponibles) |
| `AI_CTX` | `16384` | Ventana de contexto que se pide a Ollama |
| `AI_SEED` | `42` | Semilla para resultados reproducibles (temperatura 0) |
| `AI_THINK` | `false` | Activa el modo de razonamiento si el modelo lo soporta |
| `AI_TIMEOUT` | `300` | Tiempo máximo de espera en segundos |
| `AI_API_KEY` | vacío | Solo para el proveedor `openai` |

## Protección del componente de IA

- **Ejecución local:** con Ollama ningún dato capturado sale del equipo. El proveedor `openai` existe como alternativa, pero envía los datos saneados a un servicio externo y no se recomienda.
- **Seudónimos:** las direcciones MAC se sustituyen por un HMAC-SHA256 con una sal aleatoria por ejecución, conservando solo el prefijo del fabricante.
- **Saneado:** los SSID y nombres BLE los controla cualquiera que emita, así que se limpian y se acotan antes de llegar al modelo.
- **Inyección de prompt:** los datos van dentro de una etiqueta `<telemetry_data>` y el prompt de sistema obliga a tratarlos solo como datos.
- **Hallazgos deterministas:** gemelos malvados, redes abiertas, interpretación de la desautenticación y spam BLE se calculan en Python. El modelo redacta, no decide.
- **Control de contexto:** el script estima el tamaño del prompt y avisa si podría quedar truncado (Ollama recorta por defecto a 2048 tokens sin avisar).

## Problemas frecuentes

- **`PermissionError` al abrir el puerto:** el monitor de ESP-IDF o otro programa lo tiene abierto. Ciérralo y vuelve a lanzar el script.
- **Error 404 de Ollama:** el modelo indicado en `AI_MODEL` no está instalado. Revisa `ollama list`.
- **La placa se reinicia al abrir el monitor:** usa `--no-reset` para no perder la sesión.
- **Informe incompleto o en inglés:** el prompt se ha truncado. Sube `AI_CTX`.

## Aviso legal

Herramienta con fines educativos y defensivos. Úsala solo sobre redes y dispositivos propios o con autorización expresa. El BLE Spoofer debe emplearse únicamente en un entorno controlado para probar el detector.

## Licencia

MIT. Consulta [LICENSE](LICENSE).

## Autor

Álvaro Naval · Grado en Ingeniería del Software, especialidad en Ciberseguridad · U-tad
