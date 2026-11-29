# ESP32-S3 Daemon Player

**English** · [Español](README.es.md)

![ESP-IDF](https://img.shields.io/badge/ESP--IDF-v6.1-E7352C?logo=espressif&logoColor=white)
![Target](https://img.shields.io/badge/target-ESP32--S3-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![LLM](https://img.shields.io/badge/LLM-Ollama%20(local)-black)
![License](https://img.shields.io/badge/license-MIT-green)

A pocket-sized wireless auditing device built on the ESP32-S3. It passively listens to 2.4 GHz Wi-Fi and Bluetooth Low Energy traffic, detects common attack patterns on the device itself and exports each session to a PC, where a Python script turns it into an audit report using a language model that runs **locally**.

<p align="center">
  <img src="docs/img/device.jpg" alt="Daemon Player prototype on a breadboard showing the main menu" width="420">
</p>

Built for the *Cybersecurity Projects* course at U-tad (Madrid). It will be extended into my final degree project.

## Features

### Wi-Fi

- **Network Finder**: touch-driven list of nearby networks with channel, signal and encryption. Tapping a network opens its detail screen (BSSID and an assessment of its encryption).
- **Sniffer**: live packet and beacon counters per channel, with on-screen channel switching.
- **Deauth Detect**: detects bursts of deauthentication and disassociation frames and records channel, reason code, source, destination and the peak per 200 ms window.

### Bluetooth LE

- **BLE Scanner**: device list with vendor, address type and a privacy assessment.
- **Spam Detect**: detects BLE advertisement spam, the kind of attack that floods phones with fake pairing pop-ups (Apple, Samsung, Windows, Android). It uses a sliding window with two rules:
  - *Address rotation*: 4 or more distinct MACs in 10 s with at least 12 packets in 3 s.
  - *Flood*: 300 or more packets in 3 s, regardless of the number of addresses.

  It also recognises Apple, Samsung, Microsoft Swift Pair and Google Fast Pair signatures. Opening a pair of AirPods (160 to 180 packets) does not trigger it.
- **BLE Spoofer**: test advertisement emitter, meant only for validating the detector in a controlled environment.

### Export and AI analysis

- **Export to PC**: sends the full session over USB as JSON between `===AUDIT_JSON_START===` and `===AUDIT_JSON_END===` markers, with logging muted during the transfer.
- **`pc_analyzer/audit_analyzer.py`**: receives the JSON, stores it as evidence, sanitizes it, computes the findings deterministically and asks the model to write the report.

| Deauth detector | BLE spam detector |
| --- | --- |
| ![Deauth Detect screen during an active attack](docs/img/deauth_detect.jpg) | ![BLE Spam Detect in OK and alert states](docs/img/ble_spam_detect.jpg) |

A real, anonymized session and the report the model produced from it are available in [`pc_analyzer/examples/`](pc_analyzer/examples/).

## How it works

```
 ESP32-S3 (passive Wi-Fi + NimBLE)
        │  on-device detection, touch UI
        ▼
 USB serial ── JSON session ──►  audit_analyzer.py
                                   │ sanitize, pseudonymize,
                                   │ deterministic findings
                                   ▼
                                 Ollama (local LLM) ──► Markdown report
```

The model **writes** the report; it does not decide what is an attack. Every finding (evil twins, open networks, deauth interpretation, BLE spam) is computed in Python before the model sees the data.

## AI component security

- **Local execution**: with Ollama, no captured data leaves the machine. An `openai` provider exists as an alternative, but it sends the sanitized data to an external service and is not recommended.
- **Pseudonymization**: MAC addresses are replaced with an HMAC-SHA256 pseudonym using a random per-run salt. Only the vendor prefix (OUI) is kept.
- **Sanitization**: SSIDs and BLE names are attacker-controlled, so they are cleaned and length-limited before reaching the model.
- **Prompt injection defense**: data is wrapped in a `<telemetry_data>` tag and the system prompt requires the model to treat it strictly as data.
- **Context checks**: the script requests a 16k-token context and warns if the prompt might be truncated (Ollama silently truncates to 2048 tokens by default).
- **Reproducibility**: temperature 0 and a fixed seed.

## Hardware

| Component | Part |
| --- | --- |
| MCU | ESP32-S3-DevKitC-1 N16R8 (16 MB flash, 8 MB octal PSRAM) |
| Display | ST7789 240×320, SPI |
| Touch panel | XPT2046 (shares SPI2) |
| Input | EC11 rotary encoder with push button |

| Signal | GPIO |
| --- | --- |
| SPI2 MOSI / MISO / SCLK | 11 / 13 / 12 |
| LCD CS / DC / RST | 10 / 9 / 14 |
| Touch CS / IRQ | 1 / 2 |
| Encoder CLK / DT / SW | 6 / 7 / 5 |

## Project structure

```
├── main
│   ├── main.c                Startup and initialization
│   ├── ui.c / ui.h           UI state machine and JSON export
│   ├── wifi_audit.c / .h     Scanner, sniffer and deauth detector
│   ├── ble_audit.c / .h      BLE scanner and spam detector
│   ├── ble_spoofer.c / .h    Test advertisement emitter
│   ├── st7789.c / .h         Display driver
│   ├── touch.c / .h          Touch driver and calibration (stored in NVS)
│   └── encoder.c / .h        Encoder with short click and long press
├── pc_analyzer
│   ├── audit_analyzer.py     Capture, sanitization and AI analysis
│   ├── requirements.txt
│   └── examples/             Anonymized capture and sample report
├── docs/img/                 Photos used in this README
└── sdkconfig.defaults        Flash, PSRAM, NimBLE and FreeRTOS settings
```

## Getting started

### Firmware

Requires [ESP-IDF v6.1](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/get-started/index.html).

```bash
idf.py set-target esp32s3
idf.py build
idf.py -p COM3 flash
```

To read the logs without resetting the board (and losing the session data):

```bash
idf.py -p COM3 monitor --no-reset
```

### Using the device

The main menu is a carousel with **WIFI**, **BLE**, **SPI** (reserved for future work) and **CONFIG**. Everything can be driven from the touch screen or the encoder: rotate to move, click to enter, long press (700 ms) to go back from any screen. Calibrate the touch panel on first boot from *CONFIG > CALIBRATE*.

To export a session, start the analyzer on the PC and select *CONFIG > EXPORT TO PC*.

### PC analyzer

```bash
cd pc_analyzer
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
ollama pull qwen3:14b
python audit_analyzer.py COM3
```

Close the ESP-IDF monitor first: only one program can hold the serial port. The script opens the port without resetting the board, waits for the export and writes to `capturas/`:

- `captura_<date>.json`: original evidence.
- `wifi_<date>.csv`, `ble_<date>.csv`, `deauth_<date>.csv`: tables for manual review.
- `informe_ia_<date>_<model>_<time>.md`: the generated report.
- `comparativa_modelos.csv`: timing and token metrics for every run.

To re-analyze a saved capture without the board:

```bash
python audit_analyzer.py --archivo examples/captura_ejemplo.json
```

#### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `ESP32_PORT` | `COM3` | Serial port when not passed as an argument |
| `ESP32_BAUD` | `115200` | Baud rate |
| `AI_PROVIDER` | `ollama` | `ollama` (local) or `openai` |
| `AI_MODEL` | `qwen3:14b` | Model to use (if missing, the script lists the installed ones) |
| `AI_CTX` | `16384` | Context window requested from Ollama |
| `AI_SEED` | `42` | Seed for reproducible output |
| `AI_THINK` | `false` | Enables reasoning mode if the model supports it |
| `AI_TIMEOUT` | `300` | Request timeout in seconds |
| `AI_API_KEY` | empty | Only for the `openai` provider |

## Troubleshooting

- **`PermissionError` opening the port**: the ESP-IDF monitor or another program is holding it.
- **Ollama returns 404**: the model in `AI_MODEL` is not installed. Check `ollama list`.
- **The board resets when opening the monitor**: use `--no-reset`.
- **Incomplete or English report**: the prompt was truncated. Increase `AI_CTX`.

## Roadmap

- SPI bus monitor (placeholder already in the menu).
- microSD logging of sessions.
- Battery power and an enclosure.

## Disclaimer

This project is for educational and defensive purposes. Only use it on networks and devices you own or are explicitly authorized to test. The BLE Spoofer must only be used in a controlled environment to test the detector.

## License

[MIT](LICENSE) © 2026 Álvaro Naval
