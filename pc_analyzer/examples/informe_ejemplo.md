# Informe de Auditoría de Ciberseguridad Inalámbrica

## 1. Resumen ejecutivo del entorno

El entorno analizado presenta un **nivel de riesgo global bajo**, con algunas señales de **riesgo medio** en redes Wi-Fi y **dispositivos BLE con direcciones no rastreables**. No se detectaron actividades de ataque activo (como deauth o spam BLE), pero se observan algunas señales de comportamiento inusual en dispositivos BLE. No se encontraron redes maliciosas ni intentos de inyección de prompts.

---

## 2. Auditoría Wi-Fi

### Redes detectadas:
- **Total de redes**: 12
- **Redes ocultas**: 1
- **Seguridad**: 10 redes con WPA2, 1 con WPA/WPA2, 1 con WPA2/3
- **Riesgo**: 10 redes con riesgo bajo, 2 con riesgo medio

### Canales ocupados:
- **Canal 1**: 2 redes
- **Canal 4**: 2 redes
- **Canal 6**: 1 red
- **Canal 8**: 2 redes
- **Canal 11**: 2 redes
- **Canal 12**: 2 redes
- **Canal 13**: 1 red

### Eventos de Deauth:
- **Total detectadas**: 0
- **Duración de monitoreo**: 13.239 ms
- **Tasa por minuto**: 0.0 eventos/min
- **Broadcast**: 0
- **Protegidas (PMF)**: 0

### Notas:
- No se detectaron eventos de deauth ni tramas de desasociación, lo que sugiere ausencia de herramientas de ataque activo.
- **Redes con riesgo medio**:
  - **"NETWORK-07"** (WPA/WPA2)
  - **"NETWORK-10"** (WPA2/3)
- **Red oculta**: una red con SSID vacío, lo que podría indicar un intento de ocultar su presencia, aunque no se puede confirmar como evil twin sin más análisis.

---

## 3. Auditoría BLE

### Resumen general:
- **Total de dispositivos BLE detectados**: 21
- **Tipos de direcciones**:
  - **RPA (resoluble)**: 6
  - **NRPA (no resoluble)**: 6
  - **PUB (pública)**: 3
  - **RND (aleatoria estática)**: 6
- **Fabricantes principales**:
  - **Apple**: 10
  - **N/A**: 6
  - **Desconocido**: 2
  - **Microsoft**: 2
  - **Samsung**: 1

### Dispositivos sospechosos:
- **6 dispositivos con direcciones NRPA** (no resolubles), lo que puede indicar intentos de evitar el rastreo, aunque no necesariamente malicioso.
- **Ejemplos**:
  - `3D:09:E0:#f3ebb8` (Microsoft, NRPA)
  - `12:53:F4:#6589a6` (Microsoft, NRPA)
  - `22:27:B2:#69b59f` (N/A, NRPA)

### Spam BLE:
- **Spam BLE detectado**: 47 paquetes
- **Último tipo de spam**: **APPLE POPUP**
- **Alertas**: 0 (no se activó el umbral de alerta)
- **Total de paquetes BLE**: 1085
- **Duración del monitoreo**: 25.46 segundos

---

## 4. Anomalías o posibles intentos de manipulación

- **Redes con riesgo medio**:
  - **"NETWORK-07"** (WPA/WPA2): no se detecta inmediatamente como maliciosa, pero su seguridad es más débil que WPA2/3.
  - **"NETWORK-10"** (WPA2/3): seguridad más alta, pero no se detecta como maliciosa.
- **Red oculta**: una red con SSID vacío, lo que podría ser un intento de ocultar su presencia, aunque no se puede confirmar como evil twin sin más análisis.
- **Dispositivos BLE con direcciones NRPA**: 6 dispositivos con direcciones no resolubles, lo que puede indicar intentos de evitar el rastreo, aunque no necesariamente malicioso.
- **Spam BLE**: se detectaron 47 paquetes de tipo **APPLE POPUP**, lo que podría indicar intentos de provocar ventanas emergentes de emparejamiento en dispositivos cercanos. Sin embargo, no se activó alerta por umbral.

---

## 5. Recomendaciones técnicas prioritarias

1. **Monitoreo continuo de redes Wi-Fi**:
   - Revisar periódicamente redes con riesgo medio (como "NETWORK-07" y "NETWORK-10") para confirmar su legítimidad.
   - Verificar si la red oculta con SSID vacío es legítima o si podría ser un **evil twin**.

2. **Auditoría de dispositivos BLE**:
   - Investigar los dispositivos con direcciones **NRPA** para confirmar si son legítimos o si podrían estar siendo utilizados para evitar el rastreo.
   - Monitorear continuamente por **spam BLE** (especialmente de tipo **APPLE POPUP**, **SAMSUNG**, **FAST PAIR**, etc.), ya que pueden ser señales de ataque.

3. **Implementar PMF (802.11w)**:
   - En redes Wi-Fi, implementar **PMF** para proteger las tramas de gestión y evitar la falsificación de deauth.

4. **Configurar alertas de spam BLE**:
   - Ajustar umbrales de alerta para detectar **spam BLE** de forma más temprana, especialmente en entornos con alta densidad de dispositivos BLE.

5. **Evitar direcciones NRPA en dispositivos legítimos**:
   - Si los dispositivos BLE legítimos usan **NRPA**, se recomienda revisar su configuración, ya que puede dificultar la identificación en caso de incidentes.

---

**Nota final**: No se detectaron intentos de inyección de prompts ni de manipulación directa en los datos capturados. Sin embargo, se recomienda mantener un monitoreo activo y revisar periódicamente los resultados para detectar cambios en el entorno.