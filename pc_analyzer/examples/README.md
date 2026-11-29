# Example output

- `captura_ejemplo.json`: a real session exported by the device (schema 2). SSIDs have been replaced with `NETWORK-XX` and the last three bytes of every MAC address have been randomized. Vendor prefixes are kept.
- `informe_ejemplo.md`: the report that `qwen3:14b` generated from that session, unedited except for the same SSID replacements. It is raw model output and may contain small inaccuracies.

To reproduce the analysis without the board:

```bash
python audit_analyzer.py --archivo examples/captura_ejemplo.json
```

Generated files go to `capturas/`, which is ignored by git.
