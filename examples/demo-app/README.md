# Demo app (banco de pruebas)

Repositorio pequeño con casos **deliberadamente vulnerables y casos limpios**
para probar Compliance Harness Desktop. No es una aplicación funcional.
El escaneo produce **17 hallazgos** (10 críticos, 7 altos) y **16 señales** de
indicadores sobre 11 archivos; `backend/clean.py` es el control negativo y no
debe generar hallazgos. El grafo de arquitectura tiene 11 nodos y 3 imports
internos (`web/src/api.js → utils/users.js`, `backend/app.py → helpers.py →
formatting.py`), con 5 archivos primarios y 3 archivos adicionales en alcance
de flujo (`helpers.py`, `formatting.py`, `users.js`).

Para escanearlo desde la app, elige esta carpeta:

```text
examples/demo-app
```

Casos incluidos:

- `backend/app.py`: PII en logs, taint simple, caché con email, exposición en
  respuesta admin, token de reseteo en redirección, API key hardcodeada y
  expuesta, exportación CSV con RUT/email, envío HTTP a un CRM, borrado físico
  de `customers` y limpieza corta de `orders`.
- `backend/helpers.py` y `backend/formatting.py`: utilidades importadas por
  `app.py` (nodos de alcance de flujo, sin hallazgos propios).
- `backend/clean.py`: logging con enmascaramiento (no debe generar hallazgos).
- `web/src/api.js`: PII en consola y respuesta admin en JavaScript.
- `web/src/components/*.vue`: señales de consentimiento, política y edad.
- `ruby/`: log con RUT/email y respuesta admin en Ruby.
- `db/migrations/003_cleanup.sql`: `DELETE` sobre `invoices` con ventana corta.

También puedes ejecutar el motor sin interfaz:

```powershell
cargo run --manifest-path crates/core/Cargo.toml --bin harness-scan -- examples/demo-app --text
```
