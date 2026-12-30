# Visión — Compliance Harness Desktop

## En una frase

Una aplicación de escritorio, local y confiable que, al apuntarla a una carpeta
de código, muestra qué partes pueden incumplir la **Ley 21.719** de protección
de datos personales, con evidencia concreta y un camino claro de corrección.

## El problema

Hoy el compliance de la Ley 21.719 depende de revisar código y documentos a
mano. Los equipos de desarrollo no tienen una forma simple de saber, antes de
publicar o de auditar, si están filtrando datos personales a logs, exponiendo
campos en respuestas, borrando información antes de tiempo o dejando controles
legales sin responsable.

El harness original ya tiene la metodología: controles legales, reglas,
análisis de flujo (taint), catálogo normativo y tests de calibración. Pero está
pensado como herramienta de línea de comandos dentro de un entorno Python y
mezcla el detector con la construcción del propio harness (skills, agentes,
demo clínica/e-commerce).

## En qué consiste

Compliance Harness Desktop separa el detector del resto y lo convierte en un
producto de escritorio:

- **Motor Rust:** recorre un repositorio local, aplica las reglas de detección
  y devuelve hallazgos trazables a un control legal.
- **Packs embebidos:** el catálogo normativo viaja dentro del binario; la app
  funciona sin internet. Actualizarlo es actualizar la app.
- **Interfaz Tauri + Vue:** elegir una ruta, escanear, ver los hallazgos con
  severidad y evidencia, exportar el reporte.
- **Checklist por control:** para lo que no se puede probar solo con código,
  el usuario puede marcar **Pendiente / Listo / No aplica**, dejar una nota y,
  si quiere, adjuntar evidencia. Adjuntar es opcional.
- **Persistencia local (SQLite):** estados del checklist e historial de
  escaneos en la máquina del usuario, sin nube.

## Principios

1. **Local y offline por diseño.** El código analizado no sale de la máquina;
   la app no ejecuta el código que escanea.
2. **Honestidad sobre la cobertura.** Hay tres tipos de control y se muestran
   distinto: los que se pueden probar en el código, los que son indicadores que
   requieren revisión y los que son documentales/manuales. No se inventan
   detectores donde no los hay: se marca `insufficient_evidence` o revisión
   manual.
3. **Confiabilidad antes que cantidad.** Cada regla que se porta desde el
   harness Python debe pasar pruebas de paridad y el corpus de calibración.
   Un detector que no se puede contrastar no se presenta como automático.
4. **Los controles son datos.** La ley, el artículo, la severidad y la
   remediación viven en el pack normativo; el motor solo los referencia.
5. **MVP chico y creciente.** Primero lo que funciona y se puede probar; después
   más lenguajes, más reglas y más funciones.

## Hacia dónde va

### Fase actual — MVP ampliado
- Pack de los **13 controles CORE** de la Ley 21.719 con cobertura declarada
  por control (5 automáticos, 4 indicadores, 2 documentales, 1 manual, 1 sin
  detector).
- **10 políticas de detección** guiadas por catálogo: logs, respuestas admin,
  credenciales, tokens de reseteo, claves API/secretos, caché, exportaciones a
  archivo/CSV, envíos HTTP a terceros, borrado de clientes y retención de
  facturación.
- Señales de indicadores separadas de los hallazgos y checklist por control
  con nota y evidencia local opcional.
- App Tauri + Vue con resumen, exposición, comparación con el escaneo
  anterior, filtros, fichas, historial SQLite, marco normativo, exportación
  JSON / Markdown / CSV y modo demo en navegador.
- **Mapa de arquitectura (grafo):** un nodo por archivo, imports resueltos,
  capas frontend/backend/datos, colores por severidad y alcance de flujo, y
  ficha del nodo con la acción legal sugerida.
- **Suite nativa de pentesting ético:** checklist embebida basada en HackTricks
  y XalgoRix (12 fases, 70 ítems) + 8 módulos nativos en Rust (motor HTTP,
  WordPress nativo con versión, plugins/temas, avisos locales, REST/XML-RPC,
  backups/uploads y configuración wp-config.php, red/TLS/contenedores con
  escaneo TCP acotado, TLS/certificado, sondas Redis/PostgreSQL/MySQL/Docker/
  Elasticsearch y auditoría Dockerfile/compose/.env,
  **Sesiones y autorización A/B** con matriz de roles, IDOR/BOLA, mass
  assignment, CSRF activo, open redirect, rate limit, carreras y flujos,
  **Whitebox multi-stack** con AST tree-sitter, taint-lite por scope,
  extractores de rutas de 9 frameworks y ledger de hipótesis ruta→sink,
  secretos e historial Git ampliado con reglas de proveedores, entropía,
  contexto, allowlist/reglas personalizadas, ramas/tags/reflog y dumps SQL con
  PII, dependencias y SCA offline con 20 lockfiles/ecosistemas, avisos
  ampliados con CVSS/vector/CWE, importación propia/OSV y detección de
  cadena de suministro, y verificación XSS en ventana WebView2 aislada con
  payloads canario inertes, nonce, CSP y postMessage) con autorización
  obligatoria, sin herramientas externas ni `PATH` y sin exploits. Rails es el
  primer perfil profundo del módulo Whitebox multi-stack, no su alcance.
  **F8** añade checklist navegable (búsqueda, filtros, fases colapsables),
  filtros/agrupación por stack, ficha legal por hallazgo, exportación nativa
  JSON/Markdown/HTML, historial de assessments en SQLite con opciones saneadas,
  diff entre ejecuciones y retest dirigido. **F9** añade diff Git local por
  rama/commit con cruce de hallazgos y retest de resueltos sobre cambios,
  exportación SARIF 2.1.0, CLI `native-scan` estable para CI (`--format`,
  `--output`, `--fail-on`), guía de uso/privacidad/límites/modelo de amenazas y
  atribución por familia de reglas. **F10** añade instaladores Windows NSIS/MSI
  y CI multi-plataforma para bundles macOS/Linux, firma/notarización condicional
  por certificados, actualizador firmado opt-in (app y packs/avisos embebidos)
  con manifiesto `latest.json`, prueba de rendimiento con 10k+ archivos,
  revisión de seguridad del backend, CSP estricta y validadores endurecidos.
  **v0.14.0** refina el detector normativo: evidencia/contexto redactados,
  sentencias lógicas multilínea, taint por scope con parámetros sensibles,
  destructuring/claves JSON/subíndices, retención SQL multilínea por
  identificador y soporte PHP con catálogo ampliado.
- Tests de core, suite nativa (`crates/native`), backend Tauri y frontend;
  verificación visual y E2E de la app real.

### Siguiente — paridad y cobertura
- Contrastar cada familia con el corpus y los casos canario del harness Python
  (ese corpus no forma parte de este repositorio).
- Evaluar reglas adicionales por control (por ejemplo, más señales para 001,
  003 y 004) sin convertirlas en falsos detectores automáticos.
- Decidir si se incorporan los plugins sectoriales de salud y e-commerce que el
  harness original incluye en su catálogo de 37 entradas.

### Después — lenguajes y plataforma
- Hoy: Python, JavaScript/TypeScript, Ruby; además `.vue`, `.svelte` y `.sql`.
- Próximamente: Go, Java, Kotlin, C# y otros, con parsers tipo `tree-sitter`.
- Empaquetado, firma y publicación para Windows, macOS y Linux.
- Actualización de la app como único mecanismo de actualización de packs.

## Qué no es

- No es asesoría legal ni certificación de cumplimiento.
- No es un servicio en la nube ni envía el código a un tercero.
- No es el instalador de skills/agentes del harness.
- No es la demo clínica/e-commerce ni los plugins sectoriales.
- No promete detectar automáticamente obligaciones que son documentales o
  contractuales: para eso está el checklist.

## Para quién

- Equipos de desarrollo que necesitan una primera revisión antes de publicar.
- Responsables de privacidad o delegados que quieren visibilidad del código.
- Auditores y consultoras que necesitan evidencia repetible y exportable.

## Cómo se mide el éxito

- **Paridad:** los mismos archivos dan los mismos hallazgos que el harness
  Python en el corpus de calibración.
- **Señal útil:** pocos falsos positivos en los controles automáticos.
- **Claridad:** cada hallazgo dice qué control, qué archivo/línea, qué evidencia
  y qué se corrige.
- **Cobertura honesta:** todos los controles aparecen con su estado real:
  automático, indicador, manual o documental.
- **Simplicidad:** escanear una carpeta y entender el resultado sin leer código.
