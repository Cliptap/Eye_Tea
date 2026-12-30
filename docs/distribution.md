# Distribución, firma, actualizaciones y CI (F10)

Esta guía cubre cómo compilar instaladores, firmar artefactos cuando existan
certificados, publicar actualizaciones y ejecutar la integración continua. La
app sigue siendo local y offline en tiempo de ejecución: la única operación de
red del actualizador ocurre cuando el usuario pulsa **Actualizaciones → Buscar
actualizaciones** en la UI.

## 1. Artefactos por plataforma

Requisitos de compilación: Rust estable con toolchain MSVC (Windows) o
`build-essential`/clang (macOS/Linux), Node.js 20+, y en Linux las librerías de
Tauri v2 (`libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev`,
`patchelf`, `libssl-dev`, `libxdo-dev`).

```powershell
cd app
npm ci
npm test
npm run build

# Solo ejecutable (rápido, usado en verificación normal)
npx tauri build --no-bundle

# Instaladores/bundles de la plataforma actual
npx tauri build

# Forzar instaladores Windows verificados en este repo
npx tauri build --bundles nsis,msi
```

Salidas esperadas (bajo `app/src-tauri/target/release/bundle/`):

- **Windows:** `nsis/Compliance Harness Desktop_<version>_x64-setup.exe` e
  `msi/Compliance Harness Desktop_<version>_x64_en-US.msi` (el nombre exacto
  depende de la configuración regional de WiX/NSIS). Configuración en
  `app/src-tauri/tauri.conf.json` (`bundle.publisher`, `copyright`, iconos).
- **Linux:** paquetes `.deb`/`.rpm`/`.AppImage` según las herramientas del
  runner (Tauri descarga `linuxdeploy` si corresponde).
- **macOS:** `.app` y `.dmg` (y `.app.tar.gz` si se firma para el updater).

Los bundles no incluyen Node, Vite, Python ni herramientas externas: el
frontend compilado y la suite nativa Rust van embebidos en el binario.

## 2. Integración continua

Workflow: `.github/workflows/ci.yml` (GitHub Actions).

- **Job `test`** (matriz `windows-latest`, `ubuntu-22.04`, `macos-14`):
  `cargo test` en `crates/core`, `cargo test --lib` en `crates/native`,
  `npm ci`, `npm test`, `npm run build` y `cargo test --release` en
  `app/src-tauri`.
- **Job `bundles`** (`needs: test`; se ejecuta en tags `v*` o
  `workflow_dispatch`): `npx tauri build` en Windows, Linux y macOS y publica
  `app/src-tauri/target/release/bundle/**` como artefactos de GitHub Actions.
- **Firma/notarización condicional:** si los secretos no existen, los builds
  salen sin firma (útil para pruebas); si existen, el workflow aplica la firma
  descrita abajo.
- No se ha ejecutado este workflow en un runner de GitHub desde este entorno
  local; la configuración se validó con los builds locales de Windows y los
  tests de cada crate. Los builds macOS/Linux quedan para el CI.

Secretos opcionales:

| Secreto | Uso |
|---|---|
| `WINDOWS_CERTIFICATE_BASE64` | `.pfx`/`.p12` en base64 para firmar Authenticode en Windows. |
| `WINDOWS_CERTIFICATE_PASSWORD` | Contraseña del certificado Windows. |
| `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD` | Certificado Developer ID (base64) y contraseña para macOS. |
| `APPLE_SIGNING_IDENTITY`, `APPLE_TEAM_ID` | Identidad de firma y team de Apple. |
| `APPLE_ID`, `APPLE_PASSWORD` | Credenciales de notarización de Apple (contraseña específica de app). |
| `TAURI_SIGNING_PRIVATE_KEY` | Clave privada miniSign del updater (contenido o ruta; en CI se recomienda contenido). |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Contraseña de la clave del updater, si se generó con contraseña. |

## 3. Firma de código y notarización

### Windows (Authenticode)

El workflow importa el PFX al almacén `Cert:\CurrentUser\My` y genera un
`tauri.signing.json` temporal con:

```json
{
  "bundle": {
    "windows": {
      "certificateThumbprint": "<thumbprint>",
      "digestAlgorithm": "sha256",
      "timestampUrl": "http://timestamp.digicert.com"
    }
  }
}
```

y ejecuta `npx tauri build --config tauri.signing.json`. Tauri firma el
ejecutable y los instaladores NSIS/MSI con `signtool` (requiere el Windows SDK
en el runner de Windows, que ya lo incluye). En local puedes usar el mismo
archivo si importas tu certificado manualmente:

```powershell
$cert = Import-PfxCertificate -FilePath .\certificado.pfx -CertStoreLocation Cert:\CurrentUser\My
node -e "const fs=require('fs'); fs.writeFileSync('tauri.signing.json', JSON.stringify({bundle:{windows:{certificateThumbprint:process.argv[1],digestAlgorithm:'sha256',timestampUrl:'http://timestamp.digicert.com'}}}))" $cert.Thumbprint
cd app
npx tauri build --config ..\tauri.signing.json
```

No hay certificado en este repositorio; los builds locales sin firma son
válidos para desarrollo/pruebas, pero Windows SmartScreen advertirá al usuario
hasta que se publique una build firmada y con reputación.

### macOS (firma y notarización)

Tauri usa las variables `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`,
`APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD` y `APPLE_TEAM_ID` en el
momento de `tauri build`. El workflow las pasa desde secretos; si están vacías,
produce una app/dmg sin firmar. Para notarizar, exporta el certificado
Developer ID Application como `.p12`, codifícalo en base64 y configura los
secretos. No se ha podido firmar/notarizar en macOS desde esta máquina Windows;
la configuración queda preparada para el runner `macos-14`.

### Linux

Los paquetes `.deb`/`.rpm`/`.AppImage` no se firman por defecto. Publica
checksums SHA-256 junto a los artefactos y, si distribuyes por un repositorio
APT/RPM, firma el repositorio con GPG fuera de este workflow.

## 4. Autoactualización (app + packs embebidos)

La app integra `tauri-plugin-updater` y `tauri-plugin-process`. El botón
**Actualizaciones** del sidebar abre un diálogo que:

1. consulta el feed configurado **solo cuando el usuario lo solicita**;
2. muestra versión actual, versión disponible, fecha y notas;
3. descarga e instala el artefacto verificado con la clave pública miniSign;
4. reinicia la aplicación (`relaunch`).

Como los packs legales, avisos SCA, avisos WordPress y base EOL de
contenedores van embebidos en el binario, actualizar la app actualiza también
esos packs. Los avisos SCA importados manualmente por el usuario viven en su
directorio de datos y se conservan; pueden actualizarse además desde la UI de
SCA (`Actualizar desde URL`).

### Estado por defecto en este repositorio

`app/src-tauri/tauri.conf.json` incluye una clave pública miniSign de
desarrollo/placeholder y el endpoint HTTPS reservado
`https://updates.compliance-harness.invalid/latest.json` (dominio `.invalid`,
no resuelve). En consecuencia, en una build local el botón **Buscar
actualizaciones** mostrará un error controlado de feed no configurado y no
instalará nada. No hay comprobaciones automáticas en segundo plano.

### Configurar un feed real

1. Genera un par de claves miniSign (guarda la privada fuera del repositorio):

   ```powershell
   npx tauri signer generate -w $env:USERPROFILE\.tauri\compliance-harness.key
   ```

   Copia la clave pública (`*.pub`) en `plugins.updater.pubkey` en
   `app/src-tauri/tauri.conf.json`.
2. Configura `plugins.updater.endpoints` con la URL HTTPS de tu
   `latest.json`. Para un feed estático:

   ```json
   "endpoints": ["https://downloads.tu-dominio.cl/compliance-harness/latest.json"]
   ```

   Tauri reemplaza `{{target}}`, `{{arch}}` y `{{current_version}}` si usas
   URLs dinámicas; para un único manifiesto estático basta la URL fija.
3. Configura `TAURI_SIGNING_PRIVATE_KEY` y
   `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (si aplica) en el entorno de build/CI.
   `npx tauri build` firma los artefactos del updater y genera sus `.sig`.
4. Construye cada plataforma y publica los artefactos en HTTPS. Genera el
   manifiesto con:

   ```powershell
   node scripts/update-manifest.mjs `
     --version 0.13.0 --out dist-updates/latest.json `
     --notes "Actualiza packs y avisos; corrige hallazgos." `
     --windows-x86_64-url https://downloads.tu-dominio.cl/0.13.0/ComplianceHarness_0.13.0_x64-setup.exe `
     --windows-x86_64-signature "<contenido de .sig>" `
     --darwin-aarch64-url https://downloads.tu-dominio.cl/0.13.0/ComplianceHarness_0.13.0_aarch64.app.tar.gz `
     --darwin-aarch64-signature "<contenido de .sig>" `
     --linux-x86_64-url https://downloads.tu-dominio.cl/0.13.0/ComplianceHarness_0.13.0_amd64.AppImage `
     --linux-x86_64-signature "<contenido de .sig>"
   ```

   El script valida versión semver, HTTPS y firmas; falla si falta algún
   par URL/firma. Sube `latest.json` y los artefactos al mismo dominio HTTPS.
5. Prueba con una versión anterior instalada: abre **Actualizaciones → Buscar
   actualizaciones**, verifica notas y pulsa **Descargar e instalar**. El
   reinicio debe dejar la versión nueva y conservar SQLite local.

Reglas operativas:

- Nunca subas la clave privada ni la contraseña al repositorio; usa secretos
  de CI o un gestor de secretos.
- Rota la clave si se compromete: publica una build puente firmada con la
  clave anterior que incluya la nueva clave pública, o pide reinstalación
  manual.
- No publiques un `latest.json` con una versión menor a la instalada para
  hacer rollback automático: Tauri no degrada versiones por defecto. Para
  rollback, publica una versión superior con el código anterior.
- El feed debe servirse por HTTPS con certificado válido; el plugin verifica
  también la firma miniSign del artefacto antes de instalar.
- El actualizador reemplaza el binario/instalador de la plataforma; en Windows
  el modo de instalación configurado es `passive` (progreso visible sin
  interacción).

## 5. Verificación de artefactos y rendimiento

- Ejecuta `cargo test --test perf_large_repo -- --ignored --nocapture` en
  `crates/native` para la prueba de 10.000 archivos + lockfile de 2.500
  paquetes (topes de 2.000 dependencias y 60 s). Los tiempos medidos se
  registran en `docs/plan.md` §17.
- Comprueba hashes de los instaladores antes de publicarlos:

  ```powershell
  Get-FileHash -Algorithm SHA256 .\app\src-tauri\target\release\bundle\nsis\*.exe
  Get-FileHash -Algorithm SHA256 .\app\src-tauri\target\release\bundle\msi\*.msi
  ```

### Verificación local F10 (30-dic-2026)

- `npx tauri build --bundles nsis,msi` en Windows 11 con Tauri CLI 2.13.1:
  - Descargó y validó por hash NSIS 3.13 + `nsis_tauri_utils` 0.6.1 y WiX
    3.14.1.
  - Generó `bundle/nsis/Compliance Harness Desktop_0.13.0_x64-setup.exe`
    (7.088.422 bytes) y `bundle/msi/Compliance Harness Desktop_0.13.0_x64_en-US.msi`
    (10.215.424 bytes), además del ejecutable de 37.376.000 bytes.
  - Ambos instaladores quedan `NotSigned` (`Get-AuthenticodeSignature`) porque
    no hay certificado configurado; las pruebas de instalación/desinstalación
    silenciosa no se ejecutaron para no modificar el equipo.
- El workflow CI queda versionado en `.github/workflows/ci.yml`; no se ejecutó
  en GitHub desde esta máquina. Los runners macOS/Linux quedan pendientes de
  validación real.
- `scripts/update-manifest.mjs` se probó con salida `latest.json` y los casos
  inválidos están cubiertos por `app/tests/logic.test.mjs`.

- Lista de verificación de release:
  1. `cargo test` en `crates/core` y `crates/native` (incluye tests ignorados
     de rendimiento si el release es importante).
  2. `npm test` y `npm run build` en `app`.
  3. `cargo test --release` en `app/src-tauri`.
  4. `npx tauri build` con secretos de firma/updater si aplica; verificar
     Authenticode (`Get-AuthenticodeSignature`) o `codesign --verify` y
     `spctl --assess` en macOS.
  5. Publicar artefactos, firmas y `latest.json`; probar actualización desde la
     versión anterior.
  6. Etiquetar el commit (`vX.Y.Z`) y adjuntar checksums.
