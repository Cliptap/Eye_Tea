#!/usr/bin/env node
/**
 * F10: genera el manifiesto estático `latest.json` que consume el plugin
 * updater de Tauri (formato v2 con `platforms`).
 *
 * Uso:
 *   node scripts/update-manifest.mjs \
 *     --version 0.13.0 --notes "Cambios..." --out latest.json \
 *     --windows-x86_64-url https://.../app.msi.zip \
 *     --windows-x86_64-signature "..." \
 *     --darwin-aarch64-url ... --darwin-aarch64-signature "..." ...
 *
 * La firma se obtiene con `npx tauri signer sign <archivo>` o la que emite
 * `tauri build` al firmar el artefacto con la clave privada del updater.
 * El feed debe publicarse por HTTPS; nunca se incluye la clave privada.
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PLATFORMS = [
  "windows-x86_64",
  "windows-aarch64",
  "darwin-x86_64",
  "darwin-aarch64",
  "linux-x86_64",
  "linux-aarch64",
];

function parseArgs(argv) {
  const args = {};
  for (let index = 0; index < argv.length; index += 1) {
    const raw = argv[index];
    if (!raw.startsWith("--")) continue;
    const key = raw.slice(2);
    const next = argv[index + 1];
    if (next === undefined || next.startsWith("--")) {
      args[key] = true;
    } else {
      args[key] = next;
      index += 1;
    }
  }
  return args;
}

export function buildUpdateManifest({ version, notes = "", pubDate, platforms }) {
  const cleanVersion = String(version || "").trim();
  if (!/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(cleanVersion)) {
    throw new Error(`Versión inválida (se espera semver X.Y.Z): ${version}`);
  }
  const entries = Object.entries(platforms || {});
  if (!entries.length) {
    throw new Error("Debe indicar al menos una plataforma con URL y firma.");
  }
  const normalizedPlatforms = {};
  for (const [platform, value] of entries) {
    if (!PLATFORMS.includes(platform)) {
      throw new Error(`Plataforma no soportada: ${platform}. Usa: ${PLATFORMS.join(", ")}`);
    }
    const url = String(value?.url || "").trim();
    const signature = String(value?.signature || "").trim();
    if (!url || !signature) {
      throw new Error(`Plataforma ${platform}: URL y firma son obligatorias.`);
    }
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") {
      throw new Error(`Plataforma ${platform}: la URL del artefacto debe ser https.`);
    }
    normalizedPlatforms[platform] = { signature, url };
  }
  const date = pubDate ? new Date(pubDate) : new Date();
  if (Number.isNaN(date.getTime())) {
    throw new Error(`pub_date inválido: ${pubDate}`);
  }
  return {
    version: cleanVersion,
    notes: String(notes || "").trim(),
    pub_date: date.toISOString(),
    platforms: normalizedPlatforms,
  };
}

export function manifestFromArgs(args) {
  const platforms = {};
  for (const platform of PLATFORMS) {
    const url = args[`${platform}-url`];
    const signature = args[`${platform}-signature`];
    if (url || signature) {
      platforms[platform] = {
        url: String(url || ""),
        signature: String(signature || ""),
      };
    }
  }
  return buildUpdateManifest({
    version: args.version,
    notes: args.notes || "",
    pubDate: args["pub-date"] || undefined,
    platforms,
  });
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || args.h) {
    console.log(
      "Uso: node scripts/update-manifest.mjs --version X.Y.Z --out latest.json [--notes texto] [--pub-date ISO] " +
        PLATFORMS.map((p) => `--${p}-url https://... --${p}-signature <firma>`).join(" "),
    );
    return;
  }
  const manifest = manifestFromArgs(args);
  const out = path.resolve(String(args.out || "latest.json"));
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  console.log(
    `Manifiesto de actualización ${manifest.version} escrito en ${out} (${Object.keys(manifest.platforms).length} plataforma(s)).`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    main();
  } catch (error) {
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
  }
}
