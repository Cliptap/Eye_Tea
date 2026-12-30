//! Motor de secretos F3: escanea el arbol de trabajo y el historial Git local
//! (ramas, tags, remotos y reflog mediante libgit2) sin guardar jamas el valor
//! completo del secreto.
//!
//! Novedades F3:
//! - Catalogo ampliado de proveedores cloud/DB/CI/CD/claves privadas (reglas
//!   propias inspiradas en Nosey Parker/Titus, Apache-2.0; ver NOTICE.md).
//! - Filtro de entropia y contexto (archivo, extension, comentarios, docs,
//!   lockfiles) para reducir falsos positivos.
//! - Allowlist por proyecto (`.compliance-harness/secrets.json`: globs de ruta,
//!   por regla o hash del valor) y supresion inline `harness:allow`.
//! - Reglas personalizadas por proyecto en el mismo JSON.
//! - Evidencia siempre redactada con hash corto, ruta, linea y commit.

use crate::util::{
    file_name, is_comment_line, is_placeholder_value, mask_secret, read_text_limited,
    relative_path, stable_hash, walk_repo_files,
};
use crate::NativeFinding;
use git2::{ObjectType, Oid, Repository, Sort, TreeWalkMode, TreeWalkResult};
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const MAX_WORKING_FILES: usize = 6000;
const MAX_SECRET_TEXT_BYTES: u64 = 1_200_000;
const MAX_HISTORY_COMMITS: usize = 500;
const MAX_HISTORY_REFS_REFS_REWIND: usize = 200;
const MAX_HISTORY_BLOBS: usize = 6000;
const MAX_HISTORY_BLOB_BYTES: u64 = 2_000_000;
const MAX_FINDINGS_WORKING: usize = 200;
const MAX_FINDINGS_HISTORY: usize = 200;
const MAX_CUSTOM_RULES: usize = 30;
const SETTINGS_PATH: &str = ".compliance-harness/secrets.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RulePolicy {
    /// Patron de proveedor: se escanea tambien en comentarios y docs.
    Provider,
    /// Credencial generica clave=valor: sin comentarios, filtro de entropia y
    /// umbral mas estricto en docs/tests/ejemplos.
    Hardcoded,
    /// Password embebido en URL (usuario:pass@host): filtra placeholders y docs.
    UrlCredential,
    /// Token de alta entropia sin proveedor conocido: solo fuera de docs/tests
    /// y de lockfiles/bundles; entropia alta.
    GenericToken,
    /// Proveedor que exige una palabra de contexto cercana (twilio, mailgun) o
    /// formato compuesto (JWT): no se escanea en docs/comentarios.
    Contextual,
}

struct SecretRule {
    id: &'static str,
    title: &'static str,
    severity: &'static str,
    pattern: &'static str,
    cwe: &'static str,
    remediation: &'static str,
    /// Indice del grupo de captura que contiene el secreto (1 por defecto).
    value_group: usize,
    policy: RulePolicy,
}

const RULES: &[SecretRule] = &[
    SecretRule {
        id: "secret.aws_access_key",
        title: "Clave de acceso AWS",
        severity: "CRITICAL",
        pattern: r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
        cwe: "CWE-798",
        remediation: "Desactiva y rota la clave en AWS IAM, revisa CloudTrail por uso indebido y muévela a un gestor de secretos o rol IAM.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.github_token",
        title: "Token de GitHub",
        severity: "CRITICAL",
        pattern: r"\b(gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})\b",
        cwe: "CWE-798",
        remediation: "Revoca el token en GitHub, revisa accesos y repositorios recientes, y usa tokens de corta duración con mínimo privilegio.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.slack_token",
        title: "Token de Slack",
        severity: "HIGH",
        pattern: r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
        cwe: "CWE-798",
        remediation: "Revoca el token en la app de Slack, revisa el workspace y rota la credencial.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.slack_webhook",
        title: "Webhook de Slack",
        severity: "HIGH",
        pattern: r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})",
        cwe: "CWE-798",
        remediation: "Regenera el webhook en la app de Slack y restringe quien puede publicar en el canal.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.stripe_key",
        title: "Clave secreta de Stripe",
        severity: "CRITICAL",
        pattern: r"\b(sk_live_[0-9A-Za-z]{16,})\b",
        cwe: "CWE-798",
        remediation: "Rota la clave en Stripe, revisa cargos y eventos recientes, y restringe el acceso a producción.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.stripe_restricted",
        title: "Clave restringida de Stripe",
        severity: "HIGH",
        pattern: r"\b(rk_live_[0-9A-Za-z]{16,})\b",
        cwe: "CWE-798",
        remediation: "Rota la clave restringida en Stripe, limita sus permisos y revisa la actividad reciente.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.stripe_webhook",
        title: "Secreto de webhook de Stripe",
        severity: "HIGH",
        pattern: r"\b(whsec_[A-Za-z0-9]{20,})\b",
        cwe: "CWE-798",
        remediation: "Rota el signing secret del webhook en Stripe y valida la firma en el endpoint.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.google_api_key",
        title: "Clave API de Google",
        severity: "HIGH",
        pattern: r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        cwe: "CWE-798",
        remediation: "Restringe la clave por API, referrer e IP en Google Cloud y rótala si estuvo expuesta.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.sendgrid_key",
        title: "Clave API de SendGrid",
        severity: "HIGH",
        pattern: r"\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b",
        cwe: "CWE-798",
        remediation: "Revoca la clave en SendGrid, revisa actividad de envío y crea una nueva con permisos acotados.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.private_key",
        title: "Clave privada PEM",
        severity: "CRITICAL",
        pattern: r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----)",
        cwe: "CWE-321",
        remediation: "Retira la clave privada del repositorio y del historial, rota el certificado/clave y protégela con un HSM o gestor de secretos.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.putty_key",
        title: "Clave privada PuTTY",
        severity: "CRITICAL",
        pattern: r"\b(PuTTY-User-Key-File-\d+):",
        cwe: "CWE-321",
        remediation: "Retira la clave PuTTY del repositorio y del historial, y revócala en los servidores donde estuviera autorizada.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.bcrypt_hash",
        title: "Hash bcrypt de contraseña",
        severity: "HIGH",
        pattern: r"(\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53})",
        cwe: "CWE-798",
        remediation: "No incluyas hashes de contraseñas en el código; usa datos semilla separados y elimínalos del historial.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.gitlab_token",
        title: "Token de GitLab",
        severity: "HIGH",
        pattern: r"\b(glpat-[A-Za-z0-9_-]{20,})\b",
        cwe: "CWE-798",
        remediation: "Revoca el token en GitLab, revisa accesos recientes y crea un token con alcance y caducidad mínimos.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.npm_token",
        title: "Token de npm",
        severity: "HIGH",
        pattern: r"\b(npm_[A-Za-z0-9]{36})\b",
        cwe: "CWE-798",
        remediation: "Revoca el token en npmjs.com, revisa paquetes publicados y usa tokens granulares de solo lectura cuando sea posible.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.pypi_token",
        title: "Token de PyPI",
        severity: "HIGH",
        pattern: r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b",
        cwe: "CWE-798",
        remediation: "Revoca el token en PyPI, revisa versiones publicadas y usa tokens por proyecto en CI con alcance acotado.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.openai_key",
        title: "Clave API de OpenAI",
        severity: "HIGH",
        pattern: r"\b(sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,}))\b",
        cwe: "CWE-798",
        remediation: "Revoca la clave en OpenAI, revisa el consumo y crea una nueva con límites de proyecto y facturación.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.anthropic_key",
        title: "Clave API de Anthropic",
        severity: "HIGH",
        pattern: r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b",
        cwe: "CWE-798",
        remediation: "Revoca la clave en Anthropic, revisa el uso y crea una nueva con límites de gasto.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.huggingface_token",
        title: "Token de Hugging Face",
        severity: "HIGH",
        pattern: r"\b(hf_[A-Za-z0-9]{30,})\b",
        cwe: "CWE-798",
        remediation: "Revoca el token en Hugging Face, revisa repositorios/modelos recientes y usa tokens de solo lectura.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.digitalocean_token",
        title: "Token de DigitalOcean",
        severity: "HIGH",
        pattern: r"\b(dop_v1_[a-f0-9]{64})\b",
        cwe: "CWE-798",
        remediation: "Revoca el token en DigitalOcean, revisa la actividad de la cuenta y crea un token con alcance mínimo.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.azure_storage_key",
        title: "Clave de cuenta de Azure Storage",
        severity: "CRITICAL",
        pattern: r"(?i)AccountKey=([A-Za-z0-9+/]{40,}={0,2})",
        cwe: "CWE-798",
        remediation: "Rota la clave de la cuenta de almacenamiento en Azure, revisa registros de acceso y prefiere identidades administradas o SAS de corta duración.",
        value_group: 1,
        policy: RulePolicy::Provider,
    },
    SecretRule {
        id: "secret.twilio_key",
        title: "Clave API de Twilio",
        severity: "HIGH",
        pattern: r"(?i)\btwilio[^\n]{0,80}?\b(SK[0-9a-fA-F]{32})\b",
        cwe: "CWE-798",
        remediation: "Revoca la API key en Twilio Console y crea una nueva con permisos restringidos.",
        value_group: 1,
        policy: RulePolicy::Contextual,
    },
    SecretRule {
        id: "secret.mailgun_key",
        title: "Clave API de Mailgun",
        severity: "HIGH",
        pattern: r"(?i)\bmailgun[^\n]{0,80}?\b(key-[0-9a-fA-F]{32})\b",
        cwe: "CWE-798",
        remediation: "Rota la clave en Mailgun, revisa registros de envío y restringe el dominio/API key.",
        value_group: 1,
        policy: RulePolicy::Contextual,
    },
    SecretRule {
        id: "secret.jwt_token",
        title: "JWT hardcodeado",
        severity: "MEDIUM",
        pattern: r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
        cwe: "CWE-798",
        remediation: "No guardes JWT en el codigo; usa tokens de corta duracion obtenidos en tiempo de ejecucion y rota la clave de firma si estuvo expuesto.",
        value_group: 1,
        policy: RulePolicy::Contextual,
    },
    SecretRule {
        id: "secret.url_credentials",
        title: "Credenciales embebidas en URL",
        severity: "HIGH",
        pattern: r#"(?i)\b(?:https?|ftp|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|jdbc:[a-z0-9]+)://[^:\s/@'"]+:([^@\s/'"]+)@"#,
        cwe: "CWE-798",
        remediation: "Quita las credenciales de la URL, usa variables de entorno/gestor de secretos, restringe por red y rota usuario y contraseña.",
        value_group: 1,
        policy: RulePolicy::UrlCredential,
    },
    SecretRule {
        id: "secret.hardcoded_credential",
        title: "Credencial hardcodeada",
        severity: "HIGH",
        pattern: r#"(?i)\b([A-Z0-9_]{0,40}(?:API[_-]?KEY|SECRET_KEY_BASE|MASTER_KEY|CLIENT_SECRET|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|PRIVATE[_-]?KEY|PASSWORD|PASSWD|SECRET|TOKEN))\b\s*[:=]\s*["']?([^"'\s#,;]{8,})["']?"#,
        cwe: "CWE-798",
        remediation: "Mueve la credencial a una variable de entorno o gestor de secretos, retírala del repositorio/historial y rótala.",
        value_group: 2,
        policy: RulePolicy::Hardcoded,
    },
    SecretRule {
        id: "secret.high_entropy",
        title: "Token de alta entropía sin proveedor conocido",
        severity: "MEDIUM",
        pattern: r"\b([A-Za-z0-9+/=_-]{32,200})\b",
        cwe: "CWE-798",
        remediation: "Si es una credencial real, retírala del código, muévela a un gestor de secretos y rótala; si es un dato público, déjala en allowlist con su hash.",
        value_group: 1,
        policy: RulePolicy::GenericToken,
    },
];

struct RuntimeRule {
    id: String,
    title: String,
    severity: String,
    cwe: String,
    remediation: String,
    value_group: usize,
    policy: RulePolicy,
    regex: Regex,
}

impl RuntimeRule {
    fn from_builtin(rule: &SecretRule) -> Option<RuntimeRule> {
        Some(RuntimeRule {
            id: rule.id.to_string(),
            title: rule.title.to_string(),
            severity: rule.severity.to_string(),
            cwe: rule.cwe.to_string(),
            remediation: rule.remediation.to_string(),
            value_group: rule.value_group,
            policy: rule.policy,
            regex: Regex::new(rule.pattern).ok()?,
        })
    }
}

fn default_custom_severity() -> String {
    "HIGH".to_string()
}

fn default_custom_cwe() -> String {
    "CWE-798".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomRuleDef {
    id: String,
    title: String,
    pattern: String,
    #[serde(default = "default_custom_severity")]
    severity: String,
    #[serde(default = "default_custom_cwe")]
    cwe: String,
    #[serde(default)]
    remediation: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AllowEntry {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    hash: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SecretSettingsFile {
    #[serde(default)]
    allowlist: Vec<AllowEntry>,
    #[serde(default)]
    custom_rules: Vec<CustomRuleDef>,
}

struct SecretSettings {
    allowlist: Vec<AllowEntry>,
    config_present: bool,
    custom_rule_count: usize,
    warnings: Vec<String>,
}

impl SecretSettings {
    fn load(root: &Path) -> (SecretSettings, Vec<RuntimeRule>) {
        let mut settings = SecretSettings {
            allowlist: Vec::new(),
            config_present: false,
            custom_rule_count: 0,
            warnings: Vec::new(),
        };
        let path = root.join(SETTINGS_PATH);
        let mut custom_rules = Vec::new();
        let Ok(content) = std::fs::read_to_string(&path) else {
            return (settings, custom_rules);
        };
        let Ok(file) = serde_json::from_str::<SecretSettingsFile>(&content) else {
            settings.warnings.push(format!(
                "Configuración de secretos inválida en {SETTINGS_PATH}; se ignoró (revisa la sintaxis JSON)."
            ));
            return (settings, custom_rules);
        };
        settings.config_present = true;
        settings.allowlist = file.allowlist;
        settings.custom_rule_count = file.custom_rules.len().min(MAX_CUSTOM_RULES);
        for (index, def) in file.custom_rules.iter().take(MAX_CUSTOM_RULES).enumerate() {
            if def.id.trim().is_empty() || def.title.trim().is_empty() {
                settings.warnings.push(format!(
                    "Regla personalizada #{} ignorada: id y title son obligatorios.",
                    index + 1
                ));
                continue;
            }
            let Ok(regex) = Regex::new(&def.pattern) else {
                settings.warnings.push(format!(
                    "Regla personalizada '{}' ignorada: patrón regex inválido.",
                    def.id
                ));
                continue;
            };
            let value_group = if regex.captures_len() > 1 { 1 } else { 0 };
            let severity = match def.severity.to_ascii_uppercase().as_str() {
                "CRITICAL" => "CRITICAL",
                "HIGH" => "HIGH",
                "MEDIUM" => "MEDIUM",
                "LOW" => "LOW",
                _ => "HIGH",
            };
            custom_rules.push(RuntimeRule {
                id: def.id.trim().to_string(),
                title: def.title.trim().to_string(),
                severity: severity.to_string(),
                cwe: def.cwe.clone(),
                remediation: def.remediation.clone().unwrap_or_else(|| {
                    "Retira la credencial del repositorio/historial, muévela a un gestor de secretos y rótala.".to_string()
                }),
                value_group,
                policy: RulePolicy::Provider,
                regex,
            });
        }
        (settings, custom_rules)
    }

    /// Allowlist para hallazgos basados en valor (reglas, URL, SQL, etc.).
    fn is_allowlisted(&self, rel: &str, rule_id: &str, value: &str) -> bool {
        let value_hex = format!("{:016x}", stable_hash(value));
        for entry in &self.allowlist {
            if entry.path.is_none() && entry.rule.is_none() && entry.hash.is_none() {
                continue;
            }
            if let Some(path) = &entry.path {
                if !glob_match(path, rel) {
                    continue;
                }
            }
            if let Some(rule) = &entry.rule {
                let rule = rule.trim();
                if rule != "*" && !rule.eq_ignore_ascii_case(rule_id) {
                    continue;
                }
            }
            if let Some(hash) = &entry.hash {
                let hash = hash.trim().trim_start_matches("0x").to_ascii_lowercase();
                if hash.is_empty() {
                    continue;
                }
                let matches = if hash.len() <= 16 {
                    value_hex.starts_with(&hash)
                } else {
                    value_hex == hash
                };
                if !matches {
                    continue;
                }
            }
            return true;
        }
        false
    }

    /// Allowlist para hallazgos por ruta (archivos sensibles, master.key, SQL).
    fn is_path_allowlisted(&self, rel: &str, rule_id: &str) -> bool {
        for entry in &self.allowlist {
            if entry.path.is_none() && entry.rule.is_none() {
                continue;
            }
            if entry.hash.is_some() && entry.path.is_none() {
                continue;
            }
            if let Some(path) = &entry.path {
                if !glob_match(path, rel) {
                    continue;
                }
            }
            if let Some(rule) = &entry.rule {
                let rule = rule.trim();
                if rule != "*" && !rule.eq_ignore_ascii_case(rule_id) {
                    continue;
                }
            }
            return true;
        }
        false
    }
}

fn glob_match(pattern: &str, path: &str) -> bool {
    let mut regex = String::from("^");
    let chars: Vec<char> = pattern.replace('\\', "/").chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        match chars[index] {
            '*' => {
                if index + 1 < chars.len() && chars[index + 1] == '*' {
                    if index + 2 < chars.len() && chars[index + 2] == '/' {
                        regex.push_str("(?:.*/)?");
                        index += 3;
                        continue;
                    }
                    regex.push_str(".*");
                    index += 2;
                    continue;
                }
                regex.push_str("[^/]*");
            }
            '?' => regex.push_str("[^/]"),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '[' | ']' | '{' | '}' | '\\' => {
                regex.push('\\');
                regex.push(chars[index]);
            }
            other => regex.push(other),
        }
        index += 1;
    }
    regex.push('$');
    Regex::new(&regex).map(|compiled| compiled.is_match(path)).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Contexto, entropia y allowlist inline
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FileContext {
    rel: String,
    /// Tests, ejemplos, documentacion, fixtures o plantillas: umbral mas
    /// estricto para reglas genericas.
    non_production: bool,
    /// Lockfiles, bundles o mapas: se omite la regla generica de alta entropia.
    lockfile_like: bool,
    sql_candidate: bool,
}

fn file_context(rel: &str) -> FileContext {
    let lower = rel.to_ascii_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or(&lower).to_string();
    let ext = name.rsplit_once('.').map(|(_, ext)| ext.to_string()).unwrap_or_default();
    let segments: Vec<&str> = lower.split('/').collect();
    let non_production = segments.iter().any(|segment| {
        matches!(
            *segment,
            "test" | "tests" | "spec" | "specs" | "__tests__" | "fixtures" | "fixture" | "examples" | "example"
                | "samples" | "sample" | "docs" | "doc" | "testdata" | "mocks" | "__mocks__"
        )
    }) || matches!(ext.as_str(), "md" | "mdx" | "rst")
        || matches!(name.as_str(), "readme" | "readme.txt" | "changelog" | "contributing.md")
        || name.starts_with("readme.")
        || name.starts_with("changelog.")
        || name.contains(".example")
        || name.contains(".sample")
        || name.contains(".template")
        || name.ends_with(".dist");
    let lockfile_like = matches!(
        name.as_str(),
        "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "cargo.lock"
            | "gemfile.lock"
            | "poetry.lock"
            | "pipfile.lock"
            | "composer.lock"
            | "packages.lock.json"
            | "go.sum"
            | "uv.lock"
    ) || name.ends_with(".min.js")
        || name.ends_with(".min.css")
        || name.ends_with(".map")
        || name.ends_with(".lock");
    let sql_candidate = matches!(ext.as_str(), "sql" | "dump")
        || name.contains("dump.sql")
        || name.contains("backup.sql")
        || name.ends_with(".sql.gz")
        || name.ends_with(".dump.gz");
    FileContext {
        rel: rel.replace('\\', "/"),
        non_production,
        lockfile_like,
        sql_candidate,
    }
}

fn shannon_entropy(value: &str) -> f32 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|count| {
            let probability = *count as f32 / total as f32;
            -probability * probability.log2()
        })
        .sum()
}

fn char_classes(value: &str) -> u8 {
    let mut classes = 0u8;
    if value.chars().any(|ch| ch.is_ascii_lowercase()) {
        classes += 1;
    }
    if value.chars().any(|ch| ch.is_ascii_uppercase()) {
        classes += 1;
    }
    if value.chars().any(|ch| ch.is_ascii_digit()) {
        classes += 1;
    }
    if value.chars().any(|ch| !ch.is_ascii_alphanumeric()) {
        classes += 1;
    }
    classes
}

fn hardcoded_value_passes(value: &str, non_production: bool) -> bool {
    let length = value.chars().count();
    if length < 8 || length > 400 {
        return false;
    }
    let entropy = shannon_entropy(value);
    let classes = char_classes(value);
    if non_production {
        return length >= 12 && entropy >= 3.0 && classes >= 2;
    }
    entropy >= 2.0 && (length >= 12 || classes >= 2)
}

fn url_credential_passes(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if value.len() < 4 || value.len() > 200 {
        return false;
    }
    if matches!(
        lower.as_str(),
        "password" | "passwd" | "pass" | "secret" | "changeme" | "change_me" | "example" | "user" | "username"
            | "root" | "admin" | "test" | "demo" | "localhost" | "none" | "null" | "undefined"
    ) {
        return false;
    }
    if value.starts_with('$') || value.starts_with('{') || value.starts_with('<') || value.contains("${") {
        return false;
    }
    let entropy = shannon_entropy(value);
    entropy >= 1.8 || value.len() >= 12
}

fn generic_token_passes(value: &str, context: &FileContext, line_contains_hash: bool) -> bool {
    if context.non_production || context.lockfile_like || line_contains_hash {
        return false;
    }
    let length = value.len();
    if !(32..=200).contains(&length) {
        return false;
    }
    if value.starts_with('/') || value.contains(':') || value.matches('/').count() > 3 {
        return false;
    }
    let has_digit = value.chars().any(|ch| ch.is_ascii_digit());
    let has_lower = value.chars().any(|ch| ch.is_ascii_lowercase());
    let has_upper = value.chars().any(|ch| ch.is_ascii_uppercase());
    let has_symbol = value.chars().any(|ch| matches!(ch, '+' | '/' | '=' | '-' | '_'));
    if !has_digit || !(has_upper && has_lower || length >= 40 && has_symbol) {
        return false;
    }
    shannon_entropy(value) >= 4.2
}

fn value_passes_policy(rule: &RuntimeRule, value: &str, context: &FileContext, line: &str, in_pem: bool) -> bool {
    match rule.policy {
        RulePolicy::Provider => true,
        RulePolicy::Hardcoded => hardcoded_value_passes(value, context.non_production),
        RulePolicy::UrlCredential => !context.non_production && url_credential_passes(value),
        RulePolicy::GenericToken => {
            if in_pem {
                return false;
            }
            let lower_line = line.to_ascii_lowercase();
            let hash_marker = ["\"integrity\"", "sha512-", "sha256-", "sha384-", "checksum", "\"resolved\""]
                .iter()
                .any(|marker| lower_line.contains(marker));
            generic_token_passes(value, context, hash_marker)
        }
        RulePolicy::Contextual => !context.non_production,
    }
}

enum InlineAllow {
    None,
    All,
    Rules(HashSet<String>),
}

impl InlineAllow {
    fn allows(&self, rule_id: &str) -> bool {
        match self {
            InlineAllow::None => false,
            InlineAllow::All => true,
            InlineAllow::Rules(rules) => rules.contains(&rule_id.to_ascii_lowercase()),
        }
    }
}

fn inline_allow(line: &str) -> InlineAllow {
    let lower = line.to_ascii_lowercase();
    let Some(index) = lower.find("harness:allow") else {
        return InlineAllow::None;
    };
    let tail = &line[index + "harness:allow".len()..];
    let tail = tail.trim_start_matches([':', ' ']).trim_end_matches(['*', '/', '>', '-', ' ']);
    let mut rules: HashSet<String> = HashSet::new();
    let mut saw_token = false;
    for raw in tail.split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';')) {
        let token = raw.trim().trim_end_matches(['*', '/', '>', '-']).trim_start_matches(['*', '/', '-']);
        if token.is_empty() {
            continue;
        }
        saw_token = true;
        if token == "*" {
            return InlineAllow::All;
        }
        if token.starts_with("secret.") || token.contains('.') || token.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.') {
            rules.insert(token.to_ascii_lowercase());
        }
    }
    if !saw_token {
        return InlineAllow::All;
    }
    if rules.is_empty() {
        return InlineAllow::None;
    }
    InlineAllow::Rules(rules)
}

// ---------------------------------------------------------------------------
// Escaneo de texto compartido (arbol e historial)
// ---------------------------------------------------------------------------

struct LineMatch {
    rule_index: usize,
    value: String,
    value_hash: u64,
    line: usize,
    key_name: Option<String>,
}

fn scan_lines(
    content: &str,
    context: &FileContext,
    rules: &[RuntimeRule],
    settings: &SecretSettings,
    suppressed: &mut usize,
) -> Vec<LineMatch> {
    let mut matches: Vec<LineMatch> = Vec::new();
    let mut in_pem_block = false;
    for (line_index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower_line = line.to_ascii_lowercase();
        let begins_pem = lower_line.contains("-----begin ") && lower_line.contains("-----");
        let ends_pem = lower_line.contains("-----end ");
        let line_in_pem = in_pem_block || begins_pem || ends_pem;
        if begins_pem {
            in_pem_block = true;
        }
        if ends_pem {
            in_pem_block = false;
        }
        let is_comment = is_comment_line(trimmed);
        let allow = inline_allow(line);
        let mut claimed_spans: Vec<(usize, usize)> = Vec::new();

        for (index, rule) in rules.iter().enumerate() {
            if is_comment && rule.policy != RulePolicy::Provider {
                continue;
            }
            let Some(captures) = rule.regex.captures(line) else {
                continue;
            };
            let Some(matched) = captures.get(rule.value_group) else {
                continue;
            };
            let secret_value = matched.as_str();
            if secret_value.is_empty() || secret_value.len() > 400 {
                continue;
            }
            if is_placeholder_value(secret_value) {
                continue;
            }
            if rule.policy == RulePolicy::GenericToken
                && claimed_spans
                    .iter()
                    .any(|(start, end)| matched.start() < *end && matched.end() > *start)
            {
                continue;
            }
            if !value_passes_policy(rule, secret_value, context, line, line_in_pem) {
                continue;
            }
            if allow.allows(&rule.id) || settings.is_allowlisted(&context.rel, &rule.id, secret_value) {
                *suppressed += 1;
                continue;
            }
            if rule.policy != RulePolicy::GenericToken {
                claimed_spans.push((matched.start(), matched.end()));
            }
            let key_name = if rule.id == "secret.hardcoded_credential" {
                captures.get(1).map(|group| group.as_str().to_string())
            } else {
                None
            };
            matches.push(LineMatch {
                rule_index: index,
                value: secret_value.to_string(),
                value_hash: stable_hash(secret_value),
                line: line_index + 1,
                key_name,
            });
        }
    }
    matches
}

fn short_hash(value_hash: u64) -> String {
    format!("{:08x}", (value_hash & 0xffff_ffff) as u32)
}

fn secret_severity(rules: &[RuntimeRule], rule: &RuntimeRule, key_name: Option<&str>) -> String {
    let _ = rules;
    if rule.id == "secret.hardcoded_credential" {
        if let Some(key_name) = key_name {
            let lower = key_name.to_ascii_lowercase();
            if lower.contains("secret_key_base") || lower.contains("master_key") || lower.contains("private_key") {
                return "CRITICAL".to_string();
            }
        }
    }
    rule.severity.clone()
}

fn working_evidence(rule: &RuntimeRule, value: &str, value_hash: u64, key_name: Option<&str>) -> String {
    let short = short_hash(value_hash);
    if let Some(key_name) = key_name {
        format!("{}={} · hash {}", key_name, mask_secret(value), short)
    } else {
        format!("[{}] {} ({}) · hash {}", rule.id, rule.title, mask_secret(value), short)
    }
}

fn history_evidence(path: &str, line: usize, commit: &str, rule: &RuntimeRule, value: &str, value_hash: u64) -> String {
    let short = short_hash(value_hash);
    format!(
        "{} · línea {} · commit {} · [{}] ({}) · hash {}",
        path,
        line,
        commit,
        rule.id,
        mask_secret(value),
        short
    )
}

// ---------------------------------------------------------------------------
// SQL dumps con PII
// ---------------------------------------------------------------------------

const PII_COLUMN_MARKERS: &[&str] = &[
    "email", "correo", "mail", "rut", "telefono", "phone", "celular", "mobile", "direccion", "address",
    "nombre", "full_name", "first_name", "last_name", "apellido", "dni", "passport", "pasaporte", "tarjeta",
    "card", "iban", "cuenta", "password", "passwd", "hash", "clave",
];

struct SqlPiiSummary {
    table: String,
    columns: Vec<String>,
    line: usize,
}

fn sql_pii_summary(content: &str) -> Option<SqlPiiSummary> {
    let regex = Regex::new(r#"(?is)INSERT\s+INTO\s+[`"\[]?([A-Za-z_][A-Za-z0-9_.]*)[`"\]]?\s*\(([^)]{1,500})\)\s*VALUES"#).ok()?;
    for captures in regex.captures_iter(content) {
        let raw_columns = captures.get(2).map(|group| group.as_str()).unwrap_or("");
        let columns: Vec<String> = raw_columns
            .split(',')
            .map(|column| column.trim().trim_matches(['`', '"', '\'', ' ']).to_ascii_lowercase())
            .filter(|column| !column.is_empty())
            .collect();
        let sensitive: Vec<String> = columns
            .iter()
            .filter(|column| PII_COLUMN_MARKERS.iter().any(|marker| column.contains(marker)))
            .take(6)
            .cloned()
            .collect();
        if !sensitive.is_empty() {
            let line = captures
                .get(0)
                .map(|whole| content[..whole.start()].matches('\n').count() + 1)
                .unwrap_or(1);
            return Some(SqlPiiSummary {
                table: captures.get(1).map(|group| group.as_str().to_string()).unwrap_or_default(),
                columns: sensitive,
                line,
            });
        }
    }
    None
}

fn sql_pii_finding(
    rel: &str,
    summary: &SqlPiiSummary,
    history: Option<(&str, &str)>,
) -> NativeFinding {
    let columns = summary.columns.join(", ");
    match history {
        Some((commit, _)) => NativeFinding::new(
            "secrets",
            "secret-history",
            format!("Historial Git: dump SQL con datos personales ({})", rel),
            "HIGH",
            "confirmed",
            format!(
                "El archivo {} estuvo versionado en el commit {} y contiene INSERT INTO sobre la tabla {} con columnas de datos personales o credenciales ({}). Los valores no se muestran; siguen accesibles en el historial aunque el archivo ya no esté en el árbol actual.",
                rel, commit, summary.table, columns
            ),
            "No versiones dumps con datos reales; elimina el archivo del historial (git filter-repo o BFG), rota credenciales si incluía contraseñas y usa datos sintéticos/anonimizados en pruebas.",
        )
        .evidence(format!("{} · línea {} · commit {} · INSERT INTO {} ({})", rel, summary.line, commit, summary.table, columns))
        .at_file(rel.to_string(), Some(summary.line))
        .control("CORE-CHECK-002")
        .cwe("CWE-359")
        .source("native-secrets-history"),
        None => NativeFinding::new(
            "secrets",
            "pii-dump",
            format!("INSERT SQL con datos personales en el repositorio ({})", rel),
            "HIGH",
            "confirmed",
            format!(
                "El archivo {} contiene INSERT INTO sobre la tabla {} con columnas de datos personales o credenciales ({}). Los valores no se muestran en la evidencia.",
                rel, summary.table, columns
            ),
            "No versiones dumps con datos reales; usa datos sintéticos o anonimizados, elimina el archivo del repositorio y del historial (git filter-repo/BFG) y rota credenciales si incluía contraseñas.",
        )
        .evidence(format!("{} · línea {} · INSERT INTO {} ({})", rel, summary.line, summary.table, columns))
        .at_file(rel.to_string(), Some(summary.line))
        .control("CORE-CHECK-002")
        .cwe("CWE-359")
        .source("native-secrets"),
    }
}

// ---------------------------------------------------------------------------
// API principal
// ---------------------------------------------------------------------------

pub struct SecretsOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
}

pub fn assess(root: &Path) -> SecretsOutcome {
    let (settings, custom_rules) = SecretSettings::load(root);
    let mut rules: Vec<RuntimeRule> = RULES.iter().filter_map(RuntimeRule::from_builtin).collect();
    rules.extend(custom_rules);

    let mut suppressed = 0usize;
    let mut settings_warnings = settings.warnings.clone();
    let (mut findings, working_stats) = scan_working_tree(root, &rules, &settings, &mut suppressed);
    let (history_findings, history_observations) = scan_history(root, &rules, &settings, &mut suppressed);
    findings.extend(history_findings);
    let mut observations = history_observations;

    observations.insert(
        0,
        format!(
            "Árbol de trabajo: {} hallazgo(s) de secretos en {} archivo(s) de texto revisados ({} archivo(s) grande(s) omitido(s)).",
            findings
                .iter()
                .filter(|finding| !finding.title.starts_with("Historial Git"))
                .count(),
            working_stats.files_scanned,
            working_stats.skipped_large
        ),
    );
    if settings.config_present {
        observations.push(format!(
            "Configuración de secretos ({SETTINGS_PATH}): {} entrada(s) de allowlist, {} regla(s) personalizada(s); {} coincidencia(s) suprimida(s).",
            settings.allowlist.len(),
            settings.custom_rule_count,
            suppressed
        ));
    } else if suppressed > 0 {
        observations.push(format!(
            "Supresiones inline (harness:allow): {} coincidencia(s) suprimida(s).",
            suppressed
        ));
    }
    observations.append(&mut settings_warnings);
    SecretsOutcome {
        findings,
        observations,
    }
}

struct WorkingStats {
    files_scanned: usize,
    skipped_large: usize,
}

fn scan_working_tree(
    root: &Path,
    rules: &[RuntimeRule],
    settings: &SecretSettings,
    suppressed: &mut usize,
) -> (Vec<NativeFinding>, WorkingStats) {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut seen_values: HashSet<(String, u64, String)> = HashSet::new();
    let mut files_scanned = 0usize;
    let mut skipped_large = 0usize;

    for path in walk_repo_files(root, MAX_WORKING_FILES) {
        let rel = relative_path(root, &path).replace('\\', "/");
        let name = file_name(&path);
        if rel == SETTINGS_PATH {
            continue;
        }
        if let Ok(metadata) = std::fs::metadata(&path) {
            if metadata.len() > MAX_SECRET_TEXT_BYTES {
                skipped_large += 1;
                continue;
            }
        }
        let Some(content) = read_text_limited(&path, MAX_SECRET_TEXT_BYTES) else {
            continue;
        };
        files_scanned += 1;
        let context = file_context(&rel);

        // Archivo maestro de Rails: contenido tipico de 32 caracteres hex.
        if name == "master.key" || rel.ends_with("config/master.key") {
            let trimmed = content.trim();
            if trimmed.len() >= 32 && trimmed.chars().take(32).all(|ch| ch.is_ascii_hexdigit()) {
                let value_hash = stable_hash(trimmed);
                if !settings.is_allowlisted(&rel, "secret.rails_master_key", trimmed)
                    && !settings.is_path_allowlisted(&rel, "secret.rails_master_key")
                {
                    findings.push(
                        NativeFinding::new(
                            "secrets",
                            "secret",
                            "Archivo maestro de Rails en el repositorio de trabajo",
                            "CRITICAL",
                            "confirmed",
                            "Se encontró config/master.key con una clave maestra; quien la lea puede derivar secret_key_base y descifrar credenciales y cookies de Rails.",
                            "Saca config/master.key del repositorio, asegúrate de que esté en .gitignore, rota secret_key_base y todas las credenciales cifradas, y usa variables de entorno o un gestor de secretos.",
                        )
                        .evidence(format!("{}: {} · hash {}", rel, mask_secret(trimmed), short_hash(value_hash)))
                        .at_file(rel.clone(), None)
                        .control("CORE-CHECK-002")
                        .cwe("CWE-321")
                        .source("native-secrets"),
                    );
                } else {
                    *suppressed += 1;
                }
            }
        }

        // Dumps SQL con columnas de datos personales.
        if context.sql_candidate && !settings.is_path_allowlisted(&rel, "secret.sql_pii_dump") {
            if let Some(summary) = sql_pii_summary(&content) {
                findings.push(sql_pii_finding(&rel, &summary, None));
            }
        }

        let matches = scan_lines(&content, &context, rules, settings, suppressed);
        for matched in matches {
            let rule = &rules[matched.rule_index];
            if !seen_values.insert((rule.id.clone(), matched.value_hash, rel.clone())) {
                continue;
            }
            if findings.len() >= MAX_FINDINGS_WORKING {
                return (
                    findings,
                    WorkingStats {
                        files_scanned,
                        skipped_large,
                    },
                );
            }
            let severity = secret_severity(rules, rule, matched.key_name.as_deref());
            let evidence = working_evidence(rule, &matched.value, matched.value_hash, matched.key_name.as_deref());
            findings.push(
                NativeFinding::new(
                    "secrets",
                    "secret",
                    format!("{} en {}", rule.title, rel),
                    &severity,
                    "confirmed",
                    format!(
                        "Posible secreto hardcodeado detectado por la regla {} en {}:{}; el valor fue redactado (hash {}).",
                        rule.id,
                        rel,
                        matched.line,
                        short_hash(matched.value_hash)
                    ),
                    rule.remediation.clone(),
                )
                .evidence(evidence)
                .at_file(rel.clone(), Some(matched.line))
                .control("CORE-CHECK-002")
                .cwe(&rule.cwe)
                .source("native-secrets"),
            );
        }
    }

    if files_scanned == 0 {
        findings.push(
            NativeFinding::new(
                "secrets",
                "secret",
                "Sin archivos de texto legibles para escanear",
                "INFO",
                "confirmed",
                "No se encontraron archivos de texto dentro del límite de tamaño para el escáner de secretos.",
                "Revisa que la ruta del repositorio sea correcta.",
            )
            .source("native-secrets"),
        );
    }
    (
        findings,
        WorkingStats {
            files_scanned,
            skipped_large,
        },
    )
}

// ---------------------------------------------------------------------------
// Historial Git (ramas, tags, remotos, reflog)
// ---------------------------------------------------------------------------

fn head_blob_map(repo: &Repository) -> HashMap<String, Oid> {
    let mut map = HashMap::new();
    let Ok(head) = repo.head() else {
        return map;
    };
    let Ok(tree) = head.peel_to_tree() else {
        return map;
    };
    let _ = tree.walk(TreeWalkMode::PreOrder, |dir, entry| {
        if entry.kind() == Some(ObjectType::Blob) {
            map.insert(format!("{}{}", dir, entry.name().unwrap_or("")), entry.id());
        }
        TreeWalkResult::Ok
    });
    map
}

fn suspicious_sensitive_path(lower_path: &str) -> Option<(&'static str, &'static str)> {
    let name = lower_path.rsplit('/').next().unwrap_or(lower_path);
    let is_env = (name == ".env" || (name.starts_with(".env.") && !name.ends_with(".example") && !name.ends_with(".sample") && !name.ends_with(".template")))
        && !name.ends_with(".example")
        && !name.ends_with(".sample");
    if lower_path.ends_with("master.key") || name == "master.key" {
        return Some(("secret.rails_master_key", "CRITICAL"));
    }
    if is_env {
        return Some(("secret.sensitive_file", "HIGH"));
    }
    if name == "wp-config.php"
        || name.starts_with("wp-config.php.")
        || name.starts_with("wp-config.bak")
        || name.starts_with("wp-config.old")
        || name.starts_with("wp-config.save")
        || name.starts_with("wp-config~")
        || name.starts_with("backup.wp-config.php")
        || name.contains("wp-config") && (name.contains(".bak") || name.contains(".old") || name.ends_with('~'))
    {
        return Some(("secret.sensitive_file", "HIGH"));
    }
    if matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "id_rsa.pem" | "id_dsa.pem") {
        return Some(("secret.sensitive_file", "CRITICAL"));
    }
    if name.ends_with(".p12") || name.ends_with(".pfx") || name.ends_with(".jks") || name.ends_with(".keystore") || name.ends_with(".ppk") {
        return Some(("secret.sensitive_file", "HIGH"));
    }
    if matches!(name, ".npmrc" | ".pypirc" | ".netrc" | ".git-credentials") {
        return Some(("secret.sensitive_file", "HIGH"));
    }
    None
}

fn binary_sensitive_path(lower_path: &str) -> bool {
    let name = lower_path.rsplit('/').next().unwrap_or(lower_path);
    name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.ends_with(".jks")
        || name.ends_with(".keystore")
        || name.ends_with(".ppk")
        || name.ends_with(".sql.gz")
        || name.ends_with(".dump.gz")
        || name.contains("dump.sql")
        || name.contains("backup.sql")
}

fn scan_history(
    root: &Path,
    rules: &[RuntimeRule],
    settings: &SecretSettings,
    suppressed: &mut usize,
) -> (Vec<NativeFinding>, Vec<String>) {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();

    let Ok(repo) = Repository::open(root) else {
        observations.push(
            "No se detectó un repositorio Git en la carpeta; el historial no fue analizado."
                .to_string(),
        );
        return (findings, observations);
    };
    let Ok(mut revwalk) = repo.revwalk() else {
        observations.push("No se pudo inicializar el recorrido del historial Git.".to_string());
        return (findings, observations);
    };

    let mut branches = 0usize;
    let mut tags = 0usize;
    let mut remotes = 0usize;
    let mut pushed = false;
    if let Ok(references) = repo.references() {
        for reference in references.flatten() {
            let name = reference.name().unwrap_or("").to_string();
            if name.starts_with("refs/heads/") {
                branches += 1;
            } else if name.starts_with("refs/tags/") {
                tags += 1;
            } else if name.starts_with("refs/remotes/") {
                remotes += 1;
            }
            if name == "refs/stash" || name.starts_with("refs/heads/") || name.starts_with("refs/tags/") || name.starts_with("refs/remotes/") {
                let resolved = reference.resolve().unwrap_or(reference);
                if let Ok(commit) = resolved.peel_to_commit() {
                    if revwalk.push(commit.id()).is_ok() {
                        pushed = true;
                    }
                }
            }
        }
    }
    let mut reflog_entries = 0usize;
    if let Ok(reflog) = repo.reflog("HEAD") {
        for entry in reflog.iter().take(MAX_HISTORY_REFS_REFS_REWIND) {
            let id = entry.id_new();
            if id != Oid::zero() && revwalk.push(id).is_ok() {
                reflog_entries += 1;
                pushed = true;
            }
        }
    }
    if !pushed {
        observations.push(
            "El repositorio Git no tiene commits en ramas, tags ni reflog; historial vacío.".to_string(),
        );
        return (findings, observations);
    }
    let _ = revwalk.set_sorting(Sort::TIME);

    let head_blobs = head_blob_map(&repo);
    let mut scanned_oids: HashSet<Oid> = HashSet::new();
    let mut seen_path_oids: HashSet<(String, Oid)> = HashSet::new();
    let mut seen_findings: HashSet<(String, u64, String)> = HashSet::new();
    let mut seen_path_findings: HashSet<String> = HashSet::new();
    let mut commits_scanned = 0usize;
    let mut blobs_scanned = 0usize;
    let mut skipped_large = 0usize;
    let mut truncated_commits = false;
    let mut truncated_blobs = false;

    for oid in revwalk.take(MAX_HISTORY_COMMITS + 1) {
        let Ok(oid) = oid else {
            continue;
        };
        if commits_scanned >= MAX_HISTORY_COMMITS {
            truncated_commits = true;
            break;
        }
        let Ok(commit) = repo.find_commit(oid) else {
            continue;
        };
        let Ok(tree) = commit.tree() else {
            continue;
        };
        commits_scanned += 1;
        let oid_text = oid.to_string();
        let short = &oid_text[..8.min(oid_text.len())];

        let mut entries: Vec<(String, Oid)> = Vec::new();
        let _ = tree.walk(TreeWalkMode::PreOrder, |dir, entry| {
            if entry.kind() == Some(ObjectType::Blob) {
                let path = format!("{}{}", dir, entry.name().unwrap_or(""));
                entries.push((path, entry.id()));
            }
            TreeWalkResult::Ok
        });

        for (path, blob_oid) in entries {
            if blobs_scanned >= MAX_HISTORY_BLOBS {
                truncated_blobs = true;
                break;
            }
            if head_blobs.get(&path) == Some(&blob_oid) {
                continue;
            }
            if !seen_path_oids.insert((path.clone(), blob_oid)) {
                continue;
            }
            let lower_path = path.to_ascii_lowercase();
            let Ok(blob) = repo.find_blob(blob_oid) else {
                continue;
            };
            let size = blob.size();
            if size == 0 {
                continue;
            }
            if size as u64 > MAX_HISTORY_BLOB_BYTES {
                skipped_large += 1;
                if binary_sensitive_path(&lower_path) || suspicious_sensitive_path(&lower_path).is_some() {
                    let key = format!("large:{}", path);
                    if seen_path_findings.insert(key) && !settings.is_path_allowlisted(&path, "secret.sensitive_file") {
                        findings.push(
                            NativeFinding::new(
                                "secrets",
                                "secret-history",
                                format!("Historial Git: blob grande en ruta sensible ({})", path),
                                "MEDIUM",
                                "potential",
                                format!(
                                    "El archivo {} ({} bytes) estuvo versionado en el commit {} y supera el límite de escaneo ({} MB). Por su ruta podría contener credenciales, respaldos o datos personales.",
                                    path, size, short, MAX_HISTORY_BLOB_BYTES / 1_000_000
                                ),
                                "Revisa el blob en un entorno aislado, elimínalo del historial si es sensible y rota las credenciales que contenga.",
                            )
                            .evidence(format!("{} · commit {} · blob de {} bytes (no escaneado)", path, short, size))
                            .at_file(path.clone(), None)
                            .control("CORE-CHECK-002")
                            .cwe("CWE-538")
                            .source("native-secrets-history"),
                        );
                    }
                }
                continue;
            }
            if !scanned_oids.insert(blob_oid) {
                // Contenido ya analizado en otro commit/ruta; solo faltaria el
                // chequeo por ruta, que se hace una vez por (ruta, oid).
                let key = format!("path-only:{}", path);
                if !seen_path_findings.contains(&key) && suspicious_sensitive_path(&lower_path).is_some() && !settings.is_path_allowlisted(&path, "secret.sensitive_file") {
                    // mismo contenido que otro archivo: no duplicar hallazgos de ruta
                    let _ = key;
                }
                continue;
            }
            blobs_scanned += 1;
            let bytes = blob.content();
            let is_binary = bytes.len() >= 2 && bytes[..bytes.len().min(2048)].contains(&0);
            if is_binary {
                if binary_sensitive_path(&lower_path) {
                    let key = format!("bin:{}", path);
                    if seen_path_findings.insert(key) && !settings.is_path_allowlisted(&path, "secret.sensitive_file") {
                        findings.push(
                            NativeFinding::new(
                                "secrets",
                                "secret-history",
                                format!("Historial Git: archivo binario sensible versionado ({})", path),
                                "HIGH",
                                "confirmed",
                                format!(
                                    "El archivo binario {} (keystore/backup) estuvo versionado en el commit {} y permanece en el historial.",
                                    path, short
                                ),
                                "Elimina el archivo del historial (git filter-repo/BFG), rota los certificados/claves que contenía y documéntalo como incidente.",
                            )
                            .evidence(format!("{} · commit {} · binario de {} bytes", path, short, size))
                            .at_file(path.clone(), None)
                            .control("CORE-CHECK-002")
                            .cwe("CWE-538")
                            .source("native-secrets-history"),
                        );
                    }
                }
                continue;
            }
            if findings.len() >= MAX_FINDINGS_HISTORY {
                break;
            }
            let content = String::from_utf8_lossy(bytes);
            let context = file_context(&path);
            let matches = scan_lines(&content, &context, rules, settings, suppressed);
            let mut blob_found = false;
            for matched in matches {
                let rule = &rules[matched.rule_index];
                if !seen_findings.insert((rule.id.clone(), matched.value_hash, path.clone())) {
                    continue;
                }
                blob_found = true;
                if findings.len() >= MAX_FINDINGS_HISTORY {
                    break;
                }
                let severity = secret_severity(rules, rule, matched.key_name.as_deref());
                findings.push(
                    NativeFinding::new(
                        "secrets",
                        "secret-history",
                        format!("Historial Git: {} en {}", rule.title, path),
                        &severity,
                        "confirmed",
                        format!(
                            "Se encontró un posible secreto ({}) en una versión antigua o eliminada de {} (commit {}); sigue accesible en el historial aunque ya no esté en el árbol actual. Valor redactado (hash {}).",
                            rule.id,
                            path,
                            short,
                            short_hash(matched.value_hash)
                        ),
                        format!(
                            "{} Purgar la versión del historial (git filter-repo o BFG) y forzar la rotación de la credencial.",
                            rule.remediation
                        ),
                    )
                    .evidence(history_evidence(&path, matched.line, short, rule, &matched.value, matched.value_hash))
                    .at_file(path.clone(), Some(matched.line))
                    .control("CORE-CHECK-002")
                    .cwe(&rule.cwe)
                    .source("native-secrets-history"),
                );
            }

            // Dumps SQL con PII (independiente de si habia otro secreto en el blob).
            let mut sql_found = false;
            if context.sql_candidate && !settings.is_path_allowlisted(&path, "secret.sql_pii_dump") {
                if let Some(summary) = sql_pii_summary(&content) {
                    let dedupe = format!("sql:{}:{}:{}", path, summary.table, summary.line);
                    if seen_path_findings.insert(dedupe) {
                        findings.push(sql_pii_finding(&path, &summary, Some((short, path.as_str()))));
                        sql_found = true;
                    }
                }
            }

            if !blob_found && !sql_found && !seen_path_findings.contains(&path) && !settings.is_path_allowlisted(&path, "secret.sensitive_file") {
                let dump_sql = context.sql_candidate
                    && content.to_ascii_lowercase().contains("insert into")
                    && PII_COLUMN_MARKERS.iter().any(|marker| content.to_ascii_lowercase().contains(marker));
                if let Some((_, severity)) = suspicious_sensitive_path(&lower_path) {
                    seen_path_findings.insert(path.clone());
                    let severity = if lower_path.ends_with("master.key") { "CRITICAL" } else { severity };
                    findings.push(
                        NativeFinding::new(
                            "secrets",
                            "secret-history",
                            format!("Historial Git: archivo sensible versionado ({})", path),
                            severity,
                            "confirmed",
                            format!(
                                "El archivo sensible {} estuvo versionado en el commit {}; aunque se haya eliminado del árbol actual, permanece en el historial.",
                                path, short
                            ),
                            "Elimina el archivo del historial (git filter-repo/BFG), rota las credenciales que contenía y añade el patrón a .gitignore.",
                        )
                        .evidence(format!("{} · commit {}", path, short))
                        .at_file(path.clone(), None)
                        .control("CORE-CHECK-002")
                        .cwe("CWE-538")
                        .source("native-secrets-history"),
                    );
                } else if dump_sql {
                    seen_path_findings.insert(path.clone());
                    findings.push(
                        NativeFinding::new(
                            "secrets",
                            "secret-history",
                            format!("Historial Git: dump SQL con posibles datos personales ({})", path),
                            "HIGH",
                            "confirmed",
                            format!(
                                "El archivo {} estuvo versionado en el commit {} y contiene INSERT INTO con columnas que parecen datos personales o credenciales. Los valores no se muestran.",
                                path, short
                            ),
                            "Elimina el archivo del historial (git filter-repo/BFG), rota credenciales si incluía contraseñas y usa datos sintéticos/anonimizados en pruebas.",
                        )
                        .evidence(format!("{} · commit {} · INSERT INTO con columnas sensibles (valores redactados)", path, short))
                        .at_file(path.clone(), None)
                        .control("CORE-CHECK-002")
                        .cwe("CWE-359")
                        .source("native-secrets-history"),
                    );
                }
            }
        }
        if blobs_scanned >= MAX_HISTORY_BLOBS || findings.len() >= MAX_FINDINGS_HISTORY {
            if blobs_scanned >= MAX_HISTORY_BLOBS {
                truncated_blobs = true;
            }
            break;
        }
    }

    let reflog_note = if reflog_entries > 0 {
        format!(" (incluye {} entrada(s) de reflog)", reflog_entries.min(MAX_HISTORY_REFS_REFS_REWIND))
    } else {
        String::new()
    };
    let limit_note = if truncated_commits || truncated_blobs || findings.len() >= MAX_FINDINGS_HISTORY {
        " Límite de análisis alcanzado; acota el alcance por rama/commit para revisar más."
    } else {
        ""
    };
    observations.push(format!(
        "Historial Git: {branches} rama(s), {tags} tag(s), {remotes} remoto(s){reflog_note}; {commits_scanned} commit(s) (máx. {MAX_HISTORY_COMMITS}) y {blobs_scanned} blob(s) distinto(s) analizados; {skipped_large} blob(s) grande(s) omitido(s) (> {} MB); {} hallazgo(s).{limit_note}",
        MAX_HISTORY_BLOB_BYTES / 1_000_000,
        findings.len()
    ));
    (findings, observations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use git2::{IndexAddOption, ResetType, Signature};
    use std::fs;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "harness-native-secrets-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn finding_text(finding: &NativeFinding) -> String {
        format!(
            "{} | {} | {}",
            finding.title,
            finding.detail,
            finding.evidence.clone().unwrap_or_default()
        )
    }

    // ---- Helpers para repositorios Git sinteticos ----

    fn git_repo(dir: &Path) -> Repository {
        let repo = Repository::init(dir).unwrap();
        {
            let mut config = repo.config().unwrap();
            config.set_str("user.name", "Test").unwrap();
            config.set_str("user.email", "test@example.com").unwrap();
            config.set_str("core.logAllRefUpdates", "true").unwrap();
        }
        repo
    }

    fn stage_workdir<'a>(repo: &'a Repository, dir: &Path) -> git2::Tree<'a> {
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"].iter(), IndexAddOption::DEFAULT, None)
            .unwrap();
        let mut removed: Vec<String> = Vec::new();
        for entry in index.iter() {
            let rel = String::from_utf8_lossy(&entry.path).to_string();
            if !dir.join(&rel).exists() {
                removed.push(rel);
            }
        }
        for rel in removed {
            index.remove_path(Path::new(&rel)).unwrap();
        }
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        repo.find_tree(tree_id).unwrap()
    }

    fn commit_head(repo: &Repository, dir: &Path, message: &str, parents: &[Oid]) -> Oid {
        let tree = stage_workdir(repo, dir);
        let sig = Signature::now("Test", "test@example.com").unwrap();
        let parent_commits: Vec<git2::Commit> = parents
            .iter()
            .map(|oid| repo.find_commit(*oid).unwrap())
            .collect();
        let parent_refs: Vec<&git2::Commit> = parent_commits.iter().collect();
        repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parent_refs)
            .unwrap()
    }

    fn commit_without_ref(repo: &Repository, dir: &Path, message: &str, parents: &[Oid]) -> Oid {
        let tree = stage_workdir(repo, dir);
        let sig = Signature::now("Test", "test@example.com").unwrap();
        let parent_commits: Vec<git2::Commit> = parents
            .iter()
            .map(|oid| repo.find_commit(*oid).unwrap())
            .collect();
        let parent_refs: Vec<&git2::Commit> = parent_commits.iter().collect();
        repo.commit(None, &sig, &sig, message, &tree, &parent_refs)
            .unwrap()
    }

    fn write_rel(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn detecta_secretos_en_arbol_y_redacta() {
        let dir = temp_dir("tree");
        // Los literales se arman en memoria para no dejar claves con formato
        // real en el codigo fuente del repositorio.
        let stripe = format!("{}_{}", "sk", "live_1234567890abcdef");
        let aws = format!("{}{}", "AKIA", "IOSFODNN7Q2W3E4R");
        let github = format!("g{}", "hp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let content = format!(
            "API_KEY = \"{stripe}\"\nAWS = \"{aws}\"\npassword = \"your_password_here_123\"\n# token = \"{github}\"\n"
        );
        fs::write(dir.join("config.py"), content).unwrap();
        let outcome = assess(&dir);
        let titles: Vec<&str> = outcome.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("Stripe")), "{:?}", titles);
        assert!(titles.iter().any(|t| t.contains("AWS")), "{:?}", titles);
        assert!(outcome.findings.iter().all(|f| !f.detail.contains(&stripe)));
        assert!(outcome.findings.iter().all(|f| !f.evidence.as_deref().unwrap_or("").contains("1234567890")));
        assert!(!outcome.findings.iter().any(|f| f.file.as_deref() == Some("config.py") && f.line == Some(3)));
        // La evidencia incluye un hash corto del valor.
        let stripe_finding = outcome.findings.iter().find(|f| f.title.contains("Stripe")).unwrap();
        assert!(stripe_finding.evidence.as_deref().unwrap_or("").contains("hash "), "{:?}", stripe_finding.evidence);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detecta_master_key_de_rails() {
        let dir = temp_dir("rails-key");
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(dir.join("config/master.key"), "0123456789abcdef0123456789abcdef").unwrap();
        let outcome = assess(&dir);
        assert!(outcome.findings.iter().any(|f| f.title.contains("maestro") && f.severity == "CRITICAL"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detecta_secretos_en_historial_git() {
        let dir = temp_dir("git");
        let repo = Repository::init(&dir).unwrap();
        let mut config = repo.config().unwrap();
        config.set_str("user.name", "Test").unwrap();
        config.set_str("user.email", "test@example.com").unwrap();

        let stripe = format!("{}_{}", "sk", "live_abcdefghijklmnop1234");
        let secret_file = dir.join("settings.env");
        fs::write(&secret_file, format!("STRIPE_KEY={stripe}\n")).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("settings.env")).unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = Signature::now("Test", "test@example.com").unwrap();
        let first = repo.commit(Some("HEAD"), &sig, &sig, "add env", &tree, &[]).unwrap();
        drop(tree);
        fs::remove_file(&secret_file).unwrap();
        index.remove_path(Path::new("settings.env")).unwrap();
        index.write().unwrap();
        let tree_id2 = index.write_tree().unwrap();
        let tree2 = repo.find_tree(tree_id2).unwrap();
        let parent = repo.find_commit(first).unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "remove env", &tree2, &[&parent]).unwrap();

        let outcome = assess(&dir);
        let history: Vec<&NativeFinding> = outcome
            .findings
            .iter()
            .filter(|f| f.title.starts_with("Historial Git"))
            .collect();
        assert!(!history.is_empty(), "hallazgos: {:?}", outcome.observations);
        assert!(history.iter().any(|f| f.file.as_deref() == Some("settings.env")));
        assert!(history.iter().any(|f| f.evidence.as_deref().unwrap_or("").contains("commit ")));
        assert!(outcome.observations.iter().any(|o| o.contains("commit")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f3_detecta_proveedores_nuevos_entropia_y_contexto() {
        let dir = temp_dir("providers");
        fs::create_dir_all(dir.join("config")).unwrap();
        let gitlab = format!("glpat-{}", "A1b2C3d4E5f6G7h8I9j0");
        let npm = format!("npm_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let pypi = format!("pypi-AgEIcHlwaS5vcmc{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6");
        let openai = format!("sk-{}{}", "proj-", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");
        let anthropic = format!("sk-ant-{}", "api03-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");
        let hf = format!("hf_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let slack_webhook = format!("https://hooks.slack.com/services/T00000000/B00000000/{}", "A1b2C3d4E5f6G7h8I9j0K1l2");
        let stripe_wh = format!("whsec_{}", "A1b2C3d4E5f6G7h8I9j0K1l2");
        let azure = format!("DefaultEndpointsProtocol=https;AccountName=demo;AccountKey={};EndpointSuffix=core.windows.net", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6==");
        let db_url = format!("postgres://app:{}@db.internal:5432/prod", "S3cr3tP4ssw0rd");
        let jwt = format!("{}.{}.{}", "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");
        let high_entropy = "Zx9Qm2Lp7Rt4Vw8Ks1Nc6Hf3Jd5Bg0Ae";
        let twilio = format!("twilio_key = \"{}{}\"", "SK", "0123456789abcdef0123456789abcdef");
        let mailgun = format!("mailgun_key = \"{}{}\"", "key-", "0123456789abcdef0123456789abcdef");

        let content = format!(
            "gitlab = \"{gitlab}\"\nnpm = \"{npm}\"\npypi = \"{pypi}\"\nopenai = \"{openai}\"\nanthropic = \"{anthropic}\"\nhf = \"{hf}\"\nslack = \"{slack_webhook}\"\nstripe = \"{stripe_wh}\"\nazure = \"{azure}\"\ndb = \"{db_url}\"\njwt = \"{jwt}\"\nconst X = \"{high_entropy}\";\n{twilio}\n{mailgun}\n"
        );
        fs::write(dir.join("config/prod.py"), content).unwrap();

        // Literal de baja entropia (no debe disparar high_entropy) y credencial
        // en comentario (solo se escanean proveedores en comentarios).
        let low = "a".repeat(40);
        fs::write(
            dir.join("config/other.py"),
            format!("const Y = \"{low}\";\n# password = \"password123\"\n# npm_token = \"{npm}\"\n"),
        )
        .unwrap();
        // Documentacion: reglas genericas no se reportan (password123 es debil).
        fs::create_dir_all(dir.join("docs")).unwrap();
        fs::write(dir.join("docs/setup.md"), "password = \"password123\"\n").unwrap();
        // Mismo valor generico en codigo normal si se reporta.
        fs::write(dir.join("config/app.py"), "password = \"password123\"\n").unwrap();

        let outcome = assess(&dir);
        let texts: Vec<String> = outcome.findings.iter().map(finding_text).collect();
        for expected in [
            "secret.gitlab_token",
            "secret.npm_token",
            "secret.pypi_token",
            "secret.openai_key",
            "secret.anthropic_key",
            "secret.huggingface_token",
            "secret.slack_webhook",
            "secret.stripe_webhook",
            "secret.azure_storage_key",
            "secret.url_credentials",
            "secret.jwt_token",
            "secret.high_entropy",
            "secret.twilio_key",
            "secret.mailgun_key",
        ] {
            assert!(texts.iter().any(|text| text.contains(expected)), "falta {expected}: {texts:?}");
        }
        // Credencial en comentario: el proveedor se reporta, la generica no.
        let comment_lines: Vec<&NativeFinding> = outcome
            .findings
            .iter()
            .filter(|f| f.file.as_deref() == Some("config/other.py"))
            .collect();
        assert!(comment_lines.iter().any(|f| f.line == Some(3) && finding_text(f).contains("secret.npm_token")), "proveedor en comentario deberia reportarse: {:?}", comment_lines.iter().map(|f| (f.line, f.title.clone())).collect::<Vec<_>>());
        assert!(!comment_lines.iter().any(|f| f.line == Some(2)), "credencial generica en comentario no deberia reportarse");
        assert!(!comment_lines.iter().any(|f| finding_text(f).contains("secret.high_entropy")), "token de baja entropia no deberia reportarse");
        // Documentacion no reporta password123 debil; codigo normal si.
        assert!(!outcome.findings.iter().any(|f| f.file.as_deref() == Some("docs/setup.md")));
        assert!(outcome
            .findings
            .iter()
            .any(|f| f.file.as_deref() == Some("config/app.py") && finding_text(f).contains("secret.hardcoded_credential")));
        // Ningun valor completo en evidencia/detalle y todos con hash corto.
        let all_text = outcome.findings.iter().map(finding_text).collect::<Vec<_>>().join("\n");
        for raw in [&gitlab, &npm, &pypi, &openai, &anthropic, &hf, &slack_webhook, &stripe_wh, &azure, &db_url, &jwt, &"S3cr3tP4ssw0rd".to_string(), &"0123456789abcdef0123456789abcdef".to_string()] {
            assert!(!all_text.contains(raw), "valor filtrado: {raw}");
        }
        assert!(outcome.findings.iter().all(|f| f.evidence.as_deref().unwrap_or("").contains("hash ")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f3_allowlist_config_inline_y_reglas_personalizadas() {
        let dir = temp_dir("allowlist");
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::create_dir_all(dir.join(".compliance-harness")).unwrap();
        let hash_value = "HashedSecretPass!2026";
        let allowlisted_hash = format!("{:016x}", stable_hash(hash_value));
        let config = format!(
            r#"{{
  "allowlist": [
    {{ "path": "config/legacy.env" }},
    {{ "path": "config/generated/**", "rule": "secret.hardcoded_credential" }},
    {{ "hash": "{allowlisted_hash}" }}
  ],
  "customRules": [
    {{ "id": "secret.internal_token", "title": "Token interno", "pattern": "INT_[A-Za-z0-9]{{24}}", "severity": "HIGH" }}
  ]
}}"#
        );
        fs::write(dir.join(".compliance-harness/secrets.json"), config).unwrap();
        fs::write(
            dir.join("config/legacy.env"),
            "API_PASSWORD=\"LegacyPass!2026\"\ncustom = \"INT_AbCdEfGhIjKlMnOpQrStUvWx\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("config/app.py"),
            format!(
                "client_secret = \"{hash_value}\"\npassword = \"ReportPass!2026\"\ndb_password = \"AnotherPass!2026\" # harness:allow secret.hardcoded_credential\nauth_token = \"MoreStrong!2026\" # compliance-harness:allow\naccess_token = \"YetAnother!2026\" # harness:allow secret.npm_token\n"
            ),
        )
        .unwrap();
        fs::create_dir_all(dir.join("config/generated")).unwrap();
        fs::write(
            dir.join("config/generated/token.py"),
            "password = \"GeneratedPass!2026\"\n",
        )
        .unwrap();

        let outcome = assess(&dir);
        let app_lines: Vec<u32> = outcome
            .findings
            .iter()
            .filter(|f| f.file.as_deref() == Some("config/app.py") && f.category == "secret")
            .filter_map(|f| f.line.map(|line| line as u32))
            .collect();
        // linea 1: suprimida por hash del valor.
        // linea 2: hardcoded normal -> se reporta.
        // linea 3: suprimida por regla especifica inline; linea 4: suprimida global;
        // linea 5: el marcador no corresponde a la regla -> se reporta.
        assert!(!app_lines.contains(&1), "linea 1 suprimida por hash: {app_lines:?}");
        assert!(app_lines.contains(&2), "linea 2 deberia reportarse: {app_lines:?}");
        assert!(app_lines.contains(&5), "linea 5 (marcador de otra regla) deberia reportarse: {app_lines:?}");
        assert!(!app_lines.contains(&3), "linea 3 suprimida inline: {app_lines:?}");
        assert!(!app_lines.contains(&4), "linea 4 suprimida inline global: {app_lines:?}");
        // config/legacy.env suprimido completo (path + regla custom); generated/** por regla.
        assert!(!outcome.findings.iter().any(|f| f.file.as_deref() == Some("config/legacy.env")));
        assert!(!outcome.findings.iter().any(|f| f.file.as_deref() == Some("config/generated/token.py")));
        // El archivo de configuracion no se escanea a si mismo.
        assert!(!outcome.findings.iter().any(|f| f.file.as_deref() == Some(".compliance-harness/secrets.json")));
        // Suprimidas: legacy 2 (password + regla custom), generated 1, hash 1, inline 2 = 6.
        assert!(outcome.observations.iter().any(|o| o.contains("Configuración de secretos") && o.contains("6 coincidencia(s) suprimida(s)")), "obs: {:?}", outcome.observations);
        // Regla personalizada en un archivo normal.
        fs::write(dir.join("config/custom.py"), format!("client = \"INT_{}\"\n", "AbCdEfGhIjKlMnOpQrStUvWx")).unwrap();
        let outcome = assess(&dir);
        assert!(outcome.findings.iter().any(|f| f.file.as_deref() == Some("config/custom.py") && finding_text(f).contains("secret.internal_token") && f.title.contains("Token interno")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f3_historial_ramas_tags_reflog_blobs_grandes_y_dump_sql() {
        let dir = temp_dir("history-f3");
        let repo = git_repo(&dir);
        write_rel(&dir, "README.md", "# demo\n");
        let base = commit_head(&repo, &dir, "base", &[]);

        // Rama alternate con secreto que nunca llega a main.
        write_rel(&dir, "config/branch.env", "SERVICE_TOKEN = \"BranchSecretToken2026!\"\n");
        let branch_commit = commit_without_ref(&repo, &dir, "branch secret", &[base]);
        repo.branch("feature/secrets", &repo.find_commit(branch_commit).unwrap(), false).unwrap();
        fs::remove_file(dir.join("config/branch.env")).unwrap();

        // Tag que apunta a un commit sin rama (solo alcanzable por el tag).
        let npm = format!("npm_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        write_rel(&dir, "deploy/notes.txt", &format!("token={npm}\n"));
        let tagged_commit = commit_without_ref(&repo, &dir, "tagged secret", &[base]);
        repo.tag_lightweight("v-legacy", &repo.find_object(tagged_commit, None).unwrap(), false).unwrap();
        fs::remove_file(dir.join("deploy/notes.txt")).unwrap();

        // Commit en HEAD que se elimina con reset (queda en reflog).
        write_rel(&dir, "config/temp.env", "DB_PASSWORD = \"TempHistoryPass!2026\"\n");
        let temp_commit = commit_head(&repo, &dir, "temp secret", &[base]);
        fs::remove_file(dir.join("config/temp.env")).unwrap();
        let reset_target = repo.find_object(base, None).unwrap();
        repo.reset(&reset_target, ResetType::Hard, None).unwrap();

        // Commit con dump SQL con PII que luego se borra.
        write_rel(
            &dir,
            "backups/users.sql",
            "INSERT INTO users (id, email, rut, full_name) VALUES (1, 'ana@example.invalid', '11.111.111-1', 'Ana Demo');\n",
        );
        let sql_commit = commit_head(&repo, &dir, "dump", &[base]);
        fs::remove_file(dir.join("backups/users.sql")).unwrap();
        let _final = commit_head(&repo, &dir, "remove dump", &[sql_commit]);

        // Blob grande (2.1 MB) en ruta sensible y en ruta normal.
        let big = "A".repeat((MAX_HISTORY_BLOB_BYTES as usize) + 100_000);
        write_rel(&dir, "assets/normal.bin", &big);
        let big_normal_commit = commit_head(&repo, &dir, "big normal", &[_final]);
        fs::remove_file(dir.join("assets/normal.bin")).unwrap();
        write_rel(&dir, "keys/id_rsa", &big);
        let big_sensitive_commit = commit_head(&repo, &dir, "big key", &[big_normal_commit]);
        fs::remove_file(dir.join("keys/id_rsa")).unwrap();
        let _head = commit_head(&repo, &dir, "cleanup", &[big_sensitive_commit]);

        let outcome = assess(&dir);
        let history_texts: Vec<(String, String)> = outcome
            .findings
            .iter()
            .filter(|f| f.title.starts_with("Historial Git"))
            .map(|f| (f.file.clone().unwrap_or_default(), finding_text(f)))
            .collect();
        let all_history = history_texts.iter().map(|(_, text)| text.clone()).collect::<Vec<_>>().join("\n");
        // Rama
        assert!(history_texts.iter().any(|(file, text)| file == "config/branch.env" && text.contains("secret.hardcoded_credential")), "falta secreto de rama: {:?}", history_texts.iter().map(|(f, t)| (f.clone(), t.chars().take(90).collect::<String>())).collect::<Vec<_>>());
        // Tag
        assert!(history_texts.iter().any(|(file, text)| file == "deploy/notes.txt" && text.contains("secret.npm_token")), "falta secreto de tag: {all_history}");
        // Reflog (commit eliminado por reset)
        assert!(history_texts.iter().any(|(file, text)| file == "config/temp.env" && text.contains("secret.hardcoded_credential")), "falta secreto en reflog: {:?}", history_texts.iter().map(|(f, t)| (f.clone(), t.chars().take(90).collect::<String>())).collect::<Vec<_>>());
        // Dump SQL con PII (sin exponer valores)
        let sql_finding = outcome
            .findings
            .iter()
            .find(|f| f.file.as_deref() == Some("backups/users.sql") && f.title.contains("dump SQL"))
            .expect("hallazgo dump SQL en historial");
        assert_eq!(sql_finding.severity, "HIGH");
        let sql_text = finding_text(sql_finding);
        assert!(sql_text.contains("INSERT INTO users"), "{sql_text}");
        assert!(sql_text.contains("email"), "{sql_text}");
        assert!(!sql_text.contains("ana@example.invalid"), "valores PII filtrados: {sql_text}");
        assert!(!sql_text.contains("11.111.111-1"), "valores PII filtrados: {sql_text}");
        // Blob grande en ruta sensible
        let large = outcome
            .findings
            .iter()
            .find(|f| f.file.as_deref() == Some("keys/id_rsa") && f.title.contains("blob grande"))
            .expect("hallazgo blob grande sensible");
        assert!(large.evidence.as_deref().unwrap_or("").contains("no escaneado"));
        assert!(!outcome.findings.iter().any(|f| f.file.as_deref() == Some("assets/normal.bin")));
        // Observaciones de rendimiento y cobertura
        assert!(outcome
            .observations
            .iter()
            .any(|o| o.contains("rama(s)") && o.contains("tag(s)") && o.contains("reflog") && o.contains("blob(s) grande(s) omitido(s)")), "obs: {:?}", outcome.observations);
        // El arbol de trabajo (HEAD limpio) no tiene estos secretos
        assert!(!outcome.findings.iter().any(|f| f.title.starts_with("Historial Git") == false && f.file.as_deref().map(|p| p.contains("branch.env") || p == "backups/users.sql" || p == "config/temp.env").unwrap_or(false)));
        let _ = (temp_commit, big_sensitive_commit);
        let _ = fs::remove_dir_all(&dir);
    }
}
