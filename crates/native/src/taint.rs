//! Taint-lite asistido por AST (F2): dentro de cada scope real de tree-sitter
//! (funcion/metodo/lambda) propaga variables derivadas de fuentes de peticion
//! (params, req.query, request.args, $_GET, @RequestParam, [FromQuery], ...) y
//! marca sumideros peligrosos solo cuando su argumento es controlable.
//!
//! Las reglas `ast:*` complementan a las reglas regex de F0: si una regla
//! regex ya reporto el mismo archivo/linea/categoria, el hallazgo AST se omite
//! para no duplicar. Lo que aporta el AST es precision de scope (no mezcla
//! variables entre funciones) y flujo simple entre lineas del mismo scope.

use crate::syntax::{Lang, Parsed, Scope};
use crate::util::truncate_chars;
use crate::NativeFinding;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy)]
enum ArgMode {
    Parens,
    BeforeMatch,
    WholeLine,
}

#[derive(Debug, Clone, Copy)]
struct RuleDef {
    id: &'static str,
    title: &'static str,
    category: &'static str,
    severity: &'static str,
    cwe: &'static str,
    control: Option<&'static str>,
    detail: &'static str,
    remediation: &'static str,
    pattern: &'static str,
    arg: ArgMode,
    arg_must: Option<&'static str>,
    arg_skip: Option<&'static str>,
}

struct CompiledRule {
    def: RuleDef,
    regex: Regex,
    arg_must: Option<Regex>,
    arg_skip: Option<Regex>,
}

macro_rules! rule {
    ($id:expr, $cat:expr, $sev:expr, $cwe:expr, $ctrl:expr, $title:expr, $pattern:expr, $arg:expr, $must:expr, $skip:expr, $detail:expr, $rem:expr) => {
        RuleDef {
            id: $id,
            title: $title,
            category: $cat,
            severity: $sev,
            cwe: $cwe,
            control: $ctrl,
            detail: $detail,
            remediation: $rem,
            pattern: $pattern,
            arg: $arg,
            arg_must: $must,
            arg_skip: $skip,
        }
    };
}

static COMPILED: OnceLock<Vec<(Lang, Vec<CompiledRule>)>> = OnceLock::new();

fn compiled_rules(lang: Lang) -> &'static [CompiledRule] {
    let key = match lang {
        Lang::TypeScript | Lang::Tsx => Lang::JavaScript,
        other => other,
    };
    let all = COMPILED.get_or_init(|| {
        vec![
            (Lang::Ruby, compile_all(ruby_defs())),
            (Lang::JavaScript, compile_all(js_defs())),
            (Lang::Python, compile_all(python_defs())),
            (Lang::Php, compile_all(php_defs())),
            (Lang::Java, compile_all(java_defs())),
            (Lang::CSharp, compile_all(csharp_defs())),
            (Lang::Go, compile_all(go_defs())),
        ]
    });
    all.iter()
        .find(|(language, _)| *language == key)
        .map(|(_, rules)| rules.as_slice())
        .unwrap_or(&[])
}

fn compile_all(defs: Vec<RuleDef>) -> Vec<CompiledRule> {
    defs.into_iter()
        .filter_map(|def| {
            let regex = Regex::new(def.pattern).ok()?;
            let arg_must = def.arg_must.and_then(|pattern| Regex::new(pattern).ok());
            let arg_skip = def.arg_skip.and_then(|pattern| Regex::new(pattern).ok());
            Some(CompiledRule {
                def,
                regex,
                arg_must,
                arg_skip,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Definicion de sumideros por lenguaje
// ---------------------------------------------------------------------------

fn ruby_defs() -> Vec<RuleDef> {
    vec![
        rule!(
            "ruby.sql_interpolation",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "SQL construido con interpolación de datos de la petición",
            r"\.(?:where|find_by_sql|execute)\s*\(",
            ArgMode::Parens,
            Some(r"#\{"),
            None,
            "La consulta interpolación variables dentro de un string en where/find_by_sql/execute. La variable proviene (directa o indirectamente) de parámetros de la petición, lo que permite inyección SQL.",
            "Usa placeholders enlazados: where('col = ?', valor) o find_by_sql(['... WHERE id = ?', id]); nunca interpoles params con #{}."
        ),
        rule!(
            "ruby.sql_order",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "Columna/expresión SQL cruda con datos de la petición (order/pluck/select)",
            r"\.(?:order|reorder|pluck|select|group|having)\s*\(",
            ArgMode::Parens,
            None,
            Some(r"^\s*:"),
            "El método recibe una expresión SQL derivada de la petición en lugar de un símbolo o columna fija; puede permitir inyección en ORDER BY/SELECT.",
            "Restringe columnas y direcciones a una lista blanca (por ejemplo Arel.sql solo con valores permitidos); no pases entrada del usuario a order/pluck/select."
        ),
        rule!(
            "ruby.find_params",
            "idor",
            "HIGH",
            "CWE-639",
            Some("CORE-CHECK-003"),
            "Búsqueda de registro con datos de la petición (posible IDOR/BOLA)",
            r"\.(?:find|find_by|find_by!|find_by_id|find_by_id!)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La búsqueda usa un identificador o filtro derivado (directa o indirectamente) de la petición. Si no se limita al usuario/tenant actual puede permitir acceso a registros ajenos.",
            "Busca dentro de un scope autorizado (current_user.projects.find(...) o current_tenant.scope) y agrega authorize por registro."
        ),
        rule!(
            "ruby.dynamic_send",
            "injection",
            "HIGH",
            "CWE-94",
            Some("CORE-CHECK-001"),
            "send/public_send con método controlado por la petición",
            r"\.(?:public_send|send)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "El nombre del método ejecutado se deriva de la entrada del cliente; podría invocar métodos no previstos.",
            "Sustituye send dinámico por una lista blanca de métodos permitidos."
        ),
        rule!(
            "ruby.constantize",
            "injection",
            "HIGH",
            "CWE-470",
            Some("CORE-CHECK-001"),
            "constantize sobre datos de la petición",
            r"\.(?:safe_)?constantize\b",
            ArgMode::BeforeMatch,
            None,
            None,
            "Se convierte tu texto controlado por el cliente a una constante/clase; puede instanciar clases arbitrarias.",
            "Mapea nombres permitidos a clases concretas con un hash o lista blanca."
        ),
        rule!(
            "ruby.html_safe",
            "xss",
            "MEDIUM",
            "CWE-79",
            Some("CORE-CHECK-002"),
            "html_safe/raw sobre datos de la petición",
            r"\.html_safe\b",
            ArgMode::BeforeMatch,
            None,
            None,
            "La salida marcada como HTML seguro contiene datos derivados de la petición; puede habilitar XSS almacenado o reflejado.",
            "Evita html_safe sobre datos de usuario; usa sanitize con lista blanca o el escape automático de ERB."
        ),
        rule!(
            "ruby.raw",
            "xss",
            "MEDIUM",
            "CWE-79",
            Some("CORE-CHECK-002"),
            "raw() con datos de la petición",
            r"\braw\s*\(",
            ArgMode::Parens,
            None,
            None,
            "raw desactiva el escape HTML y recibe datos derivados de la petición.",
            "Escapa con <%= %> o sanitiza con lista blanca antes de renderizar."
        ),
        rule!(
            "ruby.eval",
            "injection",
            "HIGH",
            "CWE-95",
            Some("CORE-CHECK-001"),
            "eval/instance_eval con datos de la petición",
            r"\b(?:eval|instance_eval|class_eval|module_eval)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "eval y variantes ejecutan como código Ruby una cadena derivada de la petición.",
            "Elimina eval; usa APIs seguras o listas blancas de operaciones."
        ),
        rule!(
            "ruby.unsafe_yaml",
            "deserialization",
            "HIGH",
            "CWE-502",
            Some("CORE-CHECK-001"),
            "YAML.load con datos de la petición",
            r"\b(?:YAML|Psych)\.(?:load|unsafe_load)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "YAML.load/unsafe_load sobre datos controlables puede instanciar objetos Ruby arbitrarios.",
            "Usa YAML.safe_load con permitted_classes mínimas y solo datos de confianza."
        ),
        rule!(
            "ruby.marshal_load",
            "deserialization",
            "HIGH",
            "CWE-502",
            Some("CORE-CHECK-001"),
            "Marshal.load con datos de la petición",
            r"\bMarshal\.(?:load|restore)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "Deserializar Marshal desde entrada del cliente puede derivar en ejecución remota de código.",
            "No uses Marshal para datos externos; usa JSON o formatos firmados y valida el origen."
        ),
        rule!(
            "ruby.erb_inline",
            "injection",
            "HIGH",
            "CWE-1336",
            Some("CORE-CHECK-001"),
            "Plantilla ERB construida con datos de la petición (posible SSTI)",
            r"\bERB\.new\s*\(|\brender\s+inline:",
            ArgMode::WholeLine,
            None,
            None,
            "Construir una plantilla ERB dinámica con entrada del usuario puede permitir Server-Side Template Injection.",
            "Usa plantillas fijas en disco y pasa solo variables escapadas al render."
        ),
        rule!(
            "ruby.command_params",
            "injection",
            "HIGH",
            "CWE-78",
            Some("CORE-CHECK-001"),
            "Ejecución de comandos con datos de la petición",
            r"\b(?:system|exec|spawn|IO\.popen)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "system/exec/spawn/IO.popen recibe datos derivados de la petición y puede permitir inyección de comandos.",
            "Usa APIs sin shell (lista de argumentos, Open3.capture3) y valida la entrada contra listas blancas."
        ),
        rule!(
            "ruby.file_params",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "Acceso a archivos con ruta derivada de la petición",
            r"\b(?:send_file|File\.(?:open|read|write|readlines|foreach))\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La ruta del archivo se deriva de datos del cliente; podría leerse o escribirse fuera del directorio permitido.",
            "Resuelve la ruta dentro de un directorio base, usa identificadores en lugar de rutas y verifica autorización."
        ),
        rule!(
            "ruby.render_file",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "render file: con ruta derivada de la petición",
            r"\brender\s+file:",
            ArgMode::WholeLine,
            None,
            None,
            "render file: con una ruta controlable puede leer plantillas o archivos arbitrarios del servidor.",
            "Usa plantillas fijas o valida la ruta contra una lista blanca dentro del directorio de vistas."
        ),
        rule!(
            "ruby.ssrf",
            "ssrf",
            "MEDIUM",
            "CWE-918",
            Some("CORE-CHECK-001"),
            "Petición saliente con URL derivada de la petición (posible SSRF)",
            r#"(?:\bNet::HTTP\.\w+|\bHTTParty\.\w+|\bFaraday\.\w+|\bURI\.open|\bURI\(\s*)\s*\(?"#,
            ArgMode::Parens,
            None,
            None,
            "Una URL derivada de la petición puede alcanzar servicios internos o metadatos cloud.",
            "Valida la URL con lista blanca de dominios/esquemas, bloquea IPs privadas y desactiva redirecciones."
        ),
        rule!(
            "ruby.redirect_dynamic",
            "redirect",
            "MEDIUM",
            "CWE-601",
            Some("CORE-CHECK-003"),
            "redirect_to con destino derivado de la petición (posible open redirect)",
            r"\bredirect_to\s+",
            ArgMode::WholeLine,
            None,
            None,
            "El destino de redirección se deriva de parámetros, cabeceras o cookies del cliente.",
            "Usa allow_other_host: false y valida que el destino sea una ruta relativa permitida."
        ),
    ]
}

fn js_defs() -> Vec<RuleDef> {
    vec![
        rule!(
            "js.eval",
            "injection",
            "HIGH",
            "CWE-95",
            Some("CORE-CHECK-001"),
            "eval/new Function con datos de la petición",
            r"\b(?:eval|new\s+Function)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "Evaluar código creado con datos de la petición permite XSS o ejecución remota en Node.",
            "Elimina eval/new Function; usa JSON.parse o lógica explícita."
        ),
        rule!(
            "js.child_process",
            "injection",
            "HIGH",
            "CWE-78",
            Some("CORE-CHECK-001"),
            "Ejecución de comandos con datos de la petición",
            r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "exec/spawn recibe datos derivados de la petición y puede permitir inyección de comandos.",
            "Usa execFile/spawn con argumentos separados y valida contra listas blancas; evita shell: true."
        ),
        rule!(
            "js.ssrf",
            "ssrf",
            "MEDIUM",
            "CWE-918",
            Some("CORE-CHECK-001"),
            "Petición saliente con URL derivada de la petición (posible SSRF)",
            r"\b(?:fetch|axios(?:\.[a-z]+)?|got(?:\.[a-z]+)?|http\.request|https\.request)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La URL de la petición saliente proviene (directa o indirectamente) del cliente; podría alcanzar servicios internos o metadatos cloud.",
            "Valida la URL con lista blanca de dominios/esquemas, bloquea IPs privadas y desactiva redirecciones automáticas."
        ),
        rule!(
            "js.redirect_user_input",
            "redirect",
            "MEDIUM",
            "CWE-601",
            Some("CORE-CHECK-003"),
            "res.redirect con destino derivado de la petición",
            r"\.redirect\s*\(",
            ArgMode::Parens,
            None,
            None,
            "El destino de redirección se deriva de datos del cliente y puede enviar al usuario a un dominio externo.",
            "Valida la ruta destino contra una lista blanca o usa nombres internos."
        ),
        rule!(
            "js.path_traversal",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "Lectura/escritura de archivos con ruta derivada de la petición",
            r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync|readdir|readdirSync|stat|statSync)|res\.(?:sendFile|download)|path\.join|path\.resolve)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La ruta del archivo se construye con datos derivados de la petición; podría leerse o escribirse fuera del directorio permitido.",
            "Resuelve la ruta contra un directorio base (path.resolve) y verifica que quede dentro del prefijo permitido; usa IDs en vez de nombres de archivo."
        ),
        rule!(
            "js.sql_injection",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "Consulta SQL construida con datos de la petición",
            r"\b(?:query|execute|raw)\s*\(",
            ArgMode::Parens,
            None,
            Some(r"\?\s*,"),
            "La consulta SQL recibe una cadena derivada de la petición (plantilla o concatenación) en lugar de parámetros enlazados.",
            "Usa consultas parametrizadas (query('... WHERE id = ?', [id])) y nunca interpoles entrada del usuario en el SQL."
        ),
        rule!(
            "js.deserialization",
            "deserialization",
            "HIGH",
            "CWE-502",
            Some("CORE-CHECK-001"),
            "unserialize con datos de la petición",
            r"\bunserialize\s*\(",
            ArgMode::Parens,
            None,
            None,
            "Deserializar datos controlados por el cliente con node-serialize u similar puede ejecutar código.",
            "Usa JSON.parse y valida el esquema; no deserialices objetos ejecutables desde el cliente."
        ),
    ]
}

fn python_defs() -> Vec<RuleDef> {
    vec![
        rule!(
            "py.eval_exec",
            "injection",
            "HIGH",
            "CWE-95",
            Some("CORE-CHECK-001"),
            "eval/exec con datos de la petición",
            r"\b(?:eval|exec)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "eval/exec ejecutan como código Python una cadena derivada de la petición.",
            "Evita eval/exec con datos externos; usa ast.literal_eval o lógica explícita."
        ),
        rule!(
            "py.unsafe_deserialization",
            "deserialization",
            "HIGH",
            "CWE-502",
            Some("CORE-CHECK-001"),
            "Deserialización insegura con datos de la petición (pickle/YAML)",
            r"\b(?:pickle|dill|cjson)\.loads?\s*\(|\b(?:yaml|ruamel\.yaml)\.load\s*\(",
            ArgMode::Parens,
            None,
            Some(r"SafeLoader"),
            "pickle/YAML.load sobre datos del cliente pueden ejecutar código arbitrario al deserializar.",
            "Usa JSON o yaml.safe_load; si necesitas pickle, firma y autentica el contenido."
        ),
        rule!(
            "py.command_injection",
            "injection",
            "HIGH",
            "CWE-78",
            Some("CORE-CHECK-001"),
            "Ejecución de comandos con datos de la petición",
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call))\s*\(",
            ArgMode::Parens,
            None,
            None,
            "El comando del sistema se construye con datos derivados de la petición; podría permitir inyección de comandos.",
            "Usa subprocess.run con lista de argumentos y shell=False; valida contra listas blancas."
        ),
        rule!(
            "py.sql_format",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "Consulta SQL construida con datos de la petición",
            r"\.execute\s*\(",
            ArgMode::Parens,
            None,
            Some(r#"(?:%s|\?)\s*["']\s*,"#),
            "La consulta SQL se forma con f-strings, %, format o concatenación a partir de datos de la petición.",
            "Usa parámetros vinculados: cursor.execute('... WHERE id = %s', (valor,))."
        ),
        rule!(
            "py.ssrf",
            "ssrf",
            "MEDIUM",
            "CWE-918",
            Some("CORE-CHECK-001"),
            "Petición saliente con URL derivada de la petición (posible SSRF)",
            r"\b(?:requests|httpx)\.(?:get|post|put|patch|delete|request|head)\s*\(|\burlopen\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La URL de la petición HTTP proviene del cliente; podría alcanzar servicios internos o metadatos cloud.",
            "Valida la URL contra dominios permitidos y bloquea IPs privadas/reservadas; desactiva redirecciones."
        ),
        rule!(
            "py.path_traversal",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "Acceso a archivos con ruta derivada de la petición",
            r"\b(?:open|os\.remove|os\.unlink|shutil\.copy\w*|send_file|send_from_directory)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La ruta del archivo se deriva de datos del cliente; podría leerse o borrarse fuera del directorio permitido.",
            "Resuelve y valida la ruta dentro de un directorio base con os.path.commonpath o pathlib.resolve(); usa identificadores en vez de rutas."
        ),
        rule!(
            "py.ssti",
            "injection",
            "HIGH",
            "CWE-1336",
            Some("CORE-CHECK-001"),
            "render_template_string con datos de la petición (posible SSTI)",
            r"\brender_template_string\s*\(",
            ArgMode::Parens,
            None,
            None,
            "Construir una plantilla Jinja desde datos del cliente puede permitir Server-Side Template Injection.",
            "Renderiza plantillas fijas en disco y pasa solo variables escapadas."
        ),
    ]
}

fn php_defs() -> Vec<RuleDef> {
    vec![
        rule!(
            "php.eval",
            "injection",
            "HIGH",
            "CWE-95",
            Some("CORE-CHECK-001"),
            "eval con datos de la petición",
            r"\beval\s*\(",
            ArgMode::Parens,
            None,
            None,
            "eval ejecuta como PHP una cadena derivada de la petición.",
            "Elimina eval y usa lógica explícita o callables permitidos."
        ),
        rule!(
            "php.unserialize",
            "deserialization",
            "HIGH",
            "CWE-502",
            Some("CORE-CHECK-001"),
            "unserialize con datos de la petición",
            r"\bunserialize\s*\(",
            ArgMode::Parens,
            None,
            None,
            "unserialize sobre datos controlables puede derivar en object injection/RCE.",
            "Usa JSON y, si es imprescindible unserialize, allowed_classes=false y validación de integridad."
        ),
        rule!(
            "php.command",
            "injection",
            "HIGH",
            "CWE-78",
            Some("CORE-CHECK-001"),
            "Ejecución de comandos con datos de la petición",
            r"\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\(",
            ArgMode::Parens,
            None,
            Some(r#"^\s*['"][^'"]*['"]\s*$"#),
            "Funciones de ejecución de comandos reciben datos derivados de la petición.",
            "Evita el shell; usa escapeshellarg y listas blancas, o APIs nativas de PHP."
        ),
        rule!(
            "php.sql_input",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "Consulta SQL con datos de la petición",
            r"(?:->query|->exec|mysqli_query)\s*\(",
            ArgMode::Parens,
            None,
            Some(r"\?(?:[^,]*)?,"),
            "La consulta SQL se construye con datos derivados de la petición en lugar de sentencias preparadas.",
            "Usa PDO/mysqli con consultas preparadas y parámetros vinculados."
        ),
        rule!(
            "php.include",
            "path-traversal",
            "HIGH",
            "CWE-98",
            Some("CORE-CHECK-001"),
            "include/require con ruta derivada de la petición",
            r"\b(?:include|require)(?:_once)?\b",
            ArgMode::WholeLine,
            None,
            None,
            "La inclusión de archivos usa datos derivados de la petición; podría permitir inclusión local/remota.",
            "Mapea claves a rutas fijas en una lista blanca y valida con realpath()."
        ),
        rule!(
            "php.xss",
            "xss",
            "MEDIUM",
            "CWE-79",
            Some("CORE-CHECK-002"),
            "Salida directa de datos de la petición (XSS)",
            r"\b(?:echo|print)\s+",
            ArgMode::WholeLine,
            None,
            Some(r"(?i)htmlspecialchars|htmlentities|esc_html|esc_attr|wp_kses"),
            "Se imprime un valor derivado de la petición sin codificación HTML visible.",
            "Escapa con htmlspecialchars($valor, ENT_QUOTES, 'UTF-8') o usa plantillas con autoescape."
        ),
        rule!(
            "php.file",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "Lectura/escritura de archivos con ruta derivada de la petición",
            r"\b(?:file_get_contents|fopen|readfile|unlink|file_put_contents)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La ruta del archivo proviene de datos del cliente; podría acceder a archivos fuera del directorio permitido.",
            "Valida la ruta con realpath() dentro de un directorio base y usa listas blancas/identificadores."
        ),
    ]
}

fn java_defs() -> Vec<RuleDef> {
    vec![
        rule!(
            "java.command",
            "injection",
            "HIGH",
            "CWE-78",
            Some("CORE-CHECK-001"),
            "Ejecución de comandos con datos de la petición",
            r"(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "Runtime.exec/ProcessBuilder recibe datos derivados de la petición y puede permitir inyección de comandos.",
            "Pasa argumentos separados, valida contra lista blanca y evita el shell."
        ),
        rule!(
            "java.sql_injection",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "Consulta SQL construida con datos de la petición",
            r"\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La consulta recibe una cadena derivada de la petición (concatenación o interpolación) en lugar de parámetros enlazados.",
            "Usa PreparedStatement con ? y setString/setLong, o Criteria API/JPQL con parámetros nombrados."
        ),
        rule!(
            "java.path_traversal",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "Acceso a archivos con ruta derivada de la petición",
            r"(?:new\s+File\s*\(|Paths\.get\s*\(|Files\.(?:readAll\w*|readString|write|newInputStream|newOutputStream|delete|deleteIfExists|lines|list)\s*\()",
            ArgMode::Parens,
            None,
            None,
            "La ruta del archivo se deriva de datos del cliente; podría leerse o escribirse fuera del directorio permitido.",
            "Normaliza la ruta y verifica que comience con el directorio base permitido; usa identificadores en lugar de nombres de archivo."
        ),
        rule!(
            "java.ssrf",
            "ssrf",
            "MEDIUM",
            "CWE-918",
            Some("CORE-CHECK-001"),
            "Petición saliente con URL derivada de la petición (posible SSRF)",
            r"(?:new\s+URL\s*\(|\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange)\s*\(|HttpRequest\.newBuilder\s*\()",
            ArgMode::Parens,
            None,
            None,
            "La URL de la petición saliente proviene de datos del cliente; podría alcanzar servicios internos o metadatos cloud.",
            "Valida la URL contra dominios permitidos, resuelve y bloquea IPs privadas, y desactiva redirecciones automáticas."
        ),
        rule!(
            "java.redirect",
            "redirect",
            "MEDIUM",
            "CWE-601",
            Some("CORE-CHECK-003"),
            "sendRedirect con destino derivado de la petición",
            r"\.sendRedirect\s*\(",
            ArgMode::Parens,
            None,
            None,
            "El destino de redirección se deriva de datos del cliente y puede llevar a un dominio externo.",
            "Acepta solo rutas relativas o destinos de una lista blanca de hosts."
        ),
    ]
}

fn csharp_defs() -> Vec<RuleDef> {
    vec![
        rule!(
            "cs.command",
            "injection",
            "HIGH",
            "CWE-78",
            Some("CORE-CHECK-001"),
            "Process.Start con datos de la petición",
            r"\bProcess\.Start\s*\(",
            ArgMode::Parens,
            None,
            None,
            "Process.Start recibe datos derivados de la petición y puede permitir ejecución de comandos arbitrarios.",
            "Usa ArgumentList con argumentos validados y evita cmd.exe/powershell."
        ),
        rule!(
            "cs.sql_injection",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "Consulta SQL construida con datos de la petición",
            r"\b(?:SqlCommand|OleDbCommand|MySqlCommand|NpgsqlCommand|SqliteCommand|FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|FromSql)\s*\(",
            ArgMode::Parens,
            None,
            Some(r"\{\d+\}[^,]*,|@\w+"),
            "El comando SQL recibe una cadena construida con datos de la petición en lugar de parámetros.",
            "Usa parámetros (@parametro / {0} con argumentos) y evita concatenar/interpolar entrada del usuario en SQL."
        ),
        rule!(
            "cs.path_traversal",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "Acceso a archivos con ruta derivada de la petición",
            r"(?:File\.(?:ReadAll\w+|WriteAll\w+|Open|Delete|ReadAllBytes|AppendAll\w+)|new\s+FileStream)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La ruta del archivo se deriva de datos del cliente; podría accederse a archivos fuera del directorio permitido.",
            "Resuelve con Path.GetFullPath y valida que quede dentro del directorio base; usa identificadores en vez de rutas."
        ),
        rule!(
            "cs.ssrf",
            "ssrf",
            "MEDIUM",
            "CWE-918",
            Some("CORE-CHECK-001"),
            "Petición saliente con URL derivada de la petición (posible SSRF)",
            r"\.(?:GetAsync|PostAsync|PutAsync|DeleteAsync|GetStringAsync|GetByteArrayAsync|SendAsync|DownloadString)\s*\(|WebRequest\.Create\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La URL de la petición saliente proviene de datos del cliente; podría alcanzar servicios internos o metadatos cloud.",
            "Valida la URL contra dominios permitidos y bloquea IPs privadas; usa HttpClient con handler que restrinja destinos."
        ),
        rule!(
            "cs.redirect",
            "redirect",
            "MEDIUM",
            "CWE-601",
            Some("CORE-CHECK-003"),
            "Redirect con destino derivado de la petición",
            r"(?:Response|HttpResponse)\.Redirect\s*\(|\.Redirect\s*\(",
            ArgMode::Parens,
            None,
            None,
            "El destino de redirección se deriva de datos del cliente y puede enviar a un dominio externo.",
            "Usa LocalRedirect/Url.IsLocalUrl o una lista blanca de rutas internas."
        ),
    ]
}

fn go_defs() -> Vec<RuleDef> {
    vec![
        rule!(
            "go.command",
            "injection",
            "HIGH",
            "CWE-78",
            Some("CORE-CHECK-001"),
            "exec.Command con datos de la petición",
            r"\bexec\.Command(?:Context)?\s*\(",
            ArgMode::Parens,
            None,
            None,
            "exec.Command recibe datos derivados de la petición y puede permitir inyección de comandos.",
            "Pasa argumentos separados sin shell y valida contra lista blanca."
        ),
        rule!(
            "go.sql_concat",
            "sqli",
            "HIGH",
            "CWE-89",
            Some("CORE-CHECK-001"),
            "Consulta SQL construida con datos de la petición",
            r"(?i)\b(?:db|tx|conn|database|sql|stmt|dbx|pool|client|repo|store|queryer|querier)\w*\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\(",
            ArgMode::Parens,
            None,
            Some(r"(?:\?|\$\d|%s)[^,]*,|@\w+"),
            "La consulta SQL se construye con datos de la petición en lugar de placeholders y argumentos.",
            "Usa placeholders ($1, ?) y pasa los valores como parámetros; nunca concatenes/interpoles entrada del usuario."
        ),
        rule!(
            "go.path_traversal",
            "path-traversal",
            "HIGH",
            "CWE-22",
            Some("CORE-CHECK-001"),
            "Acceso a archivos con ruta derivada de la petición",
            r"(?:os\.(?:Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll|Create)|ioutil\.ReadFile|filepath\.Join)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La ruta del archivo se construye con datos derivados de la petición; podría salir del directorio permitido.",
            "Limpia la ruta con filepath.Clean y verifica que quede dentro del directorio base; usa IDs en vez de nombres."
        ),
        rule!(
            "go.ssrf",
            "ssrf",
            "MEDIUM",
            "CWE-918",
            Some("CORE-CHECK-001"),
            "Petición saliente con URL derivada de la petición (posible SSRF)",
            r"\bhttp\.(?:Get|Post|PostForm|NewRequest|NewRequestWithContext)\s*\(",
            ArgMode::Parens,
            None,
            None,
            "La URL de la petición HTTP proviene de datos del cliente; podría alcanzar servicios internos o metadatos cloud.",
            "Valida la URL contra dominios permitidos, bloquea IPs privadas y usa un http.Client con CheckRedirect restringido."
        ),
        rule!(
            "go.redirect",
            "redirect",
            "MEDIUM",
            "CWE-601",
            Some("CORE-CHECK-003"),
            "http.Redirect con destino derivado de la petición",
            r"\bhttp\.Redirect\s*\(",
            ArgMode::Parens,
            None,
            None,
            "El destino de la redirección se deriva de datos del cliente y puede llevar a un dominio externo.",
            "Acepta solo rutas relativas o destinos de una lista blanca de hosts."
        ),
    ]
}

// ---------------------------------------------------------------------------
// Fuentes de datos controlables por el cliente
// ---------------------------------------------------------------------------

fn source_regex(lang: Lang) -> Regex {
    let pattern = match lang {
        Lang::Ruby => {
            r"\bparams\b|\brequest\.(?:params|query_parameters|request_parameters|raw_post|body|headers|referer|fullpath|path)\b|\bcookies\b|\bURL\.current\b"
        }
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
            r"\b(?:req|request|event|ctx)\.(?:query|params|body|headers|cookies|files|url|nextUrl|json|text|formData|queryStringParameters|pathParameters|httpMethod)\b|\b(?:req|request)\.get\(|\blocation\.(?:search|hash|href)\b|\bdocument\.(?:URL|referrer|cookie)\b|\bwindow\.location\b"
        }
        Lang::Python => {
            r"\brequest\.(?:args|form|json|values|GET|POST|data|files|headers|cookies|query_params|body|scope)\b|\brequest\.(?:get_json|get_data)\s*\(|\bself\.request\.|\bself\.GET\b"
        }
        Lang::Php => {
            r"\$_GET\b|\$_POST\b|\$_REQUEST\b|\$_COOKIE\b|\$_FILES\b|\$_SERVER\b|\bphp://input\b|->(?:input|query|route|all|get|post|cookie|header|bearerToken)\s*\("
        }
        Lang::Java => {
            r"\b(?:request|req)\.(?:getParameter|getParameterValues|getParameterMap|getHeader|getQueryString|getInputStream|getReader|getCookies|getPathInfo|getRequestURI)\w*\s*\(|\b(?:getParameter|getHeader)\s*\("
        }
        Lang::CSharp => {
            r"\bRequest\.(?:Query|Form|RouteValues|Headers|Cookies|Body|QueryString|Path)\b|\bRequest\.Query\b"
        }
        Lang::Go => {
            r"\b(?:r|c|ctx|e)\.(?:URL\.Query|URL\.Path|FormValue|PostFormValue|PathValue|Param|Query|DefaultQuery|QueryParam|GetHeader|Body|Bind|ShouldBind)\w*\b"
        }
    };
    Regex::new(pattern).expect("regex de fuentes valida")
}

fn contains_word(text: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let is_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut start = 0usize;
    while start < text.len() {
        let Some(found) = text[start..].find(word) else {
            break;
        };
        let index = start + found;
        let before_ok = index == 0 || !is_word(bytes[index - 1]);
        let after = index + word.len();
        let after_ok = after >= bytes.len() || !is_word(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = index + 1;
    }
    false
}

fn extract_brace_contents(inner: &str, fstring_mode: bool) -> String {
    let chars: Vec<char> = inner.chars().collect();
    let mut parts: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let starts = if chars[index] == '#' || chars[index] == '$' {
            index + 1 < chars.len() && chars[index + 1] == '{'
        } else if fstring_mode && chars[index] == '{' {
            !(index + 1 < chars.len() && chars[index + 1] == '{')
        } else {
            false
        };
        if starts {
            let open = if chars[index] == '{' { index } else { index + 1 };
            let mut depth = 0i32;
            let mut cursor = open;
            while cursor < chars.len() {
                if chars[cursor] == '{' {
                    depth += 1;
                } else if chars[cursor] == '}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                cursor += 1;
            }
            if cursor > open + 1 && cursor <= chars.len() {
                let content: String = chars[open + 1..cursor.min(chars.len())].iter().collect();
                if !content.trim().is_empty() {
                    parts.push(content);
                }
            }
            index = cursor + 1;
            continue;
        }
        index += 1;
    }
    parts.join(" ")
}

/// Elimina literales de texto sin interpolación y conserva solo las
/// expresiones interpoladas (#{...}, ${...}, f-strings de Python, $var en
/// comillas dobles PHP). Asi una variable `q` tainted no coincide por error
/// con el texto `"q"` de un literal.
fn sanitize_expression(expression: &str, lang: Lang) -> String {
    let chars: Vec<char> = expression.chars().collect();
    let mut out = String::new();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '"' || ch == '\'' || ch == '`' {
            let prefix_f = lang == Lang::Python
                && index > 0
                && matches!(chars[index - 1], 'f' | 'F')
                && !(index > 1 && (chars[index - 2].is_alphanumeric() || chars[index - 2] == '_'));
            let mut cursor = index + 1;
            while cursor < chars.len() {
                if chars[cursor] == '\\' {
                    cursor += 2;
                    continue;
                }
                if chars[cursor] == ch {
                    break;
                }
                cursor += 1;
            }
            let inner: String = chars[(index + 1).min(chars.len())..cursor.min(chars.len())]
                .iter()
                .collect();
            let has_interpolation = inner.contains("#{") || inner.contains("${") || (prefix_f && inner.contains('{'));
            if ch == '`' && inner.contains("${") || has_interpolation {
                out.push(' ');
                out.push_str(&extract_brace_contents(&inner, prefix_f));
                out.push(' ');
            } else if lang == Lang::Php && ch == '"' {
                if let Ok(regex) = Regex::new(r"\$[A-Za-z_][A-Za-z0-9_]*") {
                    for found in regex.find_iter(&inner) {
                        out.push(' ');
                        out.push_str(found.as_str());
                    }
                }
            } else {
                out.push(' ');
            }
            index = if cursor < chars.len() { cursor + 1 } else { cursor };
            continue;
        }
        out.push(ch);
        index += 1;
    }
    out
}

fn expr_is_tainted(expression: &str, tainted: &HashSet<String>, sources: &Regex, lang: Lang) -> bool {
    if expression.trim().is_empty() {
        return false;
    }
    let sanitized = sanitize_expression(expression, lang);
    if sanitized.trim().is_empty() {
        return false;
    }
    if sources.is_match(&sanitized) {
        return true;
    }
    tainted.iter().any(|name| contains_word(&sanitized, name))
}

// ---------------------------------------------------------------------------
// Extraccion de nombres asignados y propagacion
// ---------------------------------------------------------------------------

fn is_valid_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else { return false };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn extract_lhs_names(lhs: &str) -> Vec<String> {
    let text = lhs.trim().trim_end_matches(':').trim();
    if text.is_empty() {
        return Vec::new();
    }
    let mut names = Vec::new();
    if let Some(open) = text.find(['{', '[']) {
        let close = if text.as_bytes()[open] == b'{' { '}' } else { ']' };
        let inner = text[open + 1..].split(close).next().unwrap_or("");
        for part in inner.split(',') {
            let name = part
                .split([':', '='])
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("...")
                .trim();
            if is_valid_identifier(name) && !names.contains(&name.to_string()) {
                names.push(name.to_string());
            }
        }
        return names;
    }
    for part in text.split(',') {
        let token = part.split_whitespace().last().unwrap_or("");
        let token = token
            .rsplit('.')
            .next()
            .unwrap_or(token)
            .trim_matches(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '@' || ch == '$'));
        let name = token.trim_start_matches(['@', '$']);
        if is_valid_identifier(name) && !names.contains(&name.to_string()) {
            names.push(name.to_string());
        }
    }
    names
}

fn find_assignment(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'=' {
            let prev = if index > 0 { bytes[index - 1] } else { 0 };
            let next = if index + 1 < bytes.len() { bytes[index + 1] } else { 0 };
            let is_arrow = next == b'>';
            let is_comparison = next == b'='
                || prev == b'='
                || prev == b'!'
                || prev == b'<'
                || prev == b'>';
            if !is_arrow && !is_comparison {
                let lhs = line[..index]
                    .trim_end_matches(|ch| matches!(ch, '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^'));
                let rhs = &line[index + 1..];
                return Some((lhs.trim(), rhs.trim()));
            }
        }
        index += 1;
    }
    None
}

fn is_control_line(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "if ", "if(", "for ", "for(", "while ", "while(", "switch ", "switch(", "return ",
        "return(", "throw ", "else", "elif ", "catch", "case ", "function ", "def ", "class ",
        "match ",
    ];
    PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix))
}

fn propagate_taint(
    trimmed: &str,
    tainted: &mut HashSet<String>,
    sources: &Regex,
    lang: Lang,
) {
    if is_control_line(trimmed) {
        return;
    }
    let Some((lhs, rhs)) = find_assignment(trimmed) else {
        return;
    };
    if lhs.is_empty() || rhs.is_empty() {
        return;
    }
    if !expr_is_tainted(rhs, tainted, sources, lang) {
        return;
    }
    for name in extract_lhs_names(lhs) {
        tainted.insert(name);
    }
}

// ---------------------------------------------------------------------------
// Evaluacion de sumideros
// ---------------------------------------------------------------------------

fn paren_arg(line: &str, start: usize) -> &str {
    let bytes = line.as_bytes();
    let mut index = start.min(bytes.len());
    let begin = index;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'"' | b'\'' | b'`' => quote = Some(byte),
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return &line[begin..index];
                }
                depth -= 1;
            }
            _ => {}
        }
        index += 1;
    }
    &line[begin..]
}

#[allow(clippy::too_many_arguments)]
fn match_sink(
    rule: &CompiledRule,
    line: &str,
    line_no: usize,
    rel: &str,
    tainted: &HashSet<String>,
    sources: &Regex,
    lang: Lang,
) -> Option<NativeFinding> {
    let Some(whole) = rule.regex.find(line) else {
        return None;
    };
    let arg_text: &str = match rule.def.arg {
        ArgMode::Parens => paren_arg(line, whole.end()),
        ArgMode::BeforeMatch => line[..whole.start()].trim(),
        ArgMode::WholeLine => line,
    };
    let arg_for_taint = if arg_text.trim().is_empty() { line } else { arg_text };
    if let Some(must) = &rule.arg_must {
        if !must.is_match(arg_for_taint) {
            return None;
        }
    }
    if let Some(skip) = &rule.arg_skip {
        if skip.is_match(arg_for_taint) {
            return None;
        }
    }
    if !expr_is_tainted(arg_for_taint, tainted, sources, lang) {
        return None;
    }
    let mut finding = NativeFinding::new(
        "whitebox",
        rule.def.category,
        rule.def.title,
        rule.def.severity,
        "potential",
        rule.def.detail,
        rule.def.remediation,
    )
    .evidence(truncate_chars(line.trim(), 180))
    .at_file(rel.to_string(), Some(line_no))
    .cwe(rule.def.cwe)
    .source(format!("ast:{}", rule.def.id));
    if let Some(control) = rule.def.control {
        finding = finding.control(control);
    }
    Some(finding)
}

// ---------------------------------------------------------------------------
// API principal
// ---------------------------------------------------------------------------

fn python_handler_params(lang: Lang, scope: &Scope, lines: &[&str]) -> Vec<String> {
    if lang != Lang::Python {
        return Vec::new();
    }
    let Ok(decorator) = Regex::new(r"^\s*@\w+(?:\.\w+)?\.(?:route|get|post|put|patch|delete|head|options|api_route)\(") else {
        return Vec::new();
    };
    let start = scope.start_line.saturating_sub(1);
    let from = start.saturating_sub(8);
    let has_decorator = (from..start.min(lines.len())).any(|idx| decorator.is_match(lines[idx]));
    if !has_decorator {
        return Vec::new();
    }
    scope
        .params
        .iter()
        .filter(|param| {
            !matches!(
                param.as_str(),
                "self" | "cls" | "request" | "response" | "db" | "session" | "background_tasks" | "current_user"
            )
        })
        .cloned()
        .collect()
}

/// Analiza un archivo parseado y devuelve hallazgos `ast:*` con taint-lite.
/// `existing` contiene pares (linea, categoria) de las reglas regex para no
/// duplicar el mismo hallazgo en la misma ubicacion.
pub fn analyze_file(
    rel: &str,
    parsed: &Parsed,
    scopes: &[Scope],
    existing: &[(usize, String)],
) -> Vec<NativeFinding> {
    let lang = parsed.lang;
    let lines: Vec<&str> = parsed.source.lines().collect();
    let line_count = lines.len();
    if line_count == 0 {
        return Vec::new();
    }
    let rules = compiled_rules(lang);
    if rules.is_empty() {
        return Vec::new();
    }
    let sources = source_regex(lang);
    let existing_set: HashSet<(usize, String)> = existing.iter().cloned().collect();

    // Dueno de cada linea: el scope mas interno que la contiene, o None (raiz).
    let mut owner: Vec<Option<usize>> = vec![None; line_count + 1];
    for line in 1..=line_count {
        let mut best: Option<(usize, usize)> = None; // (indice, amplitud)
        for (index, scope) in scopes.iter().enumerate() {
            if line >= scope.start_line && line <= scope.end_line {
                let span = scope.end_line.saturating_sub(scope.start_line);
                let better = match best {
                    None => true,
                    Some((best_index, best_span)) => {
                        span < best_span
                            || (span == best_span && scope.start_line >= scopes[best_index].start_line)
                    }
                };
                if better {
                    best = Some((index, span));
                }
            }
        }
        owner[line] = best.map(|(index, _)| index);
    }

    // Lineas por region, en orden.
    let mut region_lines: HashMap<Option<usize>, Vec<usize>> = HashMap::new();
    for line in 1..=line_count {
        region_lines.entry(owner[line]).or_default().push(line);
    }

    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut emitted: HashSet<(usize, String)> = HashSet::new();

    let mut analyze_region = |region_owner: Option<usize>, region: &[usize], findings: &mut Vec<NativeFinding>| {
        let mut tainted: HashSet<String> = HashSet::new();
        if let Some(index) = region_owner {
            let scope = &scopes[index];
            for param in &scope.tainted_params {
                tainted.insert(param.clone());
            }
            for param in python_handler_params(lang, scope, &lines) {
                tainted.insert(param);
            }
        }
        for &line_no in region {
            let Some(line) = lines.get(line_no - 1) else { continue };
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("--")
            {
                continue;
            }
            propagate_taint(trimmed, &mut tainted, &sources, lang);
            for rule in rules {
                if emitted.contains(&(line_no, rule.def.category.to_string())) {
                    continue;
                }
                if existing_set.contains(&(line_no, rule.def.category.to_string())) {
                    continue;
                }
                if let Some(finding) = match_sink(rule, trimmed, line_no, rel, &tainted, &sources, lang) {
                    emitted.insert((line_no, rule.def.category.to_string()));
                    findings.push(finding);
                }
            }
        }
    };

    if let Some(root_lines) = region_lines.get(&None) {
        analyze_region(None, root_lines, &mut findings);
    }
    for (index, _scope) in scopes.iter().enumerate() {
        if let Some(region) = region_lines.get(&Some(index)) {
            analyze_region(Some(index), region, &mut findings);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::{collect_scopes, parse};

    fn analyze(lang: Lang, rel: &str, source: &str) -> Vec<NativeFinding> {
        let parsed = parse(lang, source).expect("parse");
        let scopes = collect_scopes(&parsed);
        analyze_file(rel, &parsed, &scopes, &[])
    }

    fn sources(findings: &[NativeFinding]) -> Vec<String> {
        findings
            .iter()
            .filter_map(|finding| finding.source.clone())
            .collect()
    }

    #[test]
    fn ruby_propaga_taint_entre_lineas_y_respeta_scopes() {
        let source = r#"class UsersController
  def show
    q = params[:q]
    User.where("name = '#{q}'")
    User.find(params[:id])
  end
  def safe
    q = "constante"
    User.where("name = '#{q}'")
    User.find(1)
  end
  def literal
    User.where("status = ?", "activo")
    system("ls -la")
  end
end
"#;
        let findings = analyze(Lang::Ruby, "app/controllers/users_controller.rb", source);
        let ids = sources(&findings);
        assert!(ids.contains(&"ast:ruby.sql_interpolation".to_string()), "{ids:?}");
        assert!(ids.contains(&"ast:ruby.find_params".to_string()), "{ids:?}");
        // Solo las lineas con flujo desde params: la variable q de `safe` no es tainted.
        let lines: Vec<usize> = findings.iter().filter_map(|f| f.line).collect();
        assert!(lines.contains(&4), "linea 4 tainted: {lines:?}");
        assert!(lines.contains(&5), "linea 5 tainted: {lines:?}");
        assert!(!lines.contains(&9), "q constante no debe marcarse: {lines:?}");
        assert!(!lines.contains(&10), "find(1) literal no debe marcarse: {lines:?}");
        assert!(!lines.iter().any(|line| *line >= 13), "scope literal no debe marcarse: {lines:?}");
        assert!(findings.iter().all(|f| f.module == "whitebox" && f.outcome == "potential"));
    }

    #[test]
    fn ruby_cubre_html_safe_redireccion_y_ssrf() {
        let source = r#"class AdminUsersController
  def update
    @html = "<b>#{params[:name]}</b>".html_safe
    redirect_to params[:next]
    Net::HTTP.get(URI(params[:url]))
    File.open(params[:path])
  end
  def safe
    @html = "<b>hola</b>".html_safe
    redirect_to root_path
    Net::HTTP.get(URI("https://api.example.com"))
  end
end
"#;
        let findings = analyze(Lang::Ruby, "app/controllers/admin_controller.rb", source);
        let ids = sources(&findings);
        for expected in [
            "ast:ruby.html_safe",
            "ast:ruby.redirect_dynamic",
            "ast:ruby.ssrf",
            "ast:ruby.file_params",
        ] {
            assert!(ids.contains(&expected.to_string()), "falta {expected}: {ids:?}");
        }
        let safe_lines: Vec<usize> = findings.iter().filter_map(|f| f.line).filter(|line| *line >= 9).collect();
        assert!(safe_lines.is_empty(), "no debe marcar el scope seguro: {safe_lines:?}");
    }

    #[test]
    fn javascript_detecta_taint_en_express_y_no_en_scope_seguro() {
        let source = r#"function handler(req, res) {
  const q = req.query.q;
  const sql = "SELECT * FROM users WHERE name = '" + q + "'";
  db.query(sql);
  res.redirect(req.query.next);
  fetch(req.query.url);
  const file = path.join("/data", req.params.file);
  fs.readFileSync(file);
}
function safe(req, res) {
  const q = "constante";
  res.redirect("/home");
  db.query("SELECT * FROM users WHERE id = ?", [q]);
  const html = "<b>" + q + "</b>";
  return html;
}
"#;
        let findings = analyze(Lang::JavaScript, "src/handler.js", source);
        let ids = sources(&findings);
        for expected in [
            "ast:js.ssrf",
            "ast:js.redirect_user_input",
            "ast:js.sql_injection",
            "ast:js.path_traversal",
        ] {
            assert!(ids.contains(&expected.to_string()), "falta {expected}: {ids:?}");
        }
        let safe_lines: Vec<usize> = findings.iter().filter_map(|f| f.line).filter(|line| *line >= 11).collect();
        assert!(safe_lines.is_empty(), "no debe marcar el scope seguro: {safe_lines:?} (ids: {ids:?})");

        let eval_source = "function h(req) {\n  const code = req.query.code;\n  eval(code);\n}\n";
        let findings = analyze(Lang::JavaScript, "src/eval.js", eval_source);
        assert!(sources(&findings).contains(&"ast:js.eval".to_string()));
    }

    #[test]
    fn python_detecta_taint_en_handler_flask_y_fastapi() {
        let source = r#"from flask import Flask, request
app = Flask(__name__)

@app.route("/search")
def search():
    q = request.args.get("q")
    cursor.execute(f"SELECT * FROM items WHERE name = '{q}'")
    return q

@app.get("/items/{item_id}")
def item(item_id):
    eval(item_id)
    return item_id

def util():
    name = "constante"
    os.system(name)
"#;
        let findings = analyze(Lang::Python, "app.py", source);
        let ids = sources(&findings);
        assert!(ids.contains(&"ast:py.sql_format".to_string()), "{ids:?}");
        assert!(ids.contains(&"ast:py.eval_exec".to_string()), "{ids:?}");
        let lines: Vec<usize> = findings.iter().filter_map(|f| f.line).collect();
        assert!(lines.contains(&7));
        assert!(lines.contains(&12), "parametro de handler fastapi tainted: {lines:?}");
        assert!(!lines.contains(&18), "os.system con literal seguro no debe marcarse: {lines:?}");
    }

    #[test]
    fn php_java_csharp_y_go_detectan_sinks_con_taint() {
        let php = r#"<?php
class UserController {
    public function show() {
        $id = $_GET['id'];
        $pdo->query("SELECT * FROM users WHERE id = " . $id);
        include $_GET['page'] . ".php";
        $safe = "constante";
        $pdo->query("SELECT * FROM users WHERE id = ?", [$safe]);
    }
}
"#;
        let findings = analyze(Lang::Php, "app/Http/Controllers/UserController.php", php);
        let ids = sources(&findings);
        assert!(ids.contains(&"ast:php.sql_input".to_string()), "{ids:?}");
        assert!(ids.contains(&"ast:php.include".to_string()), "{ids:?}");
        let lines: Vec<usize> = findings.iter().filter_map(|f| f.line).collect();
        assert!(!lines.contains(&8), "consulta parametrizada no debe marcarse: {lines:?}");

        let java = r#"class Controller {
  @GetMapping("/x")
  public void x(@RequestParam("id") String id, String constante) {
    statement.executeQuery("SELECT * FROM t WHERE id = " + id);
    Files.readString(Paths.get(id));
    statement.executeQuery("SELECT * FROM t WHERE id = ?");
  }
}
"#;
        let findings = analyze(Lang::Java, "Controller.java", java);
        let ids = sources(&findings);
        assert!(ids.contains(&"ast:java.sql_injection".to_string()), "{ids:?}");
        assert!(ids.contains(&"ast:java.path_traversal".to_string()), "{ids:?}");

        let csharp = r#"class UsersController {
  [HttpGet("{id}")]
  public IActionResult Get([FromQuery] string id) {
    var sql = "SELECT * FROM t WHERE id = '" + id + "'";
    var cmd = new SqlCommand(sql);
    return File.ReadAllText(id);
  }
}
"#;
        let findings = analyze(Lang::CSharp, "UsersController.cs", csharp);
        let ids = sources(&findings);
        assert!(ids.contains(&"ast:cs.sql_injection".to_string()), "{ids:?}");
        assert!(ids.contains(&"ast:cs.path_traversal".to_string()), "{ids:?}");

        let go = r#"package main
func get(c *gin.Context) {
    id := c.Query("id")
    db.Query("SELECT * FROM t WHERE id = " + id)
    http.Get(c.Query("url"))
    db.Query("SELECT * FROM t WHERE id = ?", id)
}
"#;
        let findings = analyze(Lang::Go, "main.go", go);
        let ids = sources(&findings);
        assert!(ids.contains(&"ast:go.sql_concat".to_string()), "{ids:?}");
        assert!(ids.contains(&"ast:go.ssrf".to_string()), "{ids:?}");
        let lines: Vec<usize> = findings.iter().filter_map(|f| f.line).collect();
        assert!(!lines.contains(&6), "consulta con placeholder no debe marcarse: {lines:?}");
    }

    #[test]
    fn respeta_hallazgos_existentes_por_linea_y_categoria() {
        let source = "function h(req, res) {\n  res.redirect(req.query.next);\n}\n";
        let parsed = parse(Lang::JavaScript, source).unwrap();
        let scopes = collect_scopes(&parsed);
        let existing = vec![(2usize, "redirect".to_string())];
        let findings = analyze_file("h.js", &parsed, &scopes, &existing);
        assert!(findings.is_empty(), "no debe duplicar regex: {:?}", sources(&findings));
    }
}
