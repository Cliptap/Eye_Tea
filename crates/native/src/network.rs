//! Red, TLS y contenedores nativos (F7):
//! - Escaneo TCP connect acotado y configurable (lista de puertos, timeouts).
//! - Banners basicos, sondas inofensivas a Redis/PostgreSQL/MySQL/MariaDB,
//!   Docker API y Elasticsearch; sin fuerza bruta ni exploits.
//! - Inspeccion TLS con rustls (TLS 1.2/1.3, cifrado negociado) y certificado
//!   con x509-parser (vencimiento, autofirmado, host, firma debil, validez).
//! - Auditoria local de solo lectura de Dockerfile/docker-compose/.env:
//!   privilegios, capabilities, root, socket Docker, API 2375, imagenes EOL o
//!   sin version fija (pack `packs/container.eol.json`).

use crate::util::{
    parse_version, read_text_limited, relative_path, truncate_chars, version_lt, walk_repo_files,
    MAX_TEXT_BYTES,
};
use crate::web;
use crate::NativeFinding;
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    StreamOwned, SupportedProtocolVersion,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

const CONTAINER_EOL_JSON: &str = include_str!("../../../packs/container.eol.json");
const DEFAULT_PORTS: &[u16] = &[
    21, 22, 25, 80, 443, 2375, 3000, 3306, 5432, 6379, 8080, 8443, 9200, 27017,
];
const TLS_PORTS: &[u16] = &[443, 465, 636, 853, 993, 995, 2376, 8443, 9443];
const MAX_PORTS: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NetworkOptions {
    /// Host o IP objetivo; si falta se usa el host de la URL objetivo.
    #[serde(default)]
    pub host: Option<String>,
    /// Lista de puertos TCP; vacia usa el perfil acotado por defecto.
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

pub struct NetworkOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EolFile {
    #[serde(default)]
    version: String,
    images: Vec<EolEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EolEntry {
    image: String,
    eol_below: String,
    recommendation: String,
}

fn network_finding(
    category: &str,
    title: impl Into<String>,
    severity: &str,
    outcome: &str,
    detail: impl Into<String>,
    remediation: &str,
    evidence: String,
    cwe: &str,
    control: &str,
    source: &str,
) -> NativeFinding {
    NativeFinding::new("network", category, title, severity, outcome, detail, remediation)
        .evidence(evidence)
        .control(control)
        .cwe(cwe)
        .source(source)
}

fn at_tcp(finding: NativeFinding, host: &str, port: u16) -> NativeFinding {
    finding.at_url(format!("tcp://{host}:{port}"))
}

// ---------------------------------------------------------------------------
// Host y resolucion segura
// ---------------------------------------------------------------------------

fn host_from_target(target: Option<&str>) -> Option<String> {
    let target = target?.trim();
    let parsed = Url::parse(target).ok()?;
    parsed.host_str().map(|host| host.trim_matches(['[', ']']).to_string())
}

fn validate_host(host: &str) -> Result<String, String> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Host inválido o vacío.".to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '\\' | '@' | '#' | '?'))
    {
        return Err("El host contiene caracteres no permitidos.".to_string());
    }
    if is_blocked_host(trimmed) {
        return Err("Host o dirección IP de metadatos/link-local bloqueado por seguridad.".to_string());
    }
    Ok(trimmed.to_string())
}

/// Nombres de metadatos/link-local y direcciones IP bloqueadas por defecto.
pub fn is_blocked_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if matches!(
        trimmed.as_str(),
        "169.254.169.254"
            | "169.254.170.2"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.google"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .map(is_blocked_ip)
        .unwrap_or(false)
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4 == Ipv4Addr::new(169, 254, 169, 254),
        IpAddr::V6(v6) => {
            v6.is_unicast_link_local()
                || v6 == Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)
                || v6.segments()[0] == 0xfd00 && v6.segments()[1] == 0x0ec2
        }
    }
}

fn resolve_host_ips(host: &str) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err("La dirección IP es link-local/de metadatos y está bloqueada.".to_string());
        }
        return Ok(vec![ip]);
    }
    let addrs: Vec<SocketAddr> = (host, 0u16)
        .to_socket_addrs()
        .map_err(|error| format!("No se pudo resolver el host {host}: {error}"))?
        .collect();
    let mut ips: Vec<IpAddr> = Vec::new();
    for addr in addrs {
        if !is_blocked_ip(addr.ip()) && !ips.contains(&addr.ip()) {
            ips.push(addr.ip());
        }
    }
    if ips.is_empty() {
        return Err("El host no resuelve a direcciones permitidas (link-local/metadatos bloqueados).".to_string());
    }
    Ok(ips)
}

fn connect_with_timeout(ips: &[IpAddr], port: u16, timeout: Duration) -> Option<TcpStream> {
    for ip in ips {
        if let Ok(stream) = TcpStream::connect_timeout(&SocketAddr::new(*ip, port), timeout) {
            return Some(stream);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// TLS (rustls + x509-parser)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct LeafRecorder {
    leaf: Mutex<Option<Vec<u8>>>,
}

impl LeafRecorder {
    fn new() -> Self {
        Self {
            leaf: Mutex::new(None),
        }
    }
}

impl ServerCertVerifier for LeafRecorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Ok(mut guard) = self.leaf.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[derive(Debug, Clone)]
struct TlsHandshake {
    cipher: String,
    leaf: Option<Vec<u8>>,
}

#[allow(deprecated)]
fn perform_tls_handshake(
    ips: &[IpAddr],
    host: &str,
    port: u16,
    versions: &[&'static SupportedProtocolVersion],
    timeout: Duration,
) -> Result<TlsHandshake, String> {
    let provider = Arc::new(ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|error| format!("versiones TLS inválidas: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(LeafRecorder::new()))
        .with_no_client_auth();
    config.enable_sni = true;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|error| format!("nombre de servidor TLS inválido: {error}"))?;
    let tcp = connect_with_timeout(ips, port, timeout).ok_or_else(|| "conexión TCP falló".to_string())?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| format!("no se pudo iniciar TLS: {error}"))?;
    let mut stream = StreamOwned::new(connection, tcp);
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|error| format!("handshake TLS falló: {error}"))?;
    }
    let _protocol_version = stream.conn.protocol_version();
    let cipher = stream
        .conn
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()))
        .unwrap_or_else(|| "desconocido".to_string());
    let leaf = stream
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first().map(|cert| cert.as_ref().to_vec()));
    Ok(TlsHandshake { cipher, leaf })
}

fn format_unix_utc(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    let secs = timestamp.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", y, m, d, secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn signature_is_weak(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.113549.1.1.4"
            | "1.2.840.113549.1.1.5"
            | "1.2.840.10045.4.1"
            | "1.2.840.10040.4.3"
            | "1.2.840.113549.2.2"
            | "1.2.840.113549.2.4"
    )
}

fn hostname_matches(host: &str, cn: Option<&str>, dns_names: &[String], ip_names: &[IpAddr]) -> bool {
    let host = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip_names.contains(&ip) {
            return true;
        }
    }
    let host_lower = host.to_ascii_lowercase();
    let matches_pattern = |pattern: &str| -> bool {
        let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if pattern.is_empty() {
            return false;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if let Some((label, rest)) = host_lower.split_once('.') {
                return !label.is_empty() && rest == suffix;
            }
            return false;
        }
        pattern == host_lower
    };
    if dns_names.iter().any(|name| matches_pattern(name)) {
        return true;
    }
    if let Some(cn) = cn {
        if matches_pattern(cn) {
            return true;
        }
    }
    false
}

fn evaluate_tls(
    host: &str,
    port: u16,
    tls13: Option<TlsHandshake>,
    tls12: Option<TlsHandshake>,
    timeout: Duration,
) -> (Vec<NativeFinding>, Vec<String>) {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let chosen = tls13.clone().or_else(|| tls12.clone());
    let Some(chosen) = chosen else {
        observations.push(format!(
            "TLS {host}:{port}: no se completó handshake TLS 1.2/1.3 en el tiempo analizado."
        ));
        return (findings, observations);
    };
    let mut versions: Vec<&str> = Vec::new();
    if tls13.is_some() {
        versions.push("TLS 1.3");
    }
    if tls12.is_some() {
        versions.push("TLS 1.2");
    }
    if tls12.is_some() {
        let cipher = tls12.as_ref().map(|item| item.cipher.as_str()).unwrap_or("");
        findings.push(at_tcp(
            network_finding(
                "tls",
                format!("TLS 1.2 habilitado en {host}:{port}"),
                "LOW",
                "potential",
                "El servicio negocia TLS 1.2; se recomienda preferir TLS 1.3 y deshabilitar suites antiguas o débiles.",
                "Configura el servidor para TLS 1.3 (con TLS 1.2 solo si es imprescindible) y usa suites modernas con forward secrecy.",
                format!("{host}:{port} negocia TLS 1.2 ({cipher})"),
                "CWE-326",
                "CORE-CHECK-001",
                "native-network/tls",
            ),
            host,
            port,
        ));
    }
    let mut cert_summary = String::new();
    if let Some(leaf) = &chosen.leaf {
        match X509Certificate::from_der(leaf) {
            Ok((_, cert)) => {
                let subject = truncate_chars(&cert.subject().to_string(), 140);
                let issuer = truncate_chars(&cert.issuer().to_string(), 140);
                let cn = cert
                    .subject()
                    .iter_common_name()
                    .next()
                    .and_then(|attr| attr.as_str().ok())
                    .map(str::to_string);
                let mut dns_names: Vec<String> = Vec::new();
                let mut ip_names: Vec<IpAddr> = Vec::new();
                if let Ok(Some(san)) = cert.subject_alternative_name() {
                    for name in &san.value.general_names {
                        match name {
                            GeneralName::DNSName(dns) => dns_names.push(dns.to_string()),
                            GeneralName::IPAddress(bytes) => match bytes.len() {
                                4 => {
                                    if let Ok(arr) = <[u8; 4]>::try_from(*bytes) {
                                        ip_names.push(IpAddr::V4(Ipv4Addr::from(arr)));
                                    }
                                }
                                16 => {
                                    if let Ok(arr) = <[u8; 16]>::try_from(*bytes) {
                                        ip_names.push(IpAddr::V6(Ipv6Addr::from(arr)));
                                    }
                                }
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                }
                let not_before = cert.validity().not_before.timestamp();
                let not_after = cert.validity().not_after.timestamp();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs() as i64)
                    .unwrap_or(0);
                let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
                let sig_label = if sig_oid == "1.2.840.113549.1.1.11" {
                    "sha256WithRSAEncryption"
                } else if sig_oid == "1.2.840.113549.1.1.12" {
                    "sha384WithRSAEncryption"
                } else if sig_oid == "1.2.840.113549.1.1.13" {
                    "sha512WithRSAEncryption"
                } else if sig_oid == "1.2.840.10045.4.3.2" {
                    "ecdsa-with-SHA256"
                } else {
                    sig_oid.as_str()
                };
                cert_summary = format!(
                    "sujeto: {subject}; emisor: {issuer}; vence: {} ({} día(s)); firma: {}",
                    format_unix_utc(not_after),
                    (not_after - now).div_euclid(86_400),
                    sig_label
                );
                if now > not_after {
                    findings.push(at_tcp(
                        network_finding(
                            "tls",
                            format!("Certificado TLS vencido en {host}:{port}"),
                            "CRITICAL",
                            "confirmed",
                            format!(
                                "El certificado presentado por {host}:{port} venció el {} ({}).",
                                format_unix_utc(not_after),
                                subject
                            ),
                            "Renueva el certificado, instálalo correctamente y automatiza la renovación y monitoreo de vencimiento.",
                            format!("{host}:{port} · {cert_summary}"),
                            "CWE-295",
                            "CORE-CHECK-001",
                            "native-network/tls",
                        ),
                        host,
                        port,
                    ));
                } else if now < not_before {
                    findings.push(at_tcp(
                        network_finding(
                            "tls",
                            format!("Certificado TLS aún no vigente en {host}:{port}"),
                            "HIGH",
                            "confirmed",
                            format!(
                                "El certificado de {host}:{port} entra en vigencia el {}.",
                                format_unix_utc(not_before)
                            ),
                            "Revisa la hora del servidor/cliente y el período de validez del certificado.",
                            format!("{host}:{port} · {cert_summary}"),
                            "CWE-295",
                            "CORE-CHECK-001",
                            "native-network/tls",
                        ),
                        host,
                        port,
                    ));
                } else {
                    let days_left = (not_after - now) / 86_400;
                    if days_left < 30 {
                        findings.push(at_tcp(
                            network_finding(
                                "tls",
                                format!("Certificado TLS próximo a vencer en {host}:{port}"),
                                "MEDIUM",
                                "confirmed",
                                format!(
                                    "El certificado de {host}:{port} vence el {} (quedan {} día(s)).",
                                    format_unix_utc(not_after),
                                    days_left
                                ),
                                "Renueva el certificado antes del vencimiento y automatiza la renovación.",
                                format!("{host}:{port} · {cert_summary}"),
                                "CWE-295",
                                "CORE-CHECK-001",
                                "native-network/tls",
                            ),
                            host,
                            port,
                        ));
                    }
                }
                if not_after - not_before > 398 * 86_400 {
                    findings.push(at_tcp(
                        network_finding(
                            "tls",
                            format!("Validez excesiva del certificado TLS en {host}:{port}"),
                            "LOW",
                            "potential",
                            format!(
                                "El certificado de {host}:{port} tiene una validez de {} día(s), superior a los 398 días recomendados para certificados públicos.",
                                (not_after - not_before).div_euclid(86_400)
                            ),
                            "Emite certificados con validez acotada (idealmente 90 días con renovación automática).",
                            format!("{host}:{port} · {cert_summary}"),
                            "CWE-295",
                            "CORE-CHECK-001",
                            "native-network/tls",
                        ),
                        host,
                        port,
                    ));
                }
                if cert.subject() == cert.issuer() {
                    findings.push(at_tcp(
                        network_finding(
                            "tls",
                            format!("Certificado TLS autofirmado en {host}:{port}"),
                            "HIGH",
                            "confirmed",
                            format!(
                                "El certificado presentado por {host}:{port} es autofirmado (sujeto = emisor: {subject}); los clientes no pueden validar su cadena de confianza."
                            ),
                            "Usa un certificado emitido por una CA confiable o una CA interna distribuida de forma segura e instala la cadena completa.",
                            format!("{host}:{port} · {cert_summary}"),
                            "CWE-295",
                            "CORE-CHECK-001",
                            "native-network/tls",
                        ),
                        host,
                        port,
                    ));
                }
                if !hostname_matches(host, cn.as_deref(), &dns_names, &ip_names) {
                    findings.push(at_tcp(
                        network_finding(
                            "tls",
                            format!("Certificado TLS no coincide con el host {host}"),
                            "HIGH",
                            "confirmed",
                            format!(
                                "El certificado de {host}:{port} no incluye {host} en CN/SAN (CN: {}; SAN DNS: {}; SAN IP: {}).",
                                cn.as_deref().unwrap_or("—"),
                                if dns_names.is_empty() { "—".to_string() } else { dns_names.join(", ") },
                                if ip_names.is_empty() { "—".to_string() } else { ip_names.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ") }
                            ),
                            "Emite el certificado con el nombre DNS/IP correcto en subjectAltName y actualiza el endpoint.",
                            format!("{host}:{port} · {cert_summary}"),
                            "CWE-295",
                            "CORE-CHECK-001",
                            "native-network/tls",
                        ),
                        host,
                        port,
                    ));
                }
                if signature_is_weak(&sig_oid) {
                    findings.push(at_tcp(
                        network_finding(
                            "tls",
                            format!("Certificado TLS con firma débil (SHA-1/MD5) en {host}:{port}"),
                            "HIGH",
                            "confirmed",
                            format!(
                                "El certificado de {host}:{port} usa el algoritmo de firma débil {sig_oid} ({sig_label})."
                            ),
                            "Reemite el certificado con SHA-256 o superior (ECDSA/RSA moderno).",
                            format!("{host}:{port} · {cert_summary}"),
                            "CWE-327",
                            "CORE-CHECK-001",
                            "native-network/tls",
                        ),
                        host,
                        port,
                    ));
                }
                let _ = timeout;
            }
            Err(error) => {
                observations.push(format!(
                    "TLS {host}:{port}: no se pudo parsear el certificado X.509 ({error})."
                ));
            }
        }
    } else {
        observations.push(format!("TLS {host}:{port}: handshake sin certificado capturado."));
    }
    observations.push(format!(
        "TLS {host}:{port}: versiones {}; cifrado {}; {}.",
        versions.join(", "),
        chosen.cipher,
        if cert_summary.is_empty() { "sin datos de certificado".to_string() } else { cert_summary }
    ));
    (findings, observations)
}

fn inspect_tls(host: &str, ips: &[IpAddr], port: u16, timeout: Duration) -> (Vec<NativeFinding>, Vec<String>) {
    let tls13 = perform_tls_handshake(ips, host, port, &[&rustls::version::TLS13], timeout).ok();
    let tls12 = perform_tls_handshake(ips, host, port, &[&rustls::version::TLS12], timeout).ok();
    evaluate_tls(host, port, tls13, tls12, timeout)
}

// ---------------------------------------------------------------------------
// Sondas de servicios
// ---------------------------------------------------------------------------

fn sanitize_banner(bytes: &[u8]) -> String {
    let text: String = bytes
        .iter()
        .take(160)
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else if *byte == b'\n' || *byte == b'\r' || *byte == b'\t' {
                ' '
            } else {
                '.'
            }
        })
        .collect();
    truncate_chars(&text.split_whitespace().collect::<Vec<_>>().join(" "), 120)
}

fn read_some(stream: &mut TcpStream, max: usize) -> Vec<u8> {
    let mut buffer = [0u8; 512];
    let limit = max.min(buffer.len());
    match stream.read(&mut buffer[..limit]) {
        Ok(n) if n > 0 => buffer[..n].to_vec(),
        _ => Vec::new(),
    }
}

fn inspect_redis(host: &str, ips: &[IpAddr], port: u16, timeout: Duration) -> (Vec<NativeFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut observations = Vec::new();
    let Some(mut stream) = connect_with_timeout(ips, port, timeout) else {
        return (findings, observations);
    };
    let read_timeout = timeout.max(Duration::from_millis(500));
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let response = if stream.write_all(b"PING\r\n").is_ok() {
        String::from_utf8_lossy(&read_some(&mut stream, 256)).trim().to_string()
    } else {
        String::new()
    };
    if response.starts_with("+PONG") {
        findings.push(at_tcp(
            network_finding(
                "database",
                "Redis expuesto sin autenticación",
                "CRITICAL",
                "confirmed",
                "El puerto Redis responde PONG a un PING sin credenciales y en texto plano; cualquiera con acceso de red puede leer/modificar datos o ejecutar comandos peligrosos de Redis.",
                "Activa requirepass/ACL robustas, habilita TLS, limita bind/red y desactiva comandos peligrosos (rename-command o ACL).",
                format!("{host}:{port} · PING → +PONG (sin autenticación, sin TLS)"),
                "CWE-306",
                "CORE-CHECK-002",
                "native-network/database",
            ),
            host,
            port,
        ));
    } else if response.contains("NOAUTH") || response.contains("AUTH") {
        findings.push(at_tcp(
            network_finding(
                "database",
                "Redis expuesto con autenticación pero conexión sin TLS",
                "HIGH",
                "confirmed",
                "Redis exige autenticación pero acepta el comando PING en texto plano sin TLS; las credenciales y datos viajan sin cifrar.",
                "Habilita TLS en Redis, usa ACL con usuarios de mínimo privilegio, limita bind/red y evita exponer el puerto fuera de la red interna.",
                format!("{host}:{port} · PING → {}", truncate_chars(&response, 80)),
                "CWE-319",
                "CORE-CHECK-002",
                "native-network/database",
            ),
            host,
            port,
        ));
    } else {
        observations.push(format!(
            "Redis {host}:{port}: puerto abierto sin respuesta a PING (posible TLS/filtrado)."
        ));
    }
    (findings, observations)
}

fn inspect_postgres(host: &str, ips: &[IpAddr], port: u16, timeout: Duration) -> (Vec<NativeFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut observations = Vec::new();
    let Some(mut stream) = connect_with_timeout(ips, port, timeout) else {
        return (findings, observations);
    };
    let read_timeout = timeout.max(Duration::from_millis(500));
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    // SSLRequest de PostgreSQL: longitud 8, código 80877103.
    let ssl_request = [0u8, 0u8, 0u8, 8u8, 4u8, 210u8, 22u8, 47u8];
    let response = if stream.write_all(&ssl_request).is_ok() {
        read_some(&mut stream, 1)
    } else {
        Vec::new()
    };
    findings.push(at_tcp(
        network_finding(
            "database",
            "Servicio PostgreSQL accesible en el objetivo",
            "MEDIUM",
            "confirmed",
            format!("El puerto {port} acepta conexiones y responde al protocolo PostgreSQL; expone la base de datos a la red escaneada."),
            "Restringe el acceso de red a la base de datos, exige TLS para clientes y usa autenticación robusta (scram-sha-256) con mínimo privilegio.",
            format!("{host}:{port} · conexión TCP y SSLRequest PostgreSQL"),
            "CWE-200",
            "CORE-CHECK-002",
            "native-network/database",
        ),
        host,
        port,
    ));
    match response.first() {
        Some(b'S') => observations.push(format!(
            "PostgreSQL {host}:{port} acepta SSLRequest (TLS disponible a nivel de protocolo; certificado/config no inspeccionados)."
        )),
        Some(b'N') => {
            findings.push(at_tcp(
                network_finding(
                    "database",
                    "PostgreSQL sin TLS (SSLRequest rechazado)",
                    "HIGH",
                    "confirmed",
                    "El servidor PostgreSQL respondió N al SSLRequest: no acepta conexiones cifradas con TLS, por lo que credenciales y datos viajan en texto plano.",
                    "Configura ssl=on en postgresql.conf con certificado y clave válidos, y exige SSL para conexiones remotas en pg_hba.conf.",
                    format!("{host}:{port} · SSLRequest → N"),
                    "CWE-319",
                    "CORE-CHECK-002",
                    "native-network/database",
                ),
                host,
                port,
            ));
        }
        other => observations.push(format!(
            "PostgreSQL {host}:{port}: respuesta inesperada al SSLRequest ({}).",
            other.map(|byte| format!("0x{byte:02x}")).unwrap_or_else(|| "sin respuesta".to_string())
        )),
    }
    (findings, observations)
}

fn inspect_mysql(host: &str, ips: &[IpAddr], port: u16, timeout: Duration) -> (Vec<NativeFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut observations = Vec::new();
    let Some(mut stream) = connect_with_timeout(ips, port, timeout) else {
        return (findings, observations);
    };
    let read_timeout = timeout.max(Duration::from_millis(500));
    let _ = stream.set_read_timeout(Some(read_timeout));
    let raw = read_some(&mut stream, 512);
    let lossy = String::from_utf8_lossy(&raw).to_string();
    let banner = sanitize_banner(&raw);
    let version = Regex::new(r"([0-9]+\.[0-9]+\.[0-9]+)").ok().and_then(|re| re.captures(&lossy)).map(|caps| caps[1].to_string());
    let is_mariadb = lossy.to_ascii_lowercase().contains("mariadb");
    let evidence = if banner.is_empty() {
        format!("{host}:{port} · conexión TCP abierta sin banner legible")
    } else {
        format!("{host}:{port} · banner: {banner}")
    };
    findings.push(at_tcp(
        network_finding(
            "database",
            if is_mariadb {
                "Servicio MariaDB accesible en el objetivo".to_string()
            } else {
                "Servicio MySQL/MariaDB accesible en el objetivo".to_string()
            },
            "MEDIUM",
            "confirmed",
            format!("El puerto {port} responde con handshake MySQL/MariaDB; la base de datos está expuesta a la red escaneada."),
            "Restringe el acceso de red, exige TLS para clientes, usa usuarios de mínimo privilegio y desactiva cuentas por defecto.",
            evidence.clone(),
            "CWE-200",
            "CORE-CHECK-002",
            "native-network/database",
        ),
        host,
        port,
    ));
    if let Some(version) = version {
        let parsed = parse_version(&version);
        let old = parsed
            .as_ref()
            .map(|parts| {
                let threshold = if is_mariadb { "10.6.0" } else { "8.4.0" };
                parse_version(threshold).map(|below| version_lt(parts, &below)).unwrap_or(false)
            })
            .unwrap_or(false);
        if old {
            findings.push(at_tcp(
                network_finding(
                    "database",
                    format!("Versión MySQL/MariaDB antigua o sin soporte ({version})"),
                    "MEDIUM",
                    "potential",
                    format!(
                        "El servidor anuncia la versión {version}{}; puede estar fuera de soporte o tener vulnerabilidades conocidas sin parchear.",
                        if is_mariadb { " (MariaDB)" } else { "" }
                    ),
                    "Actualiza a una versión soportada (MySQL 8.4 LTS o MariaDB 10.6+), aplica parches y revisa avisos locales/OSV.",
                    format!("{host}:{port} · versión {version} · banner: {banner}"),
                    "CWE-1104",
                    "CORE-CHECK-002",
                    "native-network/database",
                ),
                host,
                port,
            ));
        }
        observations.push(format!(
            "MySQL/MariaDB {host}:{port}: versión {version}{}.",
            if is_mariadb { " (MariaDB)" } else { "" }
        ));
    } else {
        observations.push(format!("MySQL/MariaDB {host}:{port}: banner sin versión reconocible."));
    }
    (findings, observations)
}

fn inspect_docker_plain(host: &str, ips: &[IpAddr], port: u16, timeout: Duration) -> (Vec<NativeFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut observations = Vec::new();
    let Some(mut stream) = connect_with_timeout(ips, port, timeout) else {
        return (findings, observations);
    };
    let read_timeout = timeout.max(Duration::from_millis(600));
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let request = format!("GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut response = Vec::new();
    if stream.write_all(request.as_bytes()).is_ok() {
        let mut buf = [0u8; 1024];
        if let Ok(n) = stream.read(&mut buf) {
            response.extend_from_slice(&buf[..n]);
        }
    }
    let text = String::from_utf8_lossy(&response).to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("\"apiversion\"") || (lower.contains("docker") && lower.contains("\"version\"")) {
        findings.push(at_tcp(
            network_finding(
                "docker",
                format!("API Docker expuesta sin TLS en {host}:{port}"),
                "CRITICAL",
                "confirmed",
                "El puerto responde a la API HTTP de Docker (/version) sin TLS ni autenticación; un atacante con acceso de red podría controlar contenedores, montar el host y escalar privilegios.",
                "No expongas el daemon Docker en red (2375); usa solo el socket local con permisos restringidos, configura TLS mutuo si es imprescindible y corta el puerto 2375.",
                format!("{host}:{port} · GET /version → JSON con ApiVersion/Version de Docker"),
                "CWE-306",
                "CORE-CHECK-002",
                "native-network/docker",
            ),
            host,
            port,
        ));
    } else if text.is_empty() {
        findings.push(at_tcp(
            network_finding(
                "docker",
                format!("Puerto 2375 abierto (posible API Docker sin TLS)"),
                "HIGH",
                "potential",
                "El puerto 2375/tcp (Docker API sin cifrar) está abierto y no respondió al sondeo HTTP /version; verifica si el daemon Docker está expuesto.",
                "Cierra el puerto 2375 o restringe el acceso al daemon Docker; usa TLS mutuo si necesitas acceso remoto.",
                format!("{host}:{port} · TCP abierto; GET /version sin respuesta Docker"),
                "CWE-306",
                "CORE-CHECK-002",
                "native-network/docker",
            ),
            host,
            port,
        ));
    } else {
        findings.push(at_tcp(
            network_finding(
                "docker",
                format!("Puerto 2375 abierto (posible API Docker sin TLS)"),
                "HIGH",
                "potential",
                "El puerto 2375/tcp está abierto; no se confirmó el JSON de Docker API pero el servicio podría estar expuesto.",
                "Cierra el puerto 2375 o restringe el acceso al daemon Docker; usa TLS mutuo si necesitas acceso remoto.",
                format!("{host}:{port} · TCP abierto; respuesta no concluyente"),
                "CWE-306",
                "CORE-CHECK-002",
                "native-network/docker",
            ),
            host,
            port,
        ));
    }
    observations.push(format!("Docker API {host}:{port}: puerto abierto; sonda /version ejecutada."));
    (findings, observations)
}

fn inspect_elasticsearch(host: &str, ips: &[IpAddr], port: u16, timeout: Duration) -> (Vec<NativeFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut observations = Vec::new();
    let Some(mut stream) = connect_with_timeout(ips, port, timeout) else {
        return (findings, observations);
    };
    let read_timeout = timeout.max(Duration::from_millis(600));
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let request = format!("GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut response = Vec::new();
    if stream.write_all(request.as_bytes()).is_ok() {
        let mut buf = [0u8; 2048];
        if let Ok(n) = stream.read(&mut buf) {
            response.extend_from_slice(&buf[..n]);
        }
    }
    let text = String::from_utf8_lossy(&response).to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("cluster_name") || (lower.contains("\"version\"") && lower.contains("\"number\"") && lower.contains("lucene")) {
        findings.push(at_tcp(
            network_finding(
                "database",
                format!("Elasticsearch accesible sin autenticación en {host}:{port}"),
                "HIGH",
                "confirmed",
                "El puerto responde con metadatos de Elasticsearch sin autenticación; expone información del clúster y puede permitir lectura de índices si no hay controles.",
                "Activa autenticación (X-Pack/OpenSearch Security o proxy autenticado), TLS y restricción de red; no expongas 9200 fuera de la red interna.",
                format!("{host}:{port} · GET / → JSON de Elasticsearch (cluster_name/version)"),
                "CWE-306",
                "CORE-CHECK-002",
                "native-network/database",
            ),
            host,
            port,
        ));
    } else {
        findings.push(at_tcp(
            network_finding(
                "database",
                format!("Puerto 9200 abierto (posible Elasticsearch)"),
                "MEDIUM",
                "potential",
                "El puerto 9200/tcp (Elasticsearch) está abierto; no se obtuvo confirmación JSON del servicio.",
                "Verifica si Elasticsearch está expuesto; activa autenticación/TLS y restringe el acceso de red.",
                format!("{host}:{port} · TCP abierto; GET / sin JSON concluyente"),
                "CWE-200",
                "CORE-CHECK-002",
                "native-network/database",
            ),
            host,
            port,
        ));
    }
    observations.push(format!("Elasticsearch {host}:{port}: puerto abierto; sonda GET / ejecutada."));
    (findings, observations)
}

fn service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        80 => "HTTP",
        110 => "POP3",
        143 => "IMAP",
        443 => "HTTPS",
        465 => "SMTPS",
        587 => "SMTP submission",
        636 => "LDAPS",
        853 => "DNS over TLS",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "MSSQL",
        2375 => "Docker API (sin TLS)",
        2376 => "Docker API (TLS)",
        3000 => "HTTP alternativo",
        3306 => "MySQL/MariaDB",
        3389 => "RDP",
        5432 => "PostgreSQL",
        6379 => "Redis",
        8080 => "HTTP alternativo",
        8443 => "HTTPS alternativo",
        9200 => "Elasticsearch",
        9443 => "HTTPS alternativo",
        11211 => "Memcached",
        27017 => "MongoDB",
        _ => "servicio TCP",
    }
}

fn scan_network_host(
    host: &str,
    ports: &[u16],
    timeout: Duration,
    target_url: Option<&str>,
) -> Result<(Vec<NativeFinding>, Vec<String>, usize, usize), String> {
    let ips = resolve_host_ips(host)?;
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut open_ports: Vec<u16> = Vec::new();
    let mut tls_ports_to_check: Vec<u16> = TLS_PORTS.to_vec();
    if let Some(target) = target_url {
        if let Ok(parsed) = Url::parse(target) {
            if parsed.scheme() == "https" {
                if let Some(port) = parsed.port_or_known_default() {
                    if !tls_ports_to_check.contains(&port) {
                        tls_ports_to_check.push(port);
                    }
                }
            }
        }
    }

    for &port in ports {
        let Some(mut stream) = connect_with_timeout(&ips, port, timeout) else {
            continue;
        };
        open_ports.push(port);
        let service = service_name(port);
        observations.push(format!("Puerto {port}/tcp abierto en {host} ({service})."));
        match port {
            6379 => {
                drop(stream);
                let (f, o) = inspect_redis(host, &ips, port, timeout);
                findings.extend(f);
                observations.extend(o);
            }
            5432 => {
                drop(stream);
                let (f, o) = inspect_postgres(host, &ips, port, timeout);
                findings.extend(f);
                observations.extend(o);
            }
            3306 => {
                drop(stream);
                let (f, o) = inspect_mysql(host, &ips, port, timeout);
                findings.extend(f);
                observations.extend(o);
            }
            2375 => {
                drop(stream);
                let (f, o) = inspect_docker_plain(host, &ips, port, timeout);
                findings.extend(f);
                observations.extend(o);
            }
            2376 => {
                drop(stream);
                findings.push(at_tcp(
                    network_finding(
                        "docker",
                        format!("API Docker TLS accesible en {host}:{port}"),
                        "MEDIUM",
                        "potential",
                        "El puerto 2376/tcp (Docker API con TLS) está abierto; si no se exige autenticación mutua, la API de administración de contenedores queda expuesta en red.",
                        "Restringe el acceso al daemon Docker y exige TLS mutuo con certificados de cliente.",
                        format!("{host}:{port} · TCP abierto en puerto Docker TLS"),
                        "CWE-306",
                        "CORE-CHECK-002",
                        "native-network/docker",
                    ),
                    host,
                    port,
                ));
            }
            9200 => {
                drop(stream);
                let (f, o) = inspect_elasticsearch(host, &ips, port, timeout);
                findings.extend(f);
                observations.extend(o);
            }
            21 => {
                drop(stream);
                findings.push(at_tcp(
                    network_finding(
                        "network",
                        format!("Servicio FTP expuesto en {host}:{port}"),
                        "HIGH",
                        "confirmed",
                        "El puerto 21/tcp (FTP) está abierto; FTP transmite credenciales y datos sin cifrar.",
                        "Sustituye FTP por SFTP/FTPS, restringe el acceso por red y desactiva cuentas anónimas.",
                        format!("{host}:{port} · TCP abierto (FTP)"),
                        "CWE-319",
                        "CORE-CHECK-002",
                        "native-network/tcp",
                    ),
                    host,
                    port,
                ));
            }
            23 => {
                drop(stream);
                findings.push(at_tcp(
                    network_finding(
                        "network",
                        format!("Servicio Telnet expuesto en {host}:{port}"),
                        "HIGH",
                        "confirmed",
                        "El puerto 23/tcp (Telnet) está abierto; Telnet transmite credenciales y sesiones en texto plano.",
                        "Desactiva Telnet y usa SSH con autenticación robusta; restringe el acceso por red.",
                        format!("{host}:{port} · TCP abierto (Telnet)"),
                        "CWE-319",
                        "CORE-CHECK-002",
                        "native-network/tcp",
                    ),
                    host,
                    port,
                ));
            }
            1433 => {
                drop(stream);
                findings.push(at_tcp(
                    network_finding(
                        "database",
                        format!("Servicio SQL Server accesible en {host}:{port}"),
                        "MEDIUM",
                        "confirmed",
                        "El puerto 1433/tcp (Microsoft SQL Server) está abierto en la red escaneada.",
                        "Restringe el acceso de red, exige TLS y usa autenticación robusta con mínimo privilegio.",
                        format!("{host}:{port} · TCP abierto (MSSQL)"),
                        "CWE-200",
                        "CORE-CHECK-002",
                        "native-network/tcp",
                    ),
                    host,
                    port,
                ));
            }
            27017 => {
                drop(stream);
                findings.push(at_tcp(
                    network_finding(
                        "database",
                        format!("Servicio MongoDB accesible en {host}:{port}"),
                        "MEDIUM",
                        "confirmed",
                        "El puerto 27017/tcp (MongoDB) está abierto en la red escaneada; verifica autenticación/TLS y exposición.",
                        "Restringe el acceso de red, activa autenticación y TLS, y no expongas MongoDB a redes no confiables.",
                        format!("{host}:{port} · TCP abierto (MongoDB)"),
                        "CWE-200",
                        "CORE-CHECK-002",
                        "native-network/tcp",
                    ),
                    host,
                    port,
                ));
            }
            11211 => {
                drop(stream);
                findings.push(at_tcp(
                    network_finding(
                        "database",
                        format!("Servicio Memcached accesible en {host}:{port}"),
                        "HIGH",
                        "potential",
                        "El puerto 11211/tcp (Memcached) está abierto; Memcached no tiene autenticación por defecto y puede exponer datos en caché.",
                        "Limita Memcached a localhost/red interna, usa SASL/TLS si está disponible y evita almacenar datos personales en caché.",
                        format!("{host}:{port} · TCP abierto (Memcached)"),
                        "CWE-306",
                        "CORE-CHECK-002",
                        "native-network/tcp",
                    ),
                    host,
                    port,
                ));
            }
            _ => {
                if !tls_ports_to_check.contains(&port) {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let banner_bytes = read_some(&mut stream, 256);
                    let banner = sanitize_banner(&banner_bytes);
                    if !banner.is_empty() {
                        observations.push(format!("Banner {port}/tcp ({service}): {banner}"));
                    }
                }
                drop(stream);
            }
        }
        if tls_ports_to_check.contains(&port) {
            let (tls_findings, tls_obs) = inspect_tls(host, &ips, port, timeout);
            findings.extend(tls_findings);
            observations.extend(tls_obs);
        }
    }

    observations.insert(
        0,
        format!(
            "Escaneo TCP connect acotado a {host}: {} puerto(s) probado(s), {} abierto(s) ({}); timeout {} ms; sin fuerza bruta ni exploits.",
            ports.len(),
            open_ports.len(),
            if open_ports.is_empty() {
                "ninguno".to_string()
            } else {
                open_ports.iter().map(|port| port.to_string()).collect::<Vec<_>>().join(", ")
            },
            timeout.as_millis()
        ),
    );
    let open_count = open_ports.len();
    Ok((findings, observations, open_count, ports.len()))
}

// ---------------------------------------------------------------------------
// Contenedores: Dockerfile, compose, .env (solo lectura local)
// ---------------------------------------------------------------------------

fn load_eol_entries() -> (String, BTreeMap<String, (Vec<u64>, String)>) {
    let mut map = BTreeMap::new();
    let file: EolFile = serde_json::from_str(CONTAINER_EOL_JSON).unwrap_or(EolFile {
        version: "desconocida".to_string(),
        images: Vec::new(),
    });
    for entry in file.images {
        if let Some(version) = parse_version(&entry.eol_below) {
            map.insert(entry.image.to_ascii_lowercase(), (version, entry.recommendation));
        }
    }
    (file.version, map)
}

fn split_image_reference(image: &str) -> (String, Option<String>) {
    let mut reference = image.trim().to_string();
    if let Some(at) = reference.find('@') {
        reference.truncate(at);
    }
    let last_slash = reference.rfind('/').map(|index| index + 1).unwrap_or(0);
    let rest = &reference[last_slash..];
    let (repo, tag) = if let Some(colon) = rest.find(':') {
        (&rest[..colon], Some(rest[colon + 1..].to_string()))
    } else {
        (rest, None)
    };
    let repo = repo.trim_start_matches("library/").to_ascii_lowercase();
    (repo, tag)
}

fn image_findings(
    file: &str,
    line: usize,
    image: &str,
    eol: &BTreeMap<String, (Vec<u64>, String)>,
) -> Option<NativeFinding> {
    if image.trim().is_empty() || image.eq_ignore_ascii_case("scratch") {
        return None;
    }
    let (repo, tag) = split_image_reference(image);
    if repo.is_empty() {
        return None;
    }
    let implicit_latest = tag.is_none();
    let tag_text = tag.clone().unwrap_or_else(|| "latest".to_string());
    if implicit_latest || tag_text.eq_ignore_ascii_case("latest") {
        return Some(
            network_finding(
                "container",
                format!("Imagen de contenedor sin versión fija ({image})"),
                "LOW",
                "potential",
                format!("La imagen base '{image}' usa 'latest' (o no especifica tag); cada construcción puede resolver una versión distinta y no reproducible."),
                "Fija una versión concreta (idealmente con digest) en FROM/image y actualiza de forma controlada.",
                format!("{file}:{line} → {image}"),
                "CWE-1104",
                "CORE-CHECK-001",
                "native-network/container",
            )
            .at_file(file.to_string(), Some(line)),
        );
    }
    if let Some((below, recommendation)) = eol.get(&repo) {
        if let Some(version) = parse_version(&tag_text) {
            if version_lt(&version, below) {
                let minimum = below.iter().map(|part| part.to_string()).collect::<Vec<_>>().join(".");
                return Some(
                    network_finding(
                        "container",
                        format!("Imagen base EOL o sin soporte ({image})"),
                        "MEDIUM",
                        "confirmed",
                        format!(
                            "La imagen base '{image}' usa una versión anterior a la mínima soportada en la base local ({minimum}). {}",
                            recommendation
                        ),
                        recommendation,
                        format!("{file}:{line} → image {image} (mínimo soportado {minimum})"),
                        "CWE-1104",
                        "CORE-CHECK-001",
                        "native-network/container",
                    )
                    .at_file(file.to_string(), Some(line)),
                );
            }
        }
    }
    None
}

fn dockerfile_findings(
    file: &str,
    content: &str,
    eol: &BTreeMap<String, (Vec<u64>, String)>,
) -> (Vec<NativeFinding>, usize) {
    let mut findings = Vec::new();
    let mut stages: HashSet<String> = HashSet::new();
    let mut logical: Vec<(usize, String)> = Vec::new();
    let mut current = String::new();
    let mut current_line = 0usize;
    for (index, raw) in content.lines().enumerate() {
        let trimmed = raw.trim();
        if current.is_empty() {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            current_line = index + 1;
        }
        if let Some(stripped) = trimmed.strip_suffix('\\') {
            current.push_str(stripped);
            current.push(' ');
        } else {
            current.push_str(trimmed);
            logical.push((current_line, std::mem::take(&mut current)));
        }
    }
    if !current.trim().is_empty() {
        logical.push((current_line, current));
    }
    let mut saw_user = false;
    let mut last_user_root = false;
    for (line, instruction) in &logical {
        let mut parts = instruction.splitn(2, char::is_whitespace);
        let keyword = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest = parts.next().unwrap_or("").trim();
        match keyword.as_str() {
            "FROM" => {
                let mut tokens = rest.split_whitespace();
                let mut image = tokens.next().unwrap_or("");
                if image.starts_with("--") {
                    image = tokens.next().unwrap_or("");
                }
                if image.is_empty() || stages.contains(&image.to_ascii_lowercase()) {
                    continue;
                }
                if tokens.next().map(|token| token.eq_ignore_ascii_case("AS")).unwrap_or(false) {
                    if let Some(alias) = tokens.next() {
                        stages.insert(alias.to_ascii_lowercase());
                    }
                }
                if let Some(finding) = image_findings(file, *line, image, eol) {
                    findings.push(finding);
                }
            }
            "USER" => {
                let user = rest.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
                let root = user == "root" || user == "0" || user.starts_with("root:") || user.starts_with("0:");
                saw_user = true;
                last_user_root = root;
            }
            "ENV" => {
                let lower = rest.to_ascii_lowercase();
                if lower.contains("docker_host") && lower.contains("2375") {
                    findings.push(
                        network_finding(
                            "docker",
                            "Dockerfile expone DOCKER_HOST sin TLS (2375)",
                            "HIGH",
                            "confirmed",
                            "Una instrucción ENV configura DOCKER_HOST apuntando al puerto 2375 sin TLS dentro de la imagen; los contenedores podrían conectar a un daemon Docker sin cifrar.",
                            "No expongas el daemon Docker en 2375; usa TLS mutuo o el socket local con permisos restringidos.",
                            format!("{file}:{line} → ENV DOCKER_HOST ... 2375"),
                            "CWE-319",
                            "CORE-CHECK-002",
                            "native-network/container",
                        )
                        .at_file(file.to_string(), Some(*line)),
                    );
                }
            }
            "EXPOSE" => {
                if rest.split_whitespace().any(|token| token == "2375" || token == "2375/tcp") {
                    findings.push(
                        network_finding(
                            "docker",
                            "Dockerfile expone el puerto 2375 (Docker API sin TLS)",
                            "MEDIUM",
                            "potential",
                            "La instrucción EXPOSE declara el puerto 2375/tcp; si se publica el daemon Docker dentro de un contenedor, quedaría accesible sin TLS.",
                            "No ejecutes el daemon Docker dentro del contenedor ni publiques el puerto 2375; monta el socket solo si es imprescindible con controles estrictos.",
                            format!("{file}:{line} → EXPOSE 2375"),
                            "CWE-306",
                            "CORE-CHECK-002",
                            "native-network/container",
                        )
                        .at_file(file.to_string(), Some(*line)),
                    );
                }
            }
            "RUN" | "COPY" | "ADD" => {
                let lower = rest.to_ascii_lowercase();
                if lower.contains("docker.sock") {
                    findings.push(
                        network_finding(
                            "container",
                            "Dockerfile referencia /var/run/docker.sock",
                            "HIGH",
                            "potential",
                            "El Dockerfile usa /var/run/docker.sock durante la construcción; montar el socket da acceso al daemon Docker huésped y puede permitir escape de contenedor.",
                            "Evita montar el socket Docker en builds/containers; usa build multi-etapa o herramientas sin acceso al daemon.",
                            format!("{file}:{line} → instrucción con docker.sock"),
                            "CWE-250",
                            "CORE-CHECK-002",
                            "native-network/container",
                        )
                        .at_file(file.to_string(), Some(*line)),
                    );
                }
                if lower.contains("--privileged") {
                    findings.push(
                        network_finding(
                            "container",
                            "Dockerfile ejecuta paso con --privileged",
                            "HIGH",
                            "potential",
                            "Una instrucción RUN ejecuta un contenedor auxiliar con --privileged durante la construcción, otorgando privilegios equivalentes a root sobre el host.",
                            "Elimina --privileged de builds y contenedores; usa capabilities mínimas y usuario no root.",
                            format!("{file}:{line} → RUN con --privileged"),
                            "CWE-250",
                            "CORE-CHECK-002",
                            "native-network/container",
                        )
                        .at_file(file.to_string(), Some(*line)),
                    );
                }
            }
            _ => {}
        }
    }
    if !saw_user {
        findings.push(
            network_finding(
                "container",
                "Dockerfile sin instrucción USER (contenedor corre como root por defecto)",
                "HIGH",
                "confirmed",
                "El Dockerfile no define USER; el proceso del contenedor se ejecuta como root por defecto, ampliando el impacto de un compromiso.",
                "Crea un usuario sin privilegios en la imagen y añade USER <usuario> al final de la etapa final.",
                format!("{file}: sin USER (etapa final corre como root)"),
                "CWE-250",
                "CORE-CHECK-002",
                "native-network/container",
            )
            .at_file(file.to_string(), None),
        );
    } else if last_user_root {
        findings.push(
            network_finding(
                "container",
                "Dockerfile define USER root",
                "HIGH",
                "confirmed",
                "La última instrucción USER del Dockerfile especifica root (o uid 0); el contenedor se ejecuta con privilegios de root.",
                "Cambia USER a un usuario sin privilegios (uid distinto de 0) y ajusta permisos de la aplicación.",
                format!("{file}: USER final es root/0"),
                "CWE-250",
                "CORE-CHECK-002",
                "native-network/container",
            )
            .at_file(file.to_string(), None),
        );
    }
    (findings, 1)
}

fn compose_findings(
    file: &str,
    content: &str,
    eol: &BTreeMap<String, (Vec<u64>, String)>,
) -> (Vec<NativeFinding>, usize) {
    let mut findings = Vec::new();
    let mut cap_indent: Option<usize> = None;
    for (index, line) in content.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|ch| *ch == ' ').count();
        if let Some(parent_indent) = cap_indent {
            if indent <= parent_indent {
                cap_indent = None;
            } else if let Some(item) = trimmed.strip_prefix("- ") {
                let capability = item.trim().trim_matches(['"', '\'']).to_ascii_uppercase();
                if matches!(
                    capability.as_str(),
                    "ALL" | "SYS_ADMIN" | "NET_ADMIN" | "SYS_PTRACE" | "DAC_READ_SEARCH" | "SYS_MODULE"
                ) {
                    let critical = matches!(capability.as_str(), "ALL" | "SYS_ADMIN" | "SYS_MODULE");
                    findings.push(
                        network_finding(
                            "container",
                            format!("Capability peligrosa añadida en contenedor ({capability})"),
                            if critical { "CRITICAL" } else { "HIGH" },
                            "confirmed",
                            format!("docker-compose añade la capability {capability} a un contenedor; amplía privilegios dentro del host y puede habilitar escape."),
                            "Elimina cap_add peligrosas; usa cap_drop: [ALL] y añade solo las capabilities mínimas necesarias.",
                            format!("{file}:{line_no} → cap_add {capability}"),
                            "CWE-250",
                            "CORE-CHECK-002",
                            "native-network/container",
                        )
                        .at_file(file.to_string(), Some(line_no)),
                    );
                }
                continue;
            }
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("privileged:") && lower.contains("true") {
            findings.push(
                network_finding(
                    "container",
                    "Contenedor privilegiado en docker-compose",
                    "HIGH",
                    "confirmed",
                    "Un servicio declara privileged: true; el contenedor tiene casi todos los privilegios del host y puede montar dispositivos o escapar.",
                    "Elimina privileged: true, usa cap_drop ALL y añade solo capabilities mínimas; restringe dispositivos y montajes.",
                    format!("{file}:{line_no} → privileged: true"),
                    "CWE-250",
                    "CORE-CHECK-002",
                    "native-network/container",
                )
                .at_file(file.to_string(), Some(line_no)),
            );
        } else if (lower.starts_with("network_mode:") && lower.contains("host"))
            || (lower.starts_with("pid:") && lower.contains("host"))
            || (lower.starts_with("ipc:") && lower.contains("host"))
        {
            let key = if lower.starts_with("pid:") { "pid" } else if lower.starts_with("ipc:") { "ipc" } else { "network_mode" };
            findings.push(
                network_finding(
                    "container",
                    format!("Contenedor comparte namespace del host ({key}: host)"),
                    if key == "network_mode" { "MEDIUM" } else { "HIGH" },
                    "confirmed",
                    format!("docker-compose configura {key}: host; el contenedor comparte el namespace del host y reduce el aislamiento."),
                    "Elimina network_mode/pid/ipc host; publica solo los puertos necesarios y usa namespaces aislados.",
                    format!("{file}:{line_no} → {key}: host"),
                    "CWE-250",
                    "CORE-CHECK-002",
                    "native-network/container",
                )
                .at_file(file.to_string(), Some(line_no)),
            );
        }
        if lower.contains("docker.sock") {
            findings.push(
                network_finding(
                    "docker",
                    "Socket Docker montado en contenedor",
                    "CRITICAL",
                    "confirmed",
                    "docker-compose monta /var/run/docker.sock dentro de un contenedor; el proceso puede controlar el daemon Docker del host y escalar a root.",
                    "No montes docker.sock en contenedores de aplicación; si es imprescindible, usa un proxy restringido por API y usuario sin privilegios.",
                    format!("{file}:{line_no} → volumen con docker.sock"),
                    "CWE-250",
                    "CORE-CHECK-002",
                    "native-network/docker",
                )
                .at_file(file.to_string(), Some(line_no)),
            );
        }
        if lower.starts_with("user:") {
            let value = lower.trim_start_matches("user:").trim().trim_matches(['"', '\'']);
            if value == "root" || value == "0" || value.starts_with("root:") || value.starts_with("0:") {
                findings.push(
                    network_finding(
                        "container",
                        "Contenedor configurado con usuario root",
                        "HIGH",
                        "confirmed",
                        "docker-compose define user: root/0 para un servicio; el proceso corre con privilegios de root dentro del contenedor.",
                        "Configura user con un UID no root y ajusta permisos de volúmenes/aplicación.",
                        format!("{file}:{line_no} → user: {value}"),
                        "CWE-250",
                        "CORE-CHECK-002",
                        "native-network/container",
                    )
                    .at_file(file.to_string(), Some(line_no)),
                );
            }
        }
        if lower.contains("seccomp:unconfined") || lower.contains("apparmor:unconfined") || lower.contains("seccomp=unconfined") || lower.contains("apparmor=unconfined") {
            findings.push(
                network_finding(
                    "container",
                    "Perfil de seguridad desactivado en contenedor (seccomp/AppArmor unconfined)",
                    "HIGH",
                    "confirmed",
                    "docker-compose desactiva seccomp o AppArmor (unconfined), reduciendo el aislamiento del contenedor frente a syscalls peligrosas.",
                    "Elimina unconfined y usa los perfiles por defecto o perfiles personalizados restrictivos.",
                    format!("{file}:{line_no} → {trimmed}"),
                    "CWE-250",
                    "CORE-CHECK-002",
                    "native-network/container",
                )
                .at_file(file.to_string(), Some(line_no)),
            );
        }
        if lower.starts_with("cap_add:") {
            let inline = trimmed.split_once(':').map(|(_, value)| value.trim()).unwrap_or("");
            let inline_clean = inline.trim_start_matches('[').trim_end_matches(']');
            for capability in inline_clean.split(',') {
                let capability = capability.trim().trim_matches(['"', '\'']).to_ascii_uppercase();
                if matches!(
                    capability.as_str(),
                    "ALL" | "SYS_ADMIN" | "NET_ADMIN" | "SYS_PTRACE" | "DAC_READ_SEARCH" | "SYS_MODULE"
                ) {
                    let critical = matches!(capability.as_str(), "ALL" | "SYS_ADMIN" | "SYS_MODULE");
                    findings.push(
                        network_finding(
                            "container",
                            format!("Capability peligrosa añadida en contenedor ({capability})"),
                            if critical { "CRITICAL" } else { "HIGH" },
                            "confirmed",
                            format!("docker-compose añade la capability {capability} en cap_add; amplía privilegios dentro del host."),
                            "Usa cap_drop: [ALL] y añade solo capabilities mínimas necesarias.",
                            format!("{file}:{line_no} → cap_add {capability}"),
                            "CWE-250",
                            "CORE-CHECK-002",
                            "native-network/container",
                        )
                        .at_file(file.to_string(), Some(line_no)),
                    );
                }
            }
            if inline_clean.is_empty() {
                cap_indent = Some(indent);
            }
        }
        if lower.contains("2375") && (lower.starts_with("-") || lower.contains("published") || lower.contains("docker_host") || lower.contains("port")) {
            let title = if lower.contains("docker_host") {
                "DOCKER_HOST expone API Docker sin TLS (2375)"
            } else {
                "Puerto 2375 (Docker API sin TLS) publicado en docker-compose"
            };
            findings.push(
                network_finding(
                    "docker",
                    title,
                    "HIGH",
                    "confirmed",
                    "docker-compose publica o configura el puerto 2375/tcp de Docker API sin cifrar, permitiendo administrar el daemon desde la red.",
                    "No publiques 2375; usa el socket local con permisos restringidos o TLS mutuo en 2376 con autenticación de cliente.",
                    format!("{file}:{line_no} → {trimmed}"),
                    "CWE-306",
                    "CORE-CHECK-002",
                    "native-network/docker",
                )
                .at_file(file.to_string(), Some(line_no)),
            );
        }
        if lower.starts_with("image:") {
            let image = trimmed
                .split_once(':')
                .map(|(_, value)| value.trim().trim_matches(['"', '\'']))
                .unwrap_or("");
            if !image.is_empty() {
                if let Some(finding) = image_findings(file, line_no, image, eol) {
                    findings.push(finding);
                }
            }
        }
    }
    (findings, 1)
}

fn audit_containers(root: &Path) -> (Vec<NativeFinding>, Vec<String>) {
    let (eol_version, eol) = load_eol_entries();
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let files = walk_repo_files(root, 20_000);
    let mut dockerfiles = 0usize;
    let mut compose_files = 0usize;
    let mut env_files = 0usize;
    for path in &files {
        let rel = relative_path(root, path).replace('\\', "/");
        let name = path.file_name().map(|value| value.to_string_lossy().to_string()).unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        let is_dockerfile = lower == "dockerfile" || lower.starts_with("dockerfile.") || lower.ends_with(".dockerfile");
        let is_compose = (lower.starts_with("docker-compose") || lower.starts_with("compose.") || lower == "compose.yml" || lower == "compose.yaml")
            && (lower.ends_with(".yml") || lower.ends_with(".yaml"));
        let is_env = lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env");
        if !(is_dockerfile || is_compose || is_env) {
            continue;
        }
        let Some(content) = read_text_limited(path, MAX_TEXT_BYTES) else {
            continue;
        };
        if is_dockerfile {
            dockerfiles += 1;
            let (mut found, _) = dockerfile_findings(&rel, &content, &eol);
            findings.append(&mut found);
        } else if is_compose {
            compose_files += 1;
            let (mut found, _) = compose_findings(&rel, &content, &eol);
            findings.append(&mut found);
        } else if is_env {
            env_files += 1;
            for (index, line) in content.lines().enumerate() {
                let lower_line = line.trim().to_ascii_lowercase();
                if lower_line.starts_with("docker_host=") && lower_line.contains("2375") {
                    findings.push(
                        network_finding(
                            "docker",
                            "DOCKER_HOST expone la API Docker sin TLS (2375)",
                            "HIGH",
                            "confirmed",
                            "Un archivo de entorno configura DOCKER_HOST apuntando al puerto 2375 sin TLS; los clientes Docker podrían administrar el daemon sin cifrado.",
                            "No uses DOCKER_HOST en 2375; usa el socket local con permisos restringidos o TLS mutuo en 2376.",
                            format!("{rel}:{} → DOCKER_HOST ... 2375", index + 1),
                            "CWE-306",
                            "CORE-CHECK-002",
                            "native-network/docker",
                        )
                        .at_file(rel.clone(), Some(index + 1)),
                    );
                }
            }
        }
    }
    if dockerfiles > 0 || compose_files > 0 || env_files > 0 {
        observations.push(format!(
            "Contenedores/Docker: {} Dockerfile(s), {} compose(s) y {} archivo(s) .env auditados en solo lectura (base EOL {eol_version}, {} imagen(es)).",
            dockerfiles, compose_files, env_files, eol.len()
        ));
    } else {
        observations.push("Contenedores/Docker: sin Dockerfile, docker-compose ni .env que auditar.".to_string());
    }
    (findings, observations)
}

// ---------------------------------------------------------------------------
// API publica
// ---------------------------------------------------------------------------

pub fn assess(
    target: Option<&str>,
    repo: Option<&Path>,
    options: &NetworkOptions,
) -> Result<NetworkOutcome, String> {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let timeout_ms = options.timeout_ms.unwrap_or(600).clamp(200, 3000);
    let timeout = Duration::from_millis(timeout_ms);
    let host = options
        .host
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| host_from_target(target));

    let mut scanned_ports = 0usize;
    let mut open_ports = 0usize;
    let mut host_summary = String::new();
    if let Some(raw_host) = host {
        let host = validate_host(&raw_host)?;
        let mut ports: Vec<u16> = options
            .ports
            .iter()
            .copied()
            .filter(|port| *port > 0)
            .collect();
        if ports.is_empty() {
            ports = DEFAULT_PORTS.to_vec();
        }
        let mut seen: HashSet<u16> = HashSet::new();
        ports.retain(|port| seen.insert(*port));
        let truncated_ports = ports.len() > MAX_PORTS;
        if truncated_ports {
            ports.truncate(MAX_PORTS);
        }
        if target.is_some() {
            let _ = web::validate_url(target.unwrap_or(""));
        }
        let (mut net_findings, mut net_obs, open, total) = scan_network_host(&host, &ports, timeout, target)?;
        findings.append(&mut net_findings);
        observations.append(&mut net_obs);
        if truncated_ports {
            observations.push(format!("Escaneo de puertos limitado a {MAX_PORTS} puertos."));
        }
        scanned_ports = total;
        open_ports = open;
        host_summary = format!("{host} ({open}/{total} puertos abiertos)");
    } else if target.is_some() || repo.is_some() {
        observations.push("Sin host para escaneo TCP/TLS (indica host en la configuración o una URL objetivo).".to_string());
    }

    let mut container_findings = 0usize;
    if let Some(root) = repo {
        let (mut cf, mut co) = audit_containers(root);
        container_findings = cf.len();
        findings.append(&mut cf);
        observations.append(&mut co);
    }

    let summary = if scanned_ports > 0 {
        format!(
            "Red/TLS/contenedores: {host_summary}; {} hallazgo(s) en total ({} de contenedores).",
            findings.len(),
            container_findings
        )
    } else {
        format!(
            "Red/TLS/contenedores: sin escaneo de red; {} hallazgo(s) de contenedores en el repositorio.",
            container_findings
        )
    };
    observations.push(format!(
        "Resumen red/TLS/contenedores: {} puerto(s) probado(s), {} abierto(s), {} hallazgo(s).",
        scanned_ports, open_ports, findings.len()
    ));

    Ok(NetworkOutcome {
        findings,
        observations,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ServerConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::fs;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};

    fn temp_repo(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("harness-network-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_rel(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn titles(outcome: &NetworkOutcome) -> Vec<String> {
        outcome.findings.iter().map(|finding| finding.title.clone()).collect()
    }

    #[test]
    fn audita_dockerfile_compose_e_imagenes_eol() {
        let dir = temp_repo("containers");
        write_rel(
            &dir,
            "Dockerfile",
            "FROM node:14-alpine\nWORKDIR /app\nCOPY . .\nRUN npm install\nEXPOSE 3000\n",
        );
        write_rel(&dir, "Dockerfile.safe", "FROM node:22.11-bookworm-slim AS build\nRUN npm ci\nFROM node:22.11-bookworm-slim\nUSER node\nCMD [\"node\",\"server.js\"]\n");
        write_rel(
            &dir,
            "docker-compose.yml",
            "services:\n  app:\n    image: python:3.8-slim\n    privileged: true\n    user: root\n    network_mode: host\n    pid: host\n    cap_add:\n      - SYS_ADMIN\n      - NET_ADMIN\n    security_opt:\n      - seccomp:unconfined\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    ports:\n      - \"2375:2375\"\n    environment:\n      DOCKER_HOST: tcp://0.0.0.0:2375\n  cache:\n    image: redis:latest\n",
        );
        write_rel(&dir, ".env", "DOCKER_HOST=tcp://0.0.0.0:2375\n");
        let (findings, observations) = audit_containers(&dir);
        let titles: Vec<&str> = findings.iter().map(|finding| finding.title.as_str()).collect();
        for needle in [
            "Imagen base EOL o sin soporte (node:14-alpine)",
            "Imagen base EOL o sin soporte (python:3.8-slim)",
            "Imagen de contenedor sin versión fija (redis:latest)",
            "Dockerfile sin instrucción USER",
            "Contenedor privilegiado en docker-compose",
            "Contenedor configurado con usuario root",
            "Contenedor comparte namespace del host (network_mode: host)",
            "Contenedor comparte namespace del host (pid: host)",
            "Capability peligrosa añadida en contenedor (SYS_ADMIN)",
            "Capability peligrosa añadida en contenedor (NET_ADMIN)",
            "Perfil de seguridad desactivado en contenedor",
            "Socket Docker montado en contenedor",
            "Puerto 2375 (Docker API sin TLS) publicado en docker-compose",
            "DOCKER_HOST expone API Docker sin TLS (2375)",
        ] {
            assert!(titles.iter().any(|title| title.contains(needle)), "falta '{needle}': {titles:?}");
        }
        // Dockerfile.safe y imagenes fijadas no deben generar hallazgos propios.
        assert!(!findings.iter().any(|finding| finding.file.as_deref() == Some("Dockerfile.safe")));
        assert!(!findings.iter().any(|finding| finding.evidence.as_deref().unwrap_or("").contains("node:22.11")));
        assert!(observations.iter().any(|line| line.contains("Dockerfile(s)") && line.contains("compose(s)")));
        assert!(findings.iter().all(|finding| finding.module == "network"));

        // Repo limpio: sin dockerfiles no hay hallazgos de contenedores.
        let clean = temp_repo("containers-clean");
        write_rel(&clean, "README.md", "# limpio\n");
        let (clean_findings, clean_obs) = audit_containers(&clean);
        assert!(clean_findings.is_empty(), "{clean_findings:?}");
        assert!(clean_obs.iter().any(|line| line.contains("sin Dockerfile")));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&clean);
    }

    fn spawn_ephemeral_server<F>(handler: F) -> (u16, Arc<AtomicBool>, JoinHandle<()>)
    where
        F: Fn(TcpStream) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let handler = Arc::new(handler);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_clone.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let handler = handler.clone();
                    thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
                        handler(stream);
                    });
                }
            }
        });
        (port, stop, handle)
    }

    fn stop_server(port: u16, stop: Arc<AtomicBool>, handle: JoinHandle<()>) {
        stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", port));
        let _ = handle.join();
    }

    #[test]
    fn sondas_de_servicios_detectan_redis_postgres_mysql_docker_y_elasticsearch() {
        let timeout = Duration::from_millis(800);
        let ips = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))];

        // Redis sin autenticación (+PONG)
        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"+PONG\r\n");
        });
        let (findings, _) = inspect_redis("127.0.0.1", &ips, port, timeout);
        assert!(findings.iter().any(|finding| finding.title.contains("Redis expuesto sin autenticación") && finding.severity == "CRITICAL"));
        stop_server(port, stop, handle);

        // Redis con autenticación (-NOAUTH)
        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"-NOAUTH Authentication required.\r\n");
        });
        let (findings, _) = inspect_redis("127.0.0.1", &ips, port, timeout);
        assert!(findings.iter().any(|finding| finding.title.contains("Redis expuesto con autenticación")));
        stop_server(port, stop, handle);

        // PostgreSQL sin TLS (N al SSLRequest)
        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let mut buf = [0u8; 8];
            let _ = stream.read_exact(&mut buf);
            let _ = stream.write_all(b"N");
        });
        let (findings, _) = inspect_postgres("127.0.0.1", &ips, port, timeout);
        assert!(findings.iter().any(|finding| finding.title.contains("PostgreSQL accesible")));
        assert!(findings.iter().any(|finding| finding.title.contains("PostgreSQL sin TLS") && finding.severity == "HIGH"));
        stop_server(port, stop, handle);

        // PostgreSQL con TLS (S)
        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let mut buf = [0u8; 8];
            let _ = stream.read_exact(&mut buf);
            let _ = stream.write_all(b"S");
        });
        let (findings, obs) = inspect_postgres("127.0.0.1", &ips, port, timeout);
        assert!(!findings.iter().any(|finding| finding.title.contains("sin TLS")));
        assert!(obs.iter().any(|line| line.contains("acepta SSLRequest")));
        stop_server(port, stop, handle);

        // MySQL 5.7 antiguo
        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let banner = b"\x4a\x00\x00\x00\x0a5.7.44-log\x00\x01\x00\x00\x00";
            let _ = stream.write_all(banner);
        });
        let (findings, obs) = inspect_mysql("127.0.0.1", &ips, port, timeout);
        assert!(findings.iter().any(|finding| finding.title.contains("Servicio MySQL/MariaDB accesible")));
        assert!(findings.iter().any(|finding| finding.title.contains("Versión MySQL/MariaDB antigua")));
        assert!(obs.iter().any(|line| line.contains("5.7.44")));
        stop_server(port, stop, handle);

        // Docker API sin TLS
        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"Version\":\"24.0.7\",\"ApiVersion\":\"1.43\"}");
        });
        let (findings, _) = inspect_docker_plain("127.0.0.1", &ips, port, timeout);
        assert!(findings.iter().any(|finding| finding.title.contains("API Docker expuesta sin TLS") && finding.severity == "CRITICAL"));
        stop_server(port, stop, handle);

        // Elasticsearch sin autenticación
        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"cluster_name\":\"demo\",\"version\":{\"number\":\"8.1.0\",\"lucene_version\":\"9.0.0\"}}");
        });
        let (findings, _) = inspect_elasticsearch("127.0.0.1", &ips, port, timeout);
        assert!(findings.iter().any(|finding| finding.title.contains("Elasticsearch accesible sin autenticación") && finding.severity == "HIGH"));
        stop_server(port, stop, handle);
    }

    #[test]
    #[allow(deprecated)]
    fn inspecciona_tls_local_y_evalua_certificado() {
        let cert_der = include_bytes!("../testdata/tls/cert.der").to_vec();
        let key_der = include_bytes!("../testdata/tls/key.der").to_vec();
        let provider = Arc::new(ring::default_provider());
        let cert = CertificateDer::from(cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.clone()));
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("config TLS");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS");
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let config = Arc::new(config);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_clone.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let config = config.clone();
                    thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(1200)));
                        if let Ok(connection) = rustls::ServerConnection::new(config) {
                            let mut tls = StreamOwned::new(connection, stream);
                            while tls.conn.is_handshaking() {
                                if tls.conn.complete_io(&mut tls.sock).is_err() {
                                    break;
                                }
                            }
                            let _ = tls.conn.send_close_notify();
                            let _ = tls.conn.complete_io(&mut tls.sock);
                        }
                    });
                }
            }
        });
        let timeout = Duration::from_millis(1500);
        let ips = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))];
        let (findings, observations) = inspect_tls("127.0.0.1", &ips, port, timeout);
        let titles: Vec<&str> = findings.iter().map(|finding| finding.title.as_str()).collect();
        assert!(titles.iter().any(|title| title.contains("Certificado TLS autofirmado")), "{titles:?}");
        assert!(titles.iter().any(|title| title.contains("TLS 1.2 habilitado")), "{titles:?}");
        assert!(titles.iter().any(|title| title.contains("Validez excesiva")), "{titles:?}");
        assert!(!titles.iter().any(|title| title.contains("no coincide con el host")), "{titles:?}");
        assert!(observations.iter().any(|line| line.contains("TLS 1.3") && line.contains("TLS 1.2")), "{observations:?}");
        assert!(
            observations
                .iter()
                .any(|line| line.contains(&format!("TLS 127.0.0.1:{port}: versiones TLS 1.3, TLS 1.2"))),
            "{observations:?}"
        );
        stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", port));
        let _ = handle.join();

        assert!(signature_is_weak("1.2.840.113549.1.1.5"));
        assert!(signature_is_weak("1.2.840.113549.1.1.4"));
        assert!(!signature_is_weak("1.2.840.113549.1.1.11"));
        assert!(hostname_matches("127.0.0.1", Some("localhost"), &["localhost".into()], &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]));
        assert!(!hostname_matches("app.example.com", Some("other.example.com"), &["other.example.com".into()], &[]));
        assert!(hostname_matches("api.example.com", None, &["*.example.com".into()], &[]));
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
    }

    #[test]
    fn valida_hosts_y_escanea_servicio_en_puerto_efimero() {
        assert!(validate_host("169.254.169.254").is_err());
        assert!(validate_host("metadata.google.internal").is_err());
        assert!(validate_host("127.0.0.1").is_ok());
        assert!(validate_host("localhost").is_ok());
        assert!(validate_host("http://x").is_err());

        let (port, stop, handle) = spawn_ephemeral_server(|mut stream| {
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n");
        });
        let outcome = assess(
            None,
            None,
            &NetworkOptions {
                host: Some("127.0.0.1".to_string()),
                ports: vec![port],
                timeout_ms: Some(500),
            },
        )
        .expect("assess puerto efimero");
        assert_eq!(outcome.findings.len(), 0, "{:?}", titles(&outcome));
        assert!(outcome.observations.iter().any(|line| line.contains(&format!("Puerto {port}/tcp abierto"))));
        assert!(outcome.observations.iter().any(|line| line.contains("Escaneo TCP connect")));
        stop_server(port, stop, handle);
    }
}
