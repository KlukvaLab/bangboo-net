//! # Bangboo N.E.T.
//!
//! Крейт `bangboo-net` («Bangboo N.E.T.») — обёртка сетевого стека Firefox
//! для использования из других языков через UniFFI:
//! **neqo** (QUIC + HTTP/3) и **NSS** (TLS 1.3, верификация сертификатов).
//!
//! Блокирующий API: один вызов `H3Client::fetch()` = установка QUIC-соединения,
//! TLS-рукопожатие, HTTP/3-запрос, получение полного ответа и закрытие соединения.
//!
//! ## Сертификаты
//!
//! * [`CertificateVerification::System`] — верификация цепочки средствами NSS
//!   (`CERT_VerifyCertNow` + `CERT_VerifyCertName`); доверие — из корней ОС:
//!   `libnssckbi` заменяется на `p11-kit-trust.so`, то есть используются те же
//!   корни, что и у системных приложений (на Linux). На платформах, где ckbi
//!   не подменён, используются встроенные корни Mozilla.
//! * [`CertificateVerification::AcceptAll`] — принимать любой сертификат
//!   (аналог `curl -k`; только для тестов!).
//!
//! ## Пример (Rust)
//!
//! ```no_run
//! use bangboo_net::{CertificateVerification, ClientConfig, H3Client};
//!
//! # fn main() -> Result<(), bangboo_net::H3Error> {
//! let client = H3Client::new(Some(ClientConfig {
//!     verification: CertificateVerification::System,
//!     ..Default::default()
//! }))?;
//! let resp = client.fetch(
//!     "GET".into(),
//!     "https://quic.nginx.org/".into(),
//!     vec![],
//!     vec![], // тело запроса
//! )?;
//! println!("{} {}", resp.status, String::from_utf8_lossy(&resp.body));
//! # Ok(())
//! # }
//! ```

mod cert_verify;
mod client;
mod trust_init;

use std::net::ToSocketAddrs;

pub use client::H3Client;

uniffi::setup_scaffolding!();

/// Режим проверки TLS-сертификата сервера.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum CertificateVerification {
    /// NSS-верификация цепочки + hostname; корни доверия — хранилище ОС
    /// (через p11-kit/ckbi).
    #[default]
    System,
    /// Принимать любой сертификат. Эквивалент `curl -k`.
    /// Небезопасно: только для тестов.
    AcceptAll,
}

/// Заголовок HTTP (запроса или ответа).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct HttpHeader {
    /// Имя заголовка (например `content-type`); приводится к нижнему регистру.
    pub name: String,
    /// Значение заголовка (символы вне ASCII передаются как есть).
    pub value: Vec<u8>,
}

/// Полный HTTP-ответ на блокирующий запрос.
#[derive(Clone, Debug, uniffi::Record)]
pub struct HttpResponse {
    /// HTTP-статус (100..599); интерим-ответы (1xx) не возвращаются.
    pub status: u16,
    /// Заголовки финального ответа (без псевдо-заголовков).
    pub headers: Vec<HttpHeader>,
    /// Тело ответа целиком.
    pub body: Vec<u8>,
    /// Версия HTTP/3 (алгоритм QUIC), использованная для соединения.
    pub quic_version: u32,
}

/// Настройки клиента.
#[derive(Clone, Debug, uniffi::Record)]
pub struct ClientConfig {
    /// Режим верификации сертификата сервера.
    pub verification: CertificateVerification,
    /// Таймаут на установку соединения (TLS-рукопожатие). По умолчанию 15 с.
    pub connect_timeout_ms: u32,
    /// Таймаут на весь запрос (от начала до получения полного ответа). По умолчанию 60 с.
    pub request_timeout_ms: u32,
    /// Максимальный размер тела ответа; превышение — ошибка `TooLarge`.
    /// 0 = без ограничения. По умолчанию 64 МиБ.
    pub max_response_bytes: u64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            verification: CertificateVerification::System,
            connect_timeout_ms: 15_000,
            request_timeout_ms: 60_000,
            max_response_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Ошибка, возвращаемая наружу (в Kotlin — исключение).
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[non_exhaustive]
pub enum H3Error {
    /// URL не разобран (нет схемы/host, не https и т.п.).
    #[error("invalid URL: {reason}")]
    InvalidUrl {
        /// Описание проблемы.
        reason: String,
    },
    /// Не удалось разрешить имя хоста.
    #[error("DNS: {reason}")]
    Dns {
        /// Причина.
        reason: String,
    },
    /// TLS-верификация сертификата не пройдена.
    #[error("TLS certificate verification failed: {reason} (NSS code {code})")]
    Tls {
        /// Текстовая причина (например `CERT_EXPIRED`).
        reason: String,
        /// Код ошибки NSS (PRErrorCode, отрицательный).
        code: i32,
    },
    /// QUIC/TLS-рукопожатие не завершилось (таймаут соединения).
    #[error("connect: {reason}")]
    Connect {
        /// Причина (таймаут/отказ).
        reason: String,
    },
    /// Соединение закрыто до завершения запроса.
    #[error("connection closed: {reason}")]
    ConnectionClosed {
        /// Причина закрытия.
        reason: String,
    },
    /// Ошибка протокола HTTP/3 или QUIC.
    #[error("protocol error {code}: {reason}")]
    Protocol {
        /// Код ошибки QUIC/H3 (transport-код или H3-код 0x100+).
        code: u64,
        /// Описание.
        reason: String,
    },
    /// Ответ превысил `max_response_bytes`.
    #[error("response too large: {size} > {max}")]
    TooLarge {
        /// Фактический размер.
        size: u64,
        /// Лимит.
        max: u64,
    },
    /// Истёк таймаут всего запроса.
    #[error("request timeout after {ms} ms")]
    Timeout {
        /// Таймаут в мс.
        ms: u64,
    },
    /// Ошибка ввода-вывода UDP-сокета.
    #[error("I/O: {reason}")]
    Io {
        /// Причина.
        reason: String,
    },
    /// Внутренняя ошибка.
    #[error("internal: {reason}")]
    Internal {
        /// Причина.
        reason: String,
    },
}

/// Разобранный URL запроса.
#[derive(Debug, Clone)]
pub(crate) struct ParsedUrl {
    /// Схема (всегда `https` — проверено при разборе).
    #[allow(dead_code)]
    pub scheme: String,
    pub host: String,
    /// Original URI authority, including an explicitly supplied port.
    pub authority: String,
    pub port: u16,
    pub path: String,
}

/// Разбор URL вида `https://host[:port]/path?query`.
pub(crate) fn parse_url(url: &str) -> Result<ParsedUrl, H3Error> {
    let uri = http::Uri::try_from(url).map_err(|e| H3Error::InvalidUrl {
        reason: format!("{e}"),
    })?;
    let scheme = uri.scheme_str().ok_or_else(|| H3Error::InvalidUrl {
        reason: "missing scheme".into(),
    })?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(H3Error::InvalidUrl {
            reason: format!("scheme `{scheme}` not supported, only https (HTTP/3 runs over TLS)"),
        });
    }
    let authority = uri.authority().ok_or_else(|| H3Error::InvalidUrl {
        reason: "missing host".into(),
    })?;
    // `Authority::host()` retains brackets around IPv6 literals, while DNS
    // resolution and TLS SNI need the bare address.
    let authority_host = authority.host();
    let host = authority_host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(authority_host)
        .to_owned();
    let port = authority.port_u16().unwrap_or(443);
    let path = match uri.path_and_query() {
        Some(pq) => {
            let s = pq.as_str();
            if s.is_empty() {
                "/".to_owned()
            } else if s.starts_with('/') {
                s.to_owned()
            } else if s.starts_with('?') {
                format!("/{s}")
            } else {
                return Err(H3Error::InvalidUrl {
                    reason: "request target must be an absolute path".into(),
                });
            }
        }
        None => "/".to_owned(),
    };
    Ok(ParsedUrl {
        scheme: scheme.to_owned(),
        host,
        // Userinfo is not part of HTTP :authority; strip it just as neqo's
        // `RequestTarget` implementation does for `http::Uri`.
        authority: authority
            .as_str()
            .rsplit('@')
            .next()
            .unwrap_or_default()
            .to_owned(),
        port,
        path,
    })
}

/// Резолвинг хоста:port → первый адрес (как отдаёт ОС, без приоритезации).
pub(crate) fn resolve(host: &str, port: u16) -> Result<std::net::SocketAddr, H3Error> {
    let addrs = (host, port).to_socket_addrs().map_err(|e| H3Error::Dns {
        reason: format!("{e}"),
    })?;
    addrs.into_iter().next().ok_or_else(|| H3Error::Dns {
        reason: format!("no addresses for {host}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_urls() {
        let u = parse_url("https://example.com").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("example.com", 443, "/")
        );
        let u = parse_url("https://example.com:8443/a/b?x=1").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("example.com", 8443, "/a/b?x=1")
        );
        let u = parse_url("https://example.com?x=1").unwrap();
        assert_eq!(u.path, "/?x=1");
        assert_eq!(u.authority, "example.com");
        let u = parse_url("https://example.com:8443/a").unwrap();
        assert_eq!(u.authority, "example.com:8443");
        let u = parse_url("https://[::1]:8443/a").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.authority, "[::1]:8443");
        let u = parse_url("https://user:secret@example.com:8443/a").unwrap();
        assert_eq!(u.authority, "example.com:8443");
        assert!(parse_url("http://example.com").is_err());
        assert!(parse_url("example.com").is_err());
    }
}
