//! Блокирующий HTTP/3-клиент поверх `neqo_http3::Http3Client`.
//!
//! Архитектура: один запрос = одно соединение (как `curl` без keep-alive).
//! Цикл: события → вывод (отправка датаграмм) → ожидание ввода
//! (readable или таймер из `Output::Callback`).

use std::{
    cell::RefCell,
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    rc::Rc,
    time::{Duration, Instant},
};

use neqo_common::{event::Provider as _, Datagram, Header, Tos};
use neqo_http3::{Http3Client, Http3ClientEvent, Http3Parameters, Http3State, Priority};
use neqo_transport::{
    Connection, ConnectionParameters, EmptyConnectionIdGenerator, Output, StreamType,
};

use crate::{
    cert_verify, parse_url, resolve, trust_init, CertificateVerification, ClientConfig, H3Error,
    HttpHeader, HttpResponse, ParsedUrl,
};

/// Буфер чтения тела ответа.
const READ_BUF: usize = 64 * 1024;
/// Буфер приёма UDP-датаграммы.
const RECV_BUF: usize = 65_535;

/// HTTP/3-клиент с блокирующим API.
///
/// Один `fetch` = отдельное QUIC-соединение: рукопожатие, запрос, чтение
/// ответа до конца, закрытие с кодом 0x100 (H3 NO_ERROR).
#[derive(Debug, uniffi::Object)]
pub struct H3Client {
    config: ClientConfig,
}

#[uniffi::export]
impl H3Client {
    /// Создать клиент с настройками `config` (None — значения по умолчанию).
    ///
    /// NSS инициализируется при первом создании и остаётся на весь процесс.
    #[uniffi::constructor]
    pub fn new(config: Option<ClientConfig>) -> Result<Self, H3Error> {
        trust_init::init_with_trust()?;
        Ok(Self {
            config: config.unwrap_or_default(),
        })
    }

    /// Выполнить блокирующий HTTP/3-запрос.
    ///
    /// * `method` — GET/POST/... (CONNECT не поддерживается).
    /// * `url` — полный URL `https://host[:port]/path[?query]`.
    /// * `headers` — дополнительные заголовки (без host/content-length — neqo
    ///   добавляет псевдо-заголовки сам).
    /// * `body` — тело запроса (для GET — пустое).
    pub fn fetch(
        &self,
        method: String,
        url: String,
        headers: Vec<HttpHeader>,
        body: Vec<u8>,
    ) -> Result<HttpResponse, H3Error> {
        let parsed = parse_url(&url)?;
        if method.eq_ignore_ascii_case("connect") {
            return Err(H3Error::InvalidUrl {
                reason: "CONNECT method is not supported by this blocking API".into(),
            });
        }
        fetch_once(&self.config, &method, &parsed, &headers, &body)
    }

    /// Версия крейта.
    pub fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_owned()
    }
}

/// Фаза соединения в течение запроса.
#[derive(Debug, PartialEq)]
enum Phase {
    /// Рукопожатие; флаг — отправлен ли уже fetch (0-RTT случай).
    Handshake,
    /// Соединение установлено.
    Connected,
}

/// Состояние одного запроса, накапливаемое из событий.
struct RequestState {
    stream_id: Option<neqo_transport::StreamId>,
    status: Option<u16>,
    headers: Vec<HttpHeader>,
    body: Vec<u8>,
    request_body_offset: usize,
    request_send_closed: bool,
    got_fin: bool,
}

/// Один полный цикл запроса.
fn fetch_once(
    config: &ClientConfig,
    method: &str,
    url: &ParsedUrl,
    req_headers: &[HttpHeader],
    req_body: &[u8],
) -> Result<HttpResponse, H3Error> {
    let start = Instant::now();
    let request_deadline = start + Duration::from_millis(u64::from(config.request_timeout_ms));

    // --- DNS + UDP ---
    // ToSocketAddrs is synchronous: the request deadline can only be checked
    // again after the resolver returns.
    let remote = resolve(&url.host, url.port)?;
    if Instant::now() >= request_deadline {
        return Err(H3Error::Timeout {
            ms: u64::from(config.request_timeout_ms),
        });
    }
    let any_local: SocketAddr = if remote.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let socket = UdpSocket::bind(any_local).map_err(io_err)?;
    let local = socket.local_addr().map_err(io_err)?;

    // --- Соединение neqo (ALPN h3; qpack без dynamic table — проще и надёжнее) ---
    let conn_params = ConnectionParameters::default()
        .max_streams(StreamType::BiDi, 4)
        .idle_timeout(Duration::from_millis(
            u64::from(config.request_timeout_ms).max(30_000),
        ));
    let conn = Connection::new_client(
        url.host.clone(),
        &["h3"],
        Rc::new(RefCell::new(EmptyConnectionIdGenerator::default())),
        local,
        remote,
        conn_params.clone(),
        Instant::now(),
    )
    .map_err(transport_err)?;
    let quic_version = conn.version().wire_version();

    let h3_params = Http3Parameters::default()
        .max_table_size_encoder(0)
        .max_table_size_decoder(0)
        .max_blocked_streams(0)
        .connection_parameters(conn_params);
    let mut client = Http3Client::new_with_conn(conn, h3_params);
    let connect_deadline =
        Instant::now() + Duration::from_millis(u64::from(config.connect_timeout_ms));

    let mut phase = Phase::Handshake;
    let mut st = RequestState {
        stream_id: None,
        status: None,
        headers: Vec::new(),
        body: Vec::new(),
        request_body_offset: 0,
        request_send_closed: false,
        got_fin: false,
    };

    // ================== ГЛАВНЫЙ ЦИКЛ ==================
    while !st.got_fin {
        let now = Instant::now();
        if now >= request_deadline {
            return Err(H3Error::Timeout {
                ms: u64::from(config.request_timeout_ms),
            });
        }
        if phase == Phase::Handshake && now >= connect_deadline {
            return Err(H3Error::Connect {
                reason: "handshake timeout".into(),
            });
        }

        // --- 1. События ---
        while let Some(event) = client.next_event() {
            match event {
                Http3ClientEvent::AuthenticationNeeded => {
                    handle_authentication(config, &mut client, &url.host)?;
                }
                Http3ClientEvent::StateChange(Http3State::Connected) => {
                    phase = Phase::Connected;
                }
                Http3ClientEvent::StateChange(Http3State::Closing(reason)) => {
                    if !st.got_fin {
                        return Err(H3Error::ConnectionClosed {
                            reason: format!("{reason:?}"),
                        });
                    }
                }
                Http3ClientEvent::StateChange(Http3State::Closed(reason)) => {
                    return Err(closed_err(&reason));
                }
                Http3ClientEvent::StateChange(_) => {}
                Http3ClientEvent::HeaderReady {
                    stream_id,
                    headers,
                    interim,
                    fin,
                } => {
                    if Some(stream_id) == st.stream_id && !interim {
                        st.status = status_from_headers(&headers)
                            .filter(|status| (200..=599).contains(status));
                        if st.status.is_none() {
                            return Err(H3Error::Protocol {
                                code: 0,
                                reason: "final response is missing a valid :status header".into(),
                            });
                        }
                        st.headers = to_http_headers(&headers);
                        if fin {
                            st.got_fin = true;
                        }
                    }
                }
                Http3ClientEvent::DataReadable { stream_id } => {
                    if Some(stream_id) == st.stream_id {
                        read_body_chunk(&mut client, &mut st, stream_id, config)?;
                    }
                }
                Http3ClientEvent::DataWritable { stream_id } => {
                    if Some(stream_id) == st.stream_id {
                        send_request_body(&mut client, &mut st, req_body)?;
                    }
                }
                Http3ClientEvent::Reset {
                    stream_id,
                    error,
                    local,
                } => {
                    if Some(stream_id) == st.stream_id {
                        return Err(H3Error::Protocol {
                            code: error,
                            reason: if local {
                                "stream reset (local)".into()
                            } else {
                                "stream reset by peer".into()
                            },
                        });
                    }
                }
                Http3ClientEvent::StopSending { stream_id, error } => {
                    if Some(stream_id) == st.stream_id {
                        return Err(H3Error::Protocol {
                            code: error,
                            reason: "STOP_SENDING from peer".into(),
                        });
                    }
                }
                Http3ClientEvent::RequestsCreatable => {
                    if phase == Phase::Connected {
                        send_fetch(&mut client, &mut st, method, url, req_headers)?;
                    }
                }
                Http3ClientEvent::ZeroRttRejected
                | Http3ClientEvent::ResumptionToken(_)
                | Http3ClientEvent::GoawayReceived
                | Http3ClientEvent::EchFallbackAuthenticationNeeded { .. } => {}
                _ => {}
            }
        }

        // --- 2. Отправка fetch, если соединение готово, но ещё не отправили ---
        if phase == Phase::Connected && st.stream_id.is_none() {
            send_fetch(&mut client, &mut st, method, url, req_headers)?;
        }
        // --- 3. Вывод: слать датаграммы, пока клиент их выдаёт ---
        let mut wait_timer = None;
        loop {
            match client.process_output(Instant::now()) {
                Output::None => {
                    // Соединение закрыто; ответ мог быть уже прочитан (fin).
                    if !st.got_fin {
                        return Err(H3Error::ConnectionClosed {
                            reason: "connection terminated by peer".into(),
                        });
                    }
                    break;
                }
                Output::Datagram(dg) => {
                    socket.send_to(&dg, dg.destination()).map_err(io_err)?;
                }
                Output::Callback(d) => {
                    wait_timer = Some(d);
                    break;
                }
            }
        }

        // --- 4. Ожидание ввода (readable или таймер) ---
        if let Some(d) = wait_timer {
            let hard_deadline = if phase == Phase::Handshake {
                connect_deadline.min(request_deadline)
            } else {
                request_deadline
            };
            wait_input(&socket, &mut client, local, remote, d, hard_deadline)?;
        }
        // The next loop iteration checks the relevant deadline before doing
        // more work, including when wait_input returned at a deadline.
    }

    let status = st.status.ok_or_else(|| H3Error::Protocol {
        code: 0,
        reason: "response completed without final response headers".into(),
    })?;
    let response = HttpResponse {
        status,
        headers: st.headers,
        body: st.body,
        quic_version,
    };

    // --- Закрытие: H3 NO_ERROR, короткий drain ---
    client.close(Instant::now(), 0x100, "done");
    let drain_until = Instant::now() + Duration::from_millis(150);
    while Instant::now() < drain_until {
        let timer = loop {
            match client.process_output(Instant::now()) {
                Output::None => return Ok(response),
                Output::Datagram(dg) => {
                    if socket.send_to(&dg, dg.destination()).is_err() {
                        return Ok(response); // сокет мог уже закрыться
                    }
                }
                Output::Callback(d) => break Some(d),
            }
        };
        match timer {
            Some(d) if d <= drain_until.saturating_duration_since(Instant::now()) => {
                wait_input(&socket, &mut client, local, remote, d, drain_until)?;
            }
            _ => return Ok(response), // таймер длиннее drain-окна — не ждём
        }
        while client.next_event().is_some() {} // события закрытия не важны
    }

    Ok(response)
}

/// Create the request stream and enqueue its headers.
fn send_fetch(
    client: &mut Http3Client,
    st: &mut RequestState,
    method: &str,
    url: &ParsedUrl,
    req_headers: &[HttpHeader],
) -> Result<(), H3Error> {
    // Keep the original authority: HTTP/3 :authority must include an
    // explicitly supplied non-default port (and IPv6 brackets).
    let target = ("https", url.authority.as_str(), url.path.as_str());
    let headers: Vec<Header> = std::iter::once(Header::new("user-agent", "bangboo-net/0.1"))
        .chain(to_neqo_headers(req_headers))
        .collect();
    let sid = client
        .fetch(
            Instant::now(),
            method,
            &target,
            &headers,
            Priority::default(),
        )
        .map_err(h3_err)?;
    st.stream_id = Some(sid);
    Ok(())
}

/// Convert public request headers to neqo headers.
///
/// HTTP/3 requires lowercase field names. Normalize here because
/// neqo_common::Header::new intentionally preserves the supplied name.
fn to_neqo_headers(headers: &[HttpHeader]) -> Vec<Header> {
    headers
        .iter()
        .map(|header| Header::new(header.name.to_ascii_lowercase(), header.value.clone()))
        .collect()
}

/// Send as much of the request body as neqo currently permits.
///
/// A zero-byte write means that QUIC flow control currently blocks the stream.
/// In that case the event loop must continue processing input/output; neqo will
/// emit DataWritable when the stream can accept more data.
fn send_request_body(
    client: &mut Http3Client,
    st: &mut RequestState,
    req_body: &[u8],
) -> Result<(), H3Error> {
    if st.request_send_closed {
        return Ok(());
    }
    let Some(stream_id) = st.stream_id else {
        return Ok(());
    };

    while st.request_body_offset < req_body.len() {
        let sent = client
            .send_data(
                stream_id,
                &req_body[st.request_body_offset..],
                Instant::now(),
            )
            .map_err(h3_err)?;
        if sent == 0 {
            return Ok(());
        }
        st.request_body_offset += sent;
    }

    client
        .stream_close_send(stream_id, Instant::now())
        .map_err(h3_err)?;
    st.request_send_closed = true;
    Ok(())
}

/// Чтение доступных данных тела ответа.
fn read_body_chunk(
    client: &mut Http3Client,
    st: &mut RequestState,
    stream_id: neqo_transport::StreamId,
    config: &ClientConfig,
) -> Result<(), H3Error> {
    loop {
        let mut buf = [0u8; READ_BUF];
        match client.read_data(Instant::now(), stream_id, &mut buf) {
            Ok((0, false)) => return Ok(()), // пока нечего читать
            Ok((0, true)) => {
                st.got_fin = true;
                return Ok(());
            }
            Ok((n, fin)) => {
                let new_len = st.body.len() + n;
                if config.max_response_bytes != 0 && new_len as u64 > config.max_response_bytes {
                    return Err(H3Error::TooLarge {
                        size: new_len as u64,
                        max: config.max_response_bytes,
                    });
                }
                st.body.extend_from_slice(&buf[..n]);
                if fin {
                    st.got_fin = true;
                    return Ok(());
                }
            }
            Err(e) => return Err(h3_err(e)),
        }
    }
}

/// Ожидание данных на сокете; всё пришедшее подаётся прямо в клиент.
///
/// Возвращает, когда: истёк таймер `timer`, появились данные (и они поданы),
/// либо истёк общий дедлайн.
fn wait_input(
    socket: &UdpSocket,
    client: &mut Http3Client,
    local: SocketAddr,
    remote: SocketAddr,
    timer: Duration,
    hard_deadline: Instant,
) -> Result<(), H3Error> {
    let timer_deadline = Instant::now() + (timer);
    loop {
        let now = Instant::now();
        if now >= timer_deadline || now >= hard_deadline {
            return Ok(());
        }
        let remain = timer_deadline
            .min(hard_deadline)
            .saturating_duration_since(now);
        socket.set_read_timeout(Some(remain)).map_err(io_err)?;

        let mut buf = [0u8; RECV_BUF];
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                if peer != remote {
                    continue; // чужой отправитель — игнор
                }
                let dgram = Datagram::new(remote, local, Tos::default(), &buf[..n]);
                client.process_input(dgram, Instant::now());
                return Ok(()); // обработка событий — в главном цикле
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Ok(()); // истёк read_timeout — вернуться в главный цикл
            }
            Err(e) => return Err(io_err(e)),
        }
    }
}

/// Обработка AuthenticationNeeded: верификация + ответ neqo.
fn handle_authentication(
    config: &ClientConfig,
    client: &mut Http3Client,
    hostname: &str,
) -> Result<(), H3Error> {
    let status = match config.verification {
        CertificateVerification::AcceptAll => nss::AuthenticationStatus::Ok,
        CertificateVerification::System => {
            let chain: Vec<Vec<u8>> = client
                .peer_certificate()
                .map(|info| info.into_iter().map(<[u8]>::to_vec).collect())
                .unwrap_or_default();
            match cert_verify::verify_chain(&chain, hostname) {
                cert_verify::VerifyOutcome::Ok => nss::AuthenticationStatus::Ok,
                cert_verify::VerifyOutcome::Fail(_status, code, reason) => {
                    return Err(H3Error::Tls { reason, code });
                }
            }
        }
    };
    client.authenticated(status, Instant::now());
    Ok(())
}

// ==== Конверсии/ошибки ====

fn status_from_headers(headers: &[Header]) -> Option<u16> {
    headers
        .iter()
        .find(|h| h.name() == ":status")
        .and_then(|h| std::str::from_utf8(h.value()).ok())
        .and_then(|s| s.parse().ok())
}

fn to_http_headers(headers: &[Header]) -> Vec<HttpHeader> {
    headers
        .iter()
        .filter(|h| !h.name().starts_with(':'))
        .map(|h| HttpHeader {
            name: h.name().to_owned(),
            value: h.value().to_vec(),
        })
        .collect()
}

fn io_err(e: std::io::Error) -> H3Error {
    H3Error::Io {
        reason: e.to_string(),
    }
}

fn transport_err(e: neqo_transport::Error) -> H3Error {
    H3Error::Protocol {
        code: e.code(),
        reason: e.to_string(),
    }
}

fn h3_err(e: neqo_http3::Error) -> H3Error {
    H3Error::Protocol {
        code: e.code(),
        reason: e.to_string(),
    }
}

fn closed_err(reason: &neqo_transport::CloseReason) -> H3Error {
    match reason {
        neqo_transport::CloseReason::Transport(e) => transport_err(e.clone()),
        neqo_transport::CloseReason::Application(code) => H3Error::Protocol {
            code: *code,
            reason: "connection closed by peer with application error".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{to_neqo_headers, HttpHeader};

    #[test]
    fn request_header_names_are_lowercase() {
        let headers = vec![HttpHeader {
            name: "Content-Type".into(),
            value: b"application/json".to_vec(),
        }];
        let converted = to_neqo_headers(&headers);
        assert_eq!(converted[0].name(), "content-type");
        assert_eq!(converted[0].value(), b"application/json");
    }
}
