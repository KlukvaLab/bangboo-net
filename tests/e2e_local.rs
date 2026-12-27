//! Интеграционный e2e: neqo-bin HTTP/3 сервер + наш клиент.
//!
//! Сервер поднимается в отдельном процессе (`neqo-server` из workspace neqo),
//! самоподписанный сертификат — поэтому тест с верификацией ожидает ошибку
//! `Tls`, а с AcceptAll — успешный ответ.
//!
//! Запуск: cargo test --test e2e_local --ignored --release
//! (нужен собранный neqo-server в ../neqo/target/release/)

use bangboo_net::{CertificateVerification, ClientConfig, H3Client, H3Error};

/// Порт, на котором тестовый сервер слушает (задаётся при запуске).
const SERVER_PORT_ENV: &str = "BANGBOO_TEST_SERVER_PORT";

fn server_port() -> u16 {
    std::env::var(SERVER_PORT_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .expect("BANGBOO_TEST_SERVER_PORT must be set (run via scripts/e2e-local.sh)")
}

fn make_client(verification: CertificateVerification) -> H3Client {
    H3Client::new(Some(ClientConfig {
        verification,
        connect_timeout_ms: 5_000,
        request_timeout_ms: 10_000,
        max_response_bytes: 0,
    }))
    .expect("client init")
}

#[test]
#[ignore = "requires local neqo-server; run via scripts/e2e-local.sh"]
fn fetch_accept_all_works() {
    let client = make_client(CertificateVerification::AcceptAll);
    let resp = client
        .fetch(
            "GET".into(),
            format!("https://127.0.0.1:{}/1024", server_port()),
            vec![],
            vec![],
        )
        .expect("fetch with AcceptAll must succeed");
    assert!(
        (200..300).contains(&resp.status),
        "unexpected status {}",
        resp.status
    );
    // neqo-server без --qns-test: GET /N → N нулевых байт.
    assert_eq!(resp.body.len(), 1024, "body must be 1024 zero bytes");
}

#[test]
#[ignore = "requires local neqo-server; run via scripts/e2e-local.sh"]
fn post_upload_larger_than_initial_flow_control_window() {
    const BODY_LEN: usize = 2 * 1024 * 1024 + 17;
    let client = make_client(CertificateVerification::AcceptAll);
    let body = vec![0x5a; BODY_LEN];
    let resp = client
        .fetch(
            "POST".into(),
            format!("https://127.0.0.1:{}/", server_port()),
            vec![],
            body,
        )
        .expect("large POST upload must complete");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, BODY_LEN.to_string().into_bytes());
}

#[test]
#[ignore = "requires local neqo-server; run via scripts/e2e-local.sh"]
fn fetch_system_verification_rejects_selfsigned() {
    let client = make_client(CertificateVerification::System);
    let err = client
        .fetch(
            "GET".into(),
            format!("https://127.0.0.1:{}/1024", server_port()),
            vec![],
            vec![],
        )
        .expect_err("self-signed must be rejected by System verification");
    assert!(
        matches!(err, H3Error::Tls { .. }),
        "expected H3Error::Tls, got {err:?}"
    );
}

#[test]
#[ignore = "run manually against a public h3 host"]
fn fetch_public_host() {
    let client = make_client(CertificateVerification::System);
    let resp = client
        .fetch(
            "GET".into(),
            "https://quic.nginx.org/".into(),
            vec![],
            vec![],
        )
        .expect("public fetch");
    assert!((200..300).contains(&resp.status));
}
