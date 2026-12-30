# Bangboo N.E.T.

**Bangboo N.E.T.** — обёртка сетевого стека Firefox для использования из других
языков через [UniFFI](https://mozilla.github.io/uniffi-rs/):

- **neqo** (Mozilla) — QUIC + HTTP/3 клиент (`neqo-http3` 0.37);
- **NSS** (Mozilla) — TLS 1.3, верификация сертификатов (крейт `nss` / nss-rs).

Имена: крейт — `bangboo-net`, динамическая библиотека — `libbangboo_net.so`,
Kotlin-пакет — `uniffi.bangboo_net`.

API — блокирующий, в стиле `curl`: один вызов `fetch()` = новое QUIC-соединение,
TLS-рукопожатие, HTTP/3-запрос, полный ответ, аккуратное закрытие.

```rust
let client = H3Client::new(None)?;
let resp = client.fetch("GET".into(), "https://quic.nginx.org/".into(), vec![], vec![])?;
println!("{} ({} bytes)", resp.status, resp.body.len());
```

Репозиторий: <https://github.com/KlukvaLab/bangboo-net>

> [!WARNING]
> Репозиторий не имеет отношения к Hoyoverse, Zenless Zone Zero, а также не предназначен для связи Ваших кроликов

## API (UniFFI proc-macro)

| Тип | Вид | Описание |
| --- | --- | --- |
| `H3Client` | Object | `new(config?)`, `fetch(method, url, headers, body)`, `version()` |
| `HttpResponse` | Record | `{ status: u16, headers: [HttpHeader], body: [u8], quic_version: u32 }` |
| `HttpHeader` | Record | `{ name: String, value: [u8] }` |
| `ClientConfig` | Record | `{ verification, connect_timeout_ms, request_timeout_ms, max_response_bytes }` |
| `CertificateVerification` | Enum | `System` / `AcceptAll` |
| `H3Error` | Error | `InvalidUrl`, `Dns`, `Tls{code,reason}`, `Connect`, `ConnectionClosed`, `Protocol{code,reason}`, `TooLarge{size,max}`, `Timeout`, `Io`, `Internal` |

## Верификация сертификатов (NSS)

neqo сам не проверяет сертификаты (в Firefox это делает PSM). Этот крейт
реализует проверку средствами NSS:

- при событии `AuthenticationNeeded` берём DER-цепочку (`SSL_PeerCertificateChainDER`);
- `CERT_VerifyCertName` (SAN/CN) → `CERT_VerifyCertNow` (PKIX: цепочка,
  подписи, сроки, key usage; libpkix);
- результат → `AuthenticationStatus` → neqo продолжает рукопожатие.

**Корни доверия.** NSS инициализируется через `NSS_NoDB_Init` (как в neqo),
который не загружает корни, поэтому крейт дополнительно загружает trust-модуль
`libnssckbi.so` через `SECMOD_LoadUserModule` (`NSS=TrustModule`). Что это даёт:

- если `libnssckbi.so` — обычный модуль Mozilla, используются встроенные
  корни Mozilla (как в Firefox);
- если он заменён на `p11-kit-trust.so` (стандартный setup Debian/Fedora:
  `/usr/lib/.../libnssckbi.so` → p11-kit) — используются **корни ОС**
  (`/etc/ssl/certs`), как у системного curl;
- путь к модулю можно переопределить переменной окружения
  `BANGBOO_NET_TRUST_MODULE=/путь/к/модулю.so`. Для скрипта сборки путь к
  `p11-kit-trust.so` можно задать через `BANGBOO_P11KIT_MODULE`; иначе он
  ищется в распространённых multiarch-каталогах.

`AcceptAll` пропускает проверку целиком (аналог `curl -k`, только для тестов).

## Сборка

Требуется NSS ≥ 3.134 (минимум для nss-rs 0.16). Системного NSS на старых
дистрибутивах не хватает — соберите NSS из исходников (скрипт
`scripts/build-nss.sh` делает то же самое):

```bash
# NSS 3.134 с libpkix и ckbi (обязательно для верификации!)
tar xzf nss-3.134-with-nspr-4.41.tar.gz
cd nss-3.134/nss
bash ./build.sh -Ddisable_tests=1 -Ddisable_dbm=1 -Ddisable_fips=1 --opt --static -j 8
# нужен gyp: pip install gyp-next  (и export GYP=$(which gyp))

export NSS_DIR=$PWD/../nss    # .../nss-3.134/nss
export NSS_PREBUILT=1
cargo build --release
```

`nss-rs` при `NSS_PREBUILT=1` линкуется с `../dist/Release/lib` (динамические
библиотеки). Для запуска приложений:

```bash
export LD_LIBRARY_PATH=$NSS_DIR/../dist/Release/lib:$LD_LIBRARY_PATH
# опционально — корни ОС вместо корней Mozilla:
export LD_LIBRARY_PATH=/путь/к/каталогу-с-p11-kit-симлинком:$LD_LIBRARY_PATH
```

## Kotlin-биндинги

```bash
cargo run --bin uniffi-bindgen -- generate --library target/release/libbangboo_net.so \
    --language kotlin --out-dir bindings/kotlin
kotlinc bindings/kotlin/uniffi/bangboo_net/bangboo_net.kt -d out.jar   # проверка компиляции
```

Пример использования (JVM):

```kotlin
import uniffi.bangboo_net.*

fun main() {
    val client = H3Client(ClientConfig(
        verification = CertificateVerification.SYSTEM,
        connectTimeoutMs = 15000u, requestTimeoutMs = 30000u, maxResponseBytes = 16777216u
    ))
    val resp = client.fetch("GET", "https://quic.nginx.org/", listOf(), byteArrayOf())
    println("${resp.status}: ${resp.body.size} bytes via QUIC v${resp.quicVersion}")
}
```

## Тесты

- `cargo test` — модульные тесты (разбор URL и т.п.);
- `scripts/e2e-local.sh` — e2e против локального `neqo-server`
  (AcceptAll — успех; System — ожидаемая ошибка `Tls` на self-signed);
  также тест `fetch_public_host` против реального хоста с корнями ОС.

## Структура

- `src/lib.rs` — UniFFI-типы (Records/Enum/Error), разбор URL, DNS;
- `src/client.rs` — `H3Client`: event-loop neqo поверх `std::net::UdpSocket`;
- `src/cert_verify.rs` — FFI NSS: `CERT_VerifyCertNow`/`CERT_VerifyCertName`;
- `src/trust_init.rs` — FFI NSS: `SECMOD_LoadUserModule` (корни доверия);
- `examples/Main.kt` — пример на Kotlin (JVM + JNA);
- `tests/e2e_local.rs` — e2e против локального `neqo-server`;
- `scripts/` — сборка NSS 3.134 и запуск e2e;
- `bindings/kotlin/` — сгенерированные Kotlin-биндинги (uniffi-bindgen).

## Ограничения

- Один запрос = одно соединение (нет keep-alive/пула) — блокирующий API.
- Тело запроса отправляется синхронно; при большом теле возможны паузы.
- DNS-разрешение выполняется синхронным системным resolver и пока использует
  первый возвращённый адрес; `request_timeout_ms` не может прервать сам DNS-вызов.
- QUIC-версия: v1 (алгоритм по умолчанию `ConnectionParameters::default()`).
- CONNECT/WebTransport не поддерживаются.

## Лицензия

MIT OR Apache-2.0. Обёртывает neqo и nss-rs (Mozilla, те же лицензии);
NSS распространяется по MPL-2.0.
