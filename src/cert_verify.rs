//! Верификация TLS-сертификата сервера средствами NSS.
//!
//! neqo сам не верифицирует сертификаты (в Firefox это делает PSM); при событии
//! `AuthenticationNeeded` приложение должно вызвать `authenticated(status)`.
//! Здесь цепочка DER из `peer_certificate()` прогоняется через
//! `CERT_NewTempCertificate` + `CERT_VerifyCertNow` (libpkix) и
//! `CERT_VerifyCertName`; итог — `AuthenticationStatus` для neqo.
//!
//! NSS при этом инициализируется через `NSS_NoDB_Init` (см. `nss::init()`),
//! а корни доверия загружаются из PKCS#11-модуля ckbi — на Linux его можно
//! подменить на `p11-kit-trust.so`, тогда используются корни ОС.

use std::ffi::CString;

use nss::AuthenticationStatus;

// ==== FFI: нужные функции NSS не экспортированы в nss-rs, объявляем сами. ====

mod ffi {
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    /// SECItem (совместимо с nss::SECItem из nss_prelude).
    #[repr(C)]
    pub struct SecItem {
        pub typ: c_uint,
        pub data: *mut u8,
        pub len: c_uint,
    }

    #[repr(C)]
    pub struct SecStatus(pub c_int);
    impl SecStatus {
        pub const SUCCESS: c_int = 0;
    }

    pub type SECCertUsage = c_uint;
    /// certificateUsageSSLServer = 1 (SSL server chain).
    pub const CERT_USAGE_SSL_SERVER: SECCertUsage = 1;

    /// Opaque CERTCertificate.
    #[repr(C)]
    pub struct CertCertificate {
        _private: [u8; 0],
    }

    /// PRBool — это PRIntn (int, 4 байта); передаём 1/0.
    pub type PRBool = c_int;

    extern "C" {
        pub fn CERT_NewTempCertificate(
            arena: *const c_void, // CERTCertDBHandle* == NULL → внутренняя база
            der: *const SecItem,
            nickname: *const c_char,
            isperm: PRBool,
            copy_der: PRBool,
        ) -> *mut CertCertificate;

        pub fn CERT_DestroyCertificate(cert: *mut CertCertificate);

        pub fn CERT_VerifyCertNow(
            handle: *const c_void,
            cert: *mut CertCertificate,
            check_sig: PRBool,
            cert_usage: SECCertUsage,
            wincx: *mut c_void,
        ) -> SecStatus;

        pub fn CERT_VerifyCertName(
            cert: *mut CertCertificate,
            hostname: *const c_char,
        ) -> SecStatus;

        pub fn PORT_GetError() -> c_int;
        /// NSPR: строка ошибки по коду (буфер статический, free не нужен).
        pub fn PR_ErrorToString(code: c_int, language: c_int) -> *const c_char;
    }
}

/// `PR_LANGUAGE_I_DEFAULT = 0` (язык сообщений об ошибках NSPR).
const PR_LANGUAGE_I_DEFAULT: i32 = 0;

/// Результат успешной/неуспешной проверки.
pub(crate) enum VerifyOutcome {
    Ok,
    Fail(AuthenticationStatus, i32, String),
}

/// Превращает PRErrorCode в человекочитаемую строку через NSPR.
fn error_string(code: i32) -> String {
    unsafe {
        let p = ffi::PR_ErrorToString(code, PR_LANGUAGE_I_DEFAULT);
        if p.is_null() {
            return format!("NSS error {code}");
        }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// RAII: CERT_DestroyCertificate при выходе.
struct CertGuard(*mut ffi::CertCertificate);
impl Drop for CertGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { ffi::CERT_DestroyCertificate(self.0) };
        }
    }
}

/// Verify the peer certificate chain (leaf certificate first) for hostname.
pub(crate) fn verify_chain(der_chain: &[Vec<u8>], hostname: &str) -> VerifyOutcome {
    if der_chain.is_empty() {
        return VerifyOutcome::Fail(
            AuthenticationStatus::CaInvalid,
            0,
            "empty certificate chain".to_owned(),
        );
    }

    unsafe {
        // Import all certificates supplied by the peer into NSS's temporary DB.
        // Keep the guards alive until path validation has completed.
        let mut imported = Vec::with_capacity(der_chain.len());
        for (index, der) in der_chain.iter().enumerate() {
            let Some(cert) = import_cert(der) else {
                let code = ffi::PORT_GetError();
                return VerifyOutcome::Fail(
                    AuthenticationStatus::Unknown,
                    code,
                    format!(
                        "CERT_NewTempCertificate(chain[{index}]) failed: {}",
                        error_string(code)
                    ),
                );
            };
            imported.push(CertGuard(cert));
        }
        let leaf = imported[0].0;

        // Verify the identity before validating the certificate path.
        let host_c = match CString::new(hostname) {
            Ok(host) => host,
            Err(_) => {
                return VerifyOutcome::Fail(
                    AuthenticationStatus::CertSubjectInvalid,
                    0,
                    "hostname contains an interior NUL byte".to_owned(),
                );
            }
        };
        if ffi::CERT_VerifyCertName(leaf, host_c.as_ptr()).0 != ffi::SecStatus::SUCCESS {
            let code = ffi::PORT_GetError();
            return VerifyOutcome::Fail(
                AuthenticationStatus::CertSubjectInvalid,
                code,
                format!("hostname mismatch for {hostname}"),
            );
        }

        // Validate signatures, validity periods, usage and trust anchors.
        if ffi::CERT_VerifyCertNow(
            std::ptr::null(),
            leaf,
            1, // PRBool checkSig = PR_TRUE
            ffi::CERT_USAGE_SSL_SERVER,
            std::ptr::null_mut(),
        )
        .0 != ffi::SecStatus::SUCCESS
        {
            let code = ffi::PORT_GetError();
            let status = code_to_status(code);
            let desc = error_string(code);
            return VerifyOutcome::Fail(status, code, desc);
        }

        VerifyOutcome::Ok
    }
}

fn import_cert(der: &[u8]) -> Option<*mut ffi::CertCertificate> {
    let item = ffi::SecItem {
        typ: 0, // siBuffer
        data: der.as_ptr() as *mut u8,
        len: u32::try_from(der.len()).ok()?,
    };
    let cert = unsafe {
        // isperm=PR_FALSE, copyDER=PR_TRUE
        ffi::CERT_NewTempCertificate(std::ptr::null(), &item, std::ptr::null(), 0, 1)
    };
    if cert.is_null() {
        None
    } else {
        Some(cert)
    }
}

/// Маппинг PRErrorCode → AuthenticationStatus (дублирует логику nss-rs From).
fn code_to_status(code: i32) -> AuthenticationStatus {
    AuthenticationStatus::from(code)
}
