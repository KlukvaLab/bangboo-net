//! Инициализация NSS с корнями доверия ОС.
//!
//! `nss::init()` зовёт `NSS_NoDB_Init`, который не подгружает корневые модули.
//! Для верификации нужен модуль доверия: мы загружаем `libnssckbi` через
//! `SECMOD_LoadUserModule` и добавляем его в trust domain. На Linux с p11-kit
//! `libnssckbi.so` — это симлинк/модуль p11-kit-trust, дающий корни ОС
//! (`/etc/ssl/certs`); без p11-kit это встроенные корни Mozilla.
//!
//! Переменная окружения `BANGBOO_NET_TRUST_MODULE` позволяет указать свой
//! путь к модулю (например `/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so`).

use std::ffi::CString;

/// Имя загруженного модуля доверия в базе SECMOD.
const TRUST_MODULE_NAME: &str = "bangboo-net-trust";

mod ffi {
    use std::os::raw::{c_char, c_int};

    #[repr(C)]
    pub struct SECMODModuleStr {
        _private: [u8; 0],
    }

    pub type SECMODModule = SECMODModuleStr;

    extern "C" {
        /// `SECMOD_LoadUserModule(char *modulespec, SECMODModule *parent, PRBool recurse)`
        /// Загружает модуль по spec-строке (как в secmod.db):
        /// `library=<path> name=<name> NSS=trustOrder` и добавляет в trust domain.
        pub fn SECMOD_LoadUserModule(
            modulespec: *const c_char,
            parent: *mut SECMODModule,
            recurse: c_int,
        ) -> *mut SECMODModule;

        /// Освобождает ссылку на модуль (сам модуль остаётся в списке).
        pub fn SECMOD_DestroyModule(module: *mut SECMODModule) -> c_int;

        pub fn SECMOD_HasRootCerts() -> c_int;
    }
}

/// Загружен ли уже модуль доверия (внутри одного процесса NSS грузится один раз).
static TRUST_LOADED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Инициализировать NSS и загрузить модуль доверия (корни ОС или Mozilla).
///
/// Порядок:
/// 1. `nss::init()` — базовая инициализация (NSS_NoDB_Init) + domestic policy.
/// 2. Если корни ещё не загружены (`SECMOD_HasRootCerts() == 0`) — загрузить
///    модуль доверия. Путь: `BANGBOO_NET_TRUST_MODULE` → `libnssckbi.so`
///    (резолвится динамическим линковщиком: LD_LIBRARY_PATH/симлинки/система).
pub(crate) fn init_with_trust() -> Result<(), crate::H3Error> {
    nss::init().map_err(|e| crate::H3Error::Internal {
        reason: format!("NSS init failed: {e:?}"),
    })?;

    if *TRUST_LOADED.get_or_init(load_trust_module) {
        Ok(())
    } else {
        Err(crate::H3Error::Internal {
            reason: "failed to load NSS trust module (libnssckbi/p11-kit-trust)".into(),
        })
    }
}

fn load_trust_module() -> bool {
    unsafe {
        // Корни уже есть (например, процесс инициализировал NSS с БД)?
        if ffi::SECMOD_HasRootCerts() != 0 {
            return true;
        }

        // Спецификация модуля: library=<path> name=<name> NSS=TrustModule
        let library = std::env::var("BANGBOO_NET_TRUST_MODULE")
            .unwrap_or_else(|_| "libnssckbi.so".to_owned());
        let spec = format!("library={library} name={TRUST_MODULE_NAME} NSS=TrustModule");
        let Ok(spec_c) = CString::new(spec.clone()) else {
            return false;
        };

        let module = ffi::SECMOD_LoadUserModule(spec_c.as_ptr(), std::ptr::null_mut(), 0);
        if module.is_null() {
            log::warn!("SECMOD_LoadUserModule(`{spec}`) failed");
            return false;
        }
        // Ссылку на модуль больше не держим (модуль остаётся в списке NSS).
        ffi::SECMOD_DestroyModule(module);

        let has_roots = ffi::SECMOD_HasRootCerts() != 0;
        if !has_roots {
            log::warn!("trust module loaded but reports no root certs");
        }
        log::info!("NSS trust module loaded: {library} (roots: {has_roots})");
        has_roots
    }
}
