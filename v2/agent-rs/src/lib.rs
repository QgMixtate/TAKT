//! SurveyScan agent (Rust, C52.02). Обмен с центром — тот же, что у Go-агента (C03/C15): каноническая форма
//! RFC 8785, подписи Ed25519 с доменным префиксом, mTLS к collector площадки. Модули добавляются по шагам
//! с проверкой побайтного совпадения с Go (testdata/).

/// Версия выпуска (№139): `make rust VERSION=…` передаёт SURVEYSCAN_VERSION; без неё — версия крейта.
pub const VERSION: &str = match option_env!("SURVEYSCAN_VERSION") { Some(v) => v, None => env!("CARGO_PKG_VERSION") };

pub mod canonical;
pub mod sign;
pub mod der;
pub mod machineid;
pub mod state;
pub mod claims;
pub mod tls;
pub mod enroll;
pub mod client;
pub mod profile;
pub mod inventory12;
pub mod linuxparse;
pub mod winlogon;
pub mod spool12;
#[cfg(target_os = "linux")]
pub mod collect_linux;
pub mod run;
pub mod metrics;
pub mod renew;
pub mod reissue;
#[cfg(windows)]
pub mod collect_windows;
#[cfg(windows)]
pub mod wmi_windows;
#[cfg(windows)]
pub mod winsvc;
pub mod portable;
pub mod discover;
pub mod profiles;
pub mod sshcollect;
pub mod winrmparse;
pub mod winrm;
pub mod wizard;
#[cfg(windows)]
pub mod winsspi;
