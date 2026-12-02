//! Laravel Passkeys for Laravel Rust: passwordless authentication with WebAuthn passkeys.
//!
//! A community port of [Laravel Passkeys](https://github.com/laravel/passkeys-server) by Rivervo.
//! It works with the [`@laravel/passkeys`](https://www.npmjs.com/package/@laravel/passkeys)
//! JavaScript client unchanged. See the README for installation and usage.

mod aaguids;
pub mod actions;
mod config;
mod errors;
pub mod events;
pub mod http;
mod middleware;
mod passkey;
mod passkeys;
mod provider;
mod user;
mod webauthn;

pub use aaguids::{Aaguids, UnsupportedTheme};
pub use config::PasskeysConfig;
pub use errors::{InvalidPasskey, Misconfigured};
pub use middleware::RequirePassword;
pub use passkey::Passkey;
pub use passkeys::Passkeys;
pub use provider::PasskeysServiceProvider;
pub use user::PasskeyAuthenticatable;
pub use webauthn::{RegistrationOptions, VerificationOptions};
/// The WebAuthn types the actions take, such as the browser's
/// [`PublicKeyCredential`](webauthn_rs_core::proto::PublicKeyCredential), from
/// [`webauthn-rs-core`](https://crates.io/crates/webauthn-rs-core).
pub use webauthn_rs_core::proto as webauthn_proto;
