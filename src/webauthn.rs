//! The WebAuthn ceremonies, on top of [`webauthn_rs_core`]: `Laravel\Passkeys\Support\WebAuthn`.
//!
//! The options a ceremony sends to the browser, and the state it keeps in the session until the
//! browser answers, are [`RegistrationOptions`] and [`VerificationOptions`].

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{AuthenticationState, Credential, RegistrationState};

use crate::config::PasskeysConfig;
use crate::errors::fail;

/// The options of a registration ceremony: `PublicKeyCredentialCreationOptions`, and what
/// verifying the browser's answer needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationOptions {
    /// The options for the browser's `navigator.credentials.create()`, as JSON.
    pub(crate) browser: Value,
    /// The ceremony's state: the challenge and the policy.
    pub(crate) state: RegistrationState,
    /// The user handle that the new credential belongs to, base64url-encoded.
    pub(crate) user_handle: String,
}

impl RegistrationOptions {
    /// The options as the browser takes them, without null values: `WebAuthn::toBrowserArray`.
    pub fn to_browser(&self) -> &Value {
        &self.browser
    }

    /// The options serialized for the session: `WebAuthn::toJson`.
    ///
    /// # Errors
    ///
    /// Fails when the options can't be serialized.
    pub fn to_json(&self) -> laravel::Result<String> {
        serde_json::to_string(self).map_err(fail_with)
    }

    /// The options from their [`to_json`](Self::to_json) form: `WebAuthn::fromJson`.
    ///
    /// # Errors
    ///
    /// Fails when the JSON isn't serialized options.
    pub fn from_json(json: &str) -> laravel::Result<Self> {
        serde_json::from_str(json).map_err(fail_with)
    }
}

/// The options of a verification (login or confirmation) ceremony:
/// `PublicKeyCredentialRequestOptions`, and what verifying the browser's answer needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationOptions {
    /// The options for the browser's `navigator.credentials.get()`, as JSON.
    pub(crate) browser: Value,
    /// The ceremony's state: the challenge, the policy, and the allowed credentials.
    pub(crate) state: AuthenticationState,
}

impl VerificationOptions {
    /// The options as the browser takes them, without null values: `WebAuthn::toBrowserArray`.
    pub fn to_browser(&self) -> &Value {
        &self.browser
    }

    /// The options serialized for the session: `WebAuthn::toJson`.
    ///
    /// # Errors
    ///
    /// Fails when the options can't be serialized.
    pub fn to_json(&self) -> laravel::Result<String> {
        serde_json::to_string(self).map_err(fail_with)
    }

    /// The options from their [`to_json`](Self::to_json) form: `WebAuthn::fromJson`.
    ///
    /// # Errors
    ///
    /// Fails when the JSON isn't serialized options.
    pub fn from_json(json: &str) -> laravel::Result<Self> {
        serde_json::from_str(json).map_err(fail_with)
    }
}

/// The JSON that the `credential` column holds: the WebAuthn credential record.
///
/// `aaguid` and `userHandle` sit at the top, as in PHP's credential record, and `webauthn` holds
/// the record that [`webauthn_rs_core`] verifies assertions with: the public key, the signature
/// counter, and the backup flags.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredCredential {
    /// The authenticator's AAGUID, as a UUID string.
    pub(crate) aaguid: String,
    /// The user handle the credential belongs to, base64url-encoded.
    #[serde(rename = "userHandle")]
    pub(crate) user_handle: String,
    /// The credential record.
    pub(crate) webauthn: Credential,
}

impl StoredCredential {
    /// The stored credential from a passkey's `credential` column.
    pub(crate) fn from_value(value: &Value) -> Option<Self> {
        serde_json::from_value(value.clone()).ok()
    }

    /// The credential as the `credential` column stores it.
    pub(crate) fn to_value(&self) -> laravel::Result<Value> {
        serde_json::to_value(self).map_err(fail_with)
    }
}

/// The WebAuthn relying party the configuration describes.
pub(crate) fn relying_party(config: &PasskeysConfig) -> laravel::Result<WebauthnCore> {
    let origins = config
        .allowed_origins()?
        .iter()
        .map(|origin| Url::parse(origin))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| fail(format!("A passkey allowed origin is not a valid URL: {error}")))?;
    let timeout = Duration::from_millis(config.timeout()?);

    Ok(WebauthnCore::new_unsafe_experts_only(
        &config.relying_party_name(),
        &config.relying_party_id(),
        origins,
        timeout,
        None,
        None,
    ))
}

/// The value as the browser takes it: without null values, as PHP's normalizer skips them.
pub(crate) fn browser_value<T: Serialize>(value: &T) -> laravel::Result<Value> {
    let mut value = serde_json::to_value(value).map_err(fail_with)?;
    remove_nulls(&mut value);
    Ok(value)
}

fn remove_nulls(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|_, value| !value.is_null());
            map.values_mut().for_each(remove_nulls);
        }
        Value::Array(values) => values.iter_mut().for_each(remove_nulls),
        _ => {}
    }
}

/// Base64url without padding: `Base64UrlSafe::encodeUnpadded`.
pub(crate) fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The AAGUID in a registration's attestation object, as a UUID string, or the unknown AAGUID
/// when the authenticator data has no attested credential data.
pub(crate) fn aaguid(attestation_object: &[u8]) -> String {
    let aaguid = serde_cbor_2::from_slice::<serde_cbor_2::Value>(attestation_object)
        .ok()
        .and_then(|object| match object {
            serde_cbor_2::Value::Map(map) => map.into_iter().find_map(|(key, value)| match (key, value) {
                (serde_cbor_2::Value::Text(key), serde_cbor_2::Value::Bytes(data)) if key == "authData" => Some(data),
                _ => None,
            }),
            _ => None,
        })
        // rpIdHash (32), flags (1), signCount (4), then the attested credential data's AAGUID (16),
        // present when the AT flag (0x40) is set...
        .filter(|data| data.len() >= 53 && data[32] & 0x40 != 0)
        .map(|data| data[37..53].to_vec())
        .unwrap_or_else(|| vec![0; 16]);

    let hex = hex::encode(aaguid);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn fail_with(error: impl std::fmt::Display) -> laravel::Error {
    fail(error.to_string())
}
