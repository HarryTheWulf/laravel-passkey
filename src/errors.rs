//! The package's errors.

use std::fmt;

use laravel::http::StatusCode;
use laravel::validation::InvalidInput;

/// A passkey that can't be registered or verified: `InvalidPasskeyException`, a validation error
/// on the `credential` field. A JSON client gets a `422` with the message, and a browser is
/// redirected back with it, as for any failed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPasskey;

impl InvalidPasskey {
    /// The default message: "Unable to register passkey. Please try again."
    pub const DEFAULT: &'static str = "Unable to register passkey. Please try again.";

    /// The validation error with `message` on the `credential` field:
    /// `InvalidPasskeyException::make($message)`.
    pub fn make(message: impl Into<String>) -> laravel::Error {
        let mut errors = InvalidInput::new();
        errors.add("credential", message.into());
        errors.into()
    }
}

/// A misconfiguration that the package reports as a server error, such as an empty list of
/// allowed origins: PHP's `RuntimeException`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misconfigured(pub String);

impl fmt::Display for Misconfigured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Misconfigured {}

/// A `500` error for a misconfiguration.
pub(crate) fn fail(message: impl Into<String>) -> laravel::Error {
    laravel::Error::new(StatusCode::INTERNAL_SERVER_ERROR, Misconfigured(message.into()))
}
