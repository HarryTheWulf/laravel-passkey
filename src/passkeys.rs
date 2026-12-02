//! The package's runtime settings: PHP's static `Passkeys` class.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::http::Request;

use crate::passkey::Passkey;

/// Decides whether a passkey-verified user may log in.
pub(crate) type AuthorizeLogin<U> = Arc<dyn Fn(&Request, &U, &Passkey) -> laravel::Result<bool> + Send + Sync>;

/// The callbacks the provider registers for the user model `U`, which the login route reads. The
/// provider binds it in the container; handlers take it as `Inject<Passkeys<U>>`.
pub struct Passkeys<U> {
    pub(crate) authorize_login: Option<AuthorizeLogin<U>>,
    marker: PhantomData<fn() -> U>,
}

impl<U> Clone for Passkeys<U> {
    fn clone(&self) -> Self {
        Self {
            authorize_login: self.authorize_login.clone(),
            marker: PhantomData,
        }
    }
}

impl<U> Default for Passkeys<U> {
    fn default() -> Self {
        Self {
            authorize_login: None,
            marker: PhantomData,
        }
    }
}

impl<U> fmt::Debug for Passkeys<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkeys")
            .field("authorize_login", &self.authorize_login.is_some())
            .finish()
    }
}

impl<U> Passkeys<U> {
    /// Whether a passkey-verified user may log in: `Passkeys::allowsLogin`. Without an
    /// [`authorize_login_using`](crate::PasskeysServiceProvider::authorize_login_using) callback,
    /// every user may.
    ///
    /// # Errors
    ///
    /// Returns the callback's error, such as its own validation error.
    pub fn allows_login(&self, request: &Request, user: &U, passkey: &Passkey) -> laravel::Result<bool> {
        match &self.authorize_login {
            Some(authorize) => authorize(request, user, passkey),
            None => Ok(true),
        }
    }
}
