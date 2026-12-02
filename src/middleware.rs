//! The `password.confirm` middleware that guards the passkey management routes by default.

use laravel::http::{IntoResponse, Json, Method, Middleware, Next, Redirect, Request, Response, StatusCode};
use serde_json::json;

use crate::config;

/// Requires a recent password confirmation: Laravel's `password.confirm` middleware
/// (`Illuminate\Auth\Middleware\RequirePassword`), which Laravel Rust doesn't have. It is the
/// default `passkeys.management_middleware`.
///
/// When the session's `auth.password_confirmed_at` is older than
/// [`PasskeysConfig::password_timeout`](crate::PasskeysConfig::password_timeout), a JSON request
/// gets a `423` with "Password confirmation required.", and a browser is redirected to
/// [`PasskeysConfig::password_confirm_url`](crate::PasskeysConfig::password_confirm_url), which
/// sends it back afterwards. Confirming with a passkey (`POST /passkeys/confirm`) sets
/// `auth.password_confirmed_at`, as a password confirmation does.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequirePassword;

impl Middleware for RequirePassword {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config::current();
        let confirmed_at = request
            .session()?
            .get::<i64>("auth.password_confirmed_at")
            .unwrap_or_default();
        let elapsed = laravel::now().timestamp().as_second() - confirmed_at;
        let timeout = i64::try_from(config.password_timeout).unwrap_or(i64::MAX);

        if elapsed <= timeout {
            return Ok(next.run(request).await);
        }

        if request.expects_json() {
            return Ok((
                StatusCode::LOCKED,
                Json(json!({ "message": "Password confirmation required." })),
            )
                .into_response());
        }

        if request.method() == Method::GET {
            request.session()?.put("url.intended", request.full_url());
        }

        Ok(Redirect::to(laravel::url::to(&config.password_confirm_url)).into_response())
    }
}
