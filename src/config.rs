//! The `passkeys` configuration section: `config/passkeys.php`.

use laravel::config::Section;

/// The passkey settings, with the defaults of the package's `config/passkeys.php`.
///
/// Change any field in your application's `with_config` callback, as you would edit the published
/// `config/passkeys.php`:
///
/// ```ignore
/// use laravel_passkey::PasskeysConfig;
///
/// Application::configure()
///     .with_config(|config, _| {
///         let passkeys = config.section_mut::<PasskeysConfig>();
///         passkeys.relying_party_id = Some("example.com".to_owned());
///         passkeys.redirect = "/dashboard".to_owned();
///     })
/// ```
#[derive(Debug, Clone, Section)]
pub struct PasskeysConfig {
    /// The relying party ID that represents the application in the WebAuthn protocol, typically
    /// its domain: `passkeys.relying_party_id`. `None` is the host of `APP_URL`, as PHP's
    /// `parse_url(config('app.url'), PHP_URL_HOST)` is.
    pub relying_party_id: Option<String>,

    /// The origins permitted to complete WebAuthn ceremonies: `passkeys.allowed_origins`. Empty
    /// is `[APP_URL]`, PHP's default.
    pub allowed_origins: Vec<String>,

    /// The secret that derives a stable WebAuthn user handle from each user:
    /// `passkeys.user_handle_secret`, read from `PASSKEYS_USER_HANDLE_SECRET`. `None` is
    /// `APP_KEY`, PHP's default. Set it explicitly if you rotate your application key.
    #[env("PASSKEYS_USER_HANDLE_SECRET")]
    pub user_handle_secret: Option<String>,

    /// How long users have to complete a passkey registration or verification, in milliseconds:
    /// `passkeys.timeout`.
    #[section(default = 60_000)]
    pub timeout: u64,

    /// The authentication guard that logs users in: `passkeys.guard`.
    ///
    /// Laravel Rust applications have a single session guard, which these settings call `web`, so
    /// `web` is the only value the provider accepts at boot.
    #[section(default = "web")]
    pub guard: String,

    /// The throttle of the passkey routes, as Laravel's `throttle:{max},{minutes}` middleware
    /// string: `passkeys.throttle`. `None` turns throttling off.
    #[section(default = "throttle:6,1")]
    pub throttle: Option<String>,

    /// Where users go after they log in with a passkey, unless they were on their way to another
    /// page: `passkeys.redirect`.
    #[section(default = "/")]
    pub redirect: String,

    /// How long a password confirmation lasts, in seconds, for the
    /// [`RequirePassword`](crate::RequirePassword) management middleware: Laravel's
    /// `auth.password_timeout`.
    #[section(default = 10_800)]
    pub password_timeout: u64,

    /// Where [`RequirePassword`](crate::RequirePassword) sends a browser that needs to confirm its
    /// password: the URL of Laravel's `password.confirm` route.
    #[section(default = "/confirm-password")]
    pub password_confirm_url: String,
}

impl PasskeysConfig {
    /// The relying party ID: the configured one, or else the host of `APP_URL`.
    pub fn relying_party_id(&self) -> String {
        self.relying_party_id
            .clone()
            .filter(|id| !id.is_empty())
            .or_else(|| host(&laravel::config().app.url))
            .unwrap_or_default()
    }

    /// The relying party name. The WebAuthn spec deprecates it, as most clients don't display it,
    /// so it is the relying party ID, as in PHP.
    pub fn relying_party_name(&self) -> String {
        self.relying_party_id()
    }

    /// The origins allowed to complete WebAuthn ceremonies: the configured ones without the empty
    /// ones, or else `[APP_URL]` when none are configured.
    ///
    /// # Errors
    ///
    /// Fails when every configured origin is empty: "At least one passkey allowed origin must be
    /// configured.", as PHP throws.
    pub fn allowed_origins(&self) -> laravel::Result<Vec<String>> {
        if self.allowed_origins.is_empty() {
            return Ok(vec![laravel::config().app.url.clone()]);
        }

        let origins: Vec<String> = self
            .allowed_origins
            .iter()
            .filter(|origin| !origin.is_empty())
            .cloned()
            .collect();

        if origins.is_empty() {
            return Err(crate::errors::fail(
                "At least one passkey allowed origin must be configured.",
            ));
        }

        Ok(origins)
    }

    /// The WebAuthn timeout in milliseconds.
    ///
    /// # Errors
    ///
    /// Fails when the timeout is zero: "Passkey timeout must be a positive integer.", as PHP
    /// throws.
    pub fn timeout(&self) -> laravel::Result<u64> {
        if self.timeout < 1 {
            return Err(crate::errors::fail("Passkey timeout must be a positive integer."));
        }

        Ok(self.timeout)
    }

    /// The secret that derives user handles: the configured one, or else `APP_KEY`.
    pub fn user_handle_secret(&self) -> String {
        self.user_handle_secret
            .clone()
            .or_else(|| laravel::config().app.key.clone())
            .unwrap_or_default()
    }

    /// The throttle's maximum attempts and decay minutes, from `throttle:{max},{minutes}`, or
    /// `None` when throttling is off (no throttle, or an empty one).
    ///
    /// # Errors
    ///
    /// Fails for a throttle this port can't apply, such as a named rate limiter
    /// (`throttle:passkeys`) or one with a key prefix (`throttle:6,1,passkeys`), so the passkey
    /// routes are never left unthrottled by mistake.
    pub(crate) fn throttle_limit(&self) -> laravel::Result<Option<(u32, i64)>> {
        let Some(setting) = self
            .throttle
            .as_deref()
            .map(str::trim)
            .filter(|throttle| !throttle.is_empty())
        else {
            return Ok(None);
        };
        let throttle = setting.strip_prefix("throttle:").unwrap_or(setting);
        let (max, minutes) = throttle.split_once(',').unwrap_or((throttle, "1"));

        match (max.trim().parse::<u32>(), minutes.trim().parse::<i64>()) {
            (Ok(max), Ok(minutes)) if max > 0 && minutes > 0 => Ok(Some((max, minutes))),
            _ => Err(crate::errors::fail(format!(
                "The passkey throttle [{setting}] is not supported: use `throttle:{{max}},{{minutes}}`, such as \
                 `throttle:6,1`, or `None` to turn throttling off"
            ))),
        }
    }
}

/// The passkeys section of the application handling the current request, job, or command.
pub(crate) fn current() -> PasskeysConfig {
    laravel::config().section::<PasskeysConfig>().clone()
}

/// The host of a URL, as PHP's `parse_url($url, PHP_URL_HOST)` returns it.
fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, rest)| rest)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        _ => authority,
    };

    (!host.is_empty()).then(|| host.to_owned())
}

#[cfg(test)]
mod tests {
    use super::host;

    #[test]
    fn the_host_of_a_url_is_its_authority_without_the_port() {
        assert_eq!(host("http://localhost").as_deref(), Some("localhost"));
        assert_eq!(host("https://app.test:8443/path").as_deref(), Some("app.test"));
        assert_eq!(host("localhost"), None);
    }
}
