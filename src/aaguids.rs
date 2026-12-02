//! AAGUID to authenticator name and icon mapping: `Laravel\Passkeys\Support\Aaguids`.
//!
//! The data comes from the PHP package's `resources/aaguids.php` and `resources/aaguid-icons.php`
//! (from <https://github.com/passkeydeveloper/passkey-authenticator-aaguids>).

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

/// An unsupported icon theme: PHP's `InvalidArgumentException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedTheme(pub String);

impl fmt::Display for UnsupportedTheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Unsupported icon theme [{}]. Expected 'light' or 'dark'.", self.0)
    }
}

impl std::error::Error for UnsupportedTheme {}

/// Looks up authenticators by their AAGUID.
#[derive(Debug, Clone, Copy)]
pub struct Aaguids;

impl Aaguids {
    /// The authenticator's label for the AAGUID, such as `iCloud Keychain`.
    pub fn label_for(aaguid: &str) -> Option<&'static str> {
        Self::all().get(aaguid).map(String::as_str)
    }

    /// The authenticator's icon (a `data:` URI) for the AAGUID, in the `light` or `dark` theme.
    /// Icons load lazily, so resolving a label never loads them.
    ///
    /// # Errors
    ///
    /// Fails for a theme other than `light` and `dark`.
    pub fn icon_for(aaguid: &str, theme: &str) -> Result<Option<&'static str>, UnsupportedTheme> {
        if theme != "light" && theme != "dark" {
            return Err(UnsupportedTheme(theme.to_owned()));
        }

        Ok(icons()
            .get(aaguid)
            .and_then(|icons| icons.get(theme))
            .map(String::as_str))
    }

    /// The AAGUID of an authenticator that doesn't tell its model.
    pub const fn unknown() -> &'static str {
        "00000000-0000-0000-0000-000000000000"
    }

    /// Every AAGUID's label.
    pub fn all() -> &'static HashMap<String, String> {
        static ALL: OnceLock<HashMap<String, String>> = OnceLock::new();

        ALL.get_or_init(|| {
            serde_json::from_str(include_str!("../resources/aaguids.json")).expect("the AAGUID labels are valid JSON")
        })
    }
}

/// Every AAGUID's icons, by theme.
fn icons() -> &'static HashMap<String, HashMap<String, String>> {
    static ICONS: OnceLock<HashMap<String, HashMap<String, String>>> = OnceLock::new();

    ICONS.get_or_init(|| {
        serde_json::from_str(include_str!("../resources/aaguid-icons.json")).expect("the AAGUID icons are valid JSON")
    })
}
