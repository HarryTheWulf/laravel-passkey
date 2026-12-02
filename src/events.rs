//! The events the package dispatches. Each carries the user, of your user model's type, and the
//! passkey, so a listener takes `PasskeyRegistered<User>`.

use laravel::event::Event;

use crate::passkey::Passkey;

/// A user registered a new passkey.
#[derive(Debug, Clone, Event)]
pub struct PasskeyRegistered<U> {
    /// The user who registered the passkey.
    pub user: U,
    /// The new passkey.
    pub passkey: Passkey,
}

/// A user verified with a passkey, to log in or to confirm their password.
#[derive(Debug, Clone, Event)]
pub struct PasskeyVerified<U> {
    /// The user who owns the passkey.
    pub user: U,
    /// The passkey, with its updated credential and `last_used_at`.
    pub passkey: Passkey,
}

/// A user deleted a passkey.
#[derive(Debug, Clone, Event)]
pub struct PasskeyDeleted<U> {
    /// The user who deleted the passkey.
    pub user: U,
    /// The deleted passkey.
    pub passkey: Passkey,
}
