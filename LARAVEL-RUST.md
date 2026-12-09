# Upstream pull request descriptions

These fix branches start at `v0.2.0`. Copy the Markdown below for the branch under review.

## `throttle-middleware`

```markdown
## Summary

`PasskeysServiceProvider::throttle_middleware(MiddlewareGroup)` lets applications replace the throttle on options and submission routes. Without an override, the provider still uses `passkeys.throttle` (`6/min` by default); `PasskeysConfig` is unchanged.

## Motivation

[Laravel PHP 13.x documents fetching options before verifying a passkey](https://laravel.com/php/docs/13.x/fortify#authenticating-with-passkeys). With conditional-mediation autofill enabled, each sign-in page load can fetch options before the user chooses a credential. Six loads in a minute can use up the shared budget without a single sign-in attempt, causing a legitimate submission to receive HTTP 429.

[Laravel Passkeys Server `v0.3.0` applies one `passkeys.throttle` to both routes](https://github.com/laravel/passkeys-server/blob/v0.3.0/routes/routes.php). [Laravel PHP 13.x supports selecting a named rate limiter through middleware](https://laravel.com/php/docs/13.x/routing#defining-rate-limiters). This builder gives Rust applications the same flexibility: pass middleware that chooses a limit per request, such as separate budgets for `GET` and `POST`, without adding package configuration keys.

## Evidence

- **Before:** Customising the throttle requires taking over route registration.
  **After:** Login options and submissions share a six-request budget by default. A custom eight-request budget replaces it on login and registration routes; an empty group lets login requests continue past the default limit.

## Merge Danger

**Door:** two-way

**Blast Radius:** Throttling

Existing applications keep their current limits. Boot still validates `passkeys.throttle`, even with an override. An application that opts in supplies the entire throttle; an empty group disables it on these routes.

## Test plan

* [x] Run the SQLite suite on `throttle-middleware` with `cargo test --locked --all-features`.
* [x] Run `cargo fmt --all -- --check` and `cargo clippy --locked --all-targets --all-features -- -D warnings`.
* [x] Verify the README documents the override.
```

## `integer-user-keys`

```markdown
## Summary

`Model::Key` ↔ checked conversion at the `passkeys.user_id` boundary. Keep the signed 64-bit storage column and existing WebAuthn handles.

## Motivation

[Laravel PHP 13.x Eloquent defaults to integer primary keys](https://laravel.com/php/docs/13.x/eloquent#primary-keys), and [Laravel Passkeys Server `v0.3.0` uses the configured user model's foreign key](https://github.com/laravel/passkeys-server/blob/v0.3.0/database/migrations/2024_01_01_000000_create_passkeys_table.php). The Rust port should accept integer model keys such as `u64`, while rejecting values that exceed the existing column's range.

## Evidence

- **Before:** Register with a `u64` model key → the `i64`-only trait bound rejects the model.
  **After:** `a_user_with_an_unsigned_key_can_register_and_log_in` passes; the existing suite still exercises `i64` keys.

## Merge Danger

**Door:** two-way

**Blast Radius:** Authentication

No schema migration. Key values still must fit in `i64`.

## Test plan

* [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --all-features`.
* [x] Run the passkey test suite on SQLite.
* [x] Verify the README documents the supported keys.
```
