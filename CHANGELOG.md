# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.1.1 — 2026-12-02

### Security

- A `throttle` setting the package can't apply, such as a named rate limiter (`throttle:passkeys`) or one with a key prefix, used to leave the passkey routes without any rate limit. The application now fails to boot with an error naming the setting. `None` or an empty string still turns throttling off.

## 0.1.0 — 2026-12-02

First release.
