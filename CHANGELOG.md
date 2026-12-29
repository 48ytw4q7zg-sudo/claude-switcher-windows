# Changelog

All notable changes to Claude Switcher for Windows are documented here.

## [Unreleased]

### Security
- Secure the temporary credential file ACL before writing OAuth secrets in external Claude config directories. A failed ACL preflight leaves the previous credential file untouched.

### Added
- Repository security disclosure policy, code ownership and changelog entry point.
- CI governance checks complementing the existing Windows Rust, frontend, security-regression and release-build workflows.

### Notes
- The application remains Windows-focused. Do not imply cross-platform support from generic repository checks.
