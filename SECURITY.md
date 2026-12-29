# Security Policy

## Reporting a vulnerability

Do not disclose profile files, API keys, environment dumps, private endpoints, or exploit instructions in public issues.

Use GitHub private vulnerability reporting / Security Advisories for this repository when available. Otherwise, contact the repository owner privately through the GitHub profile for `48ytw4q7zg-sudo`. Include the affected commit/release, Windows version, minimal reproduction steps, and sanitized logs.

Reports are handled on a best-effort basis; no fixed response or remediation SLA is promised.

## Scope and user data

Claude Switcher manages local provider profiles, configuration files, environment variables, tokens, and Windows process state. Never commit live profiles, secrets, credential-store exports, user-specific paths, or real configuration backups.

Security-sensitive changes to config writes, rollback, profile import/export, DPAPI/Credential Manager, ACLs, process execution, and uninstall behavior require regression coverage. CI must use temporary synthetic user profiles and must not interact with real user credentials.
