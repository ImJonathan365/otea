# Security policy

Otea runs with elevated privileges on the hosts it protects. Please report
vulnerabilities privately so a fix can ship before details are public.

## Reporting a vulnerability

| Item | Policy |
|------|--------|
| Channel | GitHub private vulnerability reporting: the "Report a vulnerability" button under the repository's Security tab |
| Do not use | Public issues, pull requests or discussions |
| Include | Affected version or commit, impact, steps to reproduce, and any proof of concept |

## Response deadlines

| Step | Deadline |
|------|----------|
| Acknowledgment of the report | 7 days |
| Fix or mitigation, critical severity | 30 days |
| Fix or mitigation, other severities | 90 days |

The reporter is kept informed, and is credited in the advisory unless they
prefer otherwise. Disclosure is coordinated with the reporter once a fix or
mitigation is available, or when the deadline passes.

## Supported versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Older releases | No |

No release has been published yet; until then, reports apply to the `dev`
branch.

## Scope

In scope: `otead`, the `otea` CLI, the library crates, bundled rules,
packaging files, and from Phase 6 `otea-server` and the dashboard. The threat
model is in `docs/security-model.md`.
