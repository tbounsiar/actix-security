# Security Policy

## Supported versions

Only the latest minor release gets security fixes. Before 1.0.0, a fix may require upgrading to the next minor version.

| Version | Supported |
|---------|-----------|
| 0.9.x   | Yes       |
| < 0.9   | No        |

## Reporting a vulnerability

Do not open a public issue for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** (https://github.com/tbounsiar/actix-security/security/advisories/new).

Include the affected version, the feature flags in use, and a minimal way to reproduce the problem. Once a fix is released, the advisory is published with credit to the reporter unless you prefer otherwise.

## Scope

This crate makes access decisions, so these count as vulnerabilities:

- an authentication or authorization bypass, including a request that reaches a handler it should not;
- a check that fails open on bad input or a configuration error;
- a secret (password, token, API key, session ID) leaked through logs, errors or responses;
- a timing difference that reveals a secret or whether a user exists;
- a denial of service from a small number of requests, such as a request whose processing time or memory grows out of proportion to its size.

Bugs in your application's own configuration, and denial of service through request volume alone, are out of scope.

## Audit status

The project has not had an external security audit. Two internal reviews have been done: the first led to the fixes of 0.3.0, the second, of 0.5.0, to the fixes of 0.6.0, 0.6.1, 0.7.0 and 0.7.1. Both led to the published [advisories](https://github.com/tbounsiar/actix-security/security/advisories). Dependencies are checked with `cargo audit` and `cargo deny` in CI.
