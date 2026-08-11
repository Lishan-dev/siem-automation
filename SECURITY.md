# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in python-siem, please **do not**
open a public GitHub issue. Instead, report it privately using GitHub's
"Report a vulnerability" feature under the repository's Security tab, or
email the maintainers listed in the repository metadata.

Please include:
- A description of the vulnerability and its potential impact.
- Steps to reproduce (proof-of-concept code is welcome).
- The version/commit you tested against.

We aim to acknowledge reports within 5 business days.

## Scope

python-siem is a defensive security tool intended for authorized security
monitoring. In scope for security reports:
- Authentication/authorization bypass in the REST API.
- SQL/command injection.
- Remote code execution.
- Denial of service in the ingestion or detection pipeline.
- Sensitive data exposure (e.g. secrets appearing in logs or error responses).

## Supported Versions

Security fixes are provided for the latest release on the `main` branch.
There is currently no long-term-support branch.

## Hardening Recommendations for Operators

- Always set a strong, unique `SIEM_API_SECRET_KEY` and `SIEM_API_KEYS` via
  environment variables - never commit real values to source control.
- Run behind a reverse proxy with TLS termination if exposed beyond localhost.
- Keep `api.require_auth: true` in production.
- Do not enable the syslog listener on an interface reachable by untrusted
  networks unless you have additional network-layer controls in place.
- Apply the retention settings in `config.yaml` to limit how long sensitive
  log data is retained.
