# Security controls

SecurityPulse aggregates sensitive security posture data, so the platform applies the controls it reports on.

## Identity and access
- bcrypt password hashes (cost 12 by default); timing-equalized responses for unknown accounts.
- Account lockout after 5 failed logins for 15 minutes (configurable); failures are audited.
- Opaque bearer tokens (`sp_` prefix for secret scanning); only a SHA-256 digest is stored; 12-hour session
  TTL; logout revokes the token. Long-lived integration tokens (Power BI) are admin-issued, labeled, expire
  within 365 days and inherit the role of the user they are issued for, so issue them for read-only users.
- Five-role RBAC matrix enforced server-side on every route (see docs/architecture.md). Board members
  receive aggregated material only.
- Roadmap: OIDC / Entra ID SSO with SCIM provisioning, and short-lived tokens via the identity provider.

## Tenant isolation
- Every business table carries `tenant_id`; every query filters on the principal's tenant.
- Cross-tenant identifiers return 404, not 403, so object existence is not disclosed (tested).

## Data protection
- PostgreSQL in Azure with private access only, TLS required (`require_secure_transport = on`),
  zone-redundant HA and geo-redundant backups in prod, 35-day backup retention.
- Secrets come from Key Vault through a user-assigned managed identity; no secrets in Terraform variables,
  images or the repository. Terraform state contains the admin password read from Key Vault, so use the
  encrypted, access-controlled remote backend shown in `versions.tf`.
- Grafana connects as `securitypulse_reader`, which can SELECT only analytics tables (not `users`,
  `api_tokens` or `audit_log`).

## Application hardening
- Security headers on API responses (`nosniff`, `DENY` framing, no referrer, `no-store`); strict CSP on the
  web tier (`default-src 'self'`, no inline scripts, `frame-ancestors 'none'`); board pack served with
  `default-src 'none'`.
- Pydantic validation on all input, check constraints in the database.
- CSV/Excel exports neutralize formula injection.
- Containers run as non-root (API uid 10001, unprivileged nginx); API ingress is internal-only in Azure.
- Audit log for logins, failed logins, logouts, record changes (with from/to values), token issuance and
  report exports.

## Supply chain and delivery
- CI runs ruff, mypy, pytest on SQLite and PostgreSQL, the web type check and build, Terraform fmt and
  validate, compose validation and image builds on every push and pull request.
- Dependencies are pinned through `package-lock.json`, `.terraform.lock.hcl` and version ranges in
  `pyproject.toml`.

## Responsible use of scores
Scores, forecasts and recommendations are internal management metrics. Every API response, export and
dashboard carries a notice that they are not an audit opinion, a certification or an external rating.
