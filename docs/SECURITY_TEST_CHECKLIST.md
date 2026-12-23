# Security Test Checklist

Use this checklist before and after production deployment:

- [ ] **No client-side secrets**: Confirm `dist/` bundle contains no `MONGODB_URI`, `SESSION_SECRET`, `CRON_TOKEN`, or feed/enrichment API keys.
- [ ] **Admin bootstrap locked**: Verify `POST /api/auth/setup` returns `403` once an admin exists or `ADMIN_PASSWORD` is configured.
- [ ] **Password hashing**: Confirm stored user records contain bcrypt hashes (`$2a$` / `$2b$`, cost 12) and never plaintext.
- [ ] **HTTP-only cookies**: Confirm `sg_session` cookie sets `HttpOnly`, `Secure` (HTTPS/prod), and `SameSite=None; Partitioned`.
- [ ] **TOTP 2FA**: Enroll a real authenticator app, log out, log back in, and verify invalid 6-digit codes are rejected while valid codes rotate the session token.
- [ ] **CSRF enforcement**: Verify `POST /api/feeds/collect` without `X-CSRF-Token` returns `403`.
- [ ] **RBAC matrix**: Verify `readonly` cannot collect/enrich/ack/close/manage users/train CSV; `analyst` cannot manage users or train CSV; `admin` can perform all actions.
- [ ] **Cron token protection**: Verify `POST /api/collect` returns `401` without a valid `CRON_TOKEN`.
- [ ] **Rate limiting**: Confirm repeated invalid logins return HTTP `429` after threshold.
- [ ] **Security headers**: Confirm responses include Helmet headers (`X-Content-Type-Options: nosniff`, CSP, HSTS over HTTPS).
- [ ] **NoSQL / XSS safety**: Search indicators with `{"$gt":""}` or `<script>alert(1)</script>` and confirm no crash or script execution.
- [ ] **Enrichment SSRF**: Verify enrichment only calls allowlisted hosts (`ipwho.is`, `rdap.org`, `virustotal.com`, `api.shodan.io`, `api.greynoise.io`).
- [ ] **Audit log**: Verify login failures, logins, 2FA changes, feed runs, alert actions, user edits, model retrains, and PDF exports are recorded.
