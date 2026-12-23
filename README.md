# Sentinel Grid — Cyber Threat Intelligence Platform

A full-stack Cyber Threat Intelligence (CTI) platform that collects threat indicators from open-source feeds, normalizes and deduplicates them, enriches indicators with external intelligence, classifies them with a TypeScript TF-IDF + multiclass logistic regression model, scores risk from 0–100, generates deduplicated High-severity alerts, and delivers analyst dashboards and PDF reports.

## Key Capabilities
- **Threat Feed Aggregation**: AlienVault OTX and AbuseIPDB collectors with timeout, retry, and HTTP 429 rate-limit handling. When API keys are unset, clearly-labelled `DEMO` sample feeds (RFC 5737 / `.example`) load automatically.
- **Normalization & Deduplication**: Refangs (`hxxp`, `[.]`), validates, and deduplicates IPv4, IPv6, URL, domain, MD5, SHA-1, and SHA-256 indicators.
- **Cached Enrichment**: Geolocation (`ipwho.is`), WHOIS (`RDAP`), VirusTotal, Shodan, and GreyNoise. Unconfigured or unreachable providers report `unavailable`.
- **ML Classification**: Pure TypeScript TF-IDF (unigrams & bigrams) + multiclass logistic regression across `phishing`, `botnet`, `malware`, and `APT`, returning `unknown` below confidence threshold. Admin can upload labelled CSV (`text,label`) for stratified 80/20 evaluation with Precision, Recall, F1, and Confusion Matrix.
- **Risk Scoring (0–100)**: Category severity (40%), feed/reputation confidence (35%), recency (15%), number of sources (10%). Bands: Low `<50`, Medium `50–69`, High `>=70`.
- **Alerts & Live Dashboard**: One deduplicated alert per new High indicator, refreshed every 10 seconds on the dashboard. Analysts can acknowledge and close alerts.
- **Security & RBAC**: bcrypt password hashing, TOTP 2FA with QR setup, HTTP-only session cookies, CSRF token verification, Origin checks, rate limiting, Helmet security headers, and audit logging. Roles enforced server-side: `admin`, `analyst`, `readonly`.
- **Reporting**: Server-side PDF intelligence summary export and page-level CSV export.

## Quick Start (Local)
```bash
npm install
cp .env.example .env
# Fill MONGODB_URI, SESSION_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD, CRON_TOKEN
npm run dev
```

## Scripts
- `npm run dev` — Run Express + Vite dev server on port `3000`
- `npm run lint` — TypeScript type check (`tsc --noEmit`)
- `npm test` — Run unit & integration tests (`tsx --test`)
- `npm run build` — Build frontend (`dist/`) and bundle backend (`dist/server.js`)
- `npm start` — Run production server (`node dist/server.js`)

## Documentation
- [Architecture](./docs/ARCHITECTURE.md)
- [User Guide](./docs/USER_GUIDE.md)
- [Deployment (MongoDB Atlas, Cloud Run, Cloud Scheduler)](./docs/DEPLOYMENT.md)
- [Backup and Restore](./docs/BACKUP_AND_RESTORE.md)
- [Security Test Checklist](./docs/SECURITY_TEST_CHECKLIST.md)
