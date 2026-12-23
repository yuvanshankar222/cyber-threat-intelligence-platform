# User Guide

## Roles
- **Admin**: Full access — manage users and roles, upload labelled CSV datasets to retrain the ML model, collect feeds, enrich indicators, handle alerts, view audit logs, and export reports.
- **Analyst**: Collect feeds, run enrichment, acknowledge and close alerts, view dashboards/history/model metrics, and export reports.
- **Read-only**: View dashboard, live alerts, threat history, indicator details, model evaluation, and export CSV/PDF reports.

## Pages
1. **Dashboard**: Displays KPI counts, live alerts (auto-refreshing every 10 seconds), feed statuses (`LIVE` or `DEMO`), category/severity/24h timeline charts, and an interactive geographic threat heatmap.
2. **Threat History**: Search across IOC value, description, source, tags, or country. Filter by type, category, severity, origin (`LIVE`/`DEMO`), sort by score or recency, paginate, and export CSV.
3. **Indicator Details**: View normalized IOC metadata, exact 0–100 risk score breakdown (40/35/15/10), ML class probabilities, on-demand external enrichment (`ipwho.is`, RDAP, VirusTotal, Shodan, GreyNoise), and related alerts.
4. **Model Evaluation**: Inspect held-out stratified 80/20 metrics (accuracy, macro/weighted F1, per-class precision/recall/F1, confusion matrix), test the classifier interactively, or (Admin) upload a labelled `text,label` CSV to retrain.
5. **Users & Audit** (Admin only): Add users, adjust roles, remove accounts, and filter the audit log.
6. **2FA Security**: Click `2FA Security` in the sidebar to scan a QR code with Google Authenticator/Authy/1Password and enable TOTP two-factor authentication.
7. **PDF Export**: Click `Export PDF` in the top bar from any page to download a formatted threat intelligence summary.
