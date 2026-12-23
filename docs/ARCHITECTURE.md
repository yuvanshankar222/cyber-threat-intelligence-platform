# Architecture

## Overview
Sentinel Grid runs as a single full-stack Node.js + Express service serving both the `/api/*` REST API and the compiled React SPA.

```
[Cloud Scheduler] --(CRON_TOKEN)--> POST /api/collect
[Analyst Browser] --(HTTPS + HttpOnly Cookie + CSRF)--> Express API (Cloud Run)
                                                           |
        +--------------------+-----------------------------+-------------------+
        |                    |                             |                   |
   [Feed Collectors]   [Enrichment Cache]           [ML + Scoring]       [PDF Generator]
   OTX / AbuseIPDB     ipwho.is / RDAP /            TF-IDF + LogReg      PDFKit
   (DEMO fallback)     VT / Shodan / GreyNoise      40/35/15/10 score
        |                    |                             |
        +--------------------+-----------------------------+
                             |
                     [MongoDB Atlas]
         (Users, Sessions, Indicators, Alerts,
          EnrichmentCache, FeedStatus, ModelState, AuditLog)
```

## Key Design Decisions
- **Database Abstraction (`server/db.ts`)**: Connects to MongoDB Atlas via Mongoose when `MONGODB_URI` is set, syncing compound and TTL indexes for 1,000+ indicators/hour. When `MONGODB_URI` is unset (e.g., initial preview), uses an explicit `in-memory-preview` store reported on `/health` and surfaced in the UI banner.
- **Indexes (`server/models.ts`)**:
  - `Indicator`: unique `key`, indexes on `severity + lastSeen`, `category + score`, `createdAt`, `sources`, `isDemo`.
  - `Alert`: unique `indicatorId` (prevents duplicate alerts even under concurrent ingestion), `status + createdAt`.
  - `Session` & `EnrichmentCache`: MongoDB TTL indexes automatically expire stale sessions and cache entries.
- **Security Boundaries (`server/security.ts`)**:
  - All API keys and secrets live strictly in server `process.env`.
  - Session tokens are SHA-256 hashed before DB storage; raw tokens sit only in HTTP-only cookies.
  - State-changing routes enforce Origin verification and `X-CSRF-Token`.
  - Enrichment calls target fixed allowlisted HTTPS hosts with encoded parameters to prevent SSRF.
- **Observability**: Structured JSON logs (`server/logger.ts`) with automatic secret redaction, central Express error handler, and `/health` readiness endpoint.
