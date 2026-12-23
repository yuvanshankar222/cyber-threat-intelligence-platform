import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import { z } from 'zod';
import type {
  AlertStatus,
  DashboardSummary,
  IndicatorType,
  Role,
  SeverityBand,
  ThreatCategory,
} from '../src/types';
import type { AppConfig } from './config';
import { type DataStore, toUserPublic } from './db';
import { enrichIndicator } from './enrichment';
import { initializeFeedStatuses, runFeedCollection } from './feeds';
import { logger } from './logger';
import {
  ALL_CATEGORIES,
  BASELINE_CORPUS,
  classifyThreatText,
  parseLabeledCsv,
  type SerializedClassifierModel,
  trainThreatClassifier,
} from './ml/classifier';
import { buildThreatReportPdf } from './pdf';
import { ThreatStreamHub } from './realtime';
import {
  type AuthenticatedRequest,
  clearSessionCookie,
  createAuthMiddleware,
  createRateLimiters,
  extractClientIp,
  generateRandomToken,
  generateTotpSetup,
  hashPassword,
  hashSessionToken,
  requireCsrf,
  requireRole,
  requireTotpVerified,
  SESSION_COOKIE_NAME,
  setSessionCookie,
  timingSafeEqualString,
  verifyPassword,
  verifySameOriginOrHeader,
  verifyTotpCode,
} from './security';

const setupSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(160),
  password: z.string().min(10, 'Password must be at least 10 characters.').max(128),
});

const loginSchema = z.object({
  email: z.string().trim().email().max(160),
  password: z.string().min(1).max(128),
});

const totpCodeSchema = z.object({
  code: z.string().trim().regex(/^\d{6}$/, 'Enter a 6-digit authenticator code.'),
});

const createUserSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(160),
  password: z.string().min(10, 'Password must be at least 10 characters.').max(128),
  role: z.enum(['admin', 'analyst', 'readonly']),
});

const updateUserSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  role: z.enum(['admin', 'analyst', 'readonly']).optional(),
  password: z.string().min(10).max(128).optional(),
});

const alertActionSchema = z.object({
  notes: z.string().trim().max(500).optional(),
});

const predictSchema = z.object({
  text: z.string().trim().min(2).max(2000),
});

const csvTrainSchema = z.object({
  csv: z.string().min(10).max(2_000_000),
  datasetName: z.string().trim().min(1).max(120).optional(),
  confidenceThreshold: z.number().min(0.2).max(0.95).optional(),
});

export interface ServerContext {
  app: express.Express;
  getModel: () => SerializedClassifierModel;
  collectNow: () => Promise<Awaited<ReturnType<typeof runFeedCollection>>>;
  streamHub: ThreatStreamHub;
}

export async function seedInitialState(store: DataStore, config: AppConfig): Promise<SerializedClassifierModel> {
  // 1. Seed initial Admin from env vars when configured
  if (config.adminEmail && config.adminPassword) {
    const existingAdmin = await store.getUserByEmail(config.adminEmail);
    if (!existingAdmin) {
      const passwordHash = await hashPassword(config.adminPassword);
      await store.createUser({
        email: config.adminEmail,
        name: 'Primary Administrator',
        passwordHash,
        role: 'admin',
      });
      await store.addAuditLog({
        actorId: null,
        actorEmail: 'system',
        actorRole: 'system',
        action: 'admin.seeded_from_env',
        targetType: 'user',
        details: `Created initial admin account for ${config.adminEmail}`,
      });
      logger.info('Seeded initial Admin account from ADMIN_EMAIL / ADMIN_PASSWORD');
    } else if (existingAdmin.role !== 'admin') {
      await store.updateUser(existingAdmin.id, { role: 'admin' });
    }
  }

  // 2. Initialize or load active ML classifier model
  let activeModel = await store.getActiveModel();
  if (!activeModel) {
    activeModel = trainThreatClassifier(BASELINE_CORPUS, {
      datasetSource: 'baseline-corpus',
      datasetName: 'Sentinel Grid Baseline Corpus (60 labelled IOC narratives)',
    });
    await store.saveActiveModel(activeModel);
    logger.info('Trained baseline TF-IDF + Logistic Regression classifier', {
      version: activeModel.version,
      accuracy: activeModel.evaluation.accuracy,
      macroF1: activeModel.evaluation.macroF1,
    });
  }

  // 3. Ensure feed status records exist
  await initializeFeedStatuses(store, config);

  return activeModel;
}

function buildDashboardSummary(
  storageMode: 'mongodb' | 'in-memory-preview',
  indicators: Awaited<ReturnType<DataStore['getAllIndicators']>>,
  alerts: Awaited<ReturnType<DataStore['listAlerts']>>,
  feeds: Awaited<ReturnType<DataStore['getFeedStatuses']>>,
): DashboardSummary {
  const categoryMap = new Map<ThreatCategory, number>();
  ALL_CATEGORIES.forEach((c) => categoryMap.set(c, 0));

  let demoIndicators = 0;
  let liveIndicators = 0;
  let highSeverity = 0;
  let mediumSeverity = 0;
  let lowSeverity = 0;

  const timelineMap = new Map<string, { total: number; high: number }>();
  const now = Date.now();
  // Create 12 two-hour buckets for last 24h plus older bucket
  for (let i = 11; i >= 0; i -= 1) {
    const dt = new Date(now - i * 2 * 3600 * 1000);
    const label = `${String(dt.getUTCHours()).padStart(2, '0')}:00`;
    timelineMap.set(label, { total: 0, high: 0 });
  }

  const geoPoints: DashboardSummary['geoPoints'] = [];

  for (const ind of indicators) {
    if (ind.isDemo) demoIndicators += 1;
    else liveIndicators += 1;

    if (ind.severity === 'High') highSeverity += 1;
    else if (ind.severity === 'Medium') mediumSeverity += 1;
    else lowSeverity += 1;

    categoryMap.set(ind.category, (categoryMap.get(ind.category) || 0) + 1);

    // Assign strictly indicators observed within the last 24h to the 12 two-hour buckets
    const seenMs = new Date(ind.lastSeen).getTime();
    const diffHours = (now - seenMs) / (3600 * 1000);
    if (diffHours >= 0 && diffHours < 24) {
      const bucketIdx = Math.min(11, Math.floor(diffHours / 2));
      const bucketDt = new Date(now - bucketIdx * 2 * 3600 * 1000);
      const bucketLabel = `${String(bucketDt.getUTCHours()).padStart(2, '0')}:00`;
      const bucket = timelineMap.get(bucketLabel);
      if (bucket) {
        bucket.total += 1;
        if (ind.severity === 'High') bucket.high += 1;
      }
    }

    if (ind.geo && Number.isFinite(ind.geo.lat) && Number.isFinite(ind.geo.lon) && (ind.geo.lat !== 0 || ind.geo.lon !== 0)) {
      geoPoints.push({
        id: ind.id,
        value: ind.value,
        type: ind.type,
        category: ind.category,
        severity: ind.severity,
        score: ind.score,
        country: ind.geo.country || ind.geo.countryCode || 'Unknown',
        city: ind.geo.city || '',
        lat: ind.geo.lat,
        lon: ind.geo.lon,
        isDemo: ind.isDemo,
        sources: ind.sources,
        lastSeen: ind.lastSeen,
        description: ind.description,
      });
    }
  }

  let openAlerts = 0;
  let acknowledgedAlerts = 0;
  let closedAlerts = 0;
  for (const a of alerts) {
    if (a.status === 'open') openAlerts += 1;
    else if (a.status === 'acknowledged') acknowledgedAlerts += 1;
    else closedAlerts += 1;
  }

  return {
    totals: {
      indicators: indicators.length,
      demoIndicators,
      liveIndicators,
      highSeverity,
      mediumSeverity,
      lowSeverity,
      openAlerts,
      acknowledgedAlerts,
      closedAlerts,
    },
    categories: ALL_CATEGORIES.map((category) => ({
      category,
      count: categoryMap.get(category) || 0,
    })),
    severities: [
      { severity: 'High', count: highSeverity },
      { severity: 'Medium', count: mediumSeverity },
      { severity: 'Low', count: lowSeverity },
    ],
    timeline: Array.from(timelineMap.entries()).map(([bucket, data]) => ({
      bucket,
      total: data.total,
      high: data.high,
    })),
    geoPoints,
    feeds,
    storageMode,
    lastUpdatedAt: new Date().toISOString(),
  };
}

export function createApiApp(
  store: DataStore,
  config: AppConfig,
  initialModel: SerializedClassifierModel,
): ServerContext {
  const app = express();
  app.set('trust proxy', 1);

  let activeModel = initialModel;
  const streamHub = new ThreatStreamHub();
  let collectionInFlight: Promise<Awaited<ReturnType<typeof runFeedCollection>>> | null = null;

  const collectNow = async () => {
    if (collectionInFlight) return collectionInFlight;
    collectionInFlight = runFeedCollection(store, config, activeModel, streamHub).finally(() => {
      collectionInFlight = null;
    });
    return collectionInFlight;
  };

  // Security headers (frameguard disabled so preview iframe works; CSP permits CARTO tiles & Google Fonts)
  app.use(
    helmet({
      frameguard: false,
      crossOriginEmbedderPolicy: false,
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'unsafe-inline'"],
          styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
          fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
          imgSrc: ["'self'", 'data:', 'blob:', 'https://tile.openstreetmap.org', 'https://*.tile.openstreetmap.org'],
          connectSrc: ["'self'", 'https://tile.openstreetmap.org', 'https://fonts.googleapis.com'],
          frameAncestors: ["'self'", 'https://*.google.com', 'https://*.aistudio.google.com', 'https://*.run.app'],
        },
      },
    }),
  );

  app.use(express.json({ limit: '2.5mb' }));
  app.use(cookieParser());

  const { authLimiter, apiLimiter, collectLimiter } = createRateLimiters();
  const requireAuth = createAuthMiddleware(store);

  const audit = async (
    req: AuthenticatedRequest,
    action: string,
    targetType?: string,
    targetId?: string,
    details?: string,
  ) => {
    try {
      await store.addAuditLog({
        actorId: req.authUser?.id || null,
        actorEmail: req.authUser?.email || 'anonymous',
        actorRole: req.authUser?.role || 'unauthenticated',
        action,
        targetType,
        targetId,
        details,
        ip: extractClientIp(req),
      });
    } catch (err) {
      logger.warn('Failed to write audit log', { error: String(err) });
    }
  };

  // ---------------------------------------------------------------------------
  // Health Check (public, used by Cloud Run probes)
  // ---------------------------------------------------------------------------
  app.get('/health', async (_req: Request, res: Response) => {
    const userCount = await store.countUsers();
    res.json({
      status: 'ok',
      service: 'sentinel-grid',
      storageMode: store.mode,
      uptimeSeconds: Math.round(process.uptime()),
      timestamp: new Date().toISOString(),
      feedsConfigured: {
        otx: Boolean(config.otxKey),
        abuseipdb: Boolean(config.abuseIpDbKey),
      },
      enrichmentConfigured: {
        ipwhois: true,
        rdap: true,
        virustotal: Boolean(config.virusTotalKey),
        shodan: Boolean(config.shodanKey),
        greynoise: Boolean(config.greyNoiseKey),
      },
      adminInitialized: userCount > 0,
    });
  });

  app.use('/api', apiLimiter);

  // ---------------------------------------------------------------------------
  // Cloud Scheduler / Cron Feed Trigger (POST /api/collect protected by CRON_TOKEN)
  // ---------------------------------------------------------------------------
  app.post('/api/collect', collectLimiter, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const cronHeader =
        (typeof req.headers['x-cron-token'] === 'string' && req.headers['x-cron-token']) ||
        (typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ')
          ? req.headers.authorization.slice(7).trim()
          : '');

      if (!config.cronToken) {
        res.status(503).json({
          error: 'CRON_TOKEN is not configured on the server. Set CRON_TOKEN to enable scheduled collection.',
        });
        return;
      }

      if (!cronHeader || !timingSafeEqualString(cronHeader, config.cronToken)) {
        res.status(401).json({ error: 'Invalid or missing CRON_TOKEN.' });
        return;
      }

      const summary = await collectNow();
      await store.addAuditLog({
        actorId: null,
        actorEmail: 'cloud-scheduler',
        actorRole: 'system',
        action: 'feeds.collect_cron',
        targetType: 'feeds',
        details: `Fetched ${summary.fetched}, new ${summary.newIndicators}, alerts ${summary.newAlerts}`,
        ip: extractClientIp(req),
      });
      res.json(summary);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Auth Bootstrap & Session Endpoints
  // ---------------------------------------------------------------------------
  app.get('/api/auth/status', async (_req: Request, res: Response) => {
    const userCount = await store.countUsers();
    const envAdminConfigured = Boolean(config.adminEmail && config.adminPassword);
    res.json({
      setupRequired: userCount === 0 && !envAdminConfigured,
      storageMode: store.mode,
      hasMongoUri: Boolean(config.mongoUri),
      feedsConfigured: {
        otx: Boolean(config.otxKey),
        abuseipdb: Boolean(config.abuseIpDbKey),
      },
    });
  });

  // One-time first-run Admin setup (ONLY active when no users exist AND ADMIN_PASSWORD is not set)
  app.post('/api/auth/setup', authLimiter, async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (!verifySameOriginOrHeader(req)) {
        res.status(403).json({ error: 'Cross-origin request rejected.' });
        return;
      }
      const userCount = await store.countUsers();
      if (userCount > 0 || (config.adminEmail && config.adminPassword)) {
        res.status(403).json({ error: 'Initial administrator setup is already completed.' });
        return;
      }
      const parsed = setupSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid setup input.' });
        return;
      }

      const passwordHash = await hashPassword(parsed.data.password);
      const user = await store.createUser({
        email: parsed.data.email,
        name: parsed.data.name,
        passwordHash,
        role: 'admin',
      });

      const rawToken = generateRandomToken(32);
      const csrfToken = generateRandomToken(24);
      const expiresAt = new Date(Date.now() + config.sessionTtlMs);
      await store.createSession({
        tokenHash: hashSessionToken(rawToken),
        userId: user.id,
        csrfToken,
        totpVerified: true,
        expiresAt,
        ip: extractClientIp(req),
        userAgent: String(req.headers['user-agent'] || '').slice(0, 200),
      });
      await store.updateUser(user.id, { lastLoginAt: new Date().toISOString() });
      setSessionCookie(req, res, rawToken, config);

      await store.addAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'auth.initial_admin_setup',
        targetType: 'user',
        targetId: user.id,
        details: 'Claimed first-run admin account',
        ip: extractClientIp(req),
      });

      res.status(201).json({
        user: toUserPublic(user),
        csrfToken,
        requiresTotp: false,
      });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/auth/login', authLimiter, async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (!verifySameOriginOrHeader(req)) {
        res.status(403).json({ error: 'Cross-origin request rejected.' });
        return;
      }
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Enter a valid email and password.' });
        return;
      }

      const user = await store.getUserByEmail(parsed.data.email);
      if (!user) {
        await store.addAuditLog({
          actorId: null,
          actorEmail: parsed.data.email,
          actorRole: 'unknown',
          action: 'auth.login_failed',
          details: 'Unknown email',
          ip: extractClientIp(req),
        });
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }

      const valid = await verifyPassword(parsed.data.password, user.passwordHash);
      if (!valid) {
        await store.addAuditLog({
          actorId: user.id,
          actorEmail: user.email,
          actorRole: user.role,
          action: 'auth.login_failed',
          details: 'Invalid password',
          ip: extractClientIp(req),
        });
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }

      const rawToken = generateRandomToken(32);
      const csrfToken = generateRandomToken(24);
      const requiresTotp = Boolean(user.totpEnabled && user.totpSecret);
      const expiresAt = new Date(Date.now() + config.sessionTtlMs);

      await store.createSession({
        tokenHash: hashSessionToken(rawToken),
        userId: user.id,
        csrfToken,
        totpVerified: !requiresTotp,
        expiresAt,
        ip: extractClientIp(req),
        userAgent: String(req.headers['user-agent'] || '').slice(0, 200),
      });

      setSessionCookie(req, res, rawToken, config);

      if (!requiresTotp) {
        await store.updateUser(user.id, { lastLoginAt: new Date().toISOString() });
        await store.addAuditLog({
          actorId: user.id,
          actorEmail: user.email,
          actorRole: user.role,
          action: 'auth.login_success',
          ip: extractClientIp(req),
        });
      }

      res.json({
        user: toUserPublic(user),
        csrfToken,
        requiresTotp,
      });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/auth/2fa/verify', authLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const parsed = totpCodeSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid 2FA code.' });
        return;
      }
      const user = await store.getUserById(req.authUser!.id);
      if (!user || !user.totpSecret) {
        res.status(400).json({ error: 'Two-factor authentication is not enabled for this account.' });
        return;
      }
      if (!verifyTotpCode(user.totpSecret, parsed.data.code)) {
        await audit(req, 'auth.2fa_failed', 'user', user.id, 'Invalid TOTP token');
        res.status(401).json({ error: 'Invalid or expired authenticator code.' });
        return;
      }

      // Rotate session token after passing 2FA
      await store.deleteSession(req.authSession!.tokenHash);
      const newRawToken = generateRandomToken(32);
      const newCsrf = generateRandomToken(24);
      await store.createSession({
        tokenHash: hashSessionToken(newRawToken),
        userId: user.id,
        csrfToken: newCsrf,
        totpVerified: true,
        expiresAt: new Date(Date.now() + config.sessionTtlMs),
        ip: extractClientIp(req),
        userAgent: String(req.headers['user-agent'] || '').slice(0, 200),
      });
      await store.updateUser(user.id, { lastLoginAt: new Date().toISOString() });
      setSessionCookie(req, res, newRawToken, config);
      await audit(req, 'auth.login_success', 'user', user.id, 'Completed TOTP 2FA verification');

      res.json({ user: toUserPublic(user), csrfToken: newCsrf, requiresTotp: false });
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/auth/me', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    res.json({
      user: req.authUser,
      csrfToken: req.authSession!.csrfToken,
      requiresTotp: !req.authSession!.totpVerified,
    });
  });

  app.post('/api/auth/logout', async (req: Request, res: Response) => {
    const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
    if (rawToken && typeof rawToken === 'string') {
      await store.deleteSession(hashSessionToken(rawToken));
    }
    clearSessionCookie(req, res, config);
    res.json({ ok: true });
  });

  // TOTP enrollment endpoints (for currently authenticated & verified users)
  app.post('/api/auth/2fa/setup', requireAuth, requireTotpVerified, requireCsrf, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const setup = await generateTotpSetup(req.authUser!.email);
      await store.updateUser(req.authUser!.id, { totpPendingSecret: setup.secret });
      await audit(req, 'auth.2fa_setup_initiated', 'user', req.authUser!.id);
      res.json({
        secret: setup.secret,
        otpauthUrl: setup.otpauthUrl,
        qrDataUrl: setup.qrDataUrl,
      });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/auth/2fa/enable', requireAuth, requireTotpVerified, requireCsrf, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const parsed = totpCodeSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Enter the 6-digit code from your authenticator app.' });
        return;
      }
      const user = await store.getUserById(req.authUser!.id);
      if (!user || !user.totpPendingSecret) {
        res.status(400).json({ error: 'Start 2FA setup first to generate a QR code.' });
        return;
      }
      if (!verifyTotpCode(user.totpPendingSecret, parsed.data.code)) {
        res.status(400).json({ error: 'Code does not match. Check your device clock and try again.' });
        return;
      }
      const updated = await store.updateUser(user.id, {
        totpEnabled: true,
        totpSecret: user.totpPendingSecret,
        totpPendingSecret: null,
      });
      await audit(req, 'auth.2fa_enabled', 'user', user.id);
      res.json({ user: updated ? toUserPublic(updated) : req.authUser });
    } catch (err) {
      next(err);
    }
  });

  app.post('/api/auth/2fa/disable', requireAuth, requireTotpVerified, requireCsrf, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const updated = await store.updateUser(req.authUser!.id, {
        totpEnabled: false,
        totpSecret: null,
        totpPendingSecret: null,
      });
      await audit(req, 'auth.2fa_disabled', 'user', req.authUser!.id);
      res.json({ user: updated ? toUserPublic(updated) : req.authUser });
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // All routes below require authenticated + TOTP-verified session
  // ---------------------------------------------------------------------------
  app.use('/api/dashboard', requireAuth, requireTotpVerified);
  app.use('/api/feeds', requireAuth, requireTotpVerified);
  app.use('/api/indicators', requireAuth, requireTotpVerified);
  app.use('/api/alerts', requireAuth, requireTotpVerified);
  app.use('/api/model', requireAuth, requireTotpVerified);
  app.use('/api/users', requireAuth, requireTotpVerified);
  app.use('/api/audit', requireAuth, requireTotpVerified);
  app.use('/api/reports', requireAuth, requireTotpVerified);
  app.use('/api/stream', requireAuth, requireTotpVerified);

  // Real-time Server-Sent Events stream for live threat mapping & alerts
  app.get('/api/stream', (req: AuthenticatedRequest, res: Response) => {
    streamHub.subscribe(req, res);
  });

  // Dashboard Summary (all roles)
  app.get('/api/dashboard/summary', async (_req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const [indicators, alerts, feeds] = await Promise.all([
        store.getAllIndicators(5000),
        store.listAlerts({ limit: 500 }),
        store.getFeedStatuses(),
      ]);
      res.json(buildDashboardSummary(store.mode, indicators, alerts, feeds));
    } catch (err) {
      next(err);
    }
  });

  // Feed Status (all roles) & Manual Collect (Analyst + Admin)
  app.get('/api/feeds/status', async (_req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const feeds = await store.getFeedStatuses();
      res.json({ feeds });
    } catch (err) {
      next(err);
    }
  });

  app.post(
    '/api/feeds/collect',
    collectLimiter,
    requireCsrf,
    requireRole('admin', 'analyst'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const summary = await collectNow();
        await audit(
          req,
          'feeds.collect_manual',
          'feeds',
          undefined,
          `Fetched ${summary.fetched}, new ${summary.newIndicators}, dupes ${summary.duplicates}, invalid ${summary.invalid}, alerts ${summary.newAlerts}`,
        );
        res.json(summary);
      } catch (err) {
        next(err);
      }
    },
  );

  // Indicators (View all roles; Enrich Analyst + Admin)
  app.get('/api/indicators', async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const query = {
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        type: (typeof req.query.type === 'string' ? req.query.type : 'all') as IndicatorType | 'all',
        category: (typeof req.query.category === 'string' ? req.query.category : 'all') as ThreatCategory | 'all',
        severity: (typeof req.query.severity === 'string' ? req.query.severity : 'all') as SeverityBand | 'all',
        source: typeof req.query.source === 'string' ? req.query.source : 'all',
        isDemo: (typeof req.query.isDemo === 'string' ? req.query.isDemo : 'all') as 'all' | 'true' | 'false',
        sort: (typeof req.query.sort === 'string' ? req.query.sort : 'score_desc') as
          | 'score_desc'
          | 'score_asc'
          | 'lastSeen_desc'
          | 'lastSeen_asc',
        page: Math.max(1, Number(req.query.page || 1)),
        limit: Math.min(100, Math.max(1, Number(req.query.limit || 20))),
      };
      const result = await store.listIndicators(query);
      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/indicators/:id', async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const indicator = await store.getIndicatorById(String(req.params.id));
      if (!indicator) {
        res.status(404).json({ error: 'Indicator not found.' });
        return;
      }
      const allAlerts = await store.listAlerts({ limit: 500 });
      const relatedAlerts = allAlerts.filter((a) => a.indicatorId === indicator.id);
      res.json({ indicator, alerts: relatedAlerts });
    } catch (err) {
      next(err);
    }
  });

  app.post(
    '/api/indicators/:id/enrich',
    requireCsrf,
    requireRole('admin', 'analyst'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const indicator = await store.getIndicatorById(String(req.params.id));
        if (!indicator) {
          res.status(404).json({ error: 'Indicator not found.' });
          return;
        }
        const forceRefresh = Boolean(req.body?.forceRefresh);
        const results = await enrichIndicator(store, indicator, config, forceRefresh);

        // If ipwho.is returned live coordinates, persist them on the indicator & broadcast to live map
        const ipwho = results.find((r) => r.provider === 'ipwhois' && r.status === 'ok' && r.data);
        if (ipwho?.data) {
          const lat = Number(ipwho.data.latitude);
          const lon = Number(ipwho.data.longitude);
          if (Number.isFinite(lat) && Number.isFinite(lon) && (lat !== 0 || lon !== 0)) {
            const { record: updatedIndicator } = await store.upsertIndicator({
              key: `${indicator.type}:${indicator.value}`,
              value: indicator.value,
              type: indicator.type,
              category: indicator.category,
              classificationConfidence: indicator.classificationConfidence,
              classificationProbabilities: indicator.classificationProbabilities,
              description: indicator.description,
              tags: indicator.tags,
              sources: indicator.sources,
              feedConfidence: indicator.feedConfidence,
              isDemo: indicator.isDemo,
              score: indicator.score,
              severity: indicator.severity,
              scoreBreakdown: indicator.scoreBreakdown,
              geo: {
                country: String(ipwho.data.country || ipwho.data.countryCode || 'Unknown'),
                countryCode: ipwho.data.countryCode ? String(ipwho.data.countryCode) : undefined,
                city: ipwho.data.city ? String(ipwho.data.city) : undefined,
                lat,
                lon,
                asn: ipwho.data.asn ? `AS${ipwho.data.asn}` : undefined,
                org: ipwho.data.org ? String(ipwho.data.org) : undefined,
              },
              firstSeen: indicator.firstSeen,
              lastSeen: indicator.lastSeen,
            });
            streamHub.broadcast({
              type: 'indicator:upserted',
              timestamp: new Date().toISOString(),
              isNew: false,
              indicator: updatedIndicator,
            });
          }
        }

        await audit(req, 'indicator.enriched', 'indicator', indicator.id, indicator.value);
        res.json({ indicatorId: indicator.id, results });
      } catch (err) {
        next(err);
      }
    },
  );

  // Alerts (View all roles; Acknowledge / Close Analyst + Admin)
  app.get('/api/alerts', async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const status = (typeof req.query.status === 'string' ? req.query.status : 'all') as AlertStatus | 'all';
      const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)));
      const alerts = await store.listAlerts({ status, limit });
      res.json({ alerts, refreshedAt: new Date().toISOString() });
    } catch (err) {
      next(err);
    }
  });

  app.post(
    '/api/alerts/:id/acknowledge',
    requireCsrf,
    requireRole('admin', 'analyst'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const parsed = alertActionSchema.safeParse(req.body || {});
        if (!parsed.success) {
          res.status(400).json({ error: 'Invalid notes.' });
          return;
        }
        const existing = await store.getAlertById(String(req.params.id));
        if (!existing) {
          res.status(404).json({ error: 'Alert not found.' });
          return;
        }
        const updated = await store.updateAlert(existing.id, {
          status: 'acknowledged',
          acknowledgedBy: req.authUser!.email,
          acknowledgedAt: new Date().toISOString(),
          notes: parsed.data.notes ?? existing.notes,
        });
        if (updated) {
          streamHub.broadcast({ type: 'alert:updated', timestamp: new Date().toISOString(), alert: updated });
        }
        await audit(req, 'alert.acknowledged', 'alert', existing.id, existing.indicatorValue);
        res.json({ alert: updated });
      } catch (err) {
        next(err);
      }
    },
  );

  app.post(
    '/api/alerts/:id/close',
    requireCsrf,
    requireRole('admin', 'analyst'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const parsed = alertActionSchema.safeParse(req.body || {});
        if (!parsed.success) {
          res.status(400).json({ error: 'Invalid notes.' });
          return;
        }
        const existing = await store.getAlertById(String(req.params.id));
        if (!existing) {
          res.status(404).json({ error: 'Alert not found.' });
          return;
        }
        const updated = await store.updateAlert(existing.id, {
          status: 'closed',
          closedBy: req.authUser!.email,
          closedAt: new Date().toISOString(),
          notes: parsed.data.notes ?? existing.notes,
        });
        if (updated) {
          streamHub.broadcast({ type: 'alert:updated', timestamp: new Date().toISOString(), alert: updated });
        }
        await audit(req, 'alert.closed', 'alert', existing.id, existing.indicatorValue);
        res.json({ alert: updated });
      } catch (err) {
        next(err);
      }
    },
  );

  // ML Model Evaluation & Training
  app.get('/api/model/evaluation', async (_req: AuthenticatedRequest, res: Response) => {
    res.json({ evaluation: activeModel.evaluation });
  });

  app.post('/api/model/predict', requireCsrf, async (req: AuthenticatedRequest, res: Response) => {
    const parsed = predictSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Enter text describing an indicator or event.' });
      return;
    }
    const result = classifyThreatText(activeModel, parsed.data.text);
    res.json(result);
  });

  app.post(
    '/api/model/train-csv',
    requireCsrf,
    requireRole('admin'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const parsed = csvTrainSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: 'Upload a valid CSV file with text and label columns.' });
          return;
        }
        const csvResult = parseLabeledCsv(parsed.data.csv);
        if (csvResult.error) {
          res.status(400).json({ error: csvResult.error, skippedRows: csvResult.skippedRows });
          return;
        }
        const trained = trainThreatClassifier(csvResult.samples, {
          datasetSource: 'uploaded-csv',
          datasetName: parsed.data.datasetName || 'uploaded-dataset.csv',
          confidenceThreshold: parsed.data.confidenceThreshold ?? activeModel.confidenceThreshold,
        });
        activeModel = trained;
        await store.saveActiveModel(trained);
        await audit(
          req,
          'model.retrained_csv',
          'model',
          trained.version,
          `Samples=${csvResult.samples.length}, skipped=${csvResult.skippedRows}, testAcc=${trained.evaluation.accuracy}, macroF1=${trained.evaluation.macroF1}`,
        );
        res.json({ evaluation: trained.evaluation, skippedRows: csvResult.skippedRows });
      } catch (err) {
        next(err);
      }
    },
  );

  // User Management (Admin only)
  app.get('/api/users', requireRole('admin'), async (_req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const users = await store.listUsers();
      res.json({ users });
    } catch (err) {
      next(err);
    }
  });

  app.post(
    '/api/users',
    requireCsrf,
    requireRole('admin'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const parsed = createUserSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid user data.' });
          return;
        }
        const passwordHash = await hashPassword(parsed.data.password);
        const user = await store.createUser({
          email: parsed.data.email,
          name: parsed.data.name,
          passwordHash,
          role: parsed.data.role as Role,
        });
        await audit(req, 'user.created', 'user', user.id, `${user.email} (${user.role})`);
        res.status(201).json({ user: toUserPublic(user) });
      } catch (err) {
        next(err);
      }
    },
  );

  app.patch(
    '/api/users/:id',
    requireCsrf,
    requireRole('admin'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const parsed = updateUserSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid update.' });
          return;
        }
        const targetId = String(req.params.id);
        const patch: Record<string, unknown> = {};
        if (parsed.data.name) patch.name = parsed.data.name;
        if (parsed.data.role) {
          // Prevent removing the last admin's own role
          if (targetId === req.authUser!.id && parsed.data.role !== 'admin') {
            res.status(400).json({ error: 'You cannot demote your own admin account.' });
            return;
          }
          patch.role = parsed.data.role;
        }
        if (parsed.data.password) {
          patch.passwordHash = await hashPassword(parsed.data.password);
        }
        const updated = await store.updateUser(targetId, patch);
        if (!updated) {
          res.status(404).json({ error: 'User not found.' });
          return;
        }
        await audit(req, 'user.updated', 'user', targetId, `${updated.email} -> role=${updated.role}`);
        res.json({ user: toUserPublic(updated) });
      } catch (err) {
        next(err);
      }
    },
  );

  app.delete(
    '/api/users/:id',
    requireCsrf,
    requireRole('admin'),
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const targetId = String(req.params.id);
        if (targetId === req.authUser!.id) {
          res.status(400).json({ error: 'You cannot delete your own account.' });
          return;
        }
        const existing = await store.getUserById(targetId);
        if (!existing) {
          res.status(404).json({ error: 'User not found.' });
          return;
        }
        await store.deleteUser(targetId);
        await audit(req, 'user.deleted', 'user', targetId, existing.email);
        res.json({ ok: true });
      } catch (err) {
        next(err);
      }
    },
  );

  // Audit Log (Admin only)
  app.get('/api/audit', requireRole('admin'), async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const limit = Math.min(300, Math.max(10, Number(req.query.limit || 100)));
      const logs = await store.listAuditLogs(limit);
      res.json({ logs });
    } catch (err) {
      next(err);
    }
  });

  // PDF Report Export (All roles: Admin, Analyst, Read-only)
  app.get('/api/reports/pdf', async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const [indicators, alerts, feeds] = await Promise.all([
        store.getAllIndicators(500),
        store.listAlerts({ limit: 100 }),
        store.getFeedStatuses(),
      ]);
      const summary = buildDashboardSummary(store.mode, indicators, alerts, feeds);
      const buffer = await buildThreatReportPdf({
        generatedBy: req.authUser!.email,
        summary,
        indicators,
        alerts,
      });

      await audit(req, 'report.pdf_exported', 'report', undefined, `Exported ${indicators.length} indicators`);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="sentinel-grid-report-${new Date().toISOString().slice(0, 10)}.pdf"`);
      res.setHeader('Content-Length', String(buffer.length));
      res.send(buffer);
    } catch (err) {
      next(err);
    }
  });

  // 404 for unknown /api routes
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  // Central error handler
  app.use((err: Error & { statusCode?: number; status?: number }, _req: Request, res: Response, _next: NextFunction) => {
    const status = err.statusCode || err.status || 500;
    if (status >= 500) {
      logger.error('Unhandled server error', { error: err.message, stack: err.stack });
    }
    res.status(status).json({
      error: status >= 500 ? 'Internal server error.' : err.message,
    });
  });

  return { app, getModel: () => activeModel, collectNow, streamHub };
}
