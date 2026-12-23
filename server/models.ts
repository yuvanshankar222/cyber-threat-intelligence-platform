import mongoose, { Schema } from 'mongoose';

const UserSchema = new Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true, trim: true, index: true },
    name: { type: String, required: true, trim: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ['admin', 'analyst', 'readonly'], required: true, default: 'readonly', index: true },
    totpEnabled: { type: Boolean, default: false },
    totpSecret: { type: String, default: null },
    totpPendingSecret: { type: String, default: null },
    lastLoginAt: { type: Date, default: null },
  },
  { timestamps: true },
);

const SessionSchema = new Schema(
  {
    tokenHash: { type: String, required: true, unique: true, index: true },
    userId: { type: String, required: true, index: true },
    csrfToken: { type: String, required: true },
    totpVerified: { type: Boolean, default: true },
    expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
    ip: { type: String, default: '' },
    userAgent: { type: String, default: '' },
  },
  { timestamps: true },
);

const ScoreComponentSchema = new Schema(
  {
    label: String,
    rawScore: Number,
    weight: Number,
    weightedScore: Number,
    detail: String,
  },
  { _id: false },
);

const IndicatorSchema = new Schema(
  {
    key: { type: String, required: true, unique: true, index: true },
    value: { type: String, required: true, index: true },
    type: {
      type: String,
      enum: ['ip', 'url', 'domain', 'hash_md5', 'hash_sha1', 'hash_sha256'],
      required: true,
      index: true,
    },
    category: {
      type: String,
      enum: ['phishing', 'botnet', 'malware', 'APT', 'unknown'],
      required: true,
      index: true,
    },
    classificationConfidence: { type: Number, required: true, default: 0 },
    classificationProbabilities: { type: Schema.Types.Mixed, default: {} },
    description: { type: String, default: '' },
    tags: { type: [String], default: [] },
    sources: { type: [String], default: [], index: true },
    feedConfidence: { type: Number, default: 50 },
    isDemo: { type: Boolean, default: false, index: true },
    score: { type: Number, required: true, index: true },
    severity: { type: String, enum: ['Low', 'Medium', 'High'], required: true, index: true },
    scoreBreakdown: {
      total: Number,
      band: String,
      category: ScoreComponentSchema,
      confidence: ScoreComponentSchema,
      recency: ScoreComponentSchema,
      sources: ScoreComponentSchema,
    },
    geo: {
      type: new Schema(
        {
          country: String,
          countryCode: String,
          city: String,
          lat: Number,
          lon: Number,
          asn: String,
          org: String,
        },
        { _id: false },
      ),
      default: null,
    },
    firstSeen: { type: Date, required: true },
    lastSeen: { type: Date, required: true, index: true },
  },
  { timestamps: true },
);

// Compound indexes for high-throughput (1,000+ indicators/hr) filtered dashboard & history queries
IndicatorSchema.index({ severity: 1, lastSeen: -1 });
IndicatorSchema.index({ category: 1, score: -1 });
IndicatorSchema.index({ createdAt: -1 });

const AlertSchema = new Schema(
  {
    indicatorId: { type: String, required: true, unique: true, index: true },
    indicatorValue: { type: String, required: true },
    indicatorType: { type: String, required: true },
    category: { type: String, required: true },
    score: { type: Number, required: true },
    severity: { type: String, enum: ['Low', 'Medium', 'High'], required: true },
    sources: { type: [String], default: [] },
    isDemo: { type: Boolean, default: false },
    status: { type: String, enum: ['open', 'acknowledged', 'closed'], default: 'open', index: true },
    title: { type: String, required: true },
    acknowledgedBy: { type: String, default: null },
    acknowledgedAt: { type: Date, default: null },
    closedBy: { type: String, default: null },
    closedAt: { type: Date, default: null },
    notes: { type: String, default: '' },
  },
  { timestamps: true },
);
AlertSchema.index({ status: 1, createdAt: -1 });

const EnrichmentCacheSchema = new Schema(
  {
    cacheKey: { type: String, required: true, unique: true, index: true },
    provider: { type: String, required: true },
    indicatorValue: { type: String, required: true, index: true },
    result: { type: Schema.Types.Mixed, required: true },
    expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
  },
  { timestamps: true },
);

const FeedStatusSchema = new Schema(
  {
    feedName: { type: String, enum: ['otx', 'abuseipdb'], required: true, unique: true },
    displayName: { type: String, required: true },
    mode: { type: String, enum: ['live', 'demo'], default: 'demo' },
    status: { type: String, enum: ['ok', 'error', 'rate_limited', 'idle'], default: 'idle' },
    lastRunAt: { type: Date, default: null },
    lastDurationMs: { type: Number, default: 0 },
    lastFetchedCount: { type: Number, default: 0 },
    lastNewCount: { type: Number, default: 0 },
    lastDuplicateCount: { type: Number, default: 0 },
    lastError: { type: String, default: null },
    nextScheduledAt: { type: Date, default: null },
  },
  { timestamps: true },
);

const ModelStateSchema = new Schema(
  {
    key: { type: String, required: true, unique: true, default: 'active' },
    serialized: { type: Schema.Types.Mixed, required: true },
  },
  { timestamps: true },
);

const AuditLogSchema = new Schema(
  {
    actorId: { type: String, default: null },
    actorEmail: { type: String, required: true },
    actorRole: { type: String, required: true },
    action: { type: String, required: true, index: true },
    targetType: { type: String, default: '' },
    targetId: { type: String, default: '' },
    details: { type: String, default: '' },
    ip: { type: String, default: '' },
    timestamp: { type: Date, default: Date.now, index: true },
  },
  { timestamps: false },
);

export const UserModel = mongoose.models.User || mongoose.model('User', UserSchema);
export const SessionModel = mongoose.models.Session || mongoose.model('Session', SessionSchema);
export const IndicatorModel = mongoose.models.Indicator || mongoose.model('Indicator', IndicatorSchema);
export const AlertModel = mongoose.models.Alert || mongoose.model('Alert', AlertSchema);
export const EnrichmentCacheModel =
  mongoose.models.EnrichmentCache || mongoose.model('EnrichmentCache', EnrichmentCacheSchema);
export const FeedStatusModel = mongoose.models.FeedStatus || mongoose.model('FeedStatus', FeedStatusSchema);
export const ModelStateModel = mongoose.models.ModelState || mongoose.model('ModelState', ModelStateSchema);
export const AuditLogModel = mongoose.models.AuditLog || mongoose.model('AuditLog', AuditLogSchema);
