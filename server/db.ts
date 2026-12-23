import crypto from 'crypto';
import mongoose from 'mongoose';
import type {
  AlertRecord,
  AlertStatus,
  AuditLogRecord,
  EnrichmentProviderResult,
  FeedStatusRecord,
  IndicatorRecord,
  IndicatorType,
  PaginatedResponse,
  Role,
  SeverityBand,
  ThreatCategory,
  UserPublic,
} from '../src/types';
import { logger } from './logger';
import type { SerializedClassifierModel } from './ml/classifier';
import {
  AlertModel,
  AuditLogModel,
  EnrichmentCacheModel,
  FeedStatusModel,
  IndicatorModel,
  ModelStateModel,
  SessionModel,
  UserModel,
} from './models';

export interface StoredUser {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  role: Role;
  totpEnabled: boolean;
  totpSecret: string | null;
  totpPendingSecret: string | null;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface StoredSession {
  tokenHash: string;
  userId: string;
  csrfToken: string;
  totpVerified: boolean;
  expiresAt: Date;
  ip: string;
  userAgent: string;
}

export interface IndicatorQuery {
  search?: string;
  type?: IndicatorType | 'all';
  category?: ThreatCategory | 'all';
  severity?: SeverityBand | 'all';
  source?: string;
  isDemo?: 'all' | 'true' | 'false';
  sort?: 'score_desc' | 'score_asc' | 'lastSeen_desc' | 'lastSeen_asc';
  page?: number;
  limit?: number;
}

export interface IndicatorUpsertInput {
  key: string;
  value: string;
  type: IndicatorType;
  category: ThreatCategory;
  classificationConfidence: number;
  classificationProbabilities: Record<ThreatCategory, number>;
  description: string;
  tags: string[];
  sources: string[];
  feedConfidence: number;
  isDemo: boolean;
  score: number;
  severity: SeverityBand;
  scoreBreakdown: IndicatorRecord['scoreBreakdown'];
  geo?: IndicatorRecord['geo'];
  firstSeen: string;
  lastSeen: string;
}

export interface DataStore {
  readonly mode: 'mongodb' | 'in-memory-preview';
  close(): Promise<void>;

  // Users
  countUsers(): Promise<number>;
  getUserByEmail(email: string): Promise<StoredUser | null>;
  getUserById(id: string): Promise<StoredUser | null>;
  listUsers(): Promise<UserPublic[]>;
  createUser(input: { email: string; name: string; passwordHash: string; role: Role }): Promise<StoredUser>;
  updateUser(id: string, patch: Partial<Omit<StoredUser, 'id' | 'createdAt'>>): Promise<StoredUser | null>;
  deleteUser(id: string): Promise<boolean>;

  // Sessions
  createSession(session: StoredSession): Promise<void>;
  getSession(tokenHash: string): Promise<StoredSession | null>;
  deleteSession(tokenHash: string): Promise<void>;
  deleteSessionsForUser(userId: string): Promise<void>;

  // Indicators
  getIndicatorByKey(key: string): Promise<IndicatorRecord | null>;
  getIndicatorById(id: string): Promise<IndicatorRecord | null>;
  upsertIndicator(input: IndicatorUpsertInput): Promise<{ record: IndicatorRecord; isNew: boolean }>;
  listIndicators(query: IndicatorQuery): Promise<PaginatedResponse<IndicatorRecord>>;
  getAllIndicators(limit?: number): Promise<IndicatorRecord[]>;

  // Alerts
  createAlertIfMissing(input: Omit<AlertRecord, 'id' | 'createdAt' | 'updatedAt'>): Promise<{
    alert: AlertRecord;
    created: boolean;
  }>;
  getAlertById(id: string): Promise<AlertRecord | null>;
  listAlerts(filter?: { status?: AlertStatus | 'all'; limit?: number }): Promise<AlertRecord[]>;
  updateAlert(
    id: string,
    patch: Partial<Pick<AlertRecord, 'status' | 'acknowledgedBy' | 'acknowledgedAt' | 'closedBy' | 'closedAt' | 'notes'>>,
  ): Promise<AlertRecord | null>;

  // Enrichment cache
  getCachedEnrichment(cacheKey: string): Promise<EnrichmentProviderResult | null>;
  setCachedEnrichment(
    cacheKey: string,
    provider: string,
    indicatorValue: string,
    result: EnrichmentProviderResult,
    ttlMs: number,
  ): Promise<void>;

  // Feeds
  getFeedStatuses(): Promise<FeedStatusRecord[]>;
  upsertFeedStatus(status: FeedStatusRecord): Promise<FeedStatusRecord>;

  // ML Model
  getActiveModel(): Promise<SerializedClassifierModel | null>;
  saveActiveModel(model: SerializedClassifierModel): Promise<void>;

  // Audit Log
  addAuditLog(entry: Omit<AuditLogRecord, 'id' | 'timestamp'>): Promise<AuditLogRecord>;
  listAuditLogs(limit?: number): Promise<AuditLogRecord[]>;
}

export function toUserPublic(u: StoredUser): UserPublic {
  return {
    id: u.id,
    email: u.email,
    name: u.name,
    role: u.role,
    totpEnabled: u.totpEnabled,
    createdAt: u.createdAt,
    lastLoginAt: u.lastLoginAt,
  };
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function newId(): string {
  return crypto.randomUUID();
}

/**
 * In-memory fallback store used strictly when MONGODB_URI is not configured
 * so the platform remains runnable in preview environments.
 */
export class MemoryDataStore implements DataStore {
  readonly mode = 'in-memory-preview' as const;
  private users = new Map<string, StoredUser>();
  private sessions = new Map<string, StoredSession>();
  private indicators = new Map<string, IndicatorRecord & { key: string }>();
  private indicatorIdToKey = new Map<string, string>();
  private alerts = new Map<string, AlertRecord>();
  private alertIndicatorIds = new Map<string, string>();
  private enrichCache = new Map<string, { result: EnrichmentProviderResult; expiresAt: number }>();
  private feeds = new Map<string, FeedStatusRecord>();
  private activeModel: SerializedClassifierModel | null = null;
  private auditLogs: AuditLogRecord[] = [];

  async close(): Promise<void> {}

  async countUsers(): Promise<number> {
    return this.users.size;
  }

  async getUserByEmail(email: string): Promise<StoredUser | null> {
    const lower = email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email === lower) return { ...u };
    }
    return null;
  }

  async getUserById(id: string): Promise<StoredUser | null> {
    const u = this.users.get(id);
    return u ? { ...u } : null;
  }

  async listUsers(): Promise<UserPublic[]> {
    return Array.from(this.users.values())
      .sort((a, b) => a.email.localeCompare(b.email))
      .map(toUserPublic);
  }

  async createUser(input: { email: string; name: string; passwordHash: string; role: Role }): Promise<StoredUser> {
    const email = input.email.toLowerCase();
    for (const existing of this.users.values()) {
      if (existing.email === email) {
        const err = new Error('A user with this email already exists.') as Error & { statusCode?: number };
        err.statusCode = 409;
        throw err;
      }
    }
    const user: StoredUser = {
      id: newId(),
      email,
      name: input.name,
      passwordHash: input.passwordHash,
      role: input.role,
      totpEnabled: false,
      totpSecret: null,
      totpPendingSecret: null,
      createdAt: new Date().toISOString(),
      lastLoginAt: null,
    };
    this.users.set(user.id, user);
    return { ...user };
  }

  async updateUser(id: string, patch: Partial<Omit<StoredUser, 'id' | 'createdAt'>>): Promise<StoredUser | null> {
    const existing = this.users.get(id);
    if (!existing) return null;
    const updated: StoredUser = {
      ...existing,
      ...patch,
      email: patch.email ? patch.email.toLowerCase() : existing.email,
    };
    this.users.set(id, updated);
    return { ...updated };
  }

  async deleteUser(id: string): Promise<boolean> {
    const deleted = this.users.delete(id);
    if (deleted) {
      await this.deleteSessionsForUser(id);
    }
    return deleted;
  }

  async createSession(session: StoredSession): Promise<void> {
    this.sessions.set(session.tokenHash, { ...session });
  }

  async getSession(tokenHash: string): Promise<StoredSession | null> {
    const s = this.sessions.get(tokenHash);
    if (!s) return null;
    if (s.expiresAt.getTime() <= Date.now()) {
      this.sessions.delete(tokenHash);
      return null;
    }
    return { ...s };
  }

  async deleteSession(tokenHash: string): Promise<void> {
    this.sessions.delete(tokenHash);
  }

  async deleteSessionsForUser(userId: string): Promise<void> {
    for (const [hash, s] of this.sessions.entries()) {
      if (s.userId === userId) {
        this.sessions.delete(hash);
      }
    }
  }

  async getIndicatorByKey(key: string): Promise<IndicatorRecord | null> {
    const rec = this.indicators.get(key);
    if (!rec) return null;
    const { key: _k, ...rest } = rec;
    return { ...rest };
  }

  async getIndicatorById(id: string): Promise<IndicatorRecord | null> {
    const key = this.indicatorIdToKey.get(id);
    if (!key) return null;
    return this.getIndicatorByKey(key);
  }

  async upsertIndicator(input: IndicatorUpsertInput): Promise<{ record: IndicatorRecord; isNew: boolean }> {
    const now = new Date().toISOString();
    const existing = this.indicators.get(input.key);
    if (existing) {
      const updated: IndicatorRecord & { key: string } = {
        ...existing,
        ...input,
        id: existing.id,
        firstSeen: existing.firstSeen < input.firstSeen ? existing.firstSeen : input.firstSeen,
        lastSeen: existing.lastSeen > input.lastSeen ? existing.lastSeen : input.lastSeen,
        createdAt: existing.createdAt,
        updatedAt: now,
      };
      this.indicators.set(input.key, updated);
      const { key: _k, ...record } = updated;
      return { record: { ...record }, isNew: false };
    }
    const id = newId();
    const created: IndicatorRecord & { key: string } = {
      ...input,
      id,
      createdAt: now,
      updatedAt: now,
    };
    this.indicators.set(input.key, created);
    this.indicatorIdToKey.set(id, input.key);
    const { key: _k, ...record } = created;
    return { record: { ...record }, isNew: true };
  }

  async listIndicators(query: IndicatorQuery): Promise<PaginatedResponse<IndicatorRecord>> {
    const page = Math.max(1, query.page || 1);
    const limit = Math.min(100, Math.max(1, query.limit || 20));
    const search = (query.search || '').trim().toLowerCase();

    let items = Array.from(this.indicators.values()).map(({ key: _k, ...rest }) => rest);

    if (search) {
      items = items.filter(
        (item) =>
          item.value.toLowerCase().includes(search) ||
          item.description.toLowerCase().includes(search) ||
          item.sources.some((s) => s.toLowerCase().includes(search)) ||
          item.tags.some((t) => t.toLowerCase().includes(search)) ||
          (item.geo?.country || '').toLowerCase().includes(search),
      );
    }
    if (query.type && query.type !== 'all') {
      items = items.filter((item) => item.type === query.type);
    }
    if (query.category && query.category !== 'all') {
      items = items.filter((item) => item.category === query.category);
    }
    if (query.severity && query.severity !== 'all') {
      items = items.filter((item) => item.severity === query.severity);
    }
    if (query.source && query.source !== 'all') {
      const target = query.source.toLowerCase();
      items = items.filter((item) => item.sources.some((s) => s.toLowerCase().includes(target)));
    }
    if (query.isDemo === 'true') {
      items = items.filter((item) => item.isDemo);
    } else if (query.isDemo === 'false') {
      items = items.filter((item) => !item.isDemo);
    }

    switch (query.sort) {
      case 'score_asc':
        items.sort((a, b) => a.score - b.score);
        break;
      case 'lastSeen_asc':
        items.sort((a, b) => a.lastSeen.localeCompare(b.lastSeen));
        break;
      case 'lastSeen_desc':
        items.sort((a, b) => b.lastSeen.localeCompare(a.lastSeen));
        break;
      case 'score_desc':
      default:
        items.sort((a, b) => b.score - a.score || b.lastSeen.localeCompare(a.lastSeen));
        break;
    }

    const total = items.length;
    const totalPages = Math.max(1, Math.ceil(total / limit));
    const offset = (page - 1) * limit;
    return {
      items: items.slice(offset, offset + limit),
      total,
      page,
      limit,
      totalPages,
    };
  }

  async getAllIndicators(limit = 5000): Promise<IndicatorRecord[]> {
    return Array.from(this.indicators.values())
      .map(({ key: _k, ...rest }) => rest)
      .sort((a, b) => b.score - a.score)
      .slice(0, limit);
  }

  async createAlertIfMissing(input: Omit<AlertRecord, 'id' | 'createdAt' | 'updatedAt'>): Promise<{
    alert: AlertRecord;
    created: boolean;
  }> {
    const existingId = this.alertIndicatorIds.get(input.indicatorId);
    if (existingId) {
      const existing = this.alerts.get(existingId);
      if (existing) {
        return { alert: { ...existing }, created: false };
      }
    }
    const now = new Date().toISOString();
    const alert: AlertRecord = {
      ...input,
      id: newId(),
      createdAt: now,
      updatedAt: now,
    };
    this.alerts.set(alert.id, alert);
    this.alertIndicatorIds.set(input.indicatorId, alert.id);
    return { alert: { ...alert }, created: true };
  }

  async getAlertById(id: string): Promise<AlertRecord | null> {
    const a = this.alerts.get(id);
    return a ? { ...a } : null;
  }

  async listAlerts(filter?: { status?: AlertStatus | 'all'; limit?: number }): Promise<AlertRecord[]> {
    let items = Array.from(this.alerts.values());
    if (filter?.status && filter.status !== 'all') {
      items = items.filter((a) => a.status === filter.status);
    }
    items.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return items.slice(0, filter?.limit ?? 100);
  }

  async updateAlert(
    id: string,
    patch: Partial<Pick<AlertRecord, 'status' | 'acknowledgedBy' | 'acknowledgedAt' | 'closedBy' | 'closedAt' | 'notes'>>,
  ): Promise<AlertRecord | null> {
    const existing = this.alerts.get(id);
    if (!existing) return null;
    const updated: AlertRecord = {
      ...existing,
      ...patch,
      updatedAt: new Date().toISOString(),
    };
    this.alerts.set(id, updated);
    return { ...updated };
  }

  async getCachedEnrichment(cacheKey: string): Promise<EnrichmentProviderResult | null> {
    const entry = this.enrichCache.get(cacheKey);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.enrichCache.delete(cacheKey);
      return null;
    }
    return { ...entry.result, cached: true };
  }

  async setCachedEnrichment(
    cacheKey: string,
    _provider: string,
    _indicatorValue: string,
    result: EnrichmentProviderResult,
    ttlMs: number,
  ): Promise<void> {
    this.enrichCache.set(cacheKey, {
      result: { ...result, cached: false },
      expiresAt: Date.now() + ttlMs,
    });
  }

  async getFeedStatuses(): Promise<FeedStatusRecord[]> {
    return Array.from(this.feeds.values()).sort((a, b) => a.feedName.localeCompare(b.feedName));
  }

  async upsertFeedStatus(status: FeedStatusRecord): Promise<FeedStatusRecord> {
    this.feeds.set(status.feedName, { ...status });
    return { ...status };
  }

  async getActiveModel(): Promise<SerializedClassifierModel | null> {
    return this.activeModel ? JSON.parse(JSON.stringify(this.activeModel)) : null;
  }

  async saveActiveModel(model: SerializedClassifierModel): Promise<void> {
    this.activeModel = JSON.parse(JSON.stringify(model));
  }

  async addAuditLog(entry: Omit<AuditLogRecord, 'id' | 'timestamp'>): Promise<AuditLogRecord> {
    const record: AuditLogRecord = {
      ...entry,
      id: newId(),
      timestamp: new Date().toISOString(),
    };
    this.auditLogs.unshift(record);
    if (this.auditLogs.length > 2000) {
      this.auditLogs.length = 2000;
    }
    return record;
  }

  async listAuditLogs(limit = 100): Promise<AuditLogRecord[]> {
    return this.auditLogs.slice(0, limit);
  }
}

/**
 * MongoDB Atlas data store backed by Mongoose with compound & TTL indexes.
 */
export class MongoDataStore implements DataStore {
  readonly mode = 'mongodb' as const;

  static async connect(uri: string): Promise<MongoDataStore> {
    await mongoose.connect(uri, {
      serverSelectionTimeoutMS: 10000,
      maxPoolSize: 20,
    });
    // Ensure indexes are built on startup
    await Promise.all([
      UserModel.syncIndexes(),
      SessionModel.syncIndexes(),
      IndicatorModel.syncIndexes(),
      AlertModel.syncIndexes(),
      EnrichmentCacheModel.syncIndexes(),
      FeedStatusModel.syncIndexes(),
      AuditLogModel.syncIndexes(),
    ]);
    logger.info('Connected to MongoDB Atlas and synced indexes');
    return new MongoDataStore();
  }

  async close(): Promise<void> {
    await mongoose.disconnect();
  }

  private mapUser(doc: Record<string, unknown>): StoredUser {
    return {
      id: String(doc._id),
      email: String(doc.email),
      name: String(doc.name),
      passwordHash: String(doc.passwordHash),
      role: doc.role as Role,
      totpEnabled: Boolean(doc.totpEnabled),
      totpSecret: doc.totpSecret ? String(doc.totpSecret) : null,
      totpPendingSecret: doc.totpPendingSecret ? String(doc.totpPendingSecret) : null,
      createdAt: doc.createdAt instanceof Date ? doc.createdAt.toISOString() : String(doc.createdAt),
      lastLoginAt: doc.lastLoginAt instanceof Date ? doc.lastLoginAt.toISOString() : null,
    };
  }

  private mapIndicator(doc: Record<string, unknown>): IndicatorRecord {
    return {
      id: String(doc._id),
      value: String(doc.value),
      type: doc.type as IndicatorType,
      category: doc.category as ThreatCategory,
      classificationConfidence: Number(doc.classificationConfidence || 0),
      classificationProbabilities: (doc.classificationProbabilities || {}) as Record<ThreatCategory, number>,
      description: String(doc.description || ''),
      tags: Array.isArray(doc.tags) ? (doc.tags as string[]) : [],
      sources: Array.isArray(doc.sources) ? (doc.sources as string[]) : [],
      feedConfidence: Number(doc.feedConfidence || 50),
      isDemo: Boolean(doc.isDemo),
      score: Number(doc.score || 0),
      severity: doc.severity as SeverityBand,
      scoreBreakdown: doc.scoreBreakdown as IndicatorRecord['scoreBreakdown'],
      geo: (doc.geo as IndicatorRecord['geo']) || null,
      firstSeen: doc.firstSeen instanceof Date ? doc.firstSeen.toISOString() : String(doc.firstSeen),
      lastSeen: doc.lastSeen instanceof Date ? doc.lastSeen.toISOString() : String(doc.lastSeen),
      createdAt: doc.createdAt instanceof Date ? doc.createdAt.toISOString() : String(doc.createdAt),
      updatedAt: doc.updatedAt instanceof Date ? doc.updatedAt.toISOString() : String(doc.updatedAt),
    };
  }

  private mapAlert(doc: Record<string, unknown>): AlertRecord {
    return {
      id: String(doc._id),
      indicatorId: String(doc.indicatorId),
      indicatorValue: String(doc.indicatorValue),
      indicatorType: doc.indicatorType as IndicatorType,
      category: doc.category as ThreatCategory,
      score: Number(doc.score),
      severity: doc.severity as SeverityBand,
      sources: Array.isArray(doc.sources) ? (doc.sources as string[]) : [],
      isDemo: Boolean(doc.isDemo),
      status: doc.status as AlertStatus,
      title: String(doc.title),
      acknowledgedBy: doc.acknowledgedBy ? String(doc.acknowledgedBy) : null,
      acknowledgedAt: doc.acknowledgedAt instanceof Date ? doc.acknowledgedAt.toISOString() : null,
      closedBy: doc.closedBy ? String(doc.closedBy) : null,
      closedAt: doc.closedAt instanceof Date ? doc.closedAt.toISOString() : null,
      notes: String(doc.notes || ''),
      createdAt: doc.createdAt instanceof Date ? doc.createdAt.toISOString() : String(doc.createdAt),
      updatedAt: doc.updatedAt instanceof Date ? doc.updatedAt.toISOString() : String(doc.updatedAt),
    };
  }

  async countUsers(): Promise<number> {
    return UserModel.countDocuments();
  }

  async getUserByEmail(email: string): Promise<StoredUser | null> {
    const doc = await UserModel.findOne({ email: email.toLowerCase() }).lean();
    return doc ? this.mapUser(doc as Record<string, unknown>) : null;
  }

  async getUserById(id: string): Promise<StoredUser | null> {
    if (!mongoose.isValidObjectId(id)) return null;
    const doc = await UserModel.findById(id).lean();
    return doc ? this.mapUser(doc as Record<string, unknown>) : null;
  }

  async listUsers(): Promise<UserPublic[]> {
    const docs = await UserModel.find().sort({ email: 1 }).lean();
    return docs.map((d) => toUserPublic(this.mapUser(d as Record<string, unknown>)));
  }

  async createUser(input: { email: string; name: string; passwordHash: string; role: Role }): Promise<StoredUser> {
    try {
      const doc = await UserModel.create({
        email: input.email.toLowerCase(),
        name: input.name,
        passwordHash: input.passwordHash,
        role: input.role,
      });
      return this.mapUser(doc.toObject() as unknown as Record<string, unknown>);
    } catch (err: unknown) {
      if ((err as { code?: number }).code === 11000) {
        const dup = new Error('A user with this email already exists.') as Error & { statusCode?: number };
        dup.statusCode = 409;
        throw dup;
      }
      throw err;
    }
  }

  async updateUser(id: string, patch: Partial<Omit<StoredUser, 'id' | 'createdAt'>>): Promise<StoredUser | null> {
    if (!mongoose.isValidObjectId(id)) return null;
    const updateData: Record<string, unknown> = { ...patch };
    if (patch.lastLoginAt) updateData.lastLoginAt = new Date(patch.lastLoginAt);
    const doc = await UserModel.findByIdAndUpdate(id, { $set: updateData }, { new: true }).lean();
    return doc ? this.mapUser(doc as Record<string, unknown>) : null;
  }

  async deleteUser(id: string): Promise<boolean> {
    if (!mongoose.isValidObjectId(id)) return false;
    const res = await UserModel.findByIdAndDelete(id);
    if (res) {
      await this.deleteSessionsForUser(id);
      return true;
    }
    return false;
  }

  async createSession(session: StoredSession): Promise<void> {
    await SessionModel.create(session);
  }

  async getSession(tokenHash: string): Promise<StoredSession | null> {
    const doc = (await SessionModel.findOne({ tokenHash }).lean()) as Record<string, unknown> | null;
    if (!doc) return null;
    const expiresAt = doc.expiresAt instanceof Date ? doc.expiresAt : new Date(String(doc.expiresAt));
    if (expiresAt.getTime() <= Date.now()) {
      await SessionModel.deleteOne({ tokenHash });
      return null;
    }
    return {
      tokenHash: String(doc.tokenHash),
      userId: String(doc.userId),
      csrfToken: String(doc.csrfToken),
      totpVerified: Boolean(doc.totpVerified),
      expiresAt,
      ip: String(doc.ip || ''),
      userAgent: String(doc.userAgent || ''),
    };
  }

  async deleteSession(tokenHash: string): Promise<void> {
    await SessionModel.deleteOne({ tokenHash });
  }

  async deleteSessionsForUser(userId: string): Promise<void> {
    await SessionModel.deleteMany({ userId });
  }

  async getIndicatorByKey(key: string): Promise<IndicatorRecord | null> {
    const doc = await IndicatorModel.findOne({ key }).lean();
    return doc ? this.mapIndicator(doc as Record<string, unknown>) : null;
  }

  async getIndicatorById(id: string): Promise<IndicatorRecord | null> {
    if (!mongoose.isValidObjectId(id)) return null;
    const doc = await IndicatorModel.findById(id).lean();
    return doc ? this.mapIndicator(doc as Record<string, unknown>) : null;
  }

  async upsertIndicator(input: IndicatorUpsertInput): Promise<{ record: IndicatorRecord; isNew: boolean }> {
    const existing = await IndicatorModel.findOne({ key: input.key }).lean();
    const doc = await IndicatorModel.findOneAndUpdate(
      { key: input.key },
      {
        $set: {
          ...input,
          lastSeen: new Date(input.lastSeen),
        },
        $setOnInsert: {
          firstSeen: new Date(input.firstSeen),
        },
      },
      { upsert: true, new: true },
    ).lean();
    return {
      record: this.mapIndicator(doc as Record<string, unknown>),
      isNew: !existing,
    };
  }

  async listIndicators(query: IndicatorQuery): Promise<PaginatedResponse<IndicatorRecord>> {
    const page = Math.max(1, query.page || 1);
    const limit = Math.min(100, Math.max(1, query.limit || 20));
    const filter: Record<string, unknown> = {};

    const search = (query.search || '').trim();
    if (search) {
      const re = new RegExp(escapeRegex(search), 'i');
      filter.$or = [{ value: re }, { description: re }, { sources: re }, { tags: re }, { 'geo.country': re }];
    }
    if (query.type && query.type !== 'all') filter.type = query.type;
    if (query.category && query.category !== 'all') filter.category = query.category;
    if (query.severity && query.severity !== 'all') filter.severity = query.severity;
    if (query.source && query.source !== 'all') {
      filter.sources = new RegExp(escapeRegex(query.source), 'i');
    }
    if (query.isDemo === 'true') filter.isDemo = true;
    else if (query.isDemo === 'false') filter.isDemo = false;

    let sortObj: Record<string, 1 | -1> = { score: -1, lastSeen: -1 };
    if (query.sort === 'score_asc') sortObj = { score: 1 };
    else if (query.sort === 'lastSeen_desc') sortObj = { lastSeen: -1 };
    else if (query.sort === 'lastSeen_asc') sortObj = { lastSeen: 1 };

    const [total, docs] = await Promise.all([
      IndicatorModel.countDocuments(filter),
      IndicatorModel.find(filter)
        .sort(sortObj)
        .skip((page - 1) * limit)
        .limit(limit)
        .lean(),
    ]);

    return {
      items: docs.map((d) => this.mapIndicator(d as Record<string, unknown>)),
      total,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    };
  }

  async getAllIndicators(limit = 5000): Promise<IndicatorRecord[]> {
    const docs = await IndicatorModel.find().sort({ score: -1 }).limit(limit).lean();
    return docs.map((d) => this.mapIndicator(d as Record<string, unknown>));
  }

  async createAlertIfMissing(input: Omit<AlertRecord, 'id' | 'createdAt' | 'updatedAt'>): Promise<{
    alert: AlertRecord;
    created: boolean;
  }> {
    const existing = await AlertModel.findOne({ indicatorId: input.indicatorId }).lean();
    if (existing) {
      return { alert: this.mapAlert(existing as Record<string, unknown>), created: false };
    }
    try {
      const doc = await AlertModel.create(input);
      return { alert: this.mapAlert(doc.toObject() as unknown as Record<string, unknown>), created: true };
    } catch (err: unknown) {
      if ((err as { code?: number }).code === 11000) {
        const dup = await AlertModel.findOne({ indicatorId: input.indicatorId }).lean();
        if (dup) {
          return { alert: this.mapAlert(dup as Record<string, unknown>), created: false };
        }
      }
      throw err;
    }
  }

  async getAlertById(id: string): Promise<AlertRecord | null> {
    if (!mongoose.isValidObjectId(id)) return null;
    const doc = await AlertModel.findById(id).lean();
    return doc ? this.mapAlert(doc as Record<string, unknown>) : null;
  }

  async listAlerts(filter?: { status?: AlertStatus | 'all'; limit?: number }): Promise<AlertRecord[]> {
    const query: Record<string, unknown> = {};
    if (filter?.status && filter.status !== 'all') query.status = filter.status;
    const docs = await AlertModel.find(query)
      .sort({ createdAt: -1 })
      .limit(filter?.limit ?? 100)
      .lean();
    return docs.map((d) => this.mapAlert(d as Record<string, unknown>));
  }

  async updateAlert(
    id: string,
    patch: Partial<Pick<AlertRecord, 'status' | 'acknowledgedBy' | 'acknowledgedAt' | 'closedBy' | 'closedAt' | 'notes'>>,
  ): Promise<AlertRecord | null> {
    if (!mongoose.isValidObjectId(id)) return null;
    const doc = await AlertModel.findByIdAndUpdate(id, { $set: patch }, { new: true }).lean();
    return doc ? this.mapAlert(doc as Record<string, unknown>) : null;
  }

  async getCachedEnrichment(cacheKey: string): Promise<EnrichmentProviderResult | null> {
    const doc = (await EnrichmentCacheModel.findOne({ cacheKey }).lean()) as Record<string, unknown> | null;
    if (!doc) return null;
    const exp = doc.expiresAt instanceof Date ? doc.expiresAt : new Date(String(doc.expiresAt));
    if (exp.getTime() <= Date.now()) return null;
    return { ...(doc.result as EnrichmentProviderResult), cached: true };
  }

  async setCachedEnrichment(
    cacheKey: string,
    provider: string,
    indicatorValue: string,
    result: EnrichmentProviderResult,
    ttlMs: number,
  ): Promise<void> {
    await EnrichmentCacheModel.findOneAndUpdate(
      { cacheKey },
      {
        $set: {
          cacheKey,
          provider,
          indicatorValue,
          result: { ...result, cached: false },
          expiresAt: new Date(Date.now() + ttlMs),
        },
      },
      { upsert: true },
    );
  }

  async getFeedStatuses(): Promise<FeedStatusRecord[]> {
    const docs = await FeedStatusModel.find().sort({ feedName: 1 }).lean();
    return docs.map((d) => {
      const rec = d as Record<string, unknown>;
      return {
        feedName: rec.feedName as 'otx' | 'abuseipdb',
        displayName: String(rec.displayName),
        mode: rec.mode as 'live' | 'demo',
        status: rec.status as FeedStatusRecord['status'],
        lastRunAt: rec.lastRunAt instanceof Date ? rec.lastRunAt.toISOString() : null,
        lastDurationMs: Number(rec.lastDurationMs || 0),
        lastFetchedCount: Number(rec.lastFetchedCount || 0),
        lastNewCount: Number(rec.lastNewCount || 0),
        lastDuplicateCount: Number(rec.lastDuplicateCount || 0),
        lastError: rec.lastError ? String(rec.lastError) : null,
        nextScheduledAt: rec.nextScheduledAt instanceof Date ? rec.nextScheduledAt.toISOString() : null,
      };
    });
  }

  async upsertFeedStatus(status: FeedStatusRecord): Promise<FeedStatusRecord> {
    await FeedStatusModel.findOneAndUpdate(
      { feedName: status.feedName },
      {
        $set: {
          ...status,
          lastRunAt: status.lastRunAt ? new Date(status.lastRunAt) : null,
          nextScheduledAt: status.nextScheduledAt ? new Date(status.nextScheduledAt) : null,
        },
      },
      { upsert: true },
    );
    return status;
  }

  async getActiveModel(): Promise<SerializedClassifierModel | null> {
    const doc = (await ModelStateModel.findOne({ key: 'active' }).lean()) as Record<string, unknown> | null;
    return doc ? (doc.serialized as SerializedClassifierModel) : null;
  }

  async saveActiveModel(model: SerializedClassifierModel): Promise<void> {
    await ModelStateModel.findOneAndUpdate(
      { key: 'active' },
      { $set: { key: 'active', serialized: model } },
      { upsert: true },
    );
  }

  async addAuditLog(entry: Omit<AuditLogRecord, 'id' | 'timestamp'>): Promise<AuditLogRecord> {
    const doc = await AuditLogModel.create({
      ...entry,
      timestamp: new Date(),
    });
    const rec = doc.toObject() as unknown as Record<string, unknown>;
    return {
      id: String(rec._id),
      actorId: rec.actorId ? String(rec.actorId) : null,
      actorEmail: String(rec.actorEmail),
      actorRole: String(rec.actorRole),
      action: String(rec.action),
      targetType: rec.targetType ? String(rec.targetType) : undefined,
      targetId: rec.targetId ? String(rec.targetId) : undefined,
      details: rec.details ? String(rec.details) : undefined,
      ip: rec.ip ? String(rec.ip) : undefined,
      timestamp: rec.timestamp instanceof Date ? rec.timestamp.toISOString() : String(rec.timestamp),
    };
  }

  async listAuditLogs(limit = 100): Promise<AuditLogRecord[]> {
    const docs = await AuditLogModel.find().sort({ timestamp: -1 }).limit(limit).lean();
    return docs.map((d) => {
      const rec = d as Record<string, unknown>;
      return {
        id: String(rec._id),
        actorId: rec.actorId ? String(rec.actorId) : null,
        actorEmail: String(rec.actorEmail),
        actorRole: String(rec.actorRole),
        action: String(rec.action),
        targetType: rec.targetType ? String(rec.targetType) : undefined,
        targetId: rec.targetId ? String(rec.targetId) : undefined,
        details: rec.details ? String(rec.details) : undefined,
        ip: rec.ip ? String(rec.ip) : undefined,
        timestamp: rec.timestamp instanceof Date ? rec.timestamp.toISOString() : String(rec.timestamp),
      };
    });
  }
}

export async function createDataStore(mongoUri: string): Promise<DataStore> {
  if (mongoUri) {
    try {
      return await MongoDataStore.connect(mongoUri);
    } catch (err) {
      logger.error('Failed to connect to MONGODB_URI; falling back to in-memory preview store', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  } else {
    logger.warn('MONGODB_URI is not set; using in-memory preview store until Atlas URI is configured');
  }
  return new MemoryDataStore();
}
