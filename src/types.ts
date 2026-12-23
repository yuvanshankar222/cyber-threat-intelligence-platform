export type Role = 'admin' | 'analyst' | 'readonly';

export type IndicatorType = 'ip' | 'url' | 'domain' | 'hash_md5' | 'hash_sha1' | 'hash_sha256';

export type ThreatCategory = 'phishing' | 'botnet' | 'malware' | 'APT' | 'unknown';

export type SeverityBand = 'Low' | 'Medium' | 'High';

export type AlertStatus = 'open' | 'acknowledged' | 'closed';

export type EnrichmentProvider = 'ipwhois' | 'rdap' | 'virustotal' | 'shodan' | 'greynoise';

export interface UserPublic {
  id: string;
  email: string;
  name: string;
  role: Role;
  totpEnabled: boolean;
  createdAt: string;
  lastLoginAt?: string | null;
}

export interface ScoreComponent {
  label: string;
  rawScore: number; // 0-100
  weight: number; // fraction e.g. 0.40
  weightedScore: number; // rawScore * weight
  detail: string;
}

export interface ScoreBreakdown {
  total: number; // rounded 0-100
  band: SeverityBand;
  category: ScoreComponent;
  confidence: ScoreComponent;
  recency: ScoreComponent;
  sources: ScoreComponent;
}

export interface GeoInfo {
  country?: string;
  countryCode?: string;
  city?: string;
  lat: number;
  lon: number;
  asn?: string;
  org?: string;
}

export interface IndicatorRecord {
  id: string;
  value: string;
  type: IndicatorType;
  category: ThreatCategory;
  classificationConfidence: number; // 0-1
  classificationProbabilities: Record<ThreatCategory, number>;
  description: string;
  tags: string[];
  sources: string[];
  feedConfidence: number; // 0-100
  isDemo: boolean;
  score: number;
  severity: SeverityBand;
  scoreBreakdown: ScoreBreakdown;
  geo?: GeoInfo | null;
  firstSeen: string;
  lastSeen: string;
  createdAt: string;
  updatedAt: string;
}

export interface AlertRecord {
  id: string;
  indicatorId: string;
  indicatorValue: string;
  indicatorType: IndicatorType;
  category: ThreatCategory;
  score: number;
  severity: SeverityBand;
  sources: string[];
  isDemo: boolean;
  status: AlertStatus;
  title: string;
  acknowledgedBy?: string | null;
  acknowledgedAt?: string | null;
  closedBy?: string | null;
  closedAt?: string | null;
  notes?: string;
  createdAt: string;
  updatedAt: string;
}

export interface FeedStatusRecord {
  feedName: 'otx' | 'abuseipdb';
  displayName: string;
  mode: 'live' | 'demo';
  status: 'ok' | 'error' | 'rate_limited' | 'idle';
  lastRunAt: string | null;
  lastDurationMs: number;
  lastFetchedCount: number;
  lastNewCount: number;
  lastDuplicateCount: number;
  lastError: string | null;
  nextScheduledAt?: string | null;
}

export interface EnrichmentProviderResult {
  provider: EnrichmentProvider;
  label: string;
  status: 'ok' | 'unavailable' | 'error';
  reason?: string;
  cached: boolean;
  fetchedAt: string;
  data?: Record<string, unknown>;
}

export interface ClassMetrics {
  label: ThreatCategory;
  precision: number;
  recall: number;
  f1: number;
  support: number;
}

export interface ModelEvaluation {
  modelVersion: string;
  trainedAt: string;
  datasetSource: 'baseline-corpus' | 'uploaded-csv';
  datasetName: string;
  totalSamples: number;
  trainSamples: number;
  testSamples: number;
  labels: ThreatCategory[];
  accuracy: number;
  macroF1: number;
  weightedF1: number;
  perClass: ClassMetrics[];
  confusionMatrix: number[][]; // rows = actual, cols = predicted
  confidenceThreshold: number;
  vocabularySize: number;
  note?: string;
}

export interface AuditLogRecord {
  id: string;
  actorId: string | null;
  actorEmail: string;
  actorRole: string;
  action: string;
  targetType?: string;
  targetId?: string;
  details?: string;
  ip?: string;
  timestamp: string;
}

export interface DashboardSummary {
  totals: {
    indicators: number;
    demoIndicators: number;
    liveIndicators: number;
    highSeverity: number;
    mediumSeverity: number;
    lowSeverity: number;
    openAlerts: number;
    acknowledgedAlerts: number;
    closedAlerts: number;
  };
  categories: Array<{ category: ThreatCategory; count: number }>;
  severities: Array<{ severity: SeverityBand; count: number }>;
  timeline: Array<{ bucket: string; total: number; high: number }>;
  geoPoints: Array<{
    id: string;
    value: string;
    type: IndicatorType;
    category: ThreatCategory;
    severity: SeverityBand;
    score: number;
    country: string;
    city: string;
    lat: number;
    lon: number;
    isDemo: boolean;
    sources: string[];
    lastSeen: string;
    description: string;
  }>;
  feeds: FeedStatusRecord[];
  storageMode: 'mongodb' | 'in-memory-preview';
  lastUpdatedAt: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  limit: number;
  totalPages: number;
}
