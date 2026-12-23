import type { ScoreBreakdown, SeverityBand, ThreatCategory } from '../src/types';

export const SCORE_WEIGHTS = {
  category: 0.4,
  confidence: 0.35,
  recency: 0.15,
  sources: 0.1,
} as const;

export const CATEGORY_BASE_SEVERITY: Record<ThreatCategory, number> = {
  APT: 95,
  malware: 85,
  phishing: 75,
  botnet: 70,
  unknown: 40,
};

export function clamp(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return min;
  return Math.max(min, Math.min(max, val));
}

export function getRecencyScore(lastSeen: Date, now: Date = new Date()): { raw: number; detail: string } {
  const diffMs = Math.max(0, now.getTime() - lastSeen.getTime());
  const hours = diffMs / (1000 * 60 * 60);

  if (hours <= 1) return { raw: 100, detail: 'Observed within the last hour' };
  if (hours <= 6) return { raw: 92, detail: `Observed ${Math.round(hours)}h ago` };
  if (hours <= 24) return { raw: 85, detail: `Observed ${Math.round(hours)}h ago` };
  const days = hours / 24;
  if (days <= 3) return { raw: 72, detail: `Observed ${Math.round(days)}d ago` };
  if (days <= 7) return { raw: 60, detail: `Observed ${Math.round(days)}d ago` };
  if (days <= 30) return { raw: 35, detail: `Observed ${Math.round(days)}d ago` };
  return { raw: 15, detail: `Observed ${Math.round(days)}d ago (stale)` };
}

export function getSourcesScore(sourceCount: number): { raw: number; detail: string } {
  const count = Math.max(0, Math.floor(sourceCount));
  if (count <= 0) return { raw: 0, detail: 'No reporting sources' };
  if (count === 1) return { raw: 35, detail: '1 feed source' };
  if (count === 2) return { raw: 65, detail: '2 corroborating sources' };
  if (count === 3) return { raw: 85, detail: '3 corroborating sources' };
  return { raw: 100, detail: `${count} corroborating sources` };
}

export function getSeverityBand(score: number): SeverityBand {
  if (score >= 70) return 'High';
  if (score >= 50) return 'Medium';
  return 'Low';
}

export function calculateRiskScore(input: {
  category: ThreatCategory;
  feedConfidence: number; // 0-100
  lastSeen: Date | string;
  sourceCount: number;
  now?: Date;
}): ScoreBreakdown {
  const now = input.now ?? new Date();
  const lastSeenDate = input.lastSeen instanceof Date ? input.lastSeen : new Date(input.lastSeen);
  const validLastSeen = Number.isNaN(lastSeenDate.getTime()) ? now : lastSeenDate;

  const categoryRaw = CATEGORY_BASE_SEVERITY[input.category] ?? CATEGORY_BASE_SEVERITY.unknown;
  const confidenceRaw = Math.round(clamp(input.feedConfidence, 0, 100));
  const recencyInfo = getRecencyScore(validLastSeen, now);
  const sourcesInfo = getSourcesScore(input.sourceCount);

  const categoryWeighted = Number((categoryRaw * SCORE_WEIGHTS.category).toFixed(2));
  const confidenceWeighted = Number((confidenceRaw * SCORE_WEIGHTS.confidence).toFixed(2));
  const recencyWeighted = Number((recencyInfo.raw * SCORE_WEIGHTS.recency).toFixed(2));
  const sourcesWeighted = Number((sourcesInfo.raw * SCORE_WEIGHTS.sources).toFixed(2));

  const total = Math.round(
    clamp(categoryWeighted + confidenceWeighted + recencyWeighted + sourcesWeighted, 0, 100),
  );

  return {
    total,
    band: getSeverityBand(total),
    category: {
      label: 'Category Severity',
      rawScore: categoryRaw,
      weight: SCORE_WEIGHTS.category,
      weightedScore: categoryWeighted,
      detail: `${input.category} baseline severity (${categoryRaw}/100)`,
    },
    confidence: {
      label: 'Feed / Reputation Confidence',
      rawScore: confidenceRaw,
      weight: SCORE_WEIGHTS.confidence,
      weightedScore: confidenceWeighted,
      detail: `Reported confidence (${confidenceRaw}/100)`,
    },
    recency: {
      label: 'Recency',
      rawScore: recencyInfo.raw,
      weight: SCORE_WEIGHTS.recency,
      weightedScore: recencyWeighted,
      detail: recencyInfo.detail,
    },
    sources: {
      label: 'Number of Sources',
      rawScore: sourcesInfo.raw,
      weight: SCORE_WEIGHTS.sources,
      weightedScore: sourcesWeighted,
      detail: sourcesInfo.detail,
    },
  };
}
