import type { AlertRecord, IndicatorRecord } from '../src/types';
import type { DataStore } from './db';

/**
 * Creates exactly one alert per new High-severity indicator (score >= 70).
 * Deduplicates by indicatorId so repeated feed pulls never emit duplicate alerts.
 */
export async function maybeCreateAlertForIndicator(
  store: DataStore,
  indicator: IndicatorRecord,
): Promise<{ alert: AlertRecord | null; created: boolean }> {
  if (indicator.severity !== 'High' && indicator.score < 70) {
    return { alert: null, created: false };
  }

  const labelPrefix = indicator.isDemo ? '[DEMO] ' : '';
  const title = `${labelPrefix}High-risk ${indicator.category} indicator detected (${indicator.score}/100)`;

  const result = await store.createAlertIfMissing({
    indicatorId: indicator.id,
    indicatorValue: indicator.value,
    indicatorType: indicator.type,
    category: indicator.category,
    score: indicator.score,
    severity: 'High',
    sources: indicator.sources,
    isDemo: indicator.isDemo,
    status: 'open',
    title,
    acknowledgedBy: null,
    acknowledgedAt: null,
    closedBy: null,
    closedAt: null,
    notes: '',
  });

  return result;
}
