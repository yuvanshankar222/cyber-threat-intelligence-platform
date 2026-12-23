import { useCallback, useEffect, useState } from 'react';
import { ArrowLeft, RefreshCw, CheckCircle2, XCircle } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AlertRecord, EnrichmentProviderResult, IndicatorRecord, Role } from '../types';

interface IndicatorDetailViewProps {
  indicatorId: string;
  role: Role;
  onBack: () => void;
}

export function IndicatorDetailView({ indicatorId, role, onBack }: IndicatorDetailViewProps) {
  const [indicator, setIndicator] = useState<IndicatorRecord | null>(null);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [enrichment, setEnrichment] = useState<EnrichmentProviderResult[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [enriching, setEnriching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [enrichError, setEnrichError] = useState<string | null>(null);

  const canModify = role === 'admin' || role === 'analyst';

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getIndicator(indicatorId);
      setIndicator(res.indicator);
      setAlerts(res.alerts);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load indicator details.');
    } finally {
      setLoading(false);
    }
  }, [indicatorId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleEnrich = async (forceRefresh = false) => {
    setEnriching(true);
    setEnrichError(null);
    try {
      const res = await api.enrichIndicator(indicatorId, forceRefresh);
      setEnrichment(res.results);
    } catch (err) {
      setEnrichError(err instanceof ApiError ? err.message : 'Enrichment request failed.');
    } finally {
      setEnriching(false);
    }
  };

  const handleAlertAction = async (alertId: string, action: 'acknowledge' | 'close') => {
    try {
      const res =
        action === 'acknowledge' ? await api.acknowledgeAlert(alertId) : await api.closeAlert(alertId);
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? res.alert : a)));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update alert.');
    }
  };

  if (loading) {
    return (
      <div className="space-y-4 animate-pulse">
        <div className="h-8 w-40 bg-slate-200 rounded" />
        <div className="h-44 bg-white border border-slate-200 rounded-lg" />
        <div className="h-64 bg-white border border-slate-200 rounded-lg" />
      </div>
    );
  }

  if (error || !indicator) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-sm text-[#0F4C81] hover:underline mb-4 cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" aria-hidden="true" />
          Back
        </button>
        <p className="text-sm text-red-700">{error || 'Indicator not found.'}</p>
      </div>
    );
  }

  const sb = indicator.scoreBreakdown;
  const components = [sb.category, sb.confidence, sb.recency, sb.sources];

  return (
    <div className="space-y-6">
      <button
        type="button"
        onClick={onBack}
        className="inline-flex items-center gap-1.5 text-sm font-medium text-[#0F4C81] hover:underline cursor-pointer"
      >
        <ArrowLeft className="w-4 h-4" aria-hidden="true" />
        Back to previous view
      </button>

      {/* Primary Header Card */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className="font-mono uppercase">{indicator.type}</span>
              <span aria-hidden="true">·</span>
              <span>{indicator.category}</span>
              <span aria-hidden="true">·</span>
              <span className={indicator.isDemo ? 'font-semibold text-amber-800' : 'font-semibold text-sky-800'}>
                {indicator.isDemo ? 'DEMO sample' : 'LIVE feed'}
              </span>
              {indicator.geo?.country && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>
                    {indicator.geo.city ? `${indicator.geo.city}, ` : ''}
                    {indicator.geo.country}
                  </span>
                </>
              )}
            </div>
            <h2 className="mt-2 text-xl font-mono font-semibold text-slate-900 break-all">{indicator.value}</h2>
            <p className="mt-2 text-sm text-slate-700 max-w-3xl">{indicator.description || 'No narrative provided.'}</p>
            <p className="mt-3 text-xs text-slate-500 tabular-nums">
              Sources: {indicator.sources.join(', ')} · First seen {new Date(indicator.firstSeen).toUTCString()} · Last
              seen {new Date(indicator.lastSeen).toUTCString()}
            </p>
          </div>

          <div className="shrink-0 text-left lg:text-right">
            <p className="text-xs font-medium text-slate-500">Risk score</p>
            <p className="text-4xl font-semibold text-slate-900 tabular-nums">
              {indicator.score}
              <span className="text-base font-normal text-slate-400"> / 100</span>
            </p>
            <p
              className={`mt-0.5 text-sm font-semibold ${
                indicator.severity === 'High'
                  ? 'text-[#DC2626]'
                  : indicator.severity === 'Medium'
                  ? 'text-[#D97706]'
                  : 'text-[#16A34A]'
              }`}
            >
              {indicator.severity} severity
            </p>
          </div>
        </div>
      </section>

      {/* Score Breakdown + ML Classification */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-6">
          <h3 className="text-base font-semibold text-slate-900">Risk score breakdown</h3>
          <p className="text-xs text-slate-500 mt-1">
            Formula: Category 40% + Confidence 35% + Recency 15% + Sources 10%. Low &lt;50, Medium 50–69, High &ge;70.
          </p>
          <div className="mt-5 space-y-4">
            {components.map((c) => (
              <div key={c.label}>
                <div className="flex items-baseline justify-between text-xs mb-1">
                  <span className="font-medium text-slate-800">
                    {c.label} ({Math.round(c.weight * 100)}%)
                  </span>
                  <span className="font-mono tabular-nums text-slate-700">
                    raw {c.rawScore} &rarr; +{c.weightedScore.toFixed(1)} pts
                  </span>
                </div>
                <div className="w-full h-2 bg-slate-100 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-[#0F4C81] rounded-full"
                    style={{ width: `${Math.min(100, Math.max(0, c.rawScore))}%` }}
                  />
                </div>
                <p className="text-[11px] text-slate-500 mt-1">{c.detail}</p>
              </div>
            ))}
          </div>
          <div className="mt-5 pt-4 border-t border-slate-100 flex items-baseline justify-between text-sm">
            <span className="font-medium text-slate-700">Total composite score</span>
            <span className="font-mono font-semibold text-slate-900 tabular-nums">{sb.total} / 100 ({sb.band})</span>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-6">
          <h3 className="text-base font-semibold text-slate-900">ML classification probabilities</h3>
          <p className="text-xs text-slate-500 mt-1">
            TF-IDF (unigrams &amp; bigrams) + multiclass logistic regression. Predicted:{' '}
            <strong className="text-slate-800">{indicator.category}</strong> (confidence{' '}
            <span className="font-mono tabular-nums">{(indicator.classificationConfidence * 100).toFixed(1)}%</span>).
          </p>
          <div className="mt-5 space-y-3">
            {(['APT', 'malware', 'phishing', 'botnet', 'unknown'] as const).map((cat) => {
              const prob = indicator.classificationProbabilities?.[cat] ?? 0;
              const pct = Math.round(prob * 1000) / 10;
              return (
                <div key={cat}>
                  <div className="flex items-baseline justify-between text-xs mb-1">
                    <span className={`font-medium ${cat === indicator.category ? 'text-[#0F4C81]' : 'text-slate-700'}`}>
                      {cat}
                    </span>
                    <span className="font-mono tabular-nums text-slate-600">{pct.toFixed(1)}%</span>
                  </div>
                  <div className="w-full h-2 bg-slate-100 rounded-full overflow-hidden">
                    <div
                      className={`h-full rounded-full ${cat === indicator.category ? 'bg-[#0F4C81]' : 'bg-slate-400'}`}
                      style={{ width: `${Math.min(100, pct)}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Enrichment Panel */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-100">
          <div>
            <h3 className="text-base font-semibold text-slate-900">External enrichment</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Geolocation (ipwho.is), WHOIS (RDAP), VirusTotal, Shodan, and GreyNoise. Results are cached; missing keys
              or unreachable sources show &ldquo;unavailable&rdquo;.
            </p>
          </div>
          {canModify ? (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={enriching}
                onClick={() => void handleEnrich(Boolean(enrichment))}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 rounded-lg cursor-pointer whitespace-nowrap"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${enriching ? 'animate-spin' : ''}`} aria-hidden="true" />
                {enriching ? 'Enriching...' : enrichment ? 'Refresh enrichment' : 'Run enrichment'}
              </button>
            </div>
          ) : (
            <span className="text-xs text-slate-500">Read-only role cannot trigger external enrichment.</span>
          )}
        </div>

        {enrichError && <p className="mt-3 text-sm text-red-700">{enrichError}</p>}

        {!enrichment ? (
          <div className="py-8 text-center text-sm text-slate-500">
            Click &ldquo;Run enrichment&rdquo; to query configured threat intelligence providers and cache results.
          </div>
        ) : (
          <div className="mt-4 divide-y divide-slate-100">
            {enrichment.map((item) => (
              <div key={item.provider} className="py-4">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span className="text-sm font-medium text-slate-900">{item.label}</span>
                  <span className="text-xs text-slate-500">
                    <span className={item.status === 'ok' ? 'text-emerald-700 font-medium' : 'text-slate-600 font-medium'}>
                      {item.status === 'ok' ? 'available' : 'unavailable'}
                    </span>
                    {item.cached && ' · cached'}
                  </span>
                </div>
                {item.status === 'ok' && item.data ? (
                  <dl className="mt-2 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2 text-xs">
                    {Object.entries(item.data)
                      .filter(([, val]) => val !== undefined && val !== null && val !== '')
                      .map(([key, val]) => (
                        <div key={key}>
                          <dt className="text-slate-500">{key}</dt>
                          <dd className="font-mono text-slate-800 break-words">
                            {typeof val === 'object' ? JSON.stringify(val) : String(val)}
                          </dd>
                        </div>
                      ))}
                  </dl>
                ) : (
                  <p className="mt-1 text-xs text-slate-500">{item.reason || 'unavailable'}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Related Alerts */}
      {alerts.length > 0 && (
        <section className="bg-white border border-slate-200 rounded-lg p-6">
          <h3 className="text-base font-semibold text-slate-900 mb-3">Related alerts</h3>
          <div className="divide-y divide-slate-100">
            {alerts.map((a) => (
              <div key={a.id} className="py-3 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <p className="text-sm font-medium text-slate-900">{a.title}</p>
                  <p className="text-xs text-slate-500 mt-0.5 capitalize">
                    Status: {a.status}
                    {a.acknowledgedBy && ` · Ack by ${a.acknowledgedBy}`}
                    {a.closedBy && ` · Closed by ${a.closedBy}`}
                  </p>
                </div>
                {canModify && a.status !== 'closed' && (
                  <div className="flex items-center gap-2">
                    {a.status === 'open' && (
                      <button
                        type="button"
                        onClick={() => void handleAlertAction(a.id, 'acknowledge')}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                        Acknowledge
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleAlertAction(a.id, 'close')}
                      className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer"
                    >
                      <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                      Close
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
