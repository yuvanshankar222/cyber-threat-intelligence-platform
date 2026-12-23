import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, CheckCircle2, XCircle } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AlertRecord, DashboardSummary, Role } from '../types';
import { CategoryChart, SeverityChart, TimelineChart } from './DashboardCharts';
import { GeoHeatmap } from './GeoHeatmap';

interface DashboardViewProps {
  role: Role;
  refreshSignal: number;
  onSelectIndicator: (id: string) => void;
  onOpenHistory: () => void;
  onOpenLiveMap?: () => void;
}

function formatRelative(iso: string | null): string {
  if (!iso) return 'Never';
  const diffSec = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  return new Date(iso).toLocaleDateString();
}

export function DashboardView({ role, refreshSignal, onSelectIndicator, onOpenHistory, onOpenLiveMap }: DashboardViewProps) {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [alertFilter, setAlertFilter] = useState<'all' | 'open' | 'acknowledged' | 'closed'>('open');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyAlertId, setBusyAlertId] = useState<string | null>(null);
  const [alertsRefreshedAt, setAlertsRefreshedAt] = useState<string | null>(null);

  const canModify = role === 'admin' || role === 'analyst';

  const loadAll = useCallback(async () => {
    try {
      const [sum, al] = await Promise.all([api.dashboardSummary(), api.listAlerts('all', 50)]);
      setSummary(sum);
      setAlerts(al.alerts);
      setAlertsRefreshedAt(al.refreshedAt);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load dashboard data.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  // Subscribe to real-time SSE stream for instant alert & indicator updates + 10s fallback polling
  useEffect(() => {
    const es = new EventSource('/api/stream', { withCredentials: true });
    let pendingTimer: ReturnType<typeof setTimeout> | null = null;
    const scheduleRefresh = () => {
      if (pendingTimer) return;
      pendingTimer = setTimeout(() => {
        pendingTimer = null;
        void loadAll();
      }, 300);
    };
    es.addEventListener('indicator:upserted', scheduleRefresh);
    es.addEventListener('alert:created', scheduleRefresh);
    es.addEventListener('alert:updated', scheduleRefresh);
    es.addEventListener('feed:status', scheduleRefresh);

    const id = setInterval(async () => {
      try {
        const [al, sum] = await Promise.all([api.listAlerts('all', 50), api.dashboardSummary()]);
        setAlerts(al.alerts);
        setSummary(sum);
        setAlertsRefreshedAt(al.refreshedAt);
      } catch {
        // Keep current visible state on transient polling error
      }
    }, 10_000);
    return () => {
      es.close();
      if (pendingTimer) clearTimeout(pendingTimer);
      clearInterval(id);
    };
  }, [loadAll]);

  const handleAcknowledge = async (alertId: string) => {
    setBusyAlertId(alertId);
    try {
      const res = await api.acknowledgeAlert(alertId);
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? res.alert : a)));
      const sum = await api.dashboardSummary();
      setSummary(sum);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to acknowledge alert.');
    } finally {
      setBusyAlertId(null);
    }
  };

  const handleClose = async (alertId: string) => {
    setBusyAlertId(alertId);
    try {
      const res = await api.closeAlert(alertId);
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? res.alert : a)));
      const sum = await api.dashboardSummary();
      setSummary(sum);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to close alert.');
    } finally {
      setBusyAlertId(null);
    }
  };

  if (loading) {
    return (
      <div className="space-y-6 animate-pulse" aria-label="Loading dashboard">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 bg-white border border-slate-200 rounded-lg" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 h-80 bg-white border border-slate-200 rounded-lg" />
          <div className="h-80 bg-white border border-slate-200 rounded-lg" />
        </div>
      </div>
    );
  }

  if (error && !summary) {
    return (
      <div className="bg-white border border-red-200 rounded-lg p-8 text-center">
        <p className="text-sm font-medium text-red-700">{error}</p>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="mt-4 px-4 py-2 text-sm bg-[#0F4C81] text-white rounded-lg cursor-pointer"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!summary) return null;

  const filteredAlerts = alerts.filter((a) => (alertFilter === 'all' ? true : a.status === alertFilter));
  const hasDemo = summary.totals.demoIndicators > 0;

  return (
    <div className="space-y-6">
      {/* Honest runtime notices */}
      {(hasDemo || summary.storageMode === 'in-memory-preview') && (
        <div className="bg-amber-50 border border-amber-200 rounded-lg px-4 py-2.5 text-xs text-amber-900 flex flex-wrap items-center justify-between gap-2">
          <span>
            {hasDemo &&
              `${summary.totals.demoIndicators} indicators are marked DEMO (RFC 5737 / .example sample feeds because OTX_KEY / ABUSEIPDB_KEY are unset). `}
            {summary.storageMode === 'in-memory-preview' &&
              'Running with in-memory preview storage until MONGODB_URI is configured.'}
          </span>
        </div>
      )}

      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg px-4 py-2.5 text-xs text-red-800">
          {error}
        </div>
      )}

      {/* KPI Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4" aria-label="Key metrics">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500">Tracked indicators</p>
          <p className="mt-2 text-3xl font-semibold text-slate-900 tabular-nums">{summary.totals.indicators}</p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            {summary.totals.liveIndicators} live · {summary.totals.demoIndicators} DEMO
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500">Open high alerts</p>
          <p className="mt-2 text-3xl font-semibold text-[#DC2626] tabular-nums">{summary.totals.openAlerts}</p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            {summary.totals.acknowledgedAlerts} acknowledged · {summary.totals.closedAlerts} closed
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500">High severity (&ge;70)</p>
          <p className="mt-2 text-3xl font-semibold text-slate-900 tabular-nums">{summary.totals.highSeverity}</p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            {summary.totals.mediumSeverity} medium · {summary.totals.lowSeverity} low
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500">Active feeds</p>
          <p className="mt-2 text-3xl font-semibold text-slate-900 tabular-nums">{summary.feeds.length}</p>
          <p className="mt-1 text-xs text-slate-500">
            {summary.feeds.map((f) => `${f.feedName.toUpperCase()} (${f.mode})`).join(' · ')}
          </p>
        </div>
      </section>

      {/* Live Alerts + Feed Status */}
      <section className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 bg-white border border-slate-200 rounded-lg flex flex-col">
          <div className="p-5 pb-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Live alerts</h2>
              <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
                Auto-refreshes every 10s · Last checked {formatRelative(alertsRefreshedAt)}
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg" role="tablist" aria-label="Filter alerts">
              {(['open', 'acknowledged', 'closed', 'all'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  role="tab"
                  aria-selected={alertFilter === st}
                  onClick={() => setAlertFilter(st)}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer capitalize whitespace-nowrap shrink-0 ${
                    alertFilter === st ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>

          <div className="divide-y divide-slate-100 max-h-[340px] overflow-y-auto">
            {filteredAlerts.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500">
                No {alertFilter === 'all' ? '' : alertFilter} alerts at this time.
              </div>
            ) : (
              filteredAlerts.map((alert) => (
                <div key={alert.id} className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-50">
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => onSelectIndicator(alert.indicatorId)}
                      className="text-left font-mono text-xs font-medium text-[#0F4C81] hover:underline break-all cursor-pointer"
                    >
                      {alert.indicatorValue}
                    </button>
                    <p className="mt-1 text-xs text-slate-600">
                      <span className="font-medium text-[#DC2626] tabular-nums">{alert.score}/100</span>
                      <span aria-hidden="true"> · </span>
                      <span>{alert.category}</span>
                      <span aria-hidden="true"> · </span>
                      <span className="capitalize">{alert.status}</span>
                      {alert.isDemo && (
                        <>
                          <span aria-hidden="true"> · </span>
                          <span className="font-medium text-amber-800">DEMO</span>
                        </>
                      )}
                      <span aria-hidden="true"> · </span>
                      <span className="tabular-nums text-slate-500">{formatRelative(alert.createdAt)}</span>
                    </p>
                  </div>

                  {canModify && alert.status !== 'closed' && (
                    <div className="flex items-center gap-2 shrink-0">
                      {alert.status === 'open' && (
                        <button
                          type="button"
                          disabled={busyAlertId === alert.id}
                          onClick={() => void handleAcknowledge(alert.id)}
                          aria-label={`Acknowledge alert for ${alert.indicatorValue}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer disabled:opacity-50 whitespace-nowrap"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Acknowledge
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busyAlertId === alert.id}
                        onClick={() => void handleClose(alert.id)}
                        aria-label={`Close alert for ${alert.indicatorValue}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer disabled:opacity-50 whitespace-nowrap"
                      >
                        <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        Close
                      </button>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Feed Status */}
        <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-100">
            <h2 className="text-base font-semibold text-slate-900">Threat feeds</h2>
            <button
              type="button"
              onClick={() => void loadAll()}
              aria-label="Refresh feed status"
              className="p-1.5 text-slate-500 hover:text-slate-900 rounded cursor-pointer"
            >
              <RefreshCw className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
          <div className="divide-y divide-slate-100 flex-1">
            {summary.feeds.map((feed) => (
              <div key={feed.feedName} className="py-4 space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-sm font-medium text-slate-900">{feed.displayName}</span>
                  <span
                    className={`text-xs font-medium ${
                      feed.status === 'ok'
                        ? 'text-emerald-700'
                        : feed.status === 'error' || feed.status === 'rate_limited'
                        ? 'text-red-700'
                        : 'text-slate-500'
                    }`}
                  >
                    {feed.status === 'ok' ? 'OK' : feed.status === 'rate_limited' ? 'Rate limited' : feed.status === 'error' ? 'Error' : 'Idle'}
                    {' · '}
                    <span className={feed.mode === 'demo' ? 'text-amber-800' : 'text-sky-800'}>
                      {feed.mode.toUpperCase()}
                    </span>
                  </span>
                </div>
                <p className="text-xs text-slate-500 tabular-nums">
                  Last run: {formatRelative(feed.lastRunAt)} · {feed.lastDurationMs}ms
                </p>
                <p className="text-xs text-slate-600 tabular-nums">
                  Fetched {feed.lastFetchedCount} · New {feed.lastNewCount} · Duplicates {feed.lastDuplicateCount}
                </p>
                {feed.lastError && <p className="text-xs text-red-700 pt-1">{feed.lastError}</p>}
              </div>
            ))}
          </div>
          <button
            type="button"
            onClick={onOpenHistory}
            className="mt-2 pt-3 border-t border-slate-100 text-xs font-medium text-[#0F4C81] hover:underline text-left cursor-pointer"
          >
            Browse full threat history &rarr;
          </button>
        </div>
      </section>

      {/* Charts Row */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <h2 className="text-sm font-semibold text-slate-900 mb-3">Indicators by category</h2>
          <CategoryChart categories={summary.categories} />
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <h2 className="text-sm font-semibold text-slate-900 mb-3">Severity distribution</h2>
          <SeverityChart severities={summary.severities} />
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <h2 className="text-sm font-semibold text-slate-900 mb-3">24-hour ingestion timeline (UTC)</h2>
          <TimelineChart timeline={summary.timeline} />
        </div>
      </section>

      {/* Geographic Heatmap */}
      <section className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Geographic threat heatmap</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Click any marker to inspect indicator details, risk score breakdown, and enrichment data.
            </p>
          </div>
          {onOpenLiveMap && (
            <button
              type="button"
              onClick={onOpenLiveMap}
              className="text-xs font-medium text-[#0F4C81] hover:underline cursor-pointer whitespace-nowrap"
            >
              Open full-screen live map &rarr;
            </button>
          )}
        </div>
        <GeoHeatmap points={summary.geoPoints} onSelectIndicator={onSelectIndicator} />
      </section>
    </div>
  );
}
