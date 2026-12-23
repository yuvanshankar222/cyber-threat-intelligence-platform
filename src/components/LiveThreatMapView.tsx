import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Pause, Play, RefreshCw } from 'lucide-react';
import { api, ApiError } from '../api';
import type { DashboardSummary, IndicatorRecord, SeverityBand, ThreatCategory } from '../types';
import { GeoHeatmap } from './GeoHeatmap';

interface LiveThreatMapViewProps {
  refreshSignal: number;
  onSelectIndicator: (id: string) => void;
}

type StreamState = 'connecting' | 'connected' | 'paused' | 'reconnecting';

interface LiveFeedEvent {
  id: string;
  indicatorId: string;
  value: string;
  country: string;
  city: string;
  category: ThreatCategory;
  severity: SeverityBand;
  score: number;
  isDemo: boolean;
  lat: number;
  lon: number;
  eventKind: 'new' | 'update' | 'alert';
  timestamp: string;
}

function toGeoPoint(ind: IndicatorRecord): DashboardSummary['geoPoints'][number] | null {
  if (!ind.geo || !Number.isFinite(ind.geo.lat) || !Number.isFinite(ind.geo.lon)) return null;
  if (ind.geo.lat === 0 && ind.geo.lon === 0) return null;
  return {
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
  };
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toISOString().slice(11, 19);
  } catch {
    return '';
  }
}

export function LiveThreatMapView({ refreshSignal, onSelectIndicator }: LiveThreatMapViewProps) {
  const [points, setPoints] = useState<DashboardSummary['geoPoints']>([]);
  const [events, setEvents] = useState<LiveFeedEvent[]>([]);
  const [highlightedIds, setHighlightedIds] = useState<Set<string>>(new Set());
  const [focusPoint, setFocusPoint] = useState<{ lat: number; lon: number; id: string } | null>(null);
  const [streamState, setStreamState] = useState<StreamState>('connecting');
  const [paused, setPaused] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [eventCount, setEventCount] = useState(0);
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);

  // Filters
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityBand>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | ThreatCategory>('all');
  const [originFilter, setOriginFilter] = useState<'all' | 'live' | 'demo'>('all');
  const [windowHours, setWindowHours] = useState<'all' | '24' | '6' | '1'>('all');
  const [countryFilter, setCountryFilter] = useState<string | null>(null);

  const pulseTimersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());

  const triggerPulse = useCallback((id: string) => {
    setHighlightedIds((prev) => {
      const next = new Set(prev);
      next.add(id);
      return next;
    });
    const existing = pulseTimersRef.current.get(id);
    if (existing) clearTimeout(existing);
    const timer = setTimeout(() => {
      setHighlightedIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
      pulseTimersRef.current.delete(id);
    }, 15_000);
    pulseTimersRef.current.set(id, timer);
  }, []);

  const loadSnapshot = useCallback(async () => {
    try {
      const sum = await api.dashboardSummary();
      setPoints(sum.geoPoints);
      setEvents((prev) => {
        if (prev.length > 0) return prev;
        return [...sum.geoPoints]
          .sort((a, b) => b.lastSeen.localeCompare(a.lastSeen))
          .slice(0, 25)
          .map((p) => ({
            id: `init:${p.id}`,
            indicatorId: p.id,
            value: p.value,
            country: p.country,
            city: p.city,
            category: p.category,
            severity: p.severity,
            score: p.score,
            isDemo: p.isDemo,
            lat: p.lat,
            lon: p.lon,
            eventKind: 'new' as const,
            timestamp: p.lastSeen,
          }));
      });
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load threat map coordinates.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot, refreshSignal]);

  // Real-time Server-Sent Events subscription
  useEffect(() => {
    if (paused) {
      setStreamState('paused');
      return;
    }

    setStreamState('connecting');
    const es = new EventSource('/api/stream', { withCredentials: true });

    es.addEventListener('connected', () => {
      setStreamState('connected');
    });

    es.addEventListener('indicator:upserted', (evt) => {
      try {
        const payload = JSON.parse((evt as MessageEvent).data) as {
          timestamp: string;
          isNew: boolean;
          indicator: IndicatorRecord;
        };
        const point = toGeoPoint(payload.indicator);
        if (!point) return;

        // Idempotent upsert by indicator id
        setPoints((prev) => {
          const idx = prev.findIndex((p) => p.id === point.id);
          if (idx === -1) return [point, ...prev];
          const copy = [...prev];
          copy[idx] = point;
          return copy;
        });

        triggerPulse(point.id);
        setEventCount((c) => c + 1);
        setLastEventAt(payload.timestamp);

        const eventKey = `ind:${point.id}:${payload.timestamp}`;
        setEvents((prev) => {
          if (prev.some((e) => e.id === eventKey)) return prev;
          const nextEvent: LiveFeedEvent = {
            id: eventKey,
            indicatorId: point.id,
            value: point.value,
            country: point.country,
            city: point.city,
            category: point.category,
            severity: point.severity,
            score: point.score,
            isDemo: point.isDemo,
            lat: point.lat,
            lon: point.lon,
            eventKind: payload.isNew ? 'new' : 'update',
            timestamp: payload.timestamp,
          };
          return [nextEvent, ...prev].slice(0, 40);
        });
      } catch {
        // Ignore malformed event payloads
      }
    });

    es.addEventListener('alert:created', (evt) => {
      try {
        const payload = JSON.parse((evt as MessageEvent).data) as {
          timestamp: string;
          alert: { id: string; indicatorId: string; indicatorValue: string; category: ThreatCategory; score: number; isDemo: boolean };
        };
        triggerPulse(payload.alert.indicatorId);
        setEventCount((c) => c + 1);
        setLastEventAt(payload.timestamp);
      } catch {
        // Ignore malformed payload
      }
    });

    es.onerror = () => {
      setStreamState('reconnecting');
    };

    const timers = pulseTimersRef.current;
    return () => {
      es.close();
      timers.forEach((t) => clearTimeout(t));
      timers.clear();
    };
  }, [paused, triggerPulse]);

  const filteredPoints = useMemo(() => {
    const now = Date.now();
    return points.filter((p) => {
      if (severityFilter !== 'all' && p.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && p.category !== categoryFilter) return false;
      if (originFilter === 'live' && p.isDemo) return false;
      if (originFilter === 'demo' && !p.isDemo) return false;
      if (countryFilter && p.country !== countryFilter) return false;
      if (windowHours !== 'all') {
        const hours = Number(windowHours);
        const ageHours = (now - new Date(p.lastSeen).getTime()) / (3600 * 1000);
        if (ageHours > hours) return false;
      }
      return true;
    });
  }, [points, severityFilter, categoryFilter, originFilter, windowHours, countryFilter]);

  const topCountries = useMemo(() => {
    const counts = new Map<string, number>();
    for (const p of filteredPoints) {
      counts.set(p.country, (counts.get(p.country) || 0) + 1);
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6);
  }, [filteredPoints]);

  const maxCountryCount = Math.max(1, topCountries[0]?.[1] || 1);

  if (loading) {
    return <div className="h-[540px] bg-white border border-slate-200 rounded-lg animate-pulse" />;
  }

  return (
    <div className="space-y-5">
      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg px-4 py-2.5 text-sm text-red-700">
          {error}
        </div>
      )}

      {/* Stream Control & Filter Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex items-center gap-2 text-xs font-medium text-slate-800" data-testid="stream-status">
            <span
              className={`w-2 h-2 rounded-full ${
                streamState === 'connected'
                  ? 'bg-emerald-600'
                  : streamState === 'reconnecting' || streamState === 'connecting'
                  ? 'bg-amber-500'
                  : 'bg-slate-400'
              }`}
              aria-hidden="true"
            />
            <span>
              {streamState === 'connected'
                ? 'Live stream connected'
                : streamState === 'paused'
                ? 'Stream paused'
                : streamState === 'reconnecting'
                ? 'Reconnecting...'
                : 'Connecting stream...'}
            </span>
          </div>
          <span className="text-xs text-slate-500 tabular-nums">
            {eventCount} live updates received
            {lastEventAt ? ` · last ${formatTime(lastEventAt)} UTC` : ''}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter map by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as 'all' | SeverityBand)}
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All severities</option>
            <option value="High">High (&ge;70)</option>
            <option value="Medium">Medium (50–69)</option>
            <option value="Low">Low (&lt;50)</option>
          </select>

          <select
            aria-label="Filter map by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value as 'all' | ThreatCategory)}
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All categories</option>
            <option value="APT">APT</option>
            <option value="malware">malware</option>
            <option value="phishing">phishing</option>
            <option value="botnet">botnet</option>
            <option value="unknown">unknown</option>
          </select>

          <select
            aria-label="Filter map by origin"
            value={originFilter}
            onChange={(e) => setOriginFilter(e.target.value as 'all' | 'live' | 'demo')}
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All origins</option>
            <option value="live">Live only</option>
            <option value="demo">DEMO only</option>
          </select>

          <select
            aria-label="Filter map by time window"
            value={windowHours}
            onChange={(e) => setWindowHours(e.target.value as 'all' | '24' | '6' | '1')}
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All time</option>
            <option value="24">Last 24h</option>
            <option value="6">Last 6h</option>
            <option value="1">Last 1h</option>
          </select>

          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
          >
            {paused ? <Play className="w-3.5 h-3.5" aria-hidden="true" /> : <Pause className="w-3.5 h-3.5" aria-hidden="true" />}
            {paused ? 'Resume stream' : 'Pause stream'}
          </button>

          <button
            type="button"
            onClick={() => void loadSnapshot()}
            aria-label="Sync map snapshot"
            className="p-1.5 text-slate-600 hover:text-slate-900 border border-slate-300 rounded-lg hover:bg-slate-50 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Main Map + Right Live Stream Rail */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 bg-white border border-slate-200 rounded-lg p-5">
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Real-time threat map</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Streams newly collected and geo-enriched indicators over Server-Sent Events. Click any event or marker to focus.
              </p>
            </div>
            {countryFilter && (
              <button
                type="button"
                onClick={() => setCountryFilter(null)}
                className="text-xs font-medium text-[#0F4C81] hover:underline cursor-pointer"
              >
                Clear country filter ({countryFilter})
              </button>
            )}
          </div>
          <GeoHeatmap
            points={filteredPoints}
            heightClass="h-[460px]"
            highlightedIds={highlightedIds}
            focusPoint={focusPoint}
            onSelectIndicator={onSelectIndicator}
          />
        </div>

        <div className="space-y-6 flex flex-col">
          {/* Top Origin Countries */}
          <div className="bg-white border border-slate-200 rounded-lg p-5">
            <h2 className="text-sm font-semibold text-slate-900 mb-3">Top origin countries</h2>
            {topCountries.length === 0 ? (
              <p className="text-xs text-slate-500">No indicators match active filters.</p>
            ) : (
              <div className="space-y-2.5">
                {topCountries.map(([country, count]) => (
                  <button
                    key={country}
                    type="button"
                    onClick={() => setCountryFilter((prev) => (prev === country ? null : country))}
                    className={`w-full text-left group cursor-pointer ${
                      countryFilter === country ? 'opacity-100' : 'opacity-90 hover:opacity-100'
                    }`}
                  >
                    <div className="flex items-baseline justify-between text-xs mb-1">
                      <span
                        className={`font-medium ${
                          countryFilter === country ? 'text-[#0F4C81]' : 'text-slate-800 group-hover:text-[#0F4C81]'
                        }`}
                      >
                        {country}
                      </span>
                      <span className="font-mono text-slate-600 tabular-nums">{count}</span>
                    </div>
                    <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-[#0F4C81] rounded-full"
                        style={{ width: `${(count / maxCountryCount) * 100}%` }}
                      />
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Live Event Stream List */}
          <div className="bg-white border border-slate-200 rounded-lg flex-1 flex flex-col min-h-[260px]">
            <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">Incoming geo events</h2>
              <span className="text-xs text-slate-500 tabular-nums">{events.length} recent</span>
            </div>
            <div className="divide-y divide-slate-100 max-h-[300px] overflow-y-auto" data-testid="live-geo-events">
              {events.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500">
                  Waiting for threat events. Click &ldquo;Collect feeds&rdquo; to ingest new indicators.
                </div>
              ) : (
                events.map((ev) => (
                  <div key={ev.id} className="px-5 py-3 hover:bg-slate-50 transition-colors">
                    <div className="flex items-baseline justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => setFocusPoint({ lat: ev.lat, lon: ev.lon, id: ev.indicatorId })}
                        className="font-mono text-xs font-medium text-[#0F4C81] hover:underline truncate max-w-[190px] text-left cursor-pointer"
                        title={`Focus ${ev.value} on map`}
                      >
                        {ev.value}
                      </button>
                      <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                        {formatTime(ev.timestamp)}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-600">
                      <span
                        className={`font-medium ${
                          ev.severity === 'High'
                            ? 'text-[#DC2626]'
                            : ev.severity === 'Medium'
                            ? 'text-[#D97706]'
                            : 'text-[#16A34A]'
                        }`}
                      >
                        {ev.score} ({ev.severity})
                      </span>
                      {' · '}
                      <span>{ev.city ? `${ev.city}, ` : ''}{ev.country}</span>
                      {' · '}
                      <span>{ev.category}</span>
                      {ev.isDemo && <span className="text-amber-800 font-medium"> · DEMO</span>}
                    </p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
