import { useCallback, useEffect, useState } from 'react';
import { Download, Search, ChevronLeft, ChevronRight } from 'lucide-react';
import { api, ApiError } from '../api';
import type { IndicatorRecord, PaginatedResponse } from '../types';

interface ThreatHistoryViewProps {
  refreshSignal: number;
  onSelectIndicator: (id: string) => void;
}

export function ThreatHistoryView({ refreshSignal, onSelectIndicator }: ThreatHistoryViewProps) {
  const [search, setSearch] = useState('');
  const [type, setType] = useState('all');
  const [category, setCategory] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [isDemo, setIsDemo] = useState('all');
  const [sort, setSort] = useState('score_desc');
  const [page, setPage] = useState(1);
  const [data, setData] = useState<PaginatedResponse<IndicatorRecord> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listIndicators({
        search: search.trim(),
        type,
        category,
        severity,
        isDemo,
        sort,
        page,
        limit: 15,
      });
      setData(res);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to fetch threat history.');
    } finally {
      setLoading(false);
    }
  }, [search, type, category, severity, isDemo, sort, page]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void load();
    }, 180);
    return () => clearTimeout(timer);
  }, [load, refreshSignal]);

  const exportCsv = () => {
    if (!data?.items.length) return;
    const headers = ['value', 'type', 'category', 'score', 'severity', 'origin', 'sources', 'country', 'lastSeen'];
    const escape = (v: string) => `"${String(v).replace(/"/g, '""')}"`;
    const rows = data.items.map((ind) =>
      [
        ind.value,
        ind.type,
        ind.category,
        String(ind.score),
        ind.severity,
        ind.isDemo ? 'DEMO' : 'LIVE',
        ind.sources.join('; '),
        ind.geo?.country || '',
        ind.lastSeen,
      ]
        .map(escape)
        .join(','),
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-grid-indicators-page-${page}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  };

  return (
    <div className="space-y-4">
      {/* Filters Bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-col lg:flex-row lg:items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <label htmlFor="history-search" className="sr-only">Search indicators</label>
          <input
            id="history-search"
            type="search"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search IP, domain, URL, hash, source, or country..."
            className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by indicator type"
            value={type}
            onChange={(e) => {
              setType(e.target.value);
              setPage(1);
            }}
            className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All types</option>
            <option value="ip">IP</option>
            <option value="url">URL</option>
            <option value="domain">Domain</option>
            <option value="hash_sha256">SHA-256</option>
            <option value="hash_sha1">SHA-1</option>
            <option value="hash_md5">MD5</option>
          </select>

          <select
            aria-label="Filter by category"
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              setPage(1);
            }}
            className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All categories</option>
            <option value="APT">APT</option>
            <option value="malware">malware</option>
            <option value="phishing">phishing</option>
            <option value="botnet">botnet</option>
            <option value="unknown">unknown</option>
          </select>

          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
            className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All severities</option>
            <option value="High">High (&ge;70)</option>
            <option value="Medium">Medium (50–69)</option>
            <option value="Low">Low (&lt;50)</option>
          </select>

          <select
            aria-label="Filter by origin"
            value={isDemo}
            onChange={(e) => {
              setIsDemo(e.target.value);
              setPage(1);
            }}
            className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="all">All origins</option>
            <option value="false">Live only</option>
            <option value="true">DEMO only</option>
          </select>

          <select
            aria-label="Sort indicators"
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="score_desc">Score: High to low</option>
            <option value="score_asc">Score: Low to high</option>
            <option value="lastSeen_desc">Newest first</option>
            <option value="lastSeen_asc">Oldest first</option>
          </select>

          <button
            type="button"
            onClick={exportCsv}
            disabled={!data?.items.length}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 cursor-pointer disabled:opacity-50 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Export CSV
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg px-4 py-2.5 text-sm text-red-700">
          {error}
        </div>
      )}

      {/* Table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                <th className="py-3 px-4">Indicator</th>
                <th className="py-3 px-3">Type</th>
                <th className="py-3 px-3">Category</th>
                <th className="py-3 px-3 text-right">Score</th>
                <th className="py-3 px-3">Severity</th>
                <th className="py-3 px-3">Sources</th>
                <th className="py-3 px-4 text-right">Last seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {loading ? (
                Array.from({ length: 6 }).map((_, idx) => (
                  <tr key={idx}>
                    <td colSpan={7} className="py-3.5 px-4">
                      <div className="h-4 bg-slate-100 rounded animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : !data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 px-4 text-center text-sm text-slate-500">
                    No matching indicators found. Adjust filters or run feed collection.
                  </td>
                </tr>
              ) : (
                data.items.map((ind) => (
                  <tr key={ind.id} className="hover:bg-slate-50 transition-colors">
                    <td className="py-3 px-4 max-w-[300px]">
                      <button
                        type="button"
                        onClick={() => onSelectIndicator(ind.id)}
                        className="font-mono text-xs font-medium text-[#0F4C81] hover:underline truncate block max-w-full text-left cursor-pointer"
                        title={ind.value}
                      >
                        {ind.value}
                      </button>
                      {ind.isDemo && <span className="text-[11px] font-medium text-amber-800">DEMO sample</span>}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-600 whitespace-nowrap">{ind.type}</td>
                    <td className="py-3 px-3 text-slate-800 whitespace-nowrap">{ind.category}</td>
                    <td className="py-3 px-3 text-right font-mono font-semibold text-slate-900 tabular-nums">
                      {ind.score}
                    </td>
                    <td
                      className={`py-3 px-3 font-medium whitespace-nowrap ${
                        ind.severity === 'High'
                          ? 'text-[#DC2626]'
                          : ind.severity === 'Medium'
                          ? 'text-[#D97706]'
                          : 'text-[#16A34A]'
                      }`}
                    >
                      {ind.severity}
                    </td>
                    <td className="py-3 px-3 text-slate-600 max-w-[200px] truncate" title={ind.sources.join(', ')}>
                      {ind.sources.join(', ')}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-slate-500 tabular-nums whitespace-nowrap">
                      {new Date(ind.lastSeen).toISOString().slice(0, 16).replace('T', ' ')}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {data && (
          <div className="px-4 py-3 border-t border-slate-200 flex items-center justify-between text-xs text-slate-600">
            <span className="tabular-nums">
              Showing {data.items.length} of {data.total} indicators · Page {data.page} of {data.totalPages}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={data.page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
              >
                <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
                Previous
              </button>
              <button
                type="button"
                disabled={data.page >= data.totalPages}
                onClick={() => setPage((p) => Math.min(data.totalPages, p + 1))}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
              >
                Next
                <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
