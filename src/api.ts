import type {
  AlertRecord,
  AuditLogRecord,
  DashboardSummary,
  EnrichmentProviderResult,
  IndicatorRecord,
  ModelEvaluation,
  PaginatedResponse,
  Role,
  ThreatCategory,
  UserPublic,
} from './types';

let csrfTokenInMemory = '';

export function setCsrfToken(token: string) {
  csrfTokenInMemory = token || '';
}

export class ApiError extends Error {
  status: number;
  requiresTotp?: boolean;
  constructor(message: string, status: number, requiresTotp?: boolean) {
    super(message);
    this.status = status;
    this.requiresTotp = requiresTotp;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = (options.method || 'GET').toUpperCase();
  const headers: Record<string, string> = {
    'X-Requested-With': 'SentinelGrid',
    ...((options.headers as Record<string, string>) || {}),
  };

  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (method !== 'GET' && method !== 'HEAD' && csrfTokenInMemory) {
    headers['X-CSRF-Token'] = csrfTokenInMemory;
  }

  const res = await fetch(path, {
    ...options,
    method,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    let payload: { error?: string; requiresTotp?: boolean } = {};
    try {
      payload = await res.json();
    } catch {
      payload = { error: `Request failed (HTTP ${res.status})` };
    }
    throw new ApiError(payload.error || `Request failed (HTTP ${res.status})`, res.status, payload.requiresTotp);
  }

  return res.json() as Promise<T>;
}

export const api = {
  authStatus: () =>
    request<{
      setupRequired: boolean;
      storageMode: 'mongodb' | 'in-memory-preview';
      hasMongoUri: boolean;
      feedsConfigured: { otx: boolean; abuseipdb: boolean };
    }>('/api/auth/status'),

  me: () =>
    request<{ user: UserPublic; csrfToken: string; requiresTotp: boolean }>('/api/auth/me'),

  setupAdmin: (data: { name: string; email: string; password: string }) =>
    request<{ user: UserPublic; csrfToken: string; requiresTotp: boolean }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  login: (data: { email: string; password: string }) =>
    request<{ user: UserPublic; csrfToken: string; requiresTotp: boolean }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  verify2fa: (code: string) =>
    request<{ user: UserPublic; csrfToken: string; requiresTotp: boolean }>('/api/auth/2fa/verify', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  logout: () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),

  setup2fa: () =>
    request<{ secret: string; otpauthUrl: string; qrDataUrl: string }>('/api/auth/2fa/setup', {
      method: 'POST',
    }),

  enable2fa: (code: string) =>
    request<{ user: UserPublic }>('/api/auth/2fa/enable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  disable2fa: () =>
    request<{ user: UserPublic }>('/api/auth/2fa/disable', { method: 'POST' }),

  dashboardSummary: () => request<DashboardSummary>('/api/dashboard/summary'),

  collectFeeds: () =>
    request<{
      fetched: number;
      valid: number;
      invalid: number;
      duplicates: number;
      newIndicators: number;
      updatedIndicators: number;
      newAlerts: number;
      durationMs: number;
    }>('/api/feeds/collect', { method: 'POST' }),

  listIndicators: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== '' && v !== undefined && v !== null) qs.set(k, String(v));
    });
    return request<PaginatedResponse<IndicatorRecord>>(`/api/indicators?${qs.toString()}`);
  },

  getIndicator: (id: string) =>
    request<{ indicator: IndicatorRecord; alerts: AlertRecord[] }>(`/api/indicators/${encodeURIComponent(id)}`),

  enrichIndicator: (id: string, forceRefresh = false) =>
    request<{ indicatorId: string; results: EnrichmentProviderResult[] }>(
      `/api/indicators/${encodeURIComponent(id)}/enrich`,
      {
        method: 'POST',
        body: JSON.stringify({ forceRefresh }),
      },
    ),

  listAlerts: (status = 'all', limit = 50) =>
    request<{ alerts: AlertRecord[]; refreshedAt: string }>(
      `/api/alerts?status=${encodeURIComponent(status)}&limit=${limit}`,
    ),

  acknowledgeAlert: (id: string, notes?: string) =>
    request<{ alert: AlertRecord }>(`/api/alerts/${encodeURIComponent(id)}/acknowledge`, {
      method: 'POST',
      body: JSON.stringify({ notes }),
    }),

  closeAlert: (id: string, notes?: string) =>
    request<{ alert: AlertRecord }>(`/api/alerts/${encodeURIComponent(id)}/close`, {
      method: 'POST',
      body: JSON.stringify({ notes }),
    }),

  getModelEvaluation: () => request<{ evaluation: ModelEvaluation }>('/api/model/evaluation'),

  predictThreat: (text: string) =>
    request<{
      category: ThreatCategory;
      confidence: number;
      probabilities: Record<ThreatCategory, number>;
    }>('/api/model/predict', {
      method: 'POST',
      body: JSON.stringify({ text }),
    }),

  trainModelCsv: (data: { csv: string; datasetName: string; confidenceThreshold?: number }) =>
    request<{ evaluation: ModelEvaluation; skippedRows: number }>('/api/model/train-csv', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  listUsers: () => request<{ users: UserPublic[] }>('/api/users'),

  createUser: (data: { name: string; email: string; password: string; role: Role }) =>
    request<{ user: UserPublic }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  updateUser: (id: string, data: { name?: string; role?: Role; password?: string }) =>
    request<{ user: UserPublic }>(`/api/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),

  deleteUser: (id: string) =>
    request<{ ok: boolean }>(`/api/users/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listAuditLogs: (limit = 100) => request<{ logs: AuditLogRecord[] }>(`/api/audit?limit=${limit}`),

  downloadPdfReport: async () => {
    const res = await fetch('/api/reports/pdf', {
      method: 'GET',
      credentials: 'include',
      headers: { 'X-Requested-With': 'SentinelGrid' },
    });
    if (!res.ok) {
      throw new ApiError('Failed to generate PDF report.', res.status);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-grid-report-${new Date().toISOString().slice(0, 10)}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  },
};
