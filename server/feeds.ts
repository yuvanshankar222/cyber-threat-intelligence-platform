import type { FeedStatusRecord, GeoInfo, IndicatorRecord } from '../src/types';
import { maybeCreateAlertForIndicator } from './alerts';
import type { AppConfig } from './config';
import type { DataStore } from './db';
import { logger } from './logger';
import { classifyThreatText, type SerializedClassifierModel } from './ml/classifier';
import { isPrivateOrReservedIp, normalizeAndDedupe } from './parser';
import type { ThreatStreamHub } from './realtime';
import { calculateRiskScore } from './scoring';

export interface RawFeedItem {
  value: string;
  description: string;
  tags: string[];
  source: string;
  feedConfidence: number; // 0-100
  lastSeen: string;
  isDemo: boolean;
  geo?: GeoInfo | null;
}

export interface FeedCollectionSummary {
  feeds: FeedStatusRecord[];
  fetched: number;
  valid: number;
  invalid: number;
  duplicates: number;
  newIndicators: number;
  updatedIndicators: number;
  newAlerts: number;
  durationMs: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithRetry(
  url: string,
  init: RequestInit,
  options: { timeoutMs?: number; retries?: number } = {},
): Promise<Response> {
  const timeoutMs = options.timeoutMs ?? 8000;
  const retries = options.retries ?? 2;
  let lastError: unknown;

  for (let attempt = 0; attempt <= retries; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, { ...init, signal: controller.signal });
      clearTimeout(timer);

      if (response.status === 429 && attempt < retries) {
        const retryAfter = Number(response.headers.get('retry-after') || '0');
        const delayMs = retryAfter > 0 ? Math.min(retryAfter * 1000, 5000) : 500 * (attempt + 1);
        await sleep(delayMs);
        continue;
      }

      if (response.status >= 500 && attempt < retries) {
        await sleep(400 * (attempt + 1));
        continue;
      }

      return response;
    } catch (err) {
      clearTimeout(timer);
      lastError = err;
      if (attempt < retries) {
        await sleep(400 * (attempt + 1));
        continue;
      }
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Network request failed');
}

/**
 * Curated DEMO dataset using RFC 5737 documentation IP ranges and safe .example domains
 * so the platform functions end-to-end when API keys are not yet configured.
 */
function buildDemoOtxItems(now: Date): RawFeedItem[] {
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3600 * 1000).toISOString();
  return [
    {
      value: 'hxxp://login-microsoft365-verify[.]example/oauth/token',
      description: 'Credential harvesting login portal spoofing Microsoft 365 OAuth consent page to verify account',
      tags: ['phishing', 'oauth', 'credential-theft'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 88,
      lastSeen: hoursAgo(0.5),
      isDemo: true,
      geo: { country: 'Netherlands', countryCode: 'NL', city: 'Amsterdam', lat: 52.3676, lon: 4.9041, asn: 'AS64496' },
    },
    {
      value: '198.51.100.24',
      description: 'State sponsored APT campaign exploiting zero day VPN appliance for diplomatic espionage implant',
      tags: ['apt', 'espionage', 'zero-day'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 94,
      lastSeen: hoursAgo(1.2),
      isDemo: true,
      geo: { country: 'Russia', countryCode: 'RU', city: 'Moscow', lat: 55.7558, lon: 37.6173, asn: 'AS64497' },
    },
    {
      value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      description: 'LockBit ransomware payload SHA256 encrypts files and drops ransom note on endpoint quarantine',
      tags: ['ransomware', 'malware', 'lockbit'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 96,
      lastSeen: hoursAgo(2),
      isDemo: true,
      geo: { country: 'Germany', countryCode: 'DE', city: 'Frankfurt', lat: 50.1109, lon: 8.6821, asn: 'AS64498' },
    },
    {
      value: 'secure-payroll-update[.]example',
      description: 'Spear phishing domain impersonating HR payroll invoice review stealing enterprise credentials',
      tags: ['phishing', 'bec', 'invoice'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 79,
      lastSeen: hoursAgo(5),
      isDemo: true,
      geo: { country: 'United States', countryCode: 'US', city: 'Ashburn', lat: 39.0438, lon: -77.4874, asn: 'AS64499' },
    },
    {
      value: '203.0.113.42',
      description: 'APT group custom DNS tunneling covert channel exfiltration targeting telecommunications core',
      tags: ['apt', 'dns-tunnel', 'exfiltration'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 91,
      lastSeen: hoursAgo(3),
      isDemo: true,
      geo: { country: 'China', countryCode: 'CN', city: 'Beijing', lat: 39.9042, lon: 116.4074, asn: 'AS64500' },
    },
    {
      value: '44d88612fea8a8f36de82e1278abb02f',
      description: 'RedLine infostealer trojan binary stealing browser cookies passwords and crypto wallets',
      tags: ['malware', 'infostealer', 'trojan'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 84,
      lastSeen: hoursAgo(8),
      isDemo: true,
      geo: { country: 'United Kingdom', countryCode: 'GB', city: 'London', lat: 51.5074, lon: -0.1278, asn: 'AS64501' },
    },
    {
      value: '203.0.113.88',
      description: 'Supply chain compromise signed update backdoor attributed to nation state threat actor',
      tags: ['apt', 'supply-chain', 'backdoor'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 90,
      lastSeen: hoursAgo(14),
      isDemo: true,
      geo: { country: 'North Korea', countryCode: 'KP', city: 'Pyongyang', lat: 39.0392, lon: 125.7625, asn: 'AS64502' },
    },
    {
      value: 'da39a3ee5e6b4b0d3255bfef95601890afd80709',
      description: 'Unattributed telemetry beacon observed in automated sandbox run pending analyst review',
      tags: ['telemetry', 'pending'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 32,
      lastSeen: hoursAgo(120),
      isDemo: true,
      geo: { country: 'France', countryCode: 'FR', city: 'Paris', lat: 48.8566, lon: 2.3522, asn: 'AS64503' },
    },
    {
      value: 'parcel-delivery-fee[.]example',
      description: 'Smishing lure fake parcel delivery payment form harvesting banking card details',
      tags: ['phishing', 'smishing'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 68,
      lastSeen: hoursAgo(26),
      isDemo: true,
      geo: { country: 'Singapore', countryCode: 'SG', city: 'Singapore', lat: 1.3521, lon: 103.8198, asn: 'AS64504' },
    },
    {
      value: '192.0.2.77',
      description: 'Obfuscated PowerShell downloader fetching second stage trojan executable payload',
      tags: ['malware', 'powershell', 'dropper'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 76,
      lastSeen: hoursAgo(11),
      isDemo: true,
      geo: { country: 'Brazil', countryCode: 'BR', city: 'Sao Paulo', lat: -23.5505, lon: -46.6333, asn: 'AS64505' },
    },
    {
      value: 'cdn-assets-sync[.]example',
      description: 'Generic CDN hostname flagged by low-confidence community heuristic',
      tags: ['heuristic'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 28,
      lastSeen: hoursAgo(320),
      isDemo: true,
      geo: { country: 'Canada', countryCode: 'CA', city: 'Toronto', lat: 43.6532, lon: -79.3832, asn: 'AS64506' },
    },
    {
      value: 'hxxps://okta-sso-reset[.]example/mfa/check',
      description: 'Spoofed Okta SSO login URL harvesting MFA session tokens via reverse proxy phishing kit',
      tags: ['phishing', 'mfa', 'sso'],
      source: 'AlienVault OTX [DEMO]',
      feedConfidence: 87,
      lastSeen: hoursAgo(4),
      isDemo: true,
      geo: { country: 'Poland', countryCode: 'PL', city: 'Warsaw', lat: 52.2297, lon: 21.0122, asn: 'AS64507' },
    },
  ];
}

function buildDemoAbuseIpDbItems(now: Date): RawFeedItem[] {
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3600 * 1000).toISOString();
  return [
    {
      value: '198.51.100.14',
      description: 'Mirai botnet DDoS scanner exploiting telnet IoT routers on port 23 with zombie flood',
      tags: ['botnet', 'mirai', 'ddos'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 92,
      lastSeen: hoursAgo(0.4),
      isDemo: true,
      geo: { country: 'Romania', countryCode: 'RO', city: 'Bucharest', lat: 44.4268, lon: 26.1025, asn: 'AS64510' },
    },
    {
      value: '198.51.100.24', // Intentional overlap with OTX DEMO to demonstrate multi-source corroboration!
      description: 'High confidence APT C2 beacon node correlated with credential stuffing traffic',
      tags: ['apt', 'c2', 'corroborated'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 95,
      lastSeen: hoursAgo(0.8),
      isDemo: true,
      geo: { country: 'Russia', countryCode: 'RU', city: 'Moscow', lat: 55.7558, lon: 37.6173, asn: 'AS64497' },
    },
    {
      value: '203.0.113.19',
      description: 'Emotet botnet relay IP sending bulk spam waves and automated SSH brute force',
      tags: ['botnet', 'ssh-brute', 'spam'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 85,
      lastSeen: hoursAgo(6),
      isDemo: true,
      geo: { country: 'India', countryCode: 'IN', city: 'Mumbai', lat: 19.076, lon: 72.8777, asn: 'AS64511' },
    },
    {
      value: '192.0.2.55',
      description: 'Qakbot infected bot host polling rotating DGA domains and HTTP flood proxy node',
      tags: ['botnet', 'qakbot', 'dga'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 73,
      lastSeen: hoursAgo(18),
      isDemo: true,
      geo: { country: 'Japan', countryCode: 'JP', city: 'Tokyo', lat: 35.6762, lon: 139.6503, asn: 'AS64512' },
    },
    {
      value: '192.0.2.77', // Intentional overlap with OTX DEMO
      description: 'Malware staging server hosting packed trojan binary and dropper executable',
      tags: ['malware', 'staging'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 81,
      lastSeen: hoursAgo(9),
      isDemo: true,
      geo: { country: 'Brazil', countryCode: 'BR', city: 'Sao Paulo', lat: -23.5505, lon: -46.6333, asn: 'AS64505' },
    },
    {
      value: '198.51.100.111',
      description: 'Automated SSH credential stuffing spray from residential proxy botnet node',
      tags: ['botnet', 'brute-force'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 62,
      lastSeen: hoursAgo(36),
      isDemo: true,
      geo: { country: 'South Korea', countryCode: 'KR', city: 'Seoul', lat: 37.5665, lon: 126.978, asn: 'AS64513' },
    },
    {
      value: '203.0.113.144',
      description: 'Occasional port scan noise observed on perimeter firewall Sensor B',
      tags: ['scanner', 'noise'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 30,
      lastSeen: hoursAgo(200),
      isDemo: true,
      geo: { country: 'Australia', countryCode: 'AU', city: 'Sydney', lat: -33.8688, lon: 151.2093, asn: 'AS64514' },
    },
    {
      value: '198.51.100.203',
      description: 'Distributed UDP amplification reflector node participating in volumetric botnet DDoS attack',
      tags: ['botnet', 'ddos', 'udp-amp'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 88,
      lastSeen: hoursAgo(2.5),
      isDemo: true,
      geo: { country: 'Ukraine', countryCode: 'UA', city: 'Kyiv', lat: 50.4501, lon: 30.5234, asn: 'AS64515' },
    },
    {
      value: '203.0.113.199',
      description: 'Gafgyt IoT botnet scanning exposed DVR devices for default factory credentials',
      tags: ['botnet', 'iot', 'gafgyt'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 77,
      lastSeen: hoursAgo(10),
      isDemo: true,
      geo: { country: 'Vietnam', countryCode: 'VN', city: 'Ho Chi Minh City', lat: 10.8231, lon: 106.6297, asn: 'AS64516' },
    },
    {
      value: '192.0.2.210',
      description: 'Lumma stealer malware binary communicating with staging drop server over TLS',
      tags: ['malware', 'stealer'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 83,
      lastSeen: hoursAgo(7),
      isDemo: true,
      geo: { country: 'Mexico', countryCode: 'MX', city: 'Mexico City', lat: 19.4326, lon: -99.1332, asn: 'AS64517' },
    },
    {
      value: '198.51.100.24', // Duplicate within same batch to test deduplication
      description: 'Duplicate entry for corroboration testing',
      tags: ['duplicate'],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 95,
      lastSeen: hoursAgo(0.8),
      isDemo: true,
    },
    {
      value: 'not-a-valid-indicator!!!', // Invalid entry to test validation
      description: 'Malformed feed row',
      tags: [],
      source: 'AbuseIPDB [DEMO]',
      feedConfidence: 10,
      lastSeen: hoursAgo(1),
      isDemo: true,
    },
  ];
}

async function fetchLiveOtx(apiKey: string): Promise<RawFeedItem[]> {
  const url = 'https://otx.alienvault.com/api/v1/pulses/subscribed?limit=15&page=1';
  const response = await fetchWithRetry(url, {
    headers: { 'X-OTX-API-KEY': apiKey, Accept: 'application/json' },
  });
  if (response.status === 429) {
    const err = new Error('AlienVault OTX rate limit (HTTP 429) exceeded') as Error & { rateLimited?: boolean };
    err.rateLimited = true;
    throw err;
  }
  if (!response.ok) {
    throw new Error(`AlienVault OTX returned HTTP ${response.status}`);
  }
  const data = (await response.json()) as {
    results?: Array<{
      name?: string;
      description?: string;
      tags?: string[];
      modified?: string;
      indicators?: Array<{ indicator?: string; description?: string; created?: string }>;
    }>;
  };

  const items: RawFeedItem[] = [];
  for (const pulse of data.results || []) {
    const pulseTags = Array.isArray(pulse.tags) ? pulse.tags.slice(0, 5) : [];
    const pulseDesc = [pulse.name, pulse.description, pulseTags.join(' ')].filter(Boolean).join(' ').slice(0, 400);
    for (const ind of (pulse.indicators || []).slice(0, 20)) {
      if (!ind.indicator) continue;
      items.push({
        value: ind.indicator,
        description: ind.description || pulseDesc || 'AlienVault OTX indicator',
        tags: pulseTags,
        source: 'AlienVault OTX',
        feedConfidence: 78,
        lastSeen: ind.created || pulse.modified || new Date().toISOString(),
        isDemo: false,
      });
    }
  }
  return items;
}

async function fetchLiveAbuseIpDb(apiKey: string): Promise<RawFeedItem[]> {
  const url = 'https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=75&limit=50';
  const response = await fetchWithRetry(url, {
    headers: { Key: apiKey, Accept: 'application/json' },
  });
  if (response.status === 429) {
    const err = new Error('AbuseIPDB rate limit (HTTP 429) exceeded') as Error & { rateLimited?: boolean };
    err.rateLimited = true;
    throw err;
  }
  if (!response.ok) {
    throw new Error(`AbuseIPDB returned HTTP ${response.status}`);
  }
  const payload = (await response.json()) as {
    data?: Array<{
      ipAddress?: string;
      abuseConfidenceScore?: number;
      lastReportedAt?: string;
      countryCode?: string;
    }>;
  };

  return (payload.data || [])
    .filter((entry) => entry.ipAddress)
    .map((entry) => ({
      value: String(entry.ipAddress),
      description: `AbuseIPDB blacklisted IP with ${entry.abuseConfidenceScore ?? 75}% abuse confidence (possible botnet/scanner/brute force)`,
      tags: ['abuseipdb', 'blacklist'],
      source: 'AbuseIPDB',
      feedConfidence: Number(entry.abuseConfidenceScore ?? 75),
      lastSeen: entry.lastReportedAt || new Date().toISOString(),
      isDemo: false,
      geo: entry.countryCode
        ? { country: entry.countryCode, countryCode: entry.countryCode, city: '', lat: 0, lon: 0 }
        : null,
    }));
}

async function resolvePublicIpGeo(store: DataStore, ip: string): Promise<GeoInfo | null> {
  if (isPrivateOrReservedIp(ip)) return null;
  const cacheKey = `ipwhois:ip:${ip}`;
  const cached = await store.getCachedEnrichment(cacheKey);
  if (cached?.status === 'ok' && cached.data) {
    const lat = Number(cached.data.latitude);
    const lon = Number(cached.data.longitude);
    if (Number.isFinite(lat) && Number.isFinite(lon) && (lat !== 0 || lon !== 0)) {
      return {
        country: String(cached.data.country || cached.data.countryCode || 'Unknown'),
        countryCode: cached.data.countryCode ? String(cached.data.countryCode) : undefined,
        city: cached.data.city ? String(cached.data.city) : undefined,
        lat,
        lon,
        asn: cached.data.asn ? `AS${cached.data.asn}` : undefined,
        org: cached.data.org ? String(cached.data.org) : undefined,
      };
    }
    return null;
  }
  try {
    const res = await fetchWithRetry(
      `https://ipwho.is/${encodeURIComponent(ip)}`,
      { headers: { Accept: 'application/json' } },
      { timeoutMs: 4000, retries: 1 },
    );
    if (!res.ok) return null;
    const data = (await res.json()) as Record<string, unknown>;
    if (data.success === false) return null;
    const lat = Number(data.latitude);
    const lon = Number(data.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || (lat === 0 && lon === 0)) return null;
    const conn = (data.connection || {}) as Record<string, unknown>;
    const geo: GeoInfo = {
      country: String(data.country || data.country_code || 'Unknown'),
      countryCode: data.country_code ? String(data.country_code) : undefined,
      city: data.city ? String(data.city) : undefined,
      lat,
      lon,
      asn: conn.asn ? `AS${conn.asn}` : undefined,
      org: conn.org ? String(conn.org) : undefined,
    };
    await store.setCachedEnrichment(
      cacheKey,
      'ipwhois',
      ip,
      {
        provider: 'ipwhois',
        label: 'Geolocation (ipwho.is)',
        status: 'ok',
        cached: false,
        fetchedAt: new Date().toISOString(),
        data: {
          country: geo.country,
          countryCode: geo.countryCode,
          city: geo.city,
          latitude: geo.lat,
          longitude: geo.lon,
          asn: conn.asn,
          org: conn.org,
        },
      },
      24 * 60 * 60 * 1000,
    );
    return geo;
  } catch {
    return null;
  }
}

export async function runFeedCollection(
  store: DataStore,
  config: AppConfig,
  model: SerializedClassifierModel,
  streamHub?: ThreatStreamHub,
): Promise<FeedCollectionSummary> {
  const overallStart = Date.now();
  const now = new Date();
  const nextScheduledAt = config.enableBackgroundScheduler
    ? new Date(now.getTime() + config.schedulerIntervalMs).toISOString()
    : null;

  const feedConfigs: Array<{
    feedName: 'otx' | 'abuseipdb';
    displayName: string;
    key: string;
    fetchLive: (key: string) => Promise<RawFeedItem[]>;
    fetchDemo: (now: Date) => RawFeedItem[];
  }> = [
    {
      feedName: 'otx',
      displayName: 'AlienVault OTX',
      key: config.otxKey,
      fetchLive: fetchLiveOtx,
      fetchDemo: buildDemoOtxItems,
    },
    {
      feedName: 'abuseipdb',
      displayName: 'AbuseIPDB',
      key: config.abuseIpDbKey,
      fetchLive: fetchLiveAbuseIpDb,
      fetchDemo: buildDemoAbuseIpDbItems,
    },
  ];

  let totalFetched = 0;
  let totalValid = 0;
  let totalInvalid = 0;
  let totalDuplicates = 0;
  let totalNewIndicators = 0;
  let totalUpdatedIndicators = 0;
  let totalNewAlerts = 0;
  let geoLookupsRemaining = 10;
  const statuses: FeedStatusRecord[] = [];

  for (const fc of feedConfigs) {
    const start = Date.now();
    const isLive = Boolean(fc.key);
    let rawItems: RawFeedItem[] = [];
    let status: FeedStatusRecord['status'] = 'ok';
    let lastError: string | null = null;

    try {
      rawItems = isLive ? await fc.fetchLive(fc.key) : fc.fetchDemo(now);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Feed pull failed';
      status = (err as { rateLimited?: boolean }).rateLimited ? 'rate_limited' : 'error';
      lastError = message;
      logger.error('Feed collection failed', { feed: fc.feedName, error: message });
    }

    totalFetched += rawItems.length;
    const { unique, invalidCount, duplicateCount } = normalizeAndDedupe(
      rawItems,
      (item) => item.value,
      (existing, incoming) => ({
        ...existing,
        feedConfidence: Math.max(existing.feedConfidence, incoming.feedConfidence),
        lastSeen: existing.lastSeen > incoming.lastSeen ? existing.lastSeen : incoming.lastSeen,
        tags: Array.from(new Set([...existing.tags, ...incoming.tags])),
        description:
          incoming.description.length > existing.description.length ? incoming.description : existing.description,
        geo: existing.geo || incoming.geo,
      }),
    );

    totalValid += unique.length;
    totalInvalid += invalidCount;
    totalDuplicates += duplicateCount;

    let feedNew = 0;
    let feedUpdated = 0;

    for (const { parsed, item } of unique) {
      const existing = await store.getIndicatorByKey(parsed.key);
      const mergedSources = Array.from(new Set([...(existing?.sources || []), item.source]));
      const mergedTags = Array.from(new Set([...(existing?.tags || []), ...item.tags])).slice(0, 12);
      const mergedDescription =
        existing && existing.description.length > item.description.length ? existing.description : item.description;
      const mergedConfidence = Math.max(existing?.feedConfidence || 0, item.feedConfidence);
      const mergedLastSeen =
        existing && existing.lastSeen > item.lastSeen ? existing.lastSeen : item.lastSeen;
      const mergedFirstSeen = existing ? existing.firstSeen : item.lastSeen;
      let mergedGeo =
        existing?.geo && existing.geo.lat !== 0 && existing.geo.lon !== 0 ? existing.geo : item.geo || existing?.geo || null;

      // Auto-geolocate live public IPs missing lat/lon coordinates so real-time mapping plots them immediately
      if (
        !item.isDemo &&
        parsed.type === 'ip' &&
        (!mergedGeo || (mergedGeo.lat === 0 && mergedGeo.lon === 0)) &&
        geoLookupsRemaining > 0
      ) {
        geoLookupsRemaining -= 1;
        const resolved = await resolvePublicIpGeo(store, parsed.value);
        if (resolved) {
          mergedGeo = resolved;
        }
      }

      const textForMl = `${parsed.value} ${mergedDescription} ${mergedTags.join(' ')}`;
      const classification = classifyThreatText(model, textForMl);

      const scoreBreakdown = calculateRiskScore({
        category: classification.category,
        feedConfidence: mergedConfidence,
        lastSeen: mergedLastSeen,
        sourceCount: mergedSources.length,
        now,
      });

      const { record, isNew } = await store.upsertIndicator({
        key: parsed.key,
        value: parsed.value,
        type: parsed.type,
        category: classification.category,
        classificationConfidence: classification.confidence,
        classificationProbabilities: classification.probabilities,
        description: mergedDescription,
        tags: mergedTags,
        sources: mergedSources,
        feedConfidence: mergedConfidence,
        isDemo: existing ? existing.isDemo && item.isDemo : item.isDemo,
        score: scoreBreakdown.total,
        severity: scoreBreakdown.band,
        scoreBreakdown,
        geo: mergedGeo,
        firstSeen: mergedFirstSeen,
        lastSeen: mergedLastSeen,
      });

      if (isNew) {
        feedNew += 1;
        totalNewIndicators += 1;
      } else {
        feedUpdated += 1;
        totalUpdatedIndicators += 1;
      }

      streamHub?.broadcast({
        type: 'indicator:upserted',
        timestamp: new Date().toISOString(),
        isNew,
        indicator: record,
      });

      const alertResult = await maybeCreateAlertForIndicator(store, record);
      if (alertResult.created && alertResult.alert) {
        totalNewAlerts += 1;
        streamHub?.broadcast({
          type: 'alert:created',
          timestamp: new Date().toISOString(),
          alert: alertResult.alert,
        });
      }
    }

    const feedStatus: FeedStatusRecord = {
      feedName: fc.feedName,
      displayName: fc.displayName,
      mode: isLive ? 'live' : 'demo',
      status,
      lastRunAt: new Date().toISOString(),
      lastDurationMs: Date.now() - start,
      lastFetchedCount: rawItems.length,
      lastNewCount: feedNew,
      lastDuplicateCount: duplicateCount + feedUpdated,
      lastError,
      nextScheduledAt,
    };

    await store.upsertFeedStatus(feedStatus);
    streamHub?.broadcast({
      type: 'feed:status',
      timestamp: new Date().toISOString(),
      feed: feedStatus,
    });
    statuses.push(feedStatus);
  }

  const durationMs = Date.now() - overallStart;
  logger.info('Feed collection completed', {
    fetched: totalFetched,
    newIndicators: totalNewIndicators,
    updatedIndicators: totalUpdatedIndicators,
    duplicates: totalDuplicates,
    invalid: totalInvalid,
    newAlerts: totalNewAlerts,
    durationMs,
  });

  return {
    feeds: statuses,
    fetched: totalFetched,
    valid: totalValid,
    invalid: totalInvalid,
    duplicates: totalDuplicates,
    newIndicators: totalNewIndicators,
    updatedIndicators: totalUpdatedIndicators,
    newAlerts: totalNewAlerts,
    durationMs,
  };
}

export async function initializeFeedStatuses(store: DataStore, config: AppConfig): Promise<void> {
  const existing = await store.getFeedStatuses();
  const names = new Set(existing.map((f) => f.feedName));
  if (!names.has('otx')) {
    await store.upsertFeedStatus({
      feedName: 'otx',
      displayName: 'AlienVault OTX',
      mode: config.otxKey ? 'live' : 'demo',
      status: 'idle',
      lastRunAt: null,
      lastDurationMs: 0,
      lastFetchedCount: 0,
      lastNewCount: 0,
      lastDuplicateCount: 0,
      lastError: null,
      nextScheduledAt: null,
    });
  }
  if (!names.has('abuseipdb')) {
    await store.upsertFeedStatus({
      feedName: 'abuseipdb',
      displayName: 'AbuseIPDB',
      mode: config.abuseIpDbKey ? 'live' : 'demo',
      status: 'idle',
      lastRunAt: null,
      lastDurationMs: 0,
      lastFetchedCount: 0,
      lastNewCount: 0,
      lastDuplicateCount: 0,
      lastError: null,
      nextScheduledAt: null,
    });
  }
}

export type _IndicatorRecordUsed = IndicatorRecord;
