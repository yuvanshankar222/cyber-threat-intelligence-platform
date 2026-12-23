import type { EnrichmentProvider, EnrichmentProviderResult, IndicatorRecord } from '../src/types';
import type { AppConfig } from './config';
import type { DataStore } from './db';
import { isPrivateOrReservedIp } from './parser';

const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const FETCH_TIMEOUT_MS = 6000;

async function safeFetchJson(url: string, headers: Record<string, string> = {}): Promise<Record<string, unknown>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { headers, signal: controller.signal });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return (await res.json()) as Record<string, unknown>;
  } finally {
    clearTimeout(timer);
  }
}

function extractDomainOrHost(indicator: IndicatorRecord): string | null {
  if (indicator.type === 'domain') return indicator.value;
  if (indicator.type === 'url') {
    try {
      return new URL(indicator.value).hostname;
    } catch {
      return null;
    }
  }
  return null;
}

function unavailableResult(
  provider: EnrichmentProvider,
  label: string,
  reason: string,
): EnrichmentProviderResult {
  return {
    provider,
    label,
    status: 'unavailable',
    reason,
    cached: false,
    fetchedAt: new Date().toISOString(),
  };
}

async function lookupProvider(
  provider: EnrichmentProvider,
  indicator: IndicatorRecord,
  config: AppConfig,
): Promise<EnrichmentProviderResult> {
  const now = new Date().toISOString();

  if (provider === 'ipwhois') {
    const label = 'Geolocation (ipwho.is)';
    if (indicator.type !== 'ip') {
      return unavailableResult(provider, label, 'Applicable only to IP indicators.');
    }
    if (isPrivateOrReservedIp(indicator.value)) {
      return unavailableResult(
        provider,
        label,
        'Reserved / documentation IP range (RFC 5737 / private); external geolocation unavailable.',
      );
    }
    try {
      const data = await safeFetchJson(`https://ipwho.is/${encodeURIComponent(indicator.value)}`);
      if (data.success === false) {
        return unavailableResult(provider, label, String(data.message || 'Lookup returned no data.'));
      }
      return {
        provider,
        label,
        status: 'ok',
        cached: false,
        fetchedAt: now,
        data: {
          country: data.country,
          countryCode: data.country_code,
          region: data.region,
          city: data.city,
          latitude: data.latitude,
          longitude: data.longitude,
          isp: (data.connection as Record<string, unknown> | undefined)?.isp,
          asn: (data.connection as Record<string, unknown> | undefined)?.asn,
          org: (data.connection as Record<string, unknown> | undefined)?.org,
        },
      };
    } catch (err) {
      return unavailableResult(provider, label, err instanceof Error ? err.message : 'Service unavailable');
    }
  }

  if (provider === 'rdap') {
    const label = 'WHOIS (RDAP)';
    const domain = extractDomainOrHost(indicator);
    if (indicator.type === 'ip') {
      if (isPrivateOrReservedIp(indicator.value)) {
        return unavailableResult(provider, label, 'Reserved / documentation IP range; RDAP unavailable.');
      }
      try {
        const data = await safeFetchJson(`https://rdap.org/ip/${encodeURIComponent(indicator.value)}`, {
          Accept: 'application/rdap+json',
        });
        return {
          provider,
          label,
          status: 'ok',
          cached: false,
          fetchedAt: now,
          data: {
            handle: data.handle,
            name: data.name,
            country: data.country,
            type: data.type,
            startAddress: data.startAddress,
            endAddress: data.endAddress,
          },
        };
      } catch (err) {
        return unavailableResult(provider, label, err instanceof Error ? err.message : 'RDAP lookup unavailable');
      }
    }

    if (domain && !domain.endsWith('.example')) {
      try {
        const data = await safeFetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
          Accept: 'application/rdap+json',
        });
        return {
          provider,
          label,
          status: 'ok',
          cached: false,
          fetchedAt: now,
          data: {
            ldhName: data.ldhName,
            handle: data.handle,
            status: data.status,
            events: Array.isArray(data.events) ? data.events.slice(0, 4) : [],
          },
        };
      } catch (err) {
        return unavailableResult(provider, label, err instanceof Error ? err.message : 'RDAP lookup unavailable');
      }
    }

    return unavailableResult(
      provider,
      label,
      domain?.endsWith('.example')
        ? 'RFC 2606 .example demonstration domain; RDAP unavailable.'
        : 'Applicable only to IP addresses and domains.',
    );
  }

  if (provider === 'virustotal') {
    const label = 'VirusTotal';
    if (!config.virusTotalKey) {
      return unavailableResult(provider, label, 'VIRUSTOTAL_KEY is not configured.');
    }
    try {
      let endpoint = '';
      if (indicator.type === 'ip') {
        endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(indicator.value)}`;
      } else if (indicator.type === 'domain') {
        endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(indicator.value)}`;
      } else if (indicator.type.startsWith('hash_')) {
        endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(indicator.value)}`;
      } else {
        const urlId = Buffer.from(indicator.value).toString('base64url');
        endpoint = `https://www.virustotal.com/api/v3/urls/${encodeURIComponent(urlId)}`;
      }
      const data = await safeFetchJson(endpoint, { 'x-apikey': config.virusTotalKey });
      const attrs = ((data.data as Record<string, unknown> | undefined)?.attributes || {}) as Record<string, unknown>;
      return {
        provider,
        label,
        status: 'ok',
        cached: false,
        fetchedAt: now,
        data: {
          reputation: attrs.reputation,
          lastAnalysisStats: attrs.last_analysis_stats,
          asOwner: attrs.as_owner,
          country: attrs.country,
          meaningfulName: attrs.meaningful_name,
        },
      };
    } catch (err) {
      return unavailableResult(provider, label, err instanceof Error ? err.message : 'VirusTotal unavailable');
    }
  }

  if (provider === 'shodan') {
    const label = 'Shodan';
    if (!config.shodanKey) {
      return unavailableResult(provider, label, 'SHODAN_KEY is not configured.');
    }
    if (indicator.type !== 'ip') {
      return unavailableResult(provider, label, 'Applicable only to IP indicators.');
    }
    try {
      const data = await safeFetchJson(
        `https://api.shodan.io/shodan/host/${encodeURIComponent(indicator.value)}?key=${encodeURIComponent(config.shodanKey)}`,
      );
      return {
        provider,
        label,
        status: 'ok',
        cached: false,
        fetchedAt: now,
        data: {
          org: data.org,
          isp: data.isp,
          os: data.os,
          ports: Array.isArray(data.ports) ? data.ports.slice(0, 15) : [],
          vulns: Array.isArray(data.vulns) ? data.vulns.slice(0, 10) : [],
          hostnames: Array.isArray(data.hostnames) ? data.hostnames.slice(0, 5) : [],
        },
      };
    } catch (err) {
      return unavailableResult(provider, label, err instanceof Error ? err.message : 'Shodan unavailable');
    }
  }

  if (provider === 'greynoise') {
    const label = 'GreyNoise';
    if (!config.greyNoiseKey) {
      return unavailableResult(provider, label, 'GREYNOISE_KEY is not configured.');
    }
    if (indicator.type !== 'ip') {
      return unavailableResult(provider, label, 'Applicable only to IP indicators.');
    }
    try {
      const data = await safeFetchJson(
        `https://api.greynoise.io/v3/community/${encodeURIComponent(indicator.value)}`,
        { key: config.greyNoiseKey, Accept: 'application/json' },
      );
      return {
        provider,
        label,
        status: 'ok',
        cached: false,
        fetchedAt: now,
        data: {
          noise: data.noise,
          riot: data.riot,
          classification: data.classification,
          name: data.name,
          lastSeen: data.last_seen,
          message: data.message,
        },
      };
    } catch (err) {
      return unavailableResult(provider, label, err instanceof Error ? err.message : 'GreyNoise unavailable');
    }
  }

  return unavailableResult(provider, provider, 'Unsupported provider.');
}

export async function enrichIndicator(
  store: DataStore,
  indicator: IndicatorRecord,
  config: AppConfig,
  forceRefresh = false,
): Promise<EnrichmentProviderResult[]> {
  const providers: EnrichmentProvider[] = ['ipwhois', 'rdap', 'virustotal', 'shodan', 'greynoise'];

  const results = await Promise.all(
    providers.map(async (provider) => {
      const cacheKey = `${provider}:${indicator.type}:${indicator.value}`;
      if (!forceRefresh) {
        const cached = await store.getCachedEnrichment(cacheKey);
        if (cached) return cached;
      }
      const fresh = await lookupProvider(provider, indicator, config);
      // Cache ok results for 24h; unavailable results for 10m so transient issues recover quickly
      const ttl = fresh.status === 'ok' ? CACHE_TTL_MS : 10 * 60 * 1000;
      await store.setCachedEnrichment(cacheKey, provider, indicator.value, fresh, ttl);
      return fresh;
    }),
  );

  return results;
}
